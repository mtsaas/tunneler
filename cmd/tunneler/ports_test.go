package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/portmirror"
)

func setupTestConfigHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("TUNNELER_SERVER", "")
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Fatalf("UserConfigDir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tunneler"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	return filepath.Join(dir, "tunneler")
}

func runCLIWithHome(t *testing.T, args ...string) (stdout, stderr string, status int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	old := os.Stdout
	os.Stdout = w
	outputJSON = false
	root := rootCmd()
	root.SetArgs(args)
	execErr := root.Execute()
	_ = w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)

	var errOut bytes.Buffer
	if execErr != nil {
		status = fail(&errOut, execErr)
	}
	return string(out), errOut.String(), status
}

func TestPortsCLILifecycle(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx := context.Background()

	// Pair two peers in agent.json.
	store := authpeer.NewStore(filepath.Join(cfgDir, "agent.json"))
	_, _, fp1, err := store.EnsureIdentityPEM(ctx, "macbook")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	cert2, key2, err := authpeer.GenerateIdentity("mac-studio")
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	_, fp2, err := authpeer.ParseIdentity(cert2, key2)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	if _, err := store.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "mac-studio",
		Hostname:    "studio",
		Address:     "100.80.1.2:41920",
		Fingerprint: fp2,
	}); err != nil {
		t.Fatalf("AddPeer(mac-studio): %v", err)
	}
	if _, err := store.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "linux-dev",
		Address:     "100.80.1.3:41920",
		Fingerprint: fp1,
	}); err != nil {
		t.Fatalf("AddPeer(linux-dev): %v", err)
	}

	// Non-interactive call omitting --from must fail with usage error listing peers.
	_, stderr, status := runCLIWithHome(t, "ports", "add", "5000-5999")
	if status != 2 {
		t.Fatalf("omitting --from status = %d, want 2 (usage); stderr=%s", status, stderr)
	}
	if !strings.Contains(stderr, "--from <peer> is required") || !strings.Contains(stderr, "mac-studio") || !strings.Contains(stderr, "linux-dev") {
		t.Fatalf("expected peer list in error, got: %s", stderr)
	}

	// Add range + single + remapped port with --from studio (matched by Hostname -> canonical Name mac-studio).
	stdout, stderr, status := runCLIWithHome(t, "ports", "add", "5000-5999", "9222", "15432:5432", "--from", "studio")
	if status != 0 {
		t.Fatalf("ports add failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "5000-5999") || !strings.Contains(stdout, "mac-studio") {
		t.Fatalf("unexpected ports add output: %s", stdout)
	}

	// Exclude a port from range.
	_, stderr, status = runCLIWithHome(t, "ports", "exclude", "5000", "--from", "mac-studio")
	if status != 0 {
		t.Fatalf("ports exclude failed (status=%d): stderr=%s", status, stderr)
	}

	// Reject local:remote on exclude.
	_, _, status = runCLIWithHome(t, "ports", "exclude", "15432:5432", "--from", "mac-studio")
	if status != 2 {
		t.Fatalf("exclude with remap status = %d, want 2", status)
	}

	// JSON list output includes all 4 rules.
	stdout, stderr, status = runCLIWithHome(t, "-o", "json", "ports", "list")
	if status != 0 {
		t.Fatalf("ports list -o json failed (status=%d): stderr=%s", status, stderr)
	}
	var listResp struct {
		DaemonRunning bool              `json:"daemon_running"`
		Rules         []portmirror.Rule `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &listResp); err != nil {
		t.Fatalf("unmarshal list JSON: %v\nstdout=%s", err, stdout)
	}
	if listResp.DaemonRunning {
		t.Fatalf("expected daemon_running=false")
	}
	if len(listResp.Rules) != 4 {
		t.Fatalf("expected 4 rules, got %d: %+v", len(listResp.Rules), listResp.Rules)
	}

	// Remove single rule.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "9222", "--from", "mac-studio")
	if status != 0 || !strings.Contains(stdout, "Removed 1") {
		t.Fatalf("ports remove 9222: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Remove all remaining rules for mac-studio.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "--all", "--from", "mac-studio")
	if status != 0 || !strings.Contains(stdout, "Removed 3") {
		t.Fatalf("ports remove --all: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}

func TestPromptPeerChoice(t *testing.T) {
	choices := []peerChoice{
		{name: "linux-dev", address: "100.80.1.3:41920"},
		{name: "mac-studio", address: "100.80.1.2:41920"},
	}

	var promptBuf bytes.Buffer
	got, err := promptPeerChoice(choices, strings.NewReader("2\n"), &promptBuf)
	if err != nil || got.name != "mac-studio" {
		t.Fatalf("promptPeerChoice(2) = %+v, %v; want mac-studio", got, err)
	}
	if !strings.Contains(promptBuf.String(), "1) linux-dev") || !strings.Contains(promptBuf.String(), "2) mac-studio") {
		t.Fatalf("unexpected prompt output: %s", promptBuf.String())
	}

	// Choosing by name also works.
	got, err = promptPeerChoice(choices, strings.NewReader("linux-dev\n"), io.Discard)
	if err != nil || got.name != "linux-dev" {
		t.Fatalf("promptPeerChoice(name) = %+v, %v; want linux-dev", got, err)
	}

	// Pressing Enter with a single peer selects it by default.
	got, err = promptPeerChoice(choices[:1], strings.NewReader("\n"), io.Discard)
	if err != nil || got.name != "linux-dev" {
		t.Fatalf("promptPeerChoice(default single) = %+v, %v; want linux-dev", got, err)
	}

	// Out-of-range selection returns error.
	if _, err := promptPeerChoice(choices, strings.NewReader("9\n"), io.Discard); err == nil {
		t.Fatal("expected error for out-of-range selection")
	}
}

func TestAdoptLegacyPeerState(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx := context.Background()

	clientCert, clientKey, err := authpeer.GenerateIdentity("mac-studio")
	if err != nil {
		t.Fatalf("GenerateIdentity(client): %v", err)
	}
	_, clientFP, err := authpeer.ParseIdentity(clientCert, clientKey)
	if err != nil {
		t.Fatalf("ParseIdentity(client): %v", err)
	}
	serverCert, serverKey, err := authpeer.GenerateIdentity("macbook-pro")
	if err != nil {
		t.Fatalf("GenerateIdentity(server): %v", err)
	}
	_, serverFP, err := authpeer.ParseIdentity(serverCert, serverKey)
	if err != nil {
		t.Fatalf("ParseIdentity(server): %v", err)
	}

	c := &client{}
	c.state.Peer.Address = "100.80.0.10:41920"
	c.state.Peer.AgentHost = "macbook-pro"
	c.state.Peer.ServerFingerprint = serverFP
	c.state.Peer.ClientCertPEM = clientCert
	c.state.Peer.ClientKeyPEM = clientKey

	store := authpeer.NewStore(filepath.Join(cfgDir, "agent.json"))
	adoptLegacyPeerState(ctx, store, c)

	_, _, gotFP, err := store.EnsureIdentityPEM(ctx, "ignored")
	if err != nil || gotFP != clientFP {
		t.Fatalf("adopted identity fp = %s, want %s (err=%v)", gotFP, clientFP, err)
	}
	peer, err := store.ResolvePeer(ctx, "macbook-pro")
	if err != nil || peer.Fingerprint != serverFP || peer.ReachableAddress() != "100.80.0.10:41920" {
		t.Fatalf("adopted peer = %+v, err=%v", peer, err)
	}
}

func TestPortsCLIOffset(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx := context.Background()

	store := authpeer.NewStore(filepath.Join(cfgDir, "agent.json"))
	_, _, _, err := store.EnsureIdentityPEM(ctx, "macbook")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	cert, key, err := authpeer.GenerateIdentity("mac-studio")
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	_, fp, err := authpeer.ParseIdentity(cert, key)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	if _, err := store.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "mac-studio",
		Address:     "100.80.1.2:41920",
		Fingerprint: fp,
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	// Add range with positive --offset.
	stdout, stderr, status := runCLIWithHome(t, "ports", "add", "5000-5999", "--offset", "10000", "--from", "mac-studio")
	if status != 0 {
		t.Fatalf("ports add --offset failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "15000-15999:5000-5999") {
		t.Fatalf("expected offset range display in stdout, got: %s", stdout)
	}

	// Add range with negative --offset.
	stdout, stderr, status = runCLIWithHome(t, "ports", "add", "8000-8010", "--offset", "-1000", "--from", "mac-studio")
	if status != 0 {
		t.Fatalf("ports add negative --offset failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "7000-7010:8000-8010") {
		t.Fatalf("expected negative offset range display in stdout, got: %s", stdout)
	}

	// Reject combining --offset with explicit local:remote mapping.
	_, _, status = runCLIWithHome(t, "ports", "add", "15432:5432", "--offset", "100", "--from", "mac-studio")
	if status != 2 {
		t.Fatalf("add explicit remap with --offset status = %d, want 2", status)
	}

	// Reject out-of-bounds offset.
	_, _, status = runCLIWithHome(t, "ports", "add", "60000-65000", "--offset", "1000", "--from", "mac-studio")
	if status != 2 {
		t.Fatalf("add out-of-bounds --offset status = %d, want 2", status)
	}

	// Remove first rule using --offset.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "5000-5999", "--offset", "10000", "--from", "mac-studio")
	if status != 0 || !strings.Contains(stdout, "Removed 1") {
		t.Fatalf("ports remove --offset: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Remove second rule using its displayed LOCAL-LOCAL:REMOTE-REMOTE spec.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "7000-7010:8000-8010", "--from", "mac-studio")
	if status != 0 || !strings.Contains(stdout, "Removed 1") {
		t.Fatalf("ports remove display spec: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}
