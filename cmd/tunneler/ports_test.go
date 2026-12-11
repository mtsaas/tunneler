package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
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
	firstRule := portmirror.Rule{Peer: "mac-studio", StartPort: 5000, EndPort: 5999, LocalPort: 15000}
	stdout, stderr, status := runCLIWithHome(t, "ports", "add", "5000-5999", "--offset", "10000", "--from", "mac-studio")
	if status != 0 {
		t.Fatalf("ports add --offset failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "15000-15999:5000-5999") || !strings.Contains(stdout, firstRule.ShortID()) {
		t.Fatalf("expected offset range display and rule ID in stdout, got: %s", stdout)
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

	// --offset is not a flag on ports remove (use rule ID or port/range spec instead).
	_, stderr, status = runCLIWithHome(t, "ports", "remove", "5000-5999", "--offset", "10000", "--from", "mac-studio")
	if status == 0 || !strings.Contains(stderr, "unknown flag: --offset") {
		t.Fatalf("ports remove --offset should fail as unknown flag: status=%d stderr=%q", status, stderr)
	}

	// Remove first rule using its short rule ID (without --from).
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", firstRule.ShortID())
	if status != 0 || !strings.Contains(stdout, "Removed 1") || !strings.Contains(stdout, firstRule.ShortID()) {
		t.Fatalf("ports remove by ID: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Remove second rule using its displayed LOCAL-LOCAL:REMOTE-REMOTE spec.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "7000-7010:8000-8010", "--from", "mac-studio")
	if status != 0 || !strings.Contains(stdout, "Removed 1") {
		t.Fatalf("ports remove display spec: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}

func TestPortsResolveCLI(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx := context.Background()

	// Local machine ("mac-studio") identity in agent.json.
	localStore := authpeer.NewStore(filepath.Join(cfgDir, "agent.json"))
	_, _, localFP, err := localStore.EnsureIdentityPEM(ctx, "mac-studio")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}

	// Peer 1: macbook-pro (offset range 5000-5999 -> 15000-15999, exclude 5000, explicit 25432:5432, active 5173->15173 & 5432->25432).
	mbpStore := authpeer.NewStore(filepath.Join(t.TempDir(), "mbp-agent.json"))
	if _, err := mbpStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "mac-studio", Fingerprint: localFP}); err != nil {
		t.Fatalf("mbp AddPeer: %v", err)
	}
	mbpPM := &portmirror.Server{
		Hostname: "clarks-mbp",
		MirrorsForPeer: func(_ context.Context, fp string) (portmirror.PeerMirrors, error) {
			if !authpeer.EqualFingerprint(fp, localFP) {
				t.Fatalf("unexpected caller fp %s", fp)
			}
			return portmirror.PeerMirrors{
				Hostname:  "clarks-mbp",
				Connected: true,
				Rules: []portmirror.Rule{
					{Peer: "mac-studio", StartPort: 5000, EndPort: 5999, LocalPort: 15000},
					{Peer: "mac-studio", StartPort: 5000, EndPort: 5000, Exclude: true},
					{Peer: "mac-studio", StartPort: 5432, EndPort: 5432, LocalPort: 25432},
				},
				Mirrors: []portmirror.ActiveMirror{
					{Peer: "mac-studio", LocalPort: 15173, RemotePort: 5173, Process: "vite", Rule: "15000-15999:5000-5999", Status: "mirrored"},
					{Peer: "mac-studio", LocalPort: 25432, RemotePort: 5432, Process: "postgres", Rule: "25432:5432", Status: "mirrored"},
				},
			}, nil
		},
	}
	defer mbpPM.Close()
	mbpAddr, mbpFP := startCLITestAgent(t, &authpeer.Server{
		Store:        mbpStore,
		Hostname:     "clarks-mbp",
		DisableAuth:  true,
		PortsHandler: mbpPM,
	})

	// Peer 2: desktop (1:1 range 5000-5999, active 5173->5173).
	desktopStore := authpeer.NewStore(filepath.Join(t.TempDir(), "desktop-agent.json"))
	if _, err := desktopStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "mac-studio", Fingerprint: localFP}); err != nil {
		t.Fatalf("desktop AddPeer: %v", err)
	}
	desktopPM := &portmirror.Server{
		Hostname: "desktop-box",
		MirrorsForPeer: func(_ context.Context, _ string) (portmirror.PeerMirrors, error) {
			return portmirror.PeerMirrors{
				Hostname:  "desktop-box",
				Connected: true,
				Rules: []portmirror.Rule{
					{Peer: "mac-studio", StartPort: 5000, EndPort: 5999},
				},
				Mirrors: []portmirror.ActiveMirror{
					{Peer: "mac-studio", LocalPort: 5173, RemotePort: 5173, Process: "vite", Rule: "5000-5999", Status: "mirrored"},
				},
			}, nil
		},
	}
	defer desktopPM.Close()
	desktopAddr, desktopFP := startCLITestAgent(t, &authpeer.Server{
		Store:        desktopStore,
		Hostname:     "desktop-box",
		DisableAuth:  true,
		PortsHandler: desktopPM,
	})

	// Peer 3: old-peer (no PortsHandler -> HTTP 404 -> unsupported).
	oldStore := authpeer.NewStore(filepath.Join(t.TempDir(), "old-agent.json"))
	if _, err := oldStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "mac-studio", Fingerprint: localFP}); err != nil {
		t.Fatalf("old AddPeer: %v", err)
	}
	oldAddr, oldFP := startCLITestAgent(t, &authpeer.Server{
		Store:       oldStore,
		Hostname:    "old-peer",
		DisableAuth: true,
	})

	// Peer 4: offline-peer (guaranteed closed loopback port).
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	offlineAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	offlineCert, offlineKey, err := authpeer.GenerateIdentity("offline-peer")
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	_, offlineFP, err := authpeer.ParseIdentity(offlineCert, offlineKey)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}

	// Register all 4 peers on mac-studio.
	for _, p := range []authpeer.TrustedPeer{
		{Name: "macbook-pro", Address: mbpAddr, Fingerprint: mbpFP},
		{Name: "desktop", Address: desktopAddr, Fingerprint: desktopFP},
		{Name: "old-peer", Address: oldAddr, Fingerprint: oldFP},
		{Name: "offline-peer", Address: offlineAddr, Fingerprint: offlineFP},
	} {
		if _, err := localStore.AddPeer(ctx, p); err != nil {
			t.Fatalf("localStore.AddPeer(%s): %v", p.Name, err)
		}
	}

	type resolveJSON struct {
		QueryPorts []int                    `json:"query_ports"`
		Peers      []resolvedPeerStatus     `json:"peers"`
		Mappings   []portmirror.PortMapping `json:"mappings"`
		Rules      []portmirror.RuleMapping `json:"rules"`
	}

	// 1. Resolve port 5173 across all peers (-o json): appears as 5173 on desktop and 15173 on macbook-pro.
	stdout, stderr, status := runCLIWithHome(t, "-o", "json", "ports", "resolve", "5173")
	if status != 0 {
		t.Fatalf("ports resolve 5173 -o json failed: status=%d stderr=%s", status, stderr)
	}
	var resp resolveJSON
	if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatalf("unmarshal resolve JSON: %v\nstdout=%s", err, stdout)
	}
	if len(resp.QueryPorts) != 1 || resp.QueryPorts[0] != 5173 {
		t.Fatalf("query_ports = %v, want [5173]", resp.QueryPorts)
	}
	if len(resp.Peers) != 4 {
		t.Fatalf("peers len = %d, want 4: %+v", len(resp.Peers), resp.Peers)
	}
	peerByName := make(map[string]resolvedPeerStatus, len(resp.Peers))
	for _, p := range resp.Peers {
		peerByName[p.Name] = p
	}
	if !peerByName["macbook-pro"].Connected || peerByName["macbook-pro"].Status != "connected" || peerByName["macbook-pro"].Hostname != "clarks-mbp" {
		t.Fatalf("unexpected macbook-pro status: %+v", peerByName["macbook-pro"])
	}
	if peerByName["old-peer"].Status != "unsupported" {
		t.Fatalf("old-peer status = %q, want unsupported", peerByName["old-peer"].Status)
	}
	if peerByName["offline-peer"].Status != "offline" {
		t.Fatalf("offline-peer status = %q, want offline", peerByName["offline-peer"].Status)
	}
	if len(resp.Mappings) != 2 {
		t.Fatalf("mappings len = %d, want 2: %+v", len(resp.Mappings), resp.Mappings)
	}
	// Sorted by (local_port, peer): desktop then macbook-pro.
	if resp.Mappings[0].Peer != "desktop" || resp.Mappings[0].PeerPort != 5173 || !resp.Mappings[0].Active {
		t.Fatalf("mappings[0] = %+v, want desktop:5173 active", resp.Mappings[0])
	}
	if resp.Mappings[1].Peer != "macbook-pro" || resp.Mappings[1].PeerPort != 15173 || resp.Mappings[1].PeerListen != "localhost:15173" || !resp.Mappings[1].Active {
		t.Fatalf("mappings[1] = %+v, want macbook-pro:15173 active", resp.Mappings[1])
	}

	// 2. Human-readable output for 5173 shows both peers and unavailable peers note.
	stdout, stderr, status = runCLIWithHome(t, "ports", "resolve", "5173")
	if status != 0 {
		t.Fatalf("ports resolve 5173 failed: status=%d stderr=%s", status, stderr)
	}
	for _, want := range []string{"localhost:15173", "macbook-pro", "localhost:5173", "desktop", "mirrored", "Unavailable peers:", "old-peer (unsupported", "offline-peer (offline"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("ports resolve 5173 output missing %q:\n%s", want, stdout)
		}
	}

	// 3. Query inactive range port (5174) and excluded port (5000) filtered to --peer macbook-pro via alias "where".
	stdout, stderr, status = runCLIWithHome(t, "-o", "json", "ports", "where", "localhost:5174", ":5000", "--peer", "macbook-pro")
	if status != 0 {
		t.Fatalf("ports where failed: status=%d stderr=%s", status, stderr)
	}
	resp = resolveJSON{}
	if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatalf("unmarshal where JSON: %v", err)
	}
	if len(resp.Peers) != 1 || resp.Peers[0].Name != "macbook-pro" {
		t.Fatalf("expected single peer macbook-pro, got %+v", resp.Peers)
	}
	if len(resp.Mappings) != 2 {
		t.Fatalf("expected 2 mappings (5000 excluded, 5174 configured), got %+v", resp.Mappings)
	}
	if resp.Mappings[0].LocalPort != 5000 || resp.Mappings[0].Status != "excluded" || resp.Mappings[0].PeerPort != 0 {
		t.Fatalf("mappings[0] = %+v, want 5000 excluded", resp.Mappings[0])
	}
	if resp.Mappings[1].LocalPort != 5174 || resp.Mappings[1].Status != "configured" || resp.Mappings[1].PeerPort != 15174 || resp.Mappings[1].Active {
		t.Fatalf("mappings[1] = %+v, want 5174 -> 15174 configured", resp.Mappings[1])
	}

	// 4. Query unmapped port (8080) returns empty mappings and helpful text message.
	stdout, stderr, status = runCLIWithHome(t, "ports", "resolve", "8080", "--peer", "macbook-pro")
	if status != 0 {
		t.Fatalf("ports resolve 8080 failed: status=%d stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "Port 8080 is not mirrored on macbook-pro.") {
		t.Fatalf("unexpected unmapped output: %s", stdout)
	}

	// 5. No port arguments shows PEER RULES and ACTIVE PEER MIRRORS overview.
	stdout, stderr, status = runCLIWithHome(t, "ports", "resolve", "--peer", "macbook-pro")
	if status != 0 {
		t.Fatalf("ports resolve (all) failed: status=%d stderr=%s", status, stderr)
	}
	for _, want := range []string{"PEER RULES", "5000-5999", "15000-15999", "+10000", "ACTIVE PEER MIRRORS", ":5173", "localhost:15173", ":5432", "localhost:25432"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("ports resolve (all) missing %q:\n%s", want, stdout)
		}
	}

	// 6. Invalid port arg returns usage error (exit 2).
	_, _, status = runCLIWithHome(t, "ports", "resolve", "5000-5999")
	if status != 2 {
		t.Fatalf("ports resolve range status = %d, want 2 (usage)", status)
	}

	// 7. Unknown --peer returns clear error listing paired peers.
	_, stderr, status = runCLIWithHome(t, "ports", "resolve", "5173", "--peer", "no-such-peer")
	if status == 0 || !strings.Contains(stderr, "macbook-pro") || !strings.Contains(stderr, "desktop") {
		t.Fatalf("unknown --peer: status=%d stderr=%s", status, stderr)
	}
}

func TestPortsRemoveUX(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx := context.Background()

	store := authpeer.NewStore(filepath.Join(cfgDir, "agent.json"))
	_, _, _, err := store.EnsureIdentityPEM(ctx, "macbook")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	cert1, key1, err := authpeer.GenerateIdentity("Clarks-Mac-Studio.local")
	if err != nil {
		t.Fatalf("GenerateIdentity(studio): %v", err)
	}
	_, fp1, err := authpeer.ParseIdentity(cert1, key1)
	if err != nil {
		t.Fatalf("ParseIdentity(studio): %v", err)
	}
	if _, err := store.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "Clarks-Mac-Studio.local",
		Address:     "100.101.168.60:41920",
		Fingerprint: fp1,
	}); err != nil {
		t.Fatalf("AddPeer(studio): %v", err)
	}

	offsetRule := portmirror.Rule{Peer: "Clarks-Mac-Studio.local", StartPort: 1025, EndPort: 22900, LocalPort: 31025}
	offsetID := offsetRule.ShortID()

	// Single paired peer: add with --offset works without --from and prints the rule ID.
	stdout, stderr, status := runCLIWithHome(t, "ports", "add", "1025-22900", "--offset", "30000")
	if status != 0 || !strings.Contains(stdout, "31025-52900:1025-22900") || !strings.Contains(stdout, offsetID) || !strings.Contains(stdout, "Clarks-Mac-Studio.local") {
		t.Fatalf("single-peer ports add failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// ports list displays the ID column and short rule ID, and JSON output includes rule.id.
	stdout, stderr, status = runCLIWithHome(t, "ports", "list")
	if status != 0 || !strings.Contains(stdout, "ID") || !strings.Contains(stdout, offsetID) || !strings.Contains(stdout, "31025-52900:1025-22900") {
		t.Fatalf("ports list missing rule ID: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "-o", "json", "ports", "list")
	if status != 0 {
		t.Fatalf("ports list -o json failed: status=%d stderr=%q", status, stderr)
	}
	var listResp struct {
		Rules []portmirror.Rule `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &listResp); err != nil {
		t.Fatalf("unmarshal ports list JSON: %v", err)
	}
	if len(listResp.Rules) != 1 || listResp.Rules[0].ID != offsetID {
		t.Fatalf("list JSON rule ID = %+v, want %q", listResp.Rules, offsetID)
	}

	// Removing by short rule ID works without --from and names the removed rule + ID.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", offsetID)
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local: "+offsetID+" (31025-52900:1025-22900)") {
		t.Fatalf("remove by rule ID failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Re-add, then removing by unique ID prefix works without --from.
	_, stderr, status = runCLIWithHome(t, "ports", "add", "1025-22900", "--offset", "30000")
	if status != 0 {
		t.Fatalf("re-add failed: status=%d stderr=%q", status, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", offsetID[:8])
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local: "+offsetID+" (31025-52900:1025-22900)") {
		t.Fatalf("remove by rule ID prefix failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Re-add, then removing by remote range or local range also works when unambiguous.
	_, stderr, status = runCLIWithHome(t, "ports", "add", "1025-22900", "--offset", "30000")
	if status != 0 {
		t.Fatalf("re-add 2 failed: status=%d stderr=%q", status, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "1025-22900")
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local: "+offsetID+" (31025-52900:1025-22900)") {
		t.Fatalf("remove by remote range failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	_, stderr, status = runCLIWithHome(t, "ports", "add", "1025-22900", "--offset", "30000")
	if status != 0 {
		t.Fatalf("re-add 3 failed: status=%d stderr=%q", status, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "31025-52900")
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local: "+offsetID+" (31025-52900:1025-22900)") {
		t.Fatalf("remove by local range failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Removing when no rules exist reports clearly without prompting or failing.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", offsetID)
	if status != 0 || !strings.Contains(stdout, "No port mirror rules configured.") {
		t.Fatalf("remove with no rules: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Re-add range and verify no-match message lists configured rules with IDs and exclude tip
	// (including translating an offset local port back to its remote port).
	_, stderr, status = runCLIWithHome(t, "ports", "add", "1025-22900", "--offset", "30000")
	if status != 0 {
		t.Fatalf("re-add 4 failed: status=%d stderr=%q", status, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "rule_deadbe")
	if status != 0 || !strings.Contains(stdout, "Configured rules:") || !strings.Contains(stdout, offsetID) || !strings.Contains(stdout, "31025-52900:1025-22900") {
		t.Fatalf("no-match unknown rule ID: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "5373")
	if status != 0 || !strings.Contains(stdout, "Configured rules:") || !strings.Contains(stdout, offsetID) || !strings.Contains(stdout, "31025-52900:1025-22900") || !strings.Contains(stdout, "tunneler ports exclude 5373") {
		t.Fatalf("no-match remote port inside range: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "35373")
	if status != 0 || !strings.Contains(stdout, "Configured rules:") || !strings.Contains(stdout, offsetID) || !strings.Contains(stdout, "31025-52900:1025-22900") || !strings.Contains(stdout, "tunneler ports exclude 5373") {
		t.Fatalf("no-match local port inside offset range: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Pair a second peer with no rules yet; remove still works cleanly without --from.
	cert2, key2, err := authpeer.GenerateIdentity("linux-dev")
	if err != nil {
		t.Fatalf("GenerateIdentity(linux): %v", err)
	}
	_, fp2, err := authpeer.ParseIdentity(cert2, key2)
	if err != nil {
		t.Fatalf("ParseIdentity(linux): %v", err)
	}
	if _, err := store.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "linux-dev",
		Address:     "100.101.168.61:41920",
		Fingerprint: fp2,
	}); err != nil {
		t.Fatalf("AddPeer(linux): %v", err)
	}

	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "1025-22900")
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local") {
		t.Fatalf("remove with 2 paired peers but 1 peer with rules: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Both peers have rules: unique port or rule ID works without --from; ambiguous ports list matching rule IDs.
	if _, stderr, status := runCLIWithHome(t, "ports", "add", "15432:5432", "25432:5432", "9222", "--from", "Clarks-Mac-Studio.local"); status != 0 {
		t.Fatalf("add studio rules: status=%d stderr=%q", status, stderr)
	}
	if _, stderr, status := runCLIWithHome(t, "ports", "add", "9222", "8080", "--from", "linux-dev"); status != 0 {
		t.Fatalf("add linux rules: status=%d stderr=%q", status, stderr)
	}

	studio9222 := portmirror.Rule{Peer: "Clarks-Mac-Studio.local", StartPort: 9222, EndPort: 9222}
	linux9222 := portmirror.Rule{Peer: "linux-dev", StartPort: 9222, EndPort: 9222}
	linux8080 := portmirror.Rule{Peer: "linux-dev", StartPort: 8080, EndPort: 8080}
	remap15432 := portmirror.Rule{Peer: "Clarks-Mac-Studio.local", StartPort: 5432, EndPort: 5432, LocalPort: 15432}
	remap25432 := portmirror.Rule{Peer: "Clarks-Mac-Studio.local", StartPort: 5432, EndPort: 5432, LocalPort: 25432}

	// Only linux-dev has 8080 -> auto-selects linux-dev without --from.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "8080")
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for linux-dev: "+linux8080.ShortID()+" (8080)") {
		t.Fatalf("remove unique matching peer failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Both peers have 9222 -> non-interactive reports both rule IDs and suggests rule ID or --from.
	_, stderr, status = runCLIWithHome(t, "ports", "remove", "9222")
	if status != 2 || !strings.Contains(stderr, studio9222.ShortID()) || !strings.Contains(stderr, linux9222.ShortID()) || !strings.Contains(stderr, "--from <peer>") {
		t.Fatalf("ambiguous cross-peer remove: status=%d stderr=%q", status, stderr)
	}

	// Removing linux-dev's 9222 by its short rule ID works without --from, leaving studio's 9222 intact.
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", linux9222.ShortID())
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for linux-dev: "+linux9222.ShortID()+" (9222)") {
		t.Fatalf("remove cross-peer rule by ID failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Ambiguous remapped rules on the same peer (15432:5432 and 25432:5432) list both rule IDs on "5432",
	// succeed unambiguously by local port or ID, then succeed on "5432" once only one remains.
	_, stderr, status = runCLIWithHome(t, "ports", "remove", "5432")
	if status != 2 || !strings.Contains(stderr, remap15432.ShortID()) || !strings.Contains(stderr, remap25432.ShortID()) || !strings.Contains(stderr, "15432:5432") || !strings.Contains(stderr, "25432:5432") {
		t.Fatalf("ambiguous remapped remove: status=%d stderr=%q", status, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "15432")
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local: "+remap15432.ShortID()+" (15432:5432)") {
		t.Fatalf("remove by local port 15432 failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "ports", "remove", "5432")
	if status != 0 || !strings.Contains(stdout, "Removed 1 port rule for Clarks-Mac-Studio.local: "+remap25432.ShortID()+" (25432:5432)") {
		t.Fatalf("remove remaining 25432:5432 by remote port 5432 failed: status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}

	// Re-add a rule on linux-dev so both peers have rules -> --all without --from requires --from.
	if _, stderr, status := runCLIWithHome(t, "ports", "add", "9222", "--from", "linux-dev"); status != 0 {
		t.Fatalf("re-add linux 9222: status=%d stderr=%q", status, stderr)
	}
	_, stderr, status = runCLIWithHome(t, "ports", "remove", "--all")
	if status != 2 || !strings.Contains(stderr, "--from <peer> is required") {
		t.Fatalf("remove --all with 2 peers having rules: status=%d stderr=%q", status, stderr)
	}

	// Invalid port spec fails fast even when --from is omitted.
	_, stderr, status = runCLIWithHome(t, "ports", "add", "not-a-port")
	if status != 2 || !strings.Contains(stderr, "invalid port") {
		t.Fatalf("invalid port spec should fail before peer check: status=%d stderr=%q", status, stderr)
	}
}

func TestPromptRuleSelectionAndCancellation(t *testing.T) {
	rules := []portmirror.Rule{
		{Peer: "mac-studio", StartPort: 1025, EndPort: 22900, LocalPort: 31025},
		{Peer: "mac-studio", StartPort: 5432, EndPort: 5432, LocalPort: 15432},
		{Peer: "linux-dev", StartPort: 9222, EndPort: 9222},
	}

	// Select multiple rules by comma-separated indices; prompt displays rule IDs.
	var buf bytes.Buffer
	got, err := promptRuleSelection(context.Background(), "Select port rule(s) to remove:", rules, true, strings.NewReader("1, 3\n"), &buf)
	if err != nil || len(got) != 2 || got[0].Key() != rules[0].Key() || got[1].Key() != rules[2].Key() {
		t.Fatalf("promptRuleSelection(1, 3) = (%+v, %v)", got, err)
	}
	if !strings.Contains(buf.String(), rules[0].ShortID()) || !strings.Contains(buf.String(), "31025-52900:1025-22900") || !strings.Contains(buf.String(), "linux-dev") {
		t.Fatalf("unexpected prompt output:\n%s", buf.String())
	}

	// Select by rule ID and unique rule ID prefix.
	got, err = promptRuleSelection(context.Background(), "Pick:", rules, true, strings.NewReader(rules[0].ShortID()+", "+rules[2].ShortID()[:8]+"\n"), io.Discard)
	if err != nil || len(got) != 2 || got[0].Key() != rules[0].Key() || got[1].Key() != rules[2].Key() {
		t.Fatalf("promptRuleSelection(rule IDs) = (%+v, %v)", got, err)
	}

	// Select by display spec (including numeric single port).
	got, err = promptRuleSelection(context.Background(), "Pick:", rules, false, strings.NewReader("15432:5432 9222\n"), io.Discard)
	if err != nil || len(got) != 2 || got[0].Key() != rules[1].Key() || got[1].Key() != rules[2].Key() {
		t.Fatalf("promptRuleSelection(display specs) = (%+v, %v)", got, err)
	}

	// Select "all".
	got, err = promptRuleSelection(context.Background(), "Pick:", rules, false, strings.NewReader("all\n"), io.Discard)
	if err != nil || len(got) != 3 {
		t.Fatalf("promptRuleSelection(all) = (%+v, %v)", got, err)
	}

	// Empty Enter or "n" cancels cleanly with nil selection and nil error.
	for _, input := range []string{"\n", "n\n", ""} {
		got, err = promptRuleSelection(context.Background(), "Pick:", rules[:1], false, strings.NewReader(input), io.Discard)
		if err != nil || len(got) != 0 {
			t.Fatalf("promptRuleSelection(%q) = (%+v, %v), want nil, nil", input, got, err)
		}
	}

	// Out-of-range selection returns error.
	if _, err := promptRuleSelection(context.Background(), "Pick:", rules, false, strings.NewReader("9\n"), io.Discard); err == nil {
		t.Fatal("expected error for out-of-range rule selection")
	}

	// Cancelled context unblocks promptPeerChoiceCtx and promptRuleSelection immediately without selecting a default.
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := promptPeerChoiceCtx(ctx, []peerChoice{{name: "mac-studio"}}, pr, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("promptPeerChoiceCtx(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := promptRuleSelection(ctx, "Pick:", rules[:1], false, pr, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("promptRuleSelection(canceled) err = %v, want context.Canceled", err)
	}

	// Empty EOF (Ctrl+D) on single peer must NOT silently accept choice 1.
	if _, err := promptPeerChoiceCtx(context.Background(), []peerChoice{{name: "mac-studio"}}, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("expected error on EOF in promptPeerChoiceCtx")
	}
}
