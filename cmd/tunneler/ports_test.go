package main

import (
	"bytes"
	"context"
	"encoding/json"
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
