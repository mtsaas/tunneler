package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/testutil"
)

func TestServeTopLevelAndAliases(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	// Top-level "tunneler serve pair" works identically to "auth serve pair".
	out, errOut, status := runCLIInEnv(t, "serve", "pair", "--address", "100.64.0.10", "--name", "mac-studio", "-o", "json")
	testutil.Require(t, status == 0, "serve pair failed: status=%d stderr=%q", status, errOut)
	var pairPayload map[string]any
	testutil.NoError(t, json.Unmarshal([]byte(out), &pairPayload))
	testutil.Require(t, pairPayload["pairing_token"] != "", "missing pairing_token: %s", out)

	// Top-level "serve peers", "auth serve peers", and "auth agent peers" all work.
	for _, args := range [][]string{
		{"serve", "peers", "-o", "json"},
		{"auth", "serve", "peers", "-o", "json"},
		{"auth", "agent", "peers", "-o", "json"},
	} {
		out, errOut, status = runCLIInEnv(t, args...)
		testutil.Require(t, status == 0 && out == "[]\n", "args %v -> (%d, %q, %q)", args, status, out, errOut)
	}

	// "serve status -o json" reports service state, paired peer count, and MCP count.
	out, errOut, status = runCLIInEnv(t, "serve", "status", "-o", "json")
	testutil.Require(t, status == 0, "serve status failed: status=%d stderr=%q", status, errOut)
	var stPayload struct {
		Service struct {
			Installed bool   `json:"installed"`
			Platform  string `json:"platform"`
		} `json:"service"`
		PairedPeers int `json:"paired_peers"`
		MCPServers  int `json:"mcp_servers"`
	}
	testutil.NoError(t, json.Unmarshal([]byte(out), &stPayload))
	testutil.Require(t, !stPayload.Service.Installed, "expected installed=false in temp HOME, got %+v", stPayload)
	testutil.Require(t, stPayload.PairedPeers == 0 && stPayload.MCPServers == 0, "unexpected counts: %+v", stPayload)
}

func TestServeFlagValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	cases := [][]string{
		{"serve", "--no-auth", "--no-mcp", "--no-ports", "--no-azure", "--no-dns", "--no-routes"},
		{"auth", "serve", "--no-auth", "--no-mcp", "--no-ports", "--no-azure", "--no-dns", "--no-routes"},
		{"serve", "install", "--no-auth", "--no-mcp", "--no-ports", "--no-azure", "--no-dns", "--no-routes"},
		{"serve", "install", "--listen", "192.168.1.5"},
		{"serve", "logs", "-n", "0"},
	}
	for _, args := range cases {
		cmd := rootCmd()
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		code, status := classify(err)
		if code != "usage" || status != exitUsage {
			t.Errorf("args %v -> (%q, %d, %v), want usage", args, code, status, err)
		}
	}
}

func TestClientLoginViaMCPOnlyServer(t *testing.T) {
	enrolledStore := authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	srv := &authpeer.Server{
		Store:       enrolledStore,
		Hostname:    "mcp-host",
		DisableAuth: true,
		MCPHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	addr, fp := startCLITestAgent(t, srv)

	code, _, codeFP, err := enrolledStore.CreatePairingCode(t.Context(), "mcp-host", "studio", 5*time.Minute)
	testutil.NoError(t, err)
	pairToken, err := authpeer.EncodePairToken(addr, codeFP, code)
	testutil.NoError(t, err)

	cfgPath := filepath.Join(t.TempDir(), "tunneler", "config.json")
	c := authTestClient(t, cfgPath)
	testutil.NoError(t, c.loginVia(t.Context(), pairToken, "", "", func(any, string) {}))

	state, err := readAuthState(cfgPath)
	testutil.NoError(t, err)
	testutil.Require(t, state.Server == "" && state.IDToken == "", "expected empty coordinator/token for MCP-only peer, got %+v", state)
	testutil.Require(t, state.Peer.Address == addr && authpeer.EqualFingerprint(state.Peer.ServerFingerprint, fp), "peer pin not saved")

	// Requesting a coordinator ID token from an MCP-only server fails with errNotLoggedIn + errPeerAuth.
	_, err = c.token(t.Context())
	var pe *peerError
	testutil.Require(t, errors.Is(err, errNotLoggedIn) && errors.Is(err, errPeerAuth) && errors.As(err, &pe) && pe.peerCode == authpeer.CodeAuthDisabled,
		"expected auth_disabled peerError, got %v", err)
}

func TestResolveServiceBinary(t *testing.T) {
	testutil.Require(t, isEphemeralBuildBinary("/var/folders/xx/T/go-build12345/b001/exe/tunneler"), "expected go-build path to be ephemeral")
	testutil.Require(t, !isEphemeralBuildBinary("/Users/alice/go/bin/tunneler"), "expected installed binary not to be ephemeral")

	dir := t.TempDir()
	bin := filepath.Join(dir, "tunneler")
	testutil.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))

	got, err := resolveServiceBinary(bin)
	testutil.NoError(t, err)
	want, _ := filepath.EvalSymlinks(bin)
	testutil.Require(t, got == want, "resolveServiceBinary = %q, want %q", got, want)

	if _, err := resolveServiceBinary(dir); err == nil {
		t.Error("expected error when --binary is a directory")
	}
	if _, err := resolveServiceBinary(filepath.Join(dir, "missing")); err == nil {
		t.Error("expected error when --binary does not exist")
	}
}

func TestServeLogFile(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "logs", "serve.log")
	err := runServe(t.Context(), serveOptions{
		listenAddr: "192.168.1.5:41920",
		logFile:    logPath,
	})
	testutil.Require(t, err != nil, "expected non-Tailscale listen error")

	data, readErr := os.ReadFile(logPath)
	testutil.NoError(t, readErr)
	testutil.Require(t, len(data) > 0, "expected error details written to --log-file")
}

func TestServeStatusAndPeersProbing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	ctx := t.Context()

	// Start a real remote peer daemon on loopback with a known version and all services enabled.
	remoteStore := authpeer.NewStore(filepath.Join(t.TempDir(), "remote-agent.json"))
	remoteSrv := &authpeer.Server{
		Store:        remoteStore,
		Hostname:     "mac-studio",
		Version:      "v9.9.9-test",
		MCPHandler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		PortsHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	}
	remoteAddr, remoteFP := startCLITestAgent(t, remoteSrv)

	// Pick a guaranteed-closed loopback address for an offline peer.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	testutil.NoError(t, err)
	offlineAddr := closedLn.Addr().String()
	testutil.NoError(t, closedLn.Close())

	// Populate local agent store with our identity and both peers.
	localStorePath, err := agentStatePath()
	testutil.NoError(t, err)
	localStore := authpeer.NewStore(localStorePath)
	_, _, localFP, err := localStore.EnsureIdentityPEM(ctx, "macbook-pro")
	testutil.NoError(t, err)

	// Trust our local identity on the remote server so mTLS succeeds.
	_, err = remoteStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "macbook-pro",
		Hostname:    "macbook-pro",
		Fingerprint: localFP,
	})
	testutil.NoError(t, err)

	// Add online and offline peers to the local store.
	_, err = localStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "mac-studio",
		Hostname:    "mac-studio",
		Address:     remoteAddr,
		Fingerprint: remoteFP,
	})
	testutil.NoError(t, err)

	offlineCert, offlineKey, err := authpeer.GenerateIdentity("offline-box")
	testutil.NoError(t, err)
	_, offlineFP, err := authpeer.ParseIdentity(offlineCert, offlineKey)
	testutil.NoError(t, err)
	_, err = localStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "offline-box",
		Hostname:    "offline-box",
		Address:     offlineAddr,
		Fingerprint: offlineFP,
		Version:     "v0.1.0",
	})
	testutil.NoError(t, err)

	// Human-readable "tunneler serve status" shows version, connected count, and PEERS table.
	out, errOut, status := runCLIInEnv(t, "serve", "status")
	testutil.Require(t, status == 0, "serve status failed: status=%d stderr=%q", status, errOut)
	for _, want := range []string{
		"Version:",
		"Paired peers:  2 (1 connected)",
		"PEERS",
		"mac-studio",
		"connected",
		"v9.9.9-test",
		"auth,mcp,ports",
		"offline-box",
		"offline",
		"v0.1.0",
	} {
		testutil.Require(t, strings.Contains(out, want), "serve status missing %q:\n%s", want, out)
	}

	// JSON "tunneler serve status -o json" includes version, connected_peers, and peer details.
	out, errOut, status = runCLIInEnv(t, "serve", "status", "-o", "json")
	testutil.Require(t, status == 0, "serve status json failed: status=%d stderr=%q", status, errOut)
	var stPayload struct {
		Version        string            `json:"version"`
		PairedPeers    int               `json:"paired_peers"`
		ConnectedPeers int               `json:"connected_peers"`
		Peers          []peerStatusEntry `json:"peers"`
	}
	testutil.NoError(t, json.Unmarshal([]byte(out), &stPayload))
	testutil.Require(t, stPayload.Version != "", "expected non-empty local version")
	testutil.Require(t, stPayload.PairedPeers == 2 && stPayload.ConnectedPeers == 1, "unexpected peer counts: %+v", stPayload)
	testutil.Require(t, len(stPayload.Peers) == 2, "expected 2 peers, got %d", len(stPayload.Peers))

	byName := make(map[string]peerStatusEntry, len(stPayload.Peers))
	for _, p := range stPayload.Peers {
		byName[p.Name] = p
	}
	studio := byName["mac-studio"]
	testutil.Require(t, studio.Connected && studio.Status == "connected", "mac-studio status = %+v", studio)
	testutil.Require(t, studio.Version == "v9.9.9-test", "mac-studio version = %q", studio.Version)
	testutil.Require(t, strings.Join(studio.Services, ",") == "auth,mcp,ports", "mac-studio services = %v", studio.Services)

	offline := byName["offline-box"]
	testutil.Require(t, !offline.Connected && offline.Status == "offline", "offline-box status = %+v", offline)
	testutil.Require(t, offline.Version == "v0.1.0", "offline-box cached version = %q", offline.Version)

	// "--no-probe" skips live network checks and reports "paired".
	out, errOut, status = runCLIInEnv(t, "serve", "status", "--no-probe", "-o", "json")
	testutil.Require(t, status == 0, "serve status --no-probe failed: status=%d stderr=%q", status, errOut)
	testutil.NoError(t, json.Unmarshal([]byte(out), &stPayload))
	testutil.Require(t, stPayload.ConnectedPeers == 0, "expected 0 connected with --no-probe, got %d", stPayload.ConnectedPeers)
	for _, p := range stPayload.Peers {
		testutil.Require(t, p.Status == "paired", "expected status=paired with --no-probe, got %+v", p)
	}

	// "tunneler serve peers" shows STATUS, VERSION, and SERVICES columns.
	out, errOut, status = runCLIInEnv(t, "serve", "peers")
	testutil.Require(t, status == 0, "serve peers failed: status=%d stderr=%q", status, errOut)
	for _, want := range []string{"STATUS", "VERSION", "SERVICES", "mac-studio", "connected", "v9.9.9-test", "auth,mcp,ports", "offline-box", "offline"} {
		testutil.Require(t, strings.Contains(out, want), "serve peers missing %q:\n%s", want, out)
	}
}
