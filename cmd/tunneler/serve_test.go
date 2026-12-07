package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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
		{"serve", "--no-auth", "--no-mcp", "--no-ports"},
		{"auth", "serve", "--no-auth", "--no-mcp", "--no-ports"},
		{"serve", "install", "--no-auth", "--no-mcp", "--no-ports"},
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
