package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/httpsroute"
	"github.com/mtsaas/tunneler/internal/localdns"
)

func TestRouteHelpDocumentsPIDAutoExpiry(t *testing.T) {
	setupTestConfigHome(t)

	for _, args := range [][]string{
		{"route", "--help"},
		{"route", "add", "--help"},
	} {
		stdout, stderr, status := runCLIWithHome(t, args...)
		if status != 0 {
			t.Fatalf("%v failed (status=%d): stderr=%s", args, status, stderr)
		}
		if !strings.Contains(stdout, "--pid") {
			t.Errorf("%v help missing --pid documentation:\n%s", args, stdout)
		}
		if !strings.Contains(strings.ToLower(stdout), "exit") {
			t.Errorf("%v help missing auto-removal on process exit explanation:\n%s", args, stdout)
		}
	}
}

func TestRouteCLILocalAndRemotePeerLifecycle(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Local add with bare port, full HTTPS URL, and --pid.
	stdout, stderr, status := runCLIWithHome(t, "route", "add", "slot2", "5373", "-o", "json")
	if status != 0 {
		t.Fatalf("route add slot2 failed (status=%d): stderr=%s", status, stderr)
	}
	var addOut struct {
		Event  string `json:"event"`
		Name   string `json:"name"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal([]byte(stdout), &addOut); err != nil {
		t.Fatalf("unmarshal route add JSON: %v (out=%q)", err, stdout)
	}
	if addOut.Event != "route_added" || addOut.Name != "slot2" || addOut.Target != "http://127.0.0.1:5373" {
		t.Fatalf("unexpected route add payload: %+v", addOut)
	}

	stdout, stderr, status = runCLIWithHome(t, "route", "add", "dashboard", "https://127.0.0.1:17200")
	if status != 0 {
		t.Fatalf("route add dashboard failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "https://127.0.0.1:17200") {
		t.Fatalf("expected https target in output: %s", stdout)
	}

	myPID := strconv.Itoa(os.Getpid())
	stdout, stderr, status = runCLIWithHome(t, "route", "add", "ephemeral", "8080", "--pid", myPID)
	if status != 0 {
		t.Fatalf("route add --pid failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "auto-removes when pid "+myPID+" exits") {
		t.Fatalf("expected PID expiry note in output: %s", stdout)
	}

	// 2. Reject invalid flag combinations and invalid targets.
	_, stderr, status = runCLIWithHome(t, "route", "add", "bad", "8080", "--pid", myPID, "--on", "mac-studio")
	if status != 2 || !strings.Contains(stderr, "--pid cannot be combined with --on") {
		t.Fatalf("expected usage error for --pid + --on: status=%d stderr=%s", status, stderr)
	}
	_, _, status = runCLIWithHome(t, "route", "add", "bad", "8080", "--pid", "-1")
	if status != 2 {
		t.Fatalf("expected usage error for negative --pid, got %d", status)
	}
	_, _, status = runCLIWithHome(t, "route", "add", "bad", "ftp://127.0.0.1:21")
	if status != 2 {
		t.Fatalf("expected usage error for ftp target, got %d", status)
	}

	// 3. List local routes.
	stdout, stderr, status = runCLIWithHome(t, "route", "list", "-o", "json")
	if status != 0 {
		t.Fatalf("route list failed (status=%d): stderr=%s", status, stderr)
	}
	var listOut struct {
		Local struct {
			Routes []map[string]any `json:"routes"`
		} `json:"local"`
	}
	if err := json.Unmarshal([]byte(stdout), &listOut); err != nil {
		t.Fatalf("unmarshal route list: %v (out=%q)", err, stdout)
	}
	if len(listOut.Local.Routes) != 3 {
		t.Fatalf("expected 3 local routes, got %d: %+v", len(listOut.Local.Routes), listOut.Local.Routes)
	}

	// 4. Remove one route, then remove --all.
	_, stderr, status = runCLIWithHome(t, "route", "remove", "slot2")
	if status != 0 {
		t.Fatalf("route remove slot2 failed (status=%d): stderr=%s", status, stderr)
	}
	_, stderr, status = runCLIWithHome(t, "route", "remove", "--all")
	if status != 0 {
		t.Fatalf("route remove --all failed (status=%d): stderr=%s", status, stderr)
	}

	// 5. Status & setup/uninstall --print (no host mutations).
	stdout, stderr, status = runCLIWithHome(t, "route", "status", "-o", "json")
	if status != 0 {
		t.Fatalf("route status failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "ca_bundle_path") {
		t.Fatalf("expected ca_bundle_path in route status JSON: %s", stdout)
	}

	stdout, stderr, status = runCLIWithHome(t, "route", "setup", "--print", "-o", "json")
	if status != 0 {
		t.Fatalf("route setup --print failed (status=%d): stderr=%s", status, stderr)
	}
	var routePlan map[string]any
	if err := json.Unmarshal([]byte(stdout), &routePlan); err != nil {
		t.Fatalf("unmarshal route setup --print: %v (out=%q)", err, stdout)
	}
	if routePlan["event"] != "route_setup_plan" {
		t.Fatalf("unexpected route setup --print payload: %+v", routePlan)
	}

	stdout, stderr, status = runCLIWithHome(t, "route", "uninstall", "--print")
	if status != 0 {
		t.Fatalf("route uninstall --print failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "tunneler") {
		t.Fatalf("unexpected route uninstall --print output: %s", stdout)
	}

	// Verify "dns setup --print" includes HTTPS plan by default and omits it with --no-https.
	dnsWithHTTPS, stderr, status := runCLIWithHome(t, "dns", "setup", "--print", "-o", "json")
	if status != 0 {
		t.Fatalf("dns setup --print failed (status=%d): stderr=%s", status, stderr)
	}
	var dnsPlanWith map[string]any
	if err := json.Unmarshal([]byte(dnsWithHTTPS), &dnsPlanWith); err != nil {
		t.Fatalf("unmarshal dns setup --print: %v", err)
	}
	if _, ok := dnsPlanWith["https"]; !ok {
		t.Fatalf("expected https section in dns setup --print JSON: %+v", dnsPlanWith)
	}
	dnsNoHTTPS, stderr, status := runCLIWithHome(t, "dns", "setup", "--print", "--no-https", "-o", "json")
	if status != 0 {
		t.Fatalf("dns setup --print --no-https failed (status=%d): stderr=%s", status, stderr)
	}
	var dnsPlanWithout map[string]any
	if err := json.Unmarshal([]byte(dnsNoHTTPS), &dnsPlanWithout); err != nil {
		t.Fatalf("unmarshal dns setup --print --no-https: %v", err)
	}
	if _, ok := dnsPlanWithout["https"]; ok {
		t.Fatalf("expected no https section with --no-https: %+v", dnsPlanWithout)
	}

	// 6. End-to-end --on <peer> remote management and cross-peer route discovery!
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "remote-ok")
	}))
	defer backend.Close()
	_, backendPort, err := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
	if err != nil {
		t.Fatalf("parse backend port: %v", err)
	}

	// Spin up an in-process remote peer ("mac-studio") with httpsroute.Manager + PeerServer.
	peerDir := t.TempDir()
	peerAuth := authpeer.NewStore(filepath.Join(peerDir, "agent.json"))
	_, _, peerFP, err := peerAuth.EnsureIdentityPEM(ctx, "mac-studio")
	if err != nil {
		t.Fatalf("peer EnsureIdentityPEM: %v", err)
	}

	localAuth := authpeer.NewStore(filepath.Join(cfgDir, "agent.json"))
	_, _, localFP, err := localAuth.EnsureIdentityPEM(ctx, "macbook")
	if err != nil {
		t.Fatalf("local EnsureIdentityPEM: %v", err)
	}
	if _, err := peerAuth.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "macbook",
		Fingerprint: localFP,
	}); err != nil {
		t.Fatalf("peer AddPeer: %v", err)
	}

	httpsProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve peer https port: %v", err)
	}
	peerHTTPSAddr := httpsProbe.Addr().String()
	_ = httpsProbe.Close()

	peerRoutesPath := filepath.Join(peerDir, "routes.json")
	if err := os.WriteFile(peerRoutesPath, []byte(fmt.Sprintf(`{"version":1,"listen":%q}`, peerHTTPSAddr)), 0o600); err != nil {
		t.Fatalf("seed peer routes.json: %v", err)
	}
	peerRouteStore := httpsroute.NewConfigStore(peerRoutesPath)
	peerDNSStore := localdns.NewConfigStore(filepath.Join(peerDir, "dns.json"))

	mgr := &httpsroute.Manager{
		ConfigStore:        peerRouteStore,
		DNSStore:           peerDNSStore,
		AuthStore:          peerAuth,
		TLSDir:             filepath.Join(peerDir, "tls"),
		StatePath:          filepath.Join(peerDir, "routes-state.json"),
		SelfHostname:       "mac-studio",
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		TailscaleStatus:    func(context.Context) *authpeer.TailscaleNetworkStatus { return nil },
		DiscoverIPs:        func() []netip.Addr { return nil },
		InspectFwd:         func(context.Context) (bool, bool, string) { return false, false, "" },
		ConfigPollInterval: 50 * time.Millisecond,
		PIDPruneInterval:   50 * time.Millisecond,
		ProbeInterval:      100 * time.Millisecond,
	}
	mgrDone := make(chan struct{})
	go func() {
		defer close(mgrDone)
		_ = mgr.Run(ctx)
	}()
	defer func() {
		cancel()
		<-mgrDone
	}()
	select {
	case <-mgr.Ready():
	case <-time.After(3 * time.Second):
		t.Fatalf("peer manager not ready")
	}

	authSrv := &authpeer.Server{
		Store:       peerAuth,
		Hostname:    "mac-studio",
		DisableAuth: true,
		RoutesHandler: &httpsroute.PeerServer{
			Manager:     mgr,
			ConfigStore: peerRouteStore,
			DNSStore:    peerDNSStore,
			Hostname:    "mac-studio",
		},
	}
	authTLS, _, err := authSrv.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("authSrv.TLSConfig: %v", err)
	}
	authLn, err := tls.Listen("tcp", "127.0.0.1:0", authTLS)
	if err != nil {
		t.Fatalf("listen peer auth: %v", err)
	}
	defer authLn.Close()
	authHTTP := &http.Server{Handler: authSrv.Handler()}
	go func() {
		_ = authHTTP.Serve(authLn)
	}()
	defer authHTTP.Close()

	// Register mac-studio as a paired peer in the local CLI's agent.json.
	if _, err := localAuth.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "mac-studio",
		Hostname:    "mac-studio",
		Address:     authLn.Addr().String(),
		Fingerprint: peerFP,
	}); err != nil {
		t.Fatalf("local AddPeer: %v", err)
	}

	// Add route remotely with bare port shorthand via --on mac-studio!
	stdout, stderr, status = runCLIWithHome(t, "route", "add", "remote-app", backendPort, "--on", "mac-studio", "-o", "json")
	if status != 0 {
		t.Fatalf("route add --on mac-studio failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "remote-app.mac-studio.tunneler") {
		t.Fatalf("expected remote-app.mac-studio.tunneler in --on add output: %s", stdout)
	}

	// "tunneler route list" (without --on) discovers mac-studio's route over mTLS!
	stdout, stderr, status = runCLIWithHome(t, "route", "list")
	if status != 0 {
		t.Fatalf("route list with peer failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "remote-app.mac-studio.tunneler") || !strings.Contains(stdout, "mac-studio") {
		t.Fatalf("expected discovered remote route in route list output:\n%s", stdout)
	}

	// Remove route remotely via --on mac-studio!
	stdout, stderr, status = runCLIWithHome(t, "route", "remove", "remote-app", "--on", "mac-studio")
	if status != 0 {
		t.Fatalf("route remove --on mac-studio failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "remote-app") {
		t.Fatalf("expected remote-app in remove output: %s", stdout)
	}

	// Re-add and verify removing WITHOUT --on works by short name, full https:// URL, and // URL.
	for _, removeArg := range []string{
		"remote-app",
		"https://remote-app.mac-studio.tunneler",
		"//remote-app.mac-studio.tunneler",
	} {
		_, stderr, status = runCLIWithHome(t, "route", "add", "remote-app", backendPort, "--on", "mac-studio")
		if status != 0 {
			t.Fatalf("re-add remote-app failed (status=%d): stderr=%s", status, stderr)
		}
		stdout, stderr, status = runCLIWithHome(t, "route", "remove", removeArg)
		if status != 0 {
			t.Fatalf("route remove %q without --on failed (status=%d): stderr=%s", removeArg, status, stderr)
		}
		if !strings.Contains(stdout, "on mac-studio") || !strings.Contains(stdout, "remote-app") {
			t.Fatalf("unexpected auto-remote remove output for %q: %s", removeArg, stdout)
		}
	}

	// Empty local route list in JSON mode must emit [] rather than null.
	stdout, stderr, status = runCLIWithHome(t, "route", "list", "--local", "-o", "json")
	if status != 0 {
		t.Fatalf("route list --local -o json failed (status=%d): stderr=%s", status, stderr)
	}
	if strings.Contains(stdout, `"routes": null`) {
		t.Fatalf("expected non-null empty routes array in JSON output:\n%s", stdout)
	}

	// Removing a mix of existing and nonexistent routes reports unmatched keys cleanly.
	_, stderr, status = runCLIWithHome(t, "route", "add", "keep-check", "8090")
	if status != 0 {
		t.Fatalf("route add keep-check failed: %s", stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "route", "remove", "keep-check", "ghost-route")
	if status != 0 {
		t.Fatalf("route remove mixed failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "note: no matching route found for: ghost-route") {
		t.Fatalf("expected unmatched note in output, got:\n%s", stdout)
	}

	// Add an unreachable offline peer and verify short-name auto-delete refuses, while full URL succeeds.
	if _, err := localAuth.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "offline-peer",
		Hostname:    "offline-peer",
		Address:     "127.0.0.1:1",
		Fingerprint: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	}); err != nil {
		t.Fatalf("add offline peer: %v", err)
	}
	_, stderr, status = runCLIWithHome(t, "route", "add", "guard-test", backendPort, "--on", "mac-studio")
	if status != 0 {
		t.Fatalf("add guard-test on mac-studio failed: %s", stderr)
	}
	_, stderr, status = runCLIWithHome(t, "route", "remove", "guard-test")
	if status == 0 || !strings.Contains(stderr, "offline-peer") {
		t.Fatalf("expected short-name auto-delete to fail while offline-peer is unreachable; status=%d stderr=%s", status, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "route", "remove", "https://guard-test.mac-studio.tunneler")
	if status != 0 {
		t.Fatalf("expected full-URL remove to succeed despite offline peer; status=%d stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "guard-test") {
		t.Fatalf("expected guard-test removed, got:\n%s", stdout)
	}
}

func TestClassifyAgentError(t *testing.T) {
	cases := []struct {
		name       string
		err        *authpeer.AgentError
		wantCode   string
		wantStatus int
	}{
		{
			name:       "bad_request",
			err:        &authpeer.AgentError{Status: http.StatusBadRequest, Code: "bad_request", Message: "invalid"},
			wantCode:   "bad_request",
			wantStatus: exitUsage,
		},
		{
			name:       "route_locked",
			err:        &authpeer.AgentError{Status: http.StatusConflict, Code: "route_locked", Message: "owned by pid"},
			wantCode:   "route_locked",
			wantStatus: exitUnavailable,
		},
		{
			name:       "routes_unavailable",
			err:        &authpeer.AgentError{Status: http.StatusServiceUnavailable, Code: "routes_unavailable", Message: "disabled"},
			wantCode:   "routes_unavailable",
			wantStatus: exitUnavailable,
		},
		{
			name:       "forbidden",
			err:        &authpeer.AgentError{Status: http.StatusForbidden, Code: "forbidden", Message: "denied"},
			wantCode:   "forbidden",
			wantStatus: exitDenied,
		},
		{
			name:       "status_fallback_not_found",
			err:        &authpeer.AgentError{Status: http.StatusNotFound, Message: "missing"},
			wantCode:   "peer_error",
			wantStatus: exitDenied,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, status := classify(tc.err)
			if code != tc.wantCode || status != tc.wantStatus {
				t.Fatalf("classify(%+v) = (%q, %d), want (%q, %d)", tc.err, code, status, tc.wantCode, tc.wantStatus)
			}
		})
	}
}
