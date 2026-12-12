package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/localdns"
)

func TestDNSCLILifecycleAndResolve(t *testing.T) {
	cfgDir := setupTestConfigHome(t)
	ctx := context.Background()

	// Seed two paired peers in agent.json.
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
		Address:     "100.84.12.9:41920",
		Fingerprint: fp2,
	}); err != nil {
		t.Fatalf("AddPeer(mac-studio): %v", err)
	}
	if _, err := store.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "linux-dev",
		Address:     "100.84.12.10:41920",
		Fingerprint: fp1,
	}); err != nil {
		t.Fatalf("AddPeer(linux-dev): %v", err)
	}

	// 1. "tunneler dns setup --print" prints OS config plan without touching system files.
	stdout, stderr, status := runCLIWithHome(t, "dns", "setup", "--print")
	if status != 0 {
		t.Fatalf("dns setup --print failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "*.tunneler") {
		t.Fatalf("expected *.tunneler in setup --print output: %s", stdout)
	}

	// Also works with -o json.
	stdout, stderr, status = runCLIWithHome(t, "dns", "setup", "--print", "--domain", "dev.internal", "-o", "json")
	if status != 0 {
		t.Fatalf("dns setup --print -o json failed (status=%d): stderr=%s", status, stderr)
	}
	var planPayload map[string]any
	if err := json.Unmarshal([]byte(stdout), &planPayload); err != nil {
		t.Fatalf("unmarshal plan JSON: %v (out=%q)", err, stdout)
	}
	if planPayload["domain"] != "dev.internal" || planPayload["event"] != "dns_setup_plan" {
		t.Fatalf("unexpected plan payload: %+v", planPayload)
	}

	// 2. Non-interactive "dns add" omitting --to/--ip fails with usage error listing peers.
	_, stderr, status = runCLIWithHome(t, "dns", "add", "*.vantage.tunneler")
	if status != 2 {
		t.Fatalf("omitting --to status = %d, want 2; stderr=%s", status, stderr)
	}
	if !strings.Contains(stderr, "--to <peer> is required") || !strings.Contains(stderr, "mac-studio") {
		t.Fatalf("expected --to peer hint in error, got: %s", stderr)
	}

	// Reject combining --to and --ip.
	_, _, status = runCLIWithHome(t, "dns", "add", "*.vantage.tunneler", "--to", "mac-studio", "--ip", "100.84.12.9")
	if status != 2 {
		t.Fatalf("--to + --ip status = %d, want 2", status)
	}

	// Reject unrelated domain pattern.
	_, _, status = runCLIWithHome(t, "dns", "add", "api.example.com", "--to", "mac-studio")
	if status != 2 {
		t.Fatalf("unrelated domain status = %d, want 2", status)
	}

	// 3. Add custom wildcard + shorthand alias to peer, plus explicit IP rule.
	stdout, stderr, status = runCLIWithHome(t, "dns", "add", "*.vantage", "studio.tunneler", "--to", "studio")
	if status != 0 {
		t.Fatalf("dns add failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "*.vantage.tunneler") || !strings.Contains(stdout, "studio.tunneler") || !strings.Contains(stdout, "mac-studio") {
		t.Fatalf("unexpected dns add output: %s", stdout)
	}

	stdout, stderr, status = runCLIWithHome(t, "dns", "add", "custom.tunneler", "--ip", "100.84.12.99", "-o", "json")
	if status != 0 {
		t.Fatalf("dns add --ip failed (status=%d): stderr=%s", status, stderr)
	}
	var addPayload struct {
		Event string          `json:"event"`
		Added []localdns.Rule `json:"added"`
	}
	if err := json.Unmarshal([]byte(stdout), &addPayload); err != nil {
		t.Fatalf("unmarshal add JSON: %v", err)
	}
	if addPayload.Event != "dns_rules_added" || len(addPayload.Added) != 1 || addPayload.Added[0].IP != "100.84.12.99" {
		t.Fatalf("unexpected add payload: %+v", addPayload)
	}
	customRuleID := addPayload.Added[0].ID

	// 4. "tunneler dns list" shows both automatic peer zones and custom rules.
	stdout, stderr, status = runCLIWithHome(t, "dns", "list")
	if status != 0 {
		t.Fatalf("dns list failed (status=%d): stderr=%s", status, stderr)
	}
	for _, want := range []string{"PEER ZONES (automatic)", "*.mac-studio.tunneler", "*.linux-dev.tunneler", "CUSTOM RULES", "*.vantage.tunneler", "custom.tunneler"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dns list missing %q:\n%s", want, stdout)
		}
	}

	// 5. Start a real localdns.Manager on an ephemeral loopback port and verify "dns resolve" and "dns status".
	dnsCfgStore := localdns.NewConfigStore(filepath.Join(cfgDir, "dns.json"))
	dnsStateFile := filepath.Join(cfgDir, "dns-state.json")
	// Set listen to 127.0.0.1:0 via a running test server & update dns.json with bound port.
	mgr := &localdns.Manager{
		ConfigStore:    dnsCfgStore,
		AuthStore:      store,
		StatePath:      dnsStateFile,
		SelfHostname:   "macbook",
		ReloadInterval: 30 * time.Millisecond,
		TailscaleFunc: func(context.Context) *authpeer.TailscaleNetworkStatus {
			return &authpeer.TailscaleNetworkStatus{
				Self: &authpeer.TailscaleSelfInfo{
					ShortName: "macbook",
					IPs:       []netip.Addr{netip.MustParseAddr("100.84.12.4")},
				},
			}
		},
		FallbackSelfIPs: func() ([]netip.Addr, error) { return nil, nil },
	}
	// Use a dedicated ephemeral port so tests never conflict with a real daemon on 15353.
	ephemeralSrv := localdns.NewServer("127.0.0.1:0", localdns.BuildTable(ctx, localdns.BuildInput{Domain: "tunneler"}), nil)
	if err := ephemeralSrv.Start(); err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	ephemeralAddr := ephemeralSrv.BoundAddr()
	_ = ephemeralSrv.Close()
	if _, err := dnsCfgStore.UpdateSettings(ctx, "tunneler", ephemeralAddr); err != nil {
		t.Fatalf("UpdateSettings(ephemeral): %v", err)
	}

	mgrCtx, mgrCancel := context.WithCancel(t.Context())
	mgrDone := make(chan struct{})
	go func() {
		defer close(mgrDone)
		_ = mgr.Run(mgrCtx)
	}()
	defer func() {
		mgrCancel()
		<-mgrDone
	}()
	select {
	case <-mgr.Ready():
	case <-time.After(3 * time.Second):
		t.Fatal("localdns.Manager did not become ready")
	}

	// "tunneler dns resolve slot2.mac-studio.tunneler -o json" queries live responder.
	stdout, stderr, status = runCLIWithHome(t, "dns", "resolve", "slot2.mac-studio.tunneler", "-o", "json")
	if status != 0 {
		t.Fatalf("dns resolve failed (status=%d): stderr=%s", status, stderr)
	}
	var resPayload struct {
		Matched      bool     `json:"matched"`
		MatchSource  string   `json:"match_source"`
		MatchPeer    string   `json:"match_peer"`
		ResponderIPs []string `json:"responder_ips"`
	}
	if err := json.Unmarshal([]byte(stdout), &resPayload); err != nil {
		t.Fatalf("unmarshal resolve JSON: %v (out=%q)", err, stdout)
	}
	if !resPayload.Matched || resPayload.MatchSource != "peer" || resPayload.MatchPeer != "mac-studio" {
		t.Fatalf("unexpected match metadata: %+v", resPayload)
	}
	if len(resPayload.ResponderIPs) != 1 || resPayload.ResponderIPs[0] != "100.84.12.9" {
		t.Fatalf("unexpected responder_ips: %+v", resPayload.ResponderIPs)
	}

	// "tunneler dns status" shows running responder and counts.
	stdout, stderr, status = runCLIWithHome(t, "dns", "status")
	if status != 0 {
		t.Fatalf("dns status failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "running on "+ephemeralAddr) || !strings.Contains(stdout, "Custom rules: 3") {
		t.Fatalf("unexpected dns status output:\n%s", stdout)
	}

	// "tunneler serve status" includes Local DNS summary and JSON field.
	stdout, stderr, status = runCLIWithHome(t, "serve", "status", "--no-probe")
	if status != 0 {
		t.Fatalf("serve status failed (status=%d): stderr=%s", status, stderr)
	}
	if !strings.Contains(stdout, "Local DNS:") || !strings.Contains(stdout, ephemeralAddr) {
		t.Fatalf("serve status missing Local DNS summary:\n%s", stdout)
	}

	// 6. Remove rules by ID, by pattern, and with --all --to.
	stdout, stderr, status = runCLIWithHome(t, "dns", "remove", customRuleID)
	if status != 0 || !strings.Contains(stdout, "Removed 1 DNS rule") {
		t.Fatalf("dns remove by ID failed: status=%d out=%q err=%q", status, stdout, stderr)
	}
	stdout, stderr, status = runCLIWithHome(t, "dns", "remove", "--all", "--to", "mac-studio")
	if status != 0 || !strings.Contains(stdout, "Removed 2 DNS rules for mac-studio") {
		t.Fatalf("dns remove --all failed: status=%d out=%q err=%q", status, stdout, stderr)
	}

	cfgAfter, err := dnsCfgStore.Load(ctx)
	if err != nil {
		t.Fatalf("Load after remove: %v", err)
	}
	if len(cfgAfter.Rules) != 0 {
		t.Fatalf("expected 0 remaining rules, got %+v", cfgAfter.Rules)
	}
}
