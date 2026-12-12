package localdns

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

func TestNormalizeDomain(t *testing.T) {
	valid := []struct{ in, want string }{
		{"tunneler", "tunneler"},
		{"  TUNNELER. ", "tunneler"},
		{".dev.internal.", "dev.internal"},
		{"my-tailnet.home", "my-tailnet.home"},
	}
	for _, tc := range valid {
		got, err := NormalizeDomain(tc.in)
		if err != nil {
			t.Errorf("NormalizeDomain(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	invalid := []string{"", ".", "..", "-bad", "bad-", "a..b", "foo_bar", "foo/bar", "*.tunneler"}
	for _, in := range invalid {
		if got, err := NormalizeDomain(in); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want error", in, got)
		}
	}
}

func TestNormalizePeerLabel(t *testing.T) {
	cases := []struct{ in, want string }{
		{"mac-studio", "mac-studio"},
		{"Mac Studio", "mac-studio"},
		{"mac-studio.local", "mac-studio"},
		{"mac-studio.tail1234.ts.net.", "mac-studio"},
		{"Clark's MacBook Pro", "clark-s-macbook-pro"},
		{"100.84.12.9:41920", ""},
		{"100.84.12.9", ""},
		{"[fd7a:115c:a1e0::9]:41920", ""},
	}
	for _, tc := range cases {
		if got := NormalizePeerLabel(tc.in); got != tc.want {
			t.Errorf("NormalizePeerLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizePattern(t *testing.T) {
	valid := []struct {
		raw, domain, want string
	}{
		{"*.vantage.tunneler", "tunneler", "*.vantage.tunneler"},
		{"*.Vantage.Tunneler.", "tunneler", "*.vantage.tunneler"},
		{"*.vantage", "tunneler", "*.vantage.tunneler"},
		{"studio", "tunneler", "studio.tunneler"},
		{"slot2.vantage.tunneler", "tunneler", "slot2.vantage.tunneler"},
		{"*.tunneler", "tunneler", "*.tunneler"},
		{"*.app.dev.internal", "dev.internal", "*.app.dev.internal"},
	}
	for _, tc := range valid {
		got, err := NormalizePattern(tc.raw, tc.domain)
		if err != nil {
			t.Errorf("NormalizePattern(%q, %q) err: %v", tc.raw, tc.domain, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizePattern(%q, %q) = %q, want %q", tc.raw, tc.domain, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"*",
		"*.",
		"tunneler",
		"api.example.com",
		"*.example.com",
		"foo.*.tunneler",
		"a*b.tunneler",
		"-bad.tunneler",
	}
	for _, raw := range invalid {
		if got, err := NormalizePattern(raw, "tunneler"); err == nil {
			t.Errorf("NormalizePattern(%q, \"tunneler\") = %q, want error", raw, got)
		}
	}
}

func TestValidateListenAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:15353", "127.53.0.1:53", "[::1]:15353", "localhost:15353"} {
		if err := ValidateListenAddr(ok, false); err != nil {
			t.Errorf("ValidateListenAddr(%q, false) unexpected err: %v", ok, err)
		}
	}
	if err := ValidateListenAddr("127.0.0.1:0", true); err != nil {
		t.Errorf("ValidateListenAddr(127.0.0.1:0, true) unexpected err: %v", err)
	}
	for _, bad := range []string{"0.0.0.0:15353", "100.84.12.4:15353", "192.168.1.5:53", ":15353", "127.0.0.1:0", "127.0.0.1:99999"} {
		if err := ValidateListenAddr(bad, false); err == nil {
			t.Errorf("ValidateListenAddr(%q, false) succeeded, want error", bad)
		}
	}
}

func TestConfigStoreCRUD(t *testing.T) {
	ctx := t.Context()
	cfgPath := filepath.Join(t.TempDir(), "tunneler", "dns.json")
	store := NewConfigStore(cfgPath)

	// Missing file returns defaults cleanly.
	cfg, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if cfg.EffectiveDomain() != DefaultDomain || cfg.EffectiveListen() != DefaultListenAddr() {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Update settings.
	cfg, err = store.UpdateSettings(ctx, "dev.internal", "127.0.0.1:15354")
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if cfg.Domain != "dev.internal" || cfg.Listen != "127.0.0.1:15354" || cfg.Revision == "" {
		t.Fatalf("unexpected updated config: %+v", cfg)
	}

	// Reset domain to tunneler and add rules.
	_, err = store.UpdateSettings(ctx, "tunneler", "127.0.0.1:15353")
	if err != nil {
		t.Fatalf("UpdateSettings reset: %v", err)
	}
	cfg, err = store.AddRules(ctx,
		Rule{Pattern: "*.vantage", Peer: "mac-studio"},
		Rule{Pattern: "custom.tunneler", IP: "100.84.12.99"},
	)
	if err != nil {
		t.Fatalf("AddRules: %v", err)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(cfg.Rules))
	}

	// Upserting same pattern replaces target rather than duplicating.
	cfg, err = store.AddRules(ctx, Rule{Pattern: "*.vantage.tunneler", Peer: "linux-dev"})
	if err != nil {
		t.Fatalf("AddRules upsert: %v", err)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules after upsert, got %d", len(cfg.Rules))
	}
	foundUpdated := false
	for _, r := range cfg.Rules {
		if r.Pattern == "*.vantage.tunneler" && r.Peer == "linux-dev" {
			foundUpdated = true
		}
	}
	if !foundUpdated {
		t.Fatalf("upsert did not update target: %+v", cfg.Rules)
	}

	// Verify 0600 permissions on Unix.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("permissions = %o, want 0600", info.Mode().Perm())
		}
	}

	// DeletePeerRules removes only matching peer's rules.
	removed, cfg, err := store.DeletePeerRules(ctx, "linux-dev")
	if err != nil {
		t.Fatalf("DeletePeerRules: %v", err)
	}
	if len(removed) != 1 || len(cfg.Rules) != 1 {
		t.Fatalf("unexpected DeletePeerRules result: removed=%d kept=%d", len(removed), len(cfg.Rules))
	}
}

func TestTableLookupPrecedenceAndCollisions(t *testing.T) {
	ctx := t.Context()
	studioV4 := netip.MustParseAddr("100.84.12.9")
	studioV6 := netip.MustParseAddr("fd7a:115c:a1e0::9")
	linuxV4 := netip.MustParseAddr("100.84.12.10")
	selfV4 := netip.MustParseAddr("100.84.12.4")
	overrideV4 := netip.MustParseAddr("100.84.12.99")

	tbl := BuildTable(ctx, BuildInput{
		Domain:       "tunneler",
		SelfHostname: "macbook-pro",
		Tailscale: &authpeer.TailscaleNetworkStatus{
			Self: &authpeer.TailscaleSelfInfo{
				ShortName: "macbook-pro",
				IPs:       []netip.Addr{selfV4},
			},
			Peers: []authpeer.TailscalePeerInfo{
				{
					ShortName: "mac-studio",
					HostName:  "mac-studio",
					DNSName:   "mac-studio.tail1234.ts.net",
					IPs:       []netip.Addr{studioV4, studioV6},
				},
				{
					ShortName: "linux-dev",
					HostName:  "linux-dev",
					DNSName:   "linux-dev.tail1234.ts.net",
					IPs:       []netip.Addr{linuxV4},
				},
			},
		},
		Peers: []authpeer.TrustedPeer{
			{Name: "mac-studio", Address: "100.84.12.9:41920", TailscaleNode: "mac-studio.tail1234.ts.net"},
			{Name: "linux-dev", Address: "linux-dev:41920"},
			// Two peers that normalize to the same label "dup-box".
			{Name: "dup box", Address: "100.84.12.20:41920"},
			{Name: "dup_box", Address: "100.84.12.21:41920"},
		},
		Rules: []Rule{
			{Pattern: "*.vantage.tunneler", Peer: "mac-studio"},
			{Pattern: "*.api.vantage.tunneler", Peer: "linux-dev"},
			{Pattern: "exact.api.vantage.tunneler", IP: overrideV4.String()},
		},
	})

	// 1. Exact rule beats more-specific wildcard.
	m := tbl.Lookup("exact.api.vantage.tunneler.")
	if !m.Found || m.Source != "rule" || len(m.IPs) != 1 || m.IPs[0] != overrideV4 {
		t.Fatalf("exact rule lookup = %+v, want %s", m, overrideV4)
	}

	// 2. More-specific wildcard beats broader wildcard.
	m = tbl.Lookup("slot1.api.vantage.tunneler")
	if !m.Found || m.Source != "rule" || m.Peer != "linux-dev" || len(m.IPs) != 1 || m.IPs[0] != linuxV4 {
		t.Fatalf("specific wildcard lookup = %+v, want linux-dev (%s)", m, linuxV4)
	}

	// 3. Broader wildcard matches arbitrary depth, enriched with both IPv4 & IPv6 from Tailscale.
	m = tbl.Lookup("slot2.vantage.tunneler")
	if !m.Found || m.Source != "rule" || len(m.IPs) != 2 || m.IPs[0] != studioV4 || m.IPs[1] != studioV6 {
		t.Fatalf("broader wildcard lookup = %+v, want %s & %s", m, studioV4, studioV6)
	}

	// 4. Wildcard custom rule does NOT match its bare apex.
	m = tbl.Lookup("vantage.tunneler")
	if !m.InZone || m.Found {
		t.Fatalf("bare apex of wildcard rule = %+v, want InZone=true Found=false", m)
	}

	// 5. Peer zone matches apex, single subdomain, and multi-level subdomain.
	for _, host := range []string{"mac-studio.tunneler", "slot2.mac-studio.tunneler", "api.slot2.mac-studio.tunneler"} {
		m = tbl.Lookup(host)
		if !m.Found || m.Source != "peer" || len(m.IPs) != 2 || m.IPs[0] != studioV4 || m.IPs[1] != studioV6 {
			t.Fatalf("peer lookup(%q) = %+v, want mac-studio v4+v6", host, m)
		}
	}

	// 6. Peer stored by hostname resolves via Tailscale peer map.
	m = tbl.Lookup("app.linux-dev.tunneler")
	if !m.Found || m.Source != "peer" || len(m.IPs) != 1 || m.IPs[0] != linuxV4 {
		t.Fatalf("hostname-addressed peer lookup = %+v, want %s", m, linuxV4)
	}

	// 7. Self zone resolves local machine.
	m = tbl.Lookup("slot1.macbook-pro.tunneler")
	if !m.Found || m.Source != "self" || len(m.IPs) != 1 || m.IPs[0] != selfV4 {
		t.Fatalf("self lookup = %+v, want %s", m, selfV4)
	}

	// 8. Colliding peer labels report Conflict.
	m = tbl.Lookup("slot1.dup-box.tunneler")
	if !m.Found || !m.Conflict {
		t.Fatalf("collision lookup = %+v, want Conflict=true", m)
	}

	// 9. Out-of-zone query returns InZone=false.
	m = tbl.Lookup("example.com")
	if m.InZone || m.Found {
		t.Fatalf("out-of-zone lookup = %+v, want InZone=false", m)
	}
}

func TestServerWireResponsesAndLiveUDP_TCP(t *testing.T) {
	ctx := t.Context()
	studioV4 := netip.MustParseAddr("100.84.12.9")
	dualV4 := netip.MustParseAddr("100.84.12.10")
	dualV6 := netip.MustParseAddr("fd7a:115c:a1e0::10")

	tbl := BuildTable(ctx, BuildInput{
		Domain: "tunneler",
		Peers: []authpeer.TrustedPeer{
			{Name: "mac-studio", Address: studioV4.String() + ":41920"},
			{Name: "dual-stack", Address: dualV4.String() + ":41920"},
			{Name: "dup a", Address: "100.84.12.30:41920"},
			{Name: "dup_a", Address: "100.84.12.31:41920"},
		},
		Tailscale: &authpeer.TailscaleNetworkStatus{
			Peers: []authpeer.TailscalePeerInfo{
				{ShortName: "dual-stack", IPs: []netip.Addr{dualV4, dualV6}},
			},
		},
	})

	srv := NewServer("127.0.0.1:0", tbl, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Close()

	// Helper to build a raw DNS query packet.
	makeQuery := func(name string, qtype dnsmessage.Type, withEDNS bool) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		})
		if withEDNS {
			_ = b.StartAdditionals()
			var optHdr dnsmessage.ResourceHeader
			_ = optHdr.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
			_ = b.OPTResource(optHdr, dnsmessage.OPTResource{})
		}
		pkt, err := b.Finish()
		if err != nil {
			t.Fatalf("build query: %v", err)
		}
		return pkt
	}

	parseResp := func(raw []byte) (dnsmessage.Header, int, int) {
		var p dnsmessage.Parser
		hdr, err := p.Start(raw)
		if err != nil {
			t.Fatalf("parse response: %v", err)
		}
		_ = p.SkipAllQuestions()
		ans, _ := p.AllAnswers()
		auth, _ := p.AllAuthorities()
		return hdr, len(ans), len(auth)
	}

	// Out-of-zone -> REFUSED.
	hdr, ans, _ := parseResp(srv.HandlePacket(makeQuery("google.com.", dnsmessage.TypeA, true), false))
	if hdr.RCode != dnsmessage.RCodeRefused || ans != 0 {
		t.Fatalf("out-of-zone = rcode:%v ans:%d, want REFUSED/0", hdr.RCode, ans)
	}

	// Unknown host under .tunneler -> NXDOMAIN + SOA authority.
	hdr, ans, auth := parseResp(srv.HandlePacket(makeQuery("nope.tunneler.", dnsmessage.TypeA, false), false))
	if hdr.RCode != dnsmessage.RCodeNameError || ans != 0 || auth != 1 {
		t.Fatalf("unknown host = rcode:%v ans:%d auth:%d, want NXDOMAIN/0/1", hdr.RCode, ans, auth)
	}

	// IPv4-only peer queried for AAAA -> NODATA (NOERROR, 0 answers, SOA authority).
	hdr, ans, auth = parseResp(srv.HandlePacket(makeQuery("slot2.mac-studio.tunneler.", dnsmessage.TypeAAAA, true), false))
	if hdr.RCode != dnsmessage.RCodeSuccess || ans != 0 || auth != 1 {
		t.Fatalf("AAAA on v4-only peer = rcode:%v ans:%d auth:%d, want NOERROR/0/1", hdr.RCode, ans, auth)
	}

	// HTTPS (type 65) query on existing peer -> NODATA (NOERROR, 0 answers, SOA authority).
	hdr, ans, auth = parseResp(srv.HandlePacket(makeQuery("slot2.mac-studio.tunneler.", dnsmessage.Type(65), true), false))
	if hdr.RCode != dnsmessage.RCodeSuccess || ans != 0 || auth != 1 {
		t.Fatalf("HTTPS query on peer = rcode:%v ans:%d auth:%d, want NOERROR/0/1", hdr.RCode, ans, auth)
	}

	// Label collision -> SERVFAIL.
	hdr, _, _ = parseResp(srv.HandlePacket(makeQuery("slot1.dup-a.tunneler.", dnsmessage.TypeA, false), false))
	if hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("collision = rcode:%v, want SERVFAIL", hdr.RCode)
	}

	// Live UDP QueryServer for dual-stack peer.
	res, err := QueryServer(ctx, srv.BoundAddr(), "api.dual-stack.tunneler")
	if err != nil {
		t.Fatalf("QueryServer UDP: %v", err)
	}
	if res.RCode != dnsmessage.RCodeSuccess || len(res.IPs) != 2 || res.IPs[0] != dualV4 || res.IPs[1] != dualV6 {
		t.Fatalf("QueryServer UDP = %+v, want v4+v6", res)
	}

	// Live TCP query verification.
	conn, err := net.DialTimeout("tcp", srv.BoundAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial TCP: %v", err)
	}
	defer conn.Close()
	q := makeQuery("slot2.mac-studio.tunneler.", dnsmessage.TypeA, false)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(q)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(q)
	if _, err := conn.Read(lenBuf[:]); err != nil {
		t.Fatalf("read TCP len: %v", err)
	}
	respBuf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := conn.Read(respBuf); err != nil {
		t.Fatalf("read TCP body: %v", err)
	}
	hdr, ans, _ = parseResp(respBuf)
	if hdr.RCode != dnsmessage.RCodeSuccess || ans != 1 {
		t.Fatalf("TCP query = rcode:%v ans:%d, want NOERROR/1", hdr.RCode, ans)
	}
}

func TestManagerHotReloadAndState(t *testing.T) {
	tmp := t.TempDir()
	authStore := authpeer.NewStore(filepath.Join(tmp, "agent.json"))
	cfgStore := NewConfigStore(filepath.Join(tmp, "dns.json"))
	statePath := filepath.Join(tmp, "dns-state.json")

	cert, key, err := authpeer.GenerateIdentity("mac-studio")
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	_, fp, err := authpeer.ParseIdentity(cert, key)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	if _, err := authStore.AddPeer(t.Context(), authpeer.TrustedPeer{
		Name:        "mac-studio",
		Address:     "100.84.12.9:41920",
		Fingerprint: fp,
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	// Configure an ephemeral loopback port in dns.json.
	if err := writeJSONAtomic(cfgStore.Path(), Config{Domain: "tunneler", Listen: "127.0.0.1:0"}, 0o600); err != nil {
		t.Fatalf("write dns.json: %v", err)
	}

	mgr := &Manager{
		ConfigStore:    cfgStore,
		AuthStore:      authStore,
		StatePath:      statePath,
		SelfHostname:   "macbook-pro",
		ReloadInterval: 30 * time.Millisecond,
		TailscaleFunc: func(context.Context) *authpeer.TailscaleNetworkStatus {
			return &authpeer.TailscaleNetworkStatus{
				Self: &authpeer.TailscaleSelfInfo{
					ShortName: "macbook-pro",
					IPs:       []netip.Addr{netip.MustParseAddr("100.84.12.4")},
				},
			}
		},
		FallbackSelfIPs: func() ([]netip.Addr, error) { return nil, nil },
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	select {
	case <-mgr.Ready():
	case <-time.After(3 * time.Second):
		t.Fatal("Manager did not become ready")
	}

	snap := mgr.Snapshot()
	if !snap.Running || snap.Listen == "" {
		t.Fatalf("expected running DNS manager, got %+v", snap)
	}

	// Verify dns-state.json was written and reports alive daemon.
	st, ok, err := ReadRuntimeState(statePath)
	if err != nil || !ok || !st.IsDaemonAlive() || !st.Running {
		t.Fatalf("unexpected runtime state: ok=%v err=%v st=%+v", ok, err, st)
	}

	// Peer wildcard resolves immediately.
	res, err := QueryServer(t.Context(), snap.Listen, "slot2.mac-studio.tunneler")
	if err != nil || len(res.IPs) != 1 || res.IPs[0].String() != "100.84.12.9" {
		t.Fatalf("initial peer query = %+v, err=%v", res, err)
	}

	// Add a custom rule to dns.json and wait for hot-reload.
	if _, err := cfgStore.AddRules(t.Context(), Rule{Pattern: "*.vantage.tunneler", Peer: "mac-studio"}); err != nil {
		t.Fatalf("AddRules: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		res, err = QueryServer(t.Context(), snap.Listen, "slot2.vantage.tunneler")
		if err == nil && res.RCode == dnsmessage.RCodeSuccess && len(res.IPs) == 1 && res.IPs[0].String() == "100.84.12.9" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hot-reloaded custom rule did not resolve: res=%+v err=%v", res, err)
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Revoke peer in agent.json -> peer zone disappears on hot-reload.
	if _, err := authStore.RevokePeer(t.Context(), "mac-studio"); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		res, err = QueryServer(t.Context(), snap.Listen, "slot2.mac-studio.tunneler")
		if err == nil && res.RCode == dnsmessage.RCodeNameError {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("revoked peer still resolved: res=%+v err=%v", res, err)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func TestMacOSResolverRenderAndParse(t *testing.T) {
	content := RenderMacOSResolverContent("127.0.0.1", 15353)
	if !strings.Contains(content, ManagedMarker) || !strings.Contains(content, "nameserver 127.0.0.1") || !strings.Contains(content, "port 15353") || !strings.Contains(content, "timeout 2") {
		t.Fatalf("unexpected macOS resolver content:\n%s", content)
	}
	managed, host, port := ParseMacOSResolverContent(content)
	if !managed || host != "127.0.0.1" || port != 15353 {
		t.Fatalf("ParseMacOSResolverContent = (%v, %q, %d), want (true, 127.0.0.1, 15353)", managed, host, port)
	}

	unit := RenderLinuxSystemdUnit("/usr/bin/resolvectl", "tunneler", "127.0.0.1", 15353)
	if !strings.Contains(unit, ManagedMarker) ||
		!strings.Contains(unit, "PartOf=systemd-resolved.service") ||
		!strings.Contains(unit, "dns lo 127.0.0.1:15353") ||
		!strings.Contains(unit, "domain lo ~tunneler") {
		t.Fatalf("unexpected Linux systemd unit:\n%s", unit)
	}
	uManaged, uDomain := ParseLinuxSystemdUnit(unit)
	if !uManaged || uDomain != "tunneler" {
		t.Fatalf("ParseLinuxSystemdUnit = (%v, %q), want (true, tunneler)", uManaged, uDomain)
	}
	if linuxResolvectlHasToken("Link 1 (lo): ~tunneler2", "~tunneler", true) {
		t.Fatal("linuxResolvectlHasToken should not prefix-match ~tunneler2 for ~tunneler")
	}
	if !linuxResolvectlHasToken("Link 1 (lo): ~TUNNELER", "~tunneler", true) {
		t.Fatal("linuxResolvectlHasToken should match ~tunneler case-insensitively")
	}
	if linuxResolvectlHasToken("Link 1 (lo): 127.0.0.1:15353", "127.0.0.1:1535", false) {
		t.Fatal("linuxResolvectlHasToken should not prefix-match port 1535 against 15353")
	}
}

func TestServerHardening_BADVERS_LongDomain_TCPShutdown(t *testing.T) {
	// Long domain (> 240 bytes) rejected by NormalizeDomain, and syntheticSOA never panics.
	longDomain := strings.Repeat("a.", 121) + "b"
	if _, err := NormalizeDomain(longDomain); err == nil {
		t.Fatalf("NormalizeDomain(%d bytes) succeeded, want error", len(longDomain))
	}
	soa := syntheticSOA(strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60))
	if soa.Header.Type != dnsmessage.TypeSOA {
		t.Fatalf("syntheticSOA returned unexpected type %v", soa.Header.Type)
	}

	tbl := BuildTable(t.Context(), BuildInput{
		Domain: "tunneler",
		Peers:  []authpeer.TrustedPeer{{Name: "mac-studio", Address: "100.84.12.9:41920"}},
	})
	srv := NewServer("127.0.0.1:0", tbl, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}

	// EDNS version 1 must return BADVERS (extended RCode 16: header rcode 0, OPT ext-rcode 1).
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4321, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("mac-studio.tunneler."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	_ = b.StartAdditionals()
	optHdr := dnsmessage.ResourceHeader{
		Name:  dnsmessage.MustNewName("."),
		Type:  dnsmessage.TypeOPT,
		Class: dnsmessage.Class(1232),
		TTL:   1 << 16, // EDNS version 1
	}
	_ = b.OPTResource(optHdr, dnsmessage.OPTResource{})
	req, err := b.Finish()
	if err != nil {
		t.Fatalf("build EDNS1 query: %v", err)
	}
	resp := srv.HandlePacket(req, false)
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		t.Fatalf("parse BADVERS response: %v", err)
	}
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	addHdr, err := p.AdditionalHeader()
	if err != nil || addHdr.Type != dnsmessage.TypeOPT {
		t.Fatalf("BADVERS missing OPT record: hdr=%+v err=%v", addHdr, err)
	}
	fullRCode := dnsmessage.RCode(uint16(hdr.RCode) | uint16(addHdr.TTL>>24)<<4)
	if fullRCode != rcodeBadVers {
		t.Fatalf("EDNS1 response extended RCode = %d, want %d (BADVERS)", fullRCode, rcodeBadVers)
	}

	// Open an idle TCP connection and verify Close() returns promptly without blocking on tcpReadTimeout.
	conn, err := net.DialTimeout("tcp", srv.BoundAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial TCP: %v", err)
	}
	defer conn.Close()
	// Give accept loop a moment to register the connection.
	time.Sleep(30 * time.Millisecond)

	closeStart := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("Server.Close: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > time.Second {
		t.Fatalf("Server.Close took %v with idle TCP client (want < 1s)", elapsed)
	}
}

func TestServerLoopbackHostsOverride(t *testing.T) {
	peerV4 := netip.MustParseAddr("100.101.168.60")
	peerV6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	tbl := BuildTable(t.Context(), BuildInput{
		Domain: "tunneler",
		Peers: []authpeer.TrustedPeer{
			{Name: "clarks-mac-studio", Address: peerV4.String() + ":47391"},
		},
		Tailscale: &authpeer.TailscaleNetworkStatus{
			Peers: []authpeer.TailscalePeerInfo{
				{ShortName: "clarks-mac-studio", IPs: []netip.Addr{peerV4, peerV6}},
			},
		},
	})

	srv := NewServer("127.0.0.1:0", tbl, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	srv.SetLoopbackHosts(map[string]struct{}{
		"demo.clarks-mac-studio.tunneler": {},
		"custom.tunneler":                 {},
	})

	// 1. Active route hostname resolves strictly to 127.0.0.1 (no IPv6 leak).
	res, err := QueryServer(t.Context(), srv.BoundAddr(), "demo.clarks-mac-studio.tunneler")
	if err != nil {
		t.Fatalf("QueryServer demo route: %v", err)
	}
	if res.RCode != dnsmessage.RCodeSuccess || len(res.IPs) != 1 || res.IPs[0].String() != "127.0.0.1" {
		t.Fatalf("demo route IPs = %+v, want [127.0.0.1]", res.IPs)
	}

	// 2. Bare peer hostname and non-route subdomains keep resolving to peer's Tailscale IPs.
	for _, host := range []string{"clarks-mac-studio.tunneler", "other.clarks-mac-studio.tunneler"} {
		res, err = QueryServer(t.Context(), srv.BoundAddr(), host)
		if err != nil {
			t.Fatalf("QueryServer %s: %v", host, err)
		}
		if len(res.IPs) != 2 || res.IPs[0] != peerV4 || res.IPs[1] != peerV6 {
			t.Fatalf("%s IPs = %+v, want [%v %v]", host, res.IPs, peerV4, peerV6)
		}
	}

	// 3. Custom in-zone route hostname resolves to 127.0.0.1 even without a separate DNS rule.
	res, err = QueryServer(t.Context(), srv.BoundAddr(), "custom.tunneler")
	if err != nil {
		t.Fatalf("QueryServer custom.tunneler: %v", err)
	}
	if res.RCode != dnsmessage.RCodeSuccess || len(res.IPs) != 1 || res.IPs[0].String() != "127.0.0.1" {
		t.Fatalf("custom.tunneler IPs = %+v, want [127.0.0.1]", res.IPs)
	}

	// 4. Clearing loopback hosts restores peer's Tailscale IPs.
	srv.SetLoopbackHosts(nil)
	res, err = QueryServer(t.Context(), srv.BoundAddr(), "demo.clarks-mac-studio.tunneler")
	if err != nil {
		t.Fatalf("QueryServer after clear: %v", err)
	}
	if len(res.IPs) != 2 || res.IPs[0] != peerV4 || res.IPs[1] != peerV6 {
		t.Fatalf("after clear IPs = %+v, want [%v %v]", res.IPs, peerV4, peerV6)
	}
}

func TestServerLoopbackZonesSubdomainRouting(t *testing.T) {
	peerV4 := netip.MustParseAddr("100.101.168.60")
	peerV6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	tbl := BuildTable(t.Context(), BuildInput{
		Domain: "tunneler",
		Peers: []authpeer.TrustedPeer{
			{Name: "clarks-mac-studio", Address: peerV4.String() + ":47391"},
		},
		Rules: []Rule{
			{ID: "r1", Pattern: "db.clarks-mac-studio.tunneler", Peer: "clarks-mac-studio"},
		},
		Tailscale: &authpeer.TailscaleNetworkStatus{
			Peers: []authpeer.TailscalePeerInfo{
				{ShortName: "clarks-mac-studio", IPs: []netip.Addr{peerV4, peerV6}},
			},
		},
	})

	srv := NewServer("127.0.0.1:0", tbl, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	srv.SetLoopbackZones(map[string]struct{}{
		"clarks-mac-studio.tunneler": {},
	})

	// 1. Strict subdomains of a loopback zone resolve to 127.0.0.1.
	for _, host := range []string{"slot1.clarks-mac-studio.tunneler", "api.slot1.clarks-mac-studio.tunneler"} {
		res, err := QueryServer(t.Context(), srv.BoundAddr(), host)
		if err != nil {
			t.Fatalf("QueryServer %s: %v", host, err)
		}
		if res.RCode != dnsmessage.RCodeSuccess || len(res.IPs) != 1 || res.IPs[0].String() != "127.0.0.1" {
			t.Fatalf("%s IPs = %+v, want [127.0.0.1]", host, res.IPs)
		}
	}

	// 2. Bare zone apex keeps resolving to the peer's real Tailscale IPs (for SSH/TCP).
	res, err := QueryServer(t.Context(), srv.BoundAddr(), "clarks-mac-studio.tunneler")
	if err != nil {
		t.Fatalf("QueryServer apex: %v", err)
	}
	if len(res.IPs) != 2 || res.IPs[0] != peerV4 || res.IPs[1] != peerV6 {
		t.Fatalf("apex IPs = %+v, want [%v %v]", res.IPs, peerV4, peerV6)
	}

	// 3. Explicit custom DNS rule retains precedence over wildcard zone loopback.
	res, err = QueryServer(t.Context(), srv.BoundAddr(), "db.clarks-mac-studio.tunneler")
	if err != nil {
		t.Fatalf("QueryServer custom rule: %v", err)
	}
	if len(res.IPs) != 2 || res.IPs[0] != peerV4 || res.IPs[1] != peerV6 {
		t.Fatalf("custom rule IPs = %+v, want [%v %v]", res.IPs, peerV4, peerV6)
	}

	// 4. Unknown peer remains NXDOMAIN.
	res, err = QueryServer(t.Context(), srv.BoundAddr(), "slot1.unknown-peer.tunneler")
	if err != nil {
		t.Fatalf("QueryServer unknown peer: %v", err)
	}
	if res.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("unknown peer RCode = %v, want NXDOMAIN", res.RCode)
	}

	// 5. Clearing loopback zones restores Tailscale IPs for subdomains.
	srv.SetLoopbackZones(nil)
	res, err = QueryServer(t.Context(), srv.BoundAddr(), "slot1.clarks-mac-studio.tunneler")
	if err != nil {
		t.Fatalf("QueryServer after clear: %v", err)
	}
	if len(res.IPs) != 2 || res.IPs[0] != peerV4 || res.IPs[1] != peerV6 {
		t.Fatalf("after clear IPs = %+v, want [%v %v]", res.IPs, peerV4, peerV6)
	}
}

