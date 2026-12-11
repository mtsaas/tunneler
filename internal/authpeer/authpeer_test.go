package authpeer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func startTestAgent(t *testing.T, srv *Server) (addr, serverFP string) {
	t.Helper()
	tlsCfg, fp, err := srv.TLSConfig(t.Context())
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go httpSrv.Serve(ln)
	t.Cleanup(func() {
		httpSrv.Close()
		ln.Close()
	})
	return ln.Addr().String(), fp
}

func TestNormalizeAddress(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"clark-mbp", "clark-mbp:41920", false},
		{"clark-mbp:9999", "clark-mbp:9999", false},
		{"100.64.0.5", "100.64.0.5:41920", false},
		{"100.64.0.5:41921", "100.64.0.5:41921", false},
		{"[fd7a:115c:a1e0::1]", "[fd7a:115c:a1e0::1]:41920", false},
		{"[fd7a:115c:a1e0::1]:42000", "[fd7a:115c:a1e0::1]:42000", false},
		{"https://clark-mbp", "clark-mbp:41920", false},
		{"https://clark-mbp:41922/", "clark-mbp:41922", false},
		{"http://clark-mbp:41920", "", true},
		{"https://clark-mbp/v1/token", "", true},
		{"", "", true},
		{"clark-mbp:99999", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeAddress(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeAddress(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeAddress(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateListenAddr(t *testing.T) {
	allowed := []string{
		"100.64.0.1:41920",
		"100.127.255.254:41920",
		"[fd7a:115c:a1e0::1]:41920",
		"127.0.0.1:41920",
		"[::1]:41920",
		"localhost:41920",
	}
	for _, addr := range allowed {
		if err := ValidateListenAddr(addr, false); err != nil {
			t.Errorf("ValidateListenAddr(%q, false) unexpected error: %v", addr, err)
		}
	}
	denied := []string{
		":41920",
		"0.0.0.0:41920",
		"[::]:41920",
		"192.168.1.10:41920",
		"10.0.0.5:41920",
	}
	for _, addr := range denied {
		if err := ValidateListenAddr(addr, false); err == nil {
			t.Errorf("ValidateListenAddr(%q, false) succeeded, want error", addr)
		}
		if err := ValidateListenAddr(addr, true); err != nil {
			t.Errorf("ValidateListenAddr(%q, true) unexpected error: %v", addr, err)
		}
	}
	if !IsTailscaleIP(netip.MustParseAddr("100.100.100.100")) {
		t.Fatal("expected 100.100.100.100 to be a Tailscale IP")
	}
	if IsTailscaleIP(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("expected 192.168.1.1 not to be a Tailscale IP")
	}
}

func TestComputeSASBinding(t *testing.T) {
	a := ComputeSAS("sha256:aaa", "sha256:bbb", "nonce1")
	if len(a) != 7 || a[3] != '-' {
		t.Fatalf("unexpected SAS format: %q", a)
	}
	if a != ComputeSAS("SHA256:AAA", "sha256:bbb", "nonce1") {
		t.Fatal("SAS should be case-insensitive for fingerprints")
	}
	if a == ComputeSAS("sha256:ccc", "sha256:bbb", "nonce1") {
		t.Fatal("SAS must change when server fingerprint changes")
	}
	if a == ComputeSAS("sha256:aaa", "sha256:ddd", "nonce1") {
		t.Fatal("SAS must change when client fingerprint changes")
	}
	if a == ComputeSAS("sha256:aaa", "sha256:bbb", "nonce2") {
		t.Fatal("SAS must change when nonce changes")
	}
}

func TestInteractiveSASPairingRefreshAndRevoke(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))
	var currentTok atomic.Value
	currentTok.Store("id-token-v1")
	var serverSAS, clientSAS string

	srv := &Server{
		Store:    store,
		Hostname: "clark-mbp",
		CurrentServer: func(context.Context) (string, error) {
			return "https://tunneler.example.com", nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			return "https://tunneler.example.com", currentTok.Load().(string), time.Now().Add(time.Hour), nil
		},
		Approve: func(_ context.Context, req ApprovalRequest) (bool, error) {
			serverSAS = req.SASCode
			return req.Name == "build-box-01", nil
		},
		WhoIs: func(context.Context, string) (*WhoIsInfo, error) {
			return &WhoIsInfo{NodeName: "build-box-01", LoginName: "clark@example.com"}, nil
		},
	}
	addr, wantServerFP := startTestAgent(t, srv)

	res, err := Pair(t.Context(), PairOptions{
		Address:  addr,
		Name:     "build-box-01",
		Hostname: "build-box-01",
		Username: "clark",
		OnWaiting: func(sas, _ string) {
			clientSAS = sas
		},
	})
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}
	if clientSAS == "" || clientSAS != serverSAS {
		t.Fatalf("SAS mismatch: client=%q server=%q", clientSAS, serverSAS)
	}
	if !EqualFingerprint(res.ServerFingerprint, wantServerFP) {
		t.Fatalf("pinned server fingerprint = %q, want %q", res.ServerFingerprint, wantServerFP)
	}
	if res.Response.IDToken != "id-token-v1" || res.Response.Server != "https://tunneler.example.com" {
		t.Fatalf("unexpected pair response: %+v", res.Response)
	}

	// Token refresh picks up rotated token from enrolled machine.
	currentTok.Store("id-token-v2")
	peerCfg := PeerConfig{
		Address:           addr,
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	}
	tokResp, err := FetchToken(t.Context(), peerCfg, "https://tunneler.example.com")
	if err != nil {
		t.Fatalf("FetchToken: %v", err)
	}
	if tokResp.IDToken != "id-token-v2" {
		t.Fatalf("IDToken = %q, want id-token-v2", tokResp.IDToken)
	}

	// Server mismatch is rejected.
	_, err = FetchToken(t.Context(), peerCfg, "https://other.example.com")
	var agentErr *AgentError
	if !errors.As(err, &agentErr) || agentErr.Code != CodeServerMismatch {
		t.Fatalf("server mismatch err = %v, want CodeServerMismatch", err)
	}

	// Revoking the peer immediately blocks future token requests.
	revoked, err := store.RevokePeer(t.Context(), "build-box-01")
	if err != nil || revoked.Name != "build-box-01" {
		t.Fatalf("RevokePeer = %+v, %v", revoked, err)
	}
	_, err = FetchToken(t.Context(), peerCfg, "https://tunneler.example.com")
	if !errors.As(err, &agentErr) || agentErr.Code != CodePeerRevoked {
		t.Fatalf("post-revoke FetchToken err = %v, want CodePeerRevoked", err)
	}
}

func TestPairingCodeSingleUseAndServerPinning(t *testing.T) {
	now := time.Now().UTC()
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))
	store.now = func() time.Time { return now }

	srv := &Server{
		Store:    store,
		Hostname: "clark-mbp",
		CurrentServer: func(context.Context) (string, error) {
			return "https://tunneler.example.com", nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			return "https://tunneler.example.com", "tok-1", now.Add(time.Hour), nil
		},
		// Non-interactive agent: requires pairing code.
		Approve: nil,
	}
	addr, fp := startTestAgent(t, srv)

	// Without a code, non-interactive agent rejects with CodePairingCodeRequired.
	_, err := Pair(t.Context(), PairOptions{Address: addr, Name: "box1"})
	var agentErr *AgentError
	if !errors.As(err, &agentErr) || agentErr.Code != CodePairingCodeRequired {
		t.Fatalf("unpaired without code err = %v, want CodePairingCodeRequired", err)
	}

	// Create a pairing code and wrap it in a PairToken.
	code, _, codeFP, err := store.CreatePairingCode(t.Context(), "clark-mbp", "gpu-builder", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePairingCode: %v", err)
	}
	if !EqualFingerprint(codeFP, fp) {
		t.Fatalf("codeFP=%q != serverFP=%q", codeFP, fp)
	}
	tokenStr, err := EncodePairToken(addr, codeFP, code)
	if err != nil {
		t.Fatalf("EncodePairToken: %v", err)
	}
	pt, err := DecodePairToken(tokenStr)
	if err != nil {
		t.Fatalf("DecodePairToken: %v", err)
	}

	// Wrong expected server fingerprint (MITM) aborts before sending the code.
	_, err = Pair(t.Context(), PairOptions{
		Address:                   pt.Address,
		ExpectedServerFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Code:                      pt.Code,
	})
	if err == nil {
		t.Fatal("expected TLS fingerprint mismatch error")
	}

	// Valid pairing token succeeds and applies the suggested name.
	res, err := Pair(t.Context(), PairOptions{
		Address:                   pt.Address,
		ExpectedServerFingerprint: pt.ServerFingerprint,
		Code:                      pt.Code,
		Hostname:                  "raw-host",
	})
	if err != nil {
		t.Fatalf("Pair with code: %v", err)
	}
	peers, err := store.ListPeers(t.Context())
	if err != nil || len(peers) != 1 || peers[0].Name != "gpu-builder" {
		t.Fatalf("peers = %+v, %v", peers, err)
	}

	// Reusing the same code from a second client is rejected.
	_, err = Pair(t.Context(), PairOptions{
		Address:                   pt.Address,
		ExpectedServerFingerprint: pt.ServerFingerprint,
		Code:                      pt.Code,
	})
	if !errors.As(err, &agentErr) || agentErr.Code != CodePairingDenied {
		t.Fatalf("reused code err = %v, want CodePairingDenied", err)
	}

	// Expired code is rejected.
	expCode, _, _, err := store.CreatePairingCode(t.Context(), "clark-mbp", "late", time.Minute)
	if err != nil {
		t.Fatalf("CreatePairingCode(expired): %v", err)
	}
	now = now.Add(2 * time.Minute)
	_, err = Pair(t.Context(), PairOptions{
		Address:                   addr,
		ExpectedServerFingerprint: fp,
		Code:                      expCode,
	})
	if !errors.As(err, &agentErr) || agentErr.Code != CodePairingDenied {
		t.Fatalf("expired code err = %v, want CodePairingDenied", err)
	}

	// Pinning rejects a server whose certificate changed.
	otherStore := NewStore(filepath.Join(t.TempDir(), "other-agent.json"))
	otherSrv := &Server{
		Store:         otherStore,
		Hostname:      "impostor",
		CurrentServer: srv.CurrentServer,
		TokenProvider: srv.TokenProvider,
	}
	otherAddr, _ := startTestAgent(t, otherSrv)
	_, err = FetchToken(t.Context(), PeerConfig{
		Address:           otherAddr,
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	}, "https://tunneler.example.com")
	if err == nil {
		t.Fatal("FetchToken accepted a server with a different certificate fingerprint")
	}
}

func TestReauthRequiredPropagation(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))
	needReauth := false
	srv := &Server{
		Store:    store,
		Hostname: "clark-mbp",
		CurrentServer: func(context.Context) (string, error) {
			return "https://tunneler.example.com", nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			if needReauth {
				return "", "", time.Time{}, ErrReauthRequired
			}
			return "https://tunneler.example.com", "tok-initial", time.Now().Add(time.Hour), nil
		},
		Approve: func(context.Context, ApprovalRequest) (bool, error) { return true, nil },
	}
	addr, _ := startTestAgent(t, srv)
	res, err := Pair(t.Context(), PairOptions{Address: addr, Name: "box"})
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}

	needReauth = true
	_, err = FetchToken(t.Context(), PeerConfig{
		Address:           addr,
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	}, "https://tunneler.example.com")
	var agentErr *AgentError
	if !errors.As(err, &agentErr) || agentErr.Code != CodeReauthRequired {
		t.Fatalf("err = %v, want CodeReauthRequired", err)
	}
}

func TestStoreRejectsWorldReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits do not apply on Windows")
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	store := NewStore(path)
	if _, err := store.ListPeers(t.Context()); err == nil {
		t.Fatal("expected error reading 0644 agent.json")
	}
}

func TestWhoIsNonTailscaleReturnsNil(t *testing.T) {
	info, err := TailscaleWhoIs(t.Context(), net.JoinHostPort("127.0.0.1", "12345"))
	if err != nil || info != nil {
		t.Fatalf("TailscaleWhoIs(loopback) = %+v, %v; want nil, nil", info, err)
	}
}

func TestSelectTailscaleIPsPrefersTailscaleOverOrbStack(t *testing.T) {
	ips := selectTailscaleIPs([]ifaceAddrs{
		{
			name:  "utun8", // e.g. OrbStack CGNAT without Tailscale IPv6
			addrs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		},
		{
			name: "utun10", // real Tailscale interface with ULA IPv6
			addrs: []netip.Addr{
				netip.MustParseAddr("100.80.42.42"),
				netip.MustParseAddr("fd7a:115c:a1e0::ea39:2a2b"),
			},
		},
	})
	if len(ips) == 0 || ips[0] != netip.MustParseAddr("100.80.42.42") {
		t.Fatalf("selectTailscaleIPs = %v, want 100.80.42.42 first", ips)
	}
}

func TestParseTailscaleStatusJSON(t *testing.T) {
	raw := `{
		"MagicDNSSuffix": "tailffd45.ts.net",
		"CurrentTailnet": {
			"MagicDNSSuffix": "tailffd45.ts.net",
			"MagicDNSEnabled": true
		},
		"Self": {
			"HostName": "H7D66HL2QQ",
			"DNSName": "marco-macbook-pro.tailffd45.ts.net.",
			"TailscaleIPs": ["fd7a:115c:a1e0::ea39:2a2b", "100.80.42.42"]
		}
	}`
	info := parseTailscaleStatusJSON([]byte(raw))
	if info == nil {
		t.Fatal("parseTailscaleStatusJSON returned nil")
	}
	if info.ShortName != "marco-macbook-pro" {
		t.Errorf("ShortName = %q, want marco-macbook-pro", info.ShortName)
	}
	if info.DNSName != "marco-macbook-pro.tailffd45.ts.net" {
		t.Errorf("DNSName = %q, want marco-macbook-pro.tailffd45.ts.net", info.DNSName)
	}
	if !info.MagicDNSEnabled {
		t.Error("MagicDNSEnabled = false, want true")
	}
	if len(info.IPs) != 2 || info.IPs[0] != netip.MustParseAddr("100.80.42.42") {
		t.Errorf("IPs = %v, want 100.80.42.42 first", info.IPs)
	}

	// Explicit MagicDNSEnabled=false is preserved.
	disabledRaw := `{
		"MagicDNSSuffix": "tailffd45.ts.net",
		"CurrentTailnet": {"MagicDNSEnabled": false},
		"Self": {
			"DNSName": "marco-macbook-pro.tailffd45.ts.net.",
			"TailscaleIPs": ["100.80.42.42"]
		}
	}`
	disabled := parseTailscaleStatusJSON([]byte(disabledRaw))
	if disabled == nil || disabled.MagicDNSEnabled {
		t.Fatalf("disabled = %+v, want MagicDNSEnabled=false", disabled)
	}
}

func TestResolveAgentAddress(t *testing.T) {
	tsMagic := &TailscaleSelfInfo{
		ShortName:       "marco-macbook-pro",
		DNSName:         "marco-macbook-pro.tailffd45.ts.net",
		MagicDNSSuffix:  "tailffd45.ts.net",
		MagicDNSEnabled: true,
		IPs: []netip.Addr{
			netip.MustParseAddr("100.80.42.42"),
			netip.MustParseAddr("fd7a:115c:a1e0::ea39:2a2b"),
		},
	}
	tsNoMagic := &TailscaleSelfInfo{
		ShortName:       "marco-macbook-pro",
		DNSName:         "marco-macbook-pro.tailffd45.ts.net",
		MagicDNSEnabled: false,
		IPs:             []netip.Addr{netip.MustParseAddr("100.80.42.42")},
	}

	cases := []struct {
		name        string
		listenAddr  string
		tsSelf      *TailscaleSelfInfo
		localHost   string
		wantDisplay string
		wantVia     []string
		wantTS      bool
	}{
		{
			name:        "tailscale default port uses MagicDNS short name",
			listenAddr:  "100.80.42.42:41920",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "marco-macbook-pro",
			wantVia:     []string{"marco-macbook-pro"},
			wantTS:      true,
		},
		{
			name:        "tailscale custom port preserves port",
			listenAddr:  "100.80.42.42:49999",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "marco-macbook-pro",
			wantVia:     []string{"marco-macbook-pro:49999"},
			wantTS:      true,
		},
		{
			name:        "tailscale with MagicDNS disabled uses Tailscale IP",
			listenAddr:  "100.80.42.42:41920",
			tsSelf:      tsNoMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "marco-macbook-pro",
			wantVia:     []string{"100.80.42.42"},
			wantTS:      true,
		},
		{
			name:        "tailscale without CLI info uses Tailscale IP not local hostname",
			listenAddr:  "100.80.42.42:41920",
			tsSelf:      nil,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "H7D66HL2QQ.local",
			wantVia:     []string{"100.80.42.42"},
			wantTS:      true,
		},
		{
			name:        "non-matching CGNAT IP does not claim Tailscale hostname",
			listenAddr:  "100.64.0.1:41920",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "H7D66HL2QQ.local",
			wantVia:     []string{"100.64.0.1"},
			wantTS:      false,
		},
		{
			name:        "LAN IP uses bound IP not Tailnet name",
			listenAddr:  "192.168.1.34:41920",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "H7D66HL2QQ.local",
			wantVia:     []string{"192.168.1.34"},
			wantTS:      false,
		},
		{
			name:        "loopback uses bound IP and port",
			listenAddr:  "127.0.0.1:54321",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "H7D66HL2QQ.local",
			wantVia:     []string{"127.0.0.1:54321"},
			wantTS:      false,
		},
		{
			name:        "wildcard shows both Tailnet and local routes",
			listenAddr:  "0.0.0.0:41920",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "marco-macbook-pro",
			wantVia:     []string{"marco-macbook-pro", "H7D66HL2QQ.local"},
			wantTS:      false,
		},
		{
			name:        "explicit MagicDNS hostname",
			listenAddr:  "marco-macbook-pro:41920",
			tsSelf:      tsMagic,
			localHost:   "H7D66HL2QQ.local",
			wantDisplay: "marco-macbook-pro",
			wantVia:     []string{"marco-macbook-pro"},
			wantTS:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveAgentAddress(tc.listenAddr, tc.tsSelf, tc.localHost)
			if got.DisplayHost != tc.wantDisplay {
				t.Errorf("DisplayHost = %q, want %q", got.DisplayHost, tc.wantDisplay)
			}
			if !slices.Equal(got.Via, tc.wantVia) {
				t.Errorf("Via = %v, want %v", got.Via, tc.wantVia)
			}
			if got.IsTailscale != tc.wantTS {
				t.Errorf("IsTailscale = %v, want %v", got.IsTailscale, tc.wantTS)
			}
		})
	}
}

func TestDisableAuthMode(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))
	mcpCalled := false
	srv := &Server{
		Store:       store,
		Hostname:    "mcp-only-box",
		DisableAuth: true,
		MCPHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := PeerFromContext(r.Context()); p == nil {
				t.Error("expected TrustedPeer in context")
			}
			mcpCalled = true
			w.WriteHeader(http.StatusOK)
		}),
	}
	addr, fp := startTestAgent(t, srv)

	code, _, _, err := store.CreatePairingCode(t.Context(), "mcp-only-box", "studio", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePairingCode: %v", err)
	}

	res, err := Pair(t.Context(), PairOptions{
		Address:                   addr,
		ExpectedServerFingerprint: fp,
		Code:                      code,
		Name:                      "studio",
		Hostname:                  "studio",
	})
	if err != nil {
		t.Fatalf("Pair with DisableAuth: %v", err)
	}
	if !res.Response.AuthDisabled {
		t.Fatal("expected AuthDisabled=true in PairResponse")
	}
	if res.Response.IDToken != "" || res.Response.Server != "" {
		t.Fatalf("expected empty token/server, got server=%q token=%q", res.Response.Server, res.Response.IDToken)
	}

	peerCfg := PeerConfig{
		Address:           addr,
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	}

	// Token requests must be rejected with CodeAuthDisabled.
	_, err = FetchToken(t.Context(), peerCfg, "")
	var ae *AgentError
	if !errors.As(err, &ae) || ae.Code != CodeAuthDisabled {
		t.Fatalf("FetchToken err = %v, want AgentError(%q)", err, CodeAuthDisabled)
	}

	// Paired peer can still reach /v1/mcp/ endpoints.
	tr, dialAddr, err := NewPeerTransport(peerCfg)
	if err != nil {
		t.Fatalf("NewPeerTransport: %v", err)
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + dialAddr + "/v1/mcp/servers")
	if err != nil {
		t.Fatalf("GET /v1/mcp/servers: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !mcpCalled {
		t.Fatalf("MCP request status=%d called=%v, want 200/true", resp.StatusCode, mcpCalled)
	}
}

func TestMutualPairingAddressAndPortsHandler(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))
	portsCalled := false
	srv := &Server{
		Store:       store,
		Hostname:    "macbook-pro",
		DisableAuth: true,
		PortsHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := PeerFromContext(r.Context()); p == nil || p.Name != "mac-studio" {
				http.Error(w, "missing peer", http.StatusInternalServerError)
				return
			}
			portsCalled = true
			w.WriteHeader(http.StatusOK)
		}),
	}
	addr, fp := startTestAgent(t, srv)

	code, _, _, err := store.CreatePairingCode(t.Context(), "macbook-pro", "mac-studio", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePairingCode: %v", err)
	}

	res, err := Pair(t.Context(), PairOptions{
		Address:                   addr,
		ExpectedServerFingerprint: fp,
		Code:                      code,
		Name:                      "mac-studio",
		Hostname:                  "mac-studio",
		LocalAddress:              "100.80.10.20:41920",
	})
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}

	// Server must have recorded the client's reachable Tailscale address.
	resolved, err := store.ResolvePeer(t.Context(), "mac-studio")
	if err != nil {
		t.Fatalf("ResolvePeer: %v", err)
	}
	if got := resolved.ReachableAddress(); got != "100.80.10.20:41920" {
		t.Fatalf("ReachableAddress() = %q, want 100.80.10.20:41920", got)
	}

	// Paired peer can access /v1/ports/ endpoints behind RequirePeer.
	tr, dialAddr, err := NewPeerTransport(PeerConfig{
		Address:           addr,
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	})
	if err != nil {
		t.Fatalf("NewPeerTransport: %v", err)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + dialAddr + "/v1/ports/list")
	if err != nil {
		t.Fatalf("GET /v1/ports/list: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !portsCalled {
		t.Fatalf("ports request status=%d called=%v, want 200/true", resp.StatusCode, portsCalled)
	}
}

func TestStoreImportIdentityAndResolvePeer(t *testing.T) {
	ctx := t.Context()
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))

	certPEM, keyPEM, err := GenerateIdentity("studio")
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	_, wantFP, err := ParseIdentity(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}

	if err := store.ImportIdentityIfMissing(ctx, certPEM, keyPEM); err != nil {
		t.Fatalf("ImportIdentityIfMissing: %v", err)
	}
	gotCert, gotKey, gotFP, err := store.EnsureIdentityPEM(ctx, "ignored")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	if gotFP != wantFP || gotCert != certPEM || gotKey != keyPEM {
		t.Fatalf("imported identity mismatch: got fp=%s want=%s", gotFP, wantFP)
	}

	// Importing a second identity must not overwrite an existing valid identity.
	otherCert, otherKey, err := GenerateIdentity("other")
	if err != nil {
		t.Fatalf("GenerateIdentity(other): %v", err)
	}
	if err := store.ImportIdentityIfMissing(ctx, otherCert, otherKey); err != nil {
		t.Fatalf("ImportIdentityIfMissing(second): %v", err)
	}
	_, _, gotFP2, err := store.EnsureIdentityPEM(ctx, "ignored")
	if err != nil || gotFP2 != wantFP {
		t.Fatalf("existing identity was overwritten: got %s want %s (err=%v)", gotFP2, wantFP, err)
	}

	// ResolvePeer matches by Name, Tailscale short hostname, ID, and fingerprint prefix.
	peer, err := store.AddPeer(ctx, TrustedPeer{
		Name:          "Studio Box",
		Hostname:      "studio-local",
		TailscaleNode: "mac-studio.tail123.ts.net",
		Fingerprint:   wantFP,
	})
	if err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	for _, query := range []string{"studio box", "STUDIO-LOCAL", "mac-studio", "mac-studio.tail123.ts.net", peer.ID, wantFP[:16]} {
		got, err := store.ResolvePeer(ctx, query)
		if err != nil || got.Fingerprint != wantFP {
			t.Errorf("ResolvePeer(%q) = %+v, %v; want %s", query, got, err, wantFP)
		}
	}
	if got := peer.ReachableAddress(); got != "mac-studio.tail123.ts.net:41920" {
		t.Errorf("ReachableAddress fallback to TailscaleNode = %q, want mac-studio.tail123.ts.net:41920", got)
	}
}

func TestFetchInfoAndClientVersion(t *testing.T) {
	ctx := t.Context()
	store := NewStore(filepath.Join(t.TempDir(), "agent.json"))
	srv := &Server{
		Store:    store,
		Hostname: "mac-studio",
		Version:  "v1.2.3-test",
		CurrentServer: func(context.Context) (string, error) {
			return "https://tunneler.example.com", nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			return "https://tunneler.example.com", "id-token-test", time.Now().Add(time.Hour), nil
		},
		MCPHandler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		PortsHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	}
	addr, fp := startTestAgent(t, srv)

	// Pair a client.
	code, _, _, err := store.CreatePairingCode(ctx, "mac-studio", "macbook", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePairingCode: %v", err)
	}
	res, err := Pair(ctx, PairOptions{
		Address:                   addr,
		ExpectedServerFingerprint: fp,
		Code:                      code,
		Name:                      "macbook",
		Hostname:                  "macbook",
	})
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}

	peerCfg := PeerConfig{
		Address:           addr,
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	}

	// FetchInfo returns live version, OS/Arch, and enabled services.
	info, err := FetchInfo(ctx, peerCfg)
	if err != nil {
		t.Fatalf("FetchInfo: %v", err)
	}
	if info.InfoUnsupported {
		t.Fatal("expected InfoUnsupported=false")
	}
	if info.Hostname != "mac-studio" || info.Version != "v1.2.3-test" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
		t.Fatalf("unexpected os/arch: got %s/%s want %s/%s", info.OS, info.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if !info.AuthEnabled || !info.MCPEnabled || !info.PortsEnabled {
		t.Fatalf("expected all services enabled, got %+v", info)
	}

	// Server should have recorded the caller's X-Tunneler-Version header.
	peers, err := store.ListPeers(ctx)
	if err != nil || len(peers) != 1 {
		t.Fatalf("ListPeers: %v (%d)", err, len(peers))
	}
	if peers[0].Version == "" {
		t.Fatalf("expected peer Version to be recorded from X-Tunneler-Version, got empty")
	}

	// Revoking the peer causes FetchInfo to return CodePeerRevoked.
	if _, err := store.RevokePeer(ctx, peers[0].ID); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	_, err = FetchInfo(ctx, peerCfg)
	var ae *AgentError
	if !errors.As(err, &ae) || ae.Code != CodePeerRevoked {
		t.Fatalf("FetchInfo after revoke = %v, want AgentError(%q)", err, CodePeerRevoked)
	}

	// Older peer without /v1/info returns HTTP 404 -> InfoUnsupported=true, err=nil.
	oldStore := NewStore(filepath.Join(t.TempDir(), "old-agent.json"))
	oldSrv := &Server{Store: oldStore, Hostname: "legacy-peer"}
	oldTLS, oldFP, err := oldSrv.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("old TLSConfig: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", oldTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	oldHTTP := &http.Server{
		Handler:           http.NotFoundHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go oldHTTP.Serve(ln)
	t.Cleanup(func() {
		oldHTTP.Close()
		ln.Close()
	})
	oldInfo, err := FetchInfo(ctx, PeerConfig{
		Address:           ln.Addr().String(),
		ServerFingerprint: oldFP,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	})
	if err != nil {
		t.Fatalf("FetchInfo against 404 older peer: %v", err)
	}
	if !oldInfo.InfoUnsupported {
		t.Fatalf("expected InfoUnsupported=true for 404 older peer, got %+v", oldInfo)
	}
}

func TestParseTailscaleNetworkStatusJSON(t *testing.T) {
	raw := []byte(`{
		"MagicDNSSuffix": "tail1234.ts.net",
		"CurrentTailnet": {"MagicDNSSuffix": "tail1234.ts.net", "MagicDNSEnabled": true},
		"Self": {
			"HostName": "macbook-pro",
			"DNSName": "macbook-pro.tail1234.ts.net.",
			"TailscaleIPs": ["fd7a:115c:a1e0::4", "100.84.12.4"]
		},
		"Peer": {
			"nodekey:aaa": {
				"HostName": "mac-studio",
				"DNSName": "mac-studio.tail1234.ts.net.",
				"TailscaleIPs": ["100.84.12.9", "fd7a:115c:a1e0::9", "192.168.1.50"]
			}
		}
	}`)

	st := parseTailscaleNetworkStatusJSON(raw)
	if st == nil || st.Self == nil {
		t.Fatalf("expected non-nil network status and Self, got %+v", st)
	}
	if st.Self.ShortName != "macbook-pro" || len(st.Self.IPs) != 2 || st.Self.IPs[0].String() != "100.84.12.4" {
		t.Fatalf("unexpected Self: %+v", st.Self)
	}
	if len(st.Peers) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(st.Peers))
	}
	p := st.Peers[0]
	if p.ShortName != "mac-studio" || p.HostName != "mac-studio" || p.DNSName != "mac-studio.tail1234.ts.net" {
		t.Fatalf("unexpected peer metadata: %+v", p)
	}
	// Non-Tailscale IP (192.168.1.50) should be filtered out, IPv4 ordered before IPv6.
	if len(p.IPs) != 2 || p.IPs[0].String() != "100.84.12.9" || p.IPs[1].String() != "fd7a:115c:a1e0::9" {
		t.Fatalf("unexpected peer IPs: %+v", p.IPs)
	}
}
