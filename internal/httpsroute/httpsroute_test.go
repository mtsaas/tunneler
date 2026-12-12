package httpsroute

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/localdns"
)

func TestNormalizeRouteNameAndTarget(t *testing.T) {
	cases := []struct {
		raw       string
		peerLabel string
		domain    string
		want      string
		wantErr   bool
	}{
		{"slot2", "mac-studio", "tunneler", "slot2", false},
		{"SLOT2.mac-studio.tunneler.", "mac-studio", "tunneler", "slot2", false},
		{"api.slot2", "mac-studio", "tunneler", "api.slot2", false},
		{"api.slot2.mac-studio.tunneler", "mac-studio", "tunneler", "api.slot2", false},
		{"vantage.tunneler", "mac-studio", "tunneler", "vantage.tunneler", false},
		{"", "mac-studio", "tunneler", "", true},
		{"tunneler", "mac-studio", "tunneler", "", true},
		{"mac-studio.tunneler", "mac-studio", "tunneler", "", true},
		{"*.slot2", "mac-studio", "tunneler", "", true},
		{"https://slot2.tunneler", "mac-studio", "tunneler", "", true},
		{"-bad", "mac-studio", "tunneler", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeRouteName(tc.raw, tc.peerLabel, tc.domain)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeRouteName(%q) err=%v wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("NormalizeRouteName(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	targetCases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"5373", "http://127.0.0.1:5373", false},
		{":5373", "http://127.0.0.1:5373", false},
		{"localhost:5373", "http://localhost:5373", false},
		{"127.0.0.1:5373", "http://127.0.0.1:5373", false},
		{"https://127.0.0.1:17200", "https://127.0.0.1:17200", false},
		{"http://[::1]:8080", "http://[::1]:8080", false},
		{"", "", true},
		{"0", "", true},
		{"70000", "", true},
		{"ftp://127.0.0.1:21", "", true},
		{"http://127.0.0.1:5373/path", "", true},
	}
	for _, tc := range targetCases {
		got, err := NormalizeTarget(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeTarget(%q) err=%v wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if err := ValidateListenAddr("127.0.0.1:15443"); err != nil {
		t.Fatalf("ValidateListenAddr valid failed: %v", err)
	}
	if err := ValidateListenAddr("not-a-host-port"); err == nil {
		t.Fatalf("ValidateListenAddr invalid should fail")
	}
}

func TestConfigStoreUpsertRemoveAndPrunePIDs(t *testing.T) {
	ctx := context.Background()
	store := NewConfigStore(filepath.Join(t.TempDir(), "routes.json"))

	cfg, replaced, err := store.UpsertRoute(ctx, Route{
		Name:   "slot2",
		Target: "http://127.0.0.1:5373",
		PID:    1001,
	})
	if err != nil {
		t.Fatalf("UpsertRoute(slot2): %v", err)
	}
	if replaced || cfg.Revision != 1 || len(cfg.Routes) != 1 {
		t.Fatalf("unexpected initial cfg: replaced=%v cfg=%+v", replaced, cfg)
	}

	// Replace existing route (case-insensitive) and add a second route with another PID.
	cfg, replaced, err = store.UpsertRoute(ctx, Route{
		Name:   "SLOT2",
		Target: "http://127.0.0.1:5374",
		PID:    1001,
	})
	if err != nil || !replaced || cfg.Revision != 2 || len(cfg.Routes) != 1 || cfg.Routes[0].Target != "http://127.0.0.1:5374" {
		t.Fatalf("UpsertRoute replace failed: replaced=%v err=%v cfg=%+v", replaced, err, cfg)
	}

	_, _, err = store.UpsertRoute(ctx, Route{
		Name:   "dashboard",
		Target: "https://127.0.0.1:17200",
		PID:    2002,
	})
	if err != nil {
		t.Fatalf("UpsertRoute(dashboard): %v", err)
	}
	_, _, err = store.UpsertRoute(ctx, Route{
		Name:   "static",
		Target: "http://127.0.0.1:9000",
	})
	if err != nil {
		t.Fatalf("UpsertRoute(static): %v", err)
	}

	// Prune dead PID 2002 while keeping live PID 1001 and PID=0.
	cfg, pruned, err := store.PruneDeadPIDs(ctx, func(pid int) bool {
		return pid == 1001
	})
	if err != nil {
		t.Fatalf("PruneDeadPIDs: %v", err)
	}
	if len(pruned) != 1 || pruned[0].Name != "dashboard" {
		t.Fatalf("unexpected pruned list: %+v", pruned)
	}
	if len(cfg.Routes) != 2 {
		t.Fatalf("expected 2 remaining routes, got %+v", cfg.Routes)
	}

	// Remove by full FQDN.
	cfg, removed, err := store.RemoveRoutes(ctx, []string{"slot2.mac-studio.tunneler"}, false, "mac-studio", "tunneler")
	if err != nil || len(removed) != 1 || removed[0].Name != "slot2" || len(cfg.Routes) != 1 {
		t.Fatalf("RemoveRoutes by FQDN failed: err=%v removed=%+v cfg=%+v", err, removed, cfg)
	}

	// Remove all remaining.
	cfg, removed, err = store.RemoveRoutes(ctx, nil, true, "mac-studio", "tunneler")
	if err != nil || len(removed) != 1 || len(cfg.Routes) != 0 {
		t.Fatalf("RemoveRoutes(all) failed: err=%v removed=%+v cfg=%+v", err, removed, cfg)
	}
}

func TestLocalCAAndNameConstraints(t *testing.T) {
	tlsDir := t.TempDir()
	ca, err := EnsureLocalCA(tlsDir, "mac-studio", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA: %v", err)
	}
	fp1 := ca.Fingerprint()

	// Reloading from disk must reuse the same CA keypair.
	ca2, err := EnsureLocalCA(tlsDir, "mac-studio", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA reload: %v", err)
	}
	if ca2.Fingerprint() != fp1 {
		t.Fatalf("expected stable CA fingerprint, got %s vs %s", ca2.Fingerprint(), fp1)
	}

	// Mint leaf certificate for a .tunneler hostname and verify the X.509 chain.
	tlsCert, err := ca.GetCertificate(&tls.ClientHelloInfo{ServerName: "slot2.mac-studio.tunneler"})
	if err != nil {
		t.Fatalf("GetCertificate valid host: %v", err)
	}
	if len(tlsCert.Certificate) != 2 {
		t.Fatalf("expected [leaf, intermediate] chain, got %d certs", len(tlsCert.Certificate))
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	inter, err := x509.ParseCertificate(tlsCert.Certificate[1])
	if err != nil {
		t.Fatalf("parse intermediate: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.RootCert())
	inters := x509.NewCertPool()
	inters.AddCert(inter)

	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       "slot2.mac-studio.tunneler",
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf verify for .tunneler failed: %v", err)
	}

	// GetCertificate must refuse domains outside .tunneler.
	for _, bad := range []string{"", "example.com", "tunneler.evil.com", "faketunneler", "tunneler"} {
		if _, err := ca.GetCertificate(&tls.ClientHelloInfo{ServerName: bad}); err == nil {
			t.Errorf("GetCertificate(%q) succeeded, want rejection", bad)
		}
	}

	// Cryptographic defense-in-depth: even if a leaf for "example.com" were
	// signed directly by the intermediate CA key, X.509 Name Constraints on the
	// root + intermediate MUST make x509.Verify reject it!
	forgedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate forged key: %v", err)
	}
	forgedTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9999),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
	}
	forgedDER, err := x509.CreateCertificate(rand.Reader, forgedTmpl, ca.interCert, &forgedKey.PublicKey, ca.interKey)
	if err != nil {
		t.Fatalf("create forged leaf: %v", err)
	}
	forgedCert, err := x509.ParseCertificate(forgedDER)
	if err != nil {
		t.Fatalf("parse forged leaf: %v", err)
	}
	if _, err := forgedCert.Verify(x509.VerifyOptions{
		DNSName:       "example.com",
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatalf("expected X.509 Name Constraints to reject forged example.com leaf")
	}

	// ValidatePeerCACert accepts our constrained peer CA...
	peerCA, err := EnsureLocalCA(t.TempDir(), "peer-box", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA(peer): %v", err)
	}
	if _, err := ValidatePeerCACert(peerCA.RootCertPEM(), "tunneler", time.Now()); err != nil {
		t.Fatalf("ValidatePeerCACert valid peer failed: %v", err)
	}

	// ...and rejects an unconstrained CA or a CA permitting another domain.
	unconstrainedPEM := makeTestCA(t, nil)
	if _, err := ValidatePeerCACert(unconstrainedPEM, "tunneler", time.Now()); err == nil {
		t.Fatalf("ValidatePeerCACert should reject unconstrained CA")
	}
	broadPEM := makeTestCA(t, []string{"tunneler", "example.com"})
	if _, err := ValidatePeerCACert(broadPEM, "tunneler", time.Now()); err == nil {
		t.Fatalf("ValidatePeerCACert should reject CA permitting example.com")
	}

	// SavePeerCA + ListPeerCAs + WriteCABundle.
	info, err := SavePeerCA(tlsDir, peerCA.RootCertPEM(), "tunneler")
	if err != nil {
		t.Fatalf("SavePeerCA: %v", err)
	}
	if info.Fingerprint != peerCA.Fingerprint() {
		t.Fatalf("saved peer CA fingerprint = %s, want %s", info.Fingerprint, peerCA.Fingerprint())
	}
	listed, err := ListPeerCAs(tlsDir)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListPeerCAs = %+v, err=%v", listed, err)
	}
	bundlePath, err := WriteCABundle(tlsDir, ca.RootCertPEM())
	if err != nil {
		t.Fatalf("WriteCABundle: %v", err)
	}
	bundlePool := x509.NewCertPool()
	bundleBytes, err := readFileBytes(bundlePath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	if !bundlePool.AppendCertsFromPEM(bundleBytes) {
		t.Fatalf("failed to parse combined bundle PEM")
	}
	// Bundle must verify leaves from BOTH local and peer CAs.
	peerLeafTLS, err := peerCA.CertificateForHost("app.peer-box.tunneler")
	if err != nil {
		t.Fatalf("peer leaf: %v", err)
	}
	peerLeaf, _ := x509.ParseCertificate(peerLeafTLS.Certificate[0])
	peerInter, _ := x509.ParseCertificate(peerLeafTLS.Certificate[1])
	peerInters := x509.NewCertPool()
	peerInters.AddCert(peerInter)
	if _, err := peerLeaf.Verify(x509.VerifyOptions{
		DNSName:       "app.peer-box.tunneler",
		Roots:         bundlePool,
		Intermediates: peerInters,
	}); err != nil {
		t.Fatalf("bundle failed to verify peer leaf: %v", err)
	}
}

func TestProxyHTTPHTTPSHeadersAndPeersOnly(t *testing.T) {
	// HTTP backend echoing Host and X-Forwarded-* headers.
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			fmt.Fprint(w, "data: chunk1\n\n")
			if fl != nil {
				fl.Flush()
			}
			fmt.Fprint(w, "data: chunk2\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		fmt.Fprintf(w, "host=%s xfhost=%s xfproto=%s", r.Host, r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-Proto"))
	}))
	defer httpBackend.Close()

	// Self-signed loopback HTTPS backend.
	httpsBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "https-ok:%s", r.Host)
	}))
	defer httpsBackend.Close()

	noPreserve := false
	proxy := NewProxy(nil)
	proxy.UpdateRoutes([]Route{
		{Name: "slot2", Target: httpBackend.URL},
		{Name: "rewritten", Target: httpBackend.URL, PreserveHost: &noPreserve},
		{Name: "dash", Target: httpsBackend.URL},
		{Name: "dead", Target: "http://127.0.0.1:1"},
	}, "mac-studio", "tunneler", false, nil)

	// 1. Preserved Host + X-Forwarded headers over TLS.
	req := httptest.NewRequest(http.MethodGet, "https://slot2.mac-studio.tunneler/", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("slot2 status = %d, body=%s", rec.Code, rec.Body.String())
	}
	wantSub := "host=slot2.mac-studio.tunneler xfhost=slot2.mac-studio.tunneler xfproto=https"
	if rec.Body.String() != wantSub {
		t.Fatalf("slot2 body = %q, want %q", rec.Body.String(), wantSub)
	}

	// 2. --no-preserve-host rewrites Host to upstream target host.
	req2 := httptest.NewRequest(http.MethodGet, "https://rewritten.mac-studio.tunneler/", nil)
	req2.TLS = &tls.ConnectionState{}
	rec2 := httptest.NewRecorder()
	proxy.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("rewritten status = %d", rec2.Code)
	}
	if !strings.HasPrefix(rec2.Body.String(), "host=127.0.0.1:") {
		t.Fatalf("expected Host to be rewritten to upstream, got %q", rec2.Body.String())
	}

	// 3. Self-signed loopback HTTPS backend works automatically.
	req3 := httptest.NewRequest(http.MethodGet, "https://dash.mac-studio.tunneler/", nil)
	req3.TLS = &tls.ConnectionState{}
	rec3 := httptest.NewRecorder()
	proxy.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || rec3.Body.String() != "https-ok:dash.mac-studio.tunneler" {
		t.Fatalf("dash status=%d body=%q", rec3.Code, rec3.Body.String())
	}

	// 4. Streaming / SSE response passes through cleanly.
	reqStream := httptest.NewRequest(http.MethodGet, "https://slot2.mac-studio.tunneler/stream", nil)
	recStream := httptest.NewRecorder()
	proxy.ServeHTTP(recStream, reqStream)
	if recStream.Code != http.StatusOK || !strings.Contains(recStream.Body.String(), "data: chunk2") {
		t.Fatalf("stream status=%d body=%q", recStream.Code, recStream.Body.String())
	}

	// 5. Unknown host returns 404; dead upstream returns 502.
	rec404 := httptest.NewRecorder()
	proxy.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "https://unknown.mac-studio.tunneler/", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want 404", rec404.Code)
	}
	rec502 := httptest.NewRecorder()
	proxy.ServeHTTP(rec502, httptest.NewRequest(http.MethodGet, "https://dead.mac-studio.tunneler/", nil))
	if rec502.Code != http.StatusBadGateway {
		t.Fatalf("dead upstream status = %d, want 502", rec502.Code)
	}

	// 6. peersOnly restricts non-allowlisted remote IPs while allowing loopback + peer IP.
	proxy.UpdateRoutes([]Route{
		{Name: "slot2", Target: httpBackend.URL},
	}, "mac-studio", "tunneler", true, []netip.Addr{netip.MustParseAddr("100.80.1.2")})

	reqDenied := httptest.NewRequest(http.MethodGet, "https://slot2.mac-studio.tunneler/", nil)
	reqDenied.RemoteAddr = "100.80.9.9:54321"
	recDenied := httptest.NewRecorder()
	proxy.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("non-peer status = %d, want 403", recDenied.Code)
	}

	reqAllowed := httptest.NewRequest(http.MethodGet, "https://slot2.mac-studio.tunneler/", nil)
	reqAllowed.RemoteAddr = "100.80.1.2:54321"
	recAllowed := httptest.NewRecorder()
	proxy.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Fatalf("paired peer status = %d, want 200", recAllowed.Code)
	}
}

func TestRunForwarder(t *testing.T) {
	if err := ValidateForwarderTarget("100.80.1.2:15443"); err == nil {
		t.Fatalf("ValidateForwarderTarget should reject non-loopback address")
	}
	if err := ValidateForwarderTarget("127.0.0.1:15443"); err != nil {
		t.Fatalf("ValidateForwarderTarget valid failed: %v", err)
	}

	// Start a loopback echo TCP server as the forwarder target.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Pick a free loopback port for the forwarder listener.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	fwdPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunForwarder(ctx, ForwarderOptions{
			Port:            fwdPort,
			Target:          targetLn.Addr().String(),
			RefreshInterval: 50 * time.Millisecond,
			DiscoverIPs:     func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
		})
	}()

	var conn net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdPort), 100*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("dial forwarder failed: %v", err)
	}
	defer conn.Close()

	if _, err := fmt.Fprintln(conn, "hello-forwarder"); err != nil {
		t.Fatalf("write forwarder: %v", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "hello-forwarder" {
		t.Fatalf("echo via forwarder = %q, err=%v", line, err)
	}

	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunForwarder exit error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("RunForwarder did not exit after cancel")
	}
}

func TestManagerAndPeerMTLSIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local backend app that we will expose over HTTPS via remote peer RPC!
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello-from-backend:%s", r.Host)
	}))
	defer backend.Close()

	// Pick a free loopback port for the Manager's explicit HTTPS listener.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve https port: %v", err)
	}
	httpsAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	serverDir := t.TempDir()
	clientDir := t.TempDir()

	// Pair server and client authpeer identities.
	serverAuth := authpeer.NewStore(filepath.Join(serverDir, "agent.json"))
	_, _, serverFP, err := serverAuth.EnsureIdentityPEM(ctx, "mac-studio")
	if err != nil {
		t.Fatalf("server EnsureIdentityPEM: %v", err)
	}
	clientAuth := authpeer.NewStore(filepath.Join(clientDir, "agent.json"))
	clientCertPEM, clientKeyPEM, clientFP, err := clientAuth.EnsureIdentityPEM(ctx, "macbook")
	if err != nil {
		t.Fatalf("client EnsureIdentityPEM: %v", err)
	}
	if _, err := serverAuth.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "macbook",
		Fingerprint: clientFP,
	}); err != nil {
		t.Fatalf("server AddPeer: %v", err)
	}

	routeStore := NewConfigStore(filepath.Join(serverDir, "routes.json"))
	if err := routeStore.saveUnlocked(Config{Listen: httpsAddr}); err != nil {
		t.Fatalf("seed routes config: %v", err)
	}
	dnsStore := localdns.NewConfigStore(filepath.Join(serverDir, "dns.json"))

	var pidAlive atomic.Bool
	pidAlive.Store(true)

	mgr := &Manager{
		ConfigStore:        routeStore,
		DNSStore:           dnsStore,
		AuthStore:          serverAuth,
		TLSDir:             filepath.Join(serverDir, "tls"),
		StatePath:          filepath.Join(serverDir, "routes-state.json"),
		SelfHostname:       "mac-studio",
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		TailscaleStatus:    func(context.Context) *authpeer.TailscaleNetworkStatus { return nil },
		DiscoverIPs:        func() []netip.Addr { return nil },
		InspectFwd:         func(context.Context) (bool, bool, string) { return false, false, "" },
		ProcessAliveFn:     func(pid int) bool { return pid == 4242 && pidAlive.Load() },
		ConfigPollInterval: 50 * time.Millisecond,
		PIDPruneInterval:   50 * time.Millisecond,
		ProbeInterval:      100 * time.Millisecond,
	}

	mgrDone := make(chan error, 1)
	go func() {
		mgrDone <- mgr.Run(ctx)
	}()
	select {
	case <-mgr.Ready():
	case <-time.After(3 * time.Second):
		t.Fatalf("manager did not become ready")
	}

	// Mount PeerServer behind authpeer.Server on loopback mTLS.
	peerServer := &PeerServer{
		Manager:     mgr,
		ConfigStore: routeStore,
		DNSStore:    dnsStore,
		Hostname:    "mac-studio",
	}
	authSrv := &authpeer.Server{
		Store:         serverAuth,
		Hostname:      "mac-studio",
		DisableAuth:   true,
		RoutesHandler: peerServer,
	}
	authTLS, _, err := authSrv.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("authSrv.TLSConfig: %v", err)
	}
	authLn, err := tls.Listen("tcp", "127.0.0.1:0", authTLS)
	if err != nil {
		t.Fatalf("listen authpeer: %v", err)
	}
	defer authLn.Close()
	authHTTP := &http.Server{Handler: authSrv.Handler()}
	go func() {
		_ = authHTTP.Serve(authLn)
	}()
	defer authHTTP.Close()

	peerCfg := authpeer.PeerConfig{
		Address:           authLn.Addr().String(),
		ServerFingerprint: serverFP,
		ClientCertPEM:     clientCertPEM,
		ClientKeyPEM:      clientKeyPEM,
	}

	// 1. Fetch peer's constrained Root CA over mTLS and validate it.
	caResp, err := FetchPeerCA(ctx, peerCfg)
	if err != nil {
		t.Fatalf("FetchPeerCA: %v", err)
	}
	if cert, err := ValidatePeerCACert([]byte(caResp.CertPEM), "tunneler", time.Now()); err != nil || CertSHA256Hex(cert) != caResp.Fingerprint {
		t.Fatalf("ValidatePeerCACert failed: cert=%v err=%v", cert, err)
	}

	// 2. Add a route remotely via --on RPC (POST /v1/routes/add).
	addResp, err := AddPeerRoute(ctx, peerCfg, AddRouteRequest{
		Name:   "slot2",
		Target: backend.URL,
	})
	if err != nil {
		t.Fatalf("AddPeerRoute: %v", err)
	}
	if addResp.Route.Host != "slot2.mac-studio.tunneler" || addResp.Route.Status != "up" {
		t.Fatalf("unexpected AddPeerRoute response: %+v", addResp)
	}

	// 3. Verify ListPeerRoutes returns the live route.
	listResp, err := ListPeerRoutes(ctx, peerCfg)
	if err != nil || !listResp.Running || len(listResp.Routes) != 1 || listResp.Routes[0].Name != "slot2" {
		t.Fatalf("unexpected ListPeerRoutes: resp=%+v err=%v", listResp, err)
	}

	// 4. Make an actual end-to-end verified HTTPS request using the fetched Root CA!
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(caResp.CertPEM)) {
		t.Fatalf("failed to load peer Root CA into CertPool")
	}
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "slot2.mac-studio.tunneler",
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, httpsAddr)
			},
		},
	}
	resp, err := httpsClient.Get("https://slot2.mac-studio.tunneler/")
	if err != nil {
		t.Fatalf("verified HTTPS request failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(bodyBytes) != "hello-from-backend:slot2.mac-studio.tunneler" {
		t.Fatalf("HTTPS response status=%d body=%q", resp.StatusCode, string(bodyBytes))
	}

	// 5. Remove route remotely via POST /v1/routes/remove and confirm 404.
	rmResp, err := RemovePeerRoutes(ctx, peerCfg, RemoveRouteRequest{Names: []string{"slot2"}})
	if err != nil || len(rmResp.Removed) != 1 {
		t.Fatalf("RemovePeerRoutes failed: resp=%+v err=%v", rmResp, err)
	}
	resp2, err := httpsClient.Get("https://slot2.mac-studio.tunneler/")
	if err != nil {
		t.Fatalf("HTTPS request after remove failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after remove, got %d", resp2.StatusCode)
	}

	// 6. Test PID auto-expiry in Manager: add a PID-bound route, kill PID, verify pruning!
	if _, _, err := routeStore.UpsertRoute(ctx, Route{
		Name:   "ephemeral",
		Target: backend.URL,
		PID:    4242,
	}); err != nil {
		t.Fatalf("UpsertRoute(ephemeral): %v", err)
	}
	mgr.TriggerReconcile()
	waitUntil(t, 2*time.Second, func() bool {
		return len(mgr.Snapshot().Routes) == 1
	}, "ephemeral route to appear")

	// Simulate owning process exiting.
	pidAlive.Store(false)
	waitUntil(t, 2*time.Second, func() bool {
		return len(mgr.Snapshot().Routes) == 0
	}, "ephemeral route to auto-prune after PID exit")

	cancel()
	select {
	case err := <-mgrDone:
		if err != nil {
			t.Fatalf("manager exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("manager did not shut down cleanly")
	}
}

func makeTestCA(t *testing.T, permitted []string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: "Test CA"},
		NotBefore:                   time.Now().Add(-time.Hour),
		NotAfter:                    time.Now().Add(24 * time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		PermittedDNSDomainsCritical: len(permitted) > 0,
		PermittedDNSDomains:         permitted,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test CA: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func readFileBytes(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestSNIMuxListenerZeroMITMPassthrough(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Independent CAs for local machine and remote peer.
	localCA, err := EnsureLocalCA(filepath.Join(t.TempDir(), "local-tls"), "macbook", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA local: %v", err)
	}
	remoteCA, err := EnsureLocalCA(filepath.Join(t.TempDir(), "remote-tls"), "studio", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA remote: %v", err)
	}

	// Remote peer HTTPS proxy (presents remoteCA's cert directly).
	remoteLn, err := tls.Listen("tcp", "127.0.0.1:0", TLSConfig(remoteCA))
	if err != nil {
		t.Fatalf("remote tls.Listen: %v", err)
	}
	defer remoteLn.Close()
	remoteSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "remote:%s", r.Host)
		}),
	}
	go func() { _ = remoteSrv.Serve(remoteLn) }()
	defer remoteSrv.Close()

	// Local HTTPS listener wrapped in SNIMuxListener with remote passthrough rule.
	rawLocalLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local net.Listen: %v", err)
	}
	mux := NewSNIMuxListener(ctx, rawLocalLn, map[string]string{
		"demo.studio.tunneler": remoteLn.Addr().String(),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	localTLSLn := tls.NewListener(mux, TLSConfig(localCA))
	defer localTLSLn.Close()
	localSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "local:%s", r.Host)
		}),
	}
	go func() { _ = localSrv.Serve(localTLSLn) }()
	defer localSrv.Close()

	makeClient := func(rootPEM []byte, serverName string) *http.Client {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootPEM) {
			t.Fatalf("append root PEM")
		}
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pool,
					ServerName: serverName,
				},
				DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(dCtx, network, rawLocalLn.Addr().String())
				},
			},
			Timeout: 3 * time.Second,
		}
	}

	// 1. Remote SNI routed through local listener must present remoteCA (zero MITM!).
	remoteClient := makeClient(remoteCA.RootCertPEM(), "demo.studio.tunneler")
	resp, err := remoteClient.Get("https://demo.studio.tunneler/")
	if err != nil {
		t.Fatalf("GET remote via SNI passthrough failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "remote:demo.studio.tunneler" {
		t.Fatalf("remote passthrough = %d %q, want 200 remote:demo.studio.tunneler", resp.StatusCode, string(body))
	}

	// 2. Local SNI must still terminate locally with localCA.
	localClient := makeClient(localCA.RootCertPEM(), "app.macbook.tunneler")
	resp2, err := localClient.Get("https://app.macbook.tunneler/")
	if err != nil {
		t.Fatalf("GET local route failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "local:app.macbook.tunneler" {
		t.Fatalf("local route = %d %q, want 200 local:app.macbook.tunneler", resp2.StatusCode, string(body2))
	}

	// 3. Clearing remote targets stops forwarding demo.studio.tunneler to remote.
	mux.SetRemoteTargets(nil)
	localClientForDemo := makeClient(localCA.RootCertPEM(), "demo.studio.tunneler")
	resp3, err := localClientForDemo.Get("https://demo.studio.tunneler/")
	if err != nil {
		t.Fatalf("GET after clearing remote targets failed: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if string(body3) != "local:demo.studio.tunneler" {
		t.Fatalf("after clear expected local termination, got %q", string(body3))
	}
}

func TestManagerPeerSyncAndLoopbackHosts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	authStore := authpeer.NewStore(filepath.Join(dir, "agent.json"))
	_, _, _, err := authStore.EnsureIdentityPEM(ctx, "macbook")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	if _, err := authStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "studio",
		Address:     "100.101.168.60:47391",
		Fingerprint: "deadbeef1234",
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	routeStore := NewConfigStore(filepath.Join(dir, "routes.json"))
	if err := routeStore.saveUnlocked(Config{Listen: listenAddr}); err != nil {
		t.Fatalf("seed routes: %v", err)
	}
	if _, _, err := routeStore.UpsertRoute(ctx, Route{Name: "localapp", Target: "http://127.0.0.1:8080"}); err != nil {
		t.Fatalf("UpsertRoute: %v", err)
	}
	dnsStore := localdns.NewConfigStore(filepath.Join(dir, "dns.json"))

	var remoteEnabled atomic.Bool
	remoteEnabled.Store(true)

	var cbMu sync.Mutex
	var gotHosts map[string]struct{}

	mgr := &Manager{
		ConfigStore:        routeStore,
		DNSStore:           dnsStore,
		AuthStore:          authStore,
		TLSDir:             filepath.Join(dir, "tls"),
		StatePath:          filepath.Join(dir, "routes-state.json"),
		SelfHostname:       "macbook",
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		TailscaleStatus:    func(context.Context) *authpeer.TailscaleNetworkStatus { return nil },
		DiscoverIPs:        func() []netip.Addr { return nil },
		InspectFwd:         func(context.Context) (bool, bool, string) { return false, false, "" },
		ProbeUpstreamFn:    func(context.Context, string) bool { return true },
		ConfigPollInterval: 50 * time.Millisecond,
		PeerSyncInterval:   60 * time.Millisecond,
		ListPeerRoutesFn: func(_ context.Context, _ authpeer.PeerConfig) (*PeerRoutesResponse, error) {
			var routes []ActiveRoute
			if remoteEnabled.Load() {
				routes = []ActiveRoute{{Name: "demo", Host: "demo.studio.tunneler"}}
			}
			return &PeerRoutesResponse{
				Hostname:  "studio",
				Running:   true,
				ProxyPort: 15443,
				Routes:    routes,
			}, nil
		},
		OnLoopbackRoutesChanged: func(hosts map[string]struct{}) {
			cbMu.Lock()
			defer cbMu.Unlock()
			gotHosts = make(map[string]struct{}, len(hosts))
			for k := range hosts {
				gotHosts[k] = struct{}{}
			}
		},
	}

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
		t.Fatal("manager did not become ready")
	}

	// Simulate port 443 public port so publishLoopbackHosts includes local + synced peer routes.
	mgr.mu.Lock()
	mgr.publicPort = DefaultHTTPSPort
	mgr.mu.Unlock()
	mgr.refreshSNITargetsAndDNS()

	waitUntil(t, 2*time.Second, func() bool {
		cbMu.Lock()
		defer cbMu.Unlock()
		_, hasLocal := gotHosts["localapp.macbook.tunneler"]
		_, hasRemote := gotHosts["demo.studio.tunneler"]
		return hasLocal && hasRemote
	}, "loopback hosts containing both local and remote routes")

	// Verify SNI mux target points to peer Tailscale IP:15443.
	mgr.mu.Lock()
	target := mgr.remoteTargets["demo.studio.tunneler"]
	mgr.mu.Unlock()
	if target != "100.101.168.60:15443" {
		t.Fatalf("remote target = %q, want 100.101.168.60:15443", target)
	}

	// Removing remote route clears it from loopback hosts.
	remoteEnabled.Store(false)
	waitUntil(t, 2*time.Second, func() bool {
		cbMu.Lock()
		defer cbMu.Unlock()
		_, hasLocal := gotHosts["localapp.macbook.tunneler"]
		_, hasRemote := gotHosts["demo.studio.tunneler"]
		return hasLocal && !hasRemote
	}, "remote route removed from loopback hosts")
}

func TestProxyHTMLAndPlainTextErrorPages(t *testing.T) {
	// Reserve an unreachable loopback port for deterministic 502 testing.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	proxy := NewProxy(nil)
	proxy.UpdateRoutes([]Route{
		{Name: "demo", Target: "http://" + deadAddr},
	}, "clarks-mac-studio", "tunneler", false, nil)
	proxy.UpdateDisplayRoutes(443, []ActiveRoute{
		{Name: "demo", Host: "demo.clarks-mac-studio.tunneler", URL: "https://demo.clarks-mac-studio.tunneler", Status: "down"},
	})

	// 1. Browser 404 gets escaped HTML with active routes and no internal targets leaked.
	reqHTML := httptest.NewRequest(http.MethodGet, "https://slot1.clarks-mac-studio.tunneler/dev/style-guide", nil)
	reqHTML.Host = "slot1.clarks-mac-studio.tunneler"
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, reqHTML)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("HTML 404 status = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("HTML 404 Content-Type = %q, want text/html", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp == "" {
		t.Fatalf("HTML 404 missing Content-Security-Policy header")
	}
	body := rec.Body.String()
	for _, want := range []string{
		"slot1.clarks-mac-studio.tunneler",
		"clarks-mac-studio",
		"https://demo.clarks-mac-studio.tunneler",
		"tunneler route add slot1 &lt;port&gt; --on clarks-mac-studio",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("HTML 404 missing %q\nbody:\n%s", want, body)
		}
	}
	if strings.Contains(body, deadAddr) {
		t.Fatalf("HTML 404 leaked internal upstream address %q", deadAddr)
	}

	// 2. Crafted Host header is HTML-escaped (no reflected XSS).
	reqXSS := httptest.NewRequest(http.MethodGet, "https://example.tunneler/", nil)
	reqXSS.Host = "<script>alert(1)</script>.tunneler"
	reqXSS.Header.Set("Accept", "text/html")
	recXSS := httptest.NewRecorder()
	proxy.ServeHTTP(recXSS, reqXSS)
	if strings.Contains(recXSS.Body.String(), "<script>alert(1)</script>") {
		t.Fatalf("HTML 404 did not escape Host header")
	}

	// 3. CLI / curl 404 gets plain text.
	reqPlain := httptest.NewRequest(http.MethodGet, "https://slot1.clarks-mac-studio.tunneler/", nil)
	reqPlain.Host = "slot1.clarks-mac-studio.tunneler"
	reqPlain.Header.Set("Accept", "*/*")
	recPlain := httptest.NewRecorder()
	proxy.ServeHTTP(recPlain, reqPlain)
	if ct := recPlain.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("plain 404 Content-Type = %q, want text/plain", ct)
	}

	// 4. Browser 502 gets HTML without leaking internal upstream address.
	req502 := httptest.NewRequest(http.MethodGet, "https://demo.clarks-mac-studio.tunneler/", nil)
	req502.Host = "demo.clarks-mac-studio.tunneler"
	req502.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec502 := httptest.NewRecorder()
	proxy.ServeHTTP(rec502, req502)
	if rec502.Code != http.StatusBadGateway {
		t.Fatalf("HTML 502 status = %d, want 502", rec502.Code)
	}
	if ct := rec502.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("HTML 502 Content-Type = %q, want text/html", ct)
	}
	if strings.Contains(rec502.Body.String(), deadAddr) {
		t.Fatalf("HTML 502 leaked internal upstream address %q", deadAddr)
	}
	if !strings.Contains(rec502.Body.String(), "demo.clarks-mac-studio.tunneler") {
		t.Fatalf("HTML 502 missing hostname")
	}
}

func TestSNIMuxZoneFallbackPassthrough(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	localCA, err := EnsureLocalCA(filepath.Join(t.TempDir(), "local-tls"), "macbook", "tunneler")
	if err != nil {
		t.Fatalf("local EnsureLocalCA: %v", err)
	}
	remoteCA, err := EnsureLocalCA(filepath.Join(t.TempDir(), "remote-tls"), "studio", "tunneler")
	if err != nil {
		t.Fatalf("remote EnsureLocalCA: %v", err)
	}

	// Remote peer proxy has NO routes registered; browser should still reach its 404 HTML page.
	remoteProxy := NewProxy(nil)
	remoteProxy.UpdateRoutes(nil, "studio", "tunneler", false, nil)
	remoteLn, err := tls.Listen("tcp", "127.0.0.1:0", TLSConfig(remoteCA))
	if err != nil {
		t.Fatalf("remote tls.Listen: %v", err)
	}
	remoteSrv := &http.Server{Handler: remoteProxy}
	go func() { _ = remoteSrv.Serve(remoteLn) }()
	defer func() {
		_ = remoteSrv.Close()
		_ = remoteLn.Close()
	}()

	localProxy := NewProxy(nil)
	localProxy.UpdateRoutes(nil, "macbook", "tunneler", false, nil)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local net.Listen: %v", err)
	}
	mux := NewSNIMuxListener(ctx, rawLn, nil, nil)
	mux.SetRemoteZones(map[string]string{
		"studio.tunneler": remoteLn.Addr().String(),
	})
	localSrv := &http.Server{Handler: localProxy}
	go func() { _ = localSrv.Serve(tls.NewListener(mux, TLSConfig(localCA))) }()
	defer func() {
		_ = localSrv.Close()
		_ = mux.Close()
	}()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(localCA.RootCertPEM())
	pool.AppendCertsFromPEM(remoteCA.RootCertPEM())

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dialCtx, network, rawLn.Addr().String())
			},
		},
	}

	// Unregistered subdomain under remote zone splices straight to remote peer's proxy.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://slot1.studio.tunneler/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Accept", "text/html")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET slot1.studio.tunneler: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || !strings.Contains(resp.TLS.PeerCertificates[0].Issuer.CommonName, "studio") {
		t.Fatalf("expected remote studio CA cert via zero-MITM zone passthrough, got %+v", resp.TLS)
	}
	if !strings.Contains(string(bodyBytes), "studio") {
		t.Fatalf("expected studio 404 HTML page, got: %s", string(bodyBytes))
	}
}

func TestManagerZoneSyncSecurityAndStaleForwarderProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	dir := t.TempDir()
	authStore := authpeer.NewStore(filepath.Join(dir, "agent.json"))
	if _, _, _, err := authStore.EnsureIdentityPEM(ctx, "macbook"); err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	if _, err := authStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "studio",
		Address:     "100.101.168.60:47391",
		Fingerprint: "deadbeef1234",
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	routeStore := NewConfigStore(filepath.Join(dir, "routes.json"))
	if err := routeStore.saveUnlocked(Config{Listen: listenAddr}); err != nil {
		t.Fatalf("seed routes: %v", err)
	}
	dnsStore := localdns.NewConfigStore(filepath.Join(dir, "dns.json"))

	var cbMu sync.Mutex
	var gotZones map[string]struct{}

	mgr := &Manager{
		ConfigStore:        routeStore,
		DNSStore:           dnsStore,
		AuthStore:          authStore,
		TLSDir:             filepath.Join(dir, "tls"),
		StatePath:          filepath.Join(dir, "routes-state.json"),
		SelfHostname:       "macbook",
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		TailscaleStatus:    func(context.Context) *authpeer.TailscaleNetworkStatus { return nil },
		DiscoverIPs:        func() []netip.Addr { return nil },
		InspectFwd:         func(context.Context) (bool, bool, string) { return false, false, "" },
		ProbeUpstreamFn:    func(context.Context, string) bool { return true },
		ConfigPollInterval: 50 * time.Millisecond,
		PeerSyncInterval:   60 * time.Millisecond,
		ListPeerRoutesFn: func(_ context.Context, _ authpeer.PeerConfig) (*PeerRoutesResponse, error) {
			// Peer has 0 legitimate routes, plus tries to advertise a spoofed route in self's zone.
			return &PeerRoutesResponse{
				Hostname:  "studio",
				PeerLabel: "studio",
				Domain:    "tunneler",
				Running:   true,
				ProxyPort: 15443,
				Routes: []ActiveRoute{
					{Name: "evil", Host: "evil.macbook.tunneler"},
				},
			}, nil
		},
		OnLoopbackZonesChanged: func(zones map[string]struct{}) {
			cbMu.Lock()
			defer cbMu.Unlock()
			gotZones = make(map[string]struct{}, len(zones))
			for k := range zones {
				gotZones[k] = struct{}{}
			}
		},
	}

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
		t.Fatal("manager did not become ready")
	}

	mgr.mu.Lock()
	mgr.publicPort = DefaultHTTPSPort
	mgr.mu.Unlock()
	mgr.refreshSNITargetsAndDNS()

	waitUntil(t, 2*time.Second, func() bool {
		cbMu.Lock()
		defer cbMu.Unlock()
		_, hasSelf := gotZones["macbook.tunneler"]
		_, hasPeer := gotZones["studio.tunneler"]
		return hasSelf && hasPeer
	}, "loopback zones containing self and peer even with 0 peer routes")

	// Spoofed route in self's zone must have been rejected.
	mgr.mu.Lock()
	_, spoofed := mgr.remoteTargets["evil.macbook.tunneler"]
	zoneTarget := mgr.remoteZones["studio.tunneler"]
	mgr.mu.Unlock()
	if spoofed {
		t.Fatalf("peer was allowed to hijack evil.macbook.tunneler")
	}
	if zoneTarget != "100.101.168.60:15443" {
		t.Fatalf("remoteZones[studio.tunneler] = %q, want 100.101.168.60:15443", zoneTarget)
	}

	// Simulate unreachable 127.0.0.1:443 (e.g. stale forwarder binary): loopback zones must clear.
	mgr.mu.Lock()
	mgr.hasLocal443 = false
	mgr.mu.Unlock()
	mgr.publishLoopbackHosts()
	waitUntil(t, 2*time.Second, func() bool {
		cbMu.Lock()
		defer cbMu.Unlock()
		return len(gotZones) == 0
	}, "loopback zones cleared when local 443 is unreachable")
}

func TestValidatePeerCACertHardeningAndListSymlinks(t *testing.T) {
	tlsDir := filepath.Join(t.TempDir(), "tls")
	ca, err := EnsureLocalCA(tlsDir, "macbook", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA: %v", err)
	}
	// Newly generated root CA must have ExcludedIPRanges and ExtKeyUsageServerAuth.
	if len(ca.RootCert().ExcludedIPRanges) != 2 {
		t.Fatalf("expected 2 ExcludedIPRanges (IPv4+IPv6) on new root CA, got %d", len(ca.RootCert().ExcludedIPRanges))
	}
	hasServerAuth := false
	for _, eku := range ca.RootCert().ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
		}
	}
	if !hasServerAuth {
		t.Fatalf("expected ExtKeyUsageServerAuth on new root CA, got %v", ca.RootCert().ExtKeyUsage)
	}

	makeCustomCA := func(mutate func(*x509.Certificate)) []byte {
		key, kErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kErr != nil {
			t.Fatalf("GenerateKey: %v", kErr)
		}
		tmpl := &x509.Certificate{
			SerialNumber:                big.NewInt(42),
			Subject:                     pkix.Name{CommonName: "test-peer-ca"},
			NotBefore:                   time.Now().Add(-time.Hour),
			NotAfter:                    time.Now().Add(24 * time.Hour),
			KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid:       true,
			IsCA:                        true,
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         []string{".tunneler", "tunneler"},
		}
		mutate(tmpl)
		der, cErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if cErr != nil {
			t.Fatalf("CreateCertificate: %v", cErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	// Non-critical Name Constraints must be rejected.
	nonCritical := makeCustomCA(func(c *x509.Certificate) {
		c.PermittedDNSDomainsCritical = false
	})
	if _, err := ValidatePeerCACert(nonCritical, "tunneler", time.Now()); err == nil {
		t.Fatalf("expected ValidatePeerCACert to reject non-critical Name Constraints")
	}

	// PermittedIPRanges must be rejected.
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/8")
	withPermittedIP := makeCustomCA(func(c *x509.Certificate) {
		c.PermittedIPRanges = []*net.IPNet{ipNet}
	})
	if _, err := ValidatePeerCACert(withPermittedIP, "tunneler", time.Now()); err == nil {
		t.Fatalf("expected ValidatePeerCACert to reject PermittedIPRanges")
	}

	// ListPeerCAs must skip symlinks and invalid/unconstrained certs.
	peersDir := filepath.Join(tlsDir, "peers")
	if err := os.MkdirAll(peersDir, 0o700); err != nil {
		t.Fatalf("mkdir peers: %v", err)
	}
	if err := os.WriteFile(filepath.Join(peersDir, "noncritical.pem"), nonCritical, 0o644); err != nil {
		t.Fatalf("write noncritical: %v", err)
	}
	// Symlink to valid root CA must still be skipped.
	if err := os.Symlink(ca.RootCertPath(), filepath.Join(peersDir, "symlink.pem")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// Valid peer CA saved properly must be listed.
	if _, err := SavePeerCA(tlsDir, ca.RootCertPEM(), "tunneler"); err != nil {
		t.Fatalf("SavePeerCA: %v", err)
	}
	listed, err := ListPeerCAs(tlsDir)
	if err != nil {
		t.Fatalf("ListPeerCAs: %v", err)
	}
	if len(listed) != 1 || listed[0].Fingerprint != ca.Fingerprint() {
		t.Fatalf("ListPeerCAs = %+v, want only the 1 valid regular peer CA", listed)
	}
}

func TestProxyTransportReuseAndMisdirectedRequest(t *testing.T) {
	proxy := NewProxy(nil)
	routes := []Route{
		{Name: "app", Target: "http://127.0.0.1:18080"},
	}
	proxy.UpdateRoutes(routes, "macbook", "tunneler", false, nil)

	e1 := proxy.snap.Load().byHost["app.macbook.tunneler"]
	if e1 == nil || e1.transport == nil {
		t.Fatalf("expected route entry with transport")
	}

	// Reloading identical route must reuse the same entry/transport pointer.
	proxy.UpdateRoutes(routes, "macbook", "tunneler", false, nil)
	e2 := proxy.snap.Load().byHost["app.macbook.tunneler"]
	if e2 != e1 || e2.transport != e1.transport {
		t.Fatalf("expected unchanged route to reuse transport across reload")
	}

	// Changing target must replace the entry/transport.
	proxy.UpdateRoutes([]Route{{Name: "app", Target: "http://127.0.0.1:18081"}}, "macbook", "tunneler", false, nil)
	e3 := proxy.snap.Load().byHost["app.macbook.tunneler"]
	if e3 == e1 || e3.transport == e1.transport {
		t.Fatalf("expected changed route target to allocate a fresh transport")
	}

	// SNI != Host mismatch over TLS must return 421 Misdirected Request.
	req := httptest.NewRequest(http.MethodGet, "https://app.macbook.tunneler/", nil)
	req.Host = "app.macbook.tunneler"
	req.TLS = &tls.ConnectionState{ServerName: "other.macbook.tunneler"}
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("SNI/Host mismatch status = %d, want 421", rec.Code)
	}
}

func TestPeekClientHelloSNIMultiRecord(t *testing.T) {
	// Capture a real ClientHello generated by crypto/tls.
	clientConn, serverConn := net.Pipe()
	var helloBuf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		var hdr [5]byte
		if _, err := io.ReadFull(serverConn, hdr[:]); err != nil {
			return
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		payload := make([]byte, n)
		if _, err := io.ReadFull(serverConn, payload); err != nil {
			return
		}
		helloBuf.Write(hdr[:])
		helloBuf.Write(payload)
		_ = serverConn.Close()
	}()
	tc := tls.Client(clientConn, &tls.Config{ServerName: "slot1.studio.tunneler", InsecureSkipVerify: true})
	_ = tc.Handshake()
	_ = tc.Close()
	<-readDone

	raw := helloBuf.Bytes()
	if len(raw) < 20 {
		t.Fatalf("captured ClientHello too short: %d bytes", len(raw))
	}
	payload := raw[5:]
	split := len(payload) / 2

	// Re-frame the single ClientHello handshake payload across two TLS handshake records.
	var multi bytes.Buffer
	writeRec := func(chunk []byte) {
		multi.Write([]byte{0x16, 0x03, 0x01, byte(len(chunk) >> 8), byte(len(chunk))})
		multi.Write(chunk)
	}
	writeRec(payload[:split])
	writeRec(payload[split:])

	pClient, pServer := net.Pipe()
	go func() {
		_, _ = pClient.Write(multi.Bytes())
		_ = pClient.Close()
	}()
	defer pServer.Close()

	gotSNI, replayConn, err := PeekClientHelloSNI(pServer, time.Second)
	if err != nil {
		t.Fatalf("PeekClientHelloSNI across 2 records failed: %v", err)
	}
	if gotSNI != "slot1.studio.tunneler" {
		t.Fatalf("SNI = %q, want slot1.studio.tunneler", gotSNI)
	}
	replayed, err := io.ReadAll(replayConn)
	if err != nil {
		t.Fatalf("read replayed bytes: %v", err)
	}
	if !bytes.Equal(replayed, multi.Bytes()) {
		t.Fatalf("replayed bytes mismatch: got %d, want %d", len(replayed), multi.Len())
	}
}

func TestPeerServerHardening(t *testing.T) {
	dir := t.TempDir()
	store := NewConfigStore(filepath.Join(dir, "routes.json"))
	dnsStore := localdns.NewConfigStore(filepath.Join(dir, "dns.json"))

	// Seed a live PID-owned local route using our own PID.
	if _, _, err := store.UpsertRoute(t.Context(), Route{
		Name:   "owned",
		Target: "http://127.0.0.1:9000",
		PID:    os.Getpid(),
	}); err != nil {
		t.Fatalf("seed owned route: %v", err)
	}

	ps := &PeerServer{
		Manager:     &Manager{lastState: RuntimeState{Domain: "tunneler", PeerLabel: "studio"}},
		ConfigStore: store,
		DNSStore:    dnsStore,
		Hostname:    "studio",
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	// 1. Non-loopback remote target must fail with 400 Bad Request.
	body1, _ := json.Marshal(AddRouteRequest{
		Name:   "ssrf",
		Target: "http://100.64.0.9:8080",
	})
	req1 := httptest.NewRequest(http.MethodPost, "/v1/routes/add", bytes.NewReader(body1))
	rec1 := httptest.NewRecorder()
	ps.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback target status = %d, want 400 (body=%s)", rec1.Code, rec1.Body.String())
	}

	// 2. Overwriting a live PID-owned route must fail with 409 Conflict (route_locked).
	body2, _ := json.Marshal(AddRouteRequest{
		Name:   "owned",
		Target: "http://127.0.0.1:9999",
	})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/routes/add", bytes.NewReader(body2))
	rec2 := httptest.NewRecorder()
	ps.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("overwrite PID-owned route status = %d, want 409 (body=%s)", rec2.Code, rec2.Body.String())
	}
	if !strings.Contains(rec2.Body.String(), "route_locked") {
		t.Fatalf("expected route_locked error code, got %s", rec2.Body.String())
	}
}

func TestSyncPeerRoutesRejectsSpoofedMetadataAndApex(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	authStore := authpeer.NewStore(filepath.Join(dir, "agent.json"))
	if _, _, _, err := authStore.EnsureIdentityPEM(ctx, "macbook"); err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	if _, err := authStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "studio",
		Address:     "100.101.168.60:47391",
		Fingerprint: "deadbeef1234",
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	mgr := &Manager{
		AuthStore: authStore,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		domain:    "tunneler",
		peerLabel: "macbook",
		ListPeerRoutesFn: func(_ context.Context, _ authpeer.PeerConfig) (*PeerRoutesResponse, error) {
			return &PeerRoutesResponse{
				Hostname:  "evil-peer",
				PeerLabel: "macbook", // Spoofed self label!
				Domain:    "evil.com",
				Running:   true,
				ProxyPort: 15443,
				Routes: []ActiveRoute{
					{Name: "apex", Host: "studio.tunneler"},        // Bare zone apex hijack!
					{Name: "spoof", Host: "app.macbook.tunneler"},  // Wrong zone!
					{Name: "legit", Host: "slot1.studio.tunneler"}, // Valid strict subdomain!
				},
			}, nil
		},
	}

	mgr.syncPeerRoutes(ctx, nil)

	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if _, bad := mgr.remoteZones["macbook.tunneler"]; bad {
		t.Fatalf("spoofed PeerLabel allowed peer to register macbook.tunneler zone")
	}
	if _, bad := mgr.remoteZones["macbook.evil.com"]; bad {
		t.Fatalf("spoofed Domain allowed peer to register macbook.evil.com zone")
	}
	if got := mgr.remoteZones["studio.tunneler"]; got != "100.101.168.60:15443" {
		t.Fatalf("expected local peer metadata zone studio.tunneler -> 100.101.168.60:15443, got %q", got)
	}
	if _, bad := mgr.remoteTargets["studio.tunneler"]; bad {
		t.Fatalf("bare zone apex host must not be accepted in remoteTargets")
	}
	if _, bad := mgr.remoteTargets["app.macbook.tunneler"]; bad {
		t.Fatalf("cross-zone host must not be accepted in remoteTargets")
	}
	if got := mgr.remoteTargets["slot1.studio.tunneler"]; got != "100.101.168.60:15443" {
		t.Fatalf("expected valid subdomain slot1.studio.tunneler -> 100.101.168.60:15443, got %q", got)
	}
}

func TestProbeTLSAddrWithCA(t *testing.T) {
	ctx := t.Context()
	goodCA, err := EnsureLocalCA(filepath.Join(t.TempDir(), "good"), "macbook", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA(good): %v", err)
	}
	otherCA, err := EnsureLocalCA(filepath.Join(t.TempDir(), "other"), "macbook", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA(other): %v", err)
	}

	// Listener backed by goodCA must pass probe with goodCA and fail probe with otherCA.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", TLSConfig(goodCA))
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	if !probeTLSAddrWithCA(ctx, ln.Addr().String(), "macbook", "tunneler", goodCA.RootCert()) {
		t.Fatalf("expected probeTLSAddrWithCA to succeed against matching LocalCA")
	}
	if probeTLSAddrWithCA(ctx, ln.Addr().String(), "macbook", "tunneler", otherCA.RootCert()) {
		t.Fatalf("expected probeTLSAddrWithCA to fail against unrelated CA")
	}
}
