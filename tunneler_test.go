package tunneler_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"
	"k8s.io/client-go/rest"

	"github.com/mtsaas/tunneler"
	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/clientauth"
	"github.com/mtsaas/tunneler/internal/coordinator"
	"github.com/mtsaas/tunneler/internal/exit"
	"github.com/mtsaas/tunneler/internal/kube"
	"github.com/mtsaas/tunneler/internal/tcp"
	"github.com/mtsaas/tunneler/internal/tunnel"
)

func testJWT(exp time.Time) string {
	payload, _ := json.Marshal(map[string]int64{"exp": exp.Unix()})
	return "h." + base64.RawURLEncoding.EncodeToString(payload) + ".s"
}

func TestOpenValidationAndStateAuth(t *testing.T) {
	ctx := t.Context()

	t.Run("missing server with TokenFunc", func(t *testing.T) {
		t.Setenv("TUNNELER_SERVER", "")
		_, err := tunneler.Open(ctx, tunneler.Options{
			TokenFunc: func(context.Context) (string, error) { return "tok", nil },
		})
		if !errors.Is(err, tunneler.ErrNoServer) {
			t.Fatalf("err = %v, want ErrNoServer", err)
		}
	})

	t.Run("missing state file yields ErrNoServer", func(t *testing.T) {
		t.Setenv("TUNNELER_SERVER", "")
		_, err := tunneler.Open(ctx, tunneler.Options{
			StatePath: filepath.Join(t.TempDir(), "missing.json"),
		})
		if !errors.Is(err, tunneler.ErrNoServer) {
			t.Fatalf("err = %v, want ErrNoServer", err)
		}
	})

	t.Run("state file with expired token and no refresh yields ErrNotLoggedIn", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "tunneler", "config.json")
		unlock, err := clientauth.LockState(ctx, statePath)
		if err != nil {
			t.Fatal(err)
		}
		state := clientauth.State{
			Server:     "https://coord.example",
			IDToken:    testJWT(time.Now().Add(-time.Hour)),
			Generation: "gen-1",
		}
		if err := clientauth.WriteState(statePath, &state); err != nil {
			unlock()
			t.Fatal(err)
		}
		unlock()

		_, err = tunneler.Open(ctx, tunneler.Options{StatePath: statePath})
		if !errors.Is(err, tunneler.ErrNotLoggedIn) {
			t.Fatalf("err = %v, want ErrNotLoggedIn", err)
		}
	})

	t.Run("state file refreshes expired token using custom HTTPClient", func(t *testing.T) {
		fresh := testJWT(time.Now().Add(time.Hour))
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/auth/config":
				_ = json.NewEncoder(w).Encode(api.AuthConfig{Issuer: srv.URL + "/oidc", ClientID: "app"})
			case "/oidc/.well-known/openid-configuration":
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer":                 srv.URL + "/oidc",
					"authorization_endpoint": srv.URL + "/authorize",
					"token_endpoint":         srv.URL + "/token",
					"jwks_uri":               srv.URL + "/keys",
				})
			case "/token":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "access",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"id_token":      fresh,
					"refresh_token": "refresh-2",
				})
			case "/v1/auth/status":
				if r.Header.Get("Authorization") != "Bearer "+fresh {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(api.AuthStatus{Username: "alice@example.com"})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		statePath := filepath.Join(t.TempDir(), "tunneler", "config.json")
		unlock, err := clientauth.LockState(ctx, statePath)
		if err != nil {
			t.Fatal(err)
		}
		state := clientauth.State{
			Server:       srv.URL,
			Issuer:       srv.URL + "/oidc",
			ClientID:     "app",
			IDToken:      testJWT(time.Now().Add(-time.Hour)),
			RefreshToken: "refresh-1",
			Generation:   "gen-1",
		}
		if err := clientauth.WriteState(statePath, &state); err != nil {
			unlock()
			t.Fatal(err)
		}
		unlock()

		c, err := tunneler.Open(ctx, tunneler.Options{
			StatePath:  statePath,
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer c.Close()

		st, err := c.AuthStatus(ctx)
		if err != nil {
			t.Fatalf("AuthStatus: %v", err)
		}
		if st.Username != "alice@example.com" {
			t.Fatalf("Username = %q, want alice@example.com", st.Username)
		}
	})
}

func TestTCPSessionEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// 1. Private TCP echo server inside the cluster.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// 2. Private HTTP server exposed via kind=tcp (no local port needed on client).
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from private http %s", r.URL.Path)
	}))
	defer httpTarget.Close()

	cfg := &coordinator.Config{
		Database:         filepath.Join(t.TempDir(), "tunneler.db"),
		SessionTTL:       coordinator.Duration(time.Hour),
		InsecureExitAuth: true,
		Admins:           []string{"admins"},
		Grants: []coordinator.Grant{
			{User: "alice@example.com", Labels: map[string]string{"cluster": "prod", "kind": "tcp"}},
		},
	}
	auth := func(_ context.Context, token string) (*coordinator.Identity, error) {
		switch token {
		case "alice":
			return &coordinator.Identity{Subject: "1", Username: "alice@example.com", Groups: []string{"admins"}}, nil
		default:
			return nil, errors.New("bad token")
		}
	}
	quiet := slog.New(slog.DiscardHandler)
	var auditBuf auditBuffer
	coord, err := coordinator.New(cfg, auth, quiet, slog.NewJSONHandler(&auditBuf, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer coord.Close()
	httpSrv := httptest.NewServer(coord.Handler())
	defer httpSrv.Close()

	exitCfgPath := filepath.Join(t.TempDir(), "exit.json")
	rawExitCfg, _ := json.Marshal(exit.Config{Services: []exit.ServiceConfig{
		{
			Name:   "echo",
			Kind:   "tcp",
			TCP:    tcp.Config{Address: echoLn.Addr().String()},
			Labels: map[string]string{"app": "echo"},
		},
		{
			Name:   "internal-web",
			Kind:   "tcp",
			TCP:    tcp.Config{Address: httpTarget.Listener.Addr().String()},
			Labels: map[string]string{"app": "web"},
		},
	}})
	if err := os.WriteFile(exitCfgPath, rawExitCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	agent := &exit.Agent{Server: httpSrv.URL, Cluster: "prod", Log: quiet}
	if err := agent.LoadConfig(exitCfgPath); err != nil {
		t.Fatal(err)
	}
	agentCtx, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	go agent.Run(agentCtx)

	client, err := tunneler.Open(ctx, tunneler.Options{
		Server:    httpSrv.URL,
		TokenFunc: func(context.Context) (string, error) { return "alice", nil },
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer client.Close()

	// Wait until both TCP services are advertised as ready.
	for ctx.Err() == nil {
		clusters, err := client.Services(ctx)
		if err == nil && len(clusters) == 1 && len(clusters[0].Services) == 2 &&
			clusters[0].Services[0].Ready && clusters[0].Services[1].Ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Ambiguous selector should return ErrAmbiguous with matches.
	if _, err := client.TCP(ctx, tunneler.Selector{"cluster": "prod"}); !errors.Is(err, tunneler.ErrAmbiguous) {
		t.Fatalf("ambiguous TCP err = %v, want ErrAmbiguous", err)
	} else {
		var te *tunneler.Error
		if !errors.As(err, &te) || len(te.Matches) != 1 || len(te.Matches[0].Services) != 2 {
			t.Fatalf("ambiguous error matches = %+v, want 2 services", te)
		}
	}

	// Conflicting kind in selector should return ErrWrongKind.
	if _, err := client.TCP(ctx, tunneler.Selector{"kind": "postgres"}); !errors.Is(err, tunneler.ErrWrongKind) {
		t.Fatalf("wrong kind err = %v, want ErrWrongKind", err)
	}

	// 1. Direct Dial over TCPSession (zero local port).
	echoSess, err := client.TCP(ctx, tunneler.Selector{"app": "echo"})
	if err != nil {
		t.Fatalf("TCP(echo): %v", err)
	}
	conn, err := echoSess.Dial(ctx)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	const msg = "hello embedded tcp"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echoed %q, want %q", buf, msg)
	}
	_ = conn.Close()

	// 2. ListenLocal escape hatch on TCPSession.
	lp, err := echoSess.ListenLocal(ctx, "")
	if err != nil {
		t.Fatalf("ListenLocal: %v", err)
	}
	localConn, err := net.Dial("tcp", lp.Addr())
	if err != nil {
		t.Fatalf("dial LocalProxy: %v", err)
	}
	if _, err := localConn.Write([]byte("via-local")); err != nil {
		t.Fatal(err)
	}
	localBuf := make([]byte, len("via-local"))
	if _, err := io.ReadFull(localConn, localBuf); err != nil {
		t.Fatal(err)
	}
	if string(localBuf) != "via-local" {
		t.Fatalf("local echoed %q, want via-local", localBuf)
	}
	_ = localConn.Close()
	if err := lp.Close(); err != nil {
		t.Fatalf("LocalProxy.Close: %v", err)
	}

	// 3. Remote revocation closes Done() and sets ErrSessionEnded.
	admin := &coordinator.Client{Server: httpSrv.URL, Token: func(context.Context) (string, error) { return "alice", nil }}
	if err := admin.RevokeSession(ctx, echoSess.ID()); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	select {
	case <-echoSess.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("echoSess.Done() did not close after remote revocation")
	}
	if !errors.Is(echoSess.Err(), tunneler.ErrSessionEnded) {
		t.Fatalf("echoSess.Err() = %v, want ErrSessionEnded", echoSess.Err())
	}
	if _, err := echoSess.Dial(ctx); !errors.Is(err, tunneler.ErrSessionEnded) {
		t.Fatalf("Dial after revocation = %v, want ErrSessionEnded", err)
	}
	if err := echoSess.Close(); err != nil {
		t.Fatalf("Close after remote revocation: %v", err)
	}

	// 4. Plug TCPSession.DialContext straight into stdlib http.Transport.
	webSess, err := client.TCP(ctx, tunneler.Selector{"app": "web"})
	if err != nil {
		t.Fatalf("TCP(web): %v", err)
	}
	httpClient := &http.Client{
		Transport: &http.Transport{DialContext: webSess.DialContext},
	}
	resp, err := httpClient.Get("http://tunneler.internal/status")
	if err != nil {
		t.Fatalf("http over TCPSession: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello from private http /status" {
		t.Fatalf("http body = %q", body)
	}

	// 5. Client.Close() revokes still-open sessions automatically.
	webID := webSess.ID()
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}
	if !errors.Is(webSess.Err(), tunneler.ErrSessionClosed) {
		t.Fatalf("webSess.Err() = %v, want ErrSessionClosed", webSess.Err())
	}
	remaining, err := admin.Sessions(ctx)
	if err != nil {
		t.Fatalf("admin.Sessions: %v", err)
	}
	for _, s := range remaining {
		if s.ID == webID {
			t.Fatalf("session %s still active on coordinator after client.Close", webID)
		}
	}
	if _, err := client.TCP(ctx, tunneler.Selector{"app": "web"}); !errors.Is(err, tunneler.ErrSessionClosed) {
		t.Fatalf("TCP after client.Close = %v, want ErrSessionClosed", err)
	}

	// 6. Custom Options.UserAgent is appended with tunneler-go/<version> in audit logs.
	customClient, err := tunneler.Open(ctx, tunneler.Options{
		Server:    httpSrv.URL,
		TokenFunc: func(context.Context) (string, error) { return "alice", nil },
		UserAgent: "my-sync-tool/1.2.3",
	})
	if err != nil {
		t.Fatalf("Open(custom UA): %v", err)
	}
	customSess, err := customClient.TCP(ctx, tunneler.Selector{"app": "echo"})
	if err != nil {
		t.Fatalf("custom TCP: %v", err)
	}
	customConn, err := customSess.Dial(ctx)
	if err != nil {
		t.Fatalf("custom Dial: %v", err)
	}
	if _, err := customConn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	okBuf := make([]byte, 2)
	if _, err := io.ReadFull(customConn, okBuf); err != nil {
		t.Fatal(err)
	}
	_ = customConn.Close()
	customID := customSess.ID()
	if err := customClient.Close(); err != nil {
		t.Fatalf("customClient.Close: %v", err)
	}

	// Check coordinator audit records for both default and custom User-Agent.
	records := parseAuditTrail(t, auditBuf.String())
	var sawDefaultCreated, sawDefaultOpened, sawCustomCreated, sawCustomOpened bool
	for _, rec := range records {
		msg, _ := rec["msg"].(string)
		sessID, _ := rec["session"].(string)
		ua, _ := rec["user_agent"].(string)
		switch {
		case sessID == echoSess.ID() && msg == "session created":
			if !strings.HasPrefix(ua, "tunneler-go/") {
				t.Errorf("default session created user_agent = %q, want prefix tunneler-go/", ua)
			}
			sawDefaultCreated = true
		case sessID == echoSess.ID() && msg == "connection opened":
			if !strings.HasPrefix(ua, "tunneler-go/") {
				t.Errorf("default connection opened user_agent = %q, want prefix tunneler-go/", ua)
			}
			sawDefaultOpened = true
		case sessID == customID && msg == "session created":
			if !strings.HasPrefix(ua, "my-sync-tool/1.2.3 tunneler-go/") {
				t.Errorf("custom session created user_agent = %q, want prefix my-sync-tool/1.2.3 tunneler-go/", ua)
			}
			sawCustomCreated = true
		case sessID == customID && msg == "connection opened":
			if !strings.HasPrefix(ua, "my-sync-tool/1.2.3 tunneler-go/") {
				t.Errorf("custom connection opened user_agent = %q, want prefix my-sync-tool/1.2.3 tunneler-go/", ua)
			}
			sawCustomOpened = true
		}
	}
	if !sawDefaultCreated || !sawDefaultOpened || !sawCustomCreated || !sawCustomOpened {
		t.Fatalf("missing expected audit records: defaultCreated=%v defaultOpened=%v customCreated=%v customOpened=%v\n%s",
			sawDefaultCreated, sawDefaultOpened, sawCustomCreated, sawCustomOpened, auditBuf.String())
	}
}

func TestKubernetesGatewayEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var mu sync.Mutex
	var seenUsers []string
	apiserver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := r.Header.Get("Impersonate-User"); u != "" {
			mu.Lock()
			seenUsers = append(seenUsers, u)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"},"path":%q}`, r.URL.Path)
	}))
	defer apiserver.Close()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiserver.Certificate().Raw}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "token"), []byte("exit-token"), 0o600)

	cfg := &coordinator.Config{
		Database:         filepath.Join(dir, "t.db"),
		SessionTTL:       coordinator.Duration(time.Hour),
		InsecureExitAuth: true,
		Grants: []coordinator.Grant{
			{User: "alice@example.com", Labels: map[string]string{"cluster": "prod", "kind": "kubernetes"}, Roles: []string{"tunneler:view"}},
			{User: "bob@example.com", Labels: map[string]string{"cluster": "prod", "kind": "kubernetes"}, Roles: []string{"tunneler:view"}},
		},
	}
	auth := func(_ context.Context, token string) (*coordinator.Identity, error) {
		switch token {
		case "tok-alice":
			return &coordinator.Identity{Subject: "1", Username: "alice@example.com"}, nil
		case "tok-bob":
			return &coordinator.Identity{Subject: "2", Username: "bob@example.com"}, nil
		default:
			return nil, errors.New("bad token")
		}
	}
	quiet := slog.New(slog.DiscardHandler)
	var auditBuf auditBuffer
	coord, err := coordinator.New(cfg, auth, quiet, slog.NewJSONHandler(&auditBuf, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer coord.Close()
	srv := httptest.NewServer(coord.Handler())
	defer srv.Close()

	exitCfgPath := filepath.Join(dir, "exit.json")
	rawExitCfg, _ := json.Marshal(exit.Config{Services: []exit.ServiceConfig{{
		Name: "kubernetes", Kind: "kubernetes", Roles: []string{"tunneler:view"},
		Kubernetes: kube.Config{
			Server:    apiserver.URL,
			TokenFile: filepath.Join(dir, "token"),
			CAFile:    filepath.Join(dir, "ca.crt"),
		},
	}}})
	_ = os.WriteFile(exitCfgPath, rawExitCfg, 0o600)
	agent := &exit.Agent{Server: srv.URL, Cluster: "prod", Log: quiet}
	if err := agent.LoadConfig(exitCfgPath); err != nil {
		t.Fatal(err)
	}
	agentCtx, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	go agent.Run(agentCtx)

	// Switch the token mid-flight to verify WrapTransport fetches fresh tokens per request.
	var currentToken atomic.Value
	currentToken.Store("tok-alice")

	client, err := tunneler.Open(ctx, tunneler.Options{
		Server: srv.URL,
		TokenFunc: func(context.Context) (string, error) {
			return currentToken.Load().(string), nil
		},
		UserAgent: "deploy-bot/2.0",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer client.Close()

	for ctx.Err() == nil {
		if clusters, _ := client.Services(ctx); len(clusters) == 1 && clusters[0].Services[0].Ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	gw, err := client.Kubernetes(ctx, tunneler.Selector{"cluster": "prod"})
	if err != nil {
		t.Fatalf("Kubernetes: %v", err)
	}

	// 1. Direct stdlib HTTPClient.
	resp, err := gw.HTTPClient().Get(gw.URL() + "/api/v1/namespaces/default")
	if err != nil {
		t.Fatalf("gw.HTTPClient().Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "/api/v1/namespaces/default") {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}

	// 2. k8s.io/client-go rest.Config with WrapTransport + rotated token.
	currentToken.Store("tok-bob")
	rc := &rest.Config{
		Host:          gw.URL(),
		UserAgent:     "client-go-test/1.0",
		WrapTransport: gw.WrapTransport,
	}
	rt, err := rest.TransportFor(rc)
	if err != nil {
		t.Fatalf("rest.TransportFor: %v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rc.Host+"/api/v1/pods", nil)
	resp2, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("rest RoundTrip: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("rest status = %d, want 200", resp2.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(seenUsers, []string{"alice@example.com", "bob@example.com"}) {
		t.Fatalf("impersonated users = %v, want [alice@example.com bob@example.com]", seenUsers)
	}

	// The gateway writes each "kubernetes request" audit record after the HTTP
	// response has been written, so wait briefly for both records to land.
	var records []map[string]any
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		records = parseAuditTrail(t, auditBuf.String())
		var gotAlice, gotBob bool
		for _, rec := range records {
			if rec["msg"] != "kubernetes request" {
				continue
			}
			switch rec["user"] {
			case "alice@example.com":
				gotAlice = true
			case "bob@example.com":
				gotBob = true
			}
		}
		if (gotAlice && gotBob) || time.Now().After(deadline) {
			break
		}
	}

	var sawHTTPClient, sawClientGo bool
	for _, rec := range records {
		if rec["msg"] != "kubernetes request" {
			continue
		}
		ua, _ := rec["user_agent"].(string)
		switch rec["user"] {
		case "alice@example.com":
			if !strings.HasPrefix(ua, "deploy-bot/2.0 tunneler-go/") {
				t.Errorf("gw.HTTPClient user_agent = %q, want prefix deploy-bot/2.0 tunneler-go/", ua)
			}
			sawHTTPClient = true
		case "bob@example.com":
			if !strings.HasPrefix(ua, "client-go-test/1.0 deploy-bot/2.0 tunneler-go/") {
				t.Errorf("client-go WrapTransport user_agent = %q, want prefix client-go-test/1.0 deploy-bot/2.0 tunneler-go/", ua)
			}
			sawClientGo = true
		}
	}
	if !sawHTTPClient || !sawClientGo {
		t.Fatalf("missing kubernetes audit records: httpClient=%v clientGo=%v\n%s", sawHTTPClient, sawClientGo, auditBuf.String())
	}
}

func TestPostgresAndRedisSessionsWithStdlibDrivers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var (
		mu             sync.Mutex
		revoked        []string
		dialedNodes    []string
		dialedPortMaps []map[string]int
		pgReceived     atomic.Bool
	)

	// Stand-in coordinator HTTP + WebSocket server exercising Postgres,
	// Redis standalone (with real go-redis), Redis cluster, and unready services.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/clusters":
			_ = json.NewEncoder(w).Encode([]api.Cluster{{
				Name: "prod",
				Services: []api.Service{
					{
						Name:     "shop/postgres",
						Kind:     "postgres",
						Access:   api.AccessSession,
						Database: "shopdb",
						Labels:   map[string]string{"cluster": "prod", "kind": "postgres", "name": "shop/postgres", "team": "shop"},
						Ready:    true,
					},
					{
						Name:      "cache",
						Kind:      "redis",
						Access:    api.AccessSession,
						Database:  "0",
						RedisMode: "standalone",
						Labels:    map[string]string{"cluster": "prod", "kind": "redis", "name": "cache"},
						Ready:     true,
					},
					{
						Name:      "cluster-cache",
						Kind:      "redis",
						Access:    api.AccessSession,
						RedisMode: "cluster",
						RedisNodes: []api.RedisNode{
							{ID: "node-a", Addr: "10.0.0.1:6379"},
							{ID: "node-b", Addr: "10.0.0.2:6379"},
						},
						Labels: map[string]string{"cluster": "prod", "kind": "redis", "name": "cluster-cache"},
						Ready:  true,
					},
					{
						Name:   "down-db",
						Kind:   "postgres",
						Access: api.AccessSession,
						Labels: map[string]string{"cluster": "prod", "kind": "postgres", "name": "down-db"},
						Ready:  false,
						Status: "connection refused",
					},
				},
			}})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions":
			var req api.SessionRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.Selector["name"] {
			case "shop/postgres":
				_ = json.NewEncoder(w).Encode(api.Session{
					ID:        "sess-pg",
					Owner:     "alice@example.com",
					Cluster:   "prod",
					Service:   "shop/postgres",
					Kind:      "postgres",
					Database:  "shopdb",
					Username:  "tunneler_alice_1",
					Password:  "s3cr3t/pass+word",
					ExpiresAt: time.Now().Add(time.Hour),
				})
			case "cache":
				_ = json.NewEncoder(w).Encode(api.Session{
					ID:        "sess-redis",
					Owner:     "alice@example.com",
					Cluster:   "prod",
					Service:   "cache",
					Kind:      "redis",
					Database:  "0",
					RedisMode: "standalone",
					Username:  "tunneler_alice_r1",
					Password:  "redis-pass",
					ExpiresAt: time.Now().Add(time.Hour),
				})
			case "cluster-cache":
				_ = json.NewEncoder(w).Encode(api.Session{
					ID:        "sess-redis-cluster",
					Owner:     "alice@example.com",
					Cluster:   "prod",
					Service:   "cluster-cache",
					Kind:      "redis",
					RedisMode: "cluster",
					RedisNodes: []api.RedisNode{
						{ID: "node-a", Addr: "10.0.0.1:6379"},
						{ID: "node-b", Addr: "10.0.0.2:6379"},
					},
					Username:  "tunneler_alice_rc1",
					Password:  "cluster-pass",
					ExpiresAt: time.Now().Add(time.Hour),
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/sessions/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/sessions/")
			mu.Lock()
			revoked = append(revoked, id)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()

		case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions/sess-pg/connect":
			conn, err := tunnel.Accept(w, r)
			if err != nil {
				return
			}
			defer conn.Close()
			// Read the Postgres startup message and verify pgxpool reached DialContext
			// directly without any DNS failure or local TCP port.
			buf := make([]byte, 512)
			n, _ := conn.Read(buf)
			if bytes.Contains(buf[:n], []byte("tunneler_alice_1")) && bytes.Contains(buf[:n], []byte("shopdb")) {
				pgReceived.Store(true)
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions/sess-redis/connect":
			conn, err := tunnel.Accept(w, r)
			if err != nil {
				return
			}
			defer conn.Close()
			serveMinimalRESP(conn, "tunneler_alice_r1", "redis-pass")

		case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions/sess-redis-cluster/connect":
			node := r.URL.Query().Get("node")
			ports := make(map[string]int)
			for _, pair := range r.URL.Query()["port"] {
				var id string
				var p int
				if _, err := fmt.Sscanf(strings.ReplaceAll(pair, ":", " "), "%s %d", &id, &p); err == nil {
					ports[id] = p
				}
			}
			mu.Lock()
			dialedNodes = append(dialedNodes, node)
			dialedPortMaps = append(dialedPortMaps, ports)
			mu.Unlock()
			conn, err := tunnel.Accept(w, r)
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write([]byte("node:" + node))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := tunneler.Open(ctx, tunneler.Options{
		Server:     srv.URL,
		TokenFunc:  func(context.Context) (string, error) { return "test-token", nil },
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer client.Close()

	// Unready service fails cleanly with ErrNotReady.
	if _, err := client.Postgres(ctx, tunneler.Selector{"name": "down-db"}); !errors.Is(err, tunneler.ErrNotReady) {
		t.Fatalf("unready Postgres err = %v, want ErrNotReady", err)
	}

	// Non-matching service fails cleanly with ErrNoMatch.
	if _, err := client.Postgres(ctx, tunneler.Selector{"name": "does-not-exist"}); !errors.Is(err, tunneler.ErrNoMatch) {
		t.Fatalf("missing Postgres err = %v, want ErrNoMatch", err)
	}

	// 1. PostgresSession + pgxpool.ParseConfig + DialContext (zero local port, no DNS).
	pg, err := client.Postgres(ctx, tunneler.Selector{"team": "shop"})
	if err != nil {
		t.Fatalf("Postgres: %v", err)
	}
	if pg.Database() != "shopdb" || pg.Username() != "tunneler_alice_1" || pg.Password() != "s3cr3t/pass+word" {
		t.Fatalf("unexpected pg metadata: db=%q user=%q pass=%q", pg.Database(), pg.Username(), pg.Password())
	}
	pgCfg, err := pgx.ParseConfig(pg.DSN())
	if err != nil {
		t.Fatalf("pgx.ParseConfig(%q): %v", pg.DSN(), err)
	}
	pgCfg.DialFunc = pg.DialContext
	// ConnectConfig sends the PG startup packet over pg.DialContext (and fails
	// when the fake server closes after verifying the startup packet).
	if conn, err := pgx.ConnectConfig(ctx, pgCfg); err == nil {
		_ = conn.Close(ctx)
	}
	if !pgReceived.Load() {
		t.Fatal("pgx did not reach coordinator over PostgresSession.DialContext")
	}
	if err := pg.Close(); err != nil {
		t.Fatalf("pg.Close: %v", err)
	}

	// 2. RedisSession (standalone) + real go-redis client using DialContext (zero local port).
	rd, err := client.Redis(ctx, tunneler.Selector{"name": "cache"})
	if err != nil {
		t.Fatalf("Redis(cache): %v", err)
	}
	if rd.Mode() != tunneler.RedisStandalone {
		t.Fatalf("Mode = %q, want standalone", rd.Mode())
	}
	ropts, err := goredis.ParseURL(rd.URL())
	if err != nil {
		t.Fatalf("redis.ParseURL(%q): %v", rd.URL(), err)
	}
	ropts.Dialer = rd.DialContext
	ropts.Protocol = 2 // RESP2 for minimal fake server
	rdb := goredis.NewClient(ropts)
	pong, err := rdb.Ping(ctx).Result()
	if err != nil || pong != "PONG" {
		t.Fatalf("go-redis PING = %q, %v; want PONG", pong, err)
	}
	_ = rdb.Close()
	if err := rd.Close(); err != nil {
		t.Fatalf("rd.Close: %v", err)
	}

	// 3. RedisSession (cluster): Dial refuses direct dial, ListenLocal binds one port per node.
	rc, err := client.Redis(ctx, tunneler.Selector{"name": "cluster-cache"})
	if err != nil {
		t.Fatalf("Redis(cluster-cache): %v", err)
	}
	if rc.Mode() != tunneler.RedisCluster || len(rc.Nodes()) != 2 {
		t.Fatalf("cluster metadata mode=%q nodes=%+v", rc.Mode(), rc.Nodes())
	}
	if _, err := rc.Dial(ctx); err == nil {
		t.Fatal("expected Dial on RedisCluster session to fail")
	}
	lp, err := rc.ListenLocal(ctx, "")
	if err != nil {
		t.Fatalf("cluster ListenLocal: %v", err)
	}
	if len(lp.Addrs()) != 2 {
		t.Fatalf("cluster Addrs = %v, want 2 listeners", lp.Addrs())
	}
	for i, wantNode := range []string{"node-a", "node-b"} {
		conn, err := net.Dial("tcp", lp.Addrs()[i])
		if err != nil {
			t.Fatalf("dial node %d: %v", i, err)
		}
		got, _ := io.ReadAll(conn)
		_ = conn.Close()
		if string(got) != "node:"+wantNode {
			t.Fatalf("node %d replied %q, want %q", i, got, "node:"+wantNode)
		}
	}
	if err := lp.Close(); err != nil {
		t.Fatalf("lp.Close: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("rc.Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(dialedNodes, []string{"node-a", "node-b"}) {
		t.Fatalf("dialedNodes = %v, want [node-a node-b]", dialedNodes)
	}
	if len(dialedPortMaps) != 2 || len(dialedPortMaps[0]) != 2 || dialedPortMaps[0]["node-a"] == 0 || dialedPortMaps[0]["node-b"] == 0 {
		t.Fatalf("dialedPortMaps = %+v, want both node ports mapped", dialedPortMaps)
	}
	for _, wantID := range []string{"sess-pg", "sess-redis", "sess-redis-cluster"} {
		if !slices.Contains(revoked, wantID) {
			t.Errorf("session %q was not revoked; revoked=%v", wantID, revoked)
		}
	}
}

// serveMinimalRESP handles AUTH, CLIENT, SELECT, and PING commands for go-redis.
func serveMinimalRESP(conn net.Conn, wantUser, wantPass string) {
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "*") {
			return
		}
		var n int
		if _, err := fmt.Sscanf(line, "*%d", &n); err != nil {
			return
		}
		args := make([]string, 0, n)
		for range n {
			lenLine, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var sz int
			if _, err := fmt.Sscanf(strings.TrimSpace(lenLine), "$%d", &sz); err != nil {
				return
			}
			buf := make([]byte, sz+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			args = append(args, string(buf[:sz]))
		}
		if len(args) == 0 {
			return
		}
		switch strings.ToUpper(args[0]) {
		case "HELLO":
			_, _ = conn.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
		case "AUTH":
			if len(args) == 3 && args[1] == wantUser && args[2] == wantPass {
				_, _ = conn.Write([]byte("+OK\r\n"))
			} else {
				_, _ = conn.Write([]byte("-WRONGPASS invalid credentials\r\n"))
			}
		case "PING":
			_, _ = conn.Write([]byte("+PONG\r\n"))
		case "SELECT", "CLIENT":
			_, _ = conn.Write([]byte("+OK\r\n"))
		default:
			_, _ = conn.Write([]byte("+OK\r\n"))
		}
	}
}

// TestDependencyHygiene ensures embedding github.com/mtsaas/tunneler never
// pulls server or heavy third-party driver packages into callers' binaries.
func TestDependencyHygiene(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/mtsaas/tunneler").CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps failed: %v\n%s", err, out)
	}
	forbidden := []string{
		"modernc.org/sqlite",
		"k8s.io/client-go",
		"k8s.io/api",
		"github.com/jackc/pgx/v5",
		"github.com/redis/go-redis/v9",
		"github.com/tidwall/redcon",
		"github.com/spf13/cobra",
		"github.com/mtsaas/tunneler/internal/coordinator",
	}
	for dep := range strings.SplitSeq(string(out), "\n") {
		dep = strings.TrimSpace(dep)
		for _, bad := range forbidden {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				t.Errorf("github.com/mtsaas/tunneler unexpectedly imports %s", dep)
			}
		}
	}
}

type auditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *auditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *auditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func parseAuditTrail(t *testing.T, trail string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for line := range strings.Lines(trail) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("audit record is not JSON: %v: %q", err, line)
		}
		records = append(records, rec)
	}
	return records
}
