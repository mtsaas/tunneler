package mcpgateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

// TestHelperMCPServer acts as a real stdio MCP subprocess when invoked with
// GO_TEST_HELPER_MCP=1 by TestGatewayStdioEndToEndOverMTLS.
func TestHelperMCPServer(t *testing.T) {
	if os.Getenv("GO_TEST_HELPER_MCP") != "1" {
		return
	}
	r := bufio.NewReader(os.Stdin)
	for {
		line, err := readLineLimited(r, maxJSONRPCLineBytes)
		if len(line) > 0 {
			var req struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Method  string          `json:"method"`
				Params  json.RawMessage `json:"params"`
			}
			if json.Unmarshal(line, &req) == nil && len(req.ID) > 0 && string(req.ID) != "null" {
				var result any
				switch req.Method {
				case "initialize":
					result = map[string]any{
						"protocolVersion": "2025-03-26",
						"serverInfo":      map[string]any{"name": "fake-stdio", "version": "1.0"},
					}
				case "tools/call":
					result = map[string]any{
						"secret": os.Getenv("TEST_SECRET"),
						"method": req.Method,
					}
				default:
					result = map[string]any{"ok": true}
				}
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  result,
				})
				_, _ = os.Stdout.Write(append(resp, '\n'))
			}
		}
		if err != nil {
			os.Exit(0)
		}
	}
}

func startTestPeerGateway(t *testing.T, gw *Gateway) (peerStore *authpeer.Store, peerCfg authpeer.PeerConfig) {
	t.Helper()
	peerStore = authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	gw.IsPeerValid = func(ctx context.Context, fp string) bool {
		p, err := peerStore.FindPeer(ctx, fp)
		return err == nil && p != nil
	}
	srv := &authpeer.Server{
		Store:      peerStore,
		Hostname:   "clark-mbp",
		MCPHandler: gw,
		CurrentServer: func(context.Context) (string, error) {
			return "https://tunneler.example.com", nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			return "https://tunneler.example.com", "fake-id-token", time.Now().Add(time.Hour), nil
		},
		Approve: func(context.Context, authpeer.ApprovalRequest) (bool, error) {
			return true, nil
		},
	}
	tlsCfg, _, err := srv.TLSConfig(t.Context())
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
		gw.Close()
		httpSrv.Close()
		ln.Close()
	})

	pairRes, err := authpeer.Pair(t.Context(), authpeer.PairOptions{
		Address:  ln.Addr().String(),
		Name:     "dev-linux",
		Hostname: "dev-linux",
		Username: "clark",
	})
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}
	return peerStore, authpeer.PeerConfig{
		Address:           ln.Addr().String(),
		ServerFingerprint: pairRes.ServerFingerprint,
		ClientCertPEM:     pairRes.ClientCertPEM,
		ClientKeyPEM:      pairRes.ClientKeyPEM,
	}
}

func TestConfigStoreAndValidation(t *testing.T) {
	if err := ValidateName("good-name_1.0"); err != nil {
		t.Fatalf("ValidateName valid: %v", err)
	}
	for _, bad := range []string{"", "bad/name", "..", "servers", "has space"} {
		if err := ValidateName(bad); err == nil {
			t.Errorf("ValidateName(%q) = nil, want error", bad)
		}
	}
	if err := (ServerConfig{Command: "echo", URL: "https://example.com"}).Validate(); err == nil {
		t.Fatal("expected error when both command and url are set")
	}
	if err := (ServerConfig{URL: "ftp://example.com"}).Validate(); err == nil {
		t.Fatal("expected error for ftp:// URL")
	}

	path := filepath.Join(t.TempDir(), "tunneler", "mcp.json")
	store := NewConfigStore(path)
	if err := store.Set(t.Context(), "linear", ServerConfig{URL: "https://mcp.linear.app/mcp"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mcp.json mode = %o, want 0600", info.Mode().Perm())
		}
	}
	added, updated, skipped, err := store.Merge(t.Context(), map[string]ServerConfig{
		"linear":  {URL: "https://other.example.com/mcp"},
		"mongodb": {Command: "npx", Args: []string{"-y", "mongodb-mcp-server"}},
	}, false)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if len(added) != 1 || added[0] != "mongodb" || len(updated) != 0 || len(skipped) != 1 || skipped[0] != "linear" {
		t.Fatalf("Merge result = (%v, %v, %v)", added, updated, skipped)
	}
	removed, err := store.Remove(t.Context(), "mongodb")
	if err != nil || !removed {
		t.Fatalf("Remove = (%v, %v)", removed, err)
	}
}

func TestGatewayStdioEndToEndOverMTLS(t *testing.T) {
	cfgStore := NewConfigStore(filepath.Join(t.TempDir(), "mcp.json"))
	tokStore := NewTokenStore(filepath.Join(t.TempDir(), "mcp-tokens.json"))
	oauthMgr := NewOAuthManager(tokStore)

	err := cfgStore.Set(t.Context(), "fake-stdio", ServerConfig{
		Command: os.Args[0],
		Args:    []string{"-test.run=TestHelperMCPServer"},
		Env: map[string]string{
			"GO_TEST_HELPER_MCP": "1",
			"TEST_SECRET":        "enrolled-keychain-secret-42",
		},
		Description: "Fake stdio MCP",
	})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}

	gw := &Gateway{
		ConfigStore: cfgStore,
		OAuth:       oauthMgr,
		Hostname:    "clark-mbp",
	}
	peerStore, peerCfg := startTestPeerGateway(t, gw)

	// 1. Catalog lists the server without exposing env vars.
	list, err := ListServers(t.Context(), peerCfg)
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if list.AgentHost != "clark-mbp" || len(list.Servers) != 1 || list.Servers[0].Name != "fake-stdio" || list.Servers[0].Transport != "stdio" {
		t.Fatalf("unexpected catalog: %+v", list)
	}

	// 2. ConnectStdio (WS) <-> stdio subprocess.
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	connCtx, connCancel := context.WithCancel(t.Context())
	connDone := make(chan error, 1)
	go func() {
		connDone <- ConnectStdio(connCtx, peerCfg, "fake-stdio", stdinR, stdoutW)
	}()

	outScanner := bufio.NewReader(stdoutR)
	sendAndRead := func(payload string) map[string]any {
		t.Helper()
		if _, err := io.WriteString(stdinW, payload+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
		line, err := readLineLimited(outScanner, 1<<20)
		if err != nil {
			t.Fatalf("read stdout: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal(line, &out); err != nil {
			t.Fatalf("unmarshal response %q: %v", string(line), err)
		}
		return out
	}

	initResp := sendAndRead(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if initResp["result"] == nil {
		t.Fatalf("unexpected initialize response: %v", initResp)
	}
	// Send notification (no response expected) followed by tools/call.
	_, _ = io.WriteString(stdinW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	callResp := sendAndRead(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`)
	resMap, _ := callResp["result"].(map[string]any)
	if resMap["secret"] != "enrolled-keychain-secret-42" {
		t.Fatalf("expected enrolled env secret, got %v", callResp)
	}

	connCancel()
	_ = stdinW.Close()
	_ = stdoutR.Close()
	select {
	case <-connDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ConnectStdio did not exit after cancel")
	}

	// 3. LocalProxy (Streamable HTTP) <-> stdio subprocess session.
	proxy, err := NewLocalProxy(peerCfg)
	if err != nil {
		t.Fatalf("NewLocalProxy: %v", err)
	}
	defer proxy.Close()
	localSrv := httptest.NewServer(proxy.Handler())
	defer localSrv.Close()

	// Initialize creates a session and returns Mcp-Session-Id.
	resp, err := http.Post(localSrv.URL+"/mcp/fake-stdio", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}`))
	if err != nil {
		t.Fatalf("POST initialize: %v", err)
	}
	sessionID := resp.Header.Get("Mcp-Session-Id")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || sessionID == "" || !strings.Contains(string(body), "fake-stdio") {
		t.Fatalf("initialize via proxy: status=%d sid=%q body=%s", resp.StatusCode, sessionID, body)
	}

	// Notification returns 202 Accepted.
	reqNotif, _ := http.NewRequest(http.MethodPost, localSrv.URL+"/mcp/fake-stdio",
		strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	reqNotif.Header.Set("Content-Type", "application/json")
	reqNotif.Header.Set("Mcp-Session-Id", sessionID)
	respNotif, err := http.DefaultClient.Do(reqNotif)
	if err != nil {
		t.Fatalf("POST notification: %v", err)
	}
	respNotif.Body.Close()
	if respNotif.StatusCode != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", respNotif.StatusCode)
	}

	// tools/call returns enrolled env secret over Streamable HTTP.
	reqCall, _ := http.NewRequest(http.MethodPost, localSrv.URL+"/mcp/fake-stdio",
		strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{}}`))
	reqCall.Header.Set("Content-Type", "application/json")
	reqCall.Header.Set("Mcp-Session-Id", sessionID)
	respCall, err := http.DefaultClient.Do(reqCall)
	if err != nil {
		t.Fatalf("POST tools/call: %v", err)
	}
	callBody, _ := io.ReadAll(respCall.Body)
	respCall.Body.Close()
	if respCall.StatusCode != http.StatusOK || !strings.Contains(string(callBody), "enrolled-keychain-secret-42") {
		t.Fatalf("tools/call via proxy: status=%d body=%s", respCall.StatusCode, callBody)
	}

	// DELETE closes the stdio session.
	reqDel, _ := http.NewRequest(http.MethodDelete, localSrv.URL+"/mcp/fake-stdio", nil)
	reqDel.Header.Set("Mcp-Session-Id", sessionID)
	respDel, err := http.DefaultClient.Do(reqDel)
	if err != nil {
		t.Fatalf("DELETE session: %v", err)
	}
	respDel.Body.Close()
	if respDel.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", respDel.StatusCode)
	}

	// 4. Revoking the peer immediately blocks MCP requests.
	if _, err := peerStore.RevokePeer(t.Context(), "dev-linux"); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	_, err = ListServers(t.Context(), peerCfg)
	var ae *authpeer.AgentError
	if !errors.As(err, &ae) || ae.Code != authpeer.CodePeerRevoked {
		t.Fatalf("expected peer_revoked after revoke, got %v", err)
	}
}

func TestGatewayHTTPAndLegacySSEBackends(t *testing.T) {
	// 1. Mock Streamable HTTP MCP server returning JSON for initialize and SSE for tools/call.
	streamableUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret-api-key" {
			http.Error(w, "missing api key", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "upstream-sess-1")
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}`, req.ID)
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "upstream-sess-1" {
			http.Error(w, "missing session id", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"via\":\"sse-post\"}}\n\n", req.ID)
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer streamableUpstream.Close()

	// 2. Mock legacy SSE MCP server (GET /sse -> event: endpoint -> POST /messages?sid=1).
	var (
		sseMu   sync.Mutex
		sseChan = make(chan string, 4)
	)
	legacySSEUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = fmt.Fprint(w, "event: endpoint\ndata: /messages?sid=s1\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			for {
				select {
				case <-r.Context().Done():
					return
				case msg := <-sseChan:
					_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
					if flusher != nil {
						flusher.Flush()
					}
				}
			}
		case "/messages":
			if r.URL.Query().Get("sid") != "s1" {
				http.Error(w, "bad sid", http.StatusBadRequest)
				return
			}
			var req struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sseMu.Lock()
			sseChan <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"legacy":"ok"}}`, req.ID)
			sseMu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer legacySSEUpstream.Close()

	cfgStore := NewConfigStore(filepath.Join(t.TempDir(), "mcp.json"))
	_ = cfgStore.Set(t.Context(), "datadog", ServerConfig{
		URL:     streamableUpstream.URL + "/mcp",
		Headers: map[string]string{"X-API-Key": "secret-api-key"},
	})
	_ = cfgStore.Set(t.Context(), "legacy", ServerConfig{
		URL:       legacySSEUpstream.URL + "/sse",
		Transport: "sse",
	})

	gw := &Gateway{
		ConfigStore: cfgStore,
		OAuth:       NewOAuthManager(NewTokenStore(filepath.Join(t.TempDir(), "tokens.json"))),
		Hostname:    "clark-mbp",
	}
	_, peerCfg := startTestPeerGateway(t, gw)

	// Test Streamable HTTP via ConnectStdio (WS <-> Streamable HTTP).
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ConnectStdio(ctx, peerCfg, "datadog", stdinR, stdoutW)
	}()
	reader := bufio.NewReader(stdoutR)
	_, _ = io.WriteString(stdinW, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n")
	line1, err := readLineLimited(reader, 1<<20)
	if err != nil || !strings.Contains(string(line1), `"ok":true`) {
		t.Fatalf("datadog initialize via WS: err=%v line=%s", err, line1)
	}
	_, _ = io.WriteString(stdinW, `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`+"\n")
	line2, err := readLineLimited(reader, 1<<20)
	if err != nil || !strings.Contains(string(line2), `"via":"sse-post"`) {
		t.Fatalf("datadog tools/call via WS: err=%v line=%s", err, line2)
	}
	cancel()
	_ = stdinW.Close()
	_ = stdoutR.Close()
	<-done

	// Test Legacy SSE via ConnectStdio (WS <-> legacy SSE).
	stdinR2, stdinW2 := io.Pipe()
	stdoutR2, stdoutW2 := io.Pipe()
	ctx2, cancel2 := context.WithCancel(t.Context())
	done2 := make(chan error, 1)
	go func() {
		done2 <- ConnectStdio(ctx2, peerCfg, "legacy", stdinR2, stdoutW2)
	}()
	reader2 := bufio.NewReader(stdoutR2)
	_, _ = io.WriteString(stdinW2, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`+"\n")
	line3, err := readLineLimited(reader2, 1<<20)
	if err != nil || !strings.Contains(string(line3), `"legacy":"ok"`) {
		t.Fatalf("legacy SSE via WS: err=%v line=%s", err, line3)
	}
	cancel2()
	_ = stdinW2.Close()
	_ = stdoutR2.Close()
	<-done2

	// Test Legacy SSE endpoint rewrite via LocalProxy (HTTP).
	proxy, err := NewLocalProxy(peerCfg)
	if err != nil {
		t.Fatalf("NewLocalProxy: %v", err)
	}
	defer proxy.Close()
	localSrv := httptest.NewServer(proxy.Handler())
	defer localSrv.Close()

	sseCtx, sseCancel := context.WithCancel(t.Context())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, localSrv.URL+"/mcp/legacy", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /mcp/legacy: %v", err)
	}
	defer sseResp.Body.Close()

	epCh := make(chan string, 1)
	msgCh := make(chan string, 1)
	go func() {
		_ = readSSEMessages(sseResp.Body, func(ev string, data []byte) error {
			if ev == "endpoint" {
				epCh <- strings.TrimSpace(string(data))
			} else if len(data) > 0 {
				msgCh <- string(data)
			}
			return nil
		})
	}()

	rewrittenEP := <-epCh
	if rewrittenEP != "/mcp/legacy/_sse/messages?sid=s1" {
		t.Fatalf("rewritten SSE endpoint = %q, want /mcp/legacy/_sse/messages?sid=s1", rewrittenEP)
	}
	postResp, err := http.Post(localSrv.URL+rewrittenEP, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`))
	if err != nil {
		t.Fatalf("POST rewritten SSE endpoint: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST rewritten endpoint status = %d, want 202", postResp.StatusCode)
	}
	gotMsg := <-msgCh
	if !strings.Contains(gotMsg, `"legacy":"ok"`) {
		t.Fatalf("expected SSE message, got %q", gotMsg)
	}
}

func TestOAuth21DiscoveryLoginRefreshAndRetry(t *testing.T) {
	var (
		expectedToken  atomic.Value
		allowRefresh   atomic.Bool
		savedChallenge string
		savedClientID  string
	)
	expectedToken.Store("tok-1")
	allowRefresh.Store(true)

	var asURL string
	asSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 asURL,
				"authorization_endpoint": asURL + "/authorize",
				"token_endpoint":         asURL + "/token",
				"registration_endpoint":  asURL + "/register",
			})
		case "/register":
			var reg struct {
				RedirectURIs []string `json:"redirect_uris"`
			}
			_ = json.NewDecoder(r.Body).Decode(&reg)
			if len(reg.RedirectURIs) == 0 {
				http.Error(w, "missing redirect_uris", http.StatusBadRequest)
				return
			}
			savedClientID = "dcr-client-123"
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"client_id": savedClientID})
		case "/authorize":
			q := r.URL.Query()
			if q.Get("client_id") != savedClientID || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
				http.Error(w, "bad authorize params", http.StatusBadRequest)
				return
			}
			savedChallenge = q.Get("code_challenge")
			redir := q.Get("redirect_uri") + "?code=auth-code-xyz&state=" + url.QueryEscape(q.Get("state"))
			http.Redirect(w, r, redir, http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			w.Header().Set("Content-Type", "application/json")
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				verifier := r.Form.Get("code_verifier")
				sum := sha256.Sum256([]byte(verifier))
				gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
				if gotChallenge != savedChallenge || r.Form.Get("code") != "auth-code-xyz" {
					http.Error(w, "bad pkce", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "tok-1",
					"refresh_token": "ref-1",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			case "refresh_token":
				if !allowRefresh.Load() || r.Form.Get("refresh_token") != "ref-1" {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "tok-2",
					"refresh_token": "ref-2",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			default:
				http.Error(w, "unsupported grant", http.StatusBadRequest)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer asSrv.Close()
	asURL = asSrv.URL

	var mcpSrvURL string
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              mcpSrvURL + "/mcp",
				"authorization_servers": []string{asURL},
				"scopes_supported":      []string{"mcp:read"},
			})
		case "/mcp":
			want := "Bearer " + expectedToken.Load().(string)
			if r.Header.Get("Authorization") != want {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource/mcp"`, mcpSrvURL))
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"authed_with":"` + expectedToken.Load().(string) + `"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mcpSrv.Close()
	mcpSrvURL = mcpSrv.URL

	cfgStore := NewConfigStore(filepath.Join(t.TempDir(), "mcp.json"))
	tokStore := NewTokenStore(filepath.Join(t.TempDir(), "mcp-tokens.json"))
	oauthMgr := NewOAuthManager(tokStore)
	linearCfg := ServerConfig{URL: mcpSrvURL + "/mcp"}
	_ = cfgStore.Set(t.Context(), "linear", linearCfg)

	// 1. NeedsAuth detects 401.
	needs, err := oauthMgr.NeedsAuth(t.Context(), linearCfg)
	if err != nil || !needs {
		t.Fatalf("NeedsAuth = (%v, %v), want (true, nil)", needs, err)
	}

	// 2. Interactive browser PKCE Login + RFC 7591 DCR.
	simulatedBrowser := func(authURL string) error {
		go func() {
			resp, err := http.Get(authURL)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
		return nil
	}
	rec, err := oauthMgr.Login(t.Context(), "linear", linearCfg, simulatedBrowser, nil)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if rec.AccessToken != "tok-1" || rec.RefreshToken != "ref-1" || rec.ClientID != "dcr-client-123" {
		t.Fatalf("unexpected token record: %+v", rec)
	}

	gw := &Gateway{ConfigStore: cfgStore, OAuth: oauthMgr, Hostname: "clark-mbp"}
	_, peerCfg := startTestPeerGateway(t, gw)
	proxy, err := NewLocalProxy(peerCfg)
	if err != nil {
		t.Fatalf("NewLocalProxy: %v", err)
	}
	defer proxy.Close()
	localSrv := httptest.NewServer(proxy.Handler())
	defer localSrv.Close()

	// 3. First call succeeds with tok-1.
	resp, err := http.Post(localSrv.URL+"/mcp/linear", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST linear: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"tok-1"`) {
		t.Fatalf("first call: status=%d body=%s", resp.StatusCode, body)
	}

	// 4. Upstream rotates to require tok-2; gateway transparently refreshes on 401 and retries!
	expectedToken.Store("tok-2")
	resp2, err := http.Post(localSrv.URL+"/mcp/linear", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST linear after rotate: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(body2), `"tok-2"`) {
		t.Fatalf("refresh-retry call: status=%d body=%s", resp2.StatusCode, body2)
	}

	// 5. Upstream rejects tok-2 AND refresh fails -> structured mcp_auth_required error.
	expectedToken.Store("tok-3")
	allowRefresh.Store(false)
	resp3, err := http.Post(localSrv.URL+"/mcp/linear", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST linear after refresh failure: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body3), authpeer.CodeMCPAuthRequired) {
		t.Fatalf("expected 401 mcp_auth_required, got status=%d body=%s", resp3.StatusCode, body3)
	}
}

func TestImportAndSyncAllTools(t *testing.T) {
	home := t.TempDir()
	tools := KnownToolsForHome(home, "darwin", "")

	// Seed Claude Code (~/.claude.json) with extra top-level keys, one normal MCP, and one tunneler stub.
	claudeTool, _ := FindTool(tools, "claude")
	claudeJSON := `{
  "numStartups": 42,
  "mcpServers": {
    "linear": {
      "type": "http",
      "url": "https://mcp.linear.app/mcp"
    },
    "already-proxied": {
      "command": "/usr/local/bin/tunneler",
      "args": ["mcp", "connect", "already-proxied"]
    }
  }
}`
	if err := os.WriteFile(claudeTool.ConfigPath, []byte(claudeJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed Codex (~/.codex/config.toml) with comments, unrelated keys, and MCP sections.
	codexTool, _ := FindTool(tools, "codex")
	_ = os.MkdirAll(filepath.Dir(codexTool.ConfigPath), 0o755)
	codexTOML := `# User Codex configuration
model = "gpt-5"

[mcp_servers.mongodb]
command = "npx"
args = [
  "-y",
  "mongodb-mcp-server"
]

[mcp_servers.mongodb.env]
MDB_MCP_CONNECTION_STRING = "mongodb://localhost:27017"

[mcp_servers."datadog.us3"]
url = "https://mcp.us3.datadoghq.com/mcp"
http_headers = { "DD-API-KEY" = "abc" }
`
	if err := os.WriteFile(codexTool.ConfigPath, []byte(codexTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Import from Claude Code skips tunneler stub.
	impClaude, err := ImportFromTool(claudeTool)
	if err != nil {
		t.Fatalf("ImportFromTool(claude): %v", err)
	}
	if len(impClaude.Servers) != 1 || impClaude.Servers["linear"].URL != "https://mcp.linear.app/mcp" {
		t.Fatalf("unexpected claude import: %+v", impClaude)
	}

	// Import from Codex parses multi-line args, env subtable, and inline http_headers.
	impCodex, err := ImportFromTool(codexTool)
	if err != nil {
		t.Fatalf("ImportFromTool(codex): %v", err)
	}
	if len(impCodex.Servers) != 2 {
		t.Fatalf("unexpected codex import count: %+v", impCodex.Servers)
	}
	if impCodex.Servers["mongodb"].Env["MDB_MCP_CONNECTION_STRING"] != "mongodb://localhost:27017" {
		t.Fatalf("missing mongodb env: %+v", impCodex.Servers["mongodb"])
	}
	if impCodex.Servers["datadog.us3"].Headers["DD-API-KEY"] != "abc" {
		t.Fatalf("missing datadog header: %+v", impCodex.Servers["datadog.us3"])
	}

	// Sync onto an unenrolled machine's Claude Code & Codex configs.
	remoteServers := []ServerInfo{
		{Name: "linear", Transport: "http", AuthStatus: "authenticated"},
		{Name: "datadog.us3", Transport: "http", AuthStatus: "ready"},
	}

	// Claude Code sync: keeps numStartups, skips existing non-tunneler "linear", prunes "already-proxied", adds "datadog.us3".
	syncRes, err := SyncToTool(claudeTool, remoteServers, SyncOptions{TunnelerBin: "/opt/bin/tunneler"})
	if err != nil {
		t.Fatalf("SyncToTool(claude): %v", err)
	}
	if len(syncRes.Added) != 1 || syncRes.Added[0] != "datadog.us3" ||
		len(syncRes.Skipped) != 1 || syncRes.Skipped[0] != "linear" ||
		len(syncRes.Removed) != 1 || syncRes.Removed[0] != "already-proxied" {
		t.Fatalf("unexpected claude sync result: %+v", syncRes)
	}
	afterClaudeBytes, _ := os.ReadFile(claudeTool.ConfigPath)
	if !bytes.Contains(afterClaudeBytes, []byte(`"numStartups": 42`)) ||
		!bytes.Contains(afterClaudeBytes, []byte(`"/opt/bin/tunneler"`)) {
		t.Fatalf("claude.json lost unrelated keys or missing synced command:\n%s", afterClaudeBytes)
	}

	// Codex sync: preserves top comment & model, skips non-tunneler "datadog.us3", adds managed "linear".
	codexSync1, err := SyncToTool(codexTool, remoteServers, SyncOptions{TunnelerBin: "/opt/bin/tunneler"})
	if err != nil {
		t.Fatalf("SyncToTool(codex) 1: %v", err)
	}
	if len(codexSync1.Added) != 1 || codexSync1.Added[0] != "linear" ||
		len(codexSync1.Skipped) != 1 || codexSync1.Skipped[0] != "datadog.us3" {
		t.Fatalf("unexpected codex sync 1: %+v", codexSync1)
	}
	afterCodex1, _ := os.ReadFile(codexTool.ConfigPath)
	if !strings.Contains(string(afterCodex1), "# User Codex configuration") ||
		!strings.Contains(string(afterCodex1), `model = "gpt-5"`) ||
		!strings.Contains(string(afterCodex1), "[mcp_servers.linear]") {
		t.Fatalf("codex config.toml corrupted:\n%s", afterCodex1)
	}

	// Re-sync Codex with proxy URL and with "linear" removed -> prunes managed "linear" and adds "clickup" with proxy URL!
	codexSync2, err := SyncToTool(codexTool, []ServerInfo{{Name: "clickup", Transport: "http"}}, SyncOptions{
		ProxyURL: "http://127.0.0.1:41921",
	})
	if err != nil {
		t.Fatalf("SyncToTool(codex) 2: %v", err)
	}
	if len(codexSync2.Added) != 1 || codexSync2.Added[0] != "clickup" ||
		len(codexSync2.Removed) != 1 || codexSync2.Removed[0] != "linear" {
		t.Fatalf("unexpected codex sync 2: %+v", codexSync2)
	}
	afterCodex2, _ := os.ReadFile(codexTool.ConfigPath)
	if strings.Contains(string(afterCodex2), "[mcp_servers.linear]") ||
		!strings.Contains(string(afterCodex2), `url = "http://127.0.0.1:41921/mcp/clickup"`) ||
		!strings.Contains(string(afterCodex2), "[mcp_servers.mongodb]") {
		t.Fatalf("codex config.toml after re-sync:\n%s", afterCodex2)
	}
}

func TestAntigravityToolSyncAndImport(t *testing.T) {
	home := t.TempDir()
	tools := KnownToolsForHome(home, "darwin", "")

	// Canonical ID and aliases resolve to ~/.gemini/config/mcp_config.json.
	wantPath := filepath.Join(home, ".gemini", "config", "mcp_config.json")
	for _, alias := range []string{"antigravity", "agy", "antigravity-cli"} {
		tool, ok := FindTool(tools, alias)
		if !ok || tool.ID != "antigravity" || tool.ConfigPath != wantPath {
			t.Fatalf("FindTool(%q) = (%+v, %v), want antigravity @ %s", alias, tool, ok, wantPath)
		}
	}

	// DetectToolsForSync detects Antigravity when ~/.gemini/antigravity-cli exists.
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	detected := DetectToolsForSync(tools)
	if len(detected) != 1 || detected[0].ID != "antigravity" {
		t.Fatalf("DetectToolsForSync = %+v, want [antigravity]", detected)
	}
	agyTool := detected[0]

	// Seed an existing local user server that must be preserved on sync.
	if err := os.MkdirAll(filepath.Dir(agyTool.ConfigPath), 0o755); err != nil {
		t.Fatal(err)
	}
	initial := `{
  "mcpServers": {
    "local-tool": {
      "command": "/usr/local/bin/my-local-mcp"
    }
  }
}`
	if err := os.WriteFile(agyTool.ConfigPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Default stdio sync writes tunneler mcp connect entries and preserves local-tool.
	res1, err := SyncToTool(agyTool, []ServerInfo{
		{Name: "linear", Transport: "http"},
		{Name: "obsidian", Transport: "stdio"},
	}, SyncOptions{TunnelerBin: "/Users/alice/go/bin/tunneler"})
	if err != nil {
		t.Fatalf("SyncToTool(antigravity stdio): %v", err)
	}
	if len(res1.Added) != 2 || len(res1.Removed) != 0 {
		t.Fatalf("unexpected sync1 result: %+v", res1)
	}

	// ImportFromTool imports local-tool and skips the tunneler-managed entries.
	imp, err := ImportFromTool(agyTool)
	if err != nil {
		t.Fatalf("ImportFromTool(antigravity): %v", err)
	}
	if len(imp.Servers) != 1 || imp.Servers["local-tool"].Command != "/usr/local/bin/my-local-mcp" {
		t.Fatalf("unexpected antigravity import: %+v", imp)
	}

	// 2. Proxy sync switches managed entries to Antigravity's "serverUrl" key and prunes removed "obsidian".
	res2, err := SyncToTool(agyTool, []ServerInfo{
		{Name: "linear", Transport: "http"},
	}, SyncOptions{ProxyURL: "http://127.0.0.1:41921"})
	if err != nil {
		t.Fatalf("SyncToTool(antigravity proxy): %v", err)
	}
	if len(res2.Updated) != 1 || res2.Updated[0] != "linear" || len(res2.Removed) != 1 || res2.Removed[0] != "obsidian" {
		t.Fatalf("unexpected sync2 result: %+v", res2)
	}
	data, err := os.ReadFile(agyTool.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"serverUrl": "http://127.0.0.1:41921/mcp/linear"`) ||
		strings.Contains(string(data), `"url":`) ||
		!strings.Contains(string(data), `"local-tool"`) {
		t.Fatalf("unexpected antigravity mcp_config.json after proxy sync:\n%s", data)
	}

	// 3. Removing "linear" from remote servers prunes the serverUrl entry too.
	res3, err := SyncToTool(agyTool, nil, SyncOptions{ProxyURL: "http://127.0.0.1:41921"})
	if err != nil {
		t.Fatalf("SyncToTool(antigravity prune): %v", err)
	}
	if len(res3.Removed) != 1 || res3.Removed[0] != "linear" {
		t.Fatalf("expected serverUrl entry to be pruned, got %+v", res3)
	}

	// 4. Standalone T3 Code Antigravity provider config is discovered; symlinked copy is deduplicated.
	t3StandaloneDir := filepath.Join(home, ".t3", "userdata", "providers", "antigravity", "prov1", "config")
	t3SymlinkDir := filepath.Join(home, ".t3", "userdata", "providers", "antigravity", "prov2", "config")
	if err := os.MkdirAll(t3StandaloneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(t3SymlinkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t3StandaloneCfg := filepath.Join(t3StandaloneDir, "mcp_config.json")
	if err := os.WriteFile(t3StandaloneCfg, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(agyTool.ConfigPath, filepath.Join(t3SymlinkDir, "mcp_config.json")); err != nil {
		t.Fatal(err)
	}

	toolsWithT3 := KnownToolsForHome(home, "darwin", "")
	agyMatches := FindTools(toolsWithT3, "antigravity")
	if len(agyMatches) != 2 {
		t.Fatalf("FindTools(antigravity) = %+v, want 2 (primary + standalone T3 Code; symlink deduplicated)", agyMatches)
	}
	if agyMatches[0].ConfigPath != wantPath || agyMatches[1].ConfigPath != t3StandaloneCfg {
		t.Fatalf("unexpected antigravity config paths: %+v", agyMatches)
	}
}
