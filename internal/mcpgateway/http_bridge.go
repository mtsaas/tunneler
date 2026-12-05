package mcpgateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/tunnel"
)

const (
	headerMCPBasePrefix = "X-Tunneler-MCP-Base"
	maxProxyRetryBody   = 16 << 20
)

// serveHTTPProxy forwards Streamable HTTP / legacy SSE MCP requests to an
// upstream HTTP MCP server, injecting enrolled-side headers and OAuth bearer
// tokens with transparent 401 refresh-and-retry.
func (g *Gateway) serveHTTPProxy(w http.ResponseWriter, r *http.Request, name string, subpath string, cfg ServerConfig) {
	targetURL, baseOrigin, err := buildUpstreamURL(cfg.URL, subpath, r.URL.RawQuery)
	if err != nil {
		g.writeError(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
		return
	}

	var bodyBytes []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxProxyRetryBody+1))
		if err != nil {
			g.writeError(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
			return
		}
		if len(bodyBytes) > maxProxyRetryBody {
			g.writeError(w, http.StatusRequestEntityTooLarge, authpeer.CodeBadRequest, "request body too large")
			return
		}
	}

	doAttempt := func(bearer string) (*http.Response, error) {
		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bodyReader)
		if err != nil {
			return nil, err
		}
		copyMCPRequestHeaders(req.Header, r.Header)
		applyUpstreamAuth(req.Header, cfg, bearer)
		return g.upstreamHTTPClient().Do(req)
	}

	bearer, authErr := g.bearerForRequest(r.Context(), name, cfg, false)
	if authErr != nil {
		if errors.Is(authErr, ErrAuthRequired) {
			g.writeMCPAuthError(w, name)
			return
		}
		g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, authErr.Error())
		return
	}

	resp, err := doAttempt(bearer)
	if err != nil {
		g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("upstream MCP %q unreachable: %v", name, err))
		return
	}

	// If upstream challenged with 401 and we manage OAuth for this server,
	// try a single forced refresh + retry before asking the user to re-auth.
	if resp.StatusCode == http.StatusUnauthorized && !cfg.HasStaticAuth() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()

		refreshed, rerr := g.bearerForRequest(r.Context(), name, cfg, true)
		if rerr != nil {
			g.writeMCPAuthError(w, name)
			return
		}
		resp, err = doAttempt(refreshed)
		if err != nil {
			g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("upstream MCP %q unreachable: %v", name, err))
			return
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			resp.Body.Close()
			g.writeMCPAuthError(w, name)
			return
		}
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") {
		basePrefix := strings.TrimRight(strings.TrimSpace(r.Header.Get(headerMCPBasePrefix)), "/")
		if basePrefix == "" {
			basePrefix = "/v1/mcp/" + name
		}
		w.WriteHeader(resp.StatusCode)
		streamSSEWithRewrite(w, resp.Body, baseOrigin, basePrefix)
		return
	}

	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// serveHTTPWS bridges a WebSocket JSON-RPC stream (used by "tunneler mcp connect")
// to an upstream Streamable HTTP or legacy SSE MCP server on the enrolled machine.
func (g *Gateway) serveHTTPWS(w http.ResponseWriter, r *http.Request, name string, cfg ServerConfig, peer *authpeer.TrustedPeer) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var sseResp *http.Response
	if cfg.EffectiveTransport() == "sse" {
		var err error
		sseResp, err = g.openLegacySSEUpstream(ctx, w, name, cfg)
		if err != nil {
			return // HTTP error already written
		}
		defer sseResp.Body.Close()
	}

	wsConn, err := tunnel.Accept(w, r)
	if err != nil {
		return
	}
	g.trackWS(wsConn, nil)
	defer func() {
		g.untrackWS(wsConn)
		_ = wsConn.Close()
	}()

	if g.IsPeerValid != nil && peer != nil {
		go func() {
			ticker := time.NewTicker(peerCheckInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !g.IsPeerValid(ctx, peer.Fingerprint) {
						cancel()
						_ = wsConn.Close()
						return
					}
				}
			}
		}()
	}

	var writeMu sync.Mutex
	writeWSLine := func(raw []byte) error {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return nil
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, trimmed); err == nil {
			trimmed = compact.Bytes()
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		frame := append(append([]byte(nil), trimmed...), '\n')
		_, err := wsConn.Write(frame)
		return err
	}

	if sseResp != nil {
		g.runLegacySSEWS(ctx, cancel, wsConn, writeWSLine, name, cfg, sseResp)
		return
	}
	g.runStreamableHTTPWS(ctx, cancel, wsConn, writeWSLine, name, cfg)
}

func (g *Gateway) runStreamableHTTPWS(
	ctx context.Context,
	cancel context.CancelFunc,
	wsConn io.ReadWriteCloser,
	writeWSLine func([]byte) error,
	name string,
	cfg ServerConfig,
) {
	var (
		sessionMu sync.RWMutex
		sessionID string
		wg        sync.WaitGroup
	)
	getSessionID := func() string {
		sessionMu.RLock()
		defer sessionMu.RUnlock()
		return sessionID
	}
	setSessionID := func(id string) {
		if id == "" {
			return
		}
		sessionMu.Lock()
		sessionID = id
		sessionMu.Unlock()
	}

	defer func() {
		wg.Wait()
		if sid := getSessionID(); sid != "" {
			// Best-effort upstream session cleanup.
			delCtx, delCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer delCancel()
			if req, err := http.NewRequestWithContext(delCtx, http.MethodDelete, cfg.URL, nil); err == nil {
				req.Header.Set("Mcp-Session-Id", sid)
				bearer, _ := g.bearerForRequest(delCtx, name, cfg, false)
				applyUpstreamAuth(req.Header, cfg, bearer)
				if resp, err := g.upstreamHTTPClient().Do(req); err == nil {
					resp.Body.Close()
				}
			}
		}
	}()

	reader := bufio.NewReaderSize(wsConn, 64<<10)
	for {
		line, err := readLineLimited(reader, maxJSONRPCLineBytes)
		if len(line) > 0 {
			payload := append([]byte(nil), bytes.TrimSpace(line)...)
			if len(payload) > 0 {
				wg.Add(1)
				go func(msg []byte) {
					defer wg.Done()
					g.forwardJSONRPCToStreamableHTTP(ctx, name, cfg, msg, getSessionID, setSessionID, writeWSLine)
				}(payload)
			}
		}
		if err != nil {
			cancel()
			return
		}
	}
}

func (g *Gateway) forwardJSONRPCToStreamableHTTP(
	ctx context.Context,
	name string,
	cfg ServerConfig,
	msg []byte,
	getSessionID func() string,
	setSessionID func(string),
	writeWSLine func([]byte) error,
) {
	doPost := func(bearer string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(msg))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sid := getSessionID(); sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		applyUpstreamAuth(req.Header, cfg, bearer)
		return g.upstreamHTTPClient().Do(req)
	}

	bearer, authErr := g.bearerForRequest(ctx, name, cfg, false)
	if authErr != nil {
		g.writeJSONRPCError(writeWSLine, msg, -32001, g.mcpAuthMessage(name))
		return
	}

	resp, err := doPost(bearer)
	if err != nil {
		if ctx.Err() == nil {
			g.writeJSONRPCError(writeWSLine, msg, -32002, fmt.Sprintf("MCP server %q unreachable: %v", name, err))
		}
		return
	}
	if resp.StatusCode == http.StatusUnauthorized && !cfg.HasStaticAuth() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()

		refreshed, rerr := g.bearerForRequest(ctx, name, cfg, true)
		if rerr != nil {
			g.writeJSONRPCError(writeWSLine, msg, -32001, g.mcpAuthMessage(name))
			return
		}
		resp, err = doPost(refreshed)
		if err != nil {
			if ctx.Err() == nil {
				g.writeJSONRPCError(writeWSLine, msg, -32002, fmt.Sprintf("MCP server %q unreachable: %v", name, err))
			}
			return
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			resp.Body.Close()
			g.writeJSONRPCError(writeWSLine, msg, -32001, g.mcpAuthMessage(name))
			return
		}
	}
	defer resp.Body.Close()

	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		setSessionID(sid)
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		g.writeJSONRPCError(writeWSLine, msg, -32002, fmt.Sprintf("MCP server %q returned HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(body))))
		return
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") {
		_ = readSSEMessages(resp.Body, func(_ string, data []byte) error {
			if len(bytes.TrimSpace(data)) == 0 {
				return nil
			}
			return writeWSLine(data)
		})
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONRPCLineBytes))
	if err != nil {
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return
	}
	if body[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(body, &batch); err == nil {
			for _, item := range batch {
				_ = writeWSLine(item)
			}
			return
		}
	}
	_ = writeWSLine(body)
}

func (g *Gateway) openLegacySSEUpstream(ctx context.Context, w http.ResponseWriter, name string, cfg ServerConfig) (*http.Response, error) {
	openSSE := func(bearer string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/event-stream")
		applyUpstreamAuth(req.Header, cfg, bearer)
		return g.upstreamHTTPClient().Do(req)
	}

	bearer, authErr := g.bearerForRequest(ctx, name, cfg, false)
	if authErr != nil {
		if errors.Is(authErr, ErrAuthRequired) {
			g.writeMCPAuthError(w, name)
		} else {
			g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, authErr.Error())
		}
		return nil, authErr
	}
	resp, err := openSSE(bearer)
	if err != nil {
		g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("upstream MCP %q unreachable: %v", name, err))
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && !cfg.HasStaticAuth() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		refreshed, rerr := g.bearerForRequest(ctx, name, cfg, true)
		if rerr != nil {
			g.writeMCPAuthError(w, name)
			return nil, rerr
		}
		resp, err = openSSE(refreshed)
		if err != nil {
			g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("upstream MCP %q unreachable: %v", name, err))
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			resp.Body.Close()
			g.writeMCPAuthError(w, name)
			return nil, ErrAuthRequired
		}
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		err := fmt.Errorf("upstream MCP %q returned HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(body)))
		g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, err.Error())
		return nil, err
	}
	return resp, nil
}

func (g *Gateway) runLegacySSEWS(
	ctx context.Context,
	cancel context.CancelFunc,
	wsConn io.ReadWriteCloser,
	writeWSLine func([]byte) error,
	name string,
	cfg ServerConfig,
	resp *http.Response,
) {

	baseURL, err := url.Parse(cfg.URL)
	if err != nil {
		cancel()
		return
	}

	endpointCh := make(chan string, 1)
	var epOnce sync.Once
	go func() {
		defer cancel()
		_ = readSSEMessages(resp.Body, func(event string, data []byte) error {
			if event == "endpoint" {
				raw := strings.TrimSpace(string(data))
				if resolved, err := resolveSameOrigin(baseURL, raw); err == nil {
					epOnce.Do(func() { endpointCh <- resolved })
				}
				return nil
			}
			if len(bytes.TrimSpace(data)) > 0 {
				return writeWSLine(data)
			}
			return nil
		})
	}()

	var postURL string
	select {
	case <-ctx.Done():
		return
	case postURL = <-endpointCh:
	case <-time.After(15 * time.Second):
		cancel()
		return
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	reader := bufio.NewReaderSize(wsConn, 64<<10)
	for {
		line, err := readLineLimited(reader, maxJSONRPCLineBytes)
		if len(line) > 0 {
			payload := append([]byte(nil), bytes.TrimSpace(line)...)
			if len(payload) > 0 {
				wg.Add(1)
				go func(msg []byte) {
					defer wg.Done()
					postCfg := cfg
					postCfg.URL = postURL
					g.forwardJSONRPCToStreamableHTTP(ctx, name, postCfg, msg, func() string { return "" }, func(string) {}, writeWSLine)
				}(payload)
			}
		}
		if err != nil {
			cancel()
			return
		}
	}
}

func (g *Gateway) bearerForRequest(ctx context.Context, name string, cfg ServerConfig, forceRefresh bool) (string, error) {
	if g.OAuth == nil || cfg.HasStaticAuth() {
		if forceRefresh && !cfg.HasStaticAuth() {
			return "", ErrAuthRequired
		}
		return "", nil
	}
	return g.OAuth.BearerToken(ctx, name, cfg, forceRefresh)
}

func (g *Gateway) mcpAuthMessage(name string) string {
	return fmt.Sprintf("MCP server %q on %s needs sign-in; run \"tunneler mcp auth %s\" on %s", name, g.hostLabel(), name, g.hostLabel())
}

func (g *Gateway) writeMCPAuthError(w http.ResponseWriter, name string) {
	g.writeError(w, http.StatusUnauthorized, authpeer.CodeMCPAuthRequired, g.mcpAuthMessage(name))
}

func (g *Gateway) writeJSONRPCError(writeWSLine func([]byte) error, reqBytes []byte, code int, msg string) {
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(reqBytes, &env); err != nil || len(env.ID) == 0 || string(env.ID) == "null" {
		return // notifications do not expect a JSON-RPC error response
	}
	resp, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      env.ID,
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
	if err == nil {
		_ = writeWSLine(resp)
	}
}

func buildUpstreamURL(rawConfigURL, subpath, rawQuery string) (target string, baseOrigin *url.URL, err error) {
	base, err := url.Parse(strings.TrimSpace(rawConfigURL))
	if err != nil {
		return "", nil, err
	}
	baseOrigin = &url.URL{Scheme: base.Scheme, Host: base.Host}
	if subpath == "" {
		u := *base
		if rawQuery != "" {
			if u.RawQuery != "" {
				u.RawQuery += "&" + rawQuery
			} else {
				u.RawQuery = rawQuery
			}
		}
		return u.String(), baseOrigin, nil
	}
	// Legacy SSE rewritten message endpoints use "/_sse/<upstream-path>".
	cleanSub := strings.TrimPrefix(subpath, "/")
	if after, ok := strings.CutPrefix(cleanSub, "_sse/"); ok {
		cleanSub = after
	} else if cleanSub == "_sse" {
		cleanSub = ""
	}
	u := *baseOrigin
	u.Path = "/" + strings.TrimPrefix(cleanSub, "/")
	u.RawQuery = rawQuery
	return u.String(), baseOrigin, nil
}

func resolveSameOrigin(base *url.URL, raw string) (string, error) {
	ref, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	resolved := base.ResolveReference(ref)
	if !strings.EqualFold(resolved.Scheme, base.Scheme) || !strings.EqualFold(resolved.Host, base.Host) {
		return "", fmt.Errorf("SSE endpoint %q points to a different origin than %s", raw, base.Host)
	}
	return resolved.String(), nil
}

func applyUpstreamAuth(dst http.Header, cfg ServerConfig, bearer string) {
	for k, v := range cfg.Headers {
		dst.Set(k, v)
	}
	if bearer != "" && !cfg.HasStaticAuth() {
		dst.Set("Authorization", "Bearer "+bearer)
	}
}

func copyMCPRequestHeaders(dst, src http.Header) {
	for _, h := range []string{"Content-Type", "Accept", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-ID"} {
		for _, v := range src.Values(h) {
			dst.Add(h, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "content-length":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func streamSSEWithRewrite(w http.ResponseWriter, body io.Reader, baseOrigin *url.URL, basePrefix string) {
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReaderSize(body, 32<<10)
	currentEvent := ""
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimRight(line, "\r\n")
			switch {
			case trimmed == "":
				currentEvent = ""
				_, _ = io.WriteString(w, "\n")
			case strings.HasPrefix(trimmed, "event:"):
				currentEvent = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
				_, _ = io.WriteString(w, line)
			case currentEvent == "endpoint" && strings.HasPrefix(trimmed, "data:"):
				rawEP := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
				if rewritten, ok := rewriteSSEEndpoint(rawEP, baseOrigin, basePrefix); ok {
					_, _ = fmt.Fprintf(w, "data: %s\n", rewritten)
				} else {
					_, _ = io.WriteString(w, line)
				}
			default:
				_, _ = io.WriteString(w, line)
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func rewriteSSEEndpoint(rawEP string, baseOrigin *url.URL, basePrefix string) (string, bool) {
	resolved, err := resolveSameOrigin(baseOrigin, rawEP)
	if err != nil {
		return "", false
	}
	u, err := url.Parse(resolved)
	if err != nil {
		return "", false
	}
	out := strings.TrimRight(basePrefix, "/") + "/_sse/" + strings.TrimPrefix(u.Path, "/")
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out, true
}

func readSSEMessages(body io.Reader, onEvent func(event string, data []byte) error) error {
	reader := bufio.NewReaderSize(body, 64<<10)
	var eventName string
	var dataBuf bytes.Buffer
	flush := func() error {
		if dataBuf.Len() == 0 {
			eventName = ""
			return nil
		}
		ev := eventName
		payload := append([]byte(nil), dataBuf.Bytes()...)
		eventName = ""
		dataBuf.Reset()
		return onEvent(ev, payload)
	}

	for {
		line, err := readLineLimited(reader, maxJSONRPCLineBytes)
		if err != nil && len(line) == 0 {
			if ferr := flush(); ferr != nil {
				return ferr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		s := strings.TrimRight(string(line), "\r\n")
		if s == "" {
			if ferr := flush(); ferr != nil {
				return ferr
			}
		} else if strings.HasPrefix(s, ":") {
			// SSE comment / heartbeat.
		} else if after, ok := strings.CutPrefix(s, "event:"); ok {
			eventName = strings.TrimSpace(after)
		} else if after, ok := strings.CutPrefix(s, "data:"); ok {
			val := strings.TrimPrefix(after, " ")
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(val)
		}
		if err != nil {
			if ferr := flush(); ferr != nil {
				return ferr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
