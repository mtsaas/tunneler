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
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/tunnel"
)

// ListServers queries the paired enrolled machine for all enabled MCP servers.
func ListServers(ctx context.Context, peer authpeer.PeerConfig) (*ServerListResponse, error) {
	tr, addr, err := authpeer.NewPeerTransport(peer)
	if err != nil {
		return nil, err
	}
	tr.ResponseHeaderTimeout = 20 * time.Second
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/v1/mcp/servers", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, authpeer.DecodeAgentError(resp.StatusCode, resp.Body)
	}
	var out ServerListResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode MCP server list: %w", err)
	}
	return &out, nil
}

// ConnectStdio bridges local stdin/stdout JSON-RPC traffic to a remote MCP
// server on the paired enrolled machine over pinned mutual TLS + WebSocket.
func ConnectStdio(ctx context.Context, peer authpeer.PeerConfig, serverName string, stdin io.Reader, stdout io.Writer) error {
	if err := ValidateName(serverName); err != nil {
		return err
	}
	tr, addr, err := authpeer.NewPeerTransport(peer)
	if err != nil {
		return err
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	wsURL := "wss://" + addr + "/v1/mcp/" + url.PathEscape(serverName) + "/ws"
	conn, err := tunnel.DialWithClient(ctx, wsURL, nil, hc)
	if err != nil {
		var se *tunnel.StatusError
		if errors.As(err, &se) {
			return authpeer.DecodeAgentError(se.Code, strings.NewReader(se.Body))
		}
		return err
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Cancel dialled WebSocket when caller's context is cancelled.
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	// Local stdin -> remote WebSocket.
	go func() {
		defer wg.Done()
		defer cancel()
		reader := bufio.NewReaderSize(stdin, 64<<10)
		for {
			line, rerr := readLineLimited(reader, maxJSONRPCLineBytes)
			if len(line) > 0 {
				trimmed := bytes.TrimRight(line, "\r\n")
				if len(trimmed) > 0 {
					frame := append(trimmed, '\n')
					if _, werr := conn.Write(frame); werr != nil {
						errCh <- werr
						return
					}
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					errCh <- nil
				} else {
					errCh <- rerr
				}
				return
			}
		}
	}()

	// Remote WebSocket -> local stdout.
	go func() {
		defer wg.Done()
		defer cancel()
		reader := bufio.NewReaderSize(conn, 64<<10)
		for {
			line, rerr := readLineLimited(reader, maxJSONRPCLineBytes)
			if len(line) > 0 {
				trimmed := bytes.TrimRight(line, "\r\n")
				if len(trimmed) > 0 {
					frame := append(trimmed, '\n')
					if _, werr := stdout.Write(frame); werr != nil {
						errCh <- werr
						return
					}
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					errCh <- nil
				} else {
					errCh <- rerr
				}
				return
			}
		}
	}()

	firstErr := <-errCh
	_ = conn.Close()
	if ctx.Err() != nil && firstErr != nil {
		return nil
	}
	return firstErr
}

// LocalProxy serves local Streamable HTTP / SSE endpoints on loopback
// (http://127.0.0.1:<port>/mcp/<name>) backed by the paired enrolled machine
// over pinned mutual TLS.
type LocalProxy struct {
	peer      authpeer.PeerConfig
	addr      string
	transport *http.Transport
	handler   http.Handler
}

// NewLocalProxy creates a LocalProxy targeting peer.
func NewLocalProxy(peer authpeer.PeerConfig) (*LocalProxy, error) {
	tr, addr, err := authpeer.NewPeerTransport(peer)
	if err != nil {
		return nil, err
	}
	target := &url.URL{Scheme: "https", Host: addr}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// Map /mcp/<name>[/...] -> /v1/mcp/<name>[/...]
			rel := strings.TrimPrefix(pr.In.URL.Path, "/mcp/")
			name, _, _ := strings.Cut(rel, "/")
			pr.Out.URL.Path = "/v1/mcp/" + rel
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = addr
			if name != "" {
				pr.Out.Header.Set(headerMCPBasePrefix, "/mcp/"+name)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(authpeer.ErrorResponse{
				Code:    authpeer.CodeMCPUnavailable,
				Message: fmt.Sprintf("cannot reach enrolled machine %s: %v", addr, err),
			})
		},
	}

	p := &LocalProxy{
		peer:      peer,
		addr:      addr,
		transport: tr,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRoot)
	mux.HandleFunc("/mcp", p.handleCatalog)
	mux.HandleFunc("/mcp/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/mcp/")
		if rel == "" {
			p.handleCatalog(w, r)
			return
		}
		rp.ServeHTTP(w, r)
	})
	p.handler = mux
	return p, nil
}

// Handler returns the HTTP handler for the local proxy.
func (p *LocalProxy) Handler() http.Handler { return p.handler }

// Close releases idle upstream mTLS connections.
func (p *LocalProxy) Close() {
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}

func (p *LocalProxy) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	p.handleCatalog(w, r)
}

func (p *LocalProxy) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	list, err := ListServers(r.Context(), p.peer)
	if err != nil {
		var ae *authpeer.AgentError
		status := http.StatusBadGateway
		code := authpeer.CodeMCPUnavailable
		if errors.As(err, &ae) && ae.Status > 0 {
			status = ae.Status
			if ae.Code != "" {
				code = ae.Code
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(authpeer.ErrorResponse{
			Code:    code,
			Message: err.Error(),
		})
		return
	}
	scheme := "http"
	host := r.Host
	type entry struct {
		ServerInfo
		ProxyURL string `json:"proxy_url"`
	}
	entries := make([]entry, 0, len(list.Servers))
	for _, s := range list.Servers {
		u := "/mcp/" + url.PathEscape(s.Name)
		if host != "" {
			u = scheme + "://" + host + u
		}
		entries = append(entries, entry{ServerInfo: s, ProxyURL: u})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"agent_host": list.AgentHost,
		"servers":    entries,
	})
}
