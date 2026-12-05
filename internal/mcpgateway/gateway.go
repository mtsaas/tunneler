package mcpgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

// ServerInfo is the public catalog metadata for one MCP server exposed by the
// enrolled machine. It never includes secrets, headers, or env values.
type ServerInfo struct {
	Name        string `json:"name"`
	Transport   string `json:"transport"` // "stdio", "http", "sse"
	Description string `json:"description,omitempty"`
	AuthStatus  string `json:"auth_status"` // "ready", "authenticated", "expired", "needs_auth"
	URLHost     string `json:"url_host,omitempty"`
}

// ServerListResponse is returned by GET /v1/mcp/servers.
type ServerListResponse struct {
	AgentHost string       `json:"agent_host"`
	Servers   []ServerInfo `json:"servers"`
}

// Gateway serves configured MCP servers under /v1/mcp/ on the enrolled machine.
type Gateway struct {
	ConfigStore *ConfigStore
	OAuth       *OAuthManager
	Hostname    string
	Log         *slog.Logger
	HTTPClient  *http.Client

	// IsPeerValid, if non-nil, is polled on long-lived WebSocket/stdio sessions
	// so revoking a peer terminates active MCP sessions promptly.
	IsPeerValid func(ctx context.Context, fingerprint string) bool

	initOnce sync.Once
	sessions *StdioSessionManager

	wsMu     sync.Mutex
	activeWS map[io.Closer]*StdioProcess
}

func (g *Gateway) init() {
	g.initOnce.Do(func() {
		g.sessions = newStdioSessionManager(defaultSessionIdleTTL, g.log(), g.IsPeerValid)
		g.activeWS = make(map[io.Closer]*StdioProcess)
	})
}

func (g *Gateway) log() *slog.Logger {
	if g.Log != nil {
		return g.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (g *Gateway) hostLabel() string {
	if g.Hostname != "" {
		return g.Hostname
	}
	return "auth-agent"
}

func (g *Gateway) upstreamHTTPClient() *http.Client {
	if g.HTTPClient != nil {
		return g.HTTPClient
	}
	// No overall Timeout so long-lived SSE streams are not terminated.
	return &http.Client{}
}

func (g *Gateway) trackWS(conn io.Closer, proc *StdioProcess) {
	g.init()
	g.wsMu.Lock()
	g.activeWS[conn] = proc
	g.wsMu.Unlock()
}

func (g *Gateway) untrackWS(conn io.Closer) {
	g.wsMu.Lock()
	delete(g.activeWS, conn)
	g.wsMu.Unlock()
}

// Close terminates all active stdio MCP subprocesses and open WebSocket streams.
func (g *Gateway) Close() {
	g.init()
	g.sessions.Close()
	g.wsMu.Lock()
	conns := make([]io.Closer, 0, len(g.activeWS))
	procs := make([]*StdioProcess, 0, len(g.activeWS))
	for c, p := range g.activeWS {
		conns = append(conns, c)
		if p != nil {
			procs = append(procs, p)
		}
		delete(g.activeWS, c)
	}
	g.wsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	for _, p := range procs {
		_ = p.Close()
	}
}

// ServeHTTP handles requests under /v1/mcp/ after authpeer.Server.RequirePeer
// has authenticated the caller.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.init()

	rel := strings.TrimPrefix(r.URL.Path, "/v1/mcp/")
	if rel == r.URL.Path {
		g.writeError(w, http.StatusNotFound, authpeer.CodeMCPNotFound, "unknown MCP endpoint")
		return
	}
	if rel == "servers" || rel == "servers/" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			g.writeError(w, http.StatusMethodNotAllowed, authpeer.CodeBadRequest, "method not allowed")
			return
		}
		g.handleListServers(w, r)
		return
	}

	name, rest, hasRest := strings.Cut(rel, "/")
	if err := ValidateName(name); err != nil {
		g.writeError(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
		return
	}

	cfg, ok, err := g.ConfigStore.Get(r.Context(), name)
	if err != nil {
		g.writeError(w, http.StatusInternalServerError, authpeer.CodeBadRequest, err.Error())
		return
	}
	if !ok || cfg.Disabled {
		g.writeError(w, http.StatusNotFound, authpeer.CodeMCPNotFound, fmt.Sprintf("MCP server %q is not configured on %s", name, g.hostLabel()))
		return
	}

	peer := authpeer.PeerFromContext(r.Context())

	// WebSocket stream endpoint: /v1/mcp/{name}/ws
	if hasRest && rest == "ws" {
		if cfg.Kind() == "stdio" {
			g.serveStdioWS(w, r, name, cfg, peer)
		} else {
			g.serveHTTPWS(w, r, name, cfg, peer)
		}
		return
	}

	// Streamable HTTP / legacy SSE endpoint: /v1/mcp/{name} or /v1/mcp/{name}/...
	if cfg.Kind() == "stdio" {
		if hasRest && rest != "" {
			g.writeError(w, http.StatusNotFound, authpeer.CodeMCPNotFound, "unknown MCP subpath")
			return
		}
		g.sessions.serveHTTP(w, r, name, cfg, peer, g.writeError)
		return
	}

	subpath := ""
	if hasRest {
		subpath = rest
	}
	g.serveHTTPProxy(w, r, name, subpath, cfg)
}

func (g *Gateway) handleListServers(w http.ResponseWriter, r *http.Request) {
	cfg, err := g.ConfigStore.Load(r.Context())
	if err != nil {
		g.writeError(w, http.StatusInternalServerError, authpeer.CodeBadRequest, err.Error())
		return
	}
	servers := g.CatalogFromConfig(r.Context(), cfg)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ServerListResponse{
		AgentHost: g.hostLabel(),
		Servers:   servers,
	})
}

// CatalogFromConfig builds the sorted list of enabled ServerInfo entries for
// display or API output.
func (g *Gateway) CatalogFromConfig(ctx context.Context, cfg Config) []ServerInfo {
	names := make([]string, 0, len(cfg.MCPServers))
	for name, srv := range cfg.MCPServers {
		if srv.Disabled {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)

	out := make([]ServerInfo, 0, len(names))
	for _, name := range names {
		srv := cfg.MCPServers[name]
		info := ServerInfo{
			Name:        name,
			Transport:   srv.EffectiveTransport(),
			Description: srv.Description,
			AuthStatus:  g.OAuth.AuthStatus(ctx, name, srv),
		}
		if srv.Kind() == "http" {
			if u, err := url.Parse(srv.URL); err == nil {
				info.URLHost = u.Host
			}
		}
		out = append(out, info)
	}
	return out
}

func (g *Gateway) writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(authpeer.ErrorResponse{
		Code:      code,
		Message:   msg,
		AgentHost: g.hostLabel(),
	})
}
