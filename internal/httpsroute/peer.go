package httpsroute

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/localdns"
	"github.com/mtsaas/tunneler/internal/version"
)

const (
	pathRoutesCA     = "/v1/routes/ca"
	pathRoutesList   = "/v1/routes/list"
	pathRoutesAdd    = "/v1/routes/add"
	pathRoutesRemove = "/v1/routes/remove"

	maxRouteRPCBodyBytes = 32 << 10
)

// PeerCAResponse is returned by GET /v1/routes/ca over mutual TLS.
type PeerCAResponse struct {
	Hostname    string `json:"hostname,omitempty"`
	PeerLabel   string `json:"peer_label,omitempty"`
	Domain      string `json:"domain"`
	Fingerprint string `json:"fingerprint"`
	CertPEM     string `json:"cert_pem"`
}

// PeerRoutesResponse is returned by GET /v1/routes/list over mutual TLS.
type PeerRoutesResponse struct {
	Hostname   string        `json:"hostname,omitempty"`
	PeerLabel  string        `json:"peer_label,omitempty"`
	Domain     string        `json:"domain,omitempty"`
	Running    bool          `json:"running"`
	PublicPort int           `json:"public_port,omitempty"`
	ProxyPort  int           `json:"proxy_port,omitempty"`
	Routes     []ActiveRoute `json:"routes"`
	Error      string        `json:"error,omitempty"`
}

// AddRouteRequest is sent to POST /v1/routes/add by a paired peer using --on.
type AddRouteRequest struct {
	Name             string `json:"name"`
	Target           string `json:"target"`
	PreserveHost     *bool  `json:"preserve_host,omitempty"`
	InsecureUpstream bool   `json:"insecure_upstream,omitempty"`
}

// AddRouteResponse is returned by POST /v1/routes/add.
type AddRouteResponse struct {
	Hostname string      `json:"hostname,omitempty"`
	Replaced bool        `json:"replaced,omitempty"`
	Route    ActiveRoute `json:"route"`
}

// RemoveRouteRequest is sent to POST /v1/routes/remove by a paired peer using --on.
type RemoveRouteRequest struct {
	Names []string `json:"names,omitempty"`
	All   bool     `json:"all,omitempty"`
}

// RemoveRouteResponse is returned by POST /v1/routes/remove.
type RemoveRouteResponse struct {
	Hostname string  `json:"hostname,omitempty"`
	Removed  []Route `json:"removed"`
}

// PeerServer serves /v1/routes/{ca,list,add,remove} behind authpeer.Server.RequirePeer.
type PeerServer struct {
	Manager     *Manager
	ConfigStore *ConfigStore
	DNSStore    *localdns.ConfigStore
	Hostname    string
	Log         *slog.Logger
}

// ServeHTTP dispatches /v1/routes/* requests from authenticated paired peers.
func (s *PeerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/routes")
	switch {
	case path == "/ca" && r.Method == http.MethodGet:
		s.handleCA(w, r)
	case path == "/list" && r.Method == http.MethodGet:
		s.handleList(w, r)
	case path == "/add" && r.Method == http.MethodPost:
		s.handleAdd(w, r)
	case path == "/remove" && r.Method == http.MethodPost:
		s.handleRemove(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *PeerServer) handleCA(w http.ResponseWriter, _ *http.Request) {
	if s.Manager == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "routes_unavailable", "HTTPS routes are not active on this peer")
		return
	}
	ca := s.Manager.CA()
	if ca == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "routes_unavailable", "local CA is not initialized yet")
		return
	}
	snap := s.Manager.Snapshot()
	writeRPCJSON(w, http.StatusOK, PeerCAResponse{
		Hostname:    s.Hostname,
		PeerLabel:   snap.PeerLabel,
		Domain:      ca.Domain(),
		Fingerprint: ca.Fingerprint(),
		CertPEM:     string(ca.RootCertPEM()),
	})
}

func (s *PeerServer) handleList(w http.ResponseWriter, _ *http.Request) {
	if s.Manager == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "routes_unavailable", "HTTPS routes are not active on this peer")
		return
	}
	snap := s.Manager.Snapshot()
	routes := snap.Routes
	if routes == nil {
		routes = []ActiveRoute{}
	}
	writeRPCJSON(w, http.StatusOK, PeerRoutesResponse{
		Hostname:   s.Hostname,
		PeerLabel:  snap.PeerLabel,
		Domain:     snap.Domain,
		Running:    snap.Running,
		PublicPort: snap.PublicPort,
		ProxyPort:  snap.ProxyPort,
		Routes:     routes,
		Error:      snap.Error,
	})
}

func (s *PeerServer) handleAdd(w http.ResponseWriter, r *http.Request) {
	if s.ConfigStore == nil || s.Manager == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "routes_unavailable", "HTTPS routes are not active on this peer")
		return
	}
	var req AddRouteRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRouteRPCBodyBytes)).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, authpeer.CodeBadRequest, fmt.Sprintf("invalid request JSON: %v", err))
		return
	}
	snap := s.Manager.Snapshot()
	domain := snap.Domain
	if domain == "" {
		domain = localdns.DefaultDomain
	}
	peerLabel := snap.PeerLabel
	if peerLabel == "" {
		peerLabel = localdns.NormalizePeerLabel(s.Hostname)
	}

	name, err := NormalizeRouteName(req.Name, peerLabel, domain)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
		return
	}
	target, err := NormalizeTarget(req.Target)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
		return
	}
	if u, parseErr := url.Parse(target); parseErr != nil || !IsLoopbackHost(u.Hostname()) {
		writeRPCError(w, http.StatusBadRequest, authpeer.CodeBadRequest, fmt.Sprintf("remote route target %q must use a loopback host (127.0.0.1, ::1, or localhost)", req.Target))
		return
	}

	if existingCfg, loadErr := s.ConfigStore.Load(r.Context()); loadErr == nil {
		aliveFn := s.Manager.ProcessAliveFn
		if aliveFn == nil {
			aliveFn = ProcessAlive
		}
		for _, existing := range existingCfg.Routes {
			if strings.EqualFold(existing.Name, name) && existing.PID > 0 && aliveFn(existing.PID) {
				writeRPCError(w, http.StatusConflict, "route_locked", fmt.Sprintf("route %q is owned by running process %d on this peer; stop that process or update it locally", name, existing.PID))
				return
			}
		}
	}

	route := Route{
		Name:             name,
		Target:           target,
		PreserveHost:     req.PreserveHost,
		InsecureUpstream: req.InsecureUpstream,
		CreatedAt:        time.Now().UTC(),
	}
	cfg, replaced, err := s.ConfigStore.UpsertRoute(r.Context(), route)
	if err != nil {
		writeRPCError(w, http.StatusInternalServerError, authpeer.CodeBadRequest, err.Error())
		return
	}

	s.Manager.TriggerReconcile()
	snap = waitForRevision(r.Context(), s.Manager, cfg.Revision, 1500*time.Millisecond)

	publicPort := snap.PublicPort
	if publicPort == 0 {
		publicPort = DefaultHTTPSPort
	}
	active := ActiveRoute{
		Name:             route.Name,
		Host:             route.FullHost(peerLabel, domain),
		URL:              route.PublicURL(peerLabel, domain, publicPort),
		Target:           route.Target,
		PreserveHost:     route.ShouldPreserveHost(),
		InsecureUpstream: route.InsecureUpstream,
		Status:           "up",
	}
	for _, ar := range snap.Routes {
		if strings.EqualFold(ar.Name, route.Name) {
			active = ar
			break
		}
	}
	if s.Log != nil {
		peer := authpeer.PeerFromContext(r.Context())
		peerName := ""
		if peer != nil {
			peerName = peer.Name
		}
		s.Log.Info("Added HTTPS route via paired peer", "route", route.Name, "target", route.Target, "by_peer", peerName)
	}
	writeRPCJSON(w, http.StatusOK, AddRouteResponse{
		Hostname: s.Hostname,
		Replaced: replaced,
		Route:    active,
	})
}

func (s *PeerServer) handleRemove(w http.ResponseWriter, r *http.Request) {
	if s.ConfigStore == nil || s.Manager == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "routes_unavailable", "HTTPS routes are not active on this peer")
		return
	}
	var req RemoveRouteRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRouteRPCBodyBytes)).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, authpeer.CodeBadRequest, fmt.Sprintf("invalid request JSON: %v", err))
		return
	}
	if !req.All && len(req.Names) == 0 {
		writeRPCError(w, http.StatusBadRequest, authpeer.CodeBadRequest, "specify route name(s) or all=true")
		return
	}
	snap := s.Manager.Snapshot()
	domain := snap.Domain
	if domain == "" {
		domain = localdns.DefaultDomain
	}
	peerLabel := snap.PeerLabel
	if peerLabel == "" {
		peerLabel = localdns.NormalizePeerLabel(s.Hostname)
	}
	cfg, removed, err := s.ConfigStore.RemoveRoutes(r.Context(), req.Names, req.All, peerLabel, domain)
	if err != nil {
		writeRPCError(w, http.StatusInternalServerError, authpeer.CodeBadRequest, err.Error())
		return
	}
	if len(removed) > 0 {
		s.Manager.TriggerReconcile()
		_ = waitForRevision(r.Context(), s.Manager, cfg.Revision, 1500*time.Millisecond)
	}
	if removed == nil {
		removed = []Route{}
	}
	writeRPCJSON(w, http.StatusOK, RemoveRouteResponse{
		Hostname: s.Hostname,
		Removed:  removed,
	})
}

func waitForRevision(ctx context.Context, mgr *Manager, targetRev int64, maxWait time.Duration) RuntimeState {
	deadline := time.Now().Add(maxWait)
	for {
		cur := mgr.Snapshot()
		if cur.Revision >= targetRev || !time.Now().Before(deadline) {
			return cur
		}
		select {
		case <-ctx.Done():
			return cur
		case <-time.After(30 * time.Millisecond):
		}
	}
}

// FetchPeerCA fetches a paired peer's public domain-constrained Root CA cert
// over pinned mutual TLS.
func FetchPeerCA(ctx context.Context, peer authpeer.PeerConfig) (*PeerCAResponse, error) {
	var out PeerCAResponse
	if err := peerJSONRequest(ctx, peer, http.MethodGet, pathRoutesCA, nil, &out); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.CertPEM) == "" {
		return nil, errors.New("peer returned empty CA certificate")
	}
	return &out, nil
}

// ListPeerRoutes fetches the live HTTPS routes hosted by a paired peer.
func ListPeerRoutes(ctx context.Context, peer authpeer.PeerConfig) (*PeerRoutesResponse, error) {
	var out PeerRoutesResponse
	if err := peerJSONRequest(ctx, peer, http.MethodGet, pathRoutesList, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddPeerRoute registers or updates an HTTPS route on a paired peer over pinned mTLS.
func AddPeerRoute(ctx context.Context, peer authpeer.PeerConfig, req AddRouteRequest) (*AddRouteResponse, error) {
	var out AddRouteResponse
	if err := peerJSONRequest(ctx, peer, http.MethodPost, pathRoutesAdd, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemovePeerRoutes removes HTTPS routes on a paired peer over pinned mTLS.
func RemovePeerRoutes(ctx context.Context, peer authpeer.PeerConfig, req RemoveRouteRequest) (*RemoveRouteResponse, error) {
	var out RemoveRouteResponse
	if err := peerJSONRequest(ctx, peer, http.MethodPost, pathRoutesRemove, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func peerJSONRequest(ctx context.Context, peer authpeer.PeerConfig, method, path string, payload any, out any) error {
	tr, addr, err := authpeer.NewPeerTransport(peer)
	if err != nil {
		return err
	}
	tr.TLSHandshakeTimeout = 5 * time.Second
	tr.ResponseHeaderTimeout = 10 * time.Second
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+addr+path, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(authpeer.HeaderClientVersion, version.String())

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("peer %s does not support HTTPS routes (upgrade tunneler on that peer)", addr)
	}
	if resp.StatusCode >= 300 {
		return authpeer.DecodeAgentError(resp.StatusCode, resp.Body)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(out); err != nil {
			return fmt.Errorf("decode peer routes response: %w", err)
		}
	}
	return nil
}

func writeRPCJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRPCError(w http.ResponseWriter, status int, code, msg string) {
	writeRPCJSON(w, status, authpeer.ErrorResponse{
		Code:    code,
		Message: msg,
	})
}
