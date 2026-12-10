package portmirror

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/tunnel"
)

const (
	defaultPollInterval      = 1 * time.Second
	defaultKeepaliveInterval = 20 * time.Second
	dialLocalTimeout         = 5 * time.Second
)

// Snapshot is the JSON payload returned by /v1/ports/list and pushed over
// /v1/ports/watch SSE events.
type Snapshot struct {
	Listeners []ListenerInfo `json:"listeners"`
}

// Server serves /v1/ports/list, /v1/ports/watch (SSE), /v1/ports/mirrors, and
// /v1/ports/dial/{port} (WebSocket TCP splice) behind authpeer.Server.RequirePeer.
type Server struct {
	Log      *slog.Logger
	Hostname string

	// ListListeners enumerates local listening TCP sockets. Defaults to
	// ListLocalListeners when nil.
	ListListeners func(ctx context.Context) ([]ListenerInfo, error)

	// DialLocal connects to a local target port on this host. Defaults to
	// dialing 127.0.0.1 and [::1] when nil.
	DialLocal func(ctx context.Context, port int, familyHint string) (net.Conn, error)

	// IgnorePorts, if non-nil, returns a set of ports that must be hidden from
	// discovery and refused by /v1/ports/dial (used to prevent mirror loops
	// when two machines mirror each other).
	IgnorePorts func() map[int]bool

	// MirrorsForPeer, if non-nil, returns the mirror rules and live mirrors
	// this daemon maintains for the authenticated calling peer (by fingerprint).
	MirrorsForPeer func(ctx context.Context, fingerprint string) (PeerMirrors, error)

	// IsPeerValid, if non-nil, is checked on keepalives to terminate active
	// watch streams immediately after a peer is revoked.
	IsPeerValid func(ctx context.Context, fingerprint string) bool

	// DisableContainerWatch disables Docker/OrbStack/Podman event watching
	// (useful in unit tests).
	DisableContainerWatch bool

	// PollInterval overrides the fallback listener diff interval (default 1s).
	PollInterval time.Duration

	// KeepaliveInterval overrides the SSE keepalive/revocation check interval (default 20s).
	KeepaliveInterval time.Duration

	initOnce sync.Once
	ctx      context.Context
	cancel   context.CancelFunc

	mu          sync.Mutex
	closed      bool
	lastSnap    []ListenerInfo
	hasSnap     bool
	subscribers map[chan []ListenerInfo]struct{}
	hubCancel   context.CancelFunc
	hubDone     chan struct{}
	activeConns map[net.Conn]struct{}
}

func (s *Server) init() {
	s.initOnce.Do(func() {
		if s.Log == nil {
			s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		if s.ListListeners == nil {
			s.ListListeners = ListLocalListeners
		}
		if s.DialLocal == nil {
			s.DialLocal = dialLocalPort
		}
		if s.PollInterval <= 0 {
			s.PollInterval = defaultPollInterval
		}
		if s.KeepaliveInterval <= 0 {
			s.KeepaliveInterval = defaultKeepaliveInterval
		}
		s.ctx, s.cancel = context.WithCancel(context.Background())
		s.subscribers = make(map[chan []ListenerInfo]struct{})
		s.activeConns = make(map[net.Conn]struct{})
	})
}

// Close shuts down all active SSE watch streams, background watchers, and open
// TCP splice connections.
func (s *Server) Close() {
	s.init()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	hubCancel := s.hubCancel
	hubDone := s.hubDone
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	s.cancel()
	if hubCancel != nil {
		hubCancel()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if hubDone != nil {
		<-hubDone
	}
}

// ServeHTTP dispatches /v1/ports/* requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.init()
	path := strings.TrimPrefix(r.URL.Path, "/v1/ports")
	switch {
	case path == "/list" && r.Method == http.MethodGet:
		s.handleList(w, r)
	case path == "/watch" && r.Method == http.MethodGet:
		s.handleWatch(w, r)
	case path == "/mirrors" && r.Method == http.MethodGet:
		s.handleMirrors(w, r)
	case strings.HasPrefix(path, "/dial/") && r.Method == http.MethodGet:
		s.handleDial(w, r, strings.TrimPrefix(path, "/dial/"))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleMirrors(w http.ResponseWriter, r *http.Request) {
	peer := authpeer.PeerFromContext(r.Context())
	if peer == nil {
		http.Error(w, "peer authentication required", http.StatusForbidden)
		return
	}
	var out PeerMirrors
	if s.MirrorsForPeer != nil {
		var err error
		out, err = s.MirrorsForPeer(r.Context(), peer.Fingerprint)
		if err != nil {
			http.Error(w, fmt.Sprintf("list peer mirrors: %v", err), http.StatusInternalServerError)
			return
		}
	}
	if out.Hostname == "" {
		out.Hostname = s.Hostname
	}
	if out.Rules == nil {
		out.Rules = []Rule{}
	}
	if out.Mirrors == nil {
		out.Mirrors = []ActiveMirror{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) scan(ctx context.Context) ([]ListenerInfo, error) {
	raw, err := s.ListListeners(ctx)
	if err != nil {
		return nil, err
	}
	var ignore map[int]bool
	if s.IgnorePorts != nil {
		ignore = s.IgnorePorts()
	}
	return NormalizeListeners(raw, ignore), nil
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	listeners, err := s.scan(r.Context())
	if err != nil {
		http.Error(w, fmt.Sprintf("list listeners: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(Snapshot{Listeners: listeners})
}

func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	peer := authpeer.PeerFromContext(r.Context())
	ch, initial, unsubscribe, err := s.subscribe(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer unsubscribe()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	if err := writeSSESnapshot(w, flusher, initial); err != nil {
		return
	}

	keepalive := time.NewTicker(s.KeepaliveInterval)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case snap, ok := <-ch:
			if !ok {
				return
			}
			if peer != nil && s.IsPeerValid != nil && !s.IsPeerValid(r.Context(), peer.Fingerprint) {
				return
			}
			if err := writeSSESnapshot(w, flusher, snap); err != nil {
				return
			}
		case <-keepalive.C:
			if peer != nil && s.IsPeerValid != nil && !s.IsPeerValid(r.Context(), peer.Fingerprint) {
				return
			}
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSESnapshot(w io.Writer, flusher http.Flusher, listeners []ListenerInfo) error {
	if listeners == nil {
		listeners = []ListenerInfo{}
	}
	data, err := json.Marshal(Snapshot{Listeners: listeners})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", data); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func (s *Server) subscribe(ctx context.Context) (chan []ListenerInfo, []ListenerInfo, func(), error) {
	// Take a fresh initial scan before registering so a new watcher always
	// receives the latest state immediately.
	initial, err := s.scan(ctx)
	if err != nil {
		initial = nil
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("port mirror server closed")
	}
	if initial != nil {
		s.lastSnap = cloneListeners(initial)
		s.hasSnap = true
	} else if s.hasSnap {
		initial = cloneListeners(s.lastSnap)
	}
	ch := make(chan []ListenerInfo, 4)
	s.subscribers[ch] = struct{}{}
	if s.hubCancel == nil {
		hubCtx, cancel := context.WithCancel(s.ctx)
		done := make(chan struct{})
		s.hubCancel = cancel
		s.hubDone = done
		go s.runHub(hubCtx, done)
	}
	s.mu.Unlock()

	unsub := func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		var hubCancel context.CancelFunc
		if len(s.subscribers) == 0 && s.hubCancel != nil {
			hubCancel = s.hubCancel
			s.hubCancel = nil
		}
		s.mu.Unlock()
		if hubCancel != nil {
			hubCancel()
		}
	}
	return ch, initial, unsub, nil
}

func (s *Server) runHub(ctx context.Context, done chan struct{}) {
	defer close(done)

	trigger := make(chan struct{}, 1)
	signalScan := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}

	pidWatcher, err := NewPIDWatcher(signalScan)
	if err != nil {
		s.Log.Debug("PID exit watcher unavailable; falling back to periodic scan", "err", err)
	} else {
		defer pidWatcher.Close()
	}

	if !s.DisableContainerWatch {
		go watchContainerEvents(ctx, signalScan)
	}

	syncPIDs := func(snap []ListenerInfo) {
		if pidWatcher == nil {
			return
		}
		pids := make([]int, 0, len(snap))
		for _, li := range snap {
			if li.PID > 0 {
				pids = append(pids, li.PID)
			}
		}
		pidWatcher.SetPIDs(pids)
	}

	// Register PIDs from any initial snapshot already cached.
	s.mu.Lock()
	if s.hasSnap {
		syncPIDs(s.lastSnap)
	}
	s.mu.Unlock()

	ticker := time.NewTicker(s.PollInterval)
	defer ticker.Stop()

	doScan := func() {
		snap, err := s.scan(ctx)
		if err != nil {
			return
		}
		syncPIDs(snap)

		s.mu.Lock()
		changed := !s.hasSnap || !ListenersEqual(s.lastSnap, snap)
		if changed {
			s.lastSnap = cloneListeners(snap)
			s.hasSnap = true
			for ch := range s.subscribers {
				// Coalesce if a slow consumer already has a pending snapshot.
				select {
				case ch <- cloneListeners(snap):
				default:
					select {
					case <-ch:
					default:
					}
					select {
					case ch <- cloneListeners(snap):
					default:
					}
				}
			}
		}
		s.mu.Unlock()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			doScan()
		case <-ticker.C:
			doScan()
		}
	}
}

func (s *Server) handleDial(w http.ResponseWriter, r *http.Request, portStr string) {
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 1 || port > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}
	if s.IgnorePorts != nil && s.IgnorePorts()[port] {
		http.Error(w, "port is locally mirrored and cannot be dialed back", http.StatusForbidden)
		return
	}

	familyHint := s.familyHintForPort(port)
	targetConn, err := s.DialLocal(r.Context(), port, familyHint)
	if err != nil {
		http.Error(w, fmt.Sprintf("dial localhost:%d: %v", port, err), http.StatusBadGateway)
		return
	}

	wsConn, err := tunnel.Accept(w, r)
	if err != nil {
		_ = targetConn.Close()
		return
	}

	s.trackConn(targetConn, true)
	s.trackConn(wsConn, true)
	defer func() {
		s.trackConn(targetConn, false)
		s.trackConn(wsConn, false)
	}()

	tunnel.Splice(wsConn, targetConn)
}

func (s *Server) familyHintForPort(port int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, li := range s.lastSnap {
		if li.Port == port {
			return li.Family
		}
	}
	return ""
}

func (s *Server) trackConn(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.closed {
			_ = c.Close()
			return
		}
		s.activeConns[c] = struct{}{}
	} else {
		delete(s.activeConns, c)
	}
}

func dialLocalPort(ctx context.Context, port int, familyHint string) (net.Conn, error) {
	d := net.Dialer{Timeout: dialLocalTimeout}
	addrs := []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		net.JoinHostPort("::1", strconv.Itoa(port)),
	}
	if familyHint == "tcp6" {
		addrs[0], addrs[1] = addrs[1], addrs[0]
	}
	var lastErr error
	for _, addr := range addrs {
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func cloneListeners(in []ListenerInfo) []ListenerInfo {
	if len(in) == 0 {
		return nil
	}
	out := make([]ListenerInfo, len(in))
	copy(out, in)
	return out
}
