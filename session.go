package tunneler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/tunnel"
)

// session holds the lifecycle, background event watcher, connection tracking,
// and revocation logic shared by all session-based service kinds. It is
// embedded unexported into TCPSession, PostgresSession, and RedisSession.
type session struct {
	client *Client
	info   api.Session

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	ended   bool
	remote  bool // coordinator already ended the session, so Close skips RevokeSession
	endErr  error
	conns   map[net.Conn]struct{}
	proxies map[*LocalProxy]struct{}
	done    chan struct{}
}

func (c *Client) openSession(ctx context.Context, expectedKind string, sel Selector) (*session, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, ErrSessionClosed
	}

	cluster, svc, err := c.selectService(ctx, expectedKind, sel)
	if err != nil {
		return nil, err
	}

	apiSess, err := c.coord.CreateSession(ctx, map[string]string{"cluster": cluster, "name": svc.Name})
	if err != nil {
		return nil, wrapAPIError(err)
	}
	if apiSess.Kind != expectedKind {
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = c.coord.RevokeSession(rctx, apiSess.ID)
		rcancel()
		return nil, fmt.Errorf("%w: coordinator created %q session for %s/%s, want %q", ErrWrongKind, apiSess.Kind, cluster, svc.Name, expectedKind)
	}

	sctx, scancel := context.WithCancel(context.Background())
	s := &session{
		client:  c,
		info:    *apiSess,
		ctx:     sctx,
		cancel:  scancel,
		conns:   make(map[net.Conn]struct{}),
		proxies: make(map[*LocalProxy]struct{}),
		done:    make(chan struct{}),
	}
	if err := c.registerSession(s); err != nil {
		scancel()
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = c.coord.RevokeSession(rctx, apiSess.ID)
		rcancel()
		return nil, err
	}

	go s.watch()
	return s, nil
}

// ID returns the coordinator-assigned session identifier.
func (s *session) ID() string { return s.info.ID }

// Cluster returns the name of the cluster hosting the service.
func (s *session) Cluster() string { return s.info.Cluster }

// Service returns the name of the service within the cluster.
func (s *session) Service() string { return s.info.Service }

// Owner returns the authenticated owner recorded on the session.
func (s *session) Owner() string { return s.info.Owner }

// ExpiresAt returns when the coordinator will automatically expire the session.
func (s *session) ExpiresAt() time.Time { return s.info.ExpiresAt }

// Done is closed when the session ends locally via Close or remotely via
// revocation or expiry.
func (s *session) Done() <-chan struct{} { return s.done }

// Err returns nil while the session is active, ErrSessionClosed if closed
// locally via Close, or an error wrapping ErrSessionEnded if the coordinator
// revoked or expired it.
func (s *session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endErr
}

// Close closes all active connections and local proxies belonging to the
// session and revokes the session on the coordinator. Close is safe to call
// multiple times.
func (s *session) Close() error {
	alreadyEnded, remoteEnded := s.finish(ErrSessionClosed, false)
	if alreadyEnded && remoteEnded {
		return nil
	}
	if alreadyEnded {
		return nil
	}
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	if err := s.client.coord.RevokeSession(rctx, s.info.ID); err != nil {
		// If the session was already gone on the coordinator, Close succeeded.
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
			return nil
		}
		return wrapAPIError(err)
	}
	return nil
}

func (s *session) finish(err error, remote bool) (alreadyEnded, wasRemote bool) {
	s.mu.Lock()
	if s.ended {
		wasRemote = s.remote
		s.mu.Unlock()
		return true, wasRemote
	}
	s.ended = true
	s.remote = remote
	s.endErr = err
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	clear(s.conns)
	proxies := make([]*LocalProxy, 0, len(s.proxies))
	for p := range s.proxies {
		proxies = append(proxies, p)
	}
	clear(s.proxies)
	close(s.done)
	s.mu.Unlock()

	s.cancel()
	s.client.unregisterSession(s)
	for _, p := range proxies {
		_ = p.closeListeners()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	return false, false
}

func (s *session) watch() {
	var expiryC <-chan time.Time
	if !s.info.ExpiresAt.IsZero() {
		timer := time.NewTimer(time.Until(s.info.ExpiresAt))
		defer timer.Stop()
		expiryC = timer.C
	}

	watchDone := make(chan string, 1)
	go func() {
		backoff := time.Second
		for s.ctx.Err() == nil {
			reason, err := s.client.coord.WatchSession(s.ctx, s.info.ID)
			if reason != "" {
				watchDone <- reason
				return
			}
			var apiErr *api.Error
			if errors.As(err, &apiErr) {
				watchDone <- "revoked or access withdrawn"
				return
			}
			if s.ctx.Err() != nil {
				return
			}
			s.client.log.Debug("session event stream interrupted; reconnecting", "session", s.info.ID, "err", err, "in", backoff.String())
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-s.ctx.Done():
				timer.Stop()
				return
			}
			backoff = min(2*backoff, 30*time.Second)
		}
	}()

	select {
	case <-s.ctx.Done():
	case reason := <-watchDone:
		s.finish(fmt.Errorf("%w: %s", ErrSessionEnded, reason), true)
	case <-expiryC:
		s.finish(fmt.Errorf("%w: session expired", ErrSessionEnded), true)
	}
}

func (s *session) dial(ctx context.Context) (net.Conn, error) {
	return s.dialWith(ctx, func(dctx context.Context) (net.Conn, error) {
		return s.client.coord.DialSession(dctx, s.info.ID)
	})
}

func (s *session) dialRedisNode(ctx context.Context, nodeID string, ports map[string]int) (net.Conn, error) {
	return s.dialWith(ctx, func(dctx context.Context) (net.Conn, error) {
		return s.client.coord.DialRedisNode(dctx, s.info.ID, nodeID, ports)
	})
}

func (s *session) dialWith(ctx context.Context, fn func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if err := s.Err(); err != nil {
		return nil, err
	}
	conn, err := fn(ctx)
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusForbidden) {
			endErr := fmt.Errorf("%w: %s", ErrSessionEnded, apiErr.Message)
			s.finish(endErr, true)
			return nil, endErr
		}
		return nil, wrapAPIError(err)
	}
	tc := &trackedConn{Conn: conn, sess: s}
	s.mu.Lock()
	if s.ended {
		err := s.endErr
		s.mu.Unlock()
		_ = conn.Close()
		return nil, err
	}
	s.conns[tc] = struct{}{}
	s.mu.Unlock()
	return tc, nil
}

func (s *session) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

type trackedConn struct {
	net.Conn
	sess *session
	once sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		c.sess.untrackConn(c)
		err = c.Conn.Close()
	})
	return err
}

// LocalProxy forwards local TCP connections over a tunneler session. It is
// intended for drivers or subprocesses that require a host:port endpoint
// rather than a custom DialContext function, and for Redis Cluster sessions.
type LocalProxy struct {
	sess      *session
	listeners []net.Listener
	addrs     []string
	host      string
	port      int

	once sync.Once
	wg   sync.WaitGroup
}

// Addr returns the primary local listen address ("host:port").
func (p *LocalProxy) Addr() string { return p.addrs[0] }

// Host returns the primary local listen host.
func (p *LocalProxy) Host() string { return p.host }

// Port returns the primary local listen port.
func (p *LocalProxy) Port() int { return p.port }

// Addrs returns all local listen addresses managed by this proxy. For Redis
// Cluster sessions this contains one address per cluster node; for all other
// sessions it has length 1.
func (p *LocalProxy) Addrs() []string { return append([]string(nil), p.addrs...) }

// Close stops accepting new local connections and closes the listeners. It
// does not revoke the underlying session.
func (p *LocalProxy) Close() error {
	p.sess.mu.Lock()
	delete(p.sess.proxies, p)
	p.sess.mu.Unlock()
	err := p.closeListeners()
	p.wg.Wait()
	return err
}

func (p *LocalProxy) closeListeners() error {
	var err error
	p.once.Do(func() {
		var errs []error
		for _, ln := range p.listeners {
			if cerr := ln.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
				errs = append(errs, cerr)
			}
		}
		err = errors.Join(errs...)
	})
	return err
}

func (s *session) listenLocal(ctx context.Context, addr string) (*LocalProxy, error) {
	if err := s.Err(); err != nil {
		return nil, err
	}
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	lc := net.ListenConfig{}
	primary, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tcpAddr := primary.Addr().(*net.TCPAddr)
	listeners := []net.Listener{primary}
	addrs := []string{tcpAddr.String()}

	var ports map[string]int
	var nodeIDs []string
	if s.info.Kind == "redis" && RedisMode(s.info.RedisMode) == RedisCluster {
		if len(s.info.RedisNodes) == 0 {
			_ = primary.Close()
			return nil, errors.New("redis cluster session advertised no nodes")
		}
		ports = make(map[string]int, len(s.info.RedisNodes))
		nodeIDs = make([]string, len(s.info.RedisNodes))
		ports[s.info.RedisNodes[0].ID] = tcpAddr.Port
		nodeIDs[0] = s.info.RedisNodes[0].ID
		for i, node := range s.info.RedisNodes[1:] {
			ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				for _, prev := range listeners {
					_ = prev.Close()
				}
				return nil, err
			}
			nodeAddr := ln.Addr().(*net.TCPAddr)
			listeners = append(listeners, ln)
			addrs = append(addrs, nodeAddr.String())
			ports[node.ID] = nodeAddr.Port
			nodeIDs[i+1] = node.ID
		}
	}

	proxy := &LocalProxy{
		sess:      s,
		listeners: listeners,
		addrs:     addrs,
		host:      tcpAddr.IP.String(),
		port:      tcpAddr.Port,
	}

	s.mu.Lock()
	if s.ended {
		err := s.endErr
		s.mu.Unlock()
		_ = proxy.closeListeners()
		return nil, err
	}
	s.proxies[proxy] = struct{}{}
	s.mu.Unlock()

	for i, ln := range listeners {
		nodeID := ""
		if len(nodeIDs) > 0 {
			nodeID = nodeIDs[i]
		}
		proxy.wg.Add(1)
		go func(listener net.Listener, nodeID string) {
			defer proxy.wg.Done()
			for {
				local, err := listener.Accept()
				if err != nil {
					return
				}
				go func(local net.Conn) {
					defer local.Close()
					var stream net.Conn
					var derr error
					if nodeID == "" {
						stream, derr = s.dial(s.ctx)
					} else {
						stream, derr = s.dialRedisNode(s.ctx, nodeID, ports)
					}
					if derr != nil {
						s.client.log.Debug("local proxy dial failed", "session", s.info.ID, "err", derr)
						return
					}
					tunnel.Splice(local, stream)
				}(local)
			}
		}(ln, nodeID)
	}

	return proxy, nil
}
