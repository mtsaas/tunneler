package tunneler

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// TCPSession is an open session to a generic kind=tcp service. It carries raw
// TCP byte streams over the coordinator without database credentials or a DSN.
type TCPSession struct {
	*session
}

// TCP opens a session to the unique kind=tcp service matching sel.
func (c *Client) TCP(ctx context.Context, sel Selector) (*TCPSession, error) {
	s, err := c.openSession(ctx, "tcp", sel)
	if err != nil {
		return nil, err
	}
	return &TCPSession{session: s}, nil
}

// Dial opens a new tunneled connection to the TCP service.
func (s *TCPSession) Dial(ctx context.Context) (net.Conn, error) {
	return s.dial(ctx)
}

// DialContext matches the signature of (*net.Dialer).DialContext so a
// TCPSession can be passed directly to http.Transport.DialContext,
// grpc.WithContextDialer, or other standard Go dialer hooks. The network and
// addr parameters are ignored because the target is fixed by the session.
func (s *TCPSession) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return s.dial(ctx)
}

// ListenLocal starts a local loopback TCP listener forwarding connections over
// this session. If addr is empty, it listens on "127.0.0.1:0".
func (s *TCPSession) ListenLocal(ctx context.Context, addr string) (*LocalProxy, error) {
	return s.listenLocal(ctx, addr)
}

// PostgresSession is an open session to a kind=postgres service with a
// temporary database account provisioned by the exit node.
type PostgresSession struct {
	*session
}

// Postgres opens a session to the unique kind=postgres service matching sel.
func (c *Client) Postgres(ctx context.Context, sel Selector) (*PostgresSession, error) {
	s, err := c.openSession(ctx, "postgres", sel)
	if err != nil {
		return nil, err
	}
	return &PostgresSession{session: s}, nil
}

// Database returns the database name this session is scoped to.
func (s *PostgresSession) Database() string { return s.info.Database }

// Username returns the temporary PostgreSQL role provisioned for this session.
func (s *PostgresSession) Username() string { return s.info.Username }

// Password returns the password for the temporary PostgreSQL role.
func (s *PostgresSession) Password() string { return s.info.Password }

// DSN returns a PostgreSQL connection string carrying the session's temporary
// credentials and database, ready to parse with drivers that accept a custom
// DialFunc (such as pgx.ParseConfig / pgxpool.ParseConfig with
// ConnConfig.DialFunc = pg.DialContext).
//
// It uses the literal loopback address 127.0.0.1:5432 so drivers skip DNS
// resolution before invoking DialContext. For drivers that do not support a
// custom dialer, call ListenLocal and pass lp.Addr() to DSNForAddr.
func (s *PostgresSession) DSN() string {
	return s.DSNForAddr("127.0.0.1:5432")
}

// DSNForAddr returns a PostgreSQL connection string targeting addr (typically
// the address returned by ListenLocal).
func (s *PostgresSession) DSNForAddr(addr string) string {
	return (&url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(s.info.Username, s.info.Password),
		Host:   addr,
		Path:   "/" + s.info.Database,
		// The hop to the coordinator is TLS; the stream carried over it does
		// not need a second TLS negotiation.
		RawQuery: "sslmode=disable",
	}).String()
}

// Dial opens a new tunneled connection to the PostgreSQL service.
func (s *PostgresSession) Dial(ctx context.Context) (net.Conn, error) {
	return s.dial(ctx)
}

// DialContext matches the signature of (*net.Dialer).DialContext and
// pgconn.Config.DialFunc.
func (s *PostgresSession) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return s.dial(ctx)
}

// ListenLocal starts a local loopback TCP listener forwarding connections over
// this session. If addr is empty, it listens on "127.0.0.1:0".
func (s *PostgresSession) ListenLocal(ctx context.Context, addr string) (*LocalProxy, error) {
	return s.listenLocal(ctx, addr)
}

// RedisSession is an open session to a kind=redis service with a temporary
// Redis ACL user provisioned by the exit node.
type RedisSession struct {
	*session
}

// Redis opens a session to the unique kind=redis service matching sel.
func (c *Client) Redis(ctx context.Context, sel Selector) (*RedisSession, error) {
	s, err := c.openSession(ctx, "redis", sel)
	if err != nil {
		return nil, err
	}
	return &RedisSession{session: s}, nil
}

// Username returns the temporary Redis ACL username provisioned for this session.
func (s *RedisSession) Username() string { return s.info.Username }

// Password returns the password for the temporary Redis ACL user.
func (s *RedisSession) Password() string { return s.info.Password }

// Database returns the Redis database index advertised for this session, if any.
func (s *RedisSession) Database() string { return s.info.Database }

// Mode returns whether this Redis service is standalone or cluster.
func (s *RedisSession) Mode() RedisMode {
	if s.info.RedisMode == "" {
		return RedisStandalone
	}
	return RedisMode(s.info.RedisMode)
}

// Nodes returns the advertised Redis Cluster nodes (empty for standalone Redis).
func (s *RedisSession) Nodes() []RedisNode {
	nodes := make([]RedisNode, len(s.info.RedisNodes))
	for i, n := range s.info.RedisNodes {
		nodes[i] = RedisNode{ID: n.ID, Addr: n.Addr}
	}
	return nodes
}

// URL returns a Redis connection URL carrying the session's temporary ACL
// credentials, ready to parse with drivers that accept a custom Dialer (such
// as go-redis's redis.ParseURL with Options.Dialer = rd.DialContext) in
// standalone mode.
//
// For Redis Cluster sessions, call ListenLocal and connect your cluster client
// to lp.Addr() with Username() and Password().
func (s *RedisSession) URL() string {
	return s.URLForAddr("127.0.0.1:6379")
}

// URLForAddr returns a Redis connection URL targeting addr (typically the
// address returned by ListenLocal).
func (s *RedisSession) URLForAddr(addr string) string {
	u := &url.URL{
		Scheme: "redis",
		User:   url.UserPassword(s.info.Username, s.info.Password),
		Host:   addr,
	}
	if s.info.Database != "" {
		u.Path = "/" + s.info.Database
	}
	return u.String()
}

// Dial opens a new tunneled connection to a standalone Redis service.
// For Redis Cluster sessions, use ListenLocal or DialNode.
func (s *RedisSession) Dial(ctx context.Context) (net.Conn, error) {
	if s.Mode() == RedisCluster {
		return nil, errors.New("tunneler: redis cluster sessions require ListenLocal or DialNode")
	}
	return s.dial(ctx)
}

// DialContext matches the signature of (*net.Dialer).DialContext and go-redis's
// Options.Dialer for standalone Redis sessions.
func (s *RedisSession) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return s.Dial(ctx)
}

// DialNode opens a tunneled connection to a specific Redis Cluster node,
// supplying the local node-ID-to-port map the coordinator uses to rewrite
// cluster topology responses.
func (s *RedisSession) DialNode(ctx context.Context, nodeID string, ports map[string]int) (net.Conn, error) {
	return s.dialRedisNode(ctx, nodeID, ports)
}

// ListenLocal starts local loopback TCP forwarding for this Redis session.
// For Redis Cluster sessions it binds one local port per cluster node and
// configures topology rewriting automatically. If addr is empty, the primary
// listener binds "127.0.0.1:0".
func (s *RedisSession) ListenLocal(ctx context.Context, addr string) (*LocalProxy, error) {
	return s.listenLocal(ctx, addr)
}

// KubernetesGateway reaches a cluster's Kubernetes API server per request
// through the coordinator's HTTP gateway. Because Kubernetes access is
// stateless and carries the caller's token on each request, there is no
// session to hold or close.
type KubernetesGateway struct {
	client  *Client
	cluster string
	service Service
	url     string
}

// Kubernetes resolves the unique kind=kubernetes service matching sel and
// returns a stateless gateway for reaching its API server.
func (c *Client) Kubernetes(ctx context.Context, sel Selector) (*KubernetesGateway, error) {
	cluster, svc, err := c.selectService(ctx, "kubernetes", sel)
	if err != nil {
		return nil, err
	}
	return &KubernetesGateway{
		client:  c,
		cluster: cluster,
		service: svc,
		url:     c.coord.GatewayURL(cluster, svc.Name),
	}, nil
}

// Cluster returns the name of the cluster hosting the Kubernetes API.
func (g *KubernetesGateway) Cluster() string { return g.cluster }

// Service returns the service name within the cluster.
func (g *KubernetesGateway) Service() string { return g.service.Name }

// Labels returns a copy of the service's labels.
func (g *KubernetesGateway) Labels() map[string]string { return maps.Clone(g.service.Labels) }

// URL returns the coordinator gateway base URL to use as the Kubernetes API
// server host (for example in k8s.io/client-go's rest.Config.Host).
func (g *KubernetesGateway) URL() string { return g.url }

// WrapTransport wraps base so every outgoing request receives a current
// Authorization: Bearer <token> header from the Client. Its signature matches
// k8s.io/client-go's rest.Config.WrapTransport.
func (g *KubernetesGateway) WrapTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &gatewayTransport{client: g.client, base: base}
}

// Transport returns an http.RoundTripper that authenticates requests to the
// Kubernetes gateway using the Client's base HTTP transport.
func (g *KubernetesGateway) Transport() http.RoundTripper {
	return g.WrapTransport(g.client.baseTransport())
}

// HTTPClient returns an *http.Client configured with Transport() for direct
// HTTP requests against the Kubernetes API gateway.
func (g *KubernetesGateway) HTTPClient() *http.Client {
	return &http.Client{Transport: g.Transport()}
}

type gatewayTransport struct {
	client *Client
	base   http.RoundTripper
}

func (t *gatewayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.client.token(req.Context())
	if err != nil {
		return nil, err
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+token)
	if ua := t.client.userAgent; ua != "" {
		if existing := strings.TrimSpace(cloned.Header.Get("User-Agent")); existing != "" {
			if !strings.Contains(existing, ua) {
				cloned.Header.Set("User-Agent", existing+" "+ua)
			}
		} else {
			cloned.Header.Set("User-Agent", ua)
		}
	}
	return t.base.RoundTrip(cloned)
}
