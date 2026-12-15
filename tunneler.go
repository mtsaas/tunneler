// Package tunneler embeds a tunneler client in a Go program for reaching
// services inside Kubernetes clusters through a tunneler coordinator.
//
// The package intentionally exposes standard-library seams (net.Conn,
// DialContext, net.Listener via ListenLocal, and http.RoundTripper) so callers
// can plug any database, Redis, HTTP, gRPC, or Kubernetes client into tunneler
// without pulling driver or Kubernetes dependencies into this package.
//
// By default, Open reuses the local tunneler CLI login state
// (~/.config/tunneler/config.json) and honors TUNNELER_SERVER. Callers in
// automation or headless services can instead supply Options.Server and
// Options.TokenFunc directly.
//
// Example (Postgres with pgx):
//
//	t, err := tunneler.Open(ctx, tunneler.Options{})
//	if err != nil {
//	    return err
//	}
//	defer t.Close()
//
//	pg, err := t.Postgres(ctx, tunneler.Selector{"cluster": "prod", "team": "shop"})
//	if err != nil {
//	    return err
//	}
//	defer pg.Close()
//
//	cfg, err := pgxpool.ParseConfig(pg.DSN())
//	cfg.ConnConfig.DialFunc = pg.DialContext
//	pool, err := pgxpool.NewWithConfig(ctx, cfg)
package tunneler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/clientauth"
	"github.com/mtsaas/tunneler/internal/coordclient"
	"github.com/mtsaas/tunneler/internal/version"
)

// Sentinel errors returned by this package. Use errors.Is to test for them and
// errors.As with *Error to inspect structured coordinator errors.
var (
	// ErrNotLoggedIn indicates that no usable login is available and the user
	// must sign in (for example with "tunneler auth login").
	ErrNotLoggedIn = clientauth.ErrNotLoggedIn

	// ErrProviderChanged indicates that the coordinator's identity provider
	// changed since the saved login was created.
	ErrProviderChanged = clientauth.ErrProviderChanged

	// ErrNoServer indicates that no coordinator URL was configured.
	ErrNoServer = errors.New("no coordinator configured")

	// ErrNoMatch indicates that no accessible service matched the selector.
	ErrNoMatch = errors.New("no matching service")

	// ErrAmbiguous indicates that a selector matched multiple services.
	ErrAmbiguous = errors.New("selector matched multiple services")

	// ErrNotReady indicates that a matched service is registered but its exit
	// node cannot currently reach it.
	ErrNotReady = errors.New("service is not ready")

	// ErrWrongKind indicates that a selector or matched service has a different
	// kind than the typed connect method requested.
	ErrWrongKind = errors.New("service kind mismatch")

	// ErrSessionEnded indicates that the coordinator ended or revoked the
	// session (or the session reached its expiry).
	ErrSessionEnded = errors.New("session ended")

	// ErrSessionClosed indicates that the session or parent Client was closed
	// locally.
	ErrSessionClosed = errors.New("session closed")
)

// Selector matches services carrying every specified label=value pair.
// Every service carries the labels "cluster", "kind", and "name" in addition
// to its own labels.
type Selector map[string]string

// RedisMode describes how a Redis service is deployed.
type RedisMode string

const (
	RedisStandalone RedisMode = "standalone"
	RedisCluster    RedisMode = "cluster"
)

// RedisNode identifies one node of a Redis Cluster service.
type RedisNode struct {
	ID   string
	Addr string
}

// Cluster is a cluster with a connected exit node and the services on it that
// the caller may access.
type Cluster struct {
	Name     string
	Services []Service
}

// Service describes a reachable service advertised by a cluster's exit node.
type Service struct {
	Name       string
	Kind       string
	Access     string
	Database   string
	RedisMode  RedisMode
	RedisNodes []RedisNode
	Labels     map[string]string
	Ready      bool
	Status     string
}

// Grant describes an access grant that applies to the authenticated caller.
type Grant struct {
	Group  string
	User   string
	Labels map[string]string
	Roles  []string
}

// AuthStatus describes the caller's identity and grants as seen by the
// coordinator.
type AuthStatus struct {
	Subject  string
	UserID   string
	Username string
	Groups   []string
	Admin    bool
	Grants   []Grant
	Clusters []Cluster
}

// Error is a structured error returned by the coordinator or by service
// selection.
type Error struct {
	Status  int
	Message string
	Code    string
	Matches []Cluster

	sentinel error
}

func (e *Error) Error() string { return e.Message }

func (e *Error) Unwrap() error { return e.sentinel }

// Options configures an embedded tunneler Client.
//
// The zero value reuses the local tunneler CLI login state
// (~/.config/tunneler/config.json) and honors the TUNNELER_SERVER environment
// variable.
type Options struct {
	// Server is the coordinator's base URL (for example
	// "https://tunneler.example.com"). If empty, the server URL is loaded from
	// StatePath or TUNNELER_SERVER.
	Server string

	// TokenFunc returns a bearer ID token for coordinator requests. When set,
	// StatePath is not read and no on-disk credential state is used.
	TokenFunc func(ctx context.Context) (string, error)

	// StatePath is the path to a tunneler config.json file holding OIDC or
	// auth-peer credentials. Ignored when TokenFunc is set. If empty, the
	// default CLI state path (~/.config/tunneler/config.json) is used.
	StatePath string

	// HTTPClient optionally overrides the *http.Client used for coordinator
	// API requests, OIDC token refreshes, WebSocket tunnel handshakes, and
	// gateway requests. If nil, http.DefaultClient is used.
	HTTPClient *http.Client

	// UserAgent optionally identifies the embedding application in coordinator
	// audit logs (for example "my-sync-tool/1.2.0"). The SDK automatically
	// appends "tunneler-go/<version>" so embedded traffic is always
	// distinguishable from the CLI.
	UserAgent string

	// Logger receives diagnostic logs. If nil, logging is discarded.
	Logger *slog.Logger
}

// Client talks to a tunneler coordinator and opens strongly-typed sessions and
// gateways to cluster services.
//
// A Client is safe for concurrent use by multiple goroutines. Calling Close
// revokes all active sessions opened through the Client.
type Client struct {
	server     string
	userAgent  string
	token      coordclient.TokenFunc
	coord      *coordclient.Client
	httpClient *http.Client
	log        *slog.Logger

	mu       sync.Mutex
	closed   bool
	sessions map[*session]struct{}
}

func buildUserAgent(custom string) string {
	sdk := "tunneler-go/" + version.Token()
	custom = strings.TrimSpace(custom)
	if custom == "" {
		return sdk
	}
	return custom + " " + sdk
}

// Open initializes a Client and verifies that a coordinator URL and usable
// credentials are available (refreshing an expired saved login if needed).
func Open(ctx context.Context, opts Options) (*Client, error) {
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	server := strings.TrimRight(strings.TrimSpace(opts.Server), "/")
	if server == "" {
		server = strings.TrimRight(strings.TrimSpace(os.Getenv("TUNNELER_SERVER")), "/")
	}

	var tokenFn coordclient.TokenFunc
	if opts.TokenFunc != nil {
		if server == "" {
			return nil, ErrNoServer
		}
		tokenFn = opts.TokenFunc
	} else {
		statePath := opts.StatePath
		if statePath == "" {
			var err error
			statePath, err = clientauth.DefaultStatePath()
			if err != nil {
				return nil, err
			}
		}
		store, err := clientauth.LoadStore(statePath, server, opts.HTTPClient, log)
		if err != nil {
			return nil, err
		}
		server = strings.TrimRight(store.Server, "/")
		if server == "" {
			return nil, ErrNoServer
		}
		tokenFn = store.Token
	}

	ua := buildUserAgent(opts.UserAgent)
	c := &Client{
		server:     server,
		userAgent:  ua,
		token:      tokenFn,
		httpClient: opts.HTTPClient,
		log:        log,
		sessions:   make(map[*session]struct{}),
	}
	c.coord = &coordclient.Client{
		Server:    server,
		Token:     tokenFn,
		HTTP:      opts.HTTPClient,
		UserAgent: ua,
	}

	if _, err := c.token(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// Server returns the coordinator base URL used by this Client.
func (c *Client) Server() string { return c.server }

// AuthStatus returns the caller's identity, grants, and reachable services as
// seen by the coordinator.
func (c *Client) AuthStatus(ctx context.Context) (*AuthStatus, error) {
	st, err := c.coord.AuthStatus(ctx)
	if err != nil {
		return nil, wrapAPIError(err)
	}
	out := &AuthStatus{
		Subject:  st.Subject,
		UserID:   st.UserID,
		Username: st.Username,
		Groups:   append([]string(nil), st.Groups...),
		Admin:    st.Admin,
		Grants:   make([]Grant, len(st.Grants)),
		Clusters: convertClusters(st.Clusters),
	}
	for i, g := range st.Grants {
		out.Grants[i] = Grant{
			Group:  g.Group,
			User:   g.User,
			Labels: maps.Clone(g.Labels),
			Roles:  append([]string(nil), g.Roles...),
		}
	}
	return out, nil
}

// Services returns the services the caller may reach, grouped by cluster.
func (c *Client) Services(ctx context.Context) ([]Cluster, error) {
	clusters, err := c.coord.Services(ctx)
	if err != nil {
		return nil, wrapAPIError(err)
	}
	return convertClusters(clusters), nil
}

// Close closes and revokes all active sessions opened through this Client.
// Subsequent calls to open new sessions return ErrSessionClosed.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	active := make([]*session, 0, len(c.sessions))
	for s := range c.sessions {
		active = append(active, s)
	}
	clear(c.sessions)
	c.mu.Unlock()

	var errs []error
	for _, s := range active {
		if err := s.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Client) baseTransport() http.RoundTripper {
	if c.httpClient != nil && c.httpClient.Transport != nil {
		return c.httpClient.Transport
	}
	return http.DefaultTransport
}

func (c *Client) registerSession(s *session) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrSessionClosed
	}
	c.sessions[s] = struct{}{}
	return nil
}

func (c *Client) unregisterSession(s *session) {
	c.mu.Lock()
	delete(c.sessions, s)
	c.mu.Unlock()
}

func convertClusters(in []api.Cluster) []Cluster {
	out := make([]Cluster, len(in))
	for i, cl := range in {
		services := make([]Service, len(cl.Services))
		for j, s := range cl.Services {
			services[j] = convertService(s)
		}
		out[i] = Cluster{Name: cl.Name, Services: services}
	}
	return out
}

func convertService(s api.Service) Service {
	nodes := make([]RedisNode, len(s.RedisNodes))
	for i, n := range s.RedisNodes {
		nodes[i] = RedisNode{ID: n.ID, Addr: n.Addr}
	}
	return Service{
		Name:       s.Name,
		Kind:       s.Kind,
		Access:     s.Access,
		Database:   s.Database,
		RedisMode:  RedisMode(s.RedisMode),
		RedisNodes: nodes,
		Labels:     maps.Clone(s.Labels),
		Ready:      s.Ready,
		Status:     s.Status,
	}
}

func wrapAPIError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		return err
	}
	e := &Error{
		Status:  apiErr.Status,
		Message: apiErr.Message,
		Code:    apiErr.Code,
		Matches: convertClusters(apiErr.Matches),
	}
	switch apiErr.Status {
	case http.StatusUnauthorized:
		e.sentinel = ErrNotLoggedIn
	case http.StatusConflict:
		if len(apiErr.Matches) > 0 {
			e.sentinel = ErrAmbiguous
		}
	case http.StatusServiceUnavailable:
		e.sentinel = ErrNotReady
	}
	return e
}

func (c *Client) selectService(ctx context.Context, expectedKind string, sel Selector) (string, Service, error) {
	if got, ok := sel["kind"]; ok && got != expectedKind {
		return "", Service{}, fmt.Errorf("%w: selector specifies kind=%q, want %q", ErrWrongKind, got, expectedKind)
	}
	merged := make(map[string]string, len(sel)+1)
	maps.Copy(merged, sel)
	merged["kind"] = expectedKind

	clusters, err := c.Services(ctx)
	if err != nil {
		return "", Service{}, err
	}

	var matches []Cluster
	var choices []Service
	var owners []string
	for _, cl := range clusters {
		var svcs []Service
		for _, s := range cl.Services {
			if labelsMatch(merged, s.Labels) {
				svcs = append(svcs, s)
				choices = append(choices, s)
				owners = append(owners, cl.Name)
			}
		}
		if len(svcs) > 0 {
			matches = append(matches, Cluster{Name: cl.Name, Services: svcs})
		}
	}

	switch len(choices) {
	case 0:
		return "", Service{}, &Error{
			Status:   http.StatusForbidden,
			Message:  fmt.Sprintf("no %s service you have access to matches selector", expectedKind),
			sentinel: ErrNoMatch,
		}
	case 1:
		cluster, svc := owners[0], choices[0]
		if !svc.Ready {
			return "", Service{}, &Error{
				Status:   http.StatusServiceUnavailable,
				Message:  fmt.Sprintf("%s/%s is registered but its exit node cannot reach it: %s", cluster, svc.Name, svc.Status),
				sentinel: ErrNotReady,
			}
		}
		return cluster, svc, nil
	default:
		return "", Service{}, &Error{
			Status:   http.StatusConflict,
			Message:  fmt.Sprintf("selector matches %d %s services; add labels until it matches one (name=... always will)", len(choices), expectedKind),
			Matches:  matches,
			sentinel: ErrAmbiguous,
		}
	}
}

func labelsMatch(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
