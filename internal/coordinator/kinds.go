package coordinator

import (
	"context"
	"log/slog"
	"net"
	"net/http"

	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/kube"
	"github.com/mtsaas/tunneler/internal/postgres"
	"github.com/mtsaas/tunneler/internal/redis"
	"github.com/mtsaas/tunneler/internal/tcp"
)

// dialFunc opens a connection to a service through one of its cluster's exit
// nodes. What it returns speaks whatever the exit node's half of the kind
// put on the other end.
type dialFunc func(ctx context.Context) (net.Conn, error)

type proxyConnection struct {
	NodeID string
	Ports  map[string]int
	Nodes  []api.RedisNode
}

// A kind is how the coordinator fronts one type of service. It is the
// coordinator's half; the exit node holds the other, under the same name.
// A kind is reached in one of two ways, and sets the matching field.
//
// To support a new kind of service, add it here and give the exit node its
// half in that package's kinds. Nothing else in the coordinator names a
// kind.
type kind struct {
	// proxy is set for kinds reached through sessions. The user asks for a
	// session, an exit node optionally provisions them a temporary account
	// (when accounts is true), and each connection of theirs is handed to
	// proxy, which forwards to the service (and, for protocol-aware kinds,
	// admits only the session's account and records what the client does on
	// audit, refusing what is not recorded first; see mustAudit), and closes
	// client before returning.
	proxy func(ctx context.Context, client net.Conn, dial dialFunc, s *api.Session, target proxyConnection, audit *slog.Logger) error

	// accounts reports whether sessions of this kind provision temporary
	// accounts on the exit node via OpCreateRole and drop them via OpDropRole.
	accounts bool

	// gateway is set for kinds reached per request, over HTTP. There is no
	// session and no account: every request carries the user's login, and
	// the handler acts for them. It is called once per service, and again
	// if the service is withdrawn and then offered anew.
	gateway func(dial dialFunc) gatewayHandler
}

// A gatewayHandler serves one service of a per-request kind.
type gatewayHandler interface {
	// ServeAs serves r, whose path is the service's own, on behalf of user,
	// who holds roles. It records what the request did on audit, and refuses
	// a request that stays open unless its start is recorded first.
	ServeAs(w http.ResponseWriter, r *http.Request, user string, roles []string, audit *slog.Logger)
	// Error answers a request that will not be served, in the manner the
	// kind's clients expect.
	Error(w http.ResponseWriter, code int, message string)
	// CloseIdleConnections closes the connections kept between requests,
	// once the handler's service is withdrawn. Requests in flight keep
	// theirs.
	CloseIdleConnections()
}

// access returns the api.Service.Access of the kind.
func (k kind) access() string {
	switch {
	case k.proxy != nil:
		return api.AccessSession
	case k.gateway != nil:
		return api.AccessGateway
	}
	return ""
}

var kinds = map[string]kind{
	"postgres": {
		accounts: true,
		proxy: func(ctx context.Context, client net.Conn, dial dialFunc, s *api.Session, _ proxyConnection, audit *slog.Logger) error {
			return postgres.Proxy(ctx, client, dial, s.Username, s.Database, func(message string, attrs ...any) error {
				return mustAudit(ctx, audit, message, attrs...)
			})
		},
	},
	"redis": {
		accounts: true,
		proxy: func(ctx context.Context, conn net.Conn, dial dialFunc, s *api.Session, target proxyConnection, audit *slog.Logger) error {
			nodes := make([]redis.Node, len(target.Nodes))
			for i, node := range target.Nodes {
				nodes[i] = redis.Node{ID: node.ID, Addr: node.Addr}
			}
			mode := redis.ModeStandalone
			if target.NodeID != "" {
				mode = redis.ModeCluster
			}
			return redis.Proxy(ctx, conn, dial, redis.ProxyOptions{
				Username: s.Username,
				Mode:     mode,
				Nodes:    nodes,
				Ports:    target.Ports,
				Audit: func(command string, arguments []string) error {
					return mustAudit(ctx, audit, "command", "name", command, "arguments", arguments)
				},
			})
		},
	},
	"tcp": {
		proxy: func(ctx context.Context, client net.Conn, dial dialFunc, _ *api.Session, _ proxyConnection, _ *slog.Logger) error {
			return tcp.Proxy(ctx, client, dial)
		},
	},
	"kubernetes": {
		gateway: func(dial dialFunc) gatewayHandler { return kube.NewGateway(dial) },
	},
}
