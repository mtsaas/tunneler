// Package coordclient is the lightweight HTTP and WebSocket client for the
// coordinator API, kept separate from package coordinator so callers do not
// pull in server-side dependencies such as SQLite, Kubernetes, or database
// drivers.
package coordclient

import "net/url"

// Coordinator HTTP route patterns shared between the server (package
// coordinator) and its clients.
const (
	RouteHealth     = "GET /healthz"        // unauthenticated; reports the version
	RouteAuthConfig = "GET /v1/auth/config" // unauthenticated; how to log in
	RouteAuthStatus = "GET /v1/auth/status"

	RouteServices = "GET /v1/clusters" // the services the caller may reach, by cluster

	RouteBindings      = "GET /v1/clusters/bindings"             // admins
	RouteForgetCluster = "DELETE /v1/clusters/{cluster}/binding" // admins

	RouteSessions       = "GET /v1/sessions"
	RouteCreateSession  = "POST /v1/sessions"
	RouteRevokeSession  = "DELETE /v1/sessions/{id}"
	RouteSessionEvents  = "GET /v1/sessions/{id}/events"  // a stream of api.SessionEvent
	RouteSessionConnect = "GET /v1/sessions/{id}/connect" // upgrades to a tunnel stream

	// RouteGateway serves kinds that are reached per request rather than per
	// session, such as kubernetes. Whatever follows the service is the
	// request the service receives.
	RouteGateway = "/v1/gateway/{cluster}/{service}/{rest...}"

	RouteExitConnect = "GET /v1/exit/connect" // upgrades to a tunnel.Session; see hub

	RouteShareCreate      = "POST /v1/shares"
	RouteShareList        = "GET /v1/shares"
	RouteShareGet         = "GET /v1/shares/{id}"
	RouteShareStop        = "DELETE /v1/shares/{id}"
	RouteShareOperation   = "GET /v1/share-operations/{requestID}"
	RouteShareRenew       = "POST /v1/shares/{id}/renew"
	RoutePublisherControl = "GET /v1/shares/{id}/control"
	RoutePublisherData    = "GET /v1/shares/{id}/data"
	RoutePublisherResult  = "POST /v1/shares/{id}/result"
)

const (
	PathHealth     = "/healthz"
	PathAuthConfig = "/v1/auth/config"
	PathAuthStatus = "/v1/auth/status"
	PathServices   = "/v1/clusters"
	PathBindings   = "/v1/clusters/bindings"
	PathSessions   = "/v1/sessions"

	PathExitConnect = "/v1/exit/connect"
	PathShares      = "/v1/shares"
)

func PathForgetCluster(cluster string) string {
	return "/v1/clusters/" + url.PathEscape(cluster) + "/binding"
}

func PathSession(id string) string        { return "/v1/sessions/" + url.PathEscape(id) }
func PathSessionEvents(id string) string  { return PathSession(id) + "/events" }
func PathSessionConnect(id string) string { return PathSession(id) + "/connect" }

// PathGateway returns the base path of a service behind the gateway, to
// which a client appends the service's own paths.
func PathGateway(cluster, service string) string {
	return "/v1/gateway/" + url.PathEscape(cluster) + "/" + url.PathEscape(service)
}

func PathShare(id string) string { return PathShares + "/" + url.PathEscape(id) }

func PathShareOperation(requestID string) string {
	return "/v1/share-operations/" + url.PathEscape(requestID)
}
