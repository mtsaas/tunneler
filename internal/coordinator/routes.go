package coordinator

import "github.com/mtsaas/tunneler/internal/coordclient"

// Route patterns and path builders live in internal/coordclient so the server
// and its clients share one source of truth without pulling server
// dependencies into lightweight clients.
const (
	routeHealth     = coordclient.RouteHealth
	routeAuthConfig = coordclient.RouteAuthConfig
	routeAuthStatus = coordclient.RouteAuthStatus

	routeServices = coordclient.RouteServices

	routeBindings      = coordclient.RouteBindings
	routeForgetCluster = coordclient.RouteForgetCluster

	routeSessions       = coordclient.RouteSessions
	routeCreateSession  = coordclient.RouteCreateSession
	routeRevokeSession  = coordclient.RouteRevokeSession
	routeSessionEvents  = coordclient.RouteSessionEvents
	routeSessionConnect = coordclient.RouteSessionConnect

	routeGateway = coordclient.RouteGateway

	routeExitConnect = coordclient.RouteExitConnect
)

func pathGateway(cluster, service string) string {
	return coordclient.PathGateway(cluster, service)
}
