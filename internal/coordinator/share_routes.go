package coordinator

import "github.com/mtsaas/tunneler/internal/coordclient"

const (
	routeShareCreate      = coordclient.RouteShareCreate
	routeShareList        = coordclient.RouteShareList
	routeShareGet         = coordclient.RouteShareGet
	routeShareStop        = coordclient.RouteShareStop
	routeShareOperation   = coordclient.RouteShareOperation
	routeShareRenew       = coordclient.RouteShareRenew
	routePublisherControl = coordclient.RoutePublisherControl
	routePublisherData    = coordclient.RoutePublisherData
	routePublisherResult  = coordclient.RoutePublisherResult
)
