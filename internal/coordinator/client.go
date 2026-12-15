package coordinator

import "github.com/mtsaas/tunneler/internal/coordclient"

// Type aliases preserve compatibility for callers already importing package
// coordinator, while lightweight clients import internal/coordclient directly.
type (
	TokenFunc  = coordclient.TokenFunc
	Client     = coordclient.Client
	ExitClient = coordclient.ExitClient
)
