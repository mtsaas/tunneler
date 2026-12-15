package tcp

import (
	"context"
	"net"

	"github.com/mtsaas/tunneler/internal/tunnel"
)

// Proxy dials the backend service through dial and copies bytes
// bidirectionally between client and the backend until either side fails or
// closes. It closes client before returning.
func Proxy(ctx context.Context, client net.Conn, dial func(context.Context) (net.Conn, error)) error {
	defer client.Close()
	upstream, err := dial(ctx)
	if err != nil {
		return err
	}
	tunnel.Splice(client, upstream)
	return nil
}
