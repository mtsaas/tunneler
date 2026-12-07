//go:build windows

package portmirror

import "context"

func watchContainerEvents(ctx context.Context, _ func()) {
	<-ctx.Done()
}
