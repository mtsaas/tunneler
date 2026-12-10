//go:build !darwin && !linux && !windows

package portmirror

import "context"

// ListLocalListeners is a no-op stub on unsupported platforms.
func ListLocalListeners(_ context.Context) ([]ListenerInfo, error) {
	return nil, nil
}
