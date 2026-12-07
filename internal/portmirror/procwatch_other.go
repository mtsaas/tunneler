//go:build !darwin && !linux && !windows

package portmirror

// PIDWatcher is a no-op stub on platforms without a native process exit watcher.
type PIDWatcher struct{}

func NewPIDWatcher(_ func()) (*PIDWatcher, error) { return &PIDWatcher{}, nil }
func (*PIDWatcher) SetPIDs([]int)                 {}
func (*PIDWatcher) Close() error                  { return nil }
