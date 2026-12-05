//go:build !darwin && !linux && !windows

package service

import (
	"context"
	"errors"
	"runtime"
)

var errUnsupported = errors.New("background service installation is supported on macOS (launchd), Linux (systemd --user), and Windows (Task Scheduler); on " + runtime.GOOS + ", run \"tunneler serve --no-interactive\" via your OS scheduler")

// DefaultPaths returns empty paths on unsupported platforms.
func DefaultPaths() (configPath, logPath string, err error) {
	return "", "", errUnsupported
}

// Install returns an unsupported-platform error.
func Install(context.Context, Spec) (Status, error) { return Status{}, errUnsupported }

// Uninstall returns an unsupported-platform error.
func Uninstall(context.Context) (bool, error) { return false, errUnsupported }

// Restart returns an unsupported-platform error.
func Restart(context.Context) (Status, error) { return Status{}, errUnsupported }

// GetStatus returns an unsupported-platform status.
func GetStatus(context.Context) (Status, error) {
	return Status{Platform: runtime.GOOS, State: "unsupported"}, errUnsupported
}
