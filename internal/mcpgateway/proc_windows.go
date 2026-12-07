//go:build windows

package mcpgateway

import (
	"os/exec"
	"time"
)

func configureChildProc(_ *exec.Cmd) {}

func stopChildProc(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}
