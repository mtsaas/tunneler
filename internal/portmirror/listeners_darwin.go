//go:build darwin

package portmirror

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

// ListLocalListeners enumerates listening TCP sockets on macOS using lsof
// (zero CGO, works with CGO_ENABLED=0).
func ListLocalListeners(ctx context.Context) ([]ListenerInfo, error) {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	err := cmd.Run()
	// lsof exits with status 1 when there are no matching open sockets.
	if err != nil {
		var exitErr *exec.ExitError
		if !(errors.As(err, &exitErr) && exitErr.ExitCode() == 1) {
			if stdout.Len() == 0 {
				return nil, err
			}
		}
	}
	return ParseLsofListenOutput(&stdout, os.Getpid()), nil
}
