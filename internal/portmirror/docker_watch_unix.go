//go:build !windows

package portmirror

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// watchContainerEvents subscribes to a local Docker / OrbStack / Colima /
// Podman Unix socket's /events stream and invokes onEvent whenever a container
// starts, stops, dies, or restarts so listener discovery reacts immediately.
func watchContainerEvents(ctx context.Context, onEvent func()) {
	if onEvent == nil {
		return
	}
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		sock := findContainerSocket()
		if sock == "" {
			if !sleepCtx(ctx, 15*time.Second) {
				return
			}
			continue
		}
		connected := streamContainerEvents(ctx, sock, onEvent)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = 2 * time.Second
		} else if backoff < 30*time.Second {
			backoff = min(backoff*2, 30*time.Second)
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
	}
}

func findContainerSocket() string {
	var candidates []string
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
		candidates = append(candidates, strings.TrimPrefix(dh, "unix://"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
		)
	}
	candidates = append(candidates, "/var/run/docker.sock")
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "podman", "podman.sock"))
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return p
		}
	}
	return ""
}

func streamContainerEvents(ctx context.Context, sockPath string, onEvent func()) bool {
	tr := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", sockPath)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr}
	filters := url.QueryEscape(`{"type":["container"],"event":["start","stop","die","restart"]}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/events?filters="+filters, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 16<<10), 256<<10)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			onEvent()
		}
	}
	return true
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
