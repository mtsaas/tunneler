//go:build linux

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DefaultPaths returns the systemd user unit path and log path on Linux.
func DefaultPaths() (configPath, logPath string, err error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	stateDir := os.Getenv("XDG_STATE_HOME")
	if stateDir == "" {
		stateDir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(cfgDir, "systemd", "user", LinuxUnit),
		filepath.Join(stateDir, "tunneler", "serve.log"), nil
}

// Install writes the systemd --user unit and enables + starts it.
func Install(ctx context.Context, spec Spec) (Status, error) {
	unitPath, defaultLog, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	if spec.LogPath == "" {
		spec.LogPath = defaultLog
	}
	if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o755); err != nil {
		return Status{}, err
	}
	data, err := RenderSystemdUnit(spec)
	if err != nil {
		return Status{}, err
	}
	if err := writeFileAtomic(unitPath, data, 0o644); err != nil {
		return Status{}, fmt.Errorf("write systemd unit %s: %w", unitPath, err)
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("systemctl --user daemon-reload failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "enable", "--now", LinuxUnit).CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("systemctl --user enable --now failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "restart", LinuxUnit).CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("systemctl --user restart failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return GetStatus(ctx)
}

// Uninstall disables, stops, and removes the systemd --user unit.
func Uninstall(ctx context.Context) (bool, error) {
	unitPath, _, err := DefaultPaths()
	if err != nil {
		return false, err
	}
	_ = exec.CommandContext(ctx, "systemctl", "--user", "disable", "--now", LinuxUnit).Run()
	err = os.Remove(unitPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_ = exec.CommandContext(ctx, "systemctl", "--user", "daemon-reload").Run()
	return true, nil
}

// Restart restarts an installed systemd --user service.
func Restart(ctx context.Context) (Status, error) {
	unitPath, _, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	if _, err := os.Stat(unitPath); errors.Is(err, os.ErrNotExist) {
		return Status{}, errors.New("background service is not installed; run \"tunneler serve install\"")
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "restart", LinuxUnit).CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("systemctl --user restart failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return GetStatus(ctx)
}

// GetStatus inspects the systemd --user unit installation and running state.
func GetStatus(ctx context.Context) (Status, error) {
	unitPath, logPath, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform:   "linux/systemd",
		ConfigPath: unitPath,
		LogPath:    logPath,
	}
	if data, err := os.ReadFile(unitPath); err == nil {
		st.Installed = true
		for line := range strings.Lines(string(data)) {
			if after, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart="); ok {
				fields := strings.Fields(after)
				if len(fields) > 0 {
					st.BinaryPath = strings.Trim(fields[0], `"`)
				}
				break
			}
		}
	}
	out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "--property=ActiveState,MainPID", LinuxUnit).CombinedOutput()
	if err == nil {
		st.Running, st.PID, st.State = ParseSystemctlShow(string(out))
	} else if st.Installed {
		st.State = "stopped"
	} else {
		st.State = "not installed"
	}
	return st, nil
}
