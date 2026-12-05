//go:build darwin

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

// DefaultPaths returns the LaunchAgent plist path and log path on macOS.
func DefaultPaths() (configPath, logPath string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", DarwinLabel+".plist"),
		filepath.Join(home, "Library", "Logs", "tunneler", "serve.log"), nil
}

func guiDomain() string {
	return fmt.Sprintf("gui/%d", os.Getuid())
}

// Install writes the LaunchAgent plist and bootstraps + starts it via launchctl.
func Install(ctx context.Context, spec Spec) (Status, error) {
	plistPath, defaultLog, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	if spec.LogPath == "" {
		spec.LogPath = defaultLog
	}
	if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o755); err != nil {
		return Status{}, err
	}
	data, err := RenderLaunchdPlist(DarwinLabel, spec)
	if err != nil {
		return Status{}, err
	}
	if err := writeFileAtomic(plistPath, data, 0o644); err != nil {
		return Status{}, fmt.Errorf("write LaunchAgent %s: %w", plistPath, err)
	}

	domain := guiDomain()
	// Unload any previous instance first (ignore error if not currently loaded).
	_ = exec.CommandContext(ctx, "launchctl", "bootout", domain, plistPath).Run()

	if out, err := exec.CommandContext(ctx, "launchctl", "bootstrap", domain, plistPath).CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("launchctl bootstrap failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_ = exec.CommandContext(ctx, "launchctl", "kickstart", "-k", domain+"/"+DarwinLabel).Run()
	return GetStatus(ctx)
}

// Uninstall stops and removes the LaunchAgent plist.
func Uninstall(ctx context.Context) (bool, error) {
	plistPath, _, err := DefaultPaths()
	if err != nil {
		return false, err
	}
	domain := guiDomain()
	_ = exec.CommandContext(ctx, "launchctl", "bootout", domain, plistPath).Run()
	err = os.Remove(plistPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Restart restarts an installed LaunchAgent.
func Restart(ctx context.Context) (Status, error) {
	plistPath, _, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	if _, err := os.Stat(plistPath); errors.Is(err, os.ErrNotExist) {
		return Status{}, errors.New("background service is not installed; run \"tunneler serve install\"")
	}
	domain := guiDomain()
	target := domain + "/" + DarwinLabel
	if out, err := exec.CommandContext(ctx, "launchctl", "kickstart", "-k", target).CombinedOutput(); err != nil {
		// If not loaded yet, bootstrap it.
		if bOut, bErr := exec.CommandContext(ctx, "launchctl", "bootstrap", domain, plistPath).CombinedOutput(); bErr != nil {
			return Status{}, fmt.Errorf("restart LaunchAgent failed: %s / %s", strings.TrimSpace(string(out)), strings.TrimSpace(string(bOut)))
		}
	}
	return GetStatus(ctx)
}

// GetStatus inspects the macOS LaunchAgent installation and running state.
func GetStatus(ctx context.Context) (Status, error) {
	plistPath, logPath, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform:   "darwin/launchd",
		ConfigPath: plistPath,
		LogPath:    logPath,
	}
	if data, err := os.ReadFile(plistPath); err == nil {
		st.Installed = true
		st.BinaryPath = ParseBinaryFromPlist(data)
	}
	out, err := exec.CommandContext(ctx, "launchctl", "print", guiDomain()+"/"+DarwinLabel).CombinedOutput()
	if err == nil {
		st.Running, st.PID, st.State = ParseLaunchctlPrint(string(out))
	} else if st.Installed {
		st.State = "stopped"
	} else {
		st.State = "not installed"
	}
	return st, nil
}
