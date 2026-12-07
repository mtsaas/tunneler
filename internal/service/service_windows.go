//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// DefaultPaths returns the Task Scheduler XML path and log path on Windows.
func DefaultPaths() (configPath, logPath string, err error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return "", "", homeErr
		}
		base = filepath.Join(home, "AppData", "Local")
	}
	dir := filepath.Join(base, "tunneler")
	return filepath.Join(dir, "serve-task.xml"), filepath.Join(dir, "serve.log"), nil
}

func currentWindowsUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	domain := os.Getenv("USERDOMAIN")
	name := os.Getenv("USERNAME")
	if domain != "" && name != "" {
		return domain + `\` + name
	}
	return name
}

// Install registers and starts a per-user Windows Task Scheduler task.
func Install(ctx context.Context, spec Spec) (Status, error) {
	xmlPath, defaultLog, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	if spec.LogPath == "" {
		spec.LogPath = defaultLog
	}
	if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o755); err != nil {
		return Status{}, err
	}
	data, err := RenderWindowsTaskXML(currentWindowsUser(), spec)
	if err != nil {
		return Status{}, err
	}
	if err := writeFileAtomic(xmlPath, data, 0o644); err != nil {
		return Status{}, fmt.Errorf("write task definition %s: %w", xmlPath, err)
	}

	// Stop any running instance before updating.
	_ = exec.CommandContext(ctx, "schtasks", "/End", "/TN", WindowsTaskName).Run()

	if out, err := exec.CommandContext(ctx, "schtasks", "/Create", "/TN", WindowsTaskName, "/XML", xmlPath, "/F").CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("schtasks /Create failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "schtasks", "/Run", "/TN", WindowsTaskName).CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("schtasks /Run failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return GetStatus(ctx)
}

// Uninstall stops and deletes the per-user Windows Task Scheduler task.
func Uninstall(ctx context.Context) (bool, error) {
	xmlPath, _, err := DefaultPaths()
	if err != nil {
		return false, err
	}
	_ = exec.CommandContext(ctx, "schtasks", "/End", "/TN", WindowsTaskName).Run()
	delErr := exec.CommandContext(ctx, "schtasks", "/Delete", "/TN", WindowsTaskName, "/F").Run()
	rmErr := os.Remove(xmlPath)
	if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return delErr == nil, rmErr
	}
	return delErr == nil || rmErr == nil, nil
}

// Restart stops and re-runs the installed Windows Task Scheduler task.
func Restart(ctx context.Context) (Status, error) {
	if _, err := exec.CommandContext(ctx, "schtasks", "/Query", "/TN", WindowsTaskName).CombinedOutput(); err != nil {
		return Status{}, errors.New("background service is not installed; run \"tunneler serve install\"")
	}
	_ = exec.CommandContext(ctx, "schtasks", "/End", "/TN", WindowsTaskName).Run()
	if out, err := exec.CommandContext(ctx, "schtasks", "/Run", "/TN", WindowsTaskName).CombinedOutput(); err != nil {
		return Status{}, fmt.Errorf("schtasks /Run failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return GetStatus(ctx)
}

// GetStatus inspects the Windows Task Scheduler installation and running state.
func GetStatus(ctx context.Context) (Status, error) {
	xmlPath, logPath, err := DefaultPaths()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform:   "windows/task-scheduler",
		ConfigPath: xmlPath,
		LogPath:    logPath,
	}
	if data, err := os.ReadFile(xmlPath); err == nil {
		st.BinaryPath = ParseWindowsTaskBinary(data)
	}
	out, err := exec.CommandContext(ctx, "schtasks", "/Query", "/TN", WindowsTaskName, "/FO", "LIST").CombinedOutput()
	if err == nil {
		st.Installed = true
		st.Running, st.State = ParseSchtasksList(string(out))
		if st.State == "" {
			st.State = "installed"
		}
	} else {
		st.State = "not installed"
	}
	return st, nil
}
