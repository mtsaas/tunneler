//go:build darwin

package localdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// macOSResolverDir is the standard macOS per-domain resolver directory.
// Overridable in tests.
var macOSResolverDir = "/etc/resolver"

func macOSResolverPath(domain string) (string, error) {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	return filepath.Join(macOSResolverDir, norm), nil
}

// InspectSystemResolver inspects /etc/resolver/<domain> on macOS.
func InspectSystemResolver(_ context.Context, domain, listenAddr string) SystemStatus {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemStatus{Platform: "darwin", Supported: true, Detail: err.Error()}
	}
	path := filepath.Join(macOSResolverDir, norm)
	st := SystemStatus{
		Platform:  "darwin",
		Supported: true,
		Path:      path,
		Domain:    norm,
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		st.Detail = fmt.Sprintf("%s does not exist", path)
		return st
	}
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	managed, host, port := ParseMacOSResolverContent(string(data))
	st.Managed = managed
	if host != "" {
		st.Target = net.JoinHostPort(host, strconv.Itoa(port))
	}
	wantHost, wantPort, wantErr := splitListenHostPort(listenAddr)
	if wantErr == nil {
		wantTarget := net.JoinHostPort(wantHost, strconv.Itoa(wantPort))
		if st.Target == wantTarget {
			st.Configured = true
			if managed {
				st.Detail = fmt.Sprintf("active (%s -> %s)", path, st.Target)
			} else {
				st.Detail = fmt.Sprintf("present (%s -> %s, not managed by tunneler)", path, st.Target)
			}
			return st
		}
		st.Detail = fmt.Sprintf("%s points to %s (expected %s)", path, st.Target, wantTarget)
		return st
	}
	st.Configured = host != ""
	return st
}

// PlanSystemInstall returns the macOS resolver file and manual shell commands.
func PlanSystemInstall(domain, listenAddr string) SystemAction {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemAction{Platform: "darwin", UnsupportedMsg: err.Error()}
	}
	host, port, err := splitListenHostPort(listenAddr)
	if err != nil {
		return SystemAction{Platform: "darwin", UnsupportedMsg: err.Error()}
	}
	path := filepath.Join(macOSResolverDir, norm)
	content := RenderMacOSResolverContent(host, port)
	return SystemAction{
		Platform:      "darwin",
		Path:          path,
		ConfigContent: content,
		RequiresAdmin: os.Geteuid() != 0,
		Commands: []string{
			fmt.Sprintf("sudo mkdir -p %s", macOSResolverDir),
			fmt.Sprintf("sudo tee %s > /dev/null <<'EOF'\n%sEOF", path, content),
			"sudo dscacheutil -flushcache",
			"sudo killall -HUP mDNSResponder",
		},
	}
}

// PlanSystemUninstall returns the manual commands to remove /etc/resolver/<domain>.
func PlanSystemUninstall(domain string) SystemAction {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemAction{Platform: "darwin", UnsupportedMsg: err.Error()}
	}
	path := filepath.Join(macOSResolverDir, norm)
	return SystemAction{
		Platform:      "darwin",
		Path:          path,
		RequiresAdmin: os.Geteuid() != 0,
		Commands: []string{
			fmt.Sprintf("sudo rm -f %s", path),
			"sudo dscacheutil -flushcache",
			"sudo killall -HUP mDNSResponder",
		},
	}
}

// InstallSystemResolver writes /etc/resolver/<domain> on macOS and flushes the
// system DNS cache. It refuses to overwrite an existing file not managed by tunneler.
func InstallSystemResolver(ctx context.Context, domain, listenAddr string, interactive bool) (SystemStatus, error) {
	path, err := macOSResolverPath(domain)
	if err != nil {
		return SystemStatus{}, err
	}
	host, port, err := splitListenHostPort(listenAddr)
	if err != nil {
		return SystemStatus{}, err
	}
	wantContent := RenderMacOSResolverContent(host, port)

	if existing, err := os.ReadFile(path); err == nil {
		managed, _, _ := ParseMacOSResolverContent(string(existing))
		if !managed {
			return SystemStatus{}, fmt.Errorf("%s already exists and is not managed by tunneler; refusing to overwrite it", path)
		}
		if string(existing) == wantContent {
			return InspectSystemResolver(ctx, domain, listenAddr), nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return SystemStatus{}, err
	}

	if err := writeFilePrivileged(ctx, path, []byte(wantContent), interactive); err != nil {
		return SystemStatus{}, err
	}
	flushMacOSDNSCache(ctx, interactive)
	return InspectSystemResolver(ctx, domain, listenAddr), nil
}

// UninstallSystemResolver removes /etc/resolver/<domain> if managed by tunneler.
func UninstallSystemResolver(ctx context.Context, domain string, interactive bool) (bool, error) {
	path, err := macOSResolverPath(domain)
	if err != nil {
		return false, err
	}
	existing, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	managed, _, _ := ParseMacOSResolverContent(string(existing))
	if !managed {
		return false, fmt.Errorf("%s is not managed by tunneler; refusing to delete it", path)
	}
	if err := removeFilePrivileged(ctx, path, interactive); err != nil {
		return false, err
	}
	flushMacOSDNSCache(ctx, interactive)
	return true, nil
}

func writeFilePrivileged(ctx context.Context, path string, data []byte, interactive bool) error {
	dir := filepath.Dir(path)
	if os.Geteuid() == 0 || dirWritable(dir) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(dir, ".tunneler-resolver-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if err := tmp.Chmod(0o644); err != nil {
			_ = tmp.Close()
			return err
		}
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		return os.Rename(tmp.Name(), path)
	}

	tmp, err := os.CreateTemp("", "tunneler-resolver-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	script := `mkdir -p "$1" && install -m 0644 "$2" "$3"`
	return runSudoCommand(ctx, interactive, "sh", "-c", script, "_", dir, tmpPath, path)
}

func removeFilePrivileged(ctx context.Context, path string, interactive bool) error {
	if os.Geteuid() == 0 || dirWritable(filepath.Dir(path)) {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return runSudoCommand(ctx, interactive, "rm", "-f", path)
}

func flushMacOSDNSCache(ctx context.Context, interactive bool) {
	if macOSResolverDir != "/etc/resolver" {
		return // test override
	}
	_ = exec.CommandContext(ctx, "dscacheutil", "-flushcache").Run()
	if os.Geteuid() == 0 {
		_ = exec.CommandContext(ctx, "killall", "-HUP", "mDNSResponder").Run()
	} else {
		// Best-effort; sudo credential is already cached from the write/remove call.
		_ = exec.CommandContext(ctx, "sudo", "-n", "killall", "-HUP", "mDNSResponder").Run()
	}
}

func dirWritable(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".tunneler-write-check-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func runSudoCommand(ctx context.Context, interactive bool, name string, args ...string) error {
	sudoArgs := make([]string, 0, len(args)+2)
	if !interactive {
		sudoArgs = append(sudoArgs, "-n")
	}
	sudoArgs = append(sudoArgs, name)
	sudoArgs = append(sudoArgs, args...)
	cmd := exec.CommandContext(ctx, "sudo", sudoArgs...)
	if interactive {
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("sudo %s failed: %w", name, err)
		}
		return nil
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("administrator privileges required (%s); re-run interactively or use \"tunneler dns setup --print\"", detail)
		}
		return fmt.Errorf("administrator privileges required; re-run interactively or use \"tunneler dns setup --print\" (%w)", err)
	}
	return nil
}
