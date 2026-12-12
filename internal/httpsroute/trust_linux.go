//go:build linux

package httpsroute

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const linuxSysctlPath = "/etc/sysctl.d/99-tunneler-https.conf"

// InspectForwarderActive returns false on Linux (port 443 is bound directly via sysctl).
func InspectForwarderActive(_ context.Context) (bool, bool, string) {
	return false, false, ""
}

func linuxCADirAndCommand() (dir, ext, updateCmd, uninstallCmd string) {
	if _, err := exec.LookPath("update-ca-certificates"); err == nil {
		return "/usr/local/share/ca-certificates", ".crt", "update-ca-certificates", "update-ca-certificates --fresh"
	}
	if _, err := exec.LookPath("update-ca-trust"); err == nil {
		if info, statErr := os.Stat("/etc/ca-certificates/trust-source/anchors"); statErr == nil && info.IsDir() {
			return "/etc/ca-certificates/trust-source/anchors", ".crt", "update-ca-trust extract", "update-ca-trust extract"
		}
		return "/etc/pki/ca-trust/source/anchors", ".pem", "update-ca-trust extract", "update-ca-trust extract"
	}
	if _, err := exec.LookPath("trust"); err == nil {
		if info, statErr := os.Stat("/etc/ca-certificates/trust-source/anchors"); statErr == nil && info.IsDir() {
			return "/etc/ca-certificates/trust-source/anchors", ".crt", "trust extract-compat", "trust extract-compat"
		}
	}
	return "/usr/local/share/ca-certificates", ".crt", "update-ca-certificates", "update-ca-certificates --fresh"
}

func linuxUnprivilegedPortStart() (int, bool) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}
	return n, true
}

// InspectSystemHTTPS inspects Linux CA trust anchor files and ip_unprivileged_port_start.
func InspectSystemHTTPS(_ context.Context, certs []TrustCert, bundlePath string) SystemHTTPSStatus {
	dir, ext, _, _ := linuxCADirAndCommand()
	st := SystemHTTPSStatus{
		Platform:      "linux",
		Supported:     true,
		Port443Method: "sysctl",
		Port443Path:   linuxSysctlPath,
		CABundlePath:  bundlePath,
	}
	for _, c := range certs {
		target := filepath.Join(dir, "tunneler-"+shortFP(c.Fingerprint)+ext)
		if _, err := os.Stat(target); err == nil {
			c.Trusted = true
		}
		if c.Local && c.Trusted {
			st.LocalCATrusted = true
		}
		st.Certs = append(st.Certs, c)
	}
	if start, ok := linuxUnprivilegedPortStart(); ok && start <= DefaultHTTPSPort {
		st.Port443Ready = true
		st.Port443Detail = fmt.Sprintf("ip_unprivileged_port_start=%d", start)
	} else if ok {
		st.Port443Detail = fmt.Sprintf("ip_unprivileged_port_start=%d (needs <= 443)", start)
	} else {
		st.Port443Detail = "unable to read ip_unprivileged_port_start"
	}
	return st
}

// PlanSystemHTTPSInstall returns Linux commands and files for CA trust and port 443 sysctl.
func PlanSystemHTTPSInstall(certs []TrustCert, _, _ string, setupPort443 bool) SystemHTTPSPlan {
	dir, ext, updateCmd, _ := linuxCADirAndCommand()
	plan := SystemHTTPSPlan{
		Platform:      "linux",
		RequiresAdmin: os.Geteuid() != 0,
	}
	for _, c := range certs {
		target := filepath.Join(dir, "tunneler-"+shortFP(c.Fingerprint)+ext)
		plan.Commands = append(plan.Commands,
			fmt.Sprintf("sudo install -D -m 0644 %q %q", c.Path, target),
		)
	}
	if len(certs) > 0 {
		plan.Commands = append(plan.Commands, "sudo "+updateCmd)
	}
	if setupPort443 {
		content := RenderLinuxSysctlContent()
		plan.Files = append(plan.Files, PlanFile{
			Path:    linuxSysctlPath,
			Content: content,
		})
		plan.Commands = append(plan.Commands,
			fmt.Sprintf("sudo tee %s > /dev/null <<'EOF'\n%sEOF", linuxSysctlPath, content),
			fmt.Sprintf("sudo sysctl -p %s", linuxSysctlPath),
		)
	}
	return plan
}

// PlanSystemHTTPSUninstall returns Linux commands to remove tunneler CA files and sysctl drop-in.
func PlanSystemHTTPSUninstall(certs []TrustCert) SystemHTTPSPlan {
	dir, ext, _, uninstallCmd := linuxCADirAndCommand()
	plan := SystemHTTPSPlan{
		Platform:      "linux",
		RequiresAdmin: os.Geteuid() != 0,
	}
	for _, c := range certs {
		target := filepath.Join(dir, "tunneler-"+shortFP(c.Fingerprint)+ext)
		plan.Commands = append(plan.Commands, fmt.Sprintf("sudo rm -f %q", target))
	}
	if len(certs) > 0 {
		plan.Commands = append(plan.Commands, "sudo "+uninstallCmd)
	}
	plan.Commands = append(plan.Commands,
		fmt.Sprintf("sudo rm -f %s", linuxSysctlPath),
		"sudo sysctl -w net.ipv4.ip_unprivileged_port_start=1024",
		"sudo sysctl --system",
	)
	return plan
}

// InstallSystemHTTPS installs tunneler CA certs and configures ip_unprivileged_port_start=443.
func InstallSystemHTTPS(ctx context.Context, certs []TrustCert, _, _, bundlePath string, setupPort443, interactive bool) (SystemHTTPSStatus, error) {
	dir, ext, updateCmd, _ := linuxCADirAndCommand()
	installedAny := false
	for _, c := range certs {
		target := filepath.Join(dir, "tunneler-"+shortFP(c.Fingerprint)+ext)
		if src, err := os.ReadFile(c.Path); err == nil {
			if dst, err := os.ReadFile(target); err == nil && bytes.Equal(src, dst) {
				continue
			}
		}
		if err := runSudoLinux(ctx, interactive, "install", "-D", "-m", "0644", c.Path, target); err != nil {
			return SystemHTTPSStatus{}, fmt.Errorf("install CA %s: %w", shortFP(c.Fingerprint), err)
		}
		installedAny = true
	}
	if installedAny {
		parts := strings.Fields(updateCmd)
		if err := runSudoLinux(ctx, interactive, parts[0], parts[1:]...); err != nil {
			return SystemHTTPSStatus{}, fmt.Errorf("update system CA store: %w", err)
		}
	}
	if setupPort443 {
		if existing, err := os.ReadFile(linuxSysctlPath); err == nil {
			if !strings.Contains(string(existing), ManagedMarker) {
				return SystemHTTPSStatus{}, fmt.Errorf("%s is not managed by tunneler; refusing to overwrite it", linuxSysctlPath)
			}
		}
		tmp, err := os.CreateTemp("", "tunneler-sysctl-*")
		if err != nil {
			return SystemHTTPSStatus{}, err
		}
		tmpPath := tmp.Name()
		defer os.Remove(tmpPath)
		_, _ = tmp.WriteString(RenderLinuxSysctlContent())
		_ = tmp.Close()
		script := `install -D -m 0644 "$1" "$2" && sysctl -p "$2"`
		if err := runSudoLinux(ctx, interactive, "sh", "-c", script, "_", tmpPath, linuxSysctlPath); err != nil {
			return SystemHTTPSStatus{}, fmt.Errorf("configure port-443 sysctl: %w", err)
		}
	}
	return InspectSystemHTTPS(ctx, certs, bundlePath), nil
}

// UninstallSystemHTTPS removes tunneler CA certs and the managed sysctl drop-in.
func UninstallSystemHTTPS(ctx context.Context, certs []TrustCert, interactive bool) (int, bool, error) {
	dir, ext, _, uninstallCmd := linuxCADirAndCommand()
	removedCerts := 0
	for _, c := range certs {
		target := filepath.Join(dir, "tunneler-"+shortFP(c.Fingerprint)+ext)
		if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := runSudoLinux(ctx, interactive, "rm", "-f", target); err != nil {
			return removedCerts, false, err
		}
		removedCerts++
	}
	if removedCerts > 0 {
		parts := strings.Fields(uninstallCmd)
		if err := runSudoLinux(ctx, interactive, parts[0], parts[1:]...); err != nil {
			return removedCerts, false, fmt.Errorf("refresh system CA store: %w", err)
		}
	}

	removedSysctl := false
	if existing, err := os.ReadFile(linuxSysctlPath); err == nil {
		if !strings.Contains(string(existing), ManagedMarker) {
			return removedCerts, false, fmt.Errorf("%s is not managed by tunneler; refusing to delete it", linuxSysctlPath)
		}
		script := `rm -f "$1" && sysctl -w net.ipv4.ip_unprivileged_port_start=1024 >/dev/null && sysctl --system >/dev/null`
		if err := runSudoLinux(ctx, interactive, "sh", "-c", script, "_", linuxSysctlPath); err != nil {
			return removedCerts, false, err
		}
		removedSysctl = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return removedCerts, false, err
	}
	return removedCerts, removedSysctl, nil
}

func runSudoLinux(ctx context.Context, interactive bool, name string, args ...string) error {
	if os.Geteuid() == 0 {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s failed: %w (%s)", name, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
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
		return cmd.Run()
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("administrator privileges required (%s); re-run interactively or use \"tunneler route setup --print\"", strings.TrimSpace(string(out)))
	}
	return nil
}
