//go:build linux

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

const linuxSystemdUnitPath = "/etc/systemd/system/tunneler-dns.service"

// InspectSystemResolver inspects loopback-scoped systemd-resolved split-DNS on Linux.
func InspectSystemResolver(ctx context.Context, domain, listenAddr string) SystemStatus {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemStatus{Platform: "linux", Detail: err.Error()}
	}
	st := SystemStatus{
		Platform: "linux",
		Path:     linuxSystemdUnitPath,
		Domain:   norm,
	}

	resolvectl, ver, ok := detectSystemdResolved(ctx)
	if !ok {
		st.Supported = false
		st.Detail = "systemd-resolved (>= 251) not detected; configure split-DNS manually (run \"tunneler dns setup --print\")"
		return st
	}
	st.Supported = true

	if data, err := os.ReadFile(linuxSystemdUnitPath); err == nil {
		managed, unitDomain := ParseLinuxSystemdUnit(string(data))
		if managed && (unitDomain == "" || unitDomain == norm) {
			st.Managed = true
		}
	}

	wantHost, wantPort, wantErr := splitListenHostPort(listenAddr)
	wantTarget := listenAddr
	if wantErr == nil {
		wantTarget = net.JoinHostPort(wantHost, strconv.Itoa(wantPort))
	}

	dnsOut, dnsErr := exec.CommandContext(ctx, resolvectl, "dns", "lo").CombinedOutput()
	domOut, domErr := exec.CommandContext(ctx, resolvectl, "domain", "lo").CombinedOutput()
	if dnsErr != nil || domErr != nil {
		st.Detail = fmt.Sprintf("systemd-resolved %d detected; lo split-DNS not configured", ver)
		return st
	}
	dnsText := strings.TrimSpace(string(dnsOut))
	domText := strings.TrimSpace(string(domOut))
	hasTarget := linuxResolvectlHasToken(dnsText, wantTarget, false)
	hasDomain := linuxResolvectlHasToken(domText, "~"+norm, true)
	if hasTarget && hasDomain {
		st.Configured = true
		st.Target = wantTarget
		st.Detail = fmt.Sprintf("active via systemd-resolved on lo (~%s -> %s)", norm, wantTarget)
		return st
	}
	st.Detail = fmt.Sprintf("systemd-resolved %d active; lo split-DNS not configured for ~%s -> %s", ver, norm, wantTarget)
	return st
}

// PlanSystemInstall returns the Linux systemd-resolved unit and manual commands.
func PlanSystemInstall(domain, listenAddr string) SystemAction {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemAction{Platform: "linux", UnsupportedMsg: err.Error()}
	}
	host, port, err := splitListenHostPort(listenAddr)
	if err != nil {
		return SystemAction{Platform: "linux", UnsupportedMsg: err.Error()}
	}
	resolvectl, ver, ok := detectSystemdResolved(context.Background())
	if !ok {
		return SystemAction{
			Platform: "linux",
			UnsupportedMsg: fmt.Sprintf(
				"Automatic Linux split-DNS requires systemd-resolved >= 251 (found: %d). "+
					"If you use dnsmasq, add: server=/%s/%s#%d",
				ver, norm, host, port,
			),
		}
	}
	unit := RenderLinuxSystemdUnit(resolvectl, norm, host, port)
	return SystemAction{
		Platform:      "linux",
		Path:          linuxSystemdUnitPath,
		ConfigContent: unit,
		RequiresAdmin: os.Geteuid() != 0,
		Commands: []string{
			fmt.Sprintf("sudo tee %s > /dev/null <<'EOF'\n%sEOF", linuxSystemdUnitPath, unit),
			"sudo systemctl daemon-reload",
			"sudo systemctl enable --now tunneler-dns.service",
		},
	}
}

// PlanSystemUninstall returns the commands to remove Linux split-DNS setup.
func PlanSystemUninstall(domain string) SystemAction {
	norm, _ := NormalizeDomain(domain)
	return SystemAction{
		Platform:      "linux",
		Path:          linuxSystemdUnitPath,
		RequiresAdmin: os.Geteuid() != 0,
		Commands: []string{
			"sudo systemctl disable --now tunneler-dns.service",
			fmt.Sprintf("sudo rm -f %s", linuxSystemdUnitPath),
			"sudo systemctl daemon-reload",
			fmt.Sprintf("sudo resolvectl revert lo # removes ~%s", norm),
		},
	}
}

// InstallSystemResolver configures loopback-scoped split-DNS via systemd-resolved
// and persists it across reboots with a managed oneshot unit.
func InstallSystemResolver(ctx context.Context, domain, listenAddr string, interactive bool) (SystemStatus, error) {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemStatus{}, err
	}
	host, port, err := splitListenHostPort(listenAddr)
	if err != nil {
		return SystemStatus{}, err
	}
	resolvectl, ver, ok := detectSystemdResolved(ctx)
	if !ok {
		return SystemStatus{}, fmt.Errorf("automatic Linux split-DNS requires systemd-resolved >= 251 (detected: %d); run \"tunneler dns setup --print\" for manual instructions", ver)
	}
	unit := RenderLinuxSystemdUnit(resolvectl, norm, host, port)

	if existing, err := os.ReadFile(linuxSystemdUnitPath); err == nil {
		if !strings.Contains(string(existing), ManagedMarker) {
			return SystemStatus{}, fmt.Errorf("%s already exists and is not managed by tunneler; refusing to overwrite it", linuxSystemdUnitPath)
		}
		if string(existing) == unit {
			st := InspectSystemResolver(ctx, norm, listenAddr)
			if st.Configured {
				return st, nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return SystemStatus{}, err
	}

	tmp, err := os.CreateTemp("", "tunneler-dns-unit-*")
	if err != nil {
		return SystemStatus{}, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(unit); err != nil {
		_ = tmp.Close()
		return SystemStatus{}, err
	}
	if err := tmp.Close(); err != nil {
		return SystemStatus{}, err
	}

	script := `install -m 0644 "$1" "$2" && systemctl daemon-reload && systemctl enable --now tunneler-dns.service && systemctl restart tunneler-dns.service`
	if err := runLinuxPrivileged(ctx, interactive, "sh", "-c", script, "_", tmpPath, linuxSystemdUnitPath); err != nil {
		return SystemStatus{}, err
	}
	return InspectSystemResolver(ctx, norm, listenAddr), nil
}

// UninstallSystemResolver disables and removes the tunneler-dns systemd unit
// and reverts loopback split-DNS settings.
func UninstallSystemResolver(ctx context.Context, domain string, interactive bool) (bool, error) {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return false, err
	}
	existing, err := os.ReadFile(linuxSystemdUnitPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	managed, unitDomain := ParseLinuxSystemdUnit(string(existing))
	if !managed {
		return false, fmt.Errorf("%s is not managed by tunneler; refusing to delete it", linuxSystemdUnitPath)
	}
	if unitDomain != "" && unitDomain != norm {
		return false, nil
	}
	script := `systemctl disable --now tunneler-dns.service >/dev/null 2>&1 || true; rm -f "$1" && systemctl daemon-reload && (resolvectl revert lo >/dev/null 2>&1 || true)`
	if err := runLinuxPrivileged(ctx, interactive, "sh", "-c", script, "_", linuxSystemdUnitPath); err != nil {
		return false, err
	}
	return true, nil
}

func detectSystemdResolved(ctx context.Context) (resolvectlPath string, version int, ok bool) {
	var p string
	for _, candidate := range []string{"/usr/bin/resolvectl", "/bin/resolvectl"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			p = candidate
			break
		}
	}
	if p == "" {
		found, err := exec.LookPath("resolvectl")
		if err != nil {
			return "", 0, false
		}
		p = found
	}
	if err := exec.CommandContext(ctx, p, "status").Run(); err != nil {
		return p, 0, false
	}
	out, err := exec.CommandContext(ctx, p, "--version").Output()
	if err != nil {
		return p, 0, false
	}
	ver := parseSystemdVersion(string(out))
	return p, ver, ver >= 251
}

func parseSystemdVersion(out string) int {
	for _, field := range strings.Fields(out) {
		if n, err := strconv.Atoi(strings.TrimLeft(field, "v")); err == nil && n > 100 {
			return n
		}
	}
	return 0
}

func runLinuxPrivileged(ctx context.Context, interactive bool, name string, args ...string) error {
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, name, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s failed: %s (%w)", filepath.Base(name), strings.TrimSpace(string(out)), err)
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
