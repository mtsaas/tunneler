//go:build darwin

package httpsroute

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const macOSSystemKeychain = "/Library/Keychains/System.keychain"

// macOSForwarderPlistPath and isSSHOrHeadlessFn are overridable in tests.
var (
	macOSForwarderPlistPath = "/Library/LaunchDaemons/" + DarwinForwarderLabel + ".plist"
	isSSHOrHeadlessFn       = func() bool {
		return strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" ||
			strings.TrimSpace(os.Getenv("SSH_TTY")) != "" ||
			strings.TrimSpace(os.Getenv("SSH_CLIENT")) != ""
	}
)

// InspectForwarderActive reports whether the macOS port-443 LaunchDaemon
// forwarder is currently loaded/running in launchd.
func InspectForwarderActive(ctx context.Context) (active bool, installed bool, detail string) {
	data, err := os.ReadFile(macOSForwarderPlistPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, fmt.Sprintf("%s not installed", macOSForwarderPlistPath)
	}
	if err != nil {
		return false, false, err.Error()
	}
	installed = true
	managed := strings.Contains(string(data), ManagedMarker)
	if macOSForwarderPlistPath != "/Library/LaunchDaemons/"+DarwinForwarderLabel+".plist" {
		// Test override.
		return managed, true, "test override"
	}
	out, err := exec.CommandContext(ctx, "launchctl", "print", "system/"+DarwinForwarderLabel).CombinedOutput()
	if err != nil {
		return false, true, "installed but not loaded"
	}
	text := string(out)
	if strings.Contains(text, "state = running") || strings.Contains(text, "pid = ") {
		return true, true, fmt.Sprintf("running (%s)", DarwinForwarderLabel)
	}
	return true, true, fmt.Sprintf("loaded (%s)", DarwinForwarderLabel)
}

// InspectSystemHTTPS inspects macOS System Keychain trust for certs and the
// port-443 LaunchDaemon forwarder.
func InspectSystemHTTPS(ctx context.Context, certs []TrustCert, bundlePath string) SystemHTTPSStatus {
	st := SystemHTTPSStatus{
		Platform:      "darwin",
		Supported:     true,
		Port443Method: "launchdaemon-forwarder",
		Port443Path:   macOSForwarderPlistPath,
		CABundlePath:  bundlePath,
	}
	for _, c := range certs {
		c.Trusted = isMacOSCertTrusted(ctx, c.Path)
		if c.Local && c.Trusted {
			st.LocalCATrusted = true
		}
		st.Certs = append(st.Certs, c)
	}
	active, _, detail := InspectForwarderActive(ctx)
	st.Port443Ready = active
	st.Port443Detail = detail
	return st
}

// PlanSystemHTTPSInstall returns the macOS commands and plist for trusting
// certs and installing the port-443 LaunchDaemon forwarder.
func PlanSystemHTTPSInstall(certs []TrustCert, binaryPath, targetAddr string, setupPort443 bool) SystemHTTPSPlan {
	plan := SystemHTTPSPlan{
		Platform:      "darwin",
		RequiresAdmin: os.Geteuid() != 0,
	}
	if setupPort443 && strings.TrimSpace(binaryPath) != "" {
		plist := RenderDarwinForwarderPlist(binaryPath, targetAddr, DefaultHTTPSPort)
		plan.Files = append(plan.Files, PlanFile{
			Path:    macOSForwarderPlistPath,
			Content: plist,
		})
		plan.Commands = append(plan.Commands,
			fmt.Sprintf("sudo tee %s > /dev/null <<'EOF'\n%sEOF", macOSForwarderPlistPath, plist),
			fmt.Sprintf("sudo chmod 0644 %s", macOSForwarderPlistPath),
			fmt.Sprintf("sudo launchctl bootout system/%s 2>/dev/null || true", DarwinForwarderLabel),
			fmt.Sprintf("sudo launchctl bootstrap system %s", macOSForwarderPlistPath),
			fmt.Sprintf("sudo launchctl kickstart -k system/%s", DarwinForwarderLabel),
		)
	}
	for _, c := range certs {
		plan.Commands = append(plan.Commands,
			fmt.Sprintf("sudo security add-trusted-cert -d -r trustRoot -p ssl -k %s %q", macOSSystemKeychain, c.Path),
		)
	}
	return plan
}

// PlanSystemHTTPSUninstall returns the macOS commands to remove tunneler CA
// certs and the port-443 LaunchDaemon forwarder.
func PlanSystemHTTPSUninstall(certs []TrustCert) SystemHTTPSPlan {
	plan := SystemHTTPSPlan{
		Platform:      "darwin",
		RequiresAdmin: os.Geteuid() != 0,
	}
	for _, c := range certs {
		plan.Commands = append(plan.Commands,
			fmt.Sprintf("sudo security delete-certificate -Z %s %s", strings.ToUpper(c.Fingerprint), macOSSystemKeychain),
		)
	}
	plan.Commands = append(plan.Commands,
		fmt.Sprintf("sudo launchctl bootout system/%s 2>/dev/null || true", DarwinForwarderLabel),
		fmt.Sprintf("sudo rm -f %s", macOSForwarderPlistPath),
	)
	return plan
}

// InstallSystemHTTPS installs and starts the port-443 LaunchDaemon (when
// setupPort443 is true) and trusts all provided CA certs in macOS System
// Keychain. Over SSH, macOS blocks security add-trusted-cert waiting for a GUI
// dialog on the physical console, so CA trust is skipped cleanly with a
// warning while port-443 setup still completes.
func InstallSystemHTTPS(ctx context.Context, certs []TrustCert, binaryPath, targetAddr, bundlePath string, setupPort443, interactive bool) (SystemHTTPSStatus, error) {
	// 1. Install port-443 LaunchDaemon first: works over SSH with plain sudo and
	// never triggers a GUI authorization dialog.
	if setupPort443 {
		if strings.TrimSpace(binaryPath) == "" {
			return SystemHTTPSStatus{}, errors.New("tunneler binary path is required to install port-443 forwarder")
		}
		plistContent := RenderDarwinForwarderPlist(binaryPath, targetAddr, DefaultHTTPSPort)
		if existing, err := os.ReadFile(macOSForwarderPlistPath); err == nil {
			if !strings.Contains(string(existing), ManagedMarker) {
				return SystemHTTPSStatus{}, fmt.Errorf("%s already exists and is not managed by tunneler; refusing to overwrite it", macOSForwarderPlistPath)
			}
		}
		if err := writeFilePrivilegedDarwin(ctx, macOSForwarderPlistPath, []byte(plistContent), interactive); err != nil {
			return SystemHTTPSStatus{}, fmt.Errorf("install port-443 forwarder plist: %w", err)
		}
		if macOSForwarderPlistPath == "/Library/LaunchDaemons/"+DarwinForwarderLabel+".plist" {
			script := fmt.Sprintf(`launchctl bootout system/%s 2>/dev/null || true; launchctl bootstrap system "$1" && launchctl kickstart -k system/%s`,
				DarwinForwarderLabel, DarwinForwarderLabel)
			if err := runSudo(ctx, interactive, "sh", "-c", script, "_", macOSForwarderPlistPath); err != nil {
				return SystemHTTPSStatus{}, fmt.Errorf("start port-443 forwarder: %w", err)
			}
		}
	}

	// 2. Trust any untrusted CA certificates in macOS System Keychain.
	var untrusted []TrustCert
	for _, c := range certs {
		if !isMacOSCertTrusted(ctx, c.Path) {
			untrusted = append(untrusted, c)
		}
	}

	var trustWarning string
	if len(untrusted) > 0 {
		if isSSHOrHeadlessFn() {
			if setupPort443 {
				trustWarning = `skipped macOS System Keychain CA trust over SSH (macOS requires a local GUI session to approve trust settings). Port 443 is ready; browsers on other Macs only need "tunneler route setup" locally, or run "tunneler route setup" on this Mac's desktop for local trust.`
			} else {
				trustWarning = `skipped macOS System Keychain CA trust over SSH (macOS requires a local GUI session to approve trust settings). Run "tunneler route setup" on this Mac's desktop for local trust.`
			}
		} else {
			for _, c := range untrusted {
				if interactive {
					fmt.Fprintf(os.Stderr, "Trusting %s (%s) in macOS System Keychain (approve the macOS prompt if shown)...\n", c.CommonName, shortFP(c.Fingerprint))
				}
				if err := runSudo(ctx, interactive, "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-k", macOSSystemKeychain, c.Path); err != nil {
					return SystemHTTPSStatus{}, fmt.Errorf("trust CA %s: %w", shortFP(c.Fingerprint), err)
				}
			}
		}
	}

	st := InspectSystemHTTPS(ctx, certs, bundlePath)
	st.TrustWarning = trustWarning
	return st, nil
}

func isMacOSCertTrusted(ctx context.Context, certPath string) bool {
	if strings.TrimSpace(certPath) == "" {
		return false
	}
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	// -L checks local trust stores without network OCSP/CRL lookups (~13ms).
	cmd := exec.CommandContext(ctx, "security", "verify-cert", "-L", "-c", certPath)
	return cmd.Run() == nil
}

// UninstallSystemHTTPS removes tunneler CA certs from macOS System Keychain
// and stops/deletes the managed port-443 LaunchDaemon.
func UninstallSystemHTTPS(ctx context.Context, certs []TrustCert, interactive bool) (int, bool, error) {
	trustedFPs := listMacOSTrustedTunnelerFPs(ctx)
	removedCerts := 0
	for _, c := range certs {
		if !trustedFPs[strings.ToLower(c.Fingerprint)] {
			continue
		}
		if err := runSudo(ctx, interactive, "security", "delete-certificate", "-Z", strings.ToUpper(c.Fingerprint), macOSSystemKeychain); err != nil {
			return removedCerts, false, fmt.Errorf("remove CA %s: %w", shortFP(c.Fingerprint), err)
		}
		removedCerts++
	}

	removedForwarder := false
	if existing, err := os.ReadFile(macOSForwarderPlistPath); err == nil {
		if !strings.Contains(string(existing), ManagedMarker) {
			return removedCerts, false, fmt.Errorf("%s is not managed by tunneler; refusing to delete it", macOSForwarderPlistPath)
		}
		if macOSForwarderPlistPath == "/Library/LaunchDaemons/"+DarwinForwarderLabel+".plist" {
			script := fmt.Sprintf(`launchctl bootout system/%s 2>/dev/null || true; rm -f "$1"`, DarwinForwarderLabel)
			if err := runSudo(ctx, interactive, "sh", "-c", script, "_", macOSForwarderPlistPath); err != nil {
				return removedCerts, false, err
			}
		} else {
			if err := os.Remove(macOSForwarderPlistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return removedCerts, false, err
			}
		}
		removedForwarder = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return removedCerts, false, err
	}

	return removedCerts, removedForwarder, nil
}

func listMacOSTrustedTunnelerFPs(ctx context.Context) map[string]bool {
	out, err := exec.CommandContext(ctx, "security", "find-certificate", "-a", "-Z", "-c", caCommonNamePrefix, macOSSystemKeychain).CombinedOutput()
	if err != nil {
		return map[string]bool{}
	}
	res := make(map[string]bool)
	for line := range strings.Lines(string(out)) {
		trimmed := strings.TrimSpace(line)
		const prefix = "SHA-256 hash:"
		if strings.HasPrefix(trimmed, prefix) {
			fp := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, prefix)))
			if fp != "" {
				res[fp] = true
			}
		}
	}
	return res
}

func writeFilePrivilegedDarwin(ctx context.Context, path string, data []byte, interactive bool) error {
	dir := filepath.Dir(path)
	if os.Geteuid() == 0 || dirWritable(dir) {
		return writeFileAtomic(path, data, 0o644)
	}
	tmp, err := os.CreateTemp("", "tunneler-https-*")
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
	script := `mkdir -p "$1" && install -m 0644 -o root -g wheel "$2" "$3"`
	return runSudo(ctx, interactive, "sh", "-c", script, "_", dir, tmpPath, path)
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

func runSudo(ctx context.Context, interactive bool, name string, args ...string) error {
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, name, args...)
		out, err := cmd.CombinedOutput()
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
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("sudo %s failed: %w", name, err)
		}
		return nil
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("administrator privileges required (%s); re-run interactively or use \"tunneler route setup --print\"", detail)
		}
		return fmt.Errorf("administrator privileges required; re-run interactively or use \"tunneler route setup --print\" (%w)", err)
	}
	return nil
}
