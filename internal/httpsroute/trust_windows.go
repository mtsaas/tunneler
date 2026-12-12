//go:build windows

package httpsroute

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
)

// InspectForwarderActive returns false on Windows (Winsock binds port 443 directly).
func InspectForwarderActive(_ context.Context) (bool, bool, string) {
	return false, false, ""
}

func windowsIsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// InspectSystemHTTPS inspects Windows Root certificate store trust for certs.
func InspectSystemHTTPS(ctx context.Context, certs []TrustCert, bundlePath string) SystemHTTPSStatus {
	st := SystemHTTPSStatus{
		Platform:      "windows",
		Supported:     true,
		Port443Ready:  true,
		Port443Method: "direct",
		Port443Detail: "Windows Winsock binds Tailscale port 443 directly",
		CABundlePath:  bundlePath,
	}
	for _, c := range certs {
		if thumb := certSHA1FromPath(c.Path); thumb != "" {
			if windowsCertTrusted(ctx, thumb) {
				c.Trusted = true
			}
		}
		if c.Local && c.Trusted {
			st.LocalCATrusted = true
		}
		st.Certs = append(st.Certs, c)
	}
	return st
}

// PlanSystemHTTPSInstall returns Windows certutil commands for trusting certs.
func PlanSystemHTTPSInstall(certs []TrustCert, _, _ string, _ bool) SystemHTTPSPlan {
	elevated := windowsIsElevated()
	plan := SystemHTTPSPlan{
		Platform:      "windows",
		RequiresAdmin: false,
	}
	for _, c := range certs {
		if elevated {
			plan.Commands = append(plan.Commands, fmt.Sprintf(`certutil -addstore -f Root "%s"`, c.Path))
		} else {
			plan.Commands = append(plan.Commands, fmt.Sprintf(`certutil -user -addstore -f Root "%s"`, c.Path))
		}
	}
	return plan
}

// PlanSystemHTTPSUninstall returns Windows certutil commands to remove tunneler CA certs.
func PlanSystemHTTPSUninstall(certs []TrustCert) SystemHTTPSPlan {
	elevated := windowsIsElevated()
	plan := SystemHTTPSPlan{
		Platform:      "windows",
		RequiresAdmin: false,
	}
	for _, c := range certs {
		if thumb := certSHA1FromPath(c.Path); thumb != "" {
			plan.Commands = append(plan.Commands, fmt.Sprintf(`certutil -user -delstore Root %s`, thumb))
			if elevated {
				plan.Commands = append(plan.Commands, fmt.Sprintf(`certutil -delstore Root %s`, thumb))
			}
		}
	}
	return plan
}

// InstallSystemHTTPS installs certs into the Windows CurrentUser Root store
// (or LocalMachine Root when running elevated so no interactive dialog blocks).
func InstallSystemHTTPS(ctx context.Context, certs []TrustCert, _, _, bundlePath string, _, _ bool) (SystemHTTPSStatus, error) {
	elevated := windowsIsElevated()
	for _, c := range certs {
		if thumb := certSHA1FromPath(c.Path); thumb != "" && windowsCertTrusted(ctx, thumb) {
			continue
		}
		args := []string{"-addstore", "-f", "Root", c.Path}
		if !elevated {
			args = append([]string{"-user"}, args...)
		}
		out, err := exec.CommandContext(ctx, "certutil", args...).CombinedOutput()
		if err != nil {
			return SystemHTTPSStatus{}, fmt.Errorf("certutil addstore failed for %s: %w (%s)", shortFP(c.Fingerprint), err, strings.TrimSpace(string(out)))
		}
	}
	return InspectSystemHTTPS(ctx, certs, bundlePath), nil
}

// UninstallSystemHTTPS removes tunneler CA certs from the Windows Root store(s).
func UninstallSystemHTTPS(ctx context.Context, certs []TrustCert, _ bool) (int, bool, error) {
	elevated := windowsIsElevated()
	removed := 0
	for _, c := range certs {
		thumb := certSHA1FromPath(c.Path)
		if thumb == "" {
			continue
		}
		deleted := false
		if windowsCertTrustedInStore(ctx, true, thumb) {
			out, err := exec.CommandContext(ctx, "certutil", "-user", "-delstore", "Root", thumb).CombinedOutput()
			if err != nil {
				return removed, false, fmt.Errorf("certutil -user -delstore failed for %s: %w (%s)", shortFP(c.Fingerprint), err, strings.TrimSpace(string(out)))
			}
			deleted = true
		}
		if elevated && windowsCertTrustedInStore(ctx, false, thumb) {
			out, err := exec.CommandContext(ctx, "certutil", "-delstore", "Root", thumb).CombinedOutput()
			if err != nil {
				return removed, false, fmt.Errorf("certutil -delstore failed for %s: %w (%s)", shortFP(c.Fingerprint), err, strings.TrimSpace(string(out)))
			}
			deleted = true
		}
		if deleted {
			removed++
		}
	}
	return removed, false, nil
}

func certSHA1FromPath(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	cert, err := ParseCertPEM(data)
	if err != nil {
		return ""
	}
	sum := sha1.Sum(cert.Raw) //nolint:gosec // Windows certutil identifies certs by SHA-1 thumbprint
	return hex.EncodeToString(sum[:])
}

func windowsCertTrustedInStore(ctx context.Context, userStore bool, sha1Hex string) bool {
	args := []string{"-verifystore", "Root", sha1Hex}
	if userStore {
		args = append([]string{"-user"}, args...)
	}
	return exec.CommandContext(ctx, "certutil", args...).Run() == nil
}

func windowsCertTrusted(ctx context.Context, sha1Hex string) bool {
	if windowsCertTrustedInStore(ctx, true, sha1Hex) {
		return true
	}
	return windowsCertTrustedInStore(ctx, false, sha1Hex)
}
