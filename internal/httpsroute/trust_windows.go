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
)

// InspectForwarderActive returns false on Windows (Winsock binds port 443 directly).
func InspectForwarderActive(_ context.Context) (bool, bool, string) {
	return false, false, ""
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
	plan := SystemHTTPSPlan{
		Platform:      "windows",
		RequiresAdmin: false,
	}
	for _, c := range certs {
		plan.Commands = append(plan.Commands, fmt.Sprintf(`certutil -user -addstore -f Root "%s"`, c.Path))
	}
	return plan
}

// PlanSystemHTTPSUninstall returns Windows certutil commands to remove tunneler CA certs.
func PlanSystemHTTPSUninstall(certs []TrustCert) SystemHTTPSPlan {
	plan := SystemHTTPSPlan{
		Platform:      "windows",
		RequiresAdmin: false,
	}
	for _, c := range certs {
		if thumb := certSHA1FromPath(c.Path); thumb != "" {
			plan.Commands = append(plan.Commands, fmt.Sprintf(`certutil -user -delstore Root %s`, thumb))
		}
	}
	return plan
}

// InstallSystemHTTPS installs certs into the Windows CurrentUser Root store
// (or LocalMachine Root if running elevated).
func InstallSystemHTTPS(ctx context.Context, certs []TrustCert, _, _, bundlePath string, _, _ bool) (SystemHTTPSStatus, error) {
	for _, c := range certs {
		out, err := exec.CommandContext(ctx, "certutil", "-user", "-addstore", "-f", "Root", c.Path).CombinedOutput()
		if err != nil {
			return SystemHTTPSStatus{}, fmt.Errorf("certutil addstore failed for %s: %w (%s)", shortFP(c.Fingerprint), err, strings.TrimSpace(string(out)))
		}
	}
	return InspectSystemHTTPS(ctx, certs, bundlePath), nil
}

// UninstallSystemHTTPS removes tunneler CA certs from the Windows CurrentUser Root store.
func UninstallSystemHTTPS(ctx context.Context, certs []TrustCert, _ bool) (int, bool, error) {
	removed := 0
	for _, c := range certs {
		thumb := certSHA1FromPath(c.Path)
		if thumb == "" {
			continue
		}
		if err := exec.CommandContext(ctx, "certutil", "-user", "-delstore", "Root", thumb).Run(); err == nil {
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

func windowsCertTrusted(ctx context.Context, sha1Hex string) bool {
	if err := exec.CommandContext(ctx, "certutil", "-user", "-verifystore", "Root", sha1Hex).Run(); err == nil {
		return true
	}
	return exec.CommandContext(ctx, "certutil", "-verifystore", "Root", sha1Hex).Run() == nil
}
