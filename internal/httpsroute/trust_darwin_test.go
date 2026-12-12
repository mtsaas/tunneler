//go:build darwin

package httpsroute

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDarwinForwarderPlistAndManagedSafety(t *testing.T) {
	plist := RenderDarwinForwarderPlist("/usr/local/bin/tunneler", "127.0.0.1:15443", 443)
	for _, want := range []string{
		ManagedMarker,
		DarwinForwarderLabel,
		"/usr/local/bin/tunneler",
		"<string>route</string>",
		"<string>forward</string>",
		"<string>127.0.0.1:15443</string>",
		"<string>443</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("rendered plist missing %q:\n%s", want, plist)
		}
	}

	origPath := macOSForwarderPlistPath
	testPlist := filepath.Join(t.TempDir(), DarwinForwarderLabel+".plist")
	macOSForwarderPlistPath = testPlist
	t.Cleanup(func() { macOSForwarderPlistPath = origPath })

	ctx := context.Background()

	// Before install: not installed.
	active, installed, _ := InspectForwarderActive(ctx)
	if active || installed {
		t.Fatalf("expected not installed, got active=%v installed=%v", active, installed)
	}

	// Writing an unmanaged plist must cause Install and Uninstall to refuse.
	if err := os.WriteFile(testPlist, []byte("<plist>custom user file</plist>"), 0o644); err != nil {
		t.Fatalf("write unmanaged plist: %v", err)
	}
	if _, err := InstallSystemHTTPS(ctx, nil, "/usr/local/bin/tunneler", DefaultFallbackListenAddr, "", true, false); err == nil {
		t.Fatalf("InstallSystemHTTPS should refuse to overwrite unmanaged plist")
	}
	if _, _, err := UninstallSystemHTTPS(ctx, nil, false); err == nil {
		t.Fatalf("UninstallSystemHTTPS should refuse to delete unmanaged plist")
	}

	// Clean up unmanaged file, install managed plist, verify Inspect + Uninstall.
	if err := os.Remove(testPlist); err != nil {
		t.Fatalf("remove unmanaged plist: %v", err)
	}
	st, err := InstallSystemHTTPS(ctx, nil, "/usr/local/bin/tunneler", DefaultFallbackListenAddr, "", true, false)
	if err != nil {
		t.Fatalf("InstallSystemHTTPS(testPlist): %v", err)
	}
	if !st.Port443Ready {
		t.Fatalf("expected Port443Ready=true after installing managed plist, got %+v", st)
	}

	_, removedFwd, err := UninstallSystemHTTPS(ctx, nil, false)
	if err != nil || !removedFwd {
		t.Fatalf("UninstallSystemHTTPS: removedFwd=%v err=%v", removedFwd, err)
	}
	if _, err := os.Stat(testPlist); !os.IsNotExist(err) {
		t.Fatalf("expected plist to be deleted, stat err=%v", err)
	}
}

func TestDarwinSSHSkipsKeychainTrustAndInstallsForwarder(t *testing.T) {
	tmpDir := t.TempDir()
	ca, err := EnsureLocalCA(filepath.Join(tmpDir, "tls"), "mac-studio", "tunneler")
	if err != nil {
		t.Fatalf("EnsureLocalCA: %v", err)
	}

	origPath := macOSForwarderPlistPath
	origSSH := isSSHOrHeadlessFn
	testPlist := filepath.Join(tmpDir, DarwinForwarderLabel+".plist")
	macOSForwarderPlistPath = testPlist
	isSSHOrHeadlessFn = func() bool { return true }
	t.Cleanup(func() {
		macOSForwarderPlistPath = origPath
		isSSHOrHeadlessFn = origSSH
	})

	certs := []TrustCert{{
		Fingerprint: ca.Fingerprint(),
		CommonName:  ca.RootCert().Subject.CommonName,
		Path:        ca.RootCertPath(),
		Local:       true,
	}}
	st, err := InstallSystemHTTPS(context.Background(), certs, "/usr/local/bin/tunneler", DefaultFallbackListenAddr, ca.BundlePath(), true, true)
	if err != nil {
		t.Fatalf("InstallSystemHTTPS over SSH should not fail: %v", err)
	}
	if !st.Port443Ready {
		t.Fatalf("expected Port443Ready=true over SSH, got %+v", st)
	}
	if !strings.Contains(st.TrustWarning, "SSH") {
		t.Fatalf("expected SSH TrustWarning, got %q", st.TrustWarning)
	}
	if !strings.Contains(st.TrustWarning, "Port 443 is ready") {
		t.Fatalf("expected Port 443 note when setupPort443=true, got %q", st.TrustWarning)
	}

	// Verify plan scopes trust to SSL policy (-p ssl).
	plan := PlanSystemHTTPSInstall(certs, "/usr/local/bin/tunneler", DefaultFallbackListenAddr, true)
	foundSSL := false
	for _, cmd := range plan.Commands {
		if strings.Contains(cmd, "security add-trusted-cert") && strings.Contains(cmd, "-p ssl") {
			foundSSL = true
		}
	}
	if !foundSSL {
		t.Fatalf("expected security add-trusted-cert -p ssl in plan commands: %v", plan.Commands)
	}

	// Over SSH with setupPort443=false, warning must NOT claim Port 443 is ready.
	stNo443, err := InstallSystemHTTPS(context.Background(), certs, "", DefaultFallbackListenAddr, ca.BundlePath(), false, true)
	if err != nil {
		t.Fatalf("InstallSystemHTTPS(setupPort443=false) over SSH failed: %v", err)
	}
	if strings.Contains(stNo443.TrustWarning, "Port 443 is ready") {
		t.Fatalf("SSH warning with setupPort443=false should not claim Port 443 is ready: %q", stNo443.TrustWarning)
	}
}
