//go:build darwin

package localdns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacOSInstallInspectUninstallAndSafety(t *testing.T) {
	origDir := macOSResolverDir
	tmpDir := t.TempDir()
	macOSResolverDir = tmpDir
	t.Cleanup(func() { macOSResolverDir = origDir })

	ctx := t.Context()

	// Before install: not configured.
	st := InspectSystemResolver(ctx, "tunneler", "127.0.0.1:15353")
	if st.Configured || st.Managed || !st.Supported {
		t.Fatalf("unexpected pre-install status: %+v", st)
	}

	// Install creates managed /etc/resolver/tunneler.
	st, err := InstallSystemResolver(ctx, "tunneler", "127.0.0.1:15353", false)
	if err != nil {
		t.Fatalf("InstallSystemResolver: %v", err)
	}
	if !st.Configured || !st.Managed || st.Target != "127.0.0.1:15353" {
		t.Fatalf("unexpected post-install status: %+v", st)
	}

	// Re-installing is idempotent.
	st2, err := InstallSystemResolver(ctx, "tunneler", "127.0.0.1:15353", false)
	if err != nil || !st2.Configured || !st2.Managed {
		t.Fatalf("idempotent reinstall = (%+v, %v)", st2, err)
	}

	// Changing port updates the managed file.
	st3, err := InstallSystemResolver(ctx, "tunneler", "127.0.0.1:15354", false)
	if err != nil || !st3.Configured || st3.Target != "127.0.0.1:15354" {
		t.Fatalf("port update = (%+v, %v)", st3, err)
	}

	// Uninstall removes the managed file.
	removed, err := UninstallSystemResolver(ctx, "tunneler", false)
	if err != nil || !removed {
		t.Fatalf("UninstallSystemResolver = (%v, %v), want (true, nil)", removed, err)
	}
	removed, err = UninstallSystemResolver(ctx, "tunneler", false)
	if err != nil || removed {
		t.Fatalf("second UninstallSystemResolver = (%v, %v), want (false, nil)", removed, err)
	}

	// Safety: refuse to overwrite or delete an unmanaged file.
	unmanagedPath := filepath.Join(tmpDir, "custom")
	if err := os.WriteFile(unmanagedPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := InstallSystemResolver(ctx, "custom", "127.0.0.1:15353", false); err == nil || !strings.Contains(err.Error(), "not managed") {
		t.Fatalf("expected unmanaged overwrite error, got %v", err)
	}
	if _, err := UninstallSystemResolver(ctx, "custom", false); err == nil || !strings.Contains(err.Error(), "not managed") {
		t.Fatalf("expected unmanaged uninstall error, got %v", err)
	}
}
