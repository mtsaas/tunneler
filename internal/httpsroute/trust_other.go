//go:build !darwin && !linux && !windows

package httpsroute

import (
	"context"
	"fmt"
	"runtime"
)

func InspectForwarderActive(_ context.Context) (bool, bool, string) {
	return false, false, ""
}

func InspectSystemHTTPS(_ context.Context, certs []TrustCert, bundlePath string) SystemHTTPSStatus {
	return SystemHTTPSStatus{
		Platform:     runtime.GOOS,
		Supported:    false,
		Certs:        certs,
		CABundlePath: bundlePath,
	}
}

func PlanSystemHTTPSInstall(_ []TrustCert, _, _ string, _ bool) SystemHTTPSPlan {
	return SystemHTTPSPlan{
		Platform:       runtime.GOOS,
		UnsupportedMsg: fmt.Sprintf("automatic HTTPS CA trust setup is not supported on %s", runtime.GOOS),
	}
}

func PlanSystemHTTPSUninstall(_ []TrustCert) SystemHTTPSPlan {
	return SystemHTTPSPlan{
		Platform:       runtime.GOOS,
		UnsupportedMsg: fmt.Sprintf("automatic HTTPS CA trust removal is not supported on %s", runtime.GOOS),
	}
}

func InstallSystemHTTPS(_ context.Context, _ []TrustCert, _, _, _ string, _, _ bool) (SystemHTTPSStatus, error) {
	return SystemHTTPSStatus{}, fmt.Errorf("automatic HTTPS CA trust setup is not supported on %s", runtime.GOOS)
}

func UninstallSystemHTTPS(_ context.Context, _ []TrustCert, _ bool) (int, bool, error) {
	return 0, false, fmt.Errorf("automatic HTTPS CA trust removal is not supported on %s", runtime.GOOS)
}
