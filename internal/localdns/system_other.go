//go:build !darwin && !linux && !windows

package localdns

import (
	"context"
	"fmt"
	"runtime"
)

// InspectSystemResolver reports unsupported OS split-DNS on other platforms.
func InspectSystemResolver(_ context.Context, domain, _ string) SystemStatus {
	norm, _ := NormalizeDomain(domain)
	return SystemStatus{
		Platform:  runtime.GOOS,
		Supported: false,
		Domain:    norm,
		Detail:    fmt.Sprintf("automatic OS split-DNS setup is not implemented for %s", runtime.GOOS),
	}
}

// PlanSystemInstall returns an unsupported message on other platforms.
func PlanSystemInstall(domain, listenAddr string) SystemAction {
	return SystemAction{
		Platform:       runtime.GOOS,
		UnsupportedMsg: fmt.Sprintf("Configure your OS resolver to forward .%s queries to %s.", domain, listenAddr),
	}
}

// PlanSystemUninstall returns an unsupported message on other platforms.
func PlanSystemUninstall(domain string) SystemAction {
	return SystemAction{
		Platform:       runtime.GOOS,
		UnsupportedMsg: fmt.Sprintf("Remove your manual OS split-DNS entry for .%s.", domain),
	}
}

// InstallSystemResolver returns an error on unsupported platforms.
func InstallSystemResolver(_ context.Context, domain, listenAddr string, _ bool) (SystemStatus, error) {
	return SystemStatus{}, fmt.Errorf("automatic OS split-DNS setup is not supported on %s; forward .%s to %s manually", runtime.GOOS, domain, listenAddr)
}

// UninstallSystemResolver returns an error on unsupported platforms.
func UninstallSystemResolver(_ context.Context, _ string, _ bool) (bool, error) {
	return false, fmt.Errorf("automatic OS split-DNS removal is not supported on %s", runtime.GOOS)
}
