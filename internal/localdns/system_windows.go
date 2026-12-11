//go:build windows

package localdns

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
)

type nrptRule struct {
	Name        string   `json:"Name"`
	Namespace   []string `json:"Namespace"`
	NameServers []string `json:"NameServers"`
	Comment     string   `json:"Comment"`
}

// InspectSystemResolver inspects Windows NRPT rules for .<domain>.
func InspectSystemResolver(ctx context.Context, domain, listenAddr string) SystemStatus {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemStatus{Platform: "windows", Supported: true, Detail: err.Error()}
	}
	st := SystemStatus{
		Platform:  "windows",
		Supported: true,
		Path:      "NRPT (." + norm + ")",
		Domain:    norm,
	}
	wantHost, wantPort, wantErr := splitListenHostPort(listenAddr)
	if wantErr == nil && wantPort != 53 {
		st.Detail = fmt.Sprintf("Windows NRPT requires port 53 (configured listen address is %s)", listenAddr)
		return st
	}

	rules, err := listNRPTRules(ctx)
	if err != nil {
		st.Detail = fmt.Sprintf("unable to query Windows NRPT rules: %v", err)
		return st
	}
	wantNS := "." + norm
	for _, r := range rules {
		if !containsFold(r.Namespace, wantNS) {
			continue
		}
		st.Managed = strings.Contains(r.Comment, ManagedMarker)
		if len(r.NameServers) > 0 {
			st.Target = net.JoinHostPort(r.NameServers[0], "53")
		}
		if wantErr == nil && containsFold(r.NameServers, wantHost) {
			st.Configured = true
			st.Detail = fmt.Sprintf("active NRPT rule (%s -> %s:53)", wantNS, wantHost)
			return st
		}
		st.Detail = fmt.Sprintf("NRPT rule for %s points to %s", wantNS, strings.Join(r.NameServers, ", "))
		return st
	}
	st.Detail = fmt.Sprintf("no NRPT rule configured for %s", wantNS)
	return st
}

// PlanSystemInstall returns the elevated PowerShell commands to add an NRPT rule.
func PlanSystemInstall(domain, listenAddr string) SystemAction {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemAction{Platform: "windows", UnsupportedMsg: err.Error()}
	}
	host, port, err := splitListenHostPort(listenAddr)
	if err != nil {
		return SystemAction{Platform: "windows", UnsupportedMsg: err.Error()}
	}
	if port != 53 {
		return SystemAction{
			Platform:       "windows",
			UnsupportedMsg: fmt.Sprintf("Windows NRPT only supports port 53 (got port %d); use --listen %s", port, DefaultWindowsListenAddr),
		}
	}
	ns := "." + norm
	return SystemAction{
		Platform:      "windows",
		Path:          "NRPT (" + ns + ")",
		RequiresAdmin: true,
		Commands: []string{
			fmt.Sprintf(`Add-DnsClientNrptRule -Namespace "%s" -NameServers "%s" -Comment "%s"`, ns, host, ManagedMarker),
			"Clear-DnsClientCache",
		},
	}
}

// PlanSystemUninstall returns the elevated PowerShell commands to remove the NRPT rule.
func PlanSystemUninstall(domain string) SystemAction {
	norm, _ := NormalizeDomain(domain)
	ns := "." + norm
	return SystemAction{
		Platform:      "windows",
		Path:          "NRPT (" + ns + ")",
		RequiresAdmin: true,
		Commands: []string{
			fmt.Sprintf(`Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains "%s" -and $_.Comment -like "*%s*" } | Remove-DnsClientNrptRule -Force`, ns, ManagedMarker),
			"Clear-DnsClientCache",
		},
	}
}

// InstallSystemResolver creates a tunneler-managed Windows NRPT rule for .<domain>.
func InstallSystemResolver(ctx context.Context, domain, listenAddr string, _ bool) (SystemStatus, error) {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return SystemStatus{}, err
	}
	host, port, err := splitListenHostPort(listenAddr)
	if err != nil {
		return SystemStatus{}, err
	}
	if port != 53 {
		return SystemStatus{}, fmt.Errorf("Windows NRPT only supports port 53 (got %s); pass --listen %s", listenAddr, DefaultWindowsListenAddr)
	}
	ns := "." + norm
	rules, err := listNRPTRules(ctx)
	if err == nil {
		for _, r := range rules {
			if !containsFold(r.Namespace, ns) {
				continue
			}
			if !strings.Contains(r.Comment, ManagedMarker) {
				return SystemStatus{}, fmt.Errorf("NRPT rule for %s already exists and is not managed by tunneler; refusing to overwrite it", ns)
			}
			if containsFold(r.NameServers, host) {
				return InspectSystemResolver(ctx, norm, listenAddr), nil
			}
		}
	}

	ps := fmt.Sprintf(
		`Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '%s' -and $_.Comment -like '*%s*' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; `+
			`Add-DnsClientNrptRule -Namespace '%s' -NameServers '%s' -Comment '%s' | Out-Null; `+
			`Clear-DnsClientCache`,
		ns, ManagedMarker, ns, host, ManagedMarker,
	)
	if err := runPowerShell(ctx, ps); err != nil {
		return SystemStatus{}, fmt.Errorf("failed to configure Windows NRPT rule (run from an elevated PowerShell prompt or use \"tunneler dns setup --print\"): %w", err)
	}
	return InspectSystemResolver(ctx, norm, listenAddr), nil
}

// UninstallSystemResolver removes tunneler-managed NRPT rules for .<domain>.
func UninstallSystemResolver(ctx context.Context, domain string, _ bool) (bool, error) {
	norm, err := NormalizeDomain(domain)
	if err != nil {
		return false, err
	}
	ns := "." + norm
	rules, err := listNRPTRules(ctx)
	if err != nil {
		return false, err
	}
	foundManaged := false
	for _, r := range rules {
		if !containsFold(r.Namespace, ns) {
			continue
		}
		if !strings.Contains(r.Comment, ManagedMarker) {
			return false, fmt.Errorf("NRPT rule for %s is not managed by tunneler; refusing to delete it", ns)
		}
		foundManaged = true
	}
	if !foundManaged {
		return false, nil
	}
	ps := fmt.Sprintf(
		`Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '%s' -and $_.Comment -like '*%s*' } | Remove-DnsClientNrptRule -Force; `+
			`Clear-DnsClientCache`,
		ns, ManagedMarker,
	)
	if err := runPowerShell(ctx, ps); err != nil {
		return false, fmt.Errorf("failed to remove Windows NRPT rule (run from an elevated PowerShell prompt): %w", err)
	}
	return true, nil
}

func listNRPTRules(ctx context.Context) ([]nrptRule, error) {
	ps := `ConvertTo-Json -InputObject @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Select-Object Name, Namespace, NameServers, Comment)`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s (%w)", strings.TrimSpace(string(out)), err)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var rules []nrptRule
	if err := json.Unmarshal([]byte(trimmed), &rules); err != nil {
		var single nrptRule
		if err2 := json.Unmarshal([]byte(trimmed), &single); err2 == nil {
			return []nrptRule{single}, nil
		}
		return nil, err
	}
	return rules, nil
}

func runPowerShell(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("%s", detail)
		}
		return err
	}
	return nil
}

func containsFold(items []string, want string) bool {
	for _, s := range items {
		if strings.EqualFold(strings.TrimSpace(s), want) {
			return true
		}
	}
	return false
}
