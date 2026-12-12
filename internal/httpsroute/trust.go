package httpsroute

import (
	"fmt"
	"strings"
)

// ManagedMarker identifies OS files (LaunchDaemons, sysctl drop-ins, CA certs)
// created by tunneler so uninstall never touches unrelated system files.
const ManagedMarker = "Managed by tunneler"

// DarwinForwarderLabel is the macOS LaunchDaemon label for the port-443 forwarder.
const DarwinForwarderLabel = "com.mtsaas.tunneler.https-forwarder"

// TrustCert describes one domain-constrained Root CA certificate to install
// into or inspect in the OS trust store.
type TrustCert struct {
	Fingerprint string `json:"fingerprint"`
	CommonName  string `json:"common_name"`
	Path        string `json:"path"`
	Local       bool   `json:"local,omitempty"`
	Trusted     bool   `json:"trusted"`
}

// SystemHTTPSStatus reports OS CA trust and port-443 integration status.
type SystemHTTPSStatus struct {
	Platform       string      `json:"platform"`
	Supported      bool        `json:"supported"`
	LocalCATrusted bool        `json:"local_ca_trusted"`
	Certs          []TrustCert `json:"certs,omitempty"`
	Port443Ready   bool        `json:"port_443_ready"`
	Port443Method  string      `json:"port_443_method,omitempty"`
	Port443Path    string      `json:"port_443_path,omitempty"`
	Port443Detail  string      `json:"port_443_detail,omitempty"`
	CABundlePath   string      `json:"ca_bundle_path,omitempty"`
	TrustWarning   string      `json:"trust_warning,omitempty"`
}

// SystemHTTPSPlan describes files and shell commands for --print dry runs and
// interactive confirmation prompts.
type SystemHTTPSPlan struct {
	Platform       string     `json:"platform"`
	RequiresAdmin  bool       `json:"requires_admin"`
	Files          []PlanFile `json:"files,omitempty"`
	Commands       []string   `json:"commands,omitempty"`
	UnsupportedMsg string     `json:"unsupported_msg,omitempty"`
}

// PlanFile describes one system config file that setup will write.
type PlanFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// RenderDarwinForwarderPlist renders the LaunchDaemon plist that forwards
// Tailscale port 443 to tunneler serve's unprivileged loopback listener.
func RenderDarwinForwarderPlist(binaryPath, targetAddr string, port int) string {
	if strings.TrimSpace(targetAddr) == "" {
		targetAddr = DefaultFallbackListenAddr
	}
	if port <= 0 {
		port = DefaultHTTPSPort
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!-- %s (run "tunneler route uninstall" to remove) -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>route</string>
		<string>forward</string>
		<string>--port</string>
		<string>%d</string>
		<string>--target</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>StandardOutPath</key>
	<string>/var/log/tunneler-https-forwarder.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/tunneler-https-forwarder.log</string>
</dict>
</plist>
`, ManagedMarker, DarwinForwarderLabel, xmlEscape(binaryPath), port, xmlEscape(targetAddr))
}

// RenderLinuxSysctlContent renders /etc/sysctl.d/99-tunneler-https.conf so
// unprivileged user services can bind port 443 and survive binary upgrades.
func RenderLinuxSysctlContent() string {
	return "# " + ManagedMarker + " (run \"tunneler route uninstall\" to remove)\n" +
		"net.ipv4.ip_unprivileged_port_start=443\n"
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func shortFP(fp string) string {
	if len(fp) <= 12 {
		return fp
	}
	return fp[:12]
}
