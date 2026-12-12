package localdns

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ManagedMarker identifies OS split-DNS config files and rules created by
// tunneler so uninstall never removes user-managed resolver entries.
const ManagedMarker = "Managed by tunneler"

// SystemStatus reports the current state of the OS split-DNS configuration for
// a tunneler domain suffix.
type SystemStatus struct {
	Platform   string `json:"platform"`
	Supported  bool   `json:"supported"`
	Configured bool   `json:"configured"`
	Managed    bool   `json:"managed"`
	Path       string `json:"path,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Target     string `json:"target,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// SystemAction describes the OS-level files and/or commands required to install
// or remove split-DNS configuration (used for --print and confirmation prompts).
type SystemAction struct {
	Platform       string   `json:"platform"`
	Path           string   `json:"path,omitempty"`
	ConfigContent  string   `json:"config_content,omitempty"`
	Commands       []string `json:"commands,omitempty"`
	RequiresAdmin  bool     `json:"requires_admin"`
	UnsupportedMsg string   `json:"unsupported_msg,omitempty"`
}

func splitListenHostPort(listenAddr string) (host string, port int, err error) {
	if err := ValidateListenAddr(listenAddr, false); err != nil {
		return "", 0, err
	}
	h, pStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q", pStr)
	}
	if strings.EqualFold(h, "localhost") {
		h = "127.0.0.1"
	}
	return h, p, nil
}

// RenderMacOSResolverContent returns the /etc/resolver/<domain> file contents.
func RenderMacOSResolverContent(host string, port int) string {
	var b strings.Builder
	b.WriteString("# " + ManagedMarker + " (run \"tunneler dns uninstall\" to remove)\n")
	fmt.Fprintf(&b, "nameserver %s\n", host)
	if port != 53 {
		fmt.Fprintf(&b, "port %d\n", port)
	}
	b.WriteString("timeout 2\n")
	return b.String()
}

// ParseMacOSResolverContent inspects a macOS /etc/resolver/<domain> file and
// returns whether it carries the tunneler marker along with its nameserver and port.
func ParseMacOSResolverContent(content string) (managed bool, host string, port int) {
	port = 53
	for line := range strings.Lines(content) {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, ManagedMarker) {
			managed = true
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "nameserver":
			host = fields[1]
		case "port":
			if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 {
				port = n
			}
		}
	}
	return managed, host, port
}

// RenderLinuxSystemdUnit returns the oneshot systemd unit that applies and
// persists loopback-scoped split-DNS via resolvectl across reboots.
func RenderLinuxSystemdUnit(resolvectlPath, domain, host string, port int) string {
	dnsTarget := net.JoinHostPort(host, strconv.Itoa(port))
	var b strings.Builder
	b.WriteString("# " + ManagedMarker + " (run \"tunneler dns uninstall\" to remove)\n")
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=Tunneler split-DNS for .%s\n", domain)
	b.WriteString("After=systemd-resolved.service\n")
	b.WriteString("Wants=systemd-resolved.service\n")
	b.WriteString("PartOf=systemd-resolved.service\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=oneshot\n")
	b.WriteString("RemainAfterExit=yes\n")
	fmt.Fprintf(&b, "ExecStart=%s dns lo %s\n", resolvectlPath, dnsTarget)
	fmt.Fprintf(&b, "ExecStart=%s domain lo ~%s\n", resolvectlPath, domain)
	fmt.Fprintf(&b, "ExecStop=%s revert lo\n\n", resolvectlPath)
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String()
}

// ParseLinuxSystemdUnit inspects a tunneler-dns systemd unit and returns
// whether it carries the tunneler marker and the configured split-DNS domain.
func ParseLinuxSystemdUnit(content string) (managed bool, domain string) {
	for line := range strings.Lines(content) {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, ManagedMarker) {
			managed = true
		}
		if !strings.HasPrefix(trimmed, "ExecStart=") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(trimmed, "ExecStart="))
		for i := 0; i+2 < len(fields); i++ {
			if fields[i] == "domain" && fields[i+1] == "lo" && strings.HasPrefix(fields[i+2], "~") {
				if norm, err := NormalizeDomain(strings.TrimPrefix(fields[i+2], "~")); err == nil {
					domain = norm
				}
			}
		}
	}
	return managed, domain
}

func linuxResolvectlHasToken(output, want string, fold bool) bool {
	for _, field := range strings.Fields(output) {
		if fold {
			if strings.EqualFold(field, want) {
				return true
			}
		} else if field == want {
			return true
		}
	}
	return false
}
