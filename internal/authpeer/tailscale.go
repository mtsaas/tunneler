package authpeer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	// Tailscale assigns IPv4 addresses from RFC 6598 CGNAT and IPv6 addresses
	// from fd7a:115c:a1e0::/48.
	tailscaleV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailscaleIP reports whether addr falls in Tailscale's IPv4 CGNAT or IPv6
// ULA ranges.
func IsTailscaleIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return tailscaleV4.Contains(addr) || tailscaleV6.Contains(addr)
}

// FindTailscaleIPs returns this machine's Tailscale addresses, with IPv4
// ordered before IPv6. It first asks the local Tailscale CLI directly so
// unrelated CGNAT interfaces (such as OrbStack's 100.64.0.1) are never
// mistaken for Tailscale, then falls back to inspecting network interfaces.
func FindTailscaleIPs() ([]netip.Addr, error) {
	if ips := tailscaleCLIIPs(); len(ips) > 0 {
		return ips, nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var candidates []ifaceAddrs
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var parsed []netip.Addr
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				parsed = append(parsed, addr.Unmap())
			}
		}
		candidates = append(candidates, ifaceAddrs{name: iface.Name, addrs: parsed})
	}
	return selectTailscaleIPs(candidates), nil
}

type ifaceAddrs struct {
	name  string
	addrs []netip.Addr
}

// selectTailscaleIPs prefers interfaces that clearly belong to Tailscale
// (named "tailscale*" or carrying a Tailscale fd7a:115c:a1e0::/48 IPv6
// address alongside a 100.64.0.0/10 IPv4) over bare CGNAT interfaces such as
// OrbStack or other local VPNs.
func selectTailscaleIPs(ifaces []ifaceAddrs) []netip.Addr {
	var primaryV4, primaryV6, fallbackV4 []netip.Addr
	for _, iface := range ifaces {
		var ifaceV4, ifaceV6 []netip.Addr
		for _, addr := range iface.addrs {
			addr = addr.Unmap()
			switch {
			case tailscaleV4.Contains(addr):
				ifaceV4 = append(ifaceV4, addr)
			case tailscaleV6.Contains(addr):
				ifaceV6 = append(ifaceV6, addr)
			}
		}
		isLikelyTailscale := len(ifaceV6) > 0 || strings.HasPrefix(strings.ToLower(iface.name), "tailscale")
		if isLikelyTailscale {
			primaryV4 = append(primaryV4, ifaceV4...)
			primaryV6 = append(primaryV6, ifaceV6...)
		} else {
			fallbackV4 = append(fallbackV4, ifaceV4...)
		}
	}
	out := append(primaryV4, primaryV6...)
	if len(out) > 0 {
		return out
	}
	return fallbackV4
}

func tailscaleCLIIPs() []netip.Addr {
	bin := findTailscaleBinary()
	if bin == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "ip").Output()
	if err != nil {
		return nil
	}
	var v4, v6 []netip.Addr
	for _, line := range strings.Fields(string(out)) {
		addr, err := netip.ParseAddr(strings.TrimSpace(line))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !IsTailscaleIP(addr) {
			continue
		}
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	return append(v4, v6...)
}

func findTailscaleBinary() string {
	if p, err := exec.LookPath("tailscale"); err == nil {
		return p
	}
	switch runtime.GOOS {
	case "darwin":
		const appBin = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
		if info, err := os.Stat(appBin); err == nil && !info.IsDir() {
			return appBin
		}
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			root := os.Getenv(env)
			if root == "" {
				continue
			}
			p := filepath.Join(root, "Tailscale", "tailscale.exe")
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return p
			}
		}
	}
	return ""
}

// TailscaleSelfInfo holds best-effort Tailscale identity metadata for the
// local node, obtained from `tailscale status --json --peers=false`.
type TailscaleSelfInfo struct {
	ShortName       string
	DNSName         string
	MagicDNSSuffix  string
	MagicDNSEnabled bool
	IPs             []netip.Addr
}

// TailscalePeerInfo holds Tailscale peer identity and IP metadata parsed from
// `tailscale status --json`.
type TailscalePeerInfo struct {
	ShortName string
	HostName  string
	DNSName   string
	IPs       []netip.Addr
}

// TailscaleNetworkStatus combines local node metadata and known Tailnet peers
// returned by `tailscale status --json`.
type TailscaleNetworkStatus struct {
	Self  *TailscaleSelfInfo
	Peers []TailscalePeerInfo
}

// TailscaleSelf queries the local Tailscale CLI for this node's Tailnet
// MagicDNS name and IPs. It returns nil if Tailscale is unavailable.
func TailscaleSelf() *TailscaleSelfInfo {
	bin := findTailscaleBinary()
	if bin == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "status", "--json", "--peers=false").Output()
	if err != nil {
		return nil
	}
	return parseTailscaleStatusJSON(out)
}

// GetTailscaleNetworkStatus queries the local Tailscale CLI for both the local
// node and all Tailnet peers. It returns nil if Tailscale is unavailable.
func GetTailscaleNetworkStatus(ctx context.Context) *TailscaleNetworkStatus {
	bin := findTailscaleBinary()
	if bin == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, bin, "status", "--json").Output()
	if err != nil {
		return nil
	}
	return parseTailscaleNetworkStatusJSON(out)
}

func parseTailscaleStatusJSON(data []byte) *TailscaleSelfInfo {
	st := parseTailscaleNetworkStatusJSON(data)
	if st == nil {
		return nil
	}
	return st.Self
}

func parseTailscaleNetworkStatusJSON(data []byte) *TailscaleNetworkStatus {
	type tsNode struct {
		DNSName      string   `json:"DNSName"`
		HostName     string   `json:"HostName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	}
	var payload struct {
		MagicDNSSuffix string `json:"MagicDNSSuffix"`
		CurrentTailnet *struct {
			MagicDNSSuffix  string `json:"MagicDNSSuffix"`
			MagicDNSEnabled *bool  `json:"MagicDNSEnabled"`
		} `json:"CurrentTailnet"`
		Self         *tsNode           `json:"Self"`
		Peer         map[string]tsNode `json:"Peer"`
		TailscaleIPs []string          `json:"TailscaleIPs"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil
	}
	suffix := strings.Trim(strings.TrimSpace(payload.MagicDNSSuffix), ".")
	if suffix == "" && payload.CurrentTailnet != nil {
		suffix = strings.Trim(strings.TrimSpace(payload.CurrentTailnet.MagicDNSSuffix), ".")
	}

	extractShort := func(dnsName string) string {
		if dnsName == "" {
			return ""
		}
		if suffix != "" && len(dnsName) > len(suffix)+1 &&
			strings.EqualFold(dnsName[len(dnsName)-len(suffix)-1:], "."+suffix) {
			return dnsName[:len(dnsName)-len(suffix)-1]
		}
		if i := strings.IndexByte(dnsName, '.'); i > 0 {
			return dnsName[:i]
		}
		return dnsName
	}

	parseTSIPs := func(raw []string) []netip.Addr {
		var v4, v6 []netip.Addr
		for _, s := range raw {
			addr, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !IsTailscaleIP(addr) {
				continue
			}
			if addr.Is4() {
				v4 = append(v4, addr)
			} else {
				v6 = append(v6, addr)
			}
		}
		return append(v4, v6...)
	}

	var selfInfo *TailscaleSelfInfo
	var dnsName string
	rawIPs := payload.TailscaleIPs
	if payload.Self != nil {
		dnsName = strings.TrimSuffix(strings.TrimSpace(payload.Self.DNSName), ".")
		if len(payload.Self.TailscaleIPs) > 0 {
			rawIPs = payload.Self.TailscaleIPs
		}
	}
	shortName := extractShort(dnsName)
	ips := parseTSIPs(rawIPs)
	if shortName != "" || dnsName != "" || len(ips) > 0 {
		magicDNS := dnsName != ""
		if payload.CurrentTailnet != nil && payload.CurrentTailnet.MagicDNSEnabled != nil {
			magicDNS = *payload.CurrentTailnet.MagicDNSEnabled
		}
		selfInfo = &TailscaleSelfInfo{
			ShortName:       shortName,
			DNSName:         dnsName,
			MagicDNSSuffix:  suffix,
			MagicDNSEnabled: magicDNS,
			IPs:             ips,
		}
	}

	peers := make([]TailscalePeerInfo, 0, len(payload.Peer))
	for _, p := range payload.Peer {
		pDNS := strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
		pHost := strings.TrimSpace(p.HostName)
		pIPs := parseTSIPs(p.TailscaleIPs)
		if len(pIPs) == 0 && pDNS == "" && pHost == "" {
			continue
		}
		peers = append(peers, TailscalePeerInfo{
			ShortName: extractShort(pDNS),
			HostName:  pHost,
			DNSName:   pDNS,
			IPs:       pIPs,
		})
	}

	if selfInfo == nil && len(peers) == 0 {
		return nil
	}
	return &TailscaleNetworkStatus{
		Self:  selfInfo,
		Peers: peers,
	}
}

func (info *TailscaleSelfInfo) hasIP(target netip.Addr) bool {
	if info == nil {
		return false
	}
	target = target.Unmap()
	for _, ip := range info.IPs {
		if ip.Unmap() == target {
			return true
		}
	}
	return false
}

// AgentAddressInfo describes the display hostname and reachable --via targets
// for an auth agent bound to a specific listener address.
type AgentAddressInfo struct {
	DisplayHost string
	Via         []string
	IsTailscale bool
}

// ResolveAgentAddress picks the agent's display hostname and only the --via
// target(s) that actually route to the bound listenAddr.
func ResolveAgentAddress(listenAddr string, tsSelf *TailscaleSelfInfo, localHostname string) AgentAddressInfo {
	localHostname = strings.TrimSpace(localHostname)
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return AgentAddressInfo{
			DisplayHost: localHostname,
			Via:         []string{listenAddr},
		}
	}
	formatVia := func(h string) string {
		if port == "" || port == strconv.Itoa(DefaultPort) {
			return h
		}
		return net.JoinHostPort(h, port)
	}

	addr, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		// Explicit hostname passed (e.g. "auth agent pair --address marco-macbook-pro").
		display := host
		if display == "" {
			display = localHostname
		}
		isTS := tsSelf != nil && ((tsSelf.ShortName != "" && strings.EqualFold(host, tsSelf.ShortName)) ||
			(tsSelf.DNSName != "" && strings.EqualFold(strings.TrimSuffix(host, "."), tsSelf.DNSName)))
		return AgentAddressInfo{
			DisplayHost: display,
			Via:         []string{formatVia(host)},
			IsTailscale: isTS,
		}
	}
	addr = addr.Unmap()

	// Wildcard bind (0.0.0.0 / ::) accepts connections on all interfaces.
	if addr.IsUnspecified() {
		var via []string
		addVia := func(v string) {
			for _, existing := range via {
				if strings.EqualFold(existing, v) {
					return
				}
			}
			via = append(via, v)
		}
		display := localHostname
		if tsSelf != nil {
			if tsSelf.ShortName != "" {
				display = tsSelf.ShortName
			}
			if tsSelf.ShortName != "" && tsSelf.MagicDNSEnabled {
				addVia(formatVia(tsSelf.ShortName))
			} else if len(tsSelf.IPs) > 0 {
				addVia(formatVia(tsSelf.IPs[0].String()))
			}
		}
		if localHostname != "" {
			addVia(formatVia(localHostname))
		}
		if len(via) == 0 {
			via = []string{listenAddr}
		}
		return AgentAddressInfo{
			DisplayHost: display,
			Via:         via,
		}
	}

	// Tailscale IP bind: only Tailnet routes can reach this listener.
	if IsTailscaleIP(addr) {
		matchesSelf := tsSelf != nil && (len(tsSelf.IPs) == 0 || tsSelf.hasIP(addr))
		isTS := matchesSelf || tsSelf == nil
		display := localHostname
		viaHost := addr.String()
		if matchesSelf && tsSelf.ShortName != "" {
			display = tsSelf.ShortName
			if tsSelf.MagicDNSEnabled {
				viaHost = tsSelf.ShortName
			}
		}
		if display == "" {
			display = addr.String()
		}
		return AgentAddressInfo{
			DisplayHost: display,
			Via:         []string{formatVia(viaHost)},
			IsTailscale: isTS,
		}
	}

	// Specific non-Tailscale IP (LAN IP or loopback): only that IP routes here.
	display := localHostname
	if display == "" {
		display = addr.String()
	}
	return AgentAddressInfo{
		DisplayHost: display,
		Via:         []string{formatVia(addr.String())},
	}
}

// DefaultListenAddr returns "<tailscale-ip>:41920" for the first local
// Tailscale address found.
func DefaultListenAddr() (string, error) {
	ips, err := FindTailscaleIPs()
	if err != nil {
		return "", fmt.Errorf("inspect network interfaces: %w", err)
	}
	if len(ips) == 0 {
		return "", errors.New("no Tailscale IP found on this machine; connect to Tailscale or pass --listen <ip:port> explicitly")
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(DefaultPort)), nil
}

// ValidateListenAddr ensures the auth agent binds only to a Tailscale IP or
// loopback address unless allowNonTailscale is explicitly set.
func ValidateListenAddr(listenAddr string, allowNonTailscale bool) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: %w", listenAddr, err)
	}
	if allowNonTailscale {
		return nil
	}
	if host == "" {
		return fmt.Errorf("refusing to listen on all interfaces (%q); bind to a Tailscale IP or pass --allow-non-tailscale", listenAddr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("listen host %q must be a Tailscale or loopback IP (or pass --allow-non-tailscale)", host)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || IsTailscaleIP(addr) {
		return nil
	}
	return fmt.Errorf("refusing to listen on non-Tailscale address %s; bind to a Tailscale IP or pass --allow-non-tailscale", addr)
}

// WhoIsInfo holds best-effort Tailscale peer metadata from tailscaled's LocalAPI.
type WhoIsInfo struct {
	NodeName    string   `json:"node_name,omitempty"`
	LoginName   string   `json:"login_name,omitempty"`
	DisplayName string   `json:"display_name,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// TailscaleWhoIs queries a local tailscaled Unix socket for the Tailscale
// identity behind remoteAddr ("ip:port"). It returns (nil, nil) if no local
// tailscaled socket is accessible or the peer is not a Tailscale peer.
func TailscaleWhoIs(ctx context.Context, remoteAddr string) (*WhoIsInfo, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil, nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !IsTailscaleIP(addr) {
		return nil, nil
	}
	sock := findTailscaledSocket()
	if sock == "" {
		return nil, nil
	}
	return queryTailscaledWhoIs(ctx, sock, remoteAddr)
}

func findTailscaledSocket() string {
	candidates := []string{
		os.Getenv("TAILSCALE_SOCKET"),
		"/var/run/tailscale/tailscaled.sock",
		"/run/tailscale/tailscaled.sock",
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if info, err := os.Stat(p); err == nil && info.Mode()&os.ModeSocket != 0 {
			return p
		}
	}
	return ""
}

func queryTailscaledWhoIs(ctx context.Context, socketPath, remoteAddr string) (*WhoIsInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
	u := "http://local-tailscaled.sock/localapi/v0/whois?addr=" + url.QueryEscape(remoteAddr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	var payload struct {
		Node struct {
			Name         string   `json:"Name"`
			ComputedName string   `json:"ComputedName"`
			Tags         []string `json:"Tags"`
		} `json:"Node"`
		UserProfile struct {
			LoginName   string `json:"LoginName"`
			DisplayName string `json:"DisplayName"`
		} `json:"UserProfile"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	node := strings.TrimSuffix(payload.Node.ComputedName, ".")
	if node == "" {
		node = strings.TrimSuffix(payload.Node.Name, ".")
	}
	return &WhoIsInfo{
		NodeName:    node,
		LoginName:   payload.UserProfile.LoginName,
		DisplayName: payload.UserProfile.DisplayName,
		Tags:        payload.Node.Tags,
	}, nil
}
