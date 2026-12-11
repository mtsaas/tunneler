package httpsroute

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/localdns"
)

const (
	defaultConfigPollInterval = 250 * time.Millisecond
	defaultPIDPruneInterval   = 1 * time.Second
	defaultProbeInterval      = 5 * time.Second
	defaultTailscaleRefresh   = 30 * time.Second
	defaultBindRetryInterval  = 5 * time.Second
	upstreamProbeTimeout      = 200 * time.Millisecond
)

// Manager runs the built-in HTTPS reverse proxy inside "tunneler serve".
// It watches routes.json and dns.json, prunes routes whose --pid process has
// exited, maintains the local .tunneler-constrained ECDSA CA, binds Tailscale
// port 443 (falling back to 15443 when unprivileged), and writes routes-state.json.
type Manager struct {
	ConfigStore  *ConfigStore
	DNSStore     *localdns.ConfigStore
	AuthStore    *authpeer.Store
	TLSDir       string
	StatePath    string
	SelfHostname string
	Log          *slog.Logger

	// Overridable hooks for unit tests.
	TailscaleStatus func(ctx context.Context) *authpeer.TailscaleNetworkStatus
	DiscoverIPs     func() []netip.Addr
	InspectFwd      func(ctx context.Context) (active, installed bool, detail string)
	ProcessAliveFn  func(pid int) bool
	ProbeUpstreamFn func(ctx context.Context, target string) bool

	ConfigPollInterval time.Duration
	PIDPruneInterval   time.Duration
	ProbeInterval      time.Duration
	BindRetryInterval  time.Duration

	mu          sync.Mutex
	proxy       *Proxy
	ca          *LocalCA
	httpSrv     *http.Server
	listeners   map[string]net.Listener
	listenKey   string
	publicPort  int
	fwdActive   bool
	domain      string
	peerLabel   string
	lastState   RuntimeState
	lastErr     string
	lastCfg     Config
	reconcileCh chan struct{}
	readyOnce   sync.Once
	readyCh     chan struct{}
}

// Ready returns a channel closed after the first reconciliation pass completes.
func (m *Manager) Ready() <-chan struct{} {
	m.ensureChannels()
	return m.readyCh
}

func (m *Manager) ensureChannels() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readyCh == nil {
		m.readyCh = make(chan struct{})
	}
	if m.reconcileCh == nil {
		m.reconcileCh = make(chan struct{}, 1)
	}
	if m.proxy == nil {
		m.proxy = NewProxy(m.Log)
	}
	if m.listeners == nil {
		m.listeners = make(map[string]net.Listener)
	}
}

// TriggerReconcile wakes the manager loop immediately (used by PeerServer after
// remote add/remove mutations).
func (m *Manager) TriggerReconcile() {
	m.ensureChannels()
	select {
	case m.reconcileCh <- struct{}{}:
	default:
	}
}

// Snapshot returns the most recent RuntimeState.
func (m *Manager) Snapshot() RuntimeState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.lastState
	if len(st.ListenAddrs) > 0 {
		st.ListenAddrs = append([]string(nil), st.ListenAddrs...)
	}
	if len(st.Routes) > 0 {
		st.Routes = append([]ActiveRoute(nil), st.Routes...)
	}
	return st
}

// CA returns the currently loaded LocalCA, or nil if not yet initialized.
func (m *Manager) CA() *LocalCA {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ca
}

// Run executes the HTTPS reverse proxy manager until ctx is canceled.
func (m *Manager) Run(ctx context.Context) error {
	m.ensureChannels()
	if m.Log == nil {
		m.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if m.TailscaleStatus == nil {
		m.TailscaleStatus = authpeer.GetTailscaleNetworkStatus
	}
	if m.DiscoverIPs == nil {
		m.DiscoverIPs = LocalTailscaleIPs
	}
	if m.InspectFwd == nil {
		m.InspectFwd = InspectForwarderActive
	}
	if m.ProcessAliveFn == nil {
		m.ProcessAliveFn = ProcessAlive
	}
	if m.ProbeUpstreamFn == nil {
		m.ProbeUpstreamFn = probeTCPUpstream
	}
	if m.ConfigPollInterval <= 0 {
		m.ConfigPollInterval = defaultConfigPollInterval
	}
	if m.PIDPruneInterval <= 0 {
		m.PIDPruneInterval = defaultPIDPruneInterval
	}
	if m.ProbeInterval <= 0 {
		m.ProbeInterval = defaultProbeInterval
	}
	if m.BindRetryInterval <= 0 {
		m.BindRetryInterval = defaultBindRetryInterval
	}

	tsNet := m.TailscaleStatus(ctx)
	var lastCfgMod, lastDNSMod, lastAuthMod time.Time
	var lastCfgRev int64 = -1

	m.reconcile(ctx, tsNet, true)
	m.readyOnce.Do(func() { close(m.readyCh) })

	pollTicker := time.NewTicker(m.ConfigPollInterval)
	defer pollTicker.Stop()
	pidTicker := time.NewTicker(m.PIDPruneInterval)
	defer pidTicker.Stop()
	probeTicker := time.NewTicker(m.ProbeInterval)
	defer probeTicker.Stop()
	tsTicker := time.NewTicker(defaultTailscaleRefresh)
	defer tsTicker.Stop()
	retryTicker := time.NewTicker(m.BindRetryInterval)
	defer retryTicker.Stop()

	defer m.shutdown()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-m.reconcileCh:
			m.reconcile(ctx, tsNet, true)
		case <-pollTicker.C:
			cfgMod := modTimeOf(m.configPath())
			dnsMod := modTimeOf(m.dnsPath())
			authMod := modTimeOf(m.authPath())
			changed := !cfgMod.Equal(lastCfgMod) || !dnsMod.Equal(lastDNSMod) || !authMod.Equal(lastAuthMod)
			if !changed {
				if cfg, err := m.ConfigStore.Load(ctx); err == nil && cfg.Revision != lastCfgRev {
					changed = true
				}
			}
			if changed {
				lastCfgMod, lastDNSMod, lastAuthMod = cfgMod, dnsMod, authMod
				m.reconcile(ctx, tsNet, true)
				m.mu.Lock()
				lastCfgRev = m.lastCfg.Revision
				m.mu.Unlock()
			}
		case <-pidTicker.C:
			if m.ConfigStore != nil {
				if _, pruned, err := m.ConfigStore.PruneDeadPIDs(ctx, m.ProcessAliveFn); err == nil && len(pruned) > 0 {
					for _, r := range pruned {
						m.Log.Info("Auto-removed HTTPS route after owning process exited", "route", r.Name, "pid", r.PID, "target", r.Target)
					}
					m.reconcile(ctx, tsNet, true)
				}
			}
		case <-probeTicker.C:
			m.reconcile(ctx, tsNet, true)
		case <-tsTicker.C:
			tsNet = m.TailscaleStatus(ctx)
			m.reconcile(ctx, tsNet, false)
		case <-retryTicker.C:
			m.mu.Lock()
			needRetry := len(m.listeners) == 0 || m.lastErr != ""
			m.mu.Unlock()
			if needRetry {
				m.reconcile(ctx, tsNet, false)
			}
		}
	}
}

func (m *Manager) configPath() string {
	if m.ConfigStore == nil {
		return ""
	}
	return m.ConfigStore.Path()
}

func (m *Manager) dnsPath() string {
	if m.DNSStore == nil {
		return ""
	}
	return m.DNSStore.Path()
}

func (m *Manager) authPath() string {
	if m.AuthStore == nil {
		return ""
	}
	return m.AuthStore.Path()
}

func (m *Manager) reconcile(ctx context.Context, tsNet *authpeer.TailscaleNetworkStatus, probeUpstreams bool) {
	// Prune dead PIDs before publishing state.
	if m.ConfigStore != nil {
		if _, pruned, err := m.ConfigStore.PruneDeadPIDs(ctx, m.ProcessAliveFn); err == nil && len(pruned) > 0 {
			for _, r := range pruned {
				m.Log.Info("Auto-removed HTTPS route after owning process exited", "route", r.Name, "pid", r.PID, "target", r.Target)
			}
		}
	}

	var cfg Config
	if m.ConfigStore != nil {
		loaded, err := m.ConfigStore.Load(ctx)
		if err != nil {
			m.Log.Warn("Failed to load routes config", "error", err)
			m.recordError(err.Error())
			return
		}
		cfg = loaded
	}

	domain := localdns.DefaultDomain
	if m.DNSStore != nil {
		if dcfg, err := m.DNSStore.Load(ctx); err == nil {
			domain = dcfg.EffectiveDomain()
		}
	}

	peerLabel := resolveSelfLabel(tsNet, m.SelfHostname)

	// Ensure domain-constrained ECDSA CA is ready (and regenerated if domain changed).
	ca, err := m.ensureCA(peerLabel, domain)
	if err != nil {
		m.Log.Warn("Failed to initialize local HTTPS CA", "error", err)
		m.recordError(err.Error())
		return
	}

	// Collect allowed peer IPs for optional --peers-only enforcement.
	allowedIPs := m.collectAllowedIPs(ctx, tsNet)
	m.proxy.UpdateRoutes(cfg.Routes, peerLabel, domain, cfg.PeersOnly, allowedIPs)

	// Reconcile TLS listeners.
	fwdActive, _, _ := m.InspectFwd(ctx)
	listenAddrs, publicPort, bindErr := m.ensureListeners(cfg, ca, tsNet, fwdActive)

	activeRoutes := make([]ActiveRoute, 0, len(cfg.Routes))
	for _, r := range cfg.Routes {
		status := "up"
		if probeUpstreams && !m.ProbeUpstreamFn(ctx, r.Target) {
			status = "down"
		}
		activeRoutes = append(activeRoutes, ActiveRoute{
			Name:             r.Name,
			Host:             r.FullHost(peerLabel, domain),
			URL:              r.PublicURL(peerLabel, domain, publicPort),
			Target:           r.Target,
			PID:              r.PID,
			PreserveHost:     r.ShouldPreserveHost(),
			InsecureUpstream: r.InsecureUpstream,
			Status:           status,
		})
	}

	errStr := ""
	if bindErr != nil {
		errStr = bindErr.Error()
	}

	state := RuntimeState{
		DaemonPID:       os.Getpid(),
		Running:         len(listenAddrs) > 0,
		ListenAddrs:     listenAddrs,
		PublicPort:      publicPort,
		ForwarderActive: fwdActive,
		Domain:          domain,
		PeerLabel:       peerLabel,
		CAFingerprint:   ca.Fingerprint(),
		CABundlePath:    ca.BundlePath(),
		Revision:        cfg.Revision,
		Routes:          activeRoutes,
		Error:           errStr,
		UpdatedAt:       time.Now().UTC(),
	}

	m.mu.Lock()
	m.lastState = state
	m.lastErr = errStr
	m.lastCfg = cfg
	m.domain = domain
	m.peerLabel = peerLabel
	m.publicPort = publicPort
	m.fwdActive = fwdActive
	m.mu.Unlock()

	if m.StatePath != "" {
		if err := WriteRuntimeState(m.StatePath, state); err != nil {
			m.Log.Warn("Failed to persist HTTPS routes runtime state", "error", err)
		}
	}
}

func (m *Manager) ensureCA(peerLabel, domain string) (*LocalCA, error) {
	m.mu.Lock()
	existing := m.ca
	m.mu.Unlock()
	if existing != nil && existing.Domain() == domain {
		return existing, nil
	}
	ca, err := EnsureLocalCA(m.TLSDir, peerLabel, domain)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.ca = ca
	m.mu.Unlock()
	return ca, nil
}

func (m *Manager) ensureListeners(cfg Config, ca *LocalCA, tsNet *authpeer.TailscaleNetworkStatus, fwdActive bool) ([]string, int, error) {
	desiredTargets, wantPort, key := m.desiredListenPlan(cfg, tsNet, fwdActive)

	m.mu.Lock()
	if key == m.listenKey && len(m.listeners) > 0 {
		addrs := make([]string, 0, len(m.listeners))
		for _, ln := range m.listeners {
			addrs = append(addrs, ln.Addr().String())
		}
		slices.Sort(addrs)
		port := m.publicPort
		m.mu.Unlock()
		return addrs, port, nil
	}
	// Close old listeners before rebinding.
	old := m.listeners
	m.listeners = make(map[string]net.Listener)
	m.listenKey = ""
	m.mu.Unlock()

	for _, ln := range old {
		_ = ln.Close()
	}

	tlsCfg := TLSConfig(ca)
	srv := &http.Server{
		Handler:           m.proxy,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
	}

	bound := make(map[string]net.Listener)
	var bindErrs []string

	tryBind := func(addrs []string) bool {
		okAny := false
		for _, addr := range addrs {
			ln, err := tls.Listen("tcp", addr, tlsCfg)
			if err != nil {
				bindErrs = append(bindErrs, fmt.Sprintf("%s: %v", addr, err))
				continue
			}
			bound[addr] = ln
			okAny = true
			go func(l net.Listener) {
				if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					m.Log.Debug("HTTPS listener stopped", "addr", l.Addr().String(), "error", err)
				}
			}(ln)
		}
		return okAny
	}

	publicPort := wantPort
	if cfg.Listen != "" {
		// Explicit override: bind only that address.
		if tryBind(desiredTargets) {
			for _, ln := range bound {
				if _, pStr, err := net.SplitHostPort(ln.Addr().String()); err == nil {
					if p, pErr := strconv.Atoi(pStr); pErr == nil {
						publicPort = p
					}
				}
			}
		}
	} else {
		// Automatic mode:
		// 1. If macOS forwarder is active, bind 127.0.0.1:15443 and advertise port 443.
		// 2. Otherwise try direct Tailscale :443 first (succeeds on Windows, Linux w/ sysctl, or root).
		// 3. Fall back gracefully to 127.0.0.1:15443 + <tailscale-ip>:15443 so routes still work.
		if fwdActive {
			if tryBind([]string{DefaultFallbackListenAddr}) {
				publicPort = DefaultHTTPSPort
			}
		} else {
			tsIPs := m.resolveBindTailscaleIPs(tsNet)
			if len(tsIPs) > 0 {
				port443Addrs := make([]string, 0, len(tsIPs))
				for _, ip := range tsIPs {
					port443Addrs = append(port443Addrs, net.JoinHostPort(ip.String(), strconv.Itoa(DefaultHTTPSPort)))
				}
				if tryBind(port443Addrs) {
					publicPort = DefaultHTTPSPort
				} else {
					// Fallback to unprivileged port 15443 on loopback + Tailscale IPs.
					bindErrs = nil
					fallbackAddrs := []string{DefaultFallbackListenAddr}
					for _, ip := range tsIPs {
						fallbackAddrs = append(fallbackAddrs, net.JoinHostPort(ip.String(), strconv.Itoa(DefaultFallbackPort)))
					}
					if tryBind(fallbackAddrs) {
						publicPort = DefaultFallbackPort
					}
				}
			} else {
				// No Tailscale IP detected yet; bind loopback fallback so local testing works.
				if tryBind([]string{DefaultFallbackListenAddr}) {
					publicPort = DefaultFallbackPort
				}
			}
		}
	}

	addrs := make([]string, 0, len(bound))
	for _, ln := range bound {
		addrs = append(addrs, ln.Addr().String())
	}
	slices.Sort(addrs)

	m.mu.Lock()
	m.httpSrv = srv
	m.listeners = bound
	if len(bound) > 0 {
		m.listenKey = key
		m.publicPort = publicPort
	}
	m.mu.Unlock()

	if len(bound) == 0 {
		errMsg := "failed to bind HTTPS proxy"
		if len(bindErrs) > 0 {
			errMsg = strings.Join(bindErrs, "; ")
		}
		return nil, 0, errors.New(errMsg)
	}
	m.Log.Info("HTTPS route proxy listening", "addrs", strings.Join(addrs, ", "), "public_port", publicPort)
	return addrs, publicPort, nil
}

func (m *Manager) desiredListenPlan(cfg Config, tsNet *authpeer.TailscaleNetworkStatus, fwdActive bool) (addrs []string, publicPort int, key string) {
	if strings.TrimSpace(cfg.Listen) != "" {
		addr := strings.TrimSpace(cfg.Listen)
		port := DefaultHTTPSPort
		if _, pStr, err := net.SplitHostPort(addr); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				port = p
			}
		}
		return []string{addr}, port, "explicit:" + addr
	}
	if fwdActive {
		return []string{DefaultFallbackListenAddr}, DefaultHTTPSPort, "fwd:" + DefaultFallbackListenAddr
	}
	ips := m.resolveBindTailscaleIPs(tsNet)
	parts := make([]string, 0, len(ips))
	for _, ip := range ips {
		parts = append(parts, ip.String())
	}
	return nil, DefaultHTTPSPort, "auto:" + strings.Join(parts, ",")
}

func (m *Manager) resolveBindTailscaleIPs(tsNet *authpeer.TailscaleNetworkStatus) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	add := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if tsNet != nil && tsNet.Self != nil {
		for _, ip := range tsNet.Self.IPs {
			add(ip)
		}
	}
	if len(out) == 0 && m.DiscoverIPs != nil {
		for _, ip := range m.DiscoverIPs() {
			add(ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	return out
}

func (m *Manager) collectAllowedIPs(ctx context.Context, tsNet *authpeer.TailscaleNetworkStatus) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	addAddr := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; !dup {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	addStr := func(raw string) {
		s := strings.TrimSpace(raw)
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			addAddr(ip)
		}
	}
	if tsNet != nil && tsNet.Self != nil {
		for _, ip := range tsNet.Self.IPs {
			addAddr(ip)
		}
	}
	if m.AuthStore != nil {
		if peers, err := m.AuthStore.ListPeers(ctx); err == nil {
			for _, p := range peers {
				addStr(p.Address)
			}
		}
	}
	return out
}

func (m *Manager) recordError(msg string) {
	m.mu.Lock()
	m.lastErr = msg
	m.lastState.Running = false
	m.lastState.Error = msg
	m.lastState.UpdatedAt = time.Now().UTC()
	st := m.lastState
	m.mu.Unlock()
	if m.StatePath != "" {
		_ = WriteRuntimeState(m.StatePath, st)
	}
}

func (m *Manager) shutdown() {
	m.mu.Lock()
	srv := m.httpSrv
	lns := m.listeners
	m.listeners = make(map[string]net.Listener)
	st := m.lastState
	st.Running = false
	st.UpdatedAt = time.Now().UTC()
	m.lastState = st
	m.mu.Unlock()

	if srv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	if m.StatePath != "" {
		_ = WriteRuntimeState(m.StatePath, st)
	}
}

func resolveSelfLabel(tsNet *authpeer.TailscaleNetworkStatus, fallbackHost string) string {
	if tsNet != nil && tsNet.Self != nil {
		if l := localdns.NormalizePeerLabel(tsNet.Self.DNSName); l != "" {
			return l
		}
		if l := localdns.NormalizePeerLabel(tsNet.Self.ShortName); l != "" {
			return l
		}
	}
	if l := localdns.NormalizePeerLabel(fallbackHost); l != "" {
		return l
	}
	if h, err := os.Hostname(); err == nil {
		if l := localdns.NormalizePeerLabel(h); l != "" {
			return l
		}
	}
	return "local"
}

func probeTCPUpstream(ctx context.Context, target string) bool {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return false
	}
	hostPort := u.Host
	if u.Port() == "" {
		if strings.EqualFold(u.Scheme, "https") {
			hostPort = net.JoinHostPort(u.Hostname(), "443")
		} else {
			hostPort = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	d := net.Dialer{Timeout: upstreamProbeTimeout}
	conn, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func modTimeOf(path string) time.Time {
	if path == "" {
		return time.Time{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}
