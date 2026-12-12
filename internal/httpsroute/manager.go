package httpsroute

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	defaultPeerSyncInterval   = 3 * time.Second
	defaultTailscaleRefresh   = 30 * time.Second
	defaultBindRetryInterval  = 5 * time.Second
	upstreamProbeTimeout      = 200 * time.Millisecond
	peerRouteSyncTimeout      = 2 * time.Second
)

// Manager runs the built-in HTTPS reverse proxy inside "tunneler serve".
// It watches routes.json and dns.json, prunes routes whose --pid process has
// exited, maintains the local .tunneler-constrained ECDSA CA, binds Tailscale
// port 443 (falling back to 15443 when unprivileged), performs zero-MITM TLS
// SNI passthrough to paired peers' port 15443 (avoiding port-443 conflicts
// with tailscale serve), and writes routes-state.json.
type Manager struct {
	ConfigStore         *ConfigStore
	DNSStore            *localdns.ConfigStore
	AuthStore           *authpeer.Store
	TLSDir              string
	StatePath           string
	PeerSyncTriggerPath string
	SelfHostname        string
	Log                 *slog.Logger

	// OnLoopbackRoutesChanged is called whenever the set of active HTTPS route
	// hostnames (local + paired peers) that should resolve to 127.0.0.1 changes.
	OnLoopbackRoutesChanged func(hosts map[string]struct{})

	// OnLoopbackZonesChanged is called whenever the set of zone roots (self +
	// paired peers, e.g. "clarks-mac-studio.tunneler") whose strict subdomains
	// should resolve to 127.0.0.1 for local HTTPS SNI passthrough changes.
	OnLoopbackZonesChanged func(zones map[string]struct{})

	// Overridable hooks for unit tests.
	TailscaleStatus    func(ctx context.Context) *authpeer.TailscaleNetworkStatus
	DiscoverIPs        func() []netip.Addr
	InspectFwd         func(ctx context.Context) (active, installed bool, detail string)
	ProbeLoopback443Fn func(ctx context.Context) bool
	ProcessAliveFn     func(pid int) bool
	ProbeUpstreamFn    func(ctx context.Context, target string) bool
	ListPeerRoutesFn   func(ctx context.Context, peer authpeer.PeerConfig) (*PeerRoutesResponse, error)

	ConfigPollInterval time.Duration
	PIDPruneInterval   time.Duration
	ProbeInterval      time.Duration
	PeerSyncInterval   time.Duration
	BindRetryInterval  time.Duration

	mu                sync.Mutex
	proxy             *Proxy
	ca                *LocalCA
	httpSrv           *http.Server
	listeners         map[string]net.Listener
	sniMuxes          []*SNIMuxListener
	remoteTargets     map[string]string
	remoteZones       map[string]string
	peerRoutes        map[string]map[string]string
	peerZones         map[string]map[string]string
	peerFails         map[string]int
	lastLoopbackHosts map[string]struct{}
	lastLoopbackZones map[string]struct{}
	listenKey         string
	publicPort        int
	proxyPort         int
	fwdActive         bool
	hasLocal443       bool
	partialBind       bool
	warnedStaleFwd    bool
	domain            string
	peerLabel         string
	lastState         RuntimeState
	lastErr           string
	lastCfg           Config
	reconcileCh       chan struct{}
	readyOnce         sync.Once
	readyCh           chan struct{}
}

// Ready returns a channel closed after the first reconciliation pass completes.
func (m *Manager) Ready() <-chan struct{} {
	m.ensureChannels()
	return m.readyCh
}

func (m *Manager) ensureChannels() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Log == nil {
		m.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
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
	if m.ListPeerRoutesFn == nil {
		m.ListPeerRoutesFn = ListPeerRoutes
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
	if m.PeerSyncInterval <= 0 {
		m.PeerSyncInterval = defaultPeerSyncInterval
	}
	if m.BindRetryInterval <= 0 {
		m.BindRetryInterval = defaultBindRetryInterval
	}

	tsNet := m.TailscaleStatus(ctx)
	var lastCfgMod, lastDNSMod, lastAuthMod, lastSyncTrigMod time.Time
	var lastCfgRev int64 = -1

	m.reconcile(ctx, tsNet, true)
	m.syncPeerRoutes(ctx, tsNet)
	m.readyOnce.Do(func() { close(m.readyCh) })

	pollTicker := time.NewTicker(m.ConfigPollInterval)
	defer pollTicker.Stop()
	pidTicker := time.NewTicker(m.PIDPruneInterval)
	defer pidTicker.Stop()
	probeTicker := time.NewTicker(m.ProbeInterval)
	defer probeTicker.Stop()
	peerSyncTicker := time.NewTicker(m.PeerSyncInterval)
	defer peerSyncTicker.Stop()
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
			trigMod := modTimeOf(m.PeerSyncTriggerPath)
			changed := !cfgMod.Equal(lastCfgMod) || !dnsMod.Equal(lastDNSMod) || !authMod.Equal(lastAuthMod)
			if !changed && m.ConfigStore != nil {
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
			if !trigMod.Equal(lastSyncTrigMod) {
				lastSyncTrigMod = trigMod
				m.syncPeerRoutes(ctx, tsNet)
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
		case <-peerSyncTicker.C:
			m.syncPeerRoutes(ctx, tsNet)
		case <-tsTicker.C:
			tsNet = m.TailscaleStatus(ctx)
			m.reconcile(ctx, tsNet, false)
			m.syncPeerRoutes(ctx, tsNet)
		case <-retryTicker.C:
			m.mu.Lock()
			needRetry := len(m.listeners) == 0 || m.lastErr != "" || m.partialBind
			canUpgrade443 := strings.TrimSpace(m.lastCfg.Listen) == "" && !m.fwdActive && m.publicPort != DefaultHTTPSPort
			m.mu.Unlock()
			if !needRetry && canUpgrade443 && canBindPort443() {
				needRetry = true
			}
			if needRetry {
				m.mu.Lock()
				m.listenKey = "" // force listener re-evaluation
				m.mu.Unlock()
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
	listenAddrs, publicPort, proxyPort, hasLocal443, bindErr := m.ensureListeners(ctx, cfg, ca, tsNet, fwdActive)
	if fwdActive && len(listenAddrs) > 0 && strings.TrimSpace(cfg.Listen) == "" {
		// Verify 127.0.0.1:15443 is actually bound and 127.0.0.1:443 reaches our CA.
		hasLoopbackTarget := slices.Contains(listenAddrs, DefaultFallbackListenAddr)
		probeOK := false
		if hasLoopbackTarget {
			if m.ProbeLoopback443Fn != nil {
				probeOK = m.ProbeLoopback443Fn(ctx)
			} else {
				probeOK = ProbeLoopback443WithCA(ctx, peerLabel, domain, ca.RootCert())
			}
		}
		if probeOK {
			hasLocal443 = true
			m.mu.Lock()
			m.warnedStaleFwd = false
			m.mu.Unlock()
		} else {
			hasLocal443 = false
			m.mu.Lock()
			warn := !m.warnedStaleFwd
			m.warnedStaleFwd = true
			m.mu.Unlock()
			if warn {
				m.Log.Warn("HTTPS port-443 forwarder is running but 127.0.0.1:443 is not reaching tunneler; skipping loopback DNS overrides (restart forwarder with: sudo launchctl kickstart -k system/com.mtsaas.tunneler.https-forwarder)")
			}
		}
	}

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
	m.proxy.UpdateDisplayRoutes(publicPort, activeRoutes)

	errStr := ""
	if bindErr != nil {
		errStr = bindErr.Error()
	}

	state := RuntimeState{
		DaemonPID:       os.Getpid(),
		Running:         len(listenAddrs) > 0,
		ListenAddrs:     listenAddrs,
		PublicPort:      publicPort,
		ProxyPort:       proxyPort,
		ForwarderActive: fwdActive,
		HasLocal443:     hasLocal443,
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
	m.proxyPort = proxyPort
	m.fwdActive = fwdActive
	m.hasLocal443 = hasLocal443
	m.mu.Unlock()

	m.refreshSNITargetsAndDNS()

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

func (m *Manager) ensureListeners(ctx context.Context, cfg Config, ca *LocalCA, tsNet *authpeer.TailscaleNetworkStatus, fwdActive bool) ([]string, int, int, bool, error) {
	desiredTargets, wantPort, key := m.desiredListenPlan(cfg, tsNet, fwdActive)

	m.mu.Lock()
	if key == m.listenKey && len(m.listeners) > 0 {
		addrs := make([]string, 0, len(m.listeners))
		for _, ln := range m.listeners {
			addrs = append(addrs, ln.Addr().String())
		}
		slices.Sort(addrs)
		port := m.publicPort
		pPort := m.proxyPort
		hasLocal := m.hasLocal443
		m.mu.Unlock()
		return addrs, port, pPort, hasLocal, nil
	}
	// Close old listeners and drain old HTTP server before rebinding.
	old := m.listeners
	oldMuxes := m.sniMuxes
	oldSrv := m.httpSrv
	currentRemotes := copyStringMap(m.remoteTargets)
	currentZones := copyStringMap(m.remoteZones)
	m.listeners = make(map[string]net.Listener)
	m.sniMuxes = nil
	m.httpSrv = nil
	m.listenKey = ""
	m.partialBind = false
	m.mu.Unlock()

	for _, ln := range old {
		_ = ln.Close()
	}
	for _, mux := range oldMuxes {
		_ = mux.Close()
	}
	if oldSrv != nil {
		go func(s *http.Server) {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := s.Shutdown(shutCtx); err != nil {
				_ = s.Close()
			}
			cancel()
		}(oldSrv)
	}

	tlsCfg := TLSConfig(ca)
	srv := &http.Server{
		Handler:           m.proxy,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
	}

	bound := make(map[string]net.Listener)
	var newMuxes []*SNIMuxListener
	var bindErrs []string

	tryBind := func(addrs []string, useSNIMux bool) (boundCount int) {
		for _, addr := range addrs {
			var ln net.Listener
			var err error
			if useSNIMux {
				rawLn, lErr := net.Listen("tcp", addr)
				if lErr != nil {
					bindErrs = append(bindErrs, fmt.Sprintf("%s: %v", addr, lErr))
					continue
				}
				mux := NewSNIMuxListener(ctx, rawLn, currentRemotes, m.Log)
				mux.SetRemoteZones(currentZones)
				newMuxes = append(newMuxes, mux)
				ln = tls.NewListener(mux, tlsCfg)
			} else {
				ln, err = tls.Listen("tcp", addr, tlsCfg)
				if err != nil {
					bindErrs = append(bindErrs, fmt.Sprintf("%s: %v", addr, err))
					continue
				}
			}
			bound[addr] = ln
			boundCount++
			go func(l net.Listener) {
				if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					m.Log.Debug("HTTPS listener stopped", "addr", l.Addr().String(), "error", err)
				}
			}(ln)
		}
		return boundCount
	}

	publicPort := wantPort
	proxyPort := DefaultFallbackPort
	hasLocal443 := false
	partialBind := false
	if cfg.Listen != "" {
		// Explicit override: bind only that address; enable SNI mux on loopback binds.
		isLoopback := isLoopbackListenAddr(cfg.Listen)
		if tryBind(desiredTargets, isLoopback) > 0 {
			hasLocal443 = isLoopback
			for _, ln := range bound {
				if _, pStr, err := net.SplitHostPort(ln.Addr().String()); err == nil {
					if p, pErr := strconv.Atoi(pStr); pErr == nil {
						publicPort = p
						proxyPort = p
					}
				}
			}
		}
	} else {
		// Automatic mode:
		// 1. Always expose unprivileged <tailscale-ip>:15443 so paired peers can
		//    SNI-passthrough directly to this machine without colliding with
		//    tailscale serve on port 443.
		// 2. If macOS forwarder is active, bind 127.0.0.1:15443 (SNI-muxed) and
		//    advertise publicPort 443.
		// 3. Otherwise try direct 127.0.0.1:443 (SNI-muxed) + <tailscale-ip>:443
		//    (succeeds on Windows, Linux w/ sysctl, or root), plus <tailscale-ip>:15443.
		// 4. Fall back gracefully to 127.0.0.1:15443 (SNI-muxed) + <tailscale-ip>:15443.
		tsIPs := m.resolveBindTailscaleIPs(tsNet)
		tsFallbackAddrs := make([]string, 0, len(tsIPs))
		for _, ip := range tsIPs {
			tsFallbackAddrs = append(tsFallbackAddrs, net.JoinHostPort(ip.String(), strconv.Itoa(DefaultFallbackPort)))
		}

		if fwdActive {
			localCount := tryBind([]string{DefaultFallbackListenAddr}, true)
			if localCount > 0 {
				publicPort = DefaultHTTPSPort
				proxyPort = DefaultFallbackPort
				hasLocal443 = true
			} else {
				partialBind = true
			}
			// Also bind Tailscale IPs on unprivileged :15443 for peer-to-peer SNI passthrough.
			if len(tsFallbackAddrs) > 0 {
				if tryBind(tsFallbackAddrs, false) < len(tsFallbackAddrs) {
					partialBind = true
				}
			}
		} else {
			ts443Addrs := make([]string, 0, len(tsIPs))
			for _, ip := range tsIPs {
				ts443Addrs = append(ts443Addrs, net.JoinHostPort(ip.String(), strconv.Itoa(DefaultHTTPSPort)))
			}
			local443OK := tryBind([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(DefaultHTTPSPort))}, true) > 0
			ts443Count := 0
			if len(ts443Addrs) > 0 {
				ts443Count = tryBind(ts443Addrs, false)
			}
			if local443OK || ts443Count > 0 {
				publicPort = DefaultHTTPSPort
				hasLocal443 = local443OK
				if !local443OK || ts443Count < len(ts443Addrs) {
					partialBind = true
				}
				if len(tsFallbackAddrs) > 0 {
					tsFBCount := tryBind(tsFallbackAddrs, false)
					if tsFBCount > 0 {
						proxyPort = DefaultFallbackPort
					} else {
						proxyPort = DefaultHTTPSPort
					}
					if tsFBCount < len(tsFallbackAddrs) {
						partialBind = true
					}
				} else {
					proxyPort = DefaultHTTPSPort
				}
			} else {
				// Fallback to unprivileged port 15443 on loopback (SNI-muxed) + Tailscale IPs.
				bindErrs = nil
				localOK := tryBind([]string{DefaultFallbackListenAddr}, true) > 0
				tsFBCount := 0
				if len(tsFallbackAddrs) > 0 {
					tsFBCount = tryBind(tsFallbackAddrs, false)
				}
				if localOK || tsFBCount > 0 {
					publicPort = DefaultFallbackPort
					proxyPort = DefaultFallbackPort
					if !localOK || tsFBCount < len(tsFallbackAddrs) {
						partialBind = true
					}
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
	m.sniMuxes = newMuxes
	m.partialBind = partialBind
	if len(bound) > 0 {
		m.listenKey = key
		m.publicPort = publicPort
		m.proxyPort = proxyPort
		m.hasLocal443 = hasLocal443
	}
	m.mu.Unlock()

	if len(bound) == 0 {
		errMsg := "failed to bind HTTPS proxy"
		if len(bindErrs) > 0 {
			errMsg = strings.Join(bindErrs, "; ")
		}
		return nil, 0, 0, false, errors.New(errMsg)
	}
	m.Log.Info("HTTPS route proxy listening", "addrs", strings.Join(addrs, ", "), "public_port", publicPort, "proxy_port", proxyPort)
	return addrs, publicPort, proxyPort, hasLocal443, nil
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
	ips := m.resolveBindTailscaleIPs(tsNet)
	parts := make([]string, 0, len(ips))
	for _, ip := range ips {
		parts = append(parts, ip.String())
	}
	if fwdActive {
		return []string{DefaultFallbackListenAddr}, DefaultHTTPSPort, "fwd:" + DefaultFallbackListenAddr + "|" + strings.Join(parts, ",")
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
	addStr := func(raw string) bool {
		s := strings.TrimSpace(raw)
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			addAddr(ip)
			return true
		}
		return false
	}
	// Note: local clients reach the proxy via loopback (127.0.0.1), which
	// isAllowedRemote permits unconditionally. Do NOT add tsNet.Self.IPs here,
	// because on macOS the Tailscale-IP port-443 forwarder sources connections
	// from the local Tailscale IP when forwarding remote tailnet traffic.
	if m.AuthStore != nil {
		if peers, err := m.AuthStore.ListPeers(ctx); err == nil {
			for _, p := range peers {
				if !addStr(p.Address) && tsNet != nil {
					for _, ip := range findTailscalePeerIPs(p, tsNet) {
						addAddr(ip)
					}
				}
			}
		}
	}
	return out
}

func (m *Manager) recordError(msg string) {
	m.mu.Lock()
	m.lastErr = msg
	m.lastState.Running = len(m.listeners) > 0
	m.lastState.Error = msg
	m.lastState.UpdatedAt = time.Now().UTC()
	st := m.lastState
	m.mu.Unlock()
	if m.StatePath != "" {
		_ = WriteRuntimeState(m.StatePath, st)
	}
}

func (m *Manager) syncPeerRoutes(ctx context.Context, tsNet *authpeer.TailscaleNetworkStatus) {
	if m.AuthStore == nil {
		return
	}
	peers, err := m.AuthStore.ListPeers(ctx)
	if err != nil {
		return
	}
	if len(peers) == 0 {
		m.mu.Lock()
		m.peerRoutes = nil
		m.peerZones = nil
		m.peerFails = nil
		m.mu.Unlock()
		m.refreshSNITargetsAndDNS()
		return
	}

	certPEM, keyPEM, _, idErr := m.AuthStore.EnsureIdentityPEM(ctx, m.SelfHostname)
	if idErr != nil {
		return
	}

	m.mu.Lock()
	localDomain := m.domain
	m.mu.Unlock()
	if localDomain == "" {
		localDomain = localdns.DefaultDomain
	}

	type peerResult struct {
		fp      string
		targets map[string]string
		zones   map[string]string
		ok      bool
	}
	results := make([]peerResult, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		addr := p.ReachableAddress()
		if addr == "" {
			results[i] = peerResult{fp: p.Fingerprint, ok: false}
			continue
		}
		peerHost, _, err := net.SplitHostPort(addr)
		if err != nil {
			peerHost = addr
		}
		wg.Add(1)
		go func(idx int, tp authpeer.TrustedPeer, reachAddr, host string) {
			defer wg.Done()
			qCtx, cancel := context.WithTimeout(ctx, peerRouteSyncTimeout)
			defer cancel()
			resp, qErr := m.ListPeerRoutesFn(qCtx, authpeer.PeerConfig{
				Address:           reachAddr,
				ServerFingerprint: tp.Fingerprint,
				ClientCertPEM:     certPEM,
				ClientKeyPEM:      keyPEM,
			})
			if qErr != nil {
				results[idx] = peerResult{fp: tp.Fingerprint, ok: false}
				return
			}
			pPort := resp.ProxyPort
			if pPort < 1 || pPort > 65535 {
				pPort = DefaultFallbackPort
			}
			dialTarget := net.JoinHostPort(host, strconv.Itoa(pPort))

			// Derive the peer's authorized DNS zone strictly from local paired
			// peer metadata and our local domain (never from peer-reported fields)
			// so a peer cannot claim another peer's zone or bare domain apex.
			pLabel := resolvePairedPeerLabel(tp, tsNet)
			pZone := ""
			if pLabel != "" && localDomain != "" {
				pZone = strings.ToLower(pLabel + "." + localDomain)
			}
			if pZone == "" {
				results[idx] = peerResult{fp: tp.Fingerprint, targets: map[string]string{}, zones: map[string]string{}, ok: true}
				return
			}

			zones := make(map[string]string, 1)
			if resp.Running {
				zones[pZone] = dialTarget
			}

			targets := make(map[string]string, len(resp.Routes))
			for _, ar := range resp.Routes {
				h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ar.Host)), ".")
				if h == "" {
					continue
				}
				// Enforce strict subdomain scoping: a peer may only claim
				// subdomains strictly inside its own <peer>.<domain> zone.
				if len(h) <= len(pZone)+1 || !strings.HasSuffix(h, "."+pZone) {
					continue
				}
				targets[h] = dialTarget
			}
			results[idx] = peerResult{fp: tp.Fingerprint, targets: targets, zones: zones, ok: true}
		}(i, p, addr, peerHost)
	}
	wg.Wait()

	activeFPs := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		activeFPs[p.Fingerprint] = struct{}{}
	}

	m.mu.Lock()
	if m.peerRoutes == nil {
		m.peerRoutes = make(map[string]map[string]string)
	}
	if m.peerZones == nil {
		m.peerZones = make(map[string]map[string]string)
	}
	if m.peerFails == nil {
		m.peerFails = make(map[string]int)
	}
	// Prune revoked/removed peers immediately.
	for fp := range m.peerRoutes {
		if _, ok := activeFPs[fp]; !ok {
			delete(m.peerRoutes, fp)
			delete(m.peerZones, fp)
			delete(m.peerFails, fp)
		}
	}
	for fp := range m.peerZones {
		if _, ok := activeFPs[fp]; !ok {
			delete(m.peerZones, fp)
			delete(m.peerFails, fp)
		}
	}
	for _, res := range results {
		if res.ok {
			m.peerRoutes[res.fp] = res.targets
			m.peerZones[res.fp] = res.zones
			m.peerFails[res.fp] = 0
		} else {
			m.peerFails[res.fp]++
			if m.peerFails[res.fp] >= 3 {
				delete(m.peerRoutes, res.fp)
				delete(m.peerZones, res.fp)
			}
		}
	}
	m.mu.Unlock()

	m.refreshSNITargetsAndDNS()
}

func (m *Manager) refreshSNITargetsAndDNS() {
	m.mu.Lock()
	selfZone := ""
	if m.peerLabel != "" && m.domain != "" {
		selfZone = strings.ToLower(m.peerLabel + "." + m.domain)
	}
	localHosts := make(map[string]struct{}, len(m.lastState.Routes))
	for _, r := range m.lastState.Routes {
		if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Host)), "."); h != "" {
			localHosts[h] = struct{}{}
		}
	}
	merged := make(map[string]string)
	for _, pMap := range m.peerRoutes {
		for host, target := range pMap {
			if _, isLocal := localHosts[host]; isLocal {
				continue
			}
			if selfZone != "" && (host == selfZone || strings.HasSuffix(host, "."+selfZone)) {
				continue
			}
			merged[host] = target
		}
	}
	mergedZones := make(map[string]string)
	for _, zMap := range m.peerZones {
		for zone, target := range zMap {
			if zone == "" || (selfZone != "" && zone == selfZone) {
				continue
			}
			mergedZones[zone] = target
		}
	}
	m.remoteTargets = merged
	m.remoteZones = mergedZones
	muxes := append([]*SNIMuxListener(nil), m.sniMuxes...)
	m.mu.Unlock()

	for _, mux := range muxes {
		mux.SetRemoteTargets(merged)
		mux.SetRemoteZones(mergedZones)
	}
	m.publishLoopbackHosts()
}

func (m *Manager) publishLoopbackHosts() {
	hostsCB := m.OnLoopbackRoutesChanged
	zonesCB := m.OnLoopbackZonesChanged
	if hostsCB == nil && zonesCB == nil {
		return
	}
	m.mu.Lock()
	wantHosts := make(map[string]struct{})
	wantZones := make(map[string]struct{})
	if m.lastState.Running && m.publicPort == DefaultHTTPSPort && m.hasLocal443 {
		for _, r := range m.lastState.Routes {
			if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Host)), "."); h != "" {
				wantHosts[h] = struct{}{}
			}
		}
		for h := range m.remoteTargets {
			if h != "" {
				wantHosts[h] = struct{}{}
			}
		}
		if m.peerLabel != "" && m.domain != "" {
			wantZones[strings.ToLower(m.peerLabel+"."+m.domain)] = struct{}{}
		}
		for z := range m.remoteZones {
			if z != "" {
				wantZones[z] = struct{}{}
			}
		}
	}

	hostsChanged := hostsCB != nil && !equalHostSets(m.lastLoopbackHosts, wantHosts)
	if hostsChanged {
		cached := make(map[string]struct{}, len(wantHosts))
		for h := range wantHosts {
			cached[h] = struct{}{}
		}
		m.lastLoopbackHosts = cached
	}
	zonesChanged := zonesCB != nil && !equalHostSets(m.lastLoopbackZones, wantZones)
	if zonesChanged {
		cached := make(map[string]struct{}, len(wantZones))
		for z := range wantZones {
			cached[z] = struct{}{}
		}
		m.lastLoopbackZones = cached
	}
	m.mu.Unlock()

	if hostsChanged {
		hostsCB(wantHosts)
	}
	if zonesChanged {
		zonesCB(wantZones)
	}
}

func (m *Manager) shutdown() {
	m.mu.Lock()
	srv := m.httpSrv
	lns := m.listeners
	muxes := m.sniMuxes
	m.listeners = make(map[string]net.Listener)
	m.sniMuxes = nil
	m.lastLoopbackHosts = nil
	m.lastLoopbackZones = nil
	st := m.lastState
	st.Running = false
	st.UpdatedAt = time.Now().UTC()
	m.lastState = st
	hostsCB := m.OnLoopbackRoutesChanged
	zonesCB := m.OnLoopbackZonesChanged
	m.mu.Unlock()

	if hostsCB != nil {
		hostsCB(nil)
	}
	if zonesCB != nil {
		zonesCB(nil)
	}
	if srv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := srv.Shutdown(shutCtx); err != nil {
			_ = srv.Close()
		}
		cancel()
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	for _, mux := range muxes {
		_ = mux.Close()
	}
	if m.StatePath != "" {
		_ = WriteRuntimeState(m.StatePath, st)
	}
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	return IsLoopbackHost(host)
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func equalHostSets(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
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

func resolvePairedPeerLabel(tp authpeer.TrustedPeer, tsNet *authpeer.TailscaleNetworkStatus) string {
	if l := localdns.NormalizePeerLabel(tp.Name); l != "" {
		return l
	}
	if l := localdns.NormalizePeerLabel(tp.Hostname); l != "" {
		return l
	}
	if l := localdns.NormalizePeerLabel(tp.TailscaleNode); l != "" {
		return l
	}
	if tsNet != nil {
		host, _, err := net.SplitHostPort(strings.TrimSpace(tp.Address))
		if err != nil {
			host = strings.TrimSpace(tp.Address)
		}
		ip, ipErr := netip.ParseAddr(host)
		for _, tsPeer := range tsNet.Peers {
			matched := false
			if ipErr == nil {
				for _, cand := range tsPeer.IPs {
					if cand.Unmap() == ip.Unmap() {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
			if l := localdns.NormalizePeerLabel(tsPeer.DNSName); l != "" {
				return l
			}
			if l := localdns.NormalizePeerLabel(tsPeer.ShortName); l != "" {
				return l
			}
			if l := localdns.NormalizePeerLabel(tsPeer.HostName); l != "" {
				return l
			}
		}
	}
	return ""
}

func findTailscalePeerIPs(tp authpeer.TrustedPeer, tsNet *authpeer.TailscaleNetworkStatus) []netip.Addr {
	if tsNet == nil {
		return nil
	}
	candidates := []string{
		localdns.NormalizePeerLabel(tp.TailscaleNode),
		localdns.NormalizePeerLabel(tp.Hostname),
		localdns.NormalizePeerLabel(tp.Name),
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(tp.Address)); err == nil {
		candidates = append(candidates, localdns.NormalizePeerLabel(host))
	}
	for _, tsPeer := range tsNet.Peers {
		tsLabels := []string{
			localdns.NormalizePeerLabel(tsPeer.DNSName),
			localdns.NormalizePeerLabel(tsPeer.ShortName),
			localdns.NormalizePeerLabel(tsPeer.HostName),
		}
		for _, want := range candidates {
			if want == "" {
				continue
			}
			for _, got := range tsLabels {
				if got != "" && got == want {
					return tsPeer.IPs
				}
			}
		}
	}
	return nil
}

func canBindPort443() bool {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(DefaultHTTPSPort)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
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

// ProbeLoopback443WithCA verifies that 127.0.0.1:443 accepts a TLS handshake
// backed by rootCert (proving tunneler's own proxy/forwarder is answering on
// loopback port 443 rather than an unrelated server such as nginx or Caddy).
func ProbeLoopback443WithCA(ctx context.Context, peerLabel, domain string, rootCert *x509.Certificate) bool {
	return probeTLSAddrWithCA(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(DefaultHTTPSPort)), peerLabel, domain, rootCert)
}

func probeTLSAddrWithCA(ctx context.Context, addr, peerLabel, domain string, rootCert *x509.Certificate) bool {
	if rootCert == nil {
		d := net.Dialer{Timeout: upstreamProbeTimeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}
	dom, err := localdns.NormalizeDomain(domain)
	if err != nil {
		dom = localdns.DefaultDomain
	}
	lbl := localdns.NormalizePeerLabel(peerLabel)
	if lbl == "" {
		lbl = "local"
	}
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	probeCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 500 * time.Millisecond},
		Config: &tls.Config{
			ServerName: "tunneler-probe." + lbl + "." + dom,
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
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
