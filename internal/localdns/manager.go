package localdns

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

const (
	defaultReloadInterval    = 250 * time.Millisecond
	defaultTSRefreshInterval = 30 * time.Second
	defaultBindRetryInterval = 5 * time.Second
)

type fileStamp struct {
	exists  bool
	modTime time.Time
	size    int64
}

// Manager runs the local split-DNS responder inside "tunneler serve", watching
// dns.json and agent.json for changes, refreshing Tailscale peer IPs, and
// writing RuntimeState to dns-state.json.
type Manager struct {
	ConfigStore *ConfigStore
	AuthStore   *authpeer.Store
	StatePath   string
	Log         *slog.Logger

	SelfHostname      string
	ReloadInterval    time.Duration
	TSRefreshInterval time.Duration
	BindRetryInterval time.Duration

	// Test hooks (optional; default to real Tailscale/OS lookups).
	TailscaleFunc   func(context.Context) *authpeer.TailscaleNetworkStatus
	FallbackSelfIPs func() ([]netip.Addr, error)
	LookupIP        IPLookupFunc

	mu             sync.Mutex
	initOnce       sync.Once
	readyCh        chan struct{}
	readyOnce      sync.Once
	srv            *Server
	listenAddr     string
	bindErr        string
	lastBindTry    time.Time
	cfg            Config
	cfgStat        fileStamp
	authStat       fileStamp
	tsStatus       *authpeer.TailscaleNetworkStatus
	lastTSRefresh  time.Time
	lastState      RuntimeState
	lastStateBytes []byte
	loopbackHosts  map[string]struct{}
	loopbackZones  map[string]struct{}
}

// SetLoopbackHosts configures the set of in-zone hostnames (such as active
// HTTPS routes routed via local SNI passthrough) that should resolve to 127.0.0.1.
func (m *Manager) SetLoopbackHosts(hosts map[string]struct{}) {
	cp := make(map[string]struct{}, len(hosts))
	for h := range hosts {
		cp[h] = struct{}{}
	}
	m.mu.Lock()
	m.loopbackHosts = cp
	if m.srv != nil {
		m.srv.SetLoopbackHosts(cp)
	}
	m.mu.Unlock()
}

// SetLoopbackZones configures zone roots (such as "clarks-mac-studio.tunneler")
// whose strict subdomains resolve to 127.0.0.1 for local HTTPS SNI passthrough.
func (m *Manager) SetLoopbackZones(zones map[string]struct{}) {
	cp := make(map[string]struct{}, len(zones))
	for z := range zones {
		cp[z] = struct{}{}
	}
	m.mu.Lock()
	m.loopbackZones = cp
	if m.srv != nil {
		m.srv.SetLoopbackZones(cp)
	}
	m.mu.Unlock()
}

func (m *Manager) init() {
	m.initOnce.Do(func() {
		if m.Log == nil {
			m.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		if m.ReloadInterval <= 0 {
			m.ReloadInterval = defaultReloadInterval
		}
		if m.TSRefreshInterval <= 0 {
			m.TSRefreshInterval = defaultTSRefreshInterval
		}
		if m.BindRetryInterval <= 0 {
			m.BindRetryInterval = defaultBindRetryInterval
		}
		if m.TailscaleFunc == nil {
			m.TailscaleFunc = authpeer.GetTailscaleNetworkStatus
		}
		if m.FallbackSelfIPs == nil {
			m.FallbackSelfIPs = authpeer.FindTailscaleIPs
		}
		m.readyCh = make(chan struct{})
	})
}

// Ready returns a channel that is closed once the initial reconcile and bind
// attempt has completed.
func (m *Manager) Ready() <-chan struct{} {
	m.init()
	return m.readyCh
}

// Snapshot returns the most recently computed RuntimeState.
func (m *Manager) Snapshot() RuntimeState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastState
}

// Run starts the local DNS responder and watches configuration and peer state
// until ctx is cancelled. It always cleans up listeners before returning.
func (m *Manager) Run(ctx context.Context) error {
	m.init()
	defer m.stopServer()

	m.reconcile(ctx, true)
	m.readyOnce.Do(func() { close(m.readyCh) })

	ticker := time.NewTicker(m.ReloadInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			m.reconcile(ctx, false)
		}
	}
}

func (m *Manager) stopServer() {
	m.mu.Lock()
	srv := m.srv
	m.srv = nil
	m.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

func (m *Manager) reconcile(ctx context.Context, force bool) {
	if ctx.Err() != nil {
		return
	}
	now := time.Now()

	cfgChanged := force
	if m.ConfigStore != nil {
		st := statFile(m.ConfigStore.Path())
		if st != m.cfgStat {
			m.cfgStat = st
			cfgChanged = true
		}
	}
	authChanged := force
	if m.AuthStore != nil {
		st := statFile(m.AuthStore.Path())
		if st != m.authStat {
			m.authStat = st
			authChanged = true
		}
	}
	tsDue := force || authChanged || now.Sub(m.lastTSRefresh) >= m.TSRefreshInterval
	retryBindDue := m.srv == nil && (force || now.Sub(m.lastBindTry) >= m.BindRetryInterval)

	if !cfgChanged && !authChanged && !tsDue && !retryBindDue {
		return
	}

	if cfgChanged && m.ConfigStore != nil {
		loaded, err := m.ConfigStore.Load(ctx)
		if err != nil {
			m.Log.Warn("Failed to load DNS config", "path", m.ConfigStore.Path(), "err", err)
		} else {
			m.cfg = loaded
		}
	}

	var peers []authpeer.TrustedPeer
	if m.AuthStore != nil {
		if loadedPeers, err := m.AuthStore.ListPeers(ctx); err == nil {
			peers = loadedPeers
		} else {
			m.Log.Warn("Failed to load paired peers for DNS", "err", err)
		}
	}

	if tsDue {
		m.tsStatus = m.TailscaleFunc(ctx)
		m.lastTSRefresh = now
	}

	var fallbackSelf []netip.Addr
	if m.tsStatus == nil || m.tsStatus.Self == nil || len(m.tsStatus.Self.IPs) == 0 {
		if ips, err := m.FallbackSelfIPs(); err == nil {
			fallbackSelf = ips
		}
	}

	domain := m.cfg.EffectiveDomain()
	desiredListen := m.cfg.EffectiveListen()

	tbl := BuildTable(ctx, BuildInput{
		Domain:       domain,
		Peers:        peers,
		Rules:        m.cfg.Rules,
		SelfHostname: m.SelfHostname,
		Tailscale:    m.tsStatus,
		FallbackSelf: fallbackSelf,
		LookupIP:     m.LookupIP,
	})

	// Warn once on peer label collisions when inputs change.
	if cfgChanged || authChanged {
		for _, z := range tbl.PeerZones() {
			if z.Conflict {
				m.Log.Warn("Local DNS peer label collision", "label", z.Label, "peers", z.Peer)
			}
		}
	}

	m.ensureListener(desiredListen, tbl, now)
	m.writeState(tbl, domain, desiredListen)
}

func (m *Manager) ensureListener(desiredListen string, tbl *Table, now time.Time) {
	m.mu.Lock()
	srv := m.srv
	currentListen := m.listenAddr
	m.mu.Unlock()

	if srv != nil && currentListen == desiredListen {
		srv.SetTable(tbl)
		return
	}

	// Listen address changed — close old listener before binding the new one.
	if srv != nil {
		_ = srv.Close()
		m.mu.Lock()
		m.srv = nil
		m.listenAddr = ""
		m.mu.Unlock()
	}

	newSrv := NewServer(desiredListen, tbl, m.Log)
	m.mu.Lock()
	lh := m.loopbackHosts
	lz := m.loopbackZones
	m.mu.Unlock()
	if len(lh) > 0 {
		newSrv.SetLoopbackHosts(lh)
	}
	if len(lz) > 0 {
		newSrv.SetLoopbackZones(lz)
	}
	m.lastBindTry = now
	if err := newSrv.Start(); err != nil {
		if m.bindErr != err.Error() {
			m.Log.Warn("Local DNS responder could not bind", "listen", desiredListen, "err", err)
		}
		m.mu.Lock()
		m.bindErr = err.Error()
		m.mu.Unlock()
		return
	}

	bound := newSrv.BoundAddr()
	m.Log.Info("Local DNS responder listening", "listen", bound, "domain", tbl.Domain())
	m.mu.Lock()
	// Re-apply latest loopback sets under m.mu so concurrent SetLoopback*
	// calls during Start() are never lost.
	newSrv.SetLoopbackHosts(m.loopbackHosts)
	newSrv.SetLoopbackZones(m.loopbackZones)
	m.srv = newSrv
	m.listenAddr = desiredListen
	m.bindErr = ""
	m.mu.Unlock()
}

func (m *Manager) writeState(tbl *Table, domain, desiredListen string) {
	m.mu.Lock()
	running := m.srv != nil
	listen := desiredListen
	if m.srv != nil && m.srv.BoundAddr() != "" {
		listen = m.srv.BoundAddr()
	}
	bindErr := m.bindErr
	m.mu.Unlock()

	st := RuntimeState{
		DaemonPID: os.Getpid(),
		Revision:  m.cfg.Revision,
		Domain:    domain,
		Listen:    listen,
		Running:   running,
		Error:     bindErr,
		PeerZones: tbl.PeerZones(),
		Rules:     tbl.ResolvedRules(),
	}

	// Compare without UpdatedAt so we only write dns-state.json when content changes.
	comparableBytes, _ := json.Marshal(st)
	m.mu.Lock()
	changed := !bytes.Equal(comparableBytes, m.lastStateBytes)
	st.UpdatedAt = time.Now().UTC()
	m.lastState = st
	if changed {
		m.lastStateBytes = comparableBytes
	}
	m.mu.Unlock()

	if changed && m.StatePath != "" {
		if err := WriteRuntimeState(m.StatePath, st); err != nil {
			m.Log.Warn("Failed to write DNS runtime state", "path", m.StatePath, "err", err)
		}
	}
}

func statFile(path string) fileStamp {
	if path == "" {
		return fileStamp{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{
		exists:  true,
		modTime: info.ModTime(),
		size:    info.Size(),
	}
}
