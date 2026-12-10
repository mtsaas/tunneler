package portmirror

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/tunnel"
	"github.com/mtsaas/tunneler/internal/version"
)

const (
	defaultReloadInterval        = 250 * time.Millisecond
	defaultConflictRetryInterval = 3 * time.Second
	sseResponseHeaderTimeout     = 15 * time.Second
	dialPeerTimeout              = 10 * time.Second
)

// Manager watches ports.json, maintains SSE listener streams to each referenced
// paired peer, and binds/tears down local dual-stack loopback TCP listeners.
type Manager struct {
	ConfigStore *ConfigStore
	AuthStore   *authpeer.Store
	StatePath   string
	Log         *slog.Logger

	SelfHostname          string
	MaxPortsPerPeer       int
	ReloadInterval        time.Duration
	ConflictRetryInterval time.Duration

	mu             sync.Mutex
	cfg            Config
	cfgStat        fileStamp
	authStat       fileStamp
	peers          map[string]*peerState // keyed by normalized rule.Peer
	mirrors        map[int]*boundMirror  // keyed by LocalPort
	lastMirrors    []trackedMirror
	lastStateBytes []byte
	lastWrittenRev string
	reconcileCh    chan struct{}
	activeConns    map[net.Conn]struct{}
	closed         bool
}

type trackedMirror struct {
	peerKey string
	mirror  ActiveMirror
}

type fileStamp struct {
	exists  bool
	modTime time.Time
	size    int64
}

type peerState struct {
	rulePeer    string // display name from rule
	key         string // normalized lowercase key
	resolved    *authpeer.TrustedPeer
	address     string
	fingerprint string
	connected   bool
	errMsg      string
	listeners   []ListenerInfo

	dialClient *http.Client
	dialTr     *http.Transport
	cancel     context.CancelFunc
	done       chan struct{}
}

type desiredMirror struct {
	peerKey    string
	peerName   string
	address    string
	localPort  int
	remotePort int
	process    string
	rule       string
	explicit   bool
}

type boundMirror struct {
	spec      desiredMirror
	listeners []net.Listener
	cancel    context.CancelFunc
}

func (m *Manager) initDefaults() {
	if m.Log == nil {
		m.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if m.MaxPortsPerPeer <= 0 {
		m.MaxPortsPerPeer = DefaultMaxPortsPerPeer
	}
	if m.ReloadInterval <= 0 {
		m.ReloadInterval = defaultReloadInterval
	}
	if m.ConflictRetryInterval <= 0 {
		m.ConflictRetryInterval = defaultConflictRetryInterval
	}
	if m.peers == nil {
		m.peers = make(map[string]*peerState)
	}
	if m.mirrors == nil {
		m.mirrors = make(map[int]*boundMirror)
	}
	if m.activeConns == nil {
		m.activeConns = make(map[net.Conn]struct{})
	}
	if m.reconcileCh == nil {
		m.reconcileCh = make(chan struct{}, 1)
	}
}

// BoundPorts returns the set of local TCP ports currently bound by this Manager.
// Pass this to Server.IgnorePorts to prevent mirroring loops between two peers.
func (m *Manager) BoundPorts() map[int]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.mirrors) == 0 {
		return nil
	}
	out := make(map[int]bool, len(m.mirrors))
	for port := range m.mirrors {
		out[port] = true
	}
	return out
}

// MirrorsForPeer returns the rules and live mirrors this Manager maintains for
// the authenticated peer identified by fingerprint. Rules and mirrors targeting
// other peers are never included.
func (m *Manager) MirrorsForPeer(ctx context.Context, fingerprint string) (PeerMirrors, error) {
	out := PeerMirrors{
		Hostname: m.SelfHostname,
		Rules:    []Rule{},
		Mirrors:  []ActiveMirror{},
	}
	if strings.TrimSpace(fingerprint) == "" {
		return out, nil
	}

	m.mu.Lock()
	cfg := m.cfg
	hasLoaded := m.cfgStat.exists || len(cfg.Rules) > 0 || cfg.Revision != ""
	rulesCopy := make([]Rule, len(cfg.Rules))
	copy(rulesCopy, cfg.Rules)

	matchingKeys := make(map[string]bool)
	checkedKeys := make(map[string]bool)
	for key, ps := range m.peers {
		if ps == nil {
			continue
		}
		if ps.fingerprint != "" {
			checkedKeys[key] = true
			if authpeer.EqualFingerprint(ps.fingerprint, fingerprint) {
				matchingKeys[key] = true
				if ps.connected {
					out.Connected = true
				} else if out.Error == "" && ps.errMsg != "" {
					out.Error = ps.errMsg
				}
			}
		}
	}
	mirrorsSnapshot := make([]trackedMirror, len(m.lastMirrors))
	copy(mirrorsSnapshot, m.lastMirrors)
	m.mu.Unlock()

	// If Run() has not loaded config yet (for example in standalone tests),
	// read ports.json directly.
	if !hasLoaded && m.ConfigStore != nil {
		if loaded, err := m.ConfigStore.Load(ctx); err == nil {
			rulesCopy = loaded.Rules
		}
	}

	// Resolve any rule peer keys not yet present in m.peers (e.g. brand-new
	// config or before the first reconcile pass) via AuthStore.
	for _, r := range rulesCopy {
		key := strings.ToLower(strings.TrimSpace(r.Peer))
		if key == "" || checkedKeys[key] {
			continue
		}
		checkedKeys[key] = true
		if m.AuthStore != nil {
			if resolved, err := m.AuthStore.ResolvePeer(ctx, r.Peer); err == nil && resolved != nil {
				if authpeer.EqualFingerprint(resolved.Fingerprint, fingerprint) {
					matchingKeys[key] = true
				}
			}
		}
	}

	if out.Connected {
		out.Error = ""
	}

	for _, r := range rulesCopy {
		key := strings.ToLower(strings.TrimSpace(r.Peer))
		if matchingKeys[key] {
			out.Rules = append(out.Rules, r)
		}
	}
	for _, tm := range mirrorsSnapshot {
		if matchingKeys[tm.peerKey] {
			out.Mirrors = append(out.Mirrors, tm.mirror)
		}
	}

	sortRules(out.Rules)
	slices.SortFunc(out.Mirrors, func(a, b ActiveMirror) int {
		if a.RemotePort != b.RemotePort {
			return a.RemotePort - b.RemotePort
		}
		return a.LocalPort - b.LocalPort
	})
	return out, nil
}

// Run blocks until ctx is cancelled, continuously syncing ports.json, watching
// peers, and maintaining mirrored local ports.
func (m *Manager) Run(ctx context.Context) error {
	m.initDefaults()
	defer m.shutdown()

	// Initial load + reconcile so RuntimeState is written immediately on startup.
	m.reloadConfig(ctx, true)
	m.reconcile(ctx)

	reloadTicker := time.NewTicker(m.ReloadInterval)
	defer reloadTicker.Stop()

	conflictTicker := time.NewTicker(m.ConflictRetryInterval)
	defer conflictTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-reloadTicker.C:
			if m.reloadConfig(ctx, false) {
				m.reconcile(ctx)
			}
		case <-conflictTicker.C:
			m.reconcile(ctx)
		case <-m.reconcileCh:
			m.reconcile(ctx)
		}
	}
}

func (m *Manager) triggerReconcile() {
	select {
	case m.reconcileCh <- struct{}{}:
	default:
	}
}

func (m *Manager) shutdown() {
	m.mu.Lock()
	m.closed = true
	peers := make([]*peerState, 0, len(m.peers))
	for k, ps := range m.peers {
		peers = append(peers, ps)
		delete(m.peers, k)
	}
	mirrors := make([]*boundMirror, 0, len(m.mirrors))
	for port, bm := range m.mirrors {
		mirrors = append(mirrors, bm)
		delete(m.mirrors, port)
	}
	conns := make([]net.Conn, 0, len(m.activeConns))
	for c := range m.activeConns {
		conns = append(conns, c)
		delete(m.activeConns, c)
	}
	m.lastMirrors = nil
	m.mu.Unlock()

	for _, bm := range mirrors {
		bm.close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	for _, ps := range peers {
		if ps.cancel != nil {
			ps.cancel()
		}
		if ps.dialTr != nil {
			ps.dialTr.CloseIdleConnections()
		}
		if ps.done != nil {
			<-ps.done
		}
	}
	if m.StatePath != "" {
		_ = os.Remove(m.StatePath)
	}
}

func statStamp(path string) fileStamp {
	if path == "" {
		return fileStamp{}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{
		exists:  true,
		modTime: fi.ModTime(),
		size:    fi.Size(),
	}
}

func (m *Manager) reloadConfig(ctx context.Context, force bool) bool {
	cfgStamp := statStamp(m.ConfigStore.Path())
	authStamp := statStamp(m.AuthStore.Path())

	m.mu.Lock()
	unchanged := !force && cfgStamp == m.cfgStat && authStamp == m.authStat
	m.mu.Unlock()
	if unchanged {
		return false
	}

	cfg, err := m.ConfigStore.Load(ctx)
	if err != nil {
		m.Log.Warn("Failed to load port mirror config", "path", m.ConfigStore.Path(), "err", err)
		return false
	}

	m.mu.Lock()
	m.cfg = cfg
	m.cfgStat = cfgStamp
	m.authStat = authStamp
	m.mu.Unlock()
	return true
}

func (m *Manager) reconcile(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	cfg := m.cfg
	m.mu.Unlock()

	// 1. Collect referenced peers from rules.
	referenced := make(map[string]string) // peerKey -> display name
	for _, r := range cfg.Rules {
		key := strings.ToLower(strings.TrimSpace(r.Peer))
		if key == "" {
			continue
		}
		if _, exists := referenced[key]; !exists {
			referenced[key] = strings.TrimSpace(r.Peer)
		}
	}

	// 2. Load local unified Ed25519 identity if we have any peers to talk to.
	var certPEM, keyPEM string
	var idErr error
	if len(referenced) > 0 {
		certPEM, keyPEM, _, idErr = m.AuthStore.EnsureIdentityPEM(ctx, m.SelfHostname)
	}

	// 3. Reconcile peer watchers.
	var toStop []*peerState
	m.mu.Lock()
	for key, ps := range m.peers {
		if _, keep := referenced[key]; !keep {
			toStop = append(toStop, ps)
			delete(m.peers, key)
		}
	}
	m.mu.Unlock()

	for key, displayName := range referenced {
		var resolved *authpeer.TrustedPeer
		var resolveErr error
		if idErr != nil {
			resolveErr = fmt.Errorf("load local identity: %w", idErr)
		} else {
			resolved, resolveErr = m.AuthStore.ResolvePeer(ctx, displayName)
		}
		var addr, fp string
		if resolveErr == nil && resolved != nil {
			addr = resolved.ReachableAddress()
			fp = resolved.Fingerprint
			if addr == "" {
				resolveErr = fmt.Errorf("peer %q has no stored Tailscale address; re-pair with \"tunneler auth login --via\"", resolved.Name)
			}
		}

		m.mu.Lock()
		existing := m.peers[key]
		needsRestart := existing == nil ||
			existing.address != addr ||
			existing.fingerprint != fp ||
			(resolveErr != nil && existing.cancel != nil) ||
			(resolveErr == nil && existing.cancel == nil)

		if needsRestart {
			if existing != nil {
				toStop = append(toStop, existing)
			}
			ps := &peerState{
				rulePeer:    displayName,
				key:         key,
				resolved:    resolved,
				address:     addr,
				fingerprint: fp,
			}
			if resolveErr != nil {
				ps.errMsg = resolveErr.Error()
			} else {
				tr, normAddr, err := authpeer.NewPeerTransport(authpeer.PeerConfig{
					Address:           addr,
					ServerFingerprint: fp,
					ClientCertPEM:     certPEM,
					ClientKeyPEM:      keyPEM,
				})
				if err != nil {
					ps.errMsg = err.Error()
				} else {
					ps.address = normAddr
					ps.dialTr = tr
					ps.dialClient = &http.Client{
						Transport: tr,
						CheckRedirect: func(*http.Request, []*http.Request) error {
							return http.ErrUseLastResponse
						},
					}
					watchCtx, cancel := context.WithCancel(ctx)
					done := make(chan struct{})
					ps.cancel = cancel
					ps.done = done
					go m.watchPeer(watchCtx, ps, certPEM, keyPEM, done)
				}
			}
			m.peers[key] = ps
		} else if existing != nil && resolveErr != nil {
			existing.errMsg = resolveErr.Error()
		}
		m.mu.Unlock()
	}

	for _, ps := range toStop {
		if ps.cancel != nil {
			ps.cancel()
		}
		if ps.dialTr != nil {
			ps.dialTr.CloseIdleConnections()
		}
	}

	// 4. Compute desired mirrors from config rules + live remote snapshots.
	m.mu.Lock()
	desired, conflicts, peerStatuses := m.computeDesiredLocked(cfg)

	// 5. Reconcile active local TCP listeners.
	// First tear down mirrors that are no longer desired or changed target.
	var toClose []*boundMirror
	for port, bm := range m.mirrors {
		want, ok := desired[port]
		if !ok || bm.spec.peerKey != want.peerKey || bm.spec.remotePort != want.remotePort || bm.spec.address != want.address {
			toClose = append(toClose, bm)
			delete(m.mirrors, port)
		} else {
			// Update metadata (e.g. discovered process name or rule label).
			bm.spec.process = want.process
			bm.spec.rule = want.rule
			bm.spec.peerName = want.peerName
		}
	}
	m.mu.Unlock()

	for _, bm := range toClose {
		m.Log.Info("Stopped port mirror", "local_port", bm.spec.localPort, "remote_port", bm.spec.remotePort, "peer", bm.spec.peerName)
		bm.close()
	}

	// Now bind any newly desired mirrors.
	var tracked []trackedMirror
	portsToCheck := make([]int, 0, len(desired))
	for p := range desired {
		portsToCheck = append(portsToCheck, p)
	}
	slices.Sort(portsToCheck)

	for _, localPort := range portsToCheck {
		want := desired[localPort]
		m.mu.Lock()
		bm, alreadyBound := m.mirrors[localPort]
		ps := m.peers[want.peerKey]
		var dialClient *http.Client
		var peerErrMsg string
		if ps != nil {
			dialClient = ps.dialClient
			peerErrMsg = ps.errMsg
		}
		m.mu.Unlock()

		if alreadyBound && bm != nil {
			tracked = append(tracked, trackedMirror{
				peerKey: want.peerKey,
				mirror: ActiveMirror{
					Peer:       want.peerName,
					LocalPort:  want.localPort,
					RemotePort: want.remotePort,
					Process:    want.process,
					Rule:       want.rule,
					Status:     "mirrored",
				},
			})
			continue
		}

		if dialClient == nil {
			errText := "peer transport unavailable"
			if peerErrMsg != "" {
				errText = peerErrMsg
			}
			tracked = append(tracked, trackedMirror{
				peerKey: want.peerKey,
				mirror: ActiveMirror{
					Peer:       want.peerName,
					LocalPort:  want.localPort,
					RemotePort: want.remotePort,
					Process:    want.process,
					Rule:       want.rule,
					Status:     "error",
					Error:      errText,
				},
			})
			continue
		}

		listeners, bindErr := bindDualStackLoopback(localPort)
		if bindErr != nil {
			status := "error"
			if isAddrInUse(bindErr) {
				status = "conflict"
			}
			tracked = append(tracked, trackedMirror{
				peerKey: want.peerKey,
				mirror: ActiveMirror{
					Peer:       want.peerName,
					LocalPort:  want.localPort,
					RemotePort: want.remotePort,
					Process:    want.process,
					Rule:       want.rule,
					Status:     status,
					Error:      bindErr.Error(),
				},
			})
			continue
		}

		mirrorCtx, cancel := context.WithCancel(ctx)
		newBM := &boundMirror{
			spec:      want,
			listeners: listeners,
			cancel:    cancel,
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			newBM.close()
			return
		}
		m.mirrors[localPort] = newBM
		m.mu.Unlock()

		for _, ln := range listeners {
			go m.acceptLoop(mirrorCtx, ln, dialClient, want.address, want.remotePort)
		}
		m.Log.Info("Mirrored port", "local_port", want.localPort, "remote_port", want.remotePort, "peer", want.peerName, "process", want.process)
		tracked = append(tracked, trackedMirror{
			peerKey: want.peerKey,
			mirror: ActiveMirror{
				Peer:       want.peerName,
				LocalPort:  want.localPort,
				RemotePort: want.remotePort,
				Process:    want.process,
				Rule:       want.rule,
				Status:     "mirrored",
			},
		})
	}

	tracked = append(tracked, conflicts...)
	slices.SortFunc(tracked, func(a, b trackedMirror) int {
		if a.mirror.LocalPort != b.mirror.LocalPort {
			return a.mirror.LocalPort - b.mirror.LocalPort
		}
		return strings.Compare(a.mirror.Peer, b.mirror.Peer)
	})

	activeMirrors := make([]ActiveMirror, len(tracked))
	for i, tm := range tracked {
		activeMirrors[i] = tm.mirror
	}
	slices.SortFunc(peerStatuses, func(a, b PeerStatus) int {
		return strings.Compare(strings.ToLower(a.Peer), strings.ToLower(b.Peer))
	})

	m.mu.Lock()
	if !m.closed {
		m.lastMirrors = tracked
	}
	m.mu.Unlock()

	m.persistState(cfg.Revision, peerStatuses, activeMirrors)
}

func (m *Manager) computeDesiredLocked(cfg Config) (map[int]desiredMirror, []trackedMirror, []PeerStatus) {
	desired := make(map[int]desiredMirror)
	var conflicts []trackedMirror
	var peerStatuses []PeerStatus

	// Organize rules by peerKey.
	type peerRules struct {
		singles  []Rule
		ranges   []Rule
		excludes []Rule
	}
	byPeer := make(map[string]*peerRules)
	var peerKeys []string
	for _, r := range cfg.Rules {
		key := strings.ToLower(strings.TrimSpace(r.Peer))
		if key == "" {
			continue
		}
		pr, ok := byPeer[key]
		if !ok {
			pr = &peerRules{}
			byPeer[key] = pr
			peerKeys = append(peerKeys, key)
		}
		switch {
		case r.Exclude:
			pr.excludes = append(pr.excludes, r)
		case r.IsRange():
			pr.ranges = append(pr.ranges, r)
		default:
			pr.singles = append(pr.singles, r)
		}
	}
	slices.Sort(peerKeys)

	// Build peer status list and quick remote-listener lookup per peer.
	remoteByPeer := make(map[string]map[int]ListenerInfo, len(peerKeys))
	for _, key := range peerKeys {
		ps := m.peers[key]
		status := PeerStatus{Peer: key}
		if ps != nil {
			status.Peer = ps.rulePeer
			status.Address = ps.address
			status.Connected = ps.connected
			status.ListenerCount = len(ps.listeners)
			status.Error = ps.errMsg
			if ps.resolved != nil && ps.resolved.Name != "" {
				status.Peer = ps.resolved.Name
			}
			rmap := make(map[int]ListenerInfo, len(ps.listeners))
			for _, li := range ps.listeners {
				rmap[li.Port] = li
			}
			remoteByPeer[key] = rmap
		}
		peerStatuses = append(peerStatuses, status)
	}

	peerLabel := func(key string) (name, addr string) {
		ps := m.peers[key]
		if ps == nil {
			return key, ""
		}
		name = ps.rulePeer
		if ps.resolved != nil && ps.resolved.Name != "" {
			name = ps.resolved.Name
		}
		return name, ps.address
	}

	// Pass 1: Explicit single-port rules (highest priority; bound immediately).
	countPerPeer := make(map[string]int, len(peerKeys))
	for _, key := range peerKeys {
		pr := byPeer[key]
		name, addr := peerLabel(key)
		rmap := remoteByPeer[key]
		for _, r := range pr.singles {
			lp := r.EffectiveLocalPort()
			rp := r.StartPort
			proc := ""
			if li, ok := rmap[rp]; ok {
				proc = li.Process
			}
			dm := desiredMirror{
				peerKey:    key,
				peerName:   name,
				address:    addr,
				localPort:  lp,
				remotePort: rp,
				process:    proc,
				rule:       r.Display(),
				explicit:   true,
			}
			if existing, taken := desired[lp]; taken {
				if existing.peerKey == key && existing.remotePort == rp {
					continue
				}
				conflicts = append(conflicts, trackedMirror{
					peerKey: key,
					mirror: ActiveMirror{
						Peer:       name,
						LocalPort:  lp,
						RemotePort: rp,
						Process:    proc,
						Rule:       r.Display(),
						Status:     "conflict",
						Error:      fmt.Sprintf("local port %d already assigned to %s:%d", lp, existing.peerName, existing.remotePort),
					},
				})
				continue
			}
			desired[lp] = dm
			countPerPeer[key]++
		}
	}

	// Pass 2: Dynamic range rules (only ports currently listening on peer).
	for _, key := range peerKeys {
		pr := byPeer[key]
		if len(pr.ranges) == 0 {
			continue
		}
		ps := m.peers[key]
		if ps == nil || len(ps.listeners) == 0 {
			continue
		}
		name, addr := peerLabel(key)
		for _, li := range ps.listeners {
			if IsReservedTunnelerPort(li.Port) {
				continue
			}
			if IsSystemNoiseProcess(li.Process) {
				continue
			}
			if matchesAny(pr.excludes, li.Port) {
				continue
			}
			matchedRule, ok := firstMatchingRule(pr.ranges, li.Port)
			if !ok {
				continue
			}
			localPort := matchedRule.LocalPortFor(li.Port)
			if localPort < 1 || localPort > 65535 || IsReservedTunnelerPort(localPort) {
				continue
			}
			if existing, taken := desired[localPort]; taken {
				if existing.peerKey == key && existing.remotePort == li.Port {
					continue
				}
				// Another peer (or explicit remapping) already claimed this local port.
				conflicts = append(conflicts, trackedMirror{
					peerKey: key,
					mirror: ActiveMirror{
						Peer:       name,
						LocalPort:  localPort,
						RemotePort: li.Port,
						Process:    li.Process,
						Rule:       matchedRule.Display(),
						Status:     "conflict",
						Error:      fmt.Sprintf("local port %d already assigned to %s:%d", localPort, existing.peerName, existing.remotePort),
					},
				})
				continue
			}
			if countPerPeer[key] >= m.MaxPortsPerPeer {
				conflicts = append(conflicts, trackedMirror{
					peerKey: key,
					mirror: ActiveMirror{
						Peer:       name,
						LocalPort:  localPort,
						RemotePort: li.Port,
						Process:    li.Process,
						Rule:       matchedRule.Display(),
						Status:     "error",
						Error:      fmt.Sprintf("max mirrored ports per peer (%d) reached", m.MaxPortsPerPeer),
					},
				})
				continue
			}
			desired[localPort] = desiredMirror{
				peerKey:    key,
				peerName:   name,
				address:    addr,
				localPort:  localPort,
				remotePort: li.Port,
				process:    li.Process,
				rule:       matchedRule.Display(),
			}
			countPerPeer[key]++
		}
	}

	return desired, conflicts, peerStatuses
}

func matchesAny(rules []Rule, port int) bool {
	for _, r := range rules {
		if r.MatchesRemote(port) {
			return true
		}
	}
	return false
}

func firstMatchingRule(rules []Rule, port int) (Rule, bool) {
	for _, r := range rules {
		if r.MatchesRemote(port) {
			return r, true
		}
	}
	return Rule{}, false
}

func (m *Manager) watchPeer(ctx context.Context, ps *peerState, certPEM, keyPEM string, done chan struct{}) {
	defer close(done)

	backoff := 500 * time.Millisecond
	consecutiveFails := 0

	for {
		if ctx.Err() != nil {
			return
		}
		err := m.streamPeerOnce(ctx, ps, certPEM, keyPEM)
		if ctx.Err() != nil {
			return
		}

		consecutiveFails++
		m.mu.Lock()
		ps.connected = false
		if err != nil {
			ps.errMsg = err.Error()
		}
		// Keep last-known listeners on the very first disconnect so a brief
		// daemon restart on the remote peer is seamless; clear them if the
		// reconnect also fails.
		if consecutiveFails >= 2 {
			ps.listeners = nil
		}
		m.mu.Unlock()
		m.triggerReconcile()

		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if backoff < 10*time.Second {
			backoff = min(backoff*2, 10*time.Second)
		}
	}
}

func (m *Manager) streamPeerOnce(ctx context.Context, ps *peerState, certPEM, keyPEM string) error {
	tr, normAddr, err := authpeer.NewPeerTransport(authpeer.PeerConfig{
		Address:           ps.address,
		ServerFingerprint: ps.fingerprint,
		ClientCertPEM:     certPEM,
		ClientKeyPEM:      keyPEM,
	})
	if err != nil {
		return err
	}
	tr.ResponseHeaderTimeout = sseResponseHeaderTimeout
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+normAddr+"/v1/ports/watch", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(authpeer.HeaderClientVersion, version.String())

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return authpeer.DecodeAgentError(resp.StatusCode, resp.Body)
	}

	m.mu.Lock()
	ps.connected = true
	ps.errMsg = ""
	m.mu.Unlock()
	m.triggerReconcile()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		var snap Snapshot
		if err := json.Unmarshal([]byte(payload), &snap); err != nil {
			continue
		}
		m.mu.Lock()
		changed := !ListenersEqual(ps.listeners, snap.Listeners)
		ps.listeners = snap.Listeners
		ps.connected = true
		ps.errMsg = ""
		m.mu.Unlock()
		if changed {
			m.triggerReconcile()
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}

func (m *Manager) acceptLoop(ctx context.Context, ln net.Listener, dialClient *http.Client, remoteAddr string, remotePort int) {
	for {
		localConn, err := ln.Accept()
		if err != nil {
			return
		}
		go m.forwardConn(ctx, localConn, dialClient, remoteAddr, remotePort)
	}
}

func (m *Manager) forwardConn(ctx context.Context, localConn net.Conn, dialClient *http.Client, remoteAddr string, remotePort int) {
	m.trackConn(localConn, true)
	defer m.trackConn(localConn, false)

	dialCtx, cancel := context.WithTimeout(ctx, dialPeerTimeout)
	rawURL := fmt.Sprintf("https://%s/v1/ports/dial/%d", remoteAddr, remotePort)
	remoteConn, err := tunnel.DialWithClient(dialCtx, rawURL, nil, dialClient)
	cancel()
	if err != nil {
		_ = localConn.Close()
		m.Log.Debug("Port mirror dial failed", "remote", remoteAddr, "port", remotePort, "err", err)
		return
	}

	m.trackConn(remoteConn, true)
	defer m.trackConn(remoteConn, false)

	tunnel.Splice(localConn, remoteConn)
}

func (m *Manager) trackConn(c net.Conn, add bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if add {
		if m.closed {
			_ = c.Close()
			return
		}
		m.activeConns[c] = struct{}{}
	} else {
		delete(m.activeConns, c)
	}
}

func (m *Manager) persistState(revision string, peers []PeerStatus, mirrors []ActiveMirror) {
	if m.StatePath == "" {
		return
	}
	state := RuntimeState{
		DaemonPID: os.Getpid(),
		Revision:  revision,
		UpdatedAt: time.Now().UTC(),
		Peers:     peers,
		Mirrors:   mirrors,
	}
	// Compare without UpdatedAt so we only rewrite ports-state.json when
	// something actually changed (or config revision changed).
	cmp := state
	cmp.UpdatedAt = time.Time{}
	encoded, err := json.Marshal(cmp)
	if err != nil {
		return
	}

	m.mu.Lock()
	unchanged := string(encoded) == string(m.lastStateBytes) && revision == m.lastWrittenRev
	m.mu.Unlock()
	if unchanged {
		return
	}

	if err := WriteRuntimeState(m.StatePath, state); err != nil {
		m.Log.Debug("Failed to write port mirror runtime state", "path", m.StatePath, "err", err)
		return
	}
	m.mu.Lock()
	m.lastStateBytes = encoded
	m.lastWrittenRev = revision
	m.mu.Unlock()
}

func (bm *boundMirror) close() {
	if bm.cancel != nil {
		bm.cancel()
	}
	for _, ln := range bm.listeners {
		_ = ln.Close()
	}
}

func bindDualStackLoopback(port int) ([]net.Listener, error) {
	portStr := strconv.Itoa(port)
	ln4, err4 := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", portStr))
	if err4 != nil {
		return nil, err4
	}
	ln6, err6 := net.Listen("tcp6", net.JoinHostPort("::1", portStr))
	if err6 != nil {
		if isIPv6Unavailable(err6) {
			return []net.Listener{ln4}, nil
		}
		// Another local process is already listening on [::1]:port (for example
		// Node/Vite/Next.js). Close IPv4 and report a conflict rather than half-shadowing.
		_ = ln4.Close()
		return nil, err6
	}
	return []net.Listener{ln4, ln6}, nil
}

func isAddrInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") || strings.Contains(msg, "only one usage of each socket address")
}

func isIPv6Unavailable(err error) bool {
	if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "address family not supported") ||
		strings.Contains(msg, "protocol not supported")
}
