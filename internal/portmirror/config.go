// Package portmirror implements peer-to-peer localhost TCP port mirroring over
// tunneler's pinned-Ed25519 mutual-TLS daemon.
package portmirror

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMaxPortsPerPeer caps dynamically mirrored ports from a single peer
	// so a wide range rule cannot exhaust local file descriptors.
	DefaultMaxPortsPerPeer = 100
)

// Rule configures port mirroring or exclusion for a paired peer.
type Rule struct {
	ID        string `json:"id,omitempty"`
	Peer      string `json:"peer"`
	StartPort int    `json:"start_port"`
	EndPort   int    `json:"end_port"`
	LocalPort int    `json:"local_port,omitempty"`
	Exclude   bool   `json:"exclude,omitempty"`
}

// IsRange reports whether the rule covers more than one port.
func (r Rule) IsRange() bool {
	return r.EndPort > r.StartPort
}

// Offset returns the signed port shift (local - remote) for r, or 0 for 1:1 mirroring.
func (r Rule) Offset() int {
	if r.LocalPort > 0 {
		return r.LocalPort - r.StartPort
	}
	return 0
}

// LocalPortFor returns the local port mapped to remotePort under r.
func (r Rule) LocalPortFor(remotePort int) int {
	return remotePort + r.Offset()
}

// EffectiveLocalPort returns the local start port used for r (or the single
// local port for a single-port rule).
func (r Rule) EffectiveLocalPort() int {
	return r.LocalPortFor(r.StartPort)
}

// MatchesRemote reports whether remotePort falls inside this rule.
func (r Rule) MatchesRemote(remotePort int) bool {
	return remotePort >= r.StartPort && remotePort <= r.EndPort
}

// Display returns the human-readable port specification ("5000-5999",
// "15000-15999:5000-5999", "9222", or "15432:5432").
func (r Rule) Display() string {
	if r.IsRange() {
		if r.LocalPort > 0 && r.LocalPort != r.StartPort {
			return fmt.Sprintf("%d-%d:%d-%d", r.LocalPort, r.LocalPortFor(r.EndPort), r.StartPort, r.EndPort)
		}
		return fmt.Sprintf("%d-%d", r.StartPort, r.EndPort)
	}
	if r.LocalPort > 0 && r.LocalPort != r.StartPort {
		return fmt.Sprintf("%d:%d", r.LocalPort, r.StartPort)
	}
	return strconv.Itoa(r.StartPort)
}

// Key returns a canonical deduplication key for r.
func (r Rule) Key() string {
	lp := r.LocalPort
	if lp == r.StartPort {
		lp = 0
	}
	return fmt.Sprintf("%s|%t|%d|%d|%d", strings.ToLower(strings.TrimSpace(r.Peer)), r.Exclude, r.StartPort, r.EndPort, lp)
}

// ShortID returns a stable, short identifier for r (e.g. "rule_4f8a2c") derived
// deterministically from r.Key().
func (r Rule) ShortID() string {
	sum := sha256.Sum256([]byte(r.Key()))
	return "rule_" + hex.EncodeToString(sum[:3])
}

// Validate checks that r has a non-empty peer and valid TCP port bounds.
func (r Rule) Validate() error {
	if strings.TrimSpace(r.Peer) == "" {
		return errors.New("peer is required")
	}
	if r.StartPort < 1 || r.StartPort > 65535 {
		return fmt.Errorf("invalid port %d (must be 1-65535)", r.StartPort)
	}
	if r.EndPort < r.StartPort || r.EndPort > 65535 {
		return fmt.Errorf("invalid port range %d-%d", r.StartPort, r.EndPort)
	}
	if r.LocalPort != 0 {
		if r.Exclude {
			return errors.New("exclude rules cannot use local:remote remapping")
		}
		if r.LocalPort < 1 || r.LocalPort > 65535 {
			return fmt.Errorf("invalid local port %d (must be 1-65535)", r.LocalPort)
		}
		if r.IsRange() {
			localEnd := r.LocalPort + (r.EndPort - r.StartPort)
			if localEnd < 1 || localEnd > 65535 {
				return fmt.Errorf("offset local port range %d-%d is out of bounds (must be 1-65535)", r.LocalPort, localEnd)
			}
		}
	}
	return nil
}

// ApplyOffset applies a signed port offset (local = remote + offset) to a
// parsed port specification and returns the resulting LocalPort value.
func ApplyOffset(startPort, endPort, localPort, offset int) (int, error) {
	if offset == 0 {
		return localPort, nil
	}
	if localPort != 0 {
		return 0, errors.New("cannot combine --offset with explicit local:remote mapping")
	}
	localStart := startPort + offset
	localEnd := endPort + offset
	if localStart < 1 || localStart > 65535 || localEnd < 1 || localEnd > 65535 {
		if endPort > startPort {
			return 0, fmt.Errorf("offset %+d puts local port range %d-%d outside 1-65535", offset, localStart, localEnd)
		}
		return 0, fmt.Errorf("offset %+d puts local port %d outside 1-65535", offset, localStart)
	}
	if localStart == startPort {
		return 0, nil
	}
	return localStart, nil
}

// ParsePortSpec parses a port specification:
//   - "9222"                  -> single port (start=9222, end=9222, local=0)
//   - "5000-5999"             -> dynamic range (start=5000, end=5999, local=0)
//   - "15432:5432"            -> remapped single port (start=5432, end=5432, local=15432)
//   - "15000-15999:5000-5999" -> offset dynamic range (start=5000, end=5999, local=15000)
func ParsePortSpec(raw string) (startPort, endPort, localPort int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, 0, errors.New("port specification cannot be empty")
	}
	if strings.Contains(s, ":") {
		left, right, ok := strings.Cut(s, ":")
		if !ok || strings.Contains(right, ":") {
			return 0, 0, 0, fmt.Errorf("invalid port mapping %q (expected LOCAL:REMOTE)", raw)
		}
		leftRange := strings.Contains(left, "-")
		rightRange := strings.Contains(right, "-")
		if leftRange != rightRange {
			return 0, 0, 0, fmt.Errorf("invalid port spec %q: cannot combine single port and port range", raw)
		}
		if leftRange {
			ls, le, err := parsePortRange(left, raw)
			if err != nil {
				return 0, 0, 0, fmt.Errorf("invalid local port range in %q: %w", raw, err)
			}
			rs, re, err := parsePortRange(right, raw)
			if err != nil {
				return 0, 0, 0, fmt.Errorf("invalid remote port range in %q: %w", raw, err)
			}
			if le-ls != re-rs {
				return 0, 0, 0, fmt.Errorf("invalid port range mapping %q: local span (%d) does not match remote span (%d)", raw, le-ls+1, re-rs+1)
			}
			if ls == rs {
				return rs, re, 0, nil
			}
			return rs, re, ls, nil
		}
		lp, err := parsePortNum(left)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid local port in %q: %w", raw, err)
		}
		rp, err := parsePortNum(right)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid remote port in %q: %w", raw, err)
		}
		if lp == rp {
			return rp, rp, 0, nil
		}
		return rp, rp, lp, nil
	}
	if strings.Contains(s, "-") {
		sp, ep, err := parsePortRange(s, raw)
		if err != nil {
			return 0, 0, 0, err
		}
		return sp, ep, 0, nil
	}
	p, err := parsePortNum(s)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid port %q: %w", raw, err)
	}
	return p, p, 0, nil
}

func parsePortRange(part, raw string) (int, int, error) {
	left, right, ok := strings.Cut(part, "-")
	if !ok || strings.Contains(right, "-") {
		return 0, 0, fmt.Errorf("invalid port range %q (expected START-END)", raw)
	}
	sp, err := parsePortNum(left)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range start in %q: %w", raw, err)
	}
	ep, err := parsePortNum(right)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range end in %q: %w", raw, err)
	}
	if ep < sp {
		return 0, 0, fmt.Errorf("invalid port range %q: end port %d is less than start port %d", raw, ep, sp)
	}
	return sp, ep, nil
}

func parsePortNum(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("must be a number between 1 and 65535")
	}
	return n, nil
}

// Config is the persisted ~/.config/tunneler/ports.json schema.
type Config struct {
	Rules    []Rule `json:"rules,omitempty"`
	Revision string `json:"revision,omitempty"`
}

// ConfigStore manages file-locked reads and atomic writes of ports.json.
type ConfigStore struct {
	path string
}

// NewConfigStore creates a ConfigStore backed by path.
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

// Path returns the backing config file path.
func (s *ConfigStore) Path() string { return s.path }

// Load reads the current port mirror config. A missing file returns an empty Config.
func (s *ConfigStore) Load(ctx context.Context) (Config, error) {
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return Config{}, err
	}
	defer unlock()
	return readConfig(s.path)
}

// AddRules inserts or replaces rules in ports.json and returns the saved Config.
func (s *ConfigStore) AddRules(ctx context.Context, incoming ...Rule) (Config, error) {
	for _, r := range incoming {
		if err := r.Validate(); err != nil {
			return Config{}, err
		}
	}
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return Config{}, err
	}
	for _, r := range incoming {
		r.Peer = strings.TrimSpace(r.Peer)
		if r.LocalPort == r.StartPort {
			r.LocalPort = 0
		}
		r.ID = r.ShortID()
		k := r.Key()
		found := false
		for i := range cfg.Rules {
			if cfg.Rules[i].Key() == k {
				cfg.Rules[i] = r
				found = true
				break
			}
		}
		if !found {
			cfg.Rules = append(cfg.Rules, r)
		}
	}
	sortRules(cfg.Rules)
	cfg.Revision = rand.Text()
	if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// RemoveRules deletes matching rules for peer from ports.json. If removeAll is
// true, all rules for peer are removed.
func (s *ConfigStore) RemoveRules(ctx context.Context, peer string, targets []Rule, removeAll bool) (int, Config, error) {
	peerNorm := strings.ToLower(strings.TrimSpace(peer))
	if peerNorm == "" {
		return 0, Config{}, errors.New("peer is required")
	}
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return 0, Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return 0, Config{}, err
	}

	var kept []Rule
	removed := 0
	for _, existing := range cfg.Rules {
		if strings.ToLower(strings.TrimSpace(existing.Peer)) != peerNorm {
			kept = append(kept, existing)
			continue
		}
		if removeAll {
			removed++
			continue
		}
		matched := false
		for _, t := range targets {
			if existing.StartPort == t.StartPort && existing.EndPort == t.EndPort && existing.LocalPort == t.LocalPort {
				matched = true
				break
			}
		}
		if matched {
			removed++
			continue
		}
		kept = append(kept, existing)
	}
	if removed > 0 {
		cfg.Rules = kept
		cfg.Revision = rand.Text()
		if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
			return 0, Config{}, err
		}
	}
	return removed, cfg, nil
}

// RemoveTarget describes a parsed argument to "tunneler ports remove": either a
// short rule ID / prefix (e.g. "rule_4f8a2c") or a port specification (e.g. "9222",
// "5000-5999", or "15000-15999:5000-5999").
type RemoveTarget struct {
	Raw          string
	RuleID       string // non-empty when targeting a rule ID or prefix (lowercased, with "rule_" prefix)
	StartPort    int
	EndPort      int
	LocalPort    int
	ExactMapping bool // true when explicit local:remote was specified
}

// ParseRemoveTarget parses a rule ID (e.g. "rule_4f8a2c", unique prefix "rule_4f8a",
// or 6-char hex with letters "4f8a2c") or a port specification.
func ParseRemoveTarget(raw string) (RemoveTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return RemoveTarget{}, errors.New("rule ID or port specification cannot be empty")
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "rule_") {
		hexPart := lower[len("rule_"):]
		if len(hexPart) >= 2 && isHexString(hexPart) {
			return RemoveTarget{Raw: s, RuleID: lower}, nil
		}
		return RemoveTarget{}, fmt.Errorf("invalid rule ID %q (expected rule_<hex>)", raw)
	}
	if len(lower) == 6 && isHexString(lower) && hasHexLetter(lower) {
		return RemoveTarget{Raw: s, RuleID: "rule_" + lower}, nil
	}
	sp, ep, lp, err := ParsePortSpec(s)
	if err != nil {
		return RemoveTarget{}, fmt.Errorf("invalid rule ID or port specification %q: %w", raw, err)
	}
	return RemoveTarget{
		Raw:          s,
		StartPort:    sp,
		EndPort:      ep,
		LocalPort:    lp,
		ExactMapping: strings.Contains(s, ":"),
	}, nil
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasHexLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'f' {
			return true
		}
	}
	return false
}

// MatchRemoveTarget finds rules matching target.
//
// Rule ID targets match exact ShortIDs first, falling back to ShortID prefix
// matches. Explicit local:remote targets match rules with the exact same remote
// and local bounds. Bare port/range targets prefer exact 1:1 rules and otherwise
// match remapped/offset rules whose remote OR local bounds equal target.
// ambiguous is true whenever more than one rule matches.
func MatchRemoveTarget(rules []Rule, target RemoveTarget) (matches []Rule, ambiguous bool) {
	if target.RuleID != "" {
		var exact []Rule
		var prefix []Rule
		for _, r := range rules {
			id := strings.ToLower(r.ShortID())
			if id == target.RuleID {
				exact = append(exact, r)
			} else if strings.HasPrefix(id, target.RuleID) {
				prefix = append(prefix, r)
			}
		}
		if len(exact) > 0 {
			return exact, len(exact) > 1
		}
		return prefix, len(prefix) > 1
	}

	if target.ExactMapping {
		wantLocal := target.LocalPort
		if wantLocal == 0 {
			wantLocal = target.StartPort
		}
		for _, r := range rules {
			if r.StartPort == target.StartPort && r.EndPort == target.EndPort && r.EffectiveLocalPort() == wantLocal {
				matches = append(matches, r)
			}
		}
		return matches, len(matches) > 1
	}

	var exact []Rule
	var remapped []Rule
	for _, r := range rules {
		if r.Offset() == 0 {
			if r.StartPort == target.StartPort && r.EndPort == target.EndPort {
				exact = append(exact, r)
			}
			continue
		}
		remoteMatch := r.StartPort == target.StartPort && r.EndPort == target.EndPort
		localMatch := !r.Exclude && r.EffectiveLocalPort() == target.StartPort && r.LocalPortFor(r.EndPort) == target.EndPort
		if remoteMatch || localMatch {
			remapped = append(remapped, r)
		}
	}
	if len(exact) > 0 {
		return exact, len(exact) > 1
	}
	return remapped, len(remapped) > 1
}

// DeleteRules removes the exact rules identified by targets (matched by Rule.Key)
// from ports.json and returns the rules that were removed along with the saved Config.
func (s *ConfigStore) DeleteRules(ctx context.Context, targets []Rule) ([]Rule, Config, error) {
	if len(targets) == 0 {
		cfg, err := s.Load(ctx)
		return nil, cfg, err
	}
	want := make(map[string]bool, len(targets))
	for _, t := range targets {
		want[t.Key()] = true
	}
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return nil, Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return nil, Config{}, err
	}
	var kept []Rule
	var removed []Rule
	for _, existing := range cfg.Rules {
		if want[existing.Key()] {
			removed = append(removed, existing)
			continue
		}
		kept = append(kept, existing)
	}
	if len(removed) > 0 {
		cfg.Rules = kept
		cfg.Revision = rand.Text()
		if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
			return nil, Config{}, err
		}
	}
	return removed, cfg, nil
}

// DeletePeerRules removes every rule for peer from ports.json and returns the
// removed rules along with the saved Config.
func (s *ConfigStore) DeletePeerRules(ctx context.Context, peer string) ([]Rule, Config, error) {
	peerNorm := strings.ToLower(strings.TrimSpace(peer))
	if peerNorm == "" {
		return nil, Config{}, errors.New("peer is required")
	}
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return nil, Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return nil, Config{}, err
	}
	var kept []Rule
	var removed []Rule
	for _, existing := range cfg.Rules {
		if strings.ToLower(strings.TrimSpace(existing.Peer)) == peerNorm {
			removed = append(removed, existing)
			continue
		}
		kept = append(kept, existing)
	}
	if len(removed) > 0 {
		cfg.Rules = kept
		cfg.Revision = rand.Text()
		if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
			return nil, Config{}, err
		}
	}
	return removed, cfg, nil
}

func sortRules(rules []Rule) {
	slices.SortFunc(rules, func(a, b Rule) int {
		if c := strings.Compare(strings.ToLower(a.Peer), strings.ToLower(b.Peer)); c != 0 {
			return c
		}
		if a.Exclude != b.Exclude {
			if !a.Exclude {
				return -1
			}
			return 1
		}
		if a.StartPort != b.StartPort {
			return a.StartPort - b.StartPort
		}
		if a.EndPort != b.EndPort {
			return a.EndPort - b.EndPort
		}
		return a.LocalPort - b.LocalPort
	})
}

func readConfig(path string) (Config, error) {
	var cfg Config
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() {
		return cfg, fmt.Errorf("%s: ports config must be a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return cfg, fmt.Errorf("%s: ports config permissions must be 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	for i := range cfg.Rules {
		cfg.Rules[i].ID = cfg.Rules[i].ShortID()
	}
	return cfg, nil
}

// ActiveMirror describes a single mirrored (or conflicted) local port managed
// by the running tunneler serve daemon.
type ActiveMirror struct {
	Peer       string `json:"peer"`
	LocalPort  int    `json:"local_port"`
	RemotePort int    `json:"remote_port"`
	Process    string `json:"process,omitempty"`
	Rule       string `json:"rule,omitempty"`
	Status     string `json:"status"` // "mirrored", "conflict", "error"
	Error      string `json:"error,omitempty"`
}

// PeerStatus describes the daemon's connection state to a peer configured in ports.json.
type PeerStatus struct {
	Peer          string `json:"peer"`
	Address       string `json:"address,omitempty"`
	Connected     bool   `json:"connected"`
	ListenerCount int    `json:"listener_count"`
	Error         string `json:"error,omitempty"`
}

// RuntimeState is the live snapshot written atomically by Manager so CLI commands
// ("tunneler ports list", "tunneler serve status") can inspect active mirrors.
type RuntimeState struct {
	DaemonPID int            `json:"daemon_pid"`
	Revision  string         `json:"revision,omitempty"`
	UpdatedAt time.Time      `json:"updated_at"`
	Peers     []PeerStatus   `json:"peers,omitempty"`
	Mirrors   []ActiveMirror `json:"mirrors,omitempty"`
}

// IsDaemonAlive reports whether the RuntimeState belongs to a currently running process.
func (s RuntimeState) IsDaemonAlive() bool {
	if s.DaemonPID <= 0 {
		return false
	}
	return processAlive(s.DaemonPID)
}

// WriteRuntimeState atomically persists state to path with 0600 permissions.
func WriteRuntimeState(path string, state RuntimeState) error {
	return writeJSONAtomic(path, state, 0o600)
}

// ReadRuntimeState reads the last live state written by the daemon.
// Returns (zero, false, nil) if the file does not exist.
func ReadRuntimeState(path string) (RuntimeState, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return RuntimeState{}, false, nil
	}
	if err != nil {
		return RuntimeState{}, false, err
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return RuntimeState{}, false, err
	}
	return st, true, nil
}

func writeJSONAtomic(path string, v any, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(dir, ".ports-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func lockFile(ctx context.Context, path string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700)
	}
	lockPath := path + ".lock"
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: lock must be a regular file", lockPath)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	for {
		ok, err := tryFileLock(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		if ok {
			return func() { f.Close() }, nil
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
