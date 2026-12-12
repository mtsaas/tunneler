// Package localdns implements an unprivileged local split-DNS responder for
// tunneler serve, resolving peer-scoped wildcards (<peer>.<tld>, *.<peer>.<tld>)
// and optional custom hostname rules to paired peers' Tailscale IPs.
package localdns

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDomain is the default split-DNS suffix managed by tunneler.
	DefaultDomain = "tunneler"

	// DefaultUnixPort is the unprivileged loopback UDP/TCP port used on macOS and Linux.
	DefaultUnixPort = 15353

	// DefaultUnixListenAddr is the default loopback listener address on macOS and Linux.
	DefaultUnixListenAddr = "127.0.0.1:15353"

	// DefaultWindowsListenAddr is the default loopback listener address on Windows.
	// Windows NRPT rules require port 53, and 127.53.0.1 avoids colliding with
	// services bound to 127.0.0.1:53 while needing no runtime elevation.
	DefaultWindowsListenAddr = "127.53.0.1:53"

	// DefaultTTL is the DNS record TTL (seconds) for positive answers.
	// Kept short because lookups hit the local loopback responder (~µs) and
	// routes/peers may come and go dynamically.
	DefaultTTL = 2

	// NegativeTTL is the SOA negative caching TTL (seconds) for NXDOMAIN/NODATA.
	NegativeTTL = 2

	// SelfPeerName is the reserved peer target name for the local machine.
	SelfPeerName = "self"
)

// DefaultListenAddr returns the default loopback listen address for the current OS.
func DefaultListenAddr() string {
	return DefaultListenAddrForOS(runtime.GOOS)
}

// DefaultListenAddrForOS returns the default loopback listen address for goos.
func DefaultListenAddrForOS(goos string) string {
	if goos == "windows" {
		return DefaultWindowsListenAddr
	}
	return DefaultUnixListenAddr
}

// NormalizeDomain validates and normalizes a DNS suffix (e.g. "tunneler" or "dev.internal").
func NormalizeDomain(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, ".")
	if s == "" {
		return "", errors.New("domain cannot be empty")
	}
	if len(s) > 240 {
		return "", fmt.Errorf("domain %q exceeds maximum DNS length", raw)
	}
	if strings.Contains(s, "..") {
		return "", fmt.Errorf("invalid domain %q: empty label", raw)
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", fmt.Errorf("invalid DNS label %q in domain %q (use letters, digits, and hyphens)", label, raw)
		}
	}
	return s, nil
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// NormalizePeerLabel converts a peer name or hostname into a DNS-safe single
// label (e.g. "Mac Studio.local" -> "mac-studio"). Returns "" if no valid
// label characters remain.
func NormalizePeerLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	s = strings.TrimSuffix(s, ".local")
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// NormalizePattern validates and canonicalizes a custom DNS pattern under domain.
//
// Shorthand patterns without a dot (e.g. "studio") or single-label wildcards
// (e.g. "*.vantage") are automatically qualified with "."+domain. Multi-label
// patterns must already end with "."+domain so unrelated domains (like
// "api.example.com") are caught instead of silently suffixed.
func NormalizePattern(raw, domain string) (string, error) {
	normDomain, err := NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", errors.New("DNS pattern cannot be empty")
	}
	if s == "*" || s == "*." {
		return "", fmt.Errorf("invalid pattern %q: specify a hostname or wildcard under .%s (for example \"*.vantage.%s\")", raw, normDomain, normDomain)
	}

	wildcard := false
	rest := s
	if strings.HasPrefix(s, "*.") {
		wildcard = true
		rest = s[2:]
		if rest == "" {
			return "", fmt.Errorf("invalid wildcard pattern %q", raw)
		}
	}
	if strings.Contains(rest, "*") {
		return "", fmt.Errorf("invalid pattern %q: wildcard \"*\" is only allowed as the leftmost label (e.g. \"*.vantage.%s\")", raw, normDomain)
	}

	// Auto-qualify shorthand single-label inputs like "studio" or "*.vantage".
	if !strings.Contains(rest, ".") {
		if rest != normDomain {
			rest = rest + "." + normDomain
		}
	}

	// Require the pattern to stay strictly inside the managed domain suffix.
	if rest == normDomain {
		if !wildcard {
			return "", fmt.Errorf("pattern %q cannot match the bare domain .%s; add a subdomain label (e.g. \"studio.%s\" or \"*.%s\")", raw, normDomain, normDomain, normDomain)
		}
	} else if !strings.HasSuffix(rest, "."+normDomain) {
		return "", fmt.Errorf("pattern %q must be under .%s (for example %q)", raw, normDomain, raw+"."+normDomain)
	}

	if len(rest) > 253 {
		return "", fmt.Errorf("pattern %q exceeds maximum DNS length", raw)
	}
	for _, label := range strings.Split(rest, ".") {
		if !isValidDNSLabel(label) {
			return "", fmt.Errorf("invalid DNS label %q in pattern %q", label, raw)
		}
	}
	if wildcard {
		return "*." + rest, nil
	}
	return rest, nil
}

// ValidateListenAddr verifies that listenAddr binds strictly to loopback
// (127.0.0.0/8, ::1, or localhost) with a valid port (1-65535, or 0 for tests).
func ValidateListenAddr(listenAddr string, allowZeroPort bool) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("invalid DNS listen address %q: %w", listenAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 || (!allowZeroPort && port == 0) {
		return fmt.Errorf("invalid DNS port %q in %q (must be 1-65535)", portStr, listenAddr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Unmap().IsLoopback() {
		return fmt.Errorf("DNS listen address %q must use a loopback IP (such as 127.0.0.1)", listenAddr)
	}
	return nil
}

// Rule maps an exact hostname or wildcard pattern under the configured domain
// to a paired peer (or "self") or an explicit IP address.
type Rule struct {
	ID      string `json:"id,omitempty"`
	Pattern string `json:"pattern"`
	Peer    string `json:"peer,omitempty"`
	IP      string `json:"ip,omitempty"`
}

// IsWildcard reports whether r is a wildcard pattern ("*....").
func (r Rule) IsWildcard() bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Pattern)), "*.")
}

// Key returns the canonical deduplication key for r.
func (r Rule) Key() string {
	return strings.ToLower(strings.TrimSpace(r.Pattern))
}

// ShortID returns a stable, short identifier for r (e.g. "dns_3a91c0")
// derived deterministically from its normalized pattern.
func (r Rule) ShortID() string {
	sum := sha256.Sum256([]byte(r.Key()))
	return "dns_" + hex.EncodeToString(sum[:3])
}

// TargetDisplay returns a human-readable target label (peer name or literal IP).
func (r Rule) TargetDisplay() string {
	if strings.TrimSpace(r.Peer) != "" {
		return strings.TrimSpace(r.Peer)
	}
	return strings.TrimSpace(r.IP)
}

// Validate checks that r has a valid pattern under domain and exactly one target
// (Peer or IP).
func (r Rule) Validate(domain string) error {
	if _, err := NormalizePattern(r.Pattern, domain); err != nil {
		return err
	}
	peer := strings.TrimSpace(r.Peer)
	ipStr := strings.TrimSpace(r.IP)
	if peer == "" && ipStr == "" {
		return errors.New("either --to <peer> or --ip <address> is required")
	}
	if peer != "" && ipStr != "" {
		return errors.New("cannot specify both peer and explicit IP target")
	}
	if ipStr != "" {
		if _, err := netip.ParseAddr(ipStr); err != nil {
			return fmt.Errorf("invalid IP address %q", ipStr)
		}
	}
	return nil
}

// Config is the persisted ~/.config/tunneler/dns.json schema.
type Config struct {
	Domain   string `json:"domain,omitempty"`
	Listen   string `json:"listen,omitempty"`
	Rules    []Rule `json:"rules,omitempty"`
	Revision string `json:"revision,omitempty"`
}

// EffectiveDomain returns the normalized configured domain or DefaultDomain.
func (c Config) EffectiveDomain() string {
	if d, err := NormalizeDomain(c.Domain); err == nil {
		return d
	}
	return DefaultDomain
}

// EffectiveListen returns the configured listen address or DefaultListenAddr().
func (c Config) EffectiveListen() string {
	if s := strings.TrimSpace(c.Listen); s != "" {
		return s
	}
	return DefaultListenAddr()
}

// ConfigStore manages file-locked reads and atomic writes of dns.json.
type ConfigStore struct {
	path string
}

// NewConfigStore creates a ConfigStore backed by path.
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

// Path returns the backing file path.
func (s *ConfigStore) Path() string { return s.path }

// Load reads dns.json under a file lock. Missing file returns an empty Config.
func (s *ConfigStore) Load(ctx context.Context) (Config, error) {
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return Config{}, err
	}
	defer unlock()
	return readConfig(s.path)
}

// UpdateSettings updates domain and/or listen address in dns.json.
// Passing an empty string preserves the existing value (or default).
func (s *ConfigStore) UpdateSettings(ctx context.Context, domain, listen string) (Config, error) {
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(domain) != "" {
		norm, err := NormalizeDomain(domain)
		if err != nil {
			return Config{}, err
		}
		cfg.Domain = norm
	} else if cfg.Domain == "" {
		cfg.Domain = DefaultDomain
	}
	if strings.TrimSpace(listen) != "" {
		if err := ValidateListenAddr(listen, false); err != nil {
			return Config{}, err
		}
		cfg.Listen = strings.TrimSpace(listen)
	} else if cfg.Listen == "" {
		cfg.Listen = DefaultListenAddr()
	}
	cfg.Revision = newRevision()
	if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// AddRules upserts one or more rules into dns.json keyed by normalized pattern.
func (s *ConfigStore) AddRules(ctx context.Context, rules ...Rule) (Config, error) {
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return Config{}, err
	}
	domain := cfg.EffectiveDomain()
	index := make(map[string]int, len(cfg.Rules))
	for i, r := range cfg.Rules {
		index[r.Key()] = i
	}
	for _, r := range rules {
		normPattern, err := NormalizePattern(r.Pattern, domain)
		if err != nil {
			return Config{}, err
		}
		r.Pattern = normPattern
		r.Peer = strings.TrimSpace(r.Peer)
		r.IP = strings.TrimSpace(r.IP)
		if r.IP != "" {
			if ip, err := netip.ParseAddr(r.IP); err == nil {
				r.IP = ip.Unmap().String()
			}
		}
		if err := r.Validate(domain); err != nil {
			return Config{}, err
		}
		r.ID = r.ShortID()
		if existingIdx, ok := index[r.Key()]; ok {
			cfg.Rules[existingIdx] = r
		} else {
			index[r.Key()] = len(cfg.Rules)
			cfg.Rules = append(cfg.Rules, r)
		}
	}
	sortRules(cfg.Rules)
	cfg.Revision = newRevision()
	if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// DeleteRules removes the specified rules (matched by canonical pattern key).
func (s *ConfigStore) DeleteRules(ctx context.Context, targets []Rule) ([]Rule, Config, error) {
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return nil, Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return nil, Config{}, err
	}
	removeKeys := make(map[string]bool, len(targets))
	for _, t := range targets {
		removeKeys[t.Key()] = true
	}
	var removed, kept []Rule
	for _, r := range cfg.Rules {
		if removeKeys[r.Key()] {
			removed = append(removed, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(removed) == 0 {
		return nil, cfg, nil
	}
	cfg.Rules = kept
	sortRules(cfg.Rules)
	cfg.Revision = newRevision()
	if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
		return nil, Config{}, err
	}
	return removed, cfg, nil
}

// DeletePeerRules removes all custom DNS rules targeting peer.
func (s *ConfigStore) DeletePeerRules(ctx context.Context, peer string) ([]Rule, Config, error) {
	unlock, err := lockFile(ctx, s.path)
	if err != nil {
		return nil, Config{}, err
	}
	defer unlock()

	cfg, err := readConfig(s.path)
	if err != nil {
		return nil, Config{}, err
	}
	target := strings.TrimSpace(peer)
	var removed, kept []Rule
	for _, r := range cfg.Rules {
		if strings.EqualFold(strings.TrimSpace(r.Peer), target) {
			removed = append(removed, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(removed) == 0 {
		return nil, cfg, nil
	}
	cfg.Rules = kept
	sortRules(cfg.Rules)
	cfg.Revision = newRevision()
	if err := writeJSONAtomic(s.path, cfg, 0o600); err != nil {
		return nil, Config{}, err
	}
	return removed, cfg, nil
}

// RemoveTarget represents a parsed argument to "tunneler dns remove".
type RemoveTarget struct {
	Raw     string
	RuleID  string
	Pattern string
}

// ParseRemoveTarget parses a rule ID (dns_xxxxxx) or hostname/wildcard pattern.
func ParseRemoveTarget(raw, domain string) (RemoveTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return RemoveTarget{}, errors.New("remove target cannot be empty")
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "dns_") {
		hexPart := strings.TrimPrefix(lower, "dns_")
		if len(hexPart) < 3 || len(hexPart) > 16 || !isHexString(hexPart) {
			return RemoveTarget{}, fmt.Errorf("invalid DNS rule ID %q", raw)
		}
		return RemoveTarget{Raw: raw, RuleID: lower}, nil
	}
	pattern, err := NormalizePattern(s, domain)
	if err != nil {
		// Still allow matching an already-stored pattern from another domain if
		// the user previously switched domains.
		cleaned := strings.ToLower(strings.TrimSuffix(s, "."))
		if strings.Contains(cleaned, ".") {
			return RemoveTarget{Raw: raw, Pattern: cleaned}, nil
		}
		return RemoveTarget{}, err
	}
	return RemoveTarget{Raw: raw, Pattern: pattern}, nil
}

// MatchRemoveTarget returns all rules matching target and whether the match is ambiguous.
func MatchRemoveTarget(rules []Rule, target RemoveTarget) (matches []Rule, ambiguous bool) {
	if target.RuleID != "" {
		for _, r := range rules {
			id := strings.ToLower(r.ShortID())
			if id == target.RuleID {
				return []Rule{r}, false
			}
			if strings.HasPrefix(id, target.RuleID) {
				matches = append(matches, r)
			}
		}
		return matches, len(matches) > 1
	}
	for _, r := range rules {
		if strings.EqualFold(r.Pattern, target.Pattern) {
			matches = append(matches, r)
		}
	}
	return matches, len(matches) > 1
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sortRules(rules []Rule) {
	slices.SortFunc(rules, func(a, b Rule) int {
		return strings.Compare(a.Key(), b.Key())
	})
}

func newRevision() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return "rev_" + hex.EncodeToString(buf[:])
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
		return cfg, fmt.Errorf("%s: DNS config must be a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return cfg, fmt.Errorf("%s: DNS config permissions must be 0600", path)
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

// PeerZone describes an automatic peer-scoped wildcard zone (<peer>.<tld> and
// *.<peer>.<tld>) exposed by the local DNS responder.
type PeerZone struct {
	Label    string   `json:"label"`
	Pattern  string   `json:"pattern"`
	Peer     string   `json:"peer"`
	Self     bool     `json:"self,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Conflict bool     `json:"conflict,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// ResolvedRule describes a custom DNS rule with its currently resolved target IPs.
type ResolvedRule struct {
	ID      string   `json:"id"`
	Pattern string   `json:"pattern"`
	Peer    string   `json:"peer,omitempty"`
	IP      string   `json:"ip,omitempty"`
	IPs     []string `json:"ips,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// RuntimeState is the live snapshot written atomically by Manager so CLI
// commands ("tunneler dns status", "tunneler dns list", "tunneler serve status")
// can inspect the running DNS responder without extra network calls.
type RuntimeState struct {
	DaemonPID int            `json:"daemon_pid"`
	Revision  string         `json:"revision,omitempty"`
	UpdatedAt time.Time      `json:"updated_at"`
	Domain    string         `json:"domain"`
	Listen    string         `json:"listen"`
	Running   bool           `json:"running"`
	Error     string         `json:"error,omitempty"`
	PeerZones []PeerZone     `json:"peer_zones,omitempty"`
	Rules     []ResolvedRule `json:"rules,omitempty"`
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
	f, err := os.CreateTemp(dir, ".dns-tmp-*")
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
