// Package httpsroute provides a lightweight stdlib HTTPS reverse proxy,
// domain-constrained local CA, cross-peer route discovery, and OS trust/port-443
// hooks for tunneler serve.
package httpsroute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mtsaas/tunneler/internal/localdns"
)

const (
	configVersion = 1

	// DefaultHTTPSPort is the standard HTTPS port exposed when permitted (or via
	// the macOS port-443 LaunchDaemon forwarder).
	DefaultHTTPSPort = 443

	// DefaultFallbackPort is the unprivileged loopback/Tailscale port used by
	// tunneler serve when binding port 443 directly is not permitted.
	DefaultFallbackPort = 15443

	// DefaultFallbackListenAddr is the loopback address the macOS port-443
	// forwarder targets.
	DefaultFallbackListenAddr = "127.0.0.1:15443"
)

// Config is the persisted HTTPS route configuration stored in routes.json.
type Config struct {
	Version   int     `json:"version"`
	Revision  int64   `json:"revision"`
	Listen    string  `json:"listen,omitempty"`
	PeersOnly bool    `json:"peers_only,omitempty"`
	Routes    []Route `json:"routes,omitempty"`
}

// Route maps a subdomain (or full hostname under .<domain>) on this machine to
// a local HTTP or HTTPS upstream target.
type Route struct {
	Name             string    `json:"name"`
	Target           string    `json:"target"`
	PID              int       `json:"pid,omitempty"`
	PreserveHost     *bool     `json:"preserve_host,omitempty"`
	InsecureUpstream bool      `json:"insecure_upstream,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitempty"`
}

// ShouldPreserveHost reports whether incoming Host headers should be forwarded
// verbatim to the upstream (defaults to true).
func (r Route) ShouldPreserveHost() bool {
	if r.PreserveHost == nil {
		return true
	}
	return *r.PreserveHost
}

// FullHost returns the full DNS hostname served by this route for a machine
// with the given peerLabel and split-DNS domain.
func (r Route) FullHost(peerLabel, domain string) string {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Name)), ".")
	dom, err := localdns.NormalizeDomain(domain)
	if err != nil {
		dom = localdns.DefaultDomain
	}
	if name == "" {
		return ""
	}
	if strings.HasSuffix(name, "."+dom) {
		return name
	}
	label := localdns.NormalizePeerLabel(peerLabel)
	if label == "" {
		return name + "." + dom
	}
	return name + "." + label + "." + dom
}

// PublicURL returns the user-facing HTTPS URL for this route.
func (r Route) PublicURL(peerLabel, domain string, publicPort int) string {
	host := r.FullHost(peerLabel, domain)
	if host == "" {
		return ""
	}
	if publicPort <= 0 || publicPort == DefaultHTTPSPort {
		return "https://" + host
	}
	return fmt.Sprintf("https://%s:%d", host, publicPort)
}

// RuntimeState is written atomically to routes-state.json by tunneler serve.
type RuntimeState struct {
	DaemonPID       int           `json:"daemon_pid"`
	Running         bool          `json:"running"`
	ListenAddrs     []string      `json:"listen_addrs,omitempty"`
	PublicPort      int           `json:"public_port,omitempty"`
	ProxyPort       int           `json:"proxy_port,omitempty"`
	ForwarderActive bool          `json:"forwarder_active,omitempty"`
	HasLocal443     bool          `json:"has_local_443,omitempty"`
	Domain          string        `json:"domain,omitempty"`
	PeerLabel       string        `json:"peer_label,omitempty"`
	CAFingerprint   string        `json:"ca_fingerprint,omitempty"`
	CABundlePath    string        `json:"ca_bundle_path,omitempty"`
	Revision        int64         `json:"revision"`
	Routes          []ActiveRoute `json:"routes,omitempty"`
	Error           string        `json:"error,omitempty"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

// ActiveRoute is the live status of a configured route reported in
// routes-state.json and over /v1/routes/list.
type ActiveRoute struct {
	Name             string `json:"name"`
	Host             string `json:"host"`
	URL              string `json:"url"`
	Target           string `json:"target"`
	PID              int    `json:"pid,omitempty"`
	PreserveHost     bool   `json:"preserve_host"`
	InsecureUpstream bool   `json:"insecure_upstream,omitempty"`
	Status           string `json:"status"` // "up", "down"
	Error            string `json:"error,omitempty"`
}

// NormalizeRouteName validates and canonicalizes a route name.
//
// Users typically pass a short subdomain like "slot2" or "api.slot2", which
// resolves to "slot2.<peer>.<domain>". Passing "<subname>.<self>.<domain>"
// normalizes back to "<subname>" so routes stay portable. Passing another FQDN
// under ".<domain>" (such as "vantage.tunneler") is preserved as-is so custom
// DNS aliases can terminate HTTPS on this machine as well.
func NormalizeRouteName(raw, peerLabel, domain string) (string, error) {
	dom, err := localdns.NormalizeDomain(domain)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("route name is required")
	}
	if strings.Contains(s, "://") || strings.Contains(s, "/") {
		return "", fmt.Errorf("route name %q must be a hostname or subdomain, not a URL", raw)
	}
	if strings.Contains(s, "*") {
		return "", fmt.Errorf("route name %q cannot contain wildcards", raw)
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || s == dom {
		return "", fmt.Errorf("route name %q must include a subdomain label", raw)
	}
	if err := validateDNSLabels(s); err != nil {
		return "", fmt.Errorf("invalid route name %q: %w", raw, err)
	}

	selfLabel := localdns.NormalizePeerLabel(peerLabel)
	if selfLabel != "" {
		selfSuffix := "." + selfLabel + "." + dom
		if strings.HasSuffix(s, selfSuffix) {
			trimmed := strings.TrimSuffix(s, selfSuffix)
			if trimmed == "" {
				return "", fmt.Errorf("route name %q must include a subdomain before %s", raw, selfSuffix)
			}
			return trimmed, nil
		}
		if s == selfLabel+"."+dom {
			return "", fmt.Errorf("route name %q must include a subdomain before .%s.%s", raw, selfLabel, dom)
		}
	}

	// Reject names containing dots that look like another TLD outside .<domain>
	// only if they aren't intended as multi-level subdomains (e.g. "api.slot2"
	// is valid and becomes "api.slot2.<self>.<domain>").
	return s, nil
}

func validateDNSLabels(name string) error {
	if len(name) > 253 {
		return errors.New("hostname exceeds 253 characters")
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid label %q", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return fmt.Errorf("invalid character %q in label %q", c, label)
			}
			if (i == 0 || i == len(label)-1) && c == '-' {
				return fmt.Errorf("label %q cannot start or end with '-'", label)
			}
		}
	}
	return nil
}

// NormalizeTarget parses a port number ("5373"), host:port ("127.0.0.1:5373"),
// or HTTP/HTTPS URL ("https://127.0.0.1:17200") into a canonical upstream URL.
func NormalizeTarget(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("target port or URL is required")
	}

	// Bare port shorthand: "5373" -> "http://127.0.0.1:5373"
	if p, err := strconv.Atoi(s); err == nil {
		if p < 1 || p > 65535 {
			return "", fmt.Errorf("target port must be between 1 and 65535, not %d", p)
		}
		return fmt.Sprintf("http://127.0.0.1:%d", p), nil
	}

	// If no scheme, assume http://host:port
	if !strings.Contains(s, "://") {
		if strings.HasPrefix(s, ":") {
			p, err := strconv.Atoi(strings.TrimPrefix(s, ":"))
			if err != nil || p < 1 || p > 65535 {
				return "", fmt.Errorf("invalid target port %q", raw)
			}
			return fmt.Sprintf("http://127.0.0.1:%d", p), nil
		}
		s = "http://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid target %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("target scheme must be http or https, not %q", u.Scheme)
	}
	if u.User != nil {
		return "", errors.New("target URL must not contain credentials")
	}
	if u.Host == "" {
		return "", fmt.Errorf("target %q is missing a host", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("target %q must not contain query parameters or fragments", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("target %q must not contain a path (got %q)", raw, u.Path)
	}

	host := u.Hostname()
	portStr := u.Port()
	if host == "" {
		return "", fmt.Errorf("target %q is missing a host", raw)
	}
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid target port %q in %q", portStr, raw)
		}
		return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(p))), nil
	}
	if strings.Contains(host, ":") {
		return fmt.Sprintf("%s://[%s]", scheme, host), nil
	}
	return fmt.Sprintf("%s://%s", scheme, host), nil
}

// IsLoopbackHost reports whether host is localhost or a loopback IP literal.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

// ValidateListenAddr verifies an explicit HTTPS proxy listen host:port.
func ValidateListenAddr(raw string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid --listen %q (expected host:port): %w", raw, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("invalid port %q in --listen %q", portStr, raw)
	}
	if host == "" {
		return errors.New("--listen must bind an explicit loopback or Tailscale IP, not wildcard")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("--listen host %q must be an IP address", host)
	}
	if ip.IsUnspecified() {
		return errors.New("--listen must not bind 0.0.0.0 or :: (use a loopback or Tailscale IP)")
	}
	return nil
}

// ConfigStore persists routes.json with file locking and atomic writes.
type ConfigStore struct {
	path string
}

// NewConfigStore returns a ConfigStore backed by path.
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

// Path returns the backing config file path.
func (s *ConfigStore) Path() string { return s.path }

// Load reads routes.json, returning a default empty Config if it does not exist.
func (s *ConfigStore) Load(ctx context.Context) (Config, error) {
	lock, err := lockFile(ctx, s.path+".lock")
	if err != nil {
		return Config{}, err
	}
	defer unlockFile(lock)
	return s.loadUnlocked()
}

func (s *ConfigStore) loadUnlocked() (Config, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{Version: configVersion}, nil
	}
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse routes config %s: %w", s.path, err)
	}
	if cfg.Version == 0 {
		cfg.Version = configVersion
	}
	return cfg, nil
}

func (s *ConfigStore) saveUnlocked(cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	cfg.Version = configVersion
	slices.SortFunc(cfg.Routes, func(a, b Route) int {
		return strings.Compare(a.Name, b.Name)
	})
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".routes-config-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, s.path)
}

// UpsertRoute adds or updates a route by canonical name.
func (s *ConfigStore) UpsertRoute(ctx context.Context, route Route) (Config, bool, error) {
	if strings.TrimSpace(route.Name) == "" {
		return Config{}, false, errors.New("route name is required")
	}
	target, err := NormalizeTarget(route.Target)
	if err != nil {
		return Config{}, false, err
	}
	route.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(route.Name)), ".")
	route.Target = target
	if route.CreatedAt.IsZero() {
		route.CreatedAt = time.Now().UTC()
	}

	lock, err := lockFile(ctx, s.path+".lock")
	if err != nil {
		return Config{}, false, err
	}
	defer unlockFile(lock)

	cfg, err := s.loadUnlocked()
	if err != nil {
		return Config{}, false, err
	}
	replaced := false
	for i := range cfg.Routes {
		if strings.EqualFold(cfg.Routes[i].Name, route.Name) {
			cfg.Routes[i] = route
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Routes = append(cfg.Routes, route)
	}
	cfg.Revision++
	if err := s.saveUnlocked(cfg); err != nil {
		return Config{}, false, err
	}
	return cfg, replaced, nil
}

// NormalizeRouteLookupKey extracts a lowercased route name or hostname from a
// user-supplied route identifier, stripping optional URL schemes ("https://",
// "http://", "//"), port numbers, and paths.
func NormalizeRouteLookupKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"), strings.HasPrefix(lower, "http://"):
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	case strings.HasPrefix(lower, "//"):
		if u, err := url.Parse("https:" + s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	default:
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
			s = host
		}
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// RemoveRoutes removes routes matching names (or all routes if removeAll is true).
// Names may be the stored route name ("slot2"), full host
// ("slot2.clarks-mac-studio.tunneler"), or full URL
// ("https://slot2.clarks-mac-studio.tunneler").
func (s *ConfigStore) RemoveRoutes(ctx context.Context, names []string, removeAll bool, peerLabel, domain string) (Config, []Route, error) {
	lock, err := lockFile(ctx, s.path+".lock")
	if err != nil {
		return Config{}, nil, err
	}
	defer unlockFile(lock)

	cfg, err := s.loadUnlocked()
	if err != nil {
		return Config{}, nil, err
	}

	if removeAll {
		removed := append([]Route(nil), cfg.Routes...)
		if len(removed) == 0 {
			return cfg, nil, nil
		}
		cfg.Routes = nil
		cfg.Revision++
		if err := s.saveUnlocked(cfg); err != nil {
			return Config{}, nil, err
		}
		return cfg, removed, nil
	}

	want := make(map[string]struct{}, len(names))
	for _, raw := range names {
		key := NormalizeRouteLookupKey(raw)
		if key == "" {
			continue
		}
		want[key] = struct{}{}
		if norm, err := NormalizeRouteName(key, peerLabel, domain); err == nil {
			want[norm] = struct{}{}
		}
	}

	var kept []Route
	var removed []Route
	for _, r := range cfg.Routes {
		nameKey := strings.ToLower(r.Name)
		hostKey := strings.ToLower(r.FullHost(peerLabel, domain))
		_, matchName := want[nameKey]
		_, matchHost := want[hostKey]
		if matchName || matchHost {
			removed = append(removed, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(removed) == 0 {
		return cfg, nil, nil
	}
	cfg.Routes = kept
	cfg.Revision++
	if err := s.saveUnlocked(cfg); err != nil {
		return Config{}, nil, err
	}
	return cfg, removed, nil
}

// PruneDeadPIDs removes any route whose PID > 0 is no longer alive according to aliveFn.
func (s *ConfigStore) PruneDeadPIDs(ctx context.Context, aliveFn func(int) bool) (Config, []Route, error) {
	if aliveFn == nil {
		aliveFn = ProcessAlive
	}
	lock, err := lockFile(ctx, s.path+".lock")
	if err != nil {
		return Config{}, nil, err
	}
	defer unlockFile(lock)

	cfg, err := s.loadUnlocked()
	if err != nil {
		return Config{}, nil, err
	}
	var kept []Route
	var pruned []Route
	for _, r := range cfg.Routes {
		if r.PID > 0 && !aliveFn(r.PID) {
			pruned = append(pruned, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(pruned) == 0 {
		return cfg, nil, nil
	}
	cfg.Routes = kept
	cfg.Revision++
	if err := s.saveUnlocked(cfg); err != nil {
		return Config{}, nil, err
	}
	return cfg, pruned, nil
}

// ReadRuntimeState reads routes-state.json. Returns os.ErrNotExist if absent.
func ReadRuntimeState(path string) (RuntimeState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return RuntimeState{}, err
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return RuntimeState{}, err
	}
	return st, nil
}

// WriteRuntimeState atomically writes routes-state.json.
func WriteRuntimeState(path string, st RuntimeState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".routes-state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
