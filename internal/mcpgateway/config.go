// Package mcpgateway exposes MCP servers configured on an enrolled machine to
// paired machines over Tailnet mutual TLS (authpeer). It bridges stdio,
// Streamable HTTP, and legacy SSE MCP servers, handles MCP OAuth 2.1 + PKCE
// authentication on the enrolled machine, and provides both a zero-daemon stdio
// client shim and a local Streamable HTTP proxy on unenrolled machines.
package mcpgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// DefaultProxyPort is the local TCP port used by "tunneler mcp proxy" on the
// unenrolled machine.
const DefaultProxyPort = 41921

// Config is the on-disk schema for ~/.config/tunneler/mcp.json.
type Config struct {
	MCPServers map[string]ServerConfig `json:"mcpServers"`
}

// ServerConfig describes one MCP server hosted on the enrolled machine.
// Exactly one of Command (stdio) or URL (HTTP / Streamable HTTP / SSE) is set.
type ServerConfig struct {
	// Stdio backend fields.
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Cwd     string            `json:"cwd,omitempty"`

	// HTTP / Streamable HTTP / SSE backend fields.
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Transport string            `json:"transport,omitempty"` // "", "http", "streamable-http", "sse"
	OAuth     *OAuthConfig      `json:"oauth,omitempty"`

	// Optional metadata.
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
}

// OAuthConfig holds optional overrides for MCP OAuth 2.1 authentication on
// HTTP/SSE MCP servers. When omitted, endpoints and client registration are
// auto-discovered via RFC 9728, RFC 8414, and RFC 7591.
type OAuthConfig struct {
	ClientID     string   `json:"client_id,omitempty"`
	ClientSecret string   `json:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	AuthURL      string   `json:"auth_url,omitempty"`
	TokenURL     string   `json:"token_url,omitempty"`
	RedirectPort int      `json:"redirect_port,omitempty"`
}

// Kind returns "stdio" or "http".
func (s ServerConfig) Kind() string {
	if strings.TrimSpace(s.URL) != "" {
		return "http"
	}
	return "stdio"
}

// EffectiveTransport returns "stdio", "sse", or "http".
func (s ServerConfig) EffectiveTransport() string {
	if s.Kind() == "stdio" {
		return "stdio"
	}
	if strings.EqualFold(strings.TrimSpace(s.Transport), "sse") {
		return "sse"
	}
	return "http"
}

// HasStaticAuth reports whether Headers already carries an Authorization header.
func (s ServerConfig) HasStaticAuth() bool {
	for k, v := range s.Headers {
		if strings.EqualFold(strings.TrimSpace(k), "Authorization") && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// Validate checks that s defines a valid stdio or HTTP MCP server.
func (s ServerConfig) Validate() error {
	hasCmd := strings.TrimSpace(s.Command) != ""
	hasURL := strings.TrimSpace(s.URL) != ""
	if hasCmd == hasURL {
		return errors.New("MCP server must specify either command or url (not both)")
	}
	if hasURL {
		u, err := url.Parse(strings.TrimSpace(s.URL))
		if err != nil {
			return fmt.Errorf("invalid MCP server URL %q: %w", s.URL, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("MCP server URL %q must use http:// or https://", s.URL)
		}
		if u.Host == "" {
			return fmt.Errorf("MCP server URL %q has no host", s.URL)
		}
		switch strings.ToLower(strings.TrimSpace(s.Transport)) {
		case "", "http", "streamable-http", "streamable_http", "sse":
		default:
			return fmt.Errorf("unsupported MCP transport %q (want http, streamable-http, or sse)", s.Transport)
		}
	}
	if s.OAuth != nil && s.OAuth.RedirectPort < 0 || (s.OAuth != nil && s.OAuth.RedirectPort > 65535) {
		return fmt.Errorf("invalid oauth redirect_port %d", s.OAuth.RedirectPort)
	}
	return nil
}

// ValidateName ensures an MCP server name is safe for URL path segments and
// client config keys.
func ValidateName(name string) error {
	if name == "" {
		return errors.New("MCP server name is required")
	}
	if len(name) > 128 {
		return fmt.Errorf("MCP server name %q is too long", name)
	}
	if name == "." || name == ".." || strings.Contains(name, "..") || name == "servers" {
		return fmt.Errorf("invalid MCP server name %q", name)
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("invalid MCP server name %q: only letters, digits, '-', '_', and '.' are allowed", name)
		}
	}
	return nil
}

// ConfigStore persists MCP server definitions in a private 0600 JSON file
// coordinated by an OS file lock so changes take effect immediately on a
// running "tunneler auth serve".
type ConfigStore struct {
	path string
}

// NewConfigStore returns a ConfigStore backed by path.
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

// Path returns the filesystem path of mcp.json.
func (s *ConfigStore) Path() string { return s.path }

// Load reads the current MCP server configuration. A missing file returns an
// empty Config with no error.
func (s *ConfigStore) Load(ctx context.Context) (Config, error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return Config{}, err
	}
	defer unlock()
	return readConfigFile(s.path)
}

// Get returns a single configured MCP server by name.
func (s *ConfigStore) Get(ctx context.Context, name string) (ServerConfig, bool, error) {
	cfg, err := s.Load(ctx)
	if err != nil {
		return ServerConfig{}, false, err
	}
	srv, ok := cfg.MCPServers[name]
	return srv, ok, nil
}

// Set adds or replaces an MCP server entry after validating it.
func (s *ConfigStore) Set(ctx context.Context, name string, srv ServerConfig) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if err := srv.Validate(); err != nil {
		return err
	}
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return err
	}
	defer unlock()
	cfg, err := readConfigFile(s.path)
	if err != nil {
		return err
	}
	if cfg.MCPServers == nil {
		cfg.MCPServers = map[string]ServerConfig{}
	}
	cfg.MCPServers[name] = srv
	return writePrivateJSON(s.path, cfg)
}

// Merge adds multiple servers into the store. When overwrite is false, existing
// entries are preserved and listed in skipped.
func (s *ConfigStore) Merge(ctx context.Context, incoming map[string]ServerConfig, overwrite bool) (added, updated, skipped []string, err error) {
	for name, srv := range incoming {
		if err := ValidateName(name); err != nil {
			return nil, nil, nil, err
		}
		if err := srv.Validate(); err != nil {
			return nil, nil, nil, fmt.Errorf("server %q: %w", name, err)
		}
	}
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return nil, nil, nil, err
	}
	defer unlock()
	cfg, err := readConfigFile(s.path)
	if err != nil {
		return nil, nil, nil, err
	}
	if cfg.MCPServers == nil {
		cfg.MCPServers = map[string]ServerConfig{}
	}
	names := make([]string, 0, len(incoming))
	for name := range incoming {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		_, exists := cfg.MCPServers[name]
		if exists && !overwrite {
			skipped = append(skipped, name)
			continue
		}
		cfg.MCPServers[name] = incoming[name]
		if exists {
			updated = append(updated, name)
		} else {
			added = append(added, name)
		}
	}
	if len(added) > 0 || len(updated) > 0 {
		if err := writePrivateJSON(s.path, cfg); err != nil {
			return nil, nil, nil, err
		}
	}
	return added, updated, skipped, nil
}

// Remove deletes an MCP server entry by name.
func (s *ConfigStore) Remove(ctx context.Context, name string) (bool, error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return false, err
	}
	defer unlock()
	cfg, err := readConfigFile(s.path)
	if err != nil {
		return false, err
	}
	if _, ok := cfg.MCPServers[name]; !ok {
		return false, nil
	}
	delete(cfg.MCPServers, name)
	if err := writePrivateJSON(s.path, cfg); err != nil {
		return false, err
	}
	return true, nil
}

func readConfigFile(path string) (Config, error) {
	var cfg Config
	data, exists, err := readPrivateFile(path, "MCP config")
	if err != nil || !exists {
		if cfg.MCPServers == nil {
			cfg.MCPServers = map[string]ServerConfig{}
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.MCPServers == nil {
		cfg.MCPServers = map[string]ServerConfig{}
	}
	return cfg, nil
}

func readPrivateFile(path, label string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s: %s must be a regular file", path, label)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, false, fmt.Errorf("%s: %s permissions must be 0600", path, label)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func writePrivateJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".mcp-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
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

func lockStateFile(ctx context.Context, path string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	lockPath := path + ".lock"
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: state lock must be a regular file", lockPath)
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
