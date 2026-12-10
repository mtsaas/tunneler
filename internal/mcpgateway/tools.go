package mcpgateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// ToolInfo describes an AI client tool whose MCP config tunneler can import
// from or sync to.
type ToolInfo struct {
	ID              string // "claude", "claude-desktop", "cursor", "codex", "antigravity"
	Label           string
	ConfigPath      string
	Format          string   // "json" or "toml"
	DetectDir       string   // parent/sibling dir indicating the tool is installed
	ExtraDetectDirs []string // additional dirs indicating the tool is installed
}

// KnownTools returns the standard AI client config locations for the current OS.
func KnownTools() ([]ToolInfo, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return KnownToolsForHome(home, runtime.GOOS, os.Getenv("APPDATA")), nil
}

// KnownToolsForHome returns the standard AI client config locations under home.
func KnownToolsForHome(home, goos, appData string) []ToolInfo {
	var claudeDesktopPath string
	switch goos {
	case "darwin":
		claudeDesktopPath = filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	case "windows":
		base := appData
		if base == "" {
			base = filepath.Join(home, "AppData", "Roaming")
		}
		claudeDesktopPath = filepath.Join(base, "Claude", "claude_desktop_config.json")
	default:
		claudeDesktopPath = filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
	}

	agyConfigPath := filepath.Join(home, ".gemini", "config", "mcp_config.json")
	tools := []ToolInfo{
		{
			ID:         "claude",
			Label:      "Claude Code",
			ConfigPath: filepath.Join(home, ".claude.json"),
			Format:     "json",
			DetectDir:  filepath.Join(home, ".claude"),
		},
		{
			ID:         "codex",
			Label:      "Codex",
			ConfigPath: filepath.Join(home, ".codex", "config.toml"),
			Format:     "toml",
			DetectDir:  filepath.Join(home, ".codex"),
		},
		{
			ID:         "cursor",
			Label:      "Cursor",
			ConfigPath: filepath.Join(home, ".cursor", "mcp.json"),
			Format:     "json",
			DetectDir:  filepath.Join(home, ".cursor"),
		},
		{
			ID:         "claude-desktop",
			Label:      "Claude Desktop",
			ConfigPath: claudeDesktopPath,
			Format:     "json",
			DetectDir:  filepath.Dir(claudeDesktopPath),
		},
		{
			ID:         "antigravity",
			Label:      "Antigravity",
			ConfigPath: agyConfigPath,
			Format:     "json",
			DetectDir:  filepath.Join(home, ".gemini", "config"),
			ExtraDetectDirs: []string{
				filepath.Join(home, ".gemini", "antigravity"),
				filepath.Join(home, ".gemini", "antigravity-cli"),
			},
		},
	}

	// T3 Code runs Antigravity with per-provider config dirs under
	// ~/.t3/userdata/providers/antigravity/<hash>/config/mcp_config.json.
	// When ~/.gemini/config/mcp_config.json already existed, T3 Code symlinks
	// to it (deduplicated below); otherwise it maintains a standalone file that
	// should also be synced.
	canonicalAgyPath := canonicalPath(agyConfigPath)
	t3Pattern := filepath.Join(home, ".t3", "userdata", "providers", "antigravity", "*", "config")
	if dirs, err := filepath.Glob(t3Pattern); err == nil {
		slices.Sort(dirs)
		seen := map[string]bool{canonicalAgyPath: true}
		for _, dir := range dirs {
			info, err := os.Stat(dir)
			if err != nil || !info.IsDir() {
				continue
			}
			cfgPath := filepath.Join(dir, "mcp_config.json")
			canon := canonicalPath(cfgPath)
			if seen[canon] {
				continue
			}
			seen[canon] = true
			tools = append(tools, ToolInfo{
				ID:         "antigravity",
				Label:      "Antigravity (T3 Code)",
				ConfigPath: cfgPath,
				Format:     "json",
				DetectDir:  dir,
			})
		}
	}

	return tools
}

func canonicalPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Clean(filepath.Join(resolvedDir, filepath.Base(p)))
	}
	return filepath.Clean(p)
}

func normalizeToolID(id string) string {
	norm := strings.ToLower(strings.TrimSpace(id))
	switch norm {
	case "claude-code", "claudecode":
		return "claude"
	case "claudedesktop":
		return "claude-desktop"
	case "agy", "antigravity-cli":
		return "antigravity"
	default:
		return norm
	}
}

// FindTool looks up the primary ToolInfo by canonical ID or common alias.
func FindTool(tools []ToolInfo, id string) (ToolInfo, bool) {
	norm := normalizeToolID(id)
	for _, t := range tools {
		if t.ID == norm {
			return t, true
		}
	}
	return ToolInfo{}, false
}

// FindTools returns all ToolInfo entries matching a canonical ID or common alias
// (for example, both ~/.gemini/config/mcp_config.json and any standalone T3 Code
// Antigravity provider config).
func FindTools(tools []ToolInfo, id string) []ToolInfo {
	norm := normalizeToolID(id)
	var out []ToolInfo
	for _, t := range tools {
		if t.ID == norm {
			out = append(out, t)
		}
	}
	return out
}

// DetectToolsForImport returns known tools whose config file currently exists.
func DetectToolsForImport(tools []ToolInfo) []ToolInfo {
	var found []ToolInfo
	for _, t := range tools {
		if info, err := os.Stat(t.ConfigPath); err == nil && !info.IsDir() {
			found = append(found, t)
		}
	}
	return found
}

// DetectToolsForSync returns known tools that appear installed on this machine.
func DetectToolsForSync(tools []ToolInfo) []ToolInfo {
	var found []ToolInfo
	for _, t := range tools {
		if info, err := os.Stat(t.ConfigPath); err == nil && !info.IsDir() {
			found = append(found, t)
			continue
		}
		if t.DetectDir != "" {
			if info, err := os.Stat(t.DetectDir); err == nil && info.IsDir() {
				found = append(found, t)
				continue
			}
		}
		for _, d := range t.ExtraDetectDirs {
			if d != "" {
				if info, err := os.Stat(d); err == nil && info.IsDir() {
					found = append(found, t)
					break
				}
			}
		}
	}
	return found
}

// ImportResult describes servers read from a tool config file.
type ImportResult struct {
	Tool    string
	Path    string
	Servers map[string]ServerConfig
	Skipped []string // tunneler-managed or invalid entries skipped
}

// ImportFromTool reads MCP server definitions from tool.ConfigPath.
func ImportFromTool(tool ToolInfo) (*ImportResult, error) {
	if tool.Format == "toml" {
		return importFromCodexTOML(tool.ID, tool.ConfigPath)
	}
	return importFromJSONFile(tool.ID, tool.ConfigPath)
}

// ImportFromJSONFile reads MCP server definitions from an arbitrary JSON file
// using either "mcpServers" or "servers".
func ImportFromJSONFile(path string) (*ImportResult, error) {
	return importFromJSONFile("file", path)
}

func importFromJSONFile(toolID, path string) (*ImportResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	rawMap := root["mcpServers"]
	if len(rawMap) == 0 {
		rawMap = root["servers"]
	}
	res := &ImportResult{
		Tool:    toolID,
		Path:    path,
		Servers: map[string]ServerConfig{},
	}
	if len(rawMap) == 0 {
		return res, nil
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(rawMap, &entries); err != nil {
		return nil, fmt.Errorf("parse mcpServers in %s: %w", path, err)
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		var raw struct {
			Command     string            `json:"command"`
			Args        []string          `json:"args"`
			Env         map[string]string `json:"env"`
			Cwd         string            `json:"cwd"`
			URL         string            `json:"url"`
			ServerURL   string            `json:"serverUrl"`
			HTTPURL     string            `json:"httpUrl"`
			Headers     map[string]string `json:"headers"`
			Type        string            `json:"type"`
			Transport   string            `json:"transport"`
			Description string            `json:"description"`
			Disabled    bool              `json:"disabled"`
			OAuth       *OAuthConfig      `json:"oauth"`
		}
		if err := json.Unmarshal(entries[name], &raw); err != nil {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		u := firstNonEmpty(raw.URL, raw.ServerURL, raw.HTTPURL)
		tr := firstNonEmpty(raw.Transport, raw.Type)
		if strings.EqualFold(tr, "stdio") {
			tr = ""
		}
		srv := ServerConfig{
			Command:     strings.TrimSpace(raw.Command),
			Args:        raw.Args,
			Env:         raw.Env,
			Cwd:         strings.TrimSpace(raw.Cwd),
			URL:         strings.TrimSpace(u),
			Headers:     raw.Headers,
			Transport:   strings.TrimSpace(tr),
			OAuth:       raw.OAuth,
			Description: strings.TrimSpace(raw.Description),
			Disabled:    raw.Disabled,
		}
		if isTunnelerManagedConfig(srv) || ValidateName(name) != nil || srv.Validate() != nil {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		res.Servers[name] = srv
	}
	return res, nil
}

// SyncOptions controls how tunneler writes remote MCP server entries into an AI
// client's config file on the unenrolled machine.
type SyncOptions struct {
	TunnelerBin string // command path for stdio mode (e.g. "/usr/local/bin/tunneler")
	ProxyURL    string // if non-empty, write HTTP entries pointing at "<ProxyURL>/mcp/<name>"
	Force       bool   // overwrite existing non-tunneler servers of the same name
	DryRun      bool   // report changes without writing to disk
}

// SyncResult summarizes changes made (or planned under DryRun) to one tool config.
type SyncResult struct {
	Tool    string   `json:"tool"`
	Path    string   `json:"path"`
	Added   []string `json:"added,omitempty"`
	Updated []string `json:"updated,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
	DryRun  bool     `json:"dry_run,omitempty"`
}

// SyncToTool writes remote MCP server entries into tool.ConfigPath while
// preserving unrelated client settings and user-defined local MCP servers.
func SyncToTool(tool ToolInfo, servers []ServerInfo, opts SyncOptions) (*SyncResult, error) {
	if tool.Format == "toml" {
		return syncToCodexTOML(tool.ID, tool.ConfigPath, servers, opts)
	}
	return syncToJSONFile(tool.ID, tool.ConfigPath, servers, opts)
}

// SyncToJSONFile writes remote MCP server entries into an arbitrary JSON file.
func SyncToJSONFile(path string, servers []ServerInfo, opts SyncOptions) (*SyncResult, error) {
	return syncToJSONFile("file", path, servers, opts)
}

func syncToJSONFile(toolID, path string, servers []ServerInfo, opts SyncOptions) (*SyncResult, error) {
	root := map[string]any{}
	var existingPerm os.FileMode = 0o600
	if info, err := os.Stat(path); err == nil {
		existingPerm = info.Mode().Perm()
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(data)) > 0 {
			if err := json.Unmarshal(data, &root); err != nil {
				return nil, fmt.Errorf("parse %s: %w", path, err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	sectionKey := "mcpServers"
	if _, hasMCP := root["mcpServers"]; !hasMCP {
		if _, hasServers := root["servers"]; hasServers {
			sectionKey = "servers"
		}
	}

	mcpMap := map[string]any{}
	if raw, ok := root[sectionKey]; ok && raw != nil {
		if m, ok := raw.(map[string]any); ok {
			mcpMap = m
		} else {
			return nil, fmt.Errorf("%s: %q is not a JSON object", path, sectionKey)
		}
	}

	res := &SyncResult{Tool: toolID, Path: path, DryRun: opts.DryRun}
	desired := make(map[string]ServerInfo, len(servers))
	for _, s := range servers {
		desired[s.Name] = s
	}

	proxyBase := strings.TrimRight(strings.TrimSpace(opts.ProxyURL), "/")
	bin := strings.TrimSpace(opts.TunnelerBin)
	if bin == "" {
		bin = "tunneler"
	}

	// Sort server names for deterministic output.
	sortedNames := make([]string, 0, len(servers))
	for _, s := range servers {
		sortedNames = append(sortedNames, s.Name)
	}
	slices.Sort(sortedNames)

	changed := false
	for _, name := range sortedNames {
		entry := buildJSONSyncEntry(toolID, name, bin, proxyBase)
		existing, exists := mcpMap[name]
		if !exists {
			mcpMap[name] = entry
			res.Added = append(res.Added, name)
			changed = true
			continue
		}
		managed := isTunnelerManagedJSONEntry(existing, proxyBase)
		if !managed && !opts.Force {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		if !jsonEqual(existing, entry) {
			mcpMap[name] = entry
			res.Updated = append(res.Updated, name)
			changed = true
		}
	}

	// Prune previously synced tunneler entries that no longer exist on the enrolled machine.
	existingNames := make([]string, 0, len(mcpMap))
	for name := range mcpMap {
		existingNames = append(existingNames, name)
	}
	slices.Sort(existingNames)
	for _, name := range existingNames {
		if _, wanted := desired[name]; wanted {
			continue
		}
		if isTunnelerManagedJSONEntry(mcpMap[name], proxyBase) {
			delete(mcpMap, name)
			res.Removed = append(res.Removed, name)
			changed = true
		}
	}

	if !changed || opts.DryRun {
		return res, nil
	}
	root[sectionKey] = mcpMap
	if err := writeJSONAtomic(path, root, existingPerm); err != nil {
		return nil, err
	}
	return res, nil
}

func buildJSONSyncEntry(toolID, name, tunnelerBin, proxyBase string) map[string]any {
	if proxyBase != "" {
		if toolID == "antigravity" {
			return map[string]any{
				"serverUrl": proxyBase + "/mcp/" + name,
			}
		}
		return map[string]any{
			"type": "http",
			"url":  proxyBase + "/mcp/" + name,
		}
	}
	return map[string]any{
		"command": tunnelerBin,
		"args":    []any{"mcp", "connect", name},
	}
}

func isTunnelerManagedJSONEntry(raw any, proxyBase string) bool {
	m, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	cmd, _ := m["command"].(string)
	if isTunnelerBinaryName(cmd) {
		if args, ok := stringSliceFromAny(m["args"]); ok && len(args) >= 3 && args[0] == "mcp" && args[1] == "connect" {
			return true
		}
	}
	urlVal, _ := m["url"].(string)
	serverURLVal, _ := m["serverUrl"].(string)
	if u := firstNonEmpty(urlVal, serverURLVal); u != "" {
		if proxyBase != "" && strings.HasPrefix(u, proxyBase+"/mcp/") {
			return true
		}
		if isLocalTunnelerProxyURL(u) {
			return true
		}
	}
	return false
}

func isTunnelerManagedConfig(srv ServerConfig) bool {
	if isTunnelerBinaryName(srv.Command) && len(srv.Args) >= 3 && srv.Args[0] == "mcp" && srv.Args[1] == "connect" {
		return true
	}
	if srv.URL != "" && isLocalTunnelerProxyURL(srv.URL) {
		return true
	}
	return false
}

func isTunnelerBinaryName(cmd string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	return base == "tunneler" || base == "tunneler.exe"
}

func isLocalTunnelerProxyURL(raw string) bool {
	prefix := fmt.Sprintf("http://127.0.0.1:%d/mcp/", DefaultProxyPort)
	prefixLocal := fmt.Sprintf("http://localhost:%d/mcp/", DefaultProxyPort)
	return strings.HasPrefix(raw, prefix) || strings.HasPrefix(raw, prefixLocal)
}

func stringSliceFromAny(v any) ([]string, bool) {
	switch s := v.(type) {
	case []string:
		return s, true
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			str, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	default:
		return nil, false
	}
}

func jsonEqual(a, b any) bool {
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ja, jb)
}

func writeJSONAtomic(path string, v any, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".tunneler-sync-*")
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

// --- Codex ~/.codex/config.toml support ---

const codexManagedComment = "# managed by tunneler mcp sync"

type codexServerSection struct {
	name      string
	managed   bool
	cfg       ServerConfig
	enabled   *bool
	startLine int // inclusive
	endLine   int // exclusive
}

func importFromCodexTOML(toolID, path string) (*ImportResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sections := parseCodexMCPSections(string(data))
	res := &ImportResult{
		Tool:    toolID,
		Path:    path,
		Servers: map[string]ServerConfig{},
	}
	names := make([]string, 0, len(sections))
	for name := range sections {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		sec := sections[name]
		srv := sec.cfg
		if sec.enabled != nil && !*sec.enabled {
			srv.Disabled = true
		}
		if sec.managed || isTunnelerManagedConfig(srv) || ValidateName(name) != nil || srv.Validate() != nil {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		res.Servers[name] = srv
	}
	return res, nil
}

func syncToCodexTOML(toolID, path string, servers []ServerInfo, opts SyncOptions) (*SyncResult, error) {
	var existingContent string
	var existingPerm os.FileMode = 0o600
	if info, err := os.Stat(path); err == nil {
		existingPerm = info.Mode().Perm()
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		existingContent = string(data)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	proxyBase := strings.TrimRight(strings.TrimSpace(opts.ProxyURL), "/")
	bin := strings.TrimSpace(opts.TunnelerBin)
	if bin == "" {
		bin = "tunneler"
	}

	existing := parseCodexMCPSections(existingContent)
	res := &SyncResult{Tool: toolID, Path: path, DryRun: opts.DryRun}

	desired := make(map[string]ServerInfo, len(servers))
	sortedNames := make([]string, 0, len(servers))
	for _, s := range servers {
		desired[s.Name] = s
		sortedNames = append(sortedNames, s.Name)
	}
	slices.Sort(sortedNames)

	toRemove := map[string]bool{}
	toAppend := make([]string, 0)
	changed := false

	for _, name := range sortedNames {
		wantBlock := formatCodexSection(name, bin, proxyBase)
		sec, exists := existing[name]
		if !exists {
			res.Added = append(res.Added, name)
			toAppend = append(toAppend, wantBlock)
			changed = true
			continue
		}
		managed := sec.managed || isTunnelerManagedConfig(sec.cfg) || (proxyBase != "" && strings.HasPrefix(sec.cfg.URL, proxyBase+"/mcp/"))
		if !managed && !opts.Force {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		// Compare normalized config to avoid churn when unchanged.
		wantCfg := ServerConfig{Command: bin, Args: []string{"mcp", "connect", name}}
		if proxyBase != "" {
			wantCfg = ServerConfig{URL: proxyBase + "/mcp/" + name}
		}
		if !codexConfigEqual(sec.cfg, wantCfg) || !sec.managed {
			res.Updated = append(res.Updated, name)
			toRemove[name] = true
			toAppend = append(toAppend, wantBlock)
			changed = true
		}
	}

	// Prune previously managed entries that were removed on the enrolled machine.
	existingNames := make([]string, 0, len(existing))
	for name := range existing {
		existingNames = append(existingNames, name)
	}
	slices.Sort(existingNames)
	for _, name := range existingNames {
		if _, wanted := desired[name]; wanted {
			continue
		}
		sec := existing[name]
		managed := sec.managed || isTunnelerManagedConfig(sec.cfg) || (proxyBase != "" && strings.HasPrefix(sec.cfg.URL, proxyBase+"/mcp/"))
		if managed {
			res.Removed = append(res.Removed, name)
			toRemove[name] = true
			changed = true
		}
	}

	if !changed || opts.DryRun {
		return res, nil
	}

	// Rebuild file preserving all comments and unrelated sections verbatim.
	lines := splitLinesPreserveEmpty(existingContent)
	drop := make([]bool, len(lines))
	for name := range toRemove {
		sec := existing[name]
		for i := sec.startLine; i < sec.endLine && i < len(drop); i++ {
			drop[i] = true
		}
		// Drop a single preceding blank line if it only separated removed blocks.
		if sec.startLine > 0 && strings.TrimSpace(lines[sec.startLine-1]) == "" {
			drop[sec.startLine-1] = true
		}
	}
	var kept []string
	for i, line := range lines {
		if !drop[i] {
			kept = append(kept, line)
		}
	}
	out := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	for _, block := range toAppend {
		if out != "" {
			out += "\n\n"
		}
		out += block
	}
	if out != "" {
		out += "\n"
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tunneler-codex-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(existingPerm); err != nil {
		return nil, err
	}
	if _, err := f.WriteString(out); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return nil, err
	}
	return res, nil
}

func formatCodexSection(name, bin, proxyBase string) string {
	key := formatTOMLKey(name)
	var b strings.Builder
	b.WriteString(codexManagedComment + "\n")
	fmt.Fprintf(&b, "[mcp_servers.%s]\n", key)
	if proxyBase != "" {
		fmt.Fprintf(&b, "url = %s", strconv.Quote(proxyBase+"/mcp/"+name))
		return b.String()
	}
	fmt.Fprintf(&b, "command = %s\n", strconv.Quote(bin))
	fmt.Fprintf(&b, "args = [%s, %s, %s]", strconv.Quote("mcp"), strconv.Quote("connect"), strconv.Quote(name))
	return b.String()
}

func formatTOMLKey(k string) string {
	for i := range len(k) {
		c := k[i]
		bare := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !bare {
			return strconv.Quote(k)
		}
	}
	if k == "" {
		return strconv.Quote(k)
	}
	return k
}

func codexConfigEqual(a, b ServerConfig) bool {
	return a.Command == b.Command && slices.Equal(a.Args, b.Args) && a.URL == b.URL
}

func splitLinesPreserveEmpty(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// parseCodexMCPSections parses [mcp_servers.<name>] and its sub-tables
// (.env, .http_headers) from a Codex config.toml while tracking line spans so
// managed blocks can be cleanly replaced without disturbing comments or other
// settings.
func parseCodexMCPSections(content string) map[string]*codexServerSection {
	sections := map[string]*codexServerSection{}
	lines := splitLinesPreserveEmpty(content)

	var current *codexServerSection
	currentSubtable := "" // "", "env", "http_headers"
	pendingManagedLine := -1

	closeCurrent := func(endLine int) {
		if current != nil && endLine > current.endLine {
			current.endLine = endLine
		}
	}

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == codexManagedComment {
			pendingManagedLine = i
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if trimmed != "" {
				pendingManagedLine = -1
			}
			continue
		}

		// Table header: [something]
		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[[") {
			headerContent := stripTOMLComment(trimmed)
			if strings.HasSuffix(headerContent, "]") {
				inner := strings.TrimSpace(headerContent[1 : len(headerContent)-1])
				parts := splitTOMLTablePath(inner)
				if len(parts) >= 2 && parts[0] == "mcp_servers" {
					name := parts[1]
					sub := ""
					if len(parts) >= 3 {
						sub = parts[2]
					}
					sec, ok := sections[name]
					if !ok {
						start := i
						managed := false
						if pendingManagedLine >= 0 {
							start = pendingManagedLine
							managed = true
						}
						sec = &codexServerSection{
							name:      name,
							managed:   managed,
							startLine: start,
							endLine:   i + 1,
						}
						sections[name] = sec
					} else if current != sec {
						closeCurrent(i)
					}
					current = sec
					currentSubtable = sub
					pendingManagedLine = -1
					continue
				}
				// Entered an unrelated table.
				closeCurrent(i)
				current = nil
				currentSubtable = ""
				pendingManagedLine = -1
				continue
			}
		}

		pendingManagedLine = -1
		if current == nil {
			continue
		}

		// Accumulate multi-line array or inline table values if brackets are open.
		rawLine := stripTOMLComment(trimmed)
		for needsMoreTOMLLines(rawLine) && i+1 < len(lines) {
			i++
			rawLine += " " + stripTOMLComment(strings.TrimSpace(lines[i]))
		}
		current.endLine = i + 1

		k, v, ok := splitTOMLKeyVal(rawLine)
		if !ok {
			continue
		}
		switch currentSubtable {
		case "env":
			if s, ok := parseTOMLString(v); ok {
				if current.cfg.Env == nil {
					current.cfg.Env = map[string]string{}
				}
				current.cfg.Env[k] = s
			}
		case "http_headers":
			if s, ok := parseTOMLString(v); ok {
				if current.cfg.Headers == nil {
					current.cfg.Headers = map[string]string{}
				}
				current.cfg.Headers[k] = s
			}
		case "":
			switch k {
			case "command":
				if s, ok := parseTOMLString(v); ok {
					current.cfg.Command = s
				}
			case "args":
				if arr, ok := parseTOMLStringArray(v); ok {
					current.cfg.Args = arr
				}
			case "cwd":
				if s, ok := parseTOMLString(v); ok {
					current.cfg.Cwd = s
				}
			case "url":
				if s, ok := parseTOMLString(v); ok {
					current.cfg.URL = s
				}
			case "enabled":
				if v == "true" {
					b := true
					current.enabled = &b
				} else if v == "false" {
					b := false
					current.enabled = &b
				}
			case "env":
				if m, ok := parseTOMLInlineTable(v); ok {
					if current.cfg.Env == nil {
						current.cfg.Env = map[string]string{}
					}
					for mk, mv := range m {
						current.cfg.Env[mk] = mv
					}
				}
			case "http_headers":
				if m, ok := parseTOMLInlineTable(v); ok {
					if current.cfg.Headers == nil {
						current.cfg.Headers = map[string]string{}
					}
					for mk, mv := range m {
						current.cfg.Headers[mk] = mv
					}
				}
			}
		}
	}
	closeCurrent(len(lines))
	return sections
}

func stripTOMLComment(line string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := range len(line) {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func needsMoreTOMLLines(s string) bool {
	brackets := 0
	braces := 0
	inDouble, inSingle, escaped := false, false, false
	for i := range len(s) {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[':
			brackets++
		case ']':
			brackets--
		case '{':
			braces++
		case '}':
			braces--
		}
	}
	return brackets > 0 || braces > 0
}

func splitTOMLTablePath(path string) []string {
	var parts []string
	var cur strings.Builder
	inDouble, inSingle, escaped := false, false, false
	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			if unq, ok := parseTOMLString(s); ok {
				s = unq
			}
			parts = append(parts, s)
		}
		cur.Reset()
	}
	for i := range len(path) {
		c := path[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '.':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return parts
}

func splitTOMLKeyVal(line string) (string, string, bool) {
	inDouble, inSingle, escaped := false, false, false
	for i := range len(line) {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '=':
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			if unq, ok := parseTOMLString(k); ok {
				k = unq
			}
			return k, v, k != ""
		}
	}
	return "", "", false
}

func parseTOMLString(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		s, err := strconv.Unquote(v)
		return s, err == nil
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], true
	}
	return "", false
}

func parseTOMLStringArray(v string) ([]string, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '[' || v[len(v)-1] != ']' {
		return nil, false
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil, true
	}
	items := splitTOMLComma(inner)
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		s, ok := parseTOMLString(item)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func parseTOMLInlineTable(v string) (map[string]string, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '{' || v[len(v)-1] != '}' {
		return nil, false
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	out := map[string]string{}
	if inner == "" {
		return out, true
	}
	for _, pair := range splitTOMLComma(inner) {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, val, ok := splitTOMLKeyVal(pair)
		if !ok {
			continue
		}
		if s, ok := parseTOMLString(val); ok {
			out[k] = s
		}
	}
	return out, true
}

func splitTOMLComma(s string) []string {
	var parts []string
	var cur strings.Builder
	inDouble, inSingle, escaped := false, false, false
	for i := range len(s) {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case ',':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
