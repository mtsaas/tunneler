package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/mcpgateway"
	"github.com/mtsaas/tunneler/internal/testutil"
)

func runCLIInEnv(t *testing.T, args ...string) (stdout, stderr string, status int) {
	t.Helper()
	r, w, err := os.Pipe()
	testutil.NoError(t, err)
	old := os.Stdout
	os.Stdout = w
	outputJSON = false
	root := rootCmd()
	root.SetArgs(args)
	execErr := root.ExecuteContext(t.Context())
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	var errOut bytes.Buffer
	if execErr != nil {
		status = fail(&errOut, execErr)
	}
	return string(out), errOut.String(), status
}

func TestMCPCLILocalAddListImportRemove(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("HOME", cfgDir)
	t.Setenv("TUNNELER_SERVER", "")

	// Add an HTTP MCP server and a stdio MCP server.
	out, errOut, status := runCLIInEnv(t, "mcp", "add", "linear", "--url", "https://mcp.linear.app/mcp", "-o", "json")
	testutil.Require(t, status == 0, "mcp add linear failed: status=%d stderr=%q", status, errOut)
	testutil.Require(t, strings.Contains(out, `"linear"`), "stdout = %q", out)

	out, errOut, status = runCLIInEnv(t, "mcp", "add", "mongodb", "-o", "json", "--env", "MDB=1", "--", "npx", "-y", "mongodb-mcp-server")
	testutil.Require(t, status == 0, "mcp add mongodb failed: status=%d stderr=%q", status, errOut)
	testutil.Require(t, strings.Contains(out, `"stdio"`), "stdout = %q", out)

	// List local servers.
	out, errOut, status = runCLIInEnv(t, "mcp", "list", "-o", "json")
	testutil.Require(t, status == 0, "mcp list failed: status=%d stderr=%q", status, errOut)
	var listPayload struct {
		Source  string                  `json:"source"`
		Servers []mcpgateway.ServerInfo `json:"servers"`
	}
	testutil.NoError(t, json.Unmarshal([]byte(out), &listPayload))
	testutil.Require(t, listPayload.Source == "local" && len(listPayload.Servers) == 2, "unexpected list: %+v", listPayload)

	// Import from a JSON file (skips existing "linear", adds "datadog").
	importFile := filepath.Join(t.TempDir(), "claude.json")
	testutil.NoError(t, os.WriteFile(importFile, []byte(`{
		"mcpServers": {
			"linear": {"url": "https://other.example.com/mcp"},
			"datadog": {"url": "https://mcp.datadoghq.com/mcp", "headers": {"DD-API-KEY": "k"}}
		}
	}`), 0o600))

	out, errOut, status = runCLIInEnv(t, "mcp", "import", "--file", importFile, "-o", "json")
	testutil.Require(t, status == 0, "mcp import failed: status=%d stderr=%q", status, errOut)
	var impOut struct {
		Added   []string `json:"added"`
		Skipped []string `json:"skipped"`
	}
	testutil.NoError(t, json.Unmarshal([]byte(out), &impOut))
	testutil.Require(t, len(impOut.Added) == 1 && impOut.Added[0] == "datadog" && len(impOut.Skipped) == 1 && impOut.Skipped[0] == "linear",
		"unexpected import output: %+v", impOut)

	// Remove mongodb.
	_, errOut, status = runCLIInEnv(t, "mcp", "remove", "mongodb", "-o", "json")
	testutil.Require(t, status == 0, "mcp remove failed: status=%d stderr=%q", status, errOut)
}

func TestMCPCLIRemoteListAndSyncViaPairedPeer(t *testing.T) {
	// Enrolled machine stores.
	enrolledDir := t.TempDir()
	enrolledPeerStore := authpeer.NewStore(filepath.Join(enrolledDir, "agent.json"))
	enrolledMCPStore := mcpgateway.NewConfigStore(filepath.Join(enrolledDir, "mcp.json"))
	enrolledOAuth := mcpgateway.NewOAuthManager(mcpgateway.NewTokenStore(filepath.Join(enrolledDir, "mcp-tokens.json")))

	testutil.NoError(t, enrolledMCPStore.Set(t.Context(), "linear", mcpgateway.ServerConfig{
		URL: "https://mcp.linear.app/mcp",
	}))
	testutil.NoError(t, enrolledMCPStore.Set(t.Context(), "obsidian", mcpgateway.ServerConfig{
		Command: "npx",
		Args:    []string{"-y", "obsidian-mcp"},
	}))

	gw := &mcpgateway.Gateway{
		ConfigStore: enrolledMCPStore,
		OAuth:       enrolledOAuth,
		Hostname:    "clark-mbp",
	}
	defer gw.Close()

	srv := &authpeer.Server{
		Store:      enrolledPeerStore,
		Hostname:   "clark-mbp",
		MCPHandler: gw,
		CurrentServer: func(context.Context) (string, error) {
			return "https://tunneler.example.com", nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			tok := authTestJWT(time.Now().Add(time.Hour))
			return "https://tunneler.example.com", tok, jwtExpiry(tok), nil
		},
		Approve: func(context.Context, authpeer.ApprovalRequest) (bool, error) { return true, nil },
	}
	addr, _ := startCLITestAgent(t, srv)

	// Unenrolled machine environment.
	unenrolledHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", unenrolledHome)
	t.Setenv("HOME", unenrolledHome)
	t.Setenv("TUNNELER_SERVER", "")

	c, err := loadClient()
	testutil.NoError(t, err)
	testutil.NoError(t, c.loginVia(t.Context(), addr, "", "dev-linux", func(any, string) {}))

	// 1. Remote `tunneler mcp list` queries the enrolled machine automatically.
	out, errOut, status := runCLIInEnv(t, "mcp", "list", "-o", "json")
	testutil.Require(t, status == 0, "remote mcp list failed: status=%d stderr=%q", status, errOut)
	var remoteList mcpgateway.ServerListResponse
	testutil.NoError(t, json.Unmarshal([]byte(out), &remoteList))
	testutil.Require(t, remoteList.AgentHost == "clark-mbp" && len(remoteList.Servers) == 2,
		"unexpected remote list: %+v", remoteList)

	// 2. `tunneler mcp sync --file` writes ready-to-use stdio shims.
	targetJSON := filepath.Join(t.TempDir(), "mcp.json")
	out, errOut, status = runCLIInEnv(t, "mcp", "sync", "--file", targetJSON, "--tunneler-bin", "/usr/local/bin/tunneler", "-o", "json")
	testutil.Require(t, status == 0, "mcp sync failed: status=%d stderr=%q", status, errOut)
	syncedData, err := os.ReadFile(targetJSON)
	testutil.NoError(t, err)
	testutil.Require(t, strings.Contains(string(syncedData), `"/usr/local/bin/tunneler"`) &&
		strings.Contains(string(syncedData), `"linear"`) &&
		strings.Contains(string(syncedData), `"obsidian"`),
		"synced json missing expected entries:\n%s", syncedData)

	// 3. Validate `mcp proxy` refuses non-loopback by default.
	_, _, status = runCLIInEnv(t, "mcp", "proxy", "--listen", "0.0.0.0:41921")
	testutil.Require(t, status == exitUsage, "non-loopback proxy status = %d, want exitUsage (%d)", status, exitUsage)
}
