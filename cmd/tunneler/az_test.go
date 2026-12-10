package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/azurepeer"
	"github.com/mtsaas/tunneler/internal/testutil"
)

func TestAzExecEndToEndOverPairedMTLS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake az test is Unix-only")
	}

	// Start a paired authpeer.Server with AzureHandler backed by a mock AcquireToken.
	enrolledStore := authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	azSrv := &azurepeer.Server{
		Hostname: "main-mbp",
		AcquireToken: func(_ context.Context, resource string) (azurepeer.TokenResponse, error) {
			return azurepeer.TokenResponse{
				AccessToken:  "peer-token-for-" + resource,
				ExpiresOn:    time.Now().Add(time.Hour).Unix(),
				Resource:     resource,
				TokenType:    "Bearer",
				Subscription: "sub-abc",
				Tenant:       "ten-xyz",
			}, nil
		},
	}
	srv := &authpeer.Server{
		Store:        enrolledStore,
		Hostname:     "main-mbp",
		DisableAuth:  true,
		AzureHandler: azSrv,
		Approve:      func(context.Context, authpeer.ApprovalRequest) (bool, error) { return true, nil },
	}
	addr, _ := startCLITestAgent(t, srv)

	// Point peer config dir to a temp directory and pair via loginVia.
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	// On macOS os.UserConfigDir() reads $HOME/Library/Application Support.
	c, err := loadClient()
	testutil.NoError(t, err)
	testutil.NoError(t, c.loginVia(t.Context(), addr, "", "mac-studio", func(any, string) {}))

	// Create a fake "real az" script that queries IDENTITY_ENDPOINT with X-IDENTITY-HEADER
	// just like MSAL Python in real Azure CLI does, and prints the JSON response.
	binDir := t.TempDir()
	fakeAz := filepath.Join(binDir, "az")
	script := `#!/bin/sh
set -eu
if [ "$1" = "fail-with-code" ]; then
  exit 42
fi
python3 - <<'PY'
import os, urllib.request, json, sys
url = os.environ["IDENTITY_ENDPOINT"] + "?api-version=2019-08-01&resource=https://vault.azure.net"
req = urllib.request.Request(url, headers={"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"], "Metadata": "true"})
with urllib.request.urlopen(req) as r:
    print(r.read().decode())
PY
`
	testutil.NoError(t, os.WriteFile(fakeAz, []byte(script), 0o755))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Capture stdout from running "tunneler az exec -- account show -o json" through rootCmd.
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	testutil.NoError(t, err)
	os.Stdout = w
	root := rootCmd()
	root.SetArgs([]string{"az", "exec", "--", "account", "show", "-o", "json"})
	execErr := root.ExecuteContext(t.Context())
	_ = w.Close()
	os.Stdout = oldStdout

	var outBuf strings.Builder
	buf := make([]byte, 4096)
	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			outBuf.Write(buf[:n])
		}
		if readErr != nil {
			break
		}
	}
	_ = r.Close()
	testutil.NoError(t, execErr)

	var msiResp map[string]string
	testutil.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(outBuf.String())), &msiResp))
	testutil.Require(t, msiResp["access_token"] == "peer-token-for-https://vault.azure.net",
		"msi access_token = %q", msiResp["access_token"])
	testutil.Require(t, msiResp["token_type"] == "Bearer", "token_type = %q", msiResp["token_type"])

	// Non-zero exit code from az is preserved as *exec.ExitError (command_failed).
	root2 := rootCmd()
	root2.SetArgs([]string{"az", "exec", "--", "fail-with-code"})
	err = root2.ExecuteContext(t.Context())
	var exitErr *exec.ExitError
	testutil.Require(t, err != nil && isExitCode(err, 42, &exitErr), "expected exit code 42, got %v", err)
	codeStr, status := classify(err)
	testutil.Require(t, codeStr == "command_failed" && status == 42, "classify = (%q, %d)", codeStr, status)
}

func isExitCode(err error, want int, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return ee.ExitCode() == want
	}
	return false
}
