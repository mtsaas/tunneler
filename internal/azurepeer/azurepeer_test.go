package azurepeer

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/testutil"
)

func startPairedAzureServer(t *testing.T, azSrv *Server) (authpeer.PeerConfig, *authpeer.Store) {
	t.Helper()
	store := authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	authSrv := &authpeer.Server{
		Store:       store,
		Hostname:    "main-mbp",
		DisableAuth: true,
		Approve:     func(context.Context, authpeer.ApprovalRequest) (bool, error) { return true, nil },
	}
	if azSrv != nil {
		authSrv.AzureHandler = azSrv
	}
	tlsCfg, fp, err := authSrv.TLSConfig(t.Context())
	testutil.NoError(t, err)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	testutil.NoError(t, err)
	httpSrv := &http.Server{Handler: authSrv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go httpSrv.Serve(ln)
	t.Cleanup(func() {
		httpSrv.Close()
		ln.Close()
	})

	res, err := authpeer.Pair(t.Context(), authpeer.PairOptions{
		Address:  ln.Addr().String(),
		Name:     "mac-studio",
		Hostname: "mac-studio",
	})
	testutil.NoError(t, err)
	testutil.Require(t, authpeer.EqualFingerprint(res.ServerFingerprint, fp), "fingerprint mismatch")

	return authpeer.PeerConfig{
		Address:           ln.Addr().String(),
		ServerFingerprint: res.ServerFingerprint,
		ClientCertPEM:     res.ClientCertPEM,
		ClientKeyPEM:      res.ClientKeyPEM,
	}, store
}

func TestServerCacheSingleflightAndRevocation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		defer nowMu.Unlock()
		now = now.Add(d)
	}

	var calls atomic.Int32
	gate := make(chan struct{})
	var firstWait sync.WaitGroup
	firstWait.Add(1)
	var once sync.Once

	azSrv := &Server{
		Hostname: "main-mbp",
		Now:      getNow,
		AcquireToken: func(_ context.Context, resource string) (TokenResponse, error) {
			n := calls.Add(1)
			if n == 1 {
				once.Do(func() { firstWait.Done() })
				<-gate
			}
			return TokenResponse{
				AccessToken:  "tok-" + resource,
				ExpiresOn:    getNow().Add(time.Hour).Unix(),
				Resource:     resource,
				TokenType:    "Bearer",
				Tenant:       "tenant-1",
				Subscription: "sub-1",
			}, nil
		},
	}

	peer, store := startPairedAzureServer(t, azSrv)

	// Verify /v1/info reports AzureEnabled=true.
	info, err := authpeer.FetchInfo(t.Context(), peer)
	testutil.NoError(t, err)
	testutil.Require(t, info.AzureEnabled, "expected AzureEnabled=true in /v1/info")

	// Two concurrent requests for the same resource should coalesce into one AcquireToken call.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	resps := make([]*TokenResponse, 2)
	wg.Add(2)
	for i := range 2 {
		go func(idx int) {
			defer wg.Done()
			resps[idx], errs[idx] = FetchToken(t.Context(), peer, DefaultARMResource)
		}(i)
	}
	firstWait.Wait()
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()

	testutil.NoError(t, errs[0])
	testutil.NoError(t, errs[1])
	testutil.Require(t, calls.Load() == 1, "expected singleflight deduplication, got %d AcquireToken calls", calls.Load())
	testutil.Require(t, resps[0].AccessToken == "tok-"+DefaultARMResource, "unexpected token %q", resps[0].AccessToken)
	testutil.Require(t, resps[0].Subscription == "sub-1" && resps[0].Tenant == "tenant-1", "missing subscription/tenant")
	testutil.Require(t, resps[0].AgentHost == "main-mbp", "agent_host = %q", resps[0].AgentHost)

	// Immediate second call hits in-memory cache.
	tok, err := FetchToken(t.Context(), peer, DefaultARMResource)
	testutil.NoError(t, err)
	testutil.Require(t, calls.Load() == 1, "expected cache hit, got %d calls", calls.Load())
	testutil.Require(t, tok.AccessToken == "tok-"+DefaultARMResource, "cached token mismatch")

	// Different resource misses cache independently.
	kvTok, err := FetchToken(t.Context(), peer, "https://vault.azure.net")
	testutil.NoError(t, err)
	testutil.Require(t, calls.Load() == 2, "expected 2 calls across distinct resources, got %d", calls.Load())
	testutil.Require(t, kvTok.AccessToken == "tok-https://vault.azure.net", "unexpected kv token %q", kvTok.AccessToken)

	// Advance clock into refresh window (< 5m before expiry); should refresh.
	advance(56 * time.Minute)
	_, err = FetchToken(t.Context(), peer, DefaultARMResource)
	testutil.NoError(t, err)
	testutil.Require(t, calls.Load() == 3, "expected cache refresh near expiry, got %d calls", calls.Load())

	// Revoking the peer immediately blocks Azure token requests.
	_, err = store.RevokePeer(t.Context(), "mac-studio")
	testutil.NoError(t, err)
	_, err = FetchToken(t.Context(), peer, DefaultARMResource)
	var ae *authpeer.AgentError
	testutil.Require(t, errors.As(err, &ae) && ae.Code == authpeer.CodePeerRevoked, "expected peer_revoked, got %v", err)
}

func TestServerErrorsAndValidation(t *testing.T) {
	var returnErr error
	azSrv := &Server{
		Hostname: "main-mbp",
		AcquireToken: func(context.Context, string) (TokenResponse, error) {
			return TokenResponse{}, returnErr
		},
	}
	peer, _ := startPairedAzureServer(t, azSrv)

	returnErr = ErrReauthRequired
	_, err := FetchToken(t.Context(), peer, DefaultARMResource)
	var ae *authpeer.AgentError
	testutil.Require(t, errors.As(err, &ae) && ae.Code == authpeer.CodeAzureReauthRequired && ae.Status == http.StatusUnauthorized,
		"reauth err = %v", err)

	returnErr = ErrUnavailable
	_, err = FetchToken(t.Context(), peer, DefaultARMResource)
	testutil.Require(t, errors.As(err, &ae) && ae.Code == authpeer.CodeAzureUnavailable && ae.Status == http.StatusServiceUnavailable,
		"unavailable err = %v", err)

	// Client-side validation rejects flag injection / empty / whitespace.
	for _, bad := range []string{"", "   ", "--tenant=foo", "https://example.com bad", "https://example.com\nfoo"} {
		_, err := validateResource(bad)
		testutil.Require(t, err != nil, "expected error for invalid resource %q", bad)
	}
}

func TestFetchTokenOlderPeerReturnsAzureDisabled(t *testing.T) {
	// Server without AzureHandler mounted simulates an older tunneler peer.
	peer, _ := startPairedAzureServer(t, nil)
	_, err := FetchToken(t.Context(), peer, DefaultARMResource)
	var ae *authpeer.AgentError
	testutil.Require(t, errors.As(err, &ae) && ae.Code == authpeer.CodeAzureDisabled && ae.Status == http.StatusNotFound,
		"expected azure_disabled 404, got %v", err)
}

func TestMSIProxyProtocolAndEnv(t *testing.T) {
	var fetches atomic.Int32
	exp := time.Now().Add(time.Hour).Unix()
	proxy, err := StartMSIProxy(func(_ context.Context, resource string) (*TokenResponse, error) {
		fetches.Add(1)
		return &TokenResponse{
			AccessToken: "eyJ-test-token",
			ExpiresOn:   exp,
			Resource:    resource,
			TokenType:   "Bearer",
		}, nil
	}, nil)
	testutil.NoError(t, err)
	defer proxy.Close()

	// Wrong header must be rejected with 403.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.Endpoint()+"?api-version=2019-08-01&resource=https://management.core.windows.net/", nil)
	testutil.NoError(t, err)
	req.Header.Set("X-IDENTITY-HEADER", "wrong-secret")
	resp, err := http.DefaultClient.Do(req)
	testutil.NoError(t, err)
	resp.Body.Close()
	testutil.Require(t, resp.StatusCode == http.StatusForbidden, "status = %d, want 403", resp.StatusCode)

	// Valid header returns App Service MSI payload with stringified Unix epoch expires_on.
	req.Header.Set("X-IDENTITY-HEADER", proxy.Secret())
	resp, err = http.DefaultClient.Do(req)
	testutil.NoError(t, err)
	defer resp.Body.Close()
	testutil.Require(t, resp.StatusCode == http.StatusOK, "status = %d, want 200", resp.StatusCode)

	var body map[string]string
	testutil.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	testutil.Require(t, body["access_token"] == "eyJ-test-token", "access_token = %q", body["access_token"])
	testutil.Require(t, body["token_type"] == "Bearer", "token_type = %q", body["token_type"])
	testutil.Require(t, body["resource"] == "https://management.core.windows.net/", "resource = %q", body["resource"])
	testutil.Require(t, body["expires_on"] != "" && !strings.Contains(body["expires_on"], "-"), "expires_on must be unix epoch string, got %q", body["expires_on"])

	// Second request for the same resource hits the proxy's in-process cache.
	resp2, err := http.DefaultClient.Do(req)
	testutil.NoError(t, err)
	resp2.Body.Close()
	testutil.Require(t, fetches.Load() == 1, "expected 1 fetch due to proxy cache, got %d", fetches.Load())

	// Env strips conflicting identity vars and appends localhost/127.0.0.1 to NO_PROXY when HTTP_PROXY is set.
	env := proxy.Env([]string{
		"PATH=/usr/bin",
		"IDENTITY_SERVER_THUMBPRINT=stale",
		"MSI_ENDPOINT=http://stale",
		"IMDS_ENDPOINT=http://stale",
		"HTTP_PROXY=http://corp-proxy:8080",
		"NO_PROXY=corp.local",
	})
	envMap := make(map[string]string)
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	testutil.Require(t, envMap["IDENTITY_ENDPOINT"] == proxy.Endpoint(), "IDENTITY_ENDPOINT mismatch")
	testutil.Require(t, envMap["IDENTITY_HEADER"] == proxy.Secret(), "IDENTITY_HEADER mismatch")
	testutil.Require(t, envMap[BypassEnvVar] == "1", "BypassEnvVar not set")
	testutil.Require(t, envMap["IDENTITY_SERVER_THUMBPRINT"] == "" && envMap["MSI_ENDPOINT"] == "" && envMap["IMDS_ENDPOINT"] == "",
		"conflicting MSI/IMDS env vars not stripped")
	testutil.Require(t, strings.Contains(envMap["NO_PROXY"], "127.0.0.1") && strings.Contains(envMap["NO_PROXY"], "localhost") && strings.Contains(envMap["NO_PROXY"], "corp.local"),
		"NO_PROXY = %q", envMap["NO_PROXY"])
}

func TestShimInstallFindRemoveAndProfile(t *testing.T) {
	home := t.TempDir()
	shimDir := filepath.Join(home, ".local", "bin")
	realDir := filepath.Join(t.TempDir(), "homebrew", "bin")
	testutil.NoError(t, os.MkdirAll(realDir, 0o755))

	realAz := filepath.Join(realDir, ShimFileName())
	testutil.NoError(t, os.WriteFile(realAz, []byte("#!/bin/sh\necho real-az\n"), 0o755))

	pathEnv := shimDir + string(os.PathListSeparator) + realDir

	// ChooseShimDir picks ~/.local/bin even before it exists because it's on PATH ahead of realAz.
	chosen, beforeReal := ChooseShimDir(pathEnv, realAz, home)
	testutil.Require(t, chosen == shimDir && beforeReal, "chosen=(%q, %v), want (%q, true)", chosen, beforeReal, shimDir)

	shimPath, err := InstallShim(shimDir, "/usr/local/bin/tunneler", realAz)
	testutil.NoError(t, err)
	testutil.Require(t, IsShimFile(shimPath), "installed shim not detected")
	testutil.Require(t, !IsShimFile(realAz), "real az falsely flagged as shim")
	testutil.Require(t, PathPrecedes(pathEnv, shimPath, realAz), "expected shim to precede real az on PATH")

	// FindRealAz skips our shim and finds the real az binary.
	foundReal, err := FindRealAz(pathEnv)
	testutil.NoError(t, err)
	testutil.Require(t, foundReal == realAz, "FindRealAz = %q, want %q", foundReal, realAz)

	// InstallShim refuses to clobber a non-shim file.
	_, err = InstallShim(realDir, "/usr/local/bin/tunneler", realAz)
	testutil.Require(t, err != nil, "InstallShim must refuse to overwrite real az")

	// RemoveShim refuses to delete a non-shim file.
	_, err = RemoveShim(realAz)
	testutil.Require(t, err != nil, "RemoveShim must refuse to delete real az")

	// FindInstalledShims + RemoveShim clean up our shim.
	shims := FindInstalledShims(pathEnv, home)
	testutil.Require(t, len(shims) == 1 && shims[0] == shimPath, "FindInstalledShims = %v", shims)
	removed, err := RemoveShim(shimPath)
	testutil.NoError(t, err)
	testutil.Require(t, removed, "expected shim to be removed")
	testutil.Require(t, !IsShimFile(shimPath), "shim still exists after RemoveShim")

	// InspectAzureProfile handles UTF-8 BOM and detects systemAssignedIdentity.
	azDir := t.TempDir()
	profileJSON := "\xEF\xBB\xBF" + `{"subscriptions":[{"id":"sub-123","name":"Dev Sub","tenantId":"ten-456","isDefault":true,"user":{"name":"systemAssignedIdentity","type":"servicePrincipal"}}]}`
	testutil.NoError(t, os.WriteFile(filepath.Join(azDir, "azureProfile.json"), []byte(profileJSON), 0o600))
	prof := InspectAzureProfile(azDir)
	testutil.Require(t, prof.LoggedIn && prof.ManagedIdentity && prof.SubscriptionID == "sub-123" && prof.TenantID == "ten-456",
		"unexpected profile status: %+v", prof)

	_ = runtime.GOOS
}
