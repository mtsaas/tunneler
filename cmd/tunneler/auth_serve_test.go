package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/testutil"
)

func startCLITestAgent(t *testing.T, srv *authpeer.Server) (addr, serverFP string) {
	t.Helper()
	tlsCfg, fp, err := srv.TLSConfig(t.Context())
	testutil.NoError(t, err)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	testutil.NoError(t, err)
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go httpSrv.Serve(ln)
	t.Cleanup(func() {
		httpSrv.Close()
		ln.Close()
	})
	return ln.Addr().String(), fp
}

func TestClientLoginViaAndRefreshLifecycle(t *testing.T) {
	enrolledDir := t.TempDir()
	enrolledStore := authpeer.NewStore(filepath.Join(enrolledDir, "agent.json"))
	const coordURL = "https://tunneler.example.com"

	tok1 := authTestJWT(time.Now().Add(time.Hour))
	tok2 := authTestJWT(time.Now().Add(2 * time.Hour))
	var activeToken atomic.Value
	activeToken.Store(tok1)
	var tokenFetches atomic.Int32
	var needReauth atomic.Bool

	srv := &authpeer.Server{
		Store:    enrolledStore,
		Hostname: "clark-mbp",
		CurrentServer: func(context.Context) (string, error) {
			return coordURL, nil
		},
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			if needReauth.Load() {
				return "", "", time.Time{}, authpeer.ErrReauthRequired
			}
			tokenFetches.Add(1)
			tok := activeToken.Load().(string)
			return coordURL, tok, jwtExpiry(tok), nil
		},
	}
	addr, fp := startCLITestAgent(t, srv)

	// Create a one-time pairing token on the enrolled machine.
	code, _, codeFP, err := enrolledStore.CreatePairingCode(t.Context(), "clark-mbp", "build-box-01", 5*time.Minute)
	testutil.NoError(t, err)
	pairToken, err := authpeer.EncodePairToken(addr, codeFP, code)
	testutil.NoError(t, err)

	// Unenrolled build box starts with no config.json and no --server configured.
	buildConfigPath := filepath.Join(t.TempDir(), "tunneler", "config.json")
	c := authTestClient(t, buildConfigPath)
	testutil.Require(t, c.Server == "", "expected empty server before loginVia")

	testutil.NoError(t, c.loginVia(t.Context(), pairToken, "", "", func(any, string) {}))

	// Verify state saved on build box: coordinator learned, ID token cached, NO refresh token.
	state, err := readAuthState(buildConfigPath)
	testutil.NoError(t, err)
	testutil.Require(t, state.Server == coordURL, "server = %q, want %q", state.Server, coordURL)
	testutil.Require(t, state.IDToken == tok1, "initial ID token mismatch")
	testutil.Require(t, state.RefreshToken == "", "unenrolled machine must never store a refresh token")
	testutil.Require(t, state.Peer.Address == addr && authpeer.EqualFingerprint(state.Peer.ServerFingerprint, fp), "peer pin not persisted")
	testutil.Require(t, state.Peer.AgentHost == "clark-mbp", "agent_host = %q", state.Peer.AgentHost)

	// Cached token is returned without contacting the enrolled agent again.
	before := tokenFetches.Load()
	got, err := c.token(t.Context())
	testutil.NoError(t, err)
	testutil.Require(t, got == tok1, "cached token mismatch")
	testutil.Require(t, tokenFetches.Load() == before, "cached valid token should not call peer")

	// Expire the cached ID token locally; enrolled machine now holds tok2.
	state.IDToken = authTestJWT(time.Now().Add(-time.Minute))
	authTestWrite(t, buildConfigPath, state)
	c2 := authTestClient(t, buildConfigPath)
	origGen := c2.generation
	activeToken.Store(tok2)

	got, err = c2.token(t.Context())
	testutil.NoError(t, err)
	testutil.Require(t, got == tok2, "refreshed token = %q, want tok2", got)
	reloaded, err := readAuthState(buildConfigPath)
	testutil.NoError(t, err)
	testutil.Require(t, reloaded.IDToken == tok2 && reloaded.Generation == origGen && reloaded.RefreshToken == "",
		"peer refresh did not preserve generation and no-refresh-token invariant")

	// When the enrolled machine requires re-auth, c.token fails with errNotLoggedIn + errPeerAuth
	// so authed() does not try to open a local browser on the unenrolled machine.
	reloaded.IDToken = authTestJWT(time.Now().Add(-time.Minute))
	authTestWrite(t, buildConfigPath, reloaded)
	needReauth.Store(true)

	c3 := authTestClient(t, buildConfigPath)
	_, err = c3.token(t.Context())
	testutil.Require(t, errors.Is(err, errNotLoggedIn) && errors.Is(err, errPeerAuth),
		"reauth error = %v, want errNotLoggedIn+errPeerAuth", err)
	codeStr, status := classify(err)
	testutil.Require(t, codeStr == "not_logged_in" && status == exitNotLoggedIn,
		"classify = (%q, %d), want (not_logged_in, %d)", codeStr, status, exitNotLoggedIn)

	// Revoking the peer also produces errNotLoggedIn + errPeerAuth immediately.
	needReauth.Store(false)
	_, err = enrolledStore.RevokePeer(t.Context(), "build-box-01")
	testutil.NoError(t, err)
	_, err = c3.token(t.Context())
	testutil.Require(t, errors.Is(err, errNotLoggedIn) && errors.Is(err, errPeerAuth),
		"revoked error = %v, want errNotLoggedIn+errPeerAuth", err)
}

func TestPeerUnavailableClassifiedAsUnavailable(t *testing.T) {
	// Start and immediately close an agent so the port is guaranteed refused.
	store := authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	srv := &authpeer.Server{
		Store:         store,
		Hostname:      "clark-mbp",
		CurrentServer: func(context.Context) (string, error) { return "https://tunneler.example.com", nil },
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			tok := authTestJWT(time.Now().Add(time.Hour))
			return "https://tunneler.example.com", tok, jwtExpiry(tok), nil
		},
		Approve: func(context.Context, authpeer.ApprovalRequest) (bool, error) { return true, nil },
	}
	tlsCfg, _, err := srv.TLSConfig(t.Context())
	testutil.NoError(t, err)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	testutil.NoError(t, err)
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go httpSrv.Serve(ln)

	cfgPath := filepath.Join(t.TempDir(), "tunneler", "config.json")
	c := authTestClient(t, cfgPath)
	testutil.NoError(t, c.loginVia(t.Context(), ln.Addr().String(), "", "build-box", func(any, string) {}))

	// Shut down the agent and expire the cached token.
	httpSrv.Close()
	ln.Close()
	state, err := readAuthState(cfgPath)
	testutil.NoError(t, err)
	state.IDToken = authTestJWT(time.Now().Add(-time.Minute))
	authTestWrite(t, cfgPath, state)

	c2 := authTestClient(t, cfgPath)
	_, err = c2.token(t.Context())
	testutil.Require(t, errors.Is(err, errPeerUnavailable), "err = %v, want errPeerUnavailable", err)
	codeStr, status := classify(err)
	testutil.Require(t, codeStr == "peer_unavailable" && status == exitUnavailable,
		"classify = (%q, %d), want (peer_unavailable, %d)", codeStr, status, exitUnavailable)
}

func TestAuthedDoesNotFallbackToBrowserForPeerFailure(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("HOME", cfgDir)
	// Point UserConfigDir at a temp config containing an expired peer login
	// whose enrolled agent reports reauth_required.
	c0, err := loadClient()
	testutil.NoError(t, err)

	store := authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	var needReauth atomic.Bool
	srv := &authpeer.Server{
		Store:         store,
		Hostname:      "clark-mbp",
		CurrentServer: func(context.Context) (string, error) { return "https://tunneler.example.com", nil },
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			if needReauth.Load() {
				return "", "", time.Time{}, authpeer.ErrReauthRequired
			}
			tok := authTestJWT(time.Now().Add(time.Hour))
			return "https://tunneler.example.com", tok, jwtExpiry(tok), nil
		},
		Approve: func(context.Context, authpeer.ApprovalRequest) (bool, error) { return true, nil },
	}
	addr, _ := startCLITestAgent(t, srv)
	testutil.NoError(t, c0.loginVia(t.Context(), addr, "", "build-box", func(any, string) {}))

	state, err := readAuthState(c0.path)
	testutil.NoError(t, err)
	state.IDToken = authTestJWT(time.Now().Add(-time.Minute))
	authTestWrite(t, c0.path, state)
	needReauth.Store(true)

	origInteractive := interactive
	origOpen := openBrowser
	t.Cleanup(func() {
		interactive = origInteractive
		openBrowser = origOpen
	})
	interactive = func() bool { return true }
	browserCalled := false
	openBrowser = func(string) error {
		browserCalled = true
		return errors.New("should not be called")
	}

	_, err = authed(t.Context())
	testutil.Require(t, errors.Is(err, errNotLoggedIn) && errors.Is(err, errPeerAuth), "authed err = %v", err)
	testutil.Require(t, !browserCalled, "authed must not launch local browser login for peer auth failure")
}

func TestAuthLoginViaFlagValidation(t *testing.T) {
	cases := [][]string{
		{"auth", "login", "--via", "clark-mbp", "--device-code"},
		{"auth", "login", "--code", "abc"},
		{"auth", "login", "--name", "box"},
	}
	for _, args := range cases {
		cmd := rootCmd()
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		code, status := classify(err)
		if code != "usage" || status != exitUsage {
			t.Errorf("args %v -> (%q, %d, %v), want usage", args, code, status, err)
		}
	}
}

func TestServerOverrideClearsPeerState(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("HOME", cfgDir)
	t.Setenv("TUNNELER_SERVER", "")

	c0, err := loadClient()
	testutil.NoError(t, err)
	authTestWrite(t, c0.path, authState{
		Server:  "https://coord-a.example.com",
		IDToken: authTestJWT(time.Now().Add(time.Hour)),
		Peer: authPeerState{
			Address:           "100.64.0.1:41920",
			ServerFingerprint: "sha256:abcd",
			AgentHost:         "clark-mbp",
		},
		Generation: "g1",
	})

	// Matching TUNNELER_SERVER preserves peer state (how kubectl exec plugin works).
	t.Setenv("TUNNELER_SERVER", "https://coord-a.example.com")
	same, err := loadClient()
	testutil.NoError(t, err)
	testutil.Require(t, same.state.Peer.Address == "100.64.0.1:41920", "matching TUNNELER_SERVER cleared Peer")

	// Different TUNNELER_SERVER clears peer state alongside tokens.
	t.Setenv("TUNNELER_SERVER", "https://coord-b.example.com")
	other, err := loadClient()
	testutil.NoError(t, err)
	testutil.Require(t, other.state.Peer.Address == "" && other.state.IDToken == "", "different TUNNELER_SERVER retained Peer or IDToken")
}

func TestAuthServeCLISubcommands(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("HOME", cfgDir)

	// pair creates a valid pairing token with explicit --address.
	out, errOut, status := cliAs(t, map[string]string{}, "auth", "serve", "pair", "--address", "100.64.0.10", "--name", "build-01", "-o", "json")
	testutil.Require(t, status == 0, "pair failed: status=%d stderr=%q", status, errOut)
	testutil.Require(t, out != "", "pair produced empty stdout")

	// peers initially empty.
	out, errOut, status = cliAs(t, map[string]string{}, "auth", "serve", "peers", "-o", "json")
	testutil.Require(t, status == 0 && out == "[]\n", "peers = (%d, %q, %q)", status, out, errOut)

	// legacy "auth agent" alias continues to work.
	out, errOut, status = cliAs(t, map[string]string{}, "auth", "agent", "peers", "-o", "json")
	testutil.Require(t, status == 0 && out == "[]\n", "agent alias peers = (%d, %q, %q)", status, out, errOut)

	// revoke unknown peer fails cleanly.
	_, _, status = cliAs(t, map[string]string{}, "auth", "serve", "revoke", "nonexistent")
	testutil.Require(t, status != 0, "revoking nonexistent peer should fail")
}

func TestPeerProactiveRefreshAndSoftFallback(t *testing.T) {
	store := authpeer.NewStore(filepath.Join(t.TempDir(), "agent.json"))
	const coordURL = "https://tunneler.example.com"
	tokFresh := authTestJWT(time.Now().Add(time.Hour))
	var failPeer atomic.Bool

	srv := &authpeer.Server{
		Store:         store,
		Hostname:      "clark-mbp",
		CurrentServer: func(context.Context) (string, error) { return coordURL, nil },
		TokenProvider: func(context.Context) (string, string, time.Time, error) {
			if failPeer.Load() {
				return "", "", time.Time{}, authpeer.ErrReauthRequired
			}
			return coordURL, tokFresh, jwtExpiry(tokFresh), nil
		},
		Approve: func(context.Context, authpeer.ApprovalRequest) (bool, error) { return true, nil },
	}
	addr, _ := startCLITestAgent(t, srv)

	cfgPath := filepath.Join(t.TempDir(), "tunneler", "config.json")
	c := authTestClient(t, cfgPath)
	testutil.NoError(t, c.loginVia(t.Context(), addr, "", "build-box", func(any, string) {}))

	// With 3 minutes left (inside 5m proactive window, above 1m hard floor):
	// 1. When peer fails, soft fallback returns the still-valid cached token.
	tok3m := authTestJWT(time.Now().Add(3 * time.Minute))
	state, err := readAuthState(cfgPath)
	testutil.NoError(t, err)
	state.IDToken = tok3m
	authTestWrite(t, cfgPath, state)

	failPeer.Store(true)
	c2 := authTestClient(t, cfgPath)
	got, err := c2.token(t.Context())
	testutil.NoError(t, err)
	testutil.Require(t, got == tok3m, "expected soft fallback to cached 3m token, got %q", got)

	// 2. When peer is healthy, proactive refresh replaces the 3m token with tokFresh.
	failPeer.Store(false)
	got, err = c2.token(t.Context())
	testutil.NoError(t, err)
	testutil.Require(t, got == tokFresh, "expected proactive refresh to tokFresh")

	// 3. Inside 1m hard floor, failure returns structured peerError metadata.
	state, err = readAuthState(cfgPath)
	testutil.NoError(t, err)
	state.IDToken = authTestJWT(time.Now().Add(30 * time.Second))
	authTestWrite(t, cfgPath, state)
	failPeer.Store(true)
	c3 := authTestClient(t, cfgPath)
	_, err = c3.token(t.Context())
	var pe *peerError
	testutil.Require(t, errors.As(err, &pe) && pe.peerCode == authpeer.CodeReauthRequired && pe.peerHost == "clark-mbp" && pe.peerAddress == addr,
		"expected structured peerError, got %v", err)
}
