package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/coordinator"
)

// client talks to the coordinator using the state saved by earlier commands:
// which coordinator, and the login to present to it.
type client struct {
	*coordinator.Client
	path string

	mu         sync.Mutex // guards state, which connect refreshes from many goroutines
	state      authState
	saved      authState // disk snapshot used to reject a stale device-login result
	generation string    // login/config changes end a running client's authority
}

// loadClient reads the saved state. A missing file is not an error.
func loadClient() (*client, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	c := &client{path: filepath.Join(dir, "tunneler", "config.json")}
	c.Client = &coordinator.Client{Token: c.token, HTTP: &http.Client{Transport: logTransport{}}}
	defer func() { c.Server = c.state.Server }()
	c.state, err = readAuthState(c.path)
	if err != nil {
		return nil, err
	}
	c.saved, c.generation = c.state, c.state.Generation
	// For automation, which would rather not write a file first. A login
	// belongs to the server it was made with, so it is not carried over.
	if server := strings.TrimRight(os.Getenv("TUNNELER_SERVER"), "/"); server != "" && server != c.state.Server {
		c.state.Server, c.state.IDToken, c.state.RefreshToken, c.state.Peer = server, "", "", authPeerState{}
	}
	return c, nil
}

// logTransport records each request to the coordinator, for --verbose.
type logTransport struct{}

func (logTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err == nil {
		log.Debug("coordinator request", "method", req.Method, "path", req.URL.Path, "status", resp.StatusCode,
			"took", time.Since(start).Round(time.Millisecond).String())
	}
	return resp, err
}

// oauth returns the OAuth 2.0 configuration for the identity provider at
// issuer, as the app registration clientID. Codes and the refresh token
// cross the URLs it names, so they must all be https.
func oauth(ctx context.Context, issuer, clientID string) (*oauth2.Config, error) {
	log.Debug("discovering identity provider", "issuer", issuer, "client_id", clientID)
	if !strings.HasPrefix(issuer, "https://") {
		return nil, fmt.Errorf("the identity provider must be an https:// URL, not %q", issuer)
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	endpoint := provider.Endpoint()
	for _, u := range []string{endpoint.AuthURL, endpoint.DeviceAuthURL, endpoint.TokenURL} {
		if u != "" && !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("the identity provider's endpoints must be https:// URLs, not %q", u)
		}
	}
	// The coordinator reads only the ID token, for which profile gives the
	// person's name, and offline_access yields a refresh token. The scopes
	// are fixed here so that a coordinator cannot have people consent to
	// more.
	return &oauth2.Config{ClientID: clientID, Endpoint: endpoint, Scopes: []string{"openid", "profile", "offline_access"}}, nil
}

// errProviderChanged is why a login is dropped when the coordinator names
// an identity provider other than the one that the login was made with.
var errProviderChanged = errors.New("the coordinator's identity provider has changed")

const (
	localTokenRefreshWindow = time.Minute
	peerTokenRefreshWindow  = 5 * time.Minute
	peerTokenHardFloor      = time.Minute
)

// token returns a current ID token, refreshing and saving it if necessary.
func (c *client) token(ctx context.Context) (string, error) {
	return c.tokenWithMinValidity(ctx, localTokenRefreshWindow)
}

// tokenWithMinValidity returns an ID token with at least minValidity remaining
// when possible, refreshing from Entra or a configured auth peer as needed.
func (c *client) tokenWithMinValidity(ctx context.Context, minValidity time.Duration) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, err := lockAuthState(ctx, c.path)
	if err != nil {
		return "", err
	}
	defer unlock()
	state, err := readAuthState(c.path)
	if err != nil {
		return "", err
	}
	if state.Server != c.Server || state.Generation != c.generation {
		return "", fmt.Errorf("%w: the saved coordinator or login changed; restart this command", errNotLoggedIn)
	}
	c.state, c.saved = state, state
	remaining := time.Until(jwtExpiry(c.state.IDToken))
	if c.state.Peer.Address != "" {
		window := max(minValidity, peerTokenRefreshWindow)
		if remaining > window {
			return c.state.IDToken, nil
		}
		tok, err := c.refreshViaPeer(ctx, state)
		if err == nil {
			return tok, nil
		}
		// If the peer is briefly unreachable or waiting on MFA while the cached
		// token is still comfortably valid, keep using it rather than failing early.
		if remaining > peerTokenHardFloor && ctx.Err() == nil {
			log.Warn("Could not renew token from auth peer; continuing with cached token",
				"peer", c.state.Peer.Address, "expires_at", jwtExpiry(c.state.IDToken), "err", err)
			return c.state.IDToken, nil
		}
		return "", err
	}
	if remaining > minValidity {
		return c.state.IDToken, nil
	}
	if c.state.RefreshToken == "" {
		return "", fmt.Errorf("%w; run: tunneler auth login", errNotLoggedIn)
	}
	log.Debug("ID token expired or about to; refreshing", "expired_at", jwtExpiry(c.state.IDToken))
	// The refresh token goes only to the identity provider that issued it.
	// If the coordinator now names another, the login is of no use to it
	// anyway, so it is dropped rather than sent there.
	ac, err := c.AuthConfig(ctx)
	if err != nil {
		return "", err
	}
	if ac.Issuer != c.state.Issuer || ac.ClientID != c.state.ClientID {
		log.Debug("dropping the login", "issuer", c.state.Issuer, "client_id", c.state.ClientID,
			"coordinator_issuer", ac.Issuer, "coordinator_client_id", ac.ClientID)
		state.IDToken, state.RefreshToken = "", ""
		state.Generation = rand.Text()
		if err := writeAuthState(c.path, &state); err != nil {
			return "", err
		}
		c.state, c.saved, c.generation = state, state, state.Generation
		return "", fmt.Errorf("%w: %w; run: tunneler auth login", errNotLoggedIn, errProviderChanged)
	}
	conf, err := oauth(ctx, c.state.Issuer, c.state.ClientID)
	if err != nil {
		return "", err
	}
	tok, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: c.state.RefreshToken}).Token()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", authRenewalError(err)
	}
	state, err = refreshedAuthState(state, tok)
	if err != nil {
		return "", err
	}
	if err := writeAuthState(c.path, &state); err != nil {
		return "", err
	}
	c.state, c.saved = state, state
	return state.IDToken, nil
}

// refreshViaPeer fetches a fresh short-lived ID token from the enrolled
// machine's auth agent. Must be called while holding c.mu and the state lock.
func (c *client) refreshViaPeer(ctx context.Context, state authState) (string, error) {
	peer := state.Peer
	peerLabel := peer.AgentHost
	if peerLabel == "" {
		peerLabel = peer.Address
	}
	log.Debug("ID token expired or about to; requesting renewal from auth peer", "peer", peer.Address, "expired_at", jwtExpiry(state.IDToken))
	resp, err := authpeer.FetchToken(ctx, authpeer.PeerConfig{
		Address:           peer.Address,
		ServerFingerprint: peer.ServerFingerprint,
		ClientCertPEM:     peer.ClientCertPEM,
		ClientKeyPEM:      peer.ClientKeyPEM,
	}, c.Server)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		var agentErr *authpeer.AgentError
		if errors.As(err, &agentErr) {
			host := agentErr.AgentHost
			if host == "" {
				host = peerLabel
			}
			switch agentErr.Code {
			case authpeer.CodeReauthRequired, authpeer.CodePeerRevoked, authpeer.CodeServerMismatch, authpeer.CodeAuthDisabled:
				return "", &peerError{
					err:         fmt.Errorf("%w: %w: %s", errNotLoggedIn, errPeerAuth, agentErr.Message),
					peerCode:    agentErr.Code,
					peerHost:    host,
					peerAddress: peer.Address,
				}
			}
			return "", &peerError{
				err:         fmt.Errorf("%w: auth peer %s rejected token renewal: %s", errPeerUnavailable, host, agentErr.Message),
				peerCode:    agentErr.Code,
				peerHost:    host,
				peerAddress: peer.Address,
			}
		}
		return "", &peerError{
			err: fmt.Errorf("%w: cannot reach peer %s (%s): %w; make sure \"tunneler serve\" is running on %s",
				errPeerUnavailable, peerLabel, peer.Address, err, peerLabel),
			peerCode:    "unreachable",
			peerHost:    peerLabel,
			peerAddress: peer.Address,
		}
	}
	if resp.IDToken == "" {
		return "", &peerError{
			err:         fmt.Errorf("%w: auth peer %s returned no ID token", errPeerUnavailable, peerLabel),
			peerCode:    "empty_token",
			peerHost:    peerLabel,
			peerAddress: peer.Address,
		}
	}
	state.IDToken = resp.IDToken
	if resp.AgentHost != "" {
		state.Peer.AgentHost = resp.AgentHost
	}
	if err := writeAuthState(c.path, &state); err != nil {
		return "", err
	}
	c.state, c.saved = state, state
	return state.IDToken, nil
}

// jwtExpiry returns the exp claim of a JWT, or the zero time if there is
// none. The token is not verified; that is the coordinator's job.
func jwtExpiry(token string) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

// authed loads the client and makes sure that it has a current login, so
// that a command fails for want of one before it does anything else. A
// person at a terminal whose login has expired, or who has none, is signed
// in there and then; a script is told to run "tunneler auth login".
func authed(ctx context.Context) (*client, error) {
	c, err := loadClient()
	if err != nil {
		return nil, err
	}
	if c.Server == "" {
		return nil, errors.New("no coordinator configured; run: tunneler config --server URL")
	}
	_, err = c.token(ctx)
	if !errors.Is(err, errNotLoggedIn) || errors.Is(err, errPeerAuth) || !interactive() {
		return c, err
	}
	// The identity provider's reason, such as a sign-in frequency policy,
	// is detail for --verbose; the person needs only to sign in.
	log.Debug("the login cannot be used", "err", err)
	switch {
	case errors.Is(err, errProviderChanged):
		fmt.Fprint(os.Stderr, "The coordinator's identity provider has changed, so you need to sign in again.\n\n")
	case c.state.IDToken != "":
		fmt.Fprint(os.Stderr, "Your login has expired, so you need to sign in again.\n\n")
	default:
		fmt.Fprint(os.Stderr, "You are not logged in yet.\n\n")
	}
	err = c.login(ctx, false, func(_ any, text string) { fmt.Fprintln(os.Stderr, text) })
	if err != nil {
		return c, fmt.Errorf("%w: signing in failed: %w", errNotLoggedIn, err)
	}
	fmt.Fprint(os.Stderr, "Signed in.\n\n")
	return c, nil
}
