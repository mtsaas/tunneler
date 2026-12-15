// Package clientauth manages tunneler client login state on disk, cross-process
// state locking, OIDC token refresh, and auth-peer token delegation.
package clientauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Sentinel errors returned when client authentication is missing, expired, or
// delegated through an unavailable auth peer.
var (
	// ErrNotLoggedIn marks errors that signing in ("tunneler auth login") resolves.
	ErrNotLoggedIn = errors.New("not logged in")

	// ErrProviderChanged indicates the coordinator now advertises a different
	// identity provider or client ID than the one that issued the saved login.
	ErrProviderChanged = errors.New("the coordinator's identity provider has changed")

	// ErrPeerAuth marks auth failures reported by a remote auth peer.
	ErrPeerAuth = errors.New("auth peer")

	// ErrPeerUnavailable marks a paired auth peer that cannot be reached right now.
	ErrPeerUnavailable = errors.New("auth peer unavailable")
)

// PeerError attaches structured peer metadata to an auth error.
type PeerError struct {
	Err         error
	PeerCode    string
	PeerHost    string
	PeerAddress string
}

func (e *PeerError) Error() string { return e.Err.Error() }
func (e *PeerError) Unwrap() error { return e.Err }

// PeerState holds the pinned mTLS configuration for a paired auth peer.
type PeerState struct {
	Address           string `json:"address,omitempty"`
	ServerFingerprint string `json:"server_fingerprint,omitempty"`
	AgentHost         string `json:"agent_host,omitempty"`
	ClientCertPEM     string `json:"client_cert_pem,omitempty"`
	ClientKeyPEM      string `json:"client_key_pem,omitempty"`
}

// State is the persisted client configuration and login state saved in
// config.json.
type State struct {
	Server string `json:"server"`
	// Refresh credentials stay bound to the provider and app registration
	// that issued them, even if the coordinator changes its auth config.
	Issuer       string    `json:"issuer,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Peer         PeerState `json:"peer,omitzero"`
	Revision     string    `json:"revision,omitempty"`
	Generation   string    `json:"auth_generation,omitempty"`
}

// DefaultStatePath returns the default CLI login state path
// (<UserConfigDir>/tunneler/config.json).
func DefaultStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "config.json"), nil
}

// ReadState reads the saved state file. A missing file returns a zero State
// and a nil error.
func ReadState(path string) (State, error) {
	var state State
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() {
		return state, fmt.Errorf("%s: login state must be a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return state, fmt.Errorf("%s: login state permissions must be 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("%s: %w", path, err)
	}
	// Legacy state cannot identify the provider allowed to receive its
	// refresh token. Keep its ID token usable until it expires.
	if state.Issuer == "" {
		state.RefreshToken = ""
	}
	return state, nil
}

// LockState acquires an exclusive cross-process lock adjacent to path.
// The lock has a stable inode; locking config.json would stop coordinating
// readers after its atomic replacement. OS locks are released on process exit.
func LockState(ctx context.Context, path string) (func(), error) {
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
		return nil, fmt.Errorf("%s: login lock must be a regular file", lockPath)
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
		ok, err := tryLock(f)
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

// WriteState atomically replaces path with state. Call only while holding
// LockState.
func WriteState(path string, state *State) error {
	state.Revision = rand.Text()
	return WritePrivateState(path, state)
}

// WritePrivateState atomically writes value as 0600 JSON so concurrent readers
// see a complete file.
func WritePrivateState(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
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

// RefreshedState updates state from a refreshed OAuth2 token.
func RefreshedState(state State, tok *oauth2.Token) (State, error) {
	idToken, _ := tok.Extra("id_token").(string)
	if idToken == "" {
		return state, errors.New("identity provider returned no ID token")
	}
	state.IDToken = idToken
	if tok.RefreshToken != "" {
		state.RefreshToken = tok.RefreshToken
	}
	return state, nil
}

// AuthRenewalError wraps an OAuth2 refresh error without echoing credential
// fields from the provider response body.
func AuthRenewalError(err error) error {
	var rejected *oauth2.RetrieveError
	if errors.As(err, &rejected) && rejected.Response != nil {
		return fmt.Errorf("%w: the login could not be renewed (identity provider returned HTTP %d); run: tunneler auth login", ErrNotLoggedIn, rejected.Response.StatusCode)
	}
	return fmt.Errorf("%w: the login could not be renewed; run: tunneler auth login", ErrNotLoggedIn)
}

// JWTExpiry returns the exp claim of a JWT, or the zero time if there is
// none. The token is not verified; that is the coordinator's job.
func JWTExpiry(token string) time.Time {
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

// ValidateCoordinatorURL ensures server is a valid https:// URL (or http:// on
// loopback for local development/testing).
func ValidateCoordinatorURL(server string) error {
	if server == "" {
		return errors.New("coordinator URL is empty")
	}
	u, err := url.Parse(server)
	if err != nil {
		return err
	}
	loopback := u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return errors.New("coordinator URL must use https://")
	}
	return nil
}

// OAuthConfig discovers the OAuth 2.0 configuration for issuer and clientID.
// Codes and refresh tokens cross the returned URLs, so all must be https://.
func OAuthConfig(ctx context.Context, issuer, clientID string, httpClient *http.Client, log *slog.Logger) (*oauth2.Config, error) {
	if log != nil {
		log.Debug("discovering identity provider", "issuer", issuer, "client_id", clientID)
	}
	if !strings.HasPrefix(issuer, "https://") {
		return nil, fmt.Errorf("the identity provider must be an https:// URL, not %q", issuer)
	}
	if httpClient != nil {
		ctx = oidc.ClientContext(ctx, httpClient)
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
