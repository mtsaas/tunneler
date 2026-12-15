package clientauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/coordclient"
)

const (
	LocalTokenRefreshWindow = time.Minute
	PeerTokenRefreshWindow  = 5 * time.Minute
	PeerTokenHardFloor      = time.Minute
)

// Store manages reading, locking, and refreshing a client's ID token from a
// tunneler state file (supporting both direct OIDC refresh and paired auth
// peer delegation).
type Store struct {
	Path   string
	Server string
	HTTP   *http.Client
	Log    *slog.Logger

	coord *coordclient.Client

	mu         sync.Mutex
	state      State
	saved      State
	generation string
}

// LoadStore loads saved login state from path. A missing file is not an error.
// If serverOverride is non-empty and differs from the saved server, the login
// credentials are not carried over to the other coordinator.
func LoadStore(path, serverOverride string, httpClient *http.Client, log *slog.Logger) (*Store, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	state, err := ReadState(path)
	if err != nil {
		return nil, err
	}
	saved, generation := state, state.Generation
	if server := strings.TrimRight(serverOverride, "/"); server != "" && server != state.Server {
		state.Server, state.IDToken, state.RefreshToken, state.Peer = server, "", "", PeerState{}
	}
	s := &Store{
		Path:       path,
		Server:     state.Server,
		HTTP:       httpClient,
		Log:        log,
		state:      state,
		saved:      saved,
		generation: generation,
	}
	s.coord = &coordclient.Client{Server: s.Server, HTTP: httpClient}
	return s, nil
}

// Token returns a current ID token, refreshing and saving it if necessary.
func (s *Store) Token(ctx context.Context) (string, error) {
	return s.TokenWithMinValidity(ctx, LocalTokenRefreshWindow)
}

// TokenWithMinValidity returns an ID token with at least minValidity remaining
// when possible, refreshing from the identity provider or configured auth peer
// as needed.
func (s *Store) TokenWithMinValidity(ctx context.Context, minValidity time.Duration) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := LockState(ctx, s.Path)
	if err != nil {
		return "", err
	}
	defer unlock()
	state, err := ReadState(s.Path)
	if err != nil {
		return "", err
	}
	if state.Server != s.Server || state.Generation != s.generation {
		return "", fmt.Errorf("%w: the saved coordinator or login changed; restart this command", ErrNotLoggedIn)
	}
	s.state, s.saved = state, state
	remaining := time.Until(JWTExpiry(s.state.IDToken))
	if s.state.Peer.Address != "" {
		window := max(minValidity, PeerTokenRefreshWindow)
		if remaining > window {
			return s.state.IDToken, nil
		}
		tok, err := s.refreshViaPeer(ctx, state)
		if err == nil {
			return tok, nil
		}
		if remaining > PeerTokenHardFloor && ctx.Err() == nil {
			s.Log.Warn("Could not renew token from auth peer; continuing with cached token",
				"peer", s.state.Peer.Address, "expires_at", JWTExpiry(s.state.IDToken), "err", err)
			return s.state.IDToken, nil
		}
		return "", err
	}
	if remaining > minValidity {
		return s.state.IDToken, nil
	}
	if s.state.RefreshToken == "" {
		return "", fmt.Errorf("%w; run: tunneler auth login", ErrNotLoggedIn)
	}
	s.Log.Debug("ID token expired or about to; refreshing", "expired_at", JWTExpiry(s.state.IDToken))
	// The refresh token goes only to the identity provider that issued it.
	// If the coordinator now names another, the login is of no use to it
	// anyway, so it is dropped rather than sent there.
	ac, err := s.coord.AuthConfig(ctx)
	if err != nil {
		return "", err
	}
	if ac.Issuer != s.state.Issuer || ac.ClientID != s.state.ClientID {
		s.Log.Debug("dropping the login", "issuer", s.state.Issuer, "client_id", s.state.ClientID,
			"coordinator_issuer", ac.Issuer, "coordinator_client_id", ac.ClientID)
		state.IDToken, state.RefreshToken = "", ""
		state.Generation = rand.Text()
		if err := WriteState(s.Path, &state); err != nil {
			return "", err
		}
		s.state, s.saved, s.generation = state, state, state.Generation
		return "", fmt.Errorf("%w: %w; run: tunneler auth login", ErrNotLoggedIn, ErrProviderChanged)
	}
	conf, err := OAuthConfig(ctx, s.state.Issuer, s.state.ClientID, s.HTTP, s.Log)
	if err != nil {
		return "", err
	}
	tokenCtx := ctx
	if s.HTTP != nil {
		tokenCtx = context.WithValue(tokenCtx, oauth2.HTTPClient, s.HTTP)
	}
	tok, err := conf.TokenSource(tokenCtx, &oauth2.Token{RefreshToken: s.state.RefreshToken}).Token()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", AuthRenewalError(err)
	}
	state, err = RefreshedState(state, tok)
	if err != nil {
		return "", err
	}
	if err := WriteState(s.Path, &state); err != nil {
		return "", err
	}
	s.state, s.saved = state, state
	return state.IDToken, nil
}

func (s *Store) refreshViaPeer(ctx context.Context, state State) (string, error) {
	peer := state.Peer
	peerLabel := peer.AgentHost
	if peerLabel == "" {
		peerLabel = peer.Address
	}
	s.Log.Debug("ID token expired or about to; requesting renewal from auth peer", "peer", peer.Address, "expired_at", JWTExpiry(state.IDToken))
	resp, err := authpeer.FetchToken(ctx, authpeer.PeerConfig{
		Address:           peer.Address,
		ServerFingerprint: peer.ServerFingerprint,
		ClientCertPEM:     peer.ClientCertPEM,
		ClientKeyPEM:      peer.ClientKeyPEM,
	}, s.Server)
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
				return "", &PeerError{
					Err:         fmt.Errorf("%w: %w: %s", ErrNotLoggedIn, ErrPeerAuth, agentErr.Message),
					PeerCode:    agentErr.Code,
					PeerHost:    host,
					PeerAddress: peer.Address,
				}
			}
			return "", &PeerError{
				Err:         fmt.Errorf("%w: auth peer %s rejected token renewal: %s", ErrPeerUnavailable, host, agentErr.Message),
				PeerCode:    agentErr.Code,
				PeerHost:    host,
				PeerAddress: peer.Address,
			}
		}
		return "", &PeerError{
			Err: fmt.Errorf("%w: cannot reach peer %s (%s): %w; make sure \"tunneler serve\" is running on %s",
				ErrPeerUnavailable, peerLabel, peer.Address, err, peerLabel),
			PeerCode:    "unreachable",
			PeerHost:    peerLabel,
			PeerAddress: peer.Address,
		}
	}
	if resp.IDToken == "" {
		return "", &PeerError{
			Err:         fmt.Errorf("%w: auth peer %s returned no ID token", ErrPeerUnavailable, peerLabel),
			PeerCode:    "empty_token",
			PeerHost:    peerLabel,
			PeerAddress: peer.Address,
		}
	}
	state.IDToken = resp.IDToken
	if resp.AgentHost != "" {
		state.Peer.AgentHost = resp.AgentHost
	}
	if err := WriteState(s.Path, &state); err != nil {
		return "", err
	}
	s.state, s.saved = state, state
	return state.IDToken, nil
}
