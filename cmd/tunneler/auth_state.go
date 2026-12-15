package main

import (
	"context"
	"crypto/rand"
	"fmt"

	"golang.org/x/oauth2"

	"github.com/mtsaas/tunneler/internal/clientauth"
)

type (
	authPeerState = clientauth.PeerState
	authState     = clientauth.State
)

func readAuthState(path string) (authState, error) {
	return clientauth.ReadState(path)
}

func lockAuthState(ctx context.Context, path string) (func(), error) {
	return clientauth.LockState(ctx, path)
}

func writeAuthState(path string, state *authState) error {
	return clientauth.WriteState(path, state)
}

func refreshedAuthState(state authState, tok *oauth2.Token) (authState, error) {
	return clientauth.RefreshedState(state, tok)
}

func authRenewalError(err error) error {
	return clientauth.AuthRenewalError(err)
}

// Device authorization can take minutes. Compare the original revision so a
// completed old flow cannot undo a newer login, cleared state or server choice.
func (c *client) storeLogin(ctx context.Context, tok *oauth2.Token, issuer, clientID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, err := lockAuthState(ctx, c.path)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := readAuthState(c.path)
	if err != nil {
		return err
	}
	if current != c.saved {
		return fmt.Errorf("%w: saved login changed during sign-in; run: tunneler auth login", errNotLoggedIn)
	}
	state := authState{Server: c.Server, Issuer: issuer, ClientID: clientID, RefreshToken: tok.RefreshToken, Generation: rand.Text()}
	state, err = refreshedAuthState(state, tok)
	if err != nil {
		return err
	}
	if err := writeAuthState(c.path, &state); err != nil {
		return err
	}
	c.state, c.saved, c.generation = state, state, state.Generation
	return nil
}

// storePeerLogin persists a login delegated through an enrolled machine's auth
// agent. Only the short-lived ID token and pinned peer material are stored;
// no refresh token ever reaches this machine.
func (c *client) storePeerLogin(ctx context.Context, server, idToken string, peer authPeerState) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, err := lockAuthState(ctx, c.path)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := readAuthState(c.path)
	if err != nil {
		return err
	}
	if current != c.saved {
		return fmt.Errorf("%w: saved login changed during sign-in; run: tunneler auth login --via %s", errNotLoggedIn, peer.Address)
	}
	state := authState{
		Server:     server,
		IDToken:    idToken,
		Peer:       peer,
		Generation: rand.Text(),
	}
	if err := writeAuthState(c.path, &state); err != nil {
		return err
	}
	c.state, c.saved, c.generation = state, state, state.Generation
	c.Server = server
	return nil
}

func (c *client) setServer(ctx context.Context, server string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock, err := lockAuthState(ctx, c.path)
	if err != nil {
		return err
	}
	defer unlock()
	state := authState{Server: server, Generation: rand.Text()}
	if err := writeAuthState(c.path, &state); err != nil {
		return err
	}
	c.state, c.saved, c.generation = state, state, state.Generation
	c.Server = server
	return nil
}
