package authpeer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// TrustedPeer is a paired peer machine allowed to access this machine's
// tunneler server (auth tokens, MCP servers, port mirroring).
type TrustedPeer struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Fingerprint   string    `json:"fingerprint"`
	Address       string    `json:"address,omitempty"`
	Version       string    `json:"version,omitempty"`
	Hostname      string    `json:"hostname,omitempty"`
	Username      string    `json:"username,omitempty"`
	TailscaleNode string    `json:"tailscale_node,omitempty"`
	TailscaleUser string    `json:"tailscale_user,omitempty"`
	ApprovedAt    time.Time `json:"approved_at"`
	LastUsedAt    time.Time `json:"last_used_at,omitempty"`
}

// ReachableAddress returns the peer's normalized host:port for outbound
// connections, preferring the stored Address and falling back to TailscaleNode.
func (p TrustedPeer) ReachableAddress() string {
	if addr := strings.TrimSpace(p.Address); addr != "" {
		if norm, err := NormalizeAddress(addr); err == nil {
			return norm
		}
		return addr
	}
	if node := strings.TrimSpace(p.TailscaleNode); node != "" {
		if norm, err := NormalizeAddress(node); err == nil {
			return norm
		}
	}
	return ""
}

type pairingCodeRecord struct {
	Hash      string    `json:"hash"`
	Name      string    `json:"name,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type agentState struct {
	CertPEM      string              `json:"cert_pem,omitempty"`
	KeyPEM       string              `json:"key_pem,omitempty"`
	Peers        []TrustedPeer       `json:"peers,omitempty"`
	PairingCodes []pairingCodeRecord `json:"pairing_codes,omitempty"`
}

// Store persists this machine's unified Ed25519 identity keypair, trusted
// peers, and short-lived one-time pairing codes in a private 0600 JSON file
// coordinated by an OS file lock. Because every read/write uses the lock,
// separate CLI commands ("pair", "peers", "revoke") take effect immediately on
// a running "tunneler serve".
type Store struct {
	path string
	now  func() time.Time
}

// NewStore opens (without yet creating) an agent state store at path.
func NewStore(path string) *Store {
	return &Store{path: path, now: time.Now}
}

// Path returns the filesystem path of the store file.
func (s *Store) Path() string { return s.path }

func (s *Store) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// EnsureIdentityPEM loads this machine's persistent Ed25519 identity as PEM
// strings (generating and saving one if none exists yet) and returns its
// canonical SHA-256 fingerprint.
func (s *Store) EnsureIdentityPEM(ctx context.Context, commonName string) (certPEM, keyPEM, fp string, err error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return "", "", "", err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return "", "", "", err
	}
	if state.CertPEM != "" && state.KeyPEM != "" {
		if _, fp, err := ParseIdentity(state.CertPEM, state.KeyPEM); err == nil {
			return state.CertPEM, state.KeyPEM, fp, nil
		}
	}
	if commonName == "" {
		commonName = "tunneler-auth-agent"
	}
	certPEM, keyPEM, err = GenerateIdentity(commonName)
	if err != nil {
		return "", "", "", err
	}
	_, fp, err = ParseIdentity(certPEM, keyPEM)
	if err != nil {
		return "", "", "", err
	}
	state.CertPEM, state.KeyPEM = certPEM, keyPEM
	if err := writeAgentState(s.path, &state); err != nil {
		return "", "", "", err
	}
	return certPEM, keyPEM, fp, nil
}

// ImportIdentityIfMissing adopts an existing PEM keypair (for example from a
// prior peer login in config.json) into agent.json if no valid identity is
// stored yet, so the machine presents one unified identity as both client and
// server.
func (s *Store) ImportIdentityIfMissing(ctx context.Context, certPEM, keyPEM string) error {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return nil
	}
	if _, _, err := ParseIdentity(certPEM, keyPEM); err != nil {
		return err
	}
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return err
	}
	if state.CertPEM != "" && state.KeyPEM != "" {
		if _, _, err := ParseIdentity(state.CertPEM, state.KeyPEM); err == nil {
			return nil
		}
	}
	state.CertPEM, state.KeyPEM = certPEM, keyPEM
	return writeAgentState(s.path, &state)
}

// EnsureIdentity loads the agent's persistent Ed25519 identity or generates
// and saves one if none exists yet.
func (s *Store) EnsureIdentity(ctx context.Context, commonName string) (tls.Certificate, string, error) {
	certPEM, keyPEM, _, err := s.EnsureIdentityPEM(ctx, commonName)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return ParseIdentity(certPEM, keyPEM)
}

// FindPeer looks up an approved peer by canonical certificate fingerprint.
func (s *Store) FindPeer(ctx context.Context, fingerprint string) (*TrustedPeer, error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return nil, err
	}
	for i := range state.Peers {
		if EqualFingerprint(state.Peers[i].Fingerprint, fingerprint) {
			peer := state.Peers[i]
			return &peer, nil
		}
	}
	return nil, nil
}

// ResolvePeer looks up a trusted peer matching idOrName by exact ID,
// fingerprint, fingerprint prefix (>=6 hex chars), or case-insensitive Name,
// Hostname, or TailscaleNode.
func (s *Store) ResolvePeer(ctx context.Context, idOrName string) (*TrustedPeer, error) {
	query := strings.TrimSpace(idOrName)
	if query == "" {
		return nil, errors.New("peer ID or name is required")
	}
	peers, err := s.ListPeers(ctx)
	if err != nil {
		return nil, err
	}
	matches := matchPeers(peers, query)
	if len(matches) == 0 {
		return nil, fmt.Errorf("no paired peer matches %q", idOrName)
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("more than one paired peer matches %q; specify the peer ID instead", idOrName)
	}
	peer := peers[matches[0]]
	return &peer, nil
}

func matchPeers(peers []TrustedPeer, query string) []int {
	var matches []int
	qLower := strings.ToLower(strings.TrimSuffix(query, "."))
	qHex := strings.TrimPrefix(qLower, fingerprintPrefix)
	for i, p := range peers {
		fpHex := strings.TrimPrefix(strings.ToLower(p.Fingerprint), fingerprintPrefix)
		tsNode := strings.ToLower(strings.TrimSuffix(p.TailscaleNode, "."))
		tsShort, _, _ := strings.Cut(tsNode, ".")
		switch {
		case strings.EqualFold(p.ID, query):
			matches = append(matches, i)
		case EqualFingerprint(p.Fingerprint, query):
			matches = append(matches, i)
		case len(qHex) >= 6 && strings.HasPrefix(fpHex, qHex):
			matches = append(matches, i)
		case strings.EqualFold(p.Name, query):
			matches = append(matches, i)
		case p.Hostname != "" && strings.EqualFold(p.Hostname, query):
			matches = append(matches, i)
		case tsNode != "" && (tsNode == qLower || tsShort == qLower):
			matches = append(matches, i)
		}
	}
	return matches
}

// AddPeer records (or updates) an approved peer keyed by its certificate
// fingerprint.
func (s *Store) AddPeer(ctx context.Context, peer TrustedPeer) (TrustedPeer, error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return TrustedPeer{}, err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return TrustedPeer{}, err
	}
	if peer.ID == "" {
		peer.ID = ShortFingerprint(peer.Fingerprint)
	}
	if peer.ApprovedAt.IsZero() {
		peer.ApprovedAt = s.currentTime()
	}
	if peer.Name == "" {
		peer.Name = peer.Hostname
	}
	if peer.Name == "" {
		peer.Name = peer.ID
	}
	updated := false
	for i := range state.Peers {
		if EqualFingerprint(state.Peers[i].Fingerprint, peer.Fingerprint) {
			prev := state.Peers[i]
			if !prev.ApprovedAt.IsZero() {
				peer.ApprovedAt = prev.ApprovedAt
			}
			if peer.Address == "" {
				peer.Address = prev.Address
			}
			if peer.Version == "" {
				peer.Version = prev.Version
			}
			if peer.TailscaleNode == "" {
				peer.TailscaleNode = prev.TailscaleNode
			}
			if peer.TailscaleUser == "" {
				peer.TailscaleUser = prev.TailscaleUser
			}
			if peer.Hostname == "" {
				peer.Hostname = prev.Hostname
			}
			if peer.Username == "" {
				peer.Username = prev.Username
			}
			state.Peers[i] = peer
			updated = true
			break
		}
	}
	if !updated {
		state.Peers = append(state.Peers, peer)
	}
	if err := writeAgentState(s.path, &state); err != nil {
		return TrustedPeer{}, err
	}
	return peer, nil
}

// TouchPeer updates LastUsedAt for an approved peer.
func (s *Store) TouchPeer(ctx context.Context, fingerprint string) error {
	return s.TouchPeerMetadata(ctx, fingerprint, "", "")
}

// TouchPeerWithAddress updates LastUsedAt for an approved peer and backfills
// Address when it is currently empty and inferredAddress is non-empty.
func (s *Store) TouchPeerWithAddress(ctx context.Context, fingerprint, inferredAddress string) error {
	return s.TouchPeerMetadata(ctx, fingerprint, inferredAddress, "")
}

// TouchPeerMetadata updates LastUsedAt for an approved peer, backfills Address
// when currently empty, and updates Version when observedVersion is non-empty.
func (s *Store) TouchPeerMetadata(ctx context.Context, fingerprint, inferredAddress, observedVersion string) error {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return err
	}
	for i := range state.Peers {
		if EqualFingerprint(state.Peers[i].Fingerprint, fingerprint) {
			state.Peers[i].LastUsedAt = s.currentTime()
			if state.Peers[i].Address == "" && strings.TrimSpace(inferredAddress) != "" {
				state.Peers[i].Address = strings.TrimSpace(inferredAddress)
			}
			if v := strings.TrimSpace(observedVersion); v != "" {
				state.Peers[i].Version = v
			}
			return writeAgentState(s.path, &state)
		}
	}
	return nil
}

// ListPeers returns a snapshot of all currently trusted peers.
func (s *Store) ListPeers(ctx context.Context) ([]TrustedPeer, error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return nil, err
	}
	out := make([]TrustedPeer, len(state.Peers))
	copy(out, state.Peers)
	return out, nil
}

// RevokePeer removes a trusted peer matching idOrName (exact ID, fingerprint,
// fingerprint prefix, or exact case-insensitive Name). Returns an error if
// none or more than one peer matches.
func (s *Store) RevokePeer(ctx context.Context, idOrName string) (*TrustedPeer, error) {
	query := strings.TrimSpace(idOrName)
	if query == "" {
		return nil, errors.New("peer ID or name is required")
	}
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return nil, err
	}
	var matches []int
	qLower := strings.ToLower(query)
	qHex := strings.TrimPrefix(qLower, fingerprintPrefix)
	for i, p := range state.Peers {
		fpHex := strings.TrimPrefix(strings.ToLower(p.Fingerprint), fingerprintPrefix)
		switch {
		case strings.EqualFold(p.ID, query):
			matches = append(matches, i)
		case EqualFingerprint(p.Fingerprint, query):
			matches = append(matches, i)
		case len(qHex) >= 6 && strings.HasPrefix(fpHex, qHex):
			matches = append(matches, i)
		case strings.EqualFold(p.Name, query):
			matches = append(matches, i)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no paired peer matches %q", idOrName)
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("more than one paired peer matches %q; specify the peer ID instead", idOrName)
	}
	idx := matches[0]
	removed := state.Peers[idx]
	state.Peers = slices.Delete(state.Peers, idx, idx+1)
	if err := writeAgentState(s.path, &state); err != nil {
		return nil, err
	}
	return &removed, nil
}

// CreatePairingCode generates a single-use pairing secret valid for ttl,
// persists its SHA-256 hash in the store, and returns the plaintext secret,
// expiry, and the agent's canonical server certificate fingerprint.
func (s *Store) CreatePairingCode(ctx context.Context, commonName, suggestedName string, ttl time.Duration) (code string, expiresAt time.Time, serverFP string, err error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return "", time.Time{}, "", err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return "", time.Time{}, "", err
	}
	if state.CertPEM == "" || state.KeyPEM == "" {
		if commonName == "" {
			commonName = "tunneler-auth-agent"
		}
		state.CertPEM, state.KeyPEM, err = GenerateIdentity(commonName)
		if err != nil {
			return "", time.Time{}, "", err
		}
	}
	_, serverFP, err = ParseIdentity(state.CertPEM, state.KeyPEM)
	if err != nil {
		return "", time.Time{}, "", err
	}

	now := s.currentTime()
	state.PairingCodes = pruneExpiredCodes(state.PairingCodes, now)
	code = rand.Text()
	expiresAt = now.Add(ttl)
	state.PairingCodes = append(state.PairingCodes, pairingCodeRecord{
		Hash:      hashSecret(code),
		Name:      strings.TrimSpace(suggestedName),
		ExpiresAt: expiresAt,
	})
	if err := writeAgentState(s.path, &state); err != nil {
		return "", time.Time{}, "", err
	}
	return code, expiresAt, serverFP, nil
}

// ConsumePairingCode validates plainCode against unexpired one-time codes in
// the store and deletes it on match so it cannot be reused.
func (s *Store) ConsumePairingCode(ctx context.Context, plainCode string) (suggestedName string, ok bool, err error) {
	plainCode = strings.TrimSpace(plainCode)
	if plainCode == "" {
		return "", false, nil
	}
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return "", false, err
	}
	defer unlock()

	state, err := readAgentState(s.path)
	if err != nil {
		return "", false, err
	}
	now := s.currentTime()
	want := hashSecret(plainCode)
	matched := -1
	for i, rec := range state.PairingCodes {
		if now.After(rec.ExpiresAt) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(rec.Hash), []byte(want)) == 1 && matched == -1 {
			matched = i
			suggestedName = rec.Name
		}
	}
	if matched == -1 {
		return "", false, nil
	}
	state.PairingCodes = slices.Delete(state.PairingCodes, matched, matched+1)
	state.PairingCodes = pruneExpiredCodes(state.PairingCodes, now)
	if err := writeAgentState(s.path, &state); err != nil {
		return "", false, err
	}
	return suggestedName, true, nil
}

func pruneExpiredCodes(codes []pairingCodeRecord, now time.Time) []pairingCodeRecord {
	var kept []pairingCodeRecord
	for _, rec := range codes {
		if !now.After(rec.ExpiresAt) {
			kept = append(kept, rec)
		}
	}
	return kept
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readAgentState(path string) (agentState, error) {
	var state agentState
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() {
		return state, fmt.Errorf("%s: agent state must be a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return state, fmt.Errorf("%s: agent state permissions must be 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("%s: %w", path, err)
	}
	return state, nil
}

func writeAgentState(path string, state *agentState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".agent-state-*")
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
		return nil, fmt.Errorf("%s: agent lock must be a regular file", lockPath)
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
