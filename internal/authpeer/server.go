package authpeer

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mtsaas/tunneler/internal/version"
)

const (
	maxRequestBodyBytes = 16 << 10
	maxPendingPairs     = 4
	approvalTimeout     = 2 * time.Minute
)

// ApprovalRequest describes an incoming interactive pairing attempt shown to
// the person operating the enrolled machine.
type ApprovalRequest struct {
	Name        string
	Hostname    string
	Username    string
	RemoteAddr  string
	Fingerprint string
	SASCode     string
	WhoIs       *WhoIsInfo
}

// Server serves short-lived ID tokens over mutual TLS to paired peers.
type Server struct {
	Store    *Store
	Hostname string
	Version  string
	Log      *slog.Logger

	// CurrentServer returns the enrolled machine's configured coordinator URL.
	CurrentServer func(ctx context.Context) (string, error)

	// TokenProvider returns the enrolled machine's coordinator URL, current
	// (or freshly refreshed) ID token, and its expiry. It must return an error
	// wrapping ErrReauthRequired when the enrolled machine needs a fresh login.
	TokenProvider func(ctx context.Context) (server, idToken string, expiresAt time.Time, err error)

	// Approve, if non-nil, interactively asks the person at the enrolled
	// machine whether to approve an unpaired client. If nil, pairing requires
	// a one-time code created by Store.CreatePairingCode.
	Approve func(ctx context.Context, req ApprovalRequest) (bool, error)

	// WhoIs resolves optional Tailscale peer metadata. Defaults to TailscaleWhoIs.
	WhoIs func(ctx context.Context, remoteAddr string) (*WhoIsInfo, error)

	// MCPHandler, if non-nil, handles all requests under /v1/mcp/ after the
	// caller has been authenticated as a paired TrustedPeer via mutual TLS.
	MCPHandler http.Handler

	// PortsHandler, if non-nil, handles all requests under /v1/ports/ after the
	// caller has been authenticated as a paired TrustedPeer via mutual TLS.
	PortsHandler http.Handler

	// AzureHandler, if non-nil, handles all requests under /v1/azure/ after the
	// caller has been authenticated as a paired TrustedPeer via mutual TLS.
	AzureHandler http.Handler

	// RoutesHandler, if non-nil, handles all requests under /v1/routes/ after the
	// caller has been authenticated as a paired TrustedPeer via mutual TLS.
	RoutesHandler http.Handler

	// DisableAuth, if true, disables ID token issuance on /v1/token and allows
	// pairing without a configured coordinator (for MCP-only / port-mirror serving).
	DisableAuth bool

	serverFP string
	pairSem  chan struct{}
	promptMu sync.Mutex
	initOnce sync.Once
}

type peerContextKey struct{}

// PeerFromContext returns the authenticated TrustedPeer attached by
// Server.RequirePeer, or nil if none is present.
func PeerFromContext(ctx context.Context) *TrustedPeer {
	p, _ := ctx.Value(peerContextKey{}).(*TrustedPeer)
	return p
}

func (s *Server) init() {
	s.initOnce.Do(func() {
		s.pairSem = make(chan struct{}, maxPendingPairs)
		if s.Log == nil {
			s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		if s.WhoIs == nil {
			s.WhoIs = TailscaleWhoIs
		}
	})
}

// TLSConfig ensures the agent has an Ed25519 identity and returns a TLS 1.3
// server configuration requesting (and cryptographically verifying possession
// of) client certificates.
func (s *Server) TLSConfig(ctx context.Context) (*tls.Config, string, error) {
	s.init()
	cert, fp, err := s.Store.EnsureIdentity(ctx, s.Hostname)
	if err != nil {
		return nil, "", err
	}
	s.serverFP = fp
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// TLS 1.3 verifies the client's CertificateVerify signature over the
		// handshake transcript whenever a client sends a certificate, while
		// letting handlers enforce fingerprint pinning instead of CA chains.
		ClientAuth: tls.RequestClientCert,
	}, fp, nil
}

// Handler returns the HTTP API of the peer server (auth, info, MCP, port mirroring, and Azure tokens).
func (s *Server) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	mux.HandleFunc(routePair, s.handlePair)
	mux.HandleFunc(routeToken, s.handleToken)
	mux.Handle(routeInfo, s.RequirePeer(http.HandlerFunc(s.handleInfo)))
	if s.MCPHandler != nil {
		mux.Handle("/v1/mcp/", s.RequirePeer(s.MCPHandler))
	}
	if s.PortsHandler != nil {
		mux.Handle("/v1/ports/", s.RequirePeer(s.PortsHandler))
	}
	if s.AzureHandler != nil {
		mux.Handle("/v1/azure/", s.RequirePeer(s.AzureHandler))
	}
	if s.RoutesHandler != nil {
		mux.Handle("/v1/routes/", s.RequirePeer(s.RoutesHandler))
	}
	return mux
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	v := strings.TrimSpace(s.Version)
	if v == "" {
		v = version.String()
	}
	writeJSON(w, http.StatusOK, PeerInfoResponse{
		Hostname:      s.hostLabel(),
		Version:       v,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		AuthEnabled:   !s.DisableAuth,
		MCPEnabled:    s.MCPHandler != nil,
		PortsEnabled:  s.PortsHandler != nil,
		AzureEnabled:  s.AzureHandler != nil,
		RoutesEnabled: s.RoutesHandler != nil,
	})
}

// RequirePeer wraps next so only mutually-authenticated paired peers in Store
// can invoke it. The verified *TrustedPeer is attached to the request context.
func (s *Server) RequirePeer(next http.Handler) http.Handler {
	s.init()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientFP, err := s.clientCertFingerprint(r)
		if err != nil {
			s.writeError(w, http.StatusForbidden, CodePeerRevoked, err.Error())
			return
		}
		peer, err := s.Store.FindPeer(r.Context(), clientFP)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
			return
		}
		if peer == nil {
			s.Log.Warn(fmt.Sprintf("Rejected request from unpaired or revoked peer (%s)", r.RemoteAddr), "remote", r.RemoteAddr, "path", r.URL.Path)
			s.writeError(w, http.StatusForbidden, CodePeerRevoked, fmt.Sprintf("this machine is not paired with %s (or was revoked); run \"tunneler auth login --via %s\"", s.hostLabel(), s.hostLabel()))
			return
		}
		inferredAddr := ""
		if peer.Address == "" {
			inferredAddr = resolvePeerAddress("", nil, r.RemoteAddr)
		}
		clientVer := sanitizeLabel(r.Header.Get(headerClientVersion), 64)
		_ = s.Store.TouchPeerMetadata(r.Context(), clientFP, inferredAddr, clientVer)
		if peer.Address == "" && inferredAddr != "" {
			peer.Address = inferredAddr
		}
		if clientVer != "" {
			peer.Version = clientVer
		}
		ctx := context.WithValue(r.Context(), peerContextKey{}, peer)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) clientCertFingerprint(r *http.Request) (string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", errors.New("client certificate is required")
	}
	cert := r.TLS.PeerCertificates[0]
	if err := VerifySelfSignedEd25519(cert, time.Now()); err != nil {
		return "", err
	}
	return CertFingerprint(cert), nil
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	clientFP, err := s.clientCertFingerprint(r)
	if err != nil {
		s.writeError(w, http.StatusForbidden, CodeBadRequest, err.Error())
		return
	}
	var req PairRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, CodeBadRequest, err.Error())
		return
	}

	reqServer := strings.TrimRight(strings.TrimSpace(req.Server), "/")
	if !s.DisableAuth {
		currentServer, err := s.CurrentServer(r.Context())
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
			return
		}
		currentServer = strings.TrimRight(strings.TrimSpace(currentServer), "/")
		if currentServer == "" {
			s.writeError(w, http.StatusUnauthorized, CodeReauthRequired, fmt.Sprintf("agent on %s has no coordinator configured; run \"tunneler config --server URL\" on %s", s.hostLabel(), s.hostLabel()))
			return
		}
		if reqServer != "" && reqServer != currentServer {
			s.writeError(w, http.StatusConflict, CodeServerMismatch, fmt.Sprintf("peer coordinator %s does not match agent coordinator %s", reqServer, currentServer))
			return
		}
	}

	peer, err := s.Store.FindPeer(r.Context(), clientFP)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
		return
	}

	if peer == nil {
		peer, err = s.authorizeNewPeer(w, r, clientFP, req)
		if err != nil {
			return // response already written
		}
	} else if addr := resolvePeerAddress(req.Address, nil, r.RemoteAddr); addr != "" && addr != peer.Address {
		peer.Address = addr
		if updated, err := s.Store.AddPeer(r.Context(), *peer); err == nil {
			peer = &updated
		}
	}

	if s.DisableAuth {
		_ = s.Store.TouchPeer(r.Context(), clientFP)
		s.Log.Info(fmt.Sprintf("Paired peer %s (%s) (auth token serving disabled)", peer.Name, r.RemoteAddr),
			"peer", peer.Name, "peer_id", peer.ID, "remote", r.RemoteAddr)
		writeJSON(w, http.StatusOK, PairResponse{
			AgentHost:         s.hostLabel(),
			ServerFingerprint: s.serverFP,
			PeerID:            peer.ID,
			AuthDisabled:      true,
		})
		return
	}

	server, idToken, expiresAt, err := s.TokenProvider(r.Context())
	if err != nil {
		if errors.Is(err, ErrReauthRequired) {
			s.writeError(w, http.StatusUnauthorized, CodeReauthRequired, fmt.Sprintf("agent on %s needs a fresh login; run \"tunneler auth login\" on %s", s.hostLabel(), s.hostLabel()))
			return
		}
		s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
		return
	}
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	if reqServer != "" && reqServer != server {
		s.writeError(w, http.StatusConflict, CodeServerMismatch, fmt.Sprintf("peer coordinator %s does not match agent coordinator %s", reqServer, server))
		return
	}
	_ = s.Store.TouchPeer(r.Context(), clientFP)
	s.Log.Info(fmt.Sprintf("Issued ID token to peer %s (%s), expires %s", peer.Name, r.RemoteAddr, expiresAt.Local().Format(time.TimeOnly)),
		"peer", peer.Name, "peer_id", peer.ID, "remote", r.RemoteAddr, "expires_at", expiresAt)

	writeJSON(w, http.StatusOK, PairResponse{
		Server:            server,
		IDToken:           idToken,
		ExpiresAt:         expiresAt,
		AgentHost:         s.hostLabel(),
		ServerFingerprint: s.serverFP,
		PeerID:            peer.ID,
	})
}

func (s *Server) authorizeNewPeer(w http.ResponseWriter, r *http.Request, clientFP string, req PairRequest) (*TrustedPeer, error) {
	var whois *WhoIsInfo
	if info, err := s.WhoIs(r.Context(), r.RemoteAddr); err == nil {
		whois = info
	}

	name := sanitizeLabel(req.Name, 64)
	hostname := sanitizeLabel(req.Hostname, 64)
	username := sanitizeLabel(req.Username, 64)
	if name == "" {
		name = hostname
	}

	if strings.TrimSpace(req.Code) != "" {
		suggested, ok, err := s.Store.ConsumePairingCode(r.Context(), req.Code)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
			return nil, err
		}
		if !ok {
			s.Log.Warn(fmt.Sprintf("Rejected invalid or expired pairing code from %s", r.RemoteAddr), "remote", r.RemoteAddr)
			s.writeError(w, http.StatusForbidden, CodePairingDenied, "invalid or expired pairing code")
			return nil, errors.New("pairing denied")
		}
		if suggested != "" {
			name = sanitizeLabel(suggested, 64)
		}
	} else {
		if s.Approve == nil {
			s.writeError(w, http.StatusForbidden, CodePairingCodeRequired, fmt.Sprintf("server on %s is not interactive; run \"tunneler serve pair\" on %s and pass the pairing token or --code", s.hostLabel(), s.hostLabel()))
			return nil, errors.New("pairing code required")
		}
		if strings.TrimSpace(req.Nonce) == "" {
			s.writeError(w, http.StatusBadRequest, CodeBadRequest, "pairing nonce is required")
			return nil, errors.New("missing nonce")
		}
		select {
		case s.pairSem <- struct{}{}:
			defer func() { <-s.pairSem }()
		default:
			s.writeError(w, http.StatusTooManyRequests, CodeBusy, "too many pending pairing requests; try again shortly")
			return nil, errors.New("busy")
		}

		sas := ComputeSAS(s.serverFP, clientFP, req.Nonce)
		s.promptMu.Lock()
		approveCtx, cancel := context.WithTimeout(r.Context(), approvalTimeout)
		approved, err := s.Approve(approveCtx, ApprovalRequest{
			Name:        name,
			Hostname:    hostname,
			Username:    username,
			RemoteAddr:  r.RemoteAddr,
			Fingerprint: clientFP,
			SASCode:     sas,
			WhoIs:       whois,
		})
		cancel()
		s.promptMu.Unlock()
		if err != nil || !approved {
			s.Log.Info(fmt.Sprintf("Denied pairing request from %s (%s)", firstNonEmpty(name, hostname, r.RemoteAddr), r.RemoteAddr), "remote", r.RemoteAddr)
			s.writeError(w, http.StatusForbidden, CodePairingDenied, fmt.Sprintf("pairing request denied on %s", s.hostLabel()))
			return nil, errors.New("pairing denied")
		}
	}

	record := TrustedPeer{
		ID:          ShortFingerprint(clientFP),
		Name:        name,
		Fingerprint: clientFP,
		Address:     resolvePeerAddress(req.Address, whois, r.RemoteAddr),
		Version:     sanitizeLabel(r.Header.Get(headerClientVersion), 64),
		Hostname:    hostname,
		Username:    username,
	}
	if whois != nil {
		record.TailscaleNode = sanitizeLabel(whois.NodeName, 64)
		record.TailscaleUser = sanitizeLabel(whois.LoginName, 64)
	}
	saved, err := s.Store.AddPeer(r.Context(), record)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
		return nil, err
	}
	s.Log.Info(fmt.Sprintf("Paired peer %s (%s, id %s)", saved.Name, r.RemoteAddr, saved.ID),
		"peer", saved.Name, "peer_id", saved.ID, "remote", r.RemoteAddr)
	return &saved, nil
}

func resolvePeerAddress(reqAddr string, whois *WhoIsInfo, remoteAddr string) string {
	if trimmed := strings.TrimSpace(reqAddr); trimmed != "" {
		if norm, err := NormalizeAddress(trimmed); err == nil {
			return norm
		}
	}
	if whois != nil {
		if node := strings.TrimSuffix(strings.TrimSpace(whois.NodeName), "."); node != "" {
			if norm, err := NormalizeAddress(node); err == nil {
				return norm
			}
		}
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && IsTailscaleIP(ip) {
			return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", DefaultPort))
		}
	}
	return ""
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	clientFP, err := s.clientCertFingerprint(r)
	if err != nil {
		s.writeError(w, http.StatusForbidden, CodePeerRevoked, err.Error())
		return
	}
	peer, err := s.Store.FindPeer(r.Context(), clientFP)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
		return
	}
	if peer == nil {
		s.Log.Warn(fmt.Sprintf("Rejected token request from unpaired or revoked peer (%s)", r.RemoteAddr), "remote", r.RemoteAddr)
		s.writeError(w, http.StatusForbidden, CodePeerRevoked, fmt.Sprintf("this machine is not paired with %s (or was revoked); run \"tunneler auth login --via %s\"", s.hostLabel(), s.hostLabel()))
		return
	}
	if s.DisableAuth {
		s.writeError(w, http.StatusForbidden, CodeAuthDisabled, fmt.Sprintf("auth token serving is disabled on %s (started with --no-auth)", s.hostLabel()))
		return
	}

	var req TokenRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, CodeBadRequest, err.Error())
		return
	}
	reqServer := strings.TrimRight(strings.TrimSpace(req.Server), "/")

	server, idToken, expiresAt, err := s.TokenProvider(r.Context())
	if err != nil {
		if errors.Is(err, ErrReauthRequired) {
			s.Log.Warn(fmt.Sprintf("Peer %s requested a token, but local login on %s needs renewal", peer.Name, s.hostLabel()), "peer", peer.Name)
			s.writeError(w, http.StatusUnauthorized, CodeReauthRequired, fmt.Sprintf("auth server on %s needs a fresh login; run \"tunneler auth login\" on %s", s.hostLabel(), s.hostLabel()))
			return
		}
		s.writeError(w, http.StatusInternalServerError, CodeBadRequest, err.Error())
		return
	}
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	if reqServer != "" && reqServer != server {
		s.writeError(w, http.StatusConflict, CodeServerMismatch, fmt.Sprintf("peer coordinator %s does not match agent coordinator %s", reqServer, server))
		return
	}

	inferredAddr := ""
	if peer.Address == "" {
		inferredAddr = resolvePeerAddress("", nil, r.RemoteAddr)
	}
	clientVer := sanitizeLabel(r.Header.Get(headerClientVersion), 64)
	_ = s.Store.TouchPeerMetadata(r.Context(), clientFP, inferredAddr, clientVer)
	s.Log.Info(fmt.Sprintf("Issued ID token to peer %s (%s), expires %s", peer.Name, r.RemoteAddr, expiresAt.Local().Format(time.TimeOnly)),
		"peer", peer.Name, "peer_id", peer.ID, "remote", r.RemoteAddr, "expires_at", expiresAt)

	writeJSON(w, http.StatusOK, TokenResponse{
		Server:    server,
		IDToken:   idToken,
		ExpiresAt: expiresAt,
		AgentHost: s.hostLabel(),
	})
}

func (s *Server) hostLabel() string {
	if s.Hostname != "" {
		return s.Hostname
	}
	return "auth-agent"
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, ErrorResponse{Code: code, Message: msg, AgentHost: s.hostLabel()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSONBody(body io.Reader, out any) error {
	dec := json.NewDecoder(io.LimitReader(body, maxRequestBodyBytes))
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("invalid JSON request: %w", err)
	}
	return nil
}

func sanitizeLabel(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
