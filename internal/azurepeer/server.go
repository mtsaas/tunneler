package azurepeer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

const (
	// PathToken is the peer-server HTTP path for requesting short-lived Azure
	// access tokens from the enrolled machine's Azure CLI login.
	PathToken = "/v1/azure/token"

	// DefaultARMResource is the Azure Resource Manager audience used by default
	// when probing or verifying Azure CLI token access.
	DefaultARMResource = "https://management.core.windows.net/"

	// BypassEnvVar tells the tunneler az shim (and server subprocesses) to exec
	// the real az binary directly without delegating to a peer.
	BypassEnvVar = "TUNNELER_AZ_BYPASS"

	maxRequestBodyBytes = 16 << 10
	maxResourceLen      = 512
	tokenRefreshWindow  = 5 * time.Minute
	acquireTimeout      = 30 * time.Second
)

var (
	// ErrReauthRequired indicates that the enrolled machine's Azure CLI session
	// is missing or expired and needs a fresh "az login".
	ErrReauthRequired = errors.New("azure cli requires a fresh login")

	// ErrUnavailable indicates that Azure CLI is not installed or could not
	// produce a token on the enrolled machine.
	ErrUnavailable = errors.New("azure cli unavailable")
)

// TokenRequest is sent by a paired peer to POST /v1/azure/token.
type TokenRequest struct {
	Resource string `json:"resource"`
}

// TokenResponse returns a short-lived Azure access token for the requested
// resource without exposing refresh tokens or OS broker credentials.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresOn    int64  `json:"expires_on"`
	Resource     string `json:"resource"`
	TokenType    string `json:"token_type"`
	Tenant       string `json:"tenant,omitempty"`
	Subscription string `json:"subscription,omitempty"`
	AgentHost    string `json:"agent_host,omitempty"`
}

type cachedToken struct {
	resp      TokenResponse
	expiresAt time.Time
}

type inflightCall struct {
	done chan struct{}
	resp TokenResponse
	err  error
}

// Server handles /v1/azure/token behind authpeer.Server.RequirePeer on an
// enrolled machine, caching short-lived Azure access tokens in memory per
// resource.
type Server struct {
	Hostname string
	Log      *slog.Logger

	// AcquireToken fetches a fresh short-lived access token for resource from
	// the local machine. Defaults to shelling out to the real "az" CLI.
	AcquireToken func(ctx context.Context, resource string) (TokenResponse, error)

	// Now returns the current clock time. Defaults to time.Now.
	Now func() time.Time

	initOnce sync.Once
	mux      *http.ServeMux

	mu       sync.Mutex
	cache    map[string]cachedToken
	inflight map[string]*inflightCall
}

func (s *Server) init() {
	s.initOnce.Do(func() {
		if s.Log == nil {
			s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		if s.AcquireToken == nil {
			s.AcquireToken = defaultAcquireToken
		}
		if s.Now == nil {
			s.Now = time.Now
		}
		s.cache = make(map[string]cachedToken)
		s.inflight = make(map[string]*inflightCall)

		mux := http.NewServeMux()
		mux.HandleFunc("POST "+PathToken, s.handleToken)
		s.mux = mux
	})
}

// ServeHTTP dispatches /v1/azure/ requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.init()
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	var req TokenRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.writeError(w, http.StatusBadRequest, authpeer.CodeBadRequest, fmt.Sprintf("invalid JSON request: %v", err))
		return
	}
	resource, err := validateResource(req.Resource)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
		return
	}

	tok, cached, err := s.getToken(r.Context(), resource)
	if err != nil {
		peer := authpeer.PeerFromContext(r.Context())
		peerName := r.RemoteAddr
		if peer != nil && peer.Name != "" {
			peerName = peer.Name
		}
		switch {
		case errors.Is(err, ErrReauthRequired):
			s.Log.Warn(fmt.Sprintf("Peer %s requested Azure token for %s, but local az login on %s needs renewal", peerName, resource, s.hostLabel()),
				"peer", peerName, "resource", resource)
			s.writeError(w, http.StatusUnauthorized, authpeer.CodeAzureReauthRequired,
				fmt.Sprintf("Azure CLI on %s needs a fresh login; run \"az login\" on %s", s.hostLabel(), s.hostLabel()))
		case errors.Is(err, ErrUnavailable):
			s.Log.Warn(fmt.Sprintf("Azure token request from %s failed: %v", peerName, err),
				"peer", peerName, "resource", resource)
			s.writeError(w, http.StatusServiceUnavailable, authpeer.CodeAzureUnavailable, err.Error())
		default:
			s.Log.Warn(fmt.Sprintf("Azure token request from %s failed: %v", peerName, err),
				"peer", peerName, "resource", resource)
			s.writeError(w, http.StatusBadGateway, authpeer.CodeAzureUnavailable, err.Error())
		}
		return
	}

	tok.AgentHost = s.hostLabel()
	if tok.TokenType == "" {
		tok.TokenType = "Bearer"
	}
	if tok.Resource == "" {
		tok.Resource = resource
	}

	peer := authpeer.PeerFromContext(r.Context())
	peerName, peerID := r.RemoteAddr, ""
	if peer != nil {
		if peer.Name != "" {
			peerName = peer.Name
		}
		peerID = peer.ID
	}
	expiresAt := time.Unix(tok.ExpiresOn, 0)
	s.Log.Info(fmt.Sprintf("Issued Azure token for %s to peer %s (%s), cached=%t, expires %s",
		resource, peerName, r.RemoteAddr, cached, expiresAt.Local().Format(time.TimeOnly)),
		"peer", peerName, "peer_id", peerID, "remote", r.RemoteAddr, "resource", resource, "cached", cached, "expires_at", expiresAt)

	writeJSON(w, http.StatusOK, tok)
}

func (s *Server) getToken(ctx context.Context, resource string) (TokenResponse, bool, error) {
	now := s.Now()
	s.mu.Lock()
	if entry, ok := s.cache[resource]; ok && entry.expiresAt.Sub(now) > tokenRefreshWindow {
		resp := entry.resp
		s.mu.Unlock()
		return resp, true, nil
	}
	if call, ok := s.inflight[resource]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.resp, false, call.err
		case <-ctx.Done():
			return TokenResponse{}, false, ctx.Err()
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	s.inflight[resource] = call
	s.mu.Unlock()

	go func() {
		acquireCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), acquireTimeout)
		defer cancel()
		resp, err := s.AcquireToken(acquireCtx, resource)

		s.mu.Lock()
		delete(s.inflight, resource)
		if err == nil && resp.AccessToken != "" && resp.ExpiresOn > 0 {
			if resp.Resource == "" {
				resp.Resource = resource
			}
			if resp.TokenType == "" {
				resp.TokenType = "Bearer"
			}
			s.cache[resource] = cachedToken{
				resp:      resp,
				expiresAt: time.Unix(resp.ExpiresOn, 0),
			}
		} else if errors.Is(err, ErrReauthRequired) {
			delete(s.cache, resource)
		}
		call.resp, call.err = resp, err
		close(call.done)
		s.mu.Unlock()
	}()

	select {
	case <-call.done:
		return call.resp, false, call.err
	case <-ctx.Done():
		return TokenResponse{}, false, ctx.Err()
	}
}

func validateResource(raw string) (string, error) {
	resource := strings.TrimSpace(raw)
	if resource == "" {
		return "", errors.New("resource is required")
	}
	if len(resource) > maxResourceLen {
		return "", fmt.Errorf("resource exceeds maximum length (%d)", maxResourceLen)
	}
	if strings.HasPrefix(resource, "-") {
		return "", errors.New("invalid resource")
	}
	for _, r := range resource {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", errors.New("resource must not contain whitespace or control characters")
		}
	}
	return resource, nil
}

type azCLITokenOutput struct {
	AccessToken  string `json:"accessToken"`
	ExpiresOn    string `json:"expiresOn"`
	ExpiresOnSec int64  `json:"expires_on"`
	Subscription string `json:"subscription"`
	Tenant       string `json:"tenant"`
	TokenType    string `json:"tokenType"`
}

func defaultAcquireToken(ctx context.Context, resource string) (TokenResponse, error) {
	azBin, err := FindRealAz(os.Getenv("PATH"))
	if err != nil {
		return TokenResponse{}, fmt.Errorf("%w: Azure CLI (az) is not installed on this machine", ErrUnavailable)
	}

	cmd := exec.CommandContext(ctx, azBin, "account", "get-access-token", "--resource="+resource, "--output=json")
	cmd.Env = sanitizedServerEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return TokenResponse{}, ctx.Err()
		}
		errMsg := compactStderr(stderr.String())
		if looksLikeAzReauth(errMsg) {
			return TokenResponse{}, fmt.Errorf("%w: %s", ErrReauthRequired, errMsg)
		}
		if errMsg != "" {
			return TokenResponse{}, fmt.Errorf("az account get-access-token failed: %s", errMsg)
		}
		return TokenResponse{}, fmt.Errorf("az account get-access-token failed: %w", err)
	}

	var parsed azCLITokenOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return TokenResponse{}, fmt.Errorf("parse az account get-access-token output: %w", err)
	}
	if parsed.AccessToken == "" {
		return TokenResponse{}, errors.New("az account get-access-token returned an empty access token")
	}
	expiresOn := parsed.ExpiresOnSec
	if expiresOn <= 0 {
		expiresOn = parseJWTExp(parsed.AccessToken)
	}
	if expiresOn <= 0 && parsed.ExpiresOn != "" {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05.999999", parsed.ExpiresOn, time.Local); err == nil {
			expiresOn = t.Unix()
		}
	}
	if expiresOn <= 0 {
		return TokenResponse{}, errors.New("az account get-access-token returned no token expiry")
	}

	tokenType := parsed.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	return TokenResponse{
		AccessToken:  parsed.AccessToken,
		ExpiresOn:    expiresOn,
		Resource:     resource,
		TokenType:    tokenType,
		Tenant:       parsed.Tenant,
		Subscription: parsed.Subscription,
	}, nil
}

func sanitizedServerEnv(base []string) []string {
	strip := map[string]bool{
		"IDENTITY_ENDPOINT":                 true,
		"IDENTITY_HEADER":                   true,
		"IDENTITY_SERVER_THUMBPRINT":        true,
		"MSI_ENDPOINT":                      true,
		"MSI_SECRET":                        true,
		"IMDS_ENDPOINT":                     true,
		"AZURE_POD_IDENTITY_AUTHORITY_HOST": true,
		BypassEnvVar:                        true,
	}
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok && strip[strings.ToUpper(k)] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, BypassEnvVar+"=1")
	return out
}

func looksLikeAzReauth(stderr string) bool {
	low := strings.ToLower(stderr)
	for _, needle := range []string{
		"az login",
		"please run 'az login'",
		"not logged in",
		"no subscription found",
		"re-authenticate",
		"interaction_required",
		"login_required",
		"aadsts",
		"refresh token has expired",
		"token has expired",
		"failed to authenticate",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func compactStderr(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Skip benign upgrade banners that az prints on stderr.
		if strings.HasPrefix(line, "WARNING: You have ") && strings.Contains(line, "az upgrade") {
			continue
		}
		lines = append(lines, line)
	}
	msg := strings.Join(lines, " | ")
	if len(msg) > 400 {
		msg = msg[:400] + "..."
	}
	return msg
}

func parseJWTExp(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return 0
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return 0
	}
	return claims.Exp
}

func (s *Server) hostLabel() string {
	if s.Hostname != "" {
		return s.Hostname
	}
	return "auth-agent"
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, authpeer.ErrorResponse{
		Code:      code,
		Message:   msg,
		AgentHost: s.hostLabel(),
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
