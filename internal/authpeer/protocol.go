package authpeer

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	routePair  = "POST /v1/pair"
	routeToken = "POST /v1/token"
	routeInfo  = "GET /v1/info"

	pathPair  = "/v1/pair"
	pathToken = "/v1/token"
	pathInfo  = "/v1/info"

	// HeaderClientVersion carries the calling tunneler CLI/daemon version on
	// peer-to-peer mTLS requests.
	HeaderClientVersion = "X-Tunneler-Version"
	headerClientVersion = HeaderClientVersion

	pairTokenPrefix = "tpair_1_"
)

// Stable machine-readable error codes returned by the auth agent.
const (
	CodeReauthRequired      = "reauth_required"
	CodePeerRevoked         = "peer_revoked"
	CodePairingCodeRequired = "pairing_code_required"
	CodePairingDenied       = "pairing_denied"
	CodeServerMismatch      = "server_mismatch"
	CodeBusy                = "busy"
	CodeBadRequest          = "bad_request"
	CodeAuthDisabled        = "auth_disabled"
	CodeMCPNotFound         = "mcp_not_found"
	CodeMCPAuthRequired     = "mcp_auth_required"
	CodeMCPUnavailable      = "mcp_unavailable"
	CodeAzureDisabled       = "azure_disabled"
	CodeAzureReauthRequired = "azure_reauth_required"
	CodeAzureUnavailable    = "azure_unavailable"
)

// ErrReauthRequired should be returned (or wrapped) by a Server's TokenProvider
// when the enrolled machine itself is not logged in or its Entra session
// expired and needs a fresh "tunneler auth login".
var ErrReauthRequired = errors.New("enrolled machine requires a fresh login")

// PairRequest is sent by an unenrolled machine during "tunneler auth login --via".
type PairRequest struct {
	Name     string `json:"name,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Username string `json:"username,omitempty"`
	Address  string `json:"address,omitempty"`
	Server   string `json:"server,omitempty"`
	Nonce    string `json:"nonce"`
	Code     string `json:"code,omitempty"`
}

// PairResponse is returned when pairing succeeds and carries the initial
// short-lived ID token along with the coordinator URL and pinned fingerprint.
type PairResponse struct {
	Server            string    `json:"server,omitempty"`
	IDToken           string    `json:"id_token,omitempty"`
	ExpiresAt         time.Time `json:"expires_at,omitempty"`
	AgentHost         string    `json:"agent_host"`
	ServerFingerprint string    `json:"server_fingerprint"`
	PeerID            string    `json:"peer_id"`
	AuthDisabled      bool      `json:"auth_disabled,omitempty"`
}

// TokenRequest is sent by a paired peer whenever its cached ID token needs
// renewal.
type TokenRequest struct {
	Server string `json:"server,omitempty"`
}

// TokenResponse returns a fresh short-lived ID token from the enrolled machine.
type TokenResponse struct {
	Server    string    `json:"server"`
	IDToken   string    `json:"id_token"`
	ExpiresAt time.Time `json:"expires_at"`
	AgentHost string    `json:"agent_host"`
}

// PeerInfoResponse is returned by GET /v1/info to report a peer daemon's
// version, platform, and enabled services over mutual TLS.
type PeerInfoResponse struct {
	Hostname        string `json:"hostname,omitempty"`
	Version         string `json:"version,omitempty"`
	OS              string `json:"os,omitempty"`
	Arch            string `json:"arch,omitempty"`
	AuthEnabled     bool   `json:"auth_enabled"`
	MCPEnabled      bool   `json:"mcp_enabled"`
	PortsEnabled    bool   `json:"ports_enabled"`
	AzureEnabled    bool   `json:"azure_enabled,omitempty"`
	RoutesEnabled   bool   `json:"routes_enabled,omitempty"`
	InfoUnsupported bool   `json:"-"`
}

// ErrorResponse is the wire error payload returned by the auth agent.
type ErrorResponse struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	AgentHost string `json:"agent_host,omitempty"`
}

// AgentError is returned by Client methods when the auth agent replies with an
// HTTP error status.
type AgentError struct {
	Status    int
	Code      string
	Message   string
	AgentHost string
}

func (e *AgentError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return fmt.Sprintf("auth agent error (%s, HTTP %d)", e.Code, e.Status)
	}
	return fmt.Sprintf("auth agent returned HTTP %d", e.Status)
}

// PairToken bundles an agent address, its pinned certificate fingerprint, and a
// one-time pairing code into a single copy-pasteable string for headless pairing.
type PairToken struct {
	Address           string `json:"a"`
	ServerFingerprint string `json:"f"`
	Code              string `json:"c"`
}

// EncodePairToken encodes a PairToken into a compact string ("tpair_1_...").
func EncodePairToken(addr, serverFP, code string) (string, error) {
	data, err := json.Marshal(PairToken{Address: addr, ServerFingerprint: serverFP, Code: code})
	if err != nil {
		return "", err
	}
	return pairTokenPrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

// IsPairToken reports whether s looks like an encoded pairing token.
func IsPairToken(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), pairTokenPrefix)
}

// DecodePairToken decodes a pairing token produced by EncodePairToken.
func DecodePairToken(raw string) (PairToken, error) {
	trimmed := strings.TrimSpace(raw)
	body, ok := strings.CutPrefix(trimmed, pairTokenPrefix)
	if !ok {
		return PairToken{}, errors.New("not a pairing token")
	}
	data, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return PairToken{}, fmt.Errorf("invalid pairing token encoding: %w", err)
	}
	var pt PairToken
	if err := json.Unmarshal(data, &pt); err != nil {
		return PairToken{}, fmt.Errorf("invalid pairing token: %w", err)
	}
	if pt.Address == "" || pt.ServerFingerprint == "" || pt.Code == "" {
		return PairToken{}, errors.New("incomplete pairing token")
	}
	addr, err := NormalizeAddress(pt.Address)
	if err != nil {
		return PairToken{}, err
	}
	pt.Address = addr
	return pt, nil
}
