package authpeer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/version"
)

// PeerConfig holds the client-side mutual-TLS material pinned to an enrolled
// auth agent.
type PeerConfig struct {
	Address           string
	ServerFingerprint string
	ClientCertPEM     string
	ClientKeyPEM      string
}

// PairOptions configures a pairing handshake with an auth agent.
type PairOptions struct {
	Address                   string
	ExpectedServerFingerprint string
	Code                      string
	Name                      string
	Hostname                  string
	Username                  string
	LocalAddress              string
	Server                    string
	ClientCertPEM             string
	ClientKeyPEM              string
	// OnWaiting is called as soon as TLS completes during interactive SAS
	// pairing (when ExpectedServerFingerprint is empty and Code is empty),
	// passing the human-verifiable SAS code and the peer's cert fingerprint.
	OnWaiting func(sasCode, serverFP string)
}

// PairResult contains the agent's response plus the client's PEM identity and
// the TLS-verified server fingerprint to pin for all future token requests.
type PairResult struct {
	Response          PairResponse
	ServerFingerprint string
	ClientCertPEM     string
	ClientKeyPEM      string
}

// Pair authenticates this machine to an enrolled auth agent, either using a
// one-time pairing code (optionally with a pre-pinned server fingerprint from
// a PairToken) or interactive SAS approval.
func Pair(ctx context.Context, opts PairOptions) (*PairResult, error) {
	addr, err := NormalizeAddress(opts.Address)
	if err != nil {
		return nil, err
	}

	certPEM, keyPEM := opts.ClientCertPEM, opts.ClientKeyPEM
	if certPEM == "" || keyPEM == "" {
		cn := opts.Name
		if cn == "" {
			cn = opts.Hostname
		}
		if cn == "" {
			cn = "tunneler-peer"
		}
		certPEM, keyPEM, err = GenerateIdentity(cn)
		if err != nil {
			return nil, err
		}
	}
	clientCert, clientFP, err := ParseIdentity(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	nonce := rand.Text()
	var (
		mu             sync.Mutex
		observedFP     string
		notifiedWaitFn bool
	)
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		// Custom VerifyConnection enforces self-signed Ed25519 validation and
		// fingerprint pinning instead of CA/DNS verification.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("auth agent presented no TLS certificate")
			}
			leaf := cs.PeerCertificates[0]
			if err := VerifySelfSignedEd25519(leaf, time.Now()); err != nil {
				return err
			}
			fp := CertFingerprint(leaf)
			if opts.ExpectedServerFingerprint != "" && !EqualFingerprint(fp, opts.ExpectedServerFingerprint) {
				return fmt.Errorf("auth agent certificate fingerprint %s does not match expected %s", ShortFingerprint(fp), ShortFingerprint(opts.ExpectedServerFingerprint))
			}
			mu.Lock()
			observedFP = fp
			shouldNotify := !notifiedWaitFn && opts.Code == "" && opts.OnWaiting != nil
			notifiedWaitFn = true
			mu.Unlock()
			if shouldNotify {
				opts.OnWaiting(ComputeSAS(fp, clientFP, nonce), fp)
			}
			return nil
		},
	}

	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: approvalTimeout + 15*time.Second,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	body, err := json.Marshal(PairRequest{
		Name:     opts.Name,
		Hostname: opts.Hostname,
		Username: opts.Username,
		Address:  strings.TrimSpace(opts.LocalAddress),
		Server:   strings.TrimRight(strings.TrimSpace(opts.Server), "/"),
		Nonce:    nonce,
		Code:     strings.TrimSpace(opts.Code),
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+pathPair, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerClientVersion, version.String())

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, decodeAgentError(resp.StatusCode, resp.Body)
	}
	var out PairResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode pairing response: %w", err)
	}
	mu.Lock()
	pinnedFP := observedFP
	mu.Unlock()
	if pinnedFP == "" {
		return nil, errors.New("pairing completed without observing server certificate fingerprint")
	}
	if out.ServerFingerprint != "" && !EqualFingerprint(out.ServerFingerprint, pinnedFP) {
		return nil, errors.New("auth agent reported a different fingerprint than its TLS certificate")
	}
	out.ServerFingerprint = pinnedFP
	return &PairResult{
		Response:          out,
		ServerFingerprint: pinnedFP,
		ClientCertPEM:     certPEM,
		ClientKeyPEM:      keyPEM,
	}, nil
}

// NewPeerTransport builds an HTTP transport configured with pinned mutual TLS
// (TLS 1.3 + self-signed Ed25519 fingerprint pinning) for a previously paired
// auth peer, and returns the transport along with the normalized host:port.
func NewPeerTransport(peer PeerConfig) (*http.Transport, string, error) {
	addr, err := NormalizeAddress(peer.Address)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(peer.ServerFingerprint) == "" {
		return nil, "", errors.New("auth peer is missing pinned server fingerprint")
	}
	clientCert, _, err := ParseIdentity(peer.ClientCertPEM, peer.ClientKeyPEM)
	if err != nil {
		return nil, "", err
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{clientCert},
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("auth agent presented no TLS certificate")
			}
			leaf := cs.PeerCertificates[0]
			if err := VerifySelfSignedEd25519(leaf, time.Now()); err != nil {
				return err
			}
			fp := CertFingerprint(leaf)
			if !EqualFingerprint(fp, peer.ServerFingerprint) {
				return fmt.Errorf("auth agent certificate fingerprint changed (got %s, expected %s); re-pair with \"tunneler auth login --via %s\"",
					ShortFingerprint(fp), ShortFingerprint(peer.ServerFingerprint), addr)
			}
			return nil
		},
	}

	return &http.Transport{
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
	}, addr, nil
}

// FetchInfo probes a paired peer's GET /v1/info endpoint over pinned mutual TLS
// to verify connectivity and inspect its running version and enabled services.
// If the peer runs an older version without /v1/info (HTTP 404), FetchInfo
// succeeds with InfoUnsupported=true so callers still know the peer is online.
func FetchInfo(ctx context.Context, peer PeerConfig) (*PeerInfoResponse, error) {
	tr, addr, err := NewPeerTransport(peer)
	if err != nil {
		return nil, err
	}
	tr.TLSHandshakeTimeout = 3 * time.Second
	tr.ResponseHeaderTimeout = 3 * time.Second
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+pathInfo, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(headerClientVersion, version.String())

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return &PeerInfoResponse{InfoUnsupported: true}, nil
	}
	if resp.StatusCode >= 300 {
		return nil, DecodeAgentError(resp.StatusCode, resp.Body)
	}
	var out PeerInfoResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode peer info response: %w", err)
	}
	return &out, nil
}

// FetchToken requests a fresh short-lived ID token from a previously paired
// auth agent using pinned mutual TLS.
func FetchToken(ctx context.Context, peer PeerConfig, serverURL string) (*TokenResponse, error) {
	tr, addr, err := NewPeerTransport(peer)
	if err != nil {
		return nil, err
	}
	tr.ResponseHeaderTimeout = 20 * time.Second
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	body, err := json.Marshal(TokenRequest{Server: strings.TrimRight(strings.TrimSpace(serverURL), "/")})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+pathToken, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerClientVersion, version.String())

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, DecodeAgentError(resp.StatusCode, resp.Body)
	}
	var out TokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	return &out, nil
}

// DecodeAgentError decodes a wire ErrorResponse into an *AgentError.
func DecodeAgentError(status int, body io.Reader) error {
	var er ErrorResponse
	_ = json.NewDecoder(io.LimitReader(body, 16<<10)).Decode(&er)
	return &AgentError{
		Status:    status,
		Code:      er.Code,
		Message:   er.Message,
		AgentHost: er.AgentHost,
	}
}

func decodeAgentError(status int, body io.Reader) error {
	return DecodeAgentError(status, body)
}
