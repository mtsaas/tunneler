package azurepeer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/version"
)

const headerClientVersion = "X-Tunneler-Version"

// FetchToken requests a short-lived Azure access token for resource from a
// previously paired enrolled peer over pinned mutual TLS.
func FetchToken(ctx context.Context, peer authpeer.PeerConfig, resource string) (*TokenResponse, error) {
	resource, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	tr, addr, err := authpeer.NewPeerTransport(peer)
	if err != nil {
		return nil, err
	}
	tr.ResponseHeaderTimeout = 35 * time.Second
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Transport: tr,
		Timeout:   40 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	body, err := json.Marshal(TokenRequest{Resource: resource})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+PathToken, bytes.NewReader(body))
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

	if resp.StatusCode == http.StatusNotFound {
		return nil, &authpeer.AgentError{
			Status:  http.StatusNotFound,
			Code:    authpeer.CodeAzureDisabled,
			Message: fmt.Sprintf("peer %s does not have Azure CLI token serving enabled (upgrade tunneler and restart \"tunneler serve\" there, without --no-azure)", addr),
		}
	}
	if resp.StatusCode >= 300 {
		return nil, authpeer.DecodeAgentError(resp.StatusCode, resp.Body)
	}

	var out TokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode azure token response: %w", err)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return nil, fmt.Errorf("peer %s returned an empty Azure access token", addr)
	}
	return &out, nil
}
