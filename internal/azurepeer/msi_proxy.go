package azurepeer

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const msiTokenPath = "/msi/token"

// TokenFetcher fetches a short-lived Azure access token for resource.
type TokenFetcher func(ctx context.Context, resource string) (*TokenResponse, error)

// MSIProxy is an ephemeral loopback HTTP server implementing the Azure App
// Service Managed Identity protocol (IDENTITY_ENDPOINT + IDENTITY_HEADER) for
// the lifetime of a single "az" CLI invocation.
type MSIProxy struct {
	ln       net.Listener
	srv      *http.Server
	endpoint string
	secret   string
	fetch    TokenFetcher
	onError  func(error)
	now      func() time.Time

	mu      sync.Mutex
	cache   map[string]*TokenResponse
	lastErr error
}

// StartMSIProxy binds an ephemeral 127.0.0.1:0 listener with a random
// per-process X-IDENTITY-HEADER secret and begins serving GET /msi/token.
func StartMSIProxy(fetch TokenFetcher, onError func(error)) (*MSIProxy, error) {
	if fetch == nil {
		return nil, errors.New("token fetcher is required")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind local Azure identity proxy: %w", err)
	}
	p := &MSIProxy{
		ln:       ln,
		endpoint: fmt.Sprintf("http://%s%s", ln.Addr().String(), msiTokenPath),
		secret:   rand.Text(),
		fetch:    fetch,
		onError:  onError,
		now:      time.Now,
		cache:    make(map[string]*TokenResponse),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+msiTokenPath, p.handleMSIToken)
	p.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

// Endpoint returns the IDENTITY_ENDPOINT URL for this proxy.
func (p *MSIProxy) Endpoint() string { return p.endpoint }

// Secret returns the expected X-IDENTITY-HEADER secret for this proxy.
func (p *MSIProxy) Secret() string { return p.secret }

// LastError returns the most recent token fetch error observed by the proxy.
func (p *MSIProxy) LastError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastErr
}

// Close shuts down the ephemeral HTTP listener.
func (p *MSIProxy) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p.srv.Shutdown(ctx)
	return p.ln.Close()
}

// Env returns a copy of baseEnv configured so Azure CLI / MSAL uses this
// ephemeral App Service MSI endpoint and bypasses any outbound HTTP proxy for
// loopback requests.
func (p *MSIProxy) Env(baseEnv []string) []string {
	override := map[string]bool{
		"IDENTITY_ENDPOINT":                 true,
		"IDENTITY_HEADER":                   true,
		"IDENTITY_SERVER_THUMBPRINT":        true,
		"MSI_ENDPOINT":                      true,
		"MSI_SECRET":                        true,
		"IMDS_ENDPOINT":                     true,
		"AZURE_POD_IDENTITY_AUTHORITY_HOST": true,
		BypassEnvVar:                        true,
	}

	hasHTTPProxy := false
	var noProxyUpper, noProxyLower string
	hasNoProxyUpper, hasNoProxyLower := false, false
	for _, entry := range baseEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY":
			if strings.TrimSpace(v) != "" {
				hasHTTPProxy = true
			}
		}
		if k == "NO_PROXY" {
			hasNoProxyUpper = true
			noProxyUpper = v
		} else if k == "no_proxy" {
			hasNoProxyLower = true
			noProxyLower = v
		}
	}

	out := make([]string, 0, len(baseEnv)+5)
	for _, entry := range baseEnv {
		k, _, ok := strings.Cut(entry, "=")
		if ok && override[strings.ToUpper(k)] {
			continue
		}
		if hasHTTPProxy && (k == "NO_PROXY" || k == "no_proxy") {
			continue
		}
		out = append(out, entry)
	}
	out = append(out,
		"IDENTITY_ENDPOINT="+p.endpoint,
		"IDENTITY_HEADER="+p.secret,
		BypassEnvVar+"=1",
	)
	if hasHTTPProxy {
		if hasNoProxyUpper || !hasNoProxyLower {
			out = append(out, "NO_PROXY="+ensureLoopbackNoProxy(noProxyUpper))
		}
		if hasNoProxyLower || !hasNoProxyUpper {
			out = append(out, "no_proxy="+ensureLoopbackNoProxy(noProxyLower))
		}
	}
	return out
}

func ensureLoopbackNoProxy(existing string) string {
	seen := make(map[string]bool)
	var parts []string
	for _, item := range strings.Split(existing, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		low := strings.ToLower(item)
		if !seen[low] {
			seen[low] = true
			parts = append(parts, item)
		}
	}
	for _, host := range []string{"127.0.0.1", "localhost"} {
		if !seen[host] {
			seen[host] = true
			parts = append(parts, host)
		}
	}
	return strings.Join(parts, ",")
}

func (p *MSIProxy) handleMSIToken(w http.ResponseWriter, r *http.Request) {
	gotSecret := r.Header.Get("X-IDENTITY-HEADER")
	if subtle.ConstantTimeCompare([]byte(gotSecret), []byte(p.secret)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":             "forbidden",
			"error_description": "invalid X-IDENTITY-HEADER",
		})
		return
	}

	resource := strings.TrimSpace(r.URL.Query().Get("resource"))
	if resource == "" {
		resource = DefaultARMResource
	}

	now := p.now()
	p.mu.Lock()
	if cached, ok := p.cache[resource]; ok && time.Unix(cached.ExpiresOn, 0).Sub(now) > time.Minute {
		p.mu.Unlock()
		writeMSIToken(w, cached, resource)
		return
	}
	p.mu.Unlock()

	tok, err := p.fetch(r.Context(), resource)
	if err != nil {
		p.mu.Lock()
		p.lastErr = err
		p.mu.Unlock()
		if p.onError != nil {
			p.onError(err)
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{
			"error":             "tunneler_azure_error",
			"error_description": err.Error(),
		})
		return
	}

	p.mu.Lock()
	p.cache[resource] = tok
	p.mu.Unlock()

	writeMSIToken(w, tok, resource)
}

func writeMSIToken(w http.ResponseWriter, tok *TokenResponse, resource string) {
	res := tok.Resource
	if res == "" {
		res = resource
	}
	tokenType := tok.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}
	// MSAL Python computes int(payload["expires_on"]) - int(time.time()) for the
	// App Service MSI protocol; returning expires_on as a Unix epoch string
	// matches Azure App Service's wire format and works across all SDKs.
	writeJSON(w, http.StatusOK, map[string]string{
		"access_token": tok.AccessToken,
		"expires_on":   strconv.FormatInt(tok.ExpiresOn, 10),
		"resource":     res,
		"token_type":   tokenType,
	})
}
