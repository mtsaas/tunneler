package mcpgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	oauthRefreshWindow = 2 * time.Minute
	maxMetadataBytes   = 256 << 10
)

// ErrAuthRequired indicates that an HTTP MCP server requires interactive OAuth
// sign-in on the enrolled machine ("tunneler mcp auth <name>").
var ErrAuthRequired = errors.New("MCP server requires authentication on the enrolled machine")

// OAuthTokenRecord is persisted per MCP server in mcp-tokens.json (0600).
type OAuthTokenRecord struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
	ClientSecret string    `json:"client_secret,omitempty"`
	TokenURL     string    `json:"token_url,omitempty"`
	Resource     string    `json:"resource,omitempty"`
	Scopes       []string  `json:"scopes,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

type tokenFileState struct {
	Tokens map[string]OAuthTokenRecord `json:"tokens"`
}

// TokenStore persists MCP OAuth tokens in a private 0600 JSON file with OS
// file locking.
type TokenStore struct {
	path string
	now  func() time.Time
}

// NewTokenStore returns a TokenStore backed by path.
func NewTokenStore(path string) *TokenStore {
	return &TokenStore{path: path, now: time.Now}
}

// Path returns the filesystem path of mcp-tokens.json.
func (s *TokenStore) Path() string { return s.path }

func (s *TokenStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// Get returns the stored token record for name, if any.
func (s *TokenStore) Get(ctx context.Context, name string) (OAuthTokenRecord, bool, error) {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return OAuthTokenRecord{}, false, err
	}
	defer unlock()
	st, err := readTokenFile(s.path)
	if err != nil {
		return OAuthTokenRecord{}, false, err
	}
	rec, ok := st.Tokens[name]
	return rec, ok, nil
}

// Set stores or replaces the token record for name.
func (s *TokenStore) Set(ctx context.Context, name string, rec OAuthTokenRecord) error {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := readTokenFile(s.path)
	if err != nil {
		return err
	}
	if st.Tokens == nil {
		st.Tokens = map[string]OAuthTokenRecord{}
	}
	rec.UpdatedAt = s.currentTime()
	st.Tokens[name] = rec
	return writePrivateJSON(s.path, st)
}

// Delete removes any stored token for name.
func (s *TokenStore) Delete(ctx context.Context, name string) error {
	unlock, err := lockStateFile(ctx, s.path)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := readTokenFile(s.path)
	if err != nil {
		return err
	}
	if _, ok := st.Tokens[name]; !ok {
		return nil
	}
	delete(st.Tokens, name)
	return writePrivateJSON(s.path, st)
}

func readTokenFile(path string) (tokenFileState, error) {
	var st tokenFileState
	data, exists, err := readPrivateFile(path, "MCP token store")
	if err != nil || !exists {
		if st.Tokens == nil {
			st.Tokens = map[string]OAuthTokenRecord{}
		}
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return tokenFileState{}, fmt.Errorf("%s: %w", path, err)
	}
	if st.Tokens == nil {
		st.Tokens = map[string]OAuthTokenRecord{}
	}
	return st, nil
}

// DiscoveredOAuth holds the OAuth 2.1 endpoints discovered for an MCP server.
type DiscoveredOAuth struct {
	AuthorizationEndpoint string
	TokenEndpoint         string
	RegistrationEndpoint  string
	Resource              string
	Scopes                []string
}

// OAuthManager discovers OAuth metadata, executes browser PKCE login, and
// transparently refreshes bearer tokens for HTTP MCP servers on the enrolled
// machine.
type OAuthManager struct {
	Store *TokenStore
	HTTP  *http.Client
}

// NewOAuthManager creates an OAuthManager backed by store.
func NewOAuthManager(store *TokenStore) *OAuthManager {
	return &OAuthManager{
		Store: store,
		HTTP:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (m *OAuthManager) httpClient() *http.Client {
	if m.HTTP != nil {
		return m.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// AuthStatus returns a concise status string for display:
// "ready", "authenticated", "expired", or "needs_auth".
func (m *OAuthManager) AuthStatus(ctx context.Context, name string, cfg ServerConfig) string {
	if cfg.Kind() == "stdio" || cfg.HasStaticAuth() {
		return "ready"
	}
	if m == nil || m.Store == nil {
		return "ready"
	}
	rec, ok, err := m.Store.Get(ctx, name)
	if err != nil || !ok || rec.AccessToken == "" {
		if cfg.OAuth != nil {
			return "needs_auth"
		}
		return "ready"
	}
	if rec.ExpiresAt.IsZero() || rec.ExpiresAt.After(m.Store.currentTime()) || rec.RefreshToken != "" {
		return "authenticated"
	}
	return "expired"
}

// NeedsAuth probes an HTTP MCP server to determine whether it challenges with
// HTTP 401 when called without OAuth credentials.
func (m *OAuthManager) NeedsAuth(ctx context.Context, cfg ServerConfig) (bool, error) {
	if cfg.Kind() != "http" || cfg.HasStaticAuth() {
		return false, nil
	}
	status, _, err := m.probeServer(ctx, cfg)
	if err != nil {
		return false, err
	}
	return status == http.StatusUnauthorized, nil
}

// Discover resolves OAuth 2.1 authorization, token, and dynamic registration
// endpoints for an HTTP MCP server using RFC 9728 and RFC 8414/OIDC discovery.
func (m *OAuthManager) Discover(ctx context.Context, cfg ServerConfig) (*DiscoveredOAuth, error) {
	if cfg.Kind() != "http" {
		return nil, errors.New("OAuth is only supported for HTTP MCP servers")
	}
	if cfg.OAuth != nil && cfg.OAuth.AuthURL != "" && cfg.OAuth.TokenURL != "" {
		return &DiscoveredOAuth{
			AuthorizationEndpoint: cfg.OAuth.AuthURL,
			TokenEndpoint:         cfg.OAuth.TokenURL,
			Resource:              cfg.URL,
			Scopes:                cfg.OAuth.Scopes,
		}, nil
	}

	serverURL, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return nil, err
	}

	// Step 1: Probe the MCP server to capture WWW-Authenticate hints (RFC 9728).
	_, wwwAuth, _ := m.probeServer(ctx, cfg)
	prmHintURL, wwwScope := parseWWWAuthenticate(wwwAuth)

	// Step 2: Fetch Protected Resource Metadata (RFC 9728).
	prmCandidates := make([]string, 0, 3)
	if prmHintURL != "" {
		if resolved, err := resolveURL(serverURL, prmHintURL); err == nil {
			prmCandidates = append(prmCandidates, resolved)
		}
	}
	origin := serverURL.Scheme + "://" + serverURL.Host
	cleanPath := strings.TrimSuffix(serverURL.Path, "/")
	if cleanPath != "" && cleanPath != "/" {
		prmCandidates = append(prmCandidates, origin+"/.well-known/oauth-protected-resource"+cleanPath)
	}
	prmCandidates = append(prmCandidates, origin+"/.well-known/oauth-protected-resource")

	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	var issuer string
	for _, cand := range prmCandidates {
		if err := m.fetchJSON(ctx, cand, &prm); err == nil && len(prm.AuthorizationServers) > 0 {
			issuer = strings.TrimRight(strings.TrimSpace(prm.AuthorizationServers[0]), "/")
			break
		}
	}
	if issuer == "" {
		// Fallback per MCP 2025-03-26: MCP server origin itself acts as AS.
		issuer = origin
	}

	// Step 3: Fetch Authorization Server Metadata (RFC 8414 / OIDC).
	asCandidates, err := authServerMetadataURLs(issuer)
	if err != nil {
		return nil, err
	}
	var asMeta struct {
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		RegistrationEndpoint  string   `json:"registration_endpoint"`
		ScopesSupported       []string `json:"scopes_supported"`
	}
	found := false
	for _, cand := range asCandidates {
		if err := m.fetchJSON(ctx, cand, &asMeta); err == nil && asMeta.AuthorizationEndpoint != "" && asMeta.TokenEndpoint != "" {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("could not discover OAuth endpoints for %s (checked %s)", cfg.URL, issuer)
	}

	scopes := cfg.OAuthScopes()
	if len(scopes) == 0 && wwwScope != "" {
		scopes = strings.Fields(wwwScope)
	}
	if len(scopes) == 0 && len(prm.ScopesSupported) > 0 {
		scopes = prm.ScopesSupported
	}

	resource := prm.Resource
	if resource == "" {
		resource = cfg.URL
	}
	return &DiscoveredOAuth{
		AuthorizationEndpoint: asMeta.AuthorizationEndpoint,
		TokenEndpoint:         asMeta.TokenEndpoint,
		RegistrationEndpoint:  asMeta.RegistrationEndpoint,
		Resource:              resource,
		Scopes:                scopes,
	}, nil
}

// OAuthScopes returns any explicitly configured OAuth scopes.
func (s ServerConfig) OAuthScopes() []string {
	if s.OAuth == nil {
		return nil
	}
	return s.OAuth.Scopes
}

// Login runs an interactive browser OAuth 2.1 + PKCE authorization code flow on
// the enrolled machine and persists the resulting tokens in TokenStore.
func (m *OAuthManager) Login(
	ctx context.Context,
	serverName string,
	cfg ServerConfig,
	openBrowser func(string) error,
	prompt func(event any, text string),
) (OAuthTokenRecord, error) {
	meta, err := m.Discover(ctx, cfg)
	if err != nil {
		return OAuthTokenRecord{}, err
	}

	port := 0
	if cfg.OAuth != nil && cfg.OAuth.RedirectPort > 0 {
		port = cfg.OAuth.RedirectPort
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return OAuthTokenRecord{}, fmt.Errorf("listen for OAuth callback: %w", err)
	}
	defer ln.Close()
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)

	clientID, clientSecret := "", ""
	if cfg.OAuth != nil {
		clientID = strings.TrimSpace(cfg.OAuth.ClientID)
		clientSecret = strings.TrimSpace(cfg.OAuth.ClientSecret)
	}
	if clientID == "" {
		if meta.RegistrationEndpoint == "" {
			return OAuthTokenRecord{}, fmt.Errorf("OAuth server for %q does not advertise dynamic client registration; configure oauth.client_id in mcp.json", serverName)
		}
		clientID, clientSecret, err = m.registerClient(ctx, meta.RegistrationEndpoint, redirectURI)
		if err != nil {
			return OAuthTokenRecord{}, fmt.Errorf("dynamic client registration for %q: %w", serverName, err)
		}
	}

	state := rand.Text()
	verifier := oauth2.GenerateVerifier()

	oauthCfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURI,
		Scopes:       meta.Scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   meta.AuthorizationEndpoint,
			TokenURL:  meta.TokenEndpoint,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}

	authOpts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
	if meta.Resource != "" {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("resource", meta.Resource))
	}
	authURL := oauthCfg.AuthCodeURL(state, authOpts...)

	type callbackResult struct {
		code string
		err  error
	}
	replies := make(chan callbackResult, 1)
	cbSrv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/callback" && r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			q := r.URL.Query()
			if q.Get("state") != state {
				http.NotFound(w, r)
				return
			}
			rep := callbackResult{code: q.Get("code")}
			if e := q.Get("error"); e != "" || rep.code == "" {
				desc := q.Get("error_description")
				rep.err = fmt.Errorf("OAuth authorization failed: %s %s", e, desc)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				fmt.Fprintln(w, "MCP sign-in failed. Return to your terminal for details.")
			} else {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				fmt.Fprintf(w, "Signed in to MCP server %q. You can close this tab and return to your terminal.\n", serverName)
			}
			select {
			case replies <- rep:
			default:
			}
		}),
	}
	go cbSrv.Serve(ln)
	defer cbSrv.Close()

	if openBrowser != nil {
		if err := openBrowser(authURL); err != nil {
			if prompt != nil {
				prompt(map[string]any{"event": "mcp_oauth", "server": serverName, "url": authURL},
					fmt.Sprintf("Open this URL in your browser to sign in to MCP server %q:\n\n    %s\n\nWaiting for sign-in...", serverName, authURL))
			}
		} else if prompt != nil {
			prompt(map[string]any{"event": "mcp_oauth", "server": serverName, "url": authURL},
				fmt.Sprintf("Opened your browser to sign in to MCP server %q. If it did not open, visit:\n\n    %s\n\nWaiting for sign-in...", serverName, authURL))
		}
	}

	var code string
	select {
	case <-ctx.Done():
		return OAuthTokenRecord{}, ctx.Err()
	case rep := <-replies:
		if rep.err != nil {
			return OAuthTokenRecord{}, rep.err
		}
		code = rep.code
	}

	exchangeOpts := []oauth2.AuthCodeOption{oauth2.VerifierOption(verifier)}
	if meta.Resource != "" {
		exchangeOpts = append(exchangeOpts, oauth2.SetAuthURLParam("resource", meta.Resource))
	}
	exCtx := context.WithValue(ctx, oauth2.HTTPClient, m.httpClient())
	tok, err := oauthCfg.Exchange(exCtx, code, exchangeOpts...)
	if err != nil {
		return OAuthTokenRecord{}, fmt.Errorf("exchange OAuth code for %q: %w", serverName, err)
	}

	rec := OAuthTokenRecord{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		TokenType:    tok.TokenType,
		ExpiresAt:    tok.Expiry.UTC(),
		ClientID:     clientID,
		ClientSecret: clientSecret,
		TokenURL:     meta.TokenEndpoint,
		Resource:     meta.Resource,
		Scopes:       meta.Scopes,
	}
	if err := m.Store.Set(ctx, serverName, rec); err != nil {
		return OAuthTokenRecord{}, err
	}
	return rec, nil
}

// BearerToken returns a valid bearer token for serverName, silently refreshing
// it if expiring soon or if forceRefresh is true. Returns ("", nil) when no
// OAuth token is stored and forceRefresh is false (allowing unauthenticated or
// static-header servers to proceed). Returns ("", ErrAuthRequired) when a
// stored token cannot be refreshed or forceRefresh was requested after a 401.
func (m *OAuthManager) BearerToken(ctx context.Context, serverName string, cfg ServerConfig, forceRefresh bool) (string, error) {
	if m == nil || m.Store == nil || cfg.HasStaticAuth() {
		return "", nil
	}
	rec, ok, err := m.Store.Get(ctx, serverName)
	if err != nil {
		return "", err
	}
	if !ok || rec.AccessToken == "" {
		if forceRefresh {
			return "", ErrAuthRequired
		}
		return "", nil
	}
	now := m.Store.currentTime()
	if !forceRefresh && (rec.ExpiresAt.IsZero() || rec.ExpiresAt.After(now.Add(oauthRefreshWindow))) {
		return rec.AccessToken, nil
	}

	// Lock token store to coordinate concurrent refreshes across requests.
	unlock, err := lockStateFile(ctx, m.Store.path)
	if err != nil {
		return "", err
	}
	defer unlock()

	st, err := readTokenFile(m.Store.path)
	if err != nil {
		return "", err
	}
	rec, ok = st.Tokens[serverName]
	if !ok || rec.AccessToken == "" {
		return "", ErrAuthRequired
	}
	now = m.Store.currentTime()
	if !forceRefresh && (rec.ExpiresAt.IsZero() || rec.ExpiresAt.After(now.Add(oauthRefreshWindow))) {
		return rec.AccessToken, nil
	}
	if rec.RefreshToken == "" || rec.TokenURL == "" {
		if !forceRefresh && !rec.ExpiresAt.IsZero() && rec.ExpiresAt.After(now) {
			return rec.AccessToken, nil
		}
		return "", ErrAuthRequired
	}

	refreshed, err := m.refreshToken(ctx, rec)
	if err != nil {
		// Soft fallback if the token is still unexpired and this was only a proactive refresh.
		if !forceRefresh && !rec.ExpiresAt.IsZero() && rec.ExpiresAt.After(now) {
			return rec.AccessToken, nil
		}
		return "", fmt.Errorf("%w: %v", ErrAuthRequired, err)
	}
	refreshed.UpdatedAt = m.Store.currentTime()
	st.Tokens[serverName] = refreshed
	if err := writePrivateJSON(m.Store.path, st); err != nil {
		return "", err
	}
	return refreshed.AccessToken, nil
}

func (m *OAuthManager) refreshToken(ctx context.Context, rec OAuthTokenRecord) (OAuthTokenRecord, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rec.RefreshToken},
	}
	if rec.ClientID != "" {
		form.Set("client_id", rec.ClientID)
	}
	if rec.ClientSecret != "" {
		form.Set("client_secret", rec.ClientSecret)
	}
	if rec.Resource != "" {
		form.Set("resource", rec.Resource)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rec.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthTokenRecord{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient().Do(req)
	if err != nil {
		return OAuthTokenRecord{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return OAuthTokenRecord{}, err
	}
	if resp.StatusCode >= 300 {
		return OAuthTokenRecord{}, fmt.Errorf("token refresh returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return OAuthTokenRecord{}, fmt.Errorf("decode token refresh response: %w", err)
	}
	if payload.AccessToken == "" {
		return OAuthTokenRecord{}, errors.New("token refresh returned empty access_token")
	}
	updated := rec
	updated.AccessToken = payload.AccessToken
	if payload.RefreshToken != "" {
		updated.RefreshToken = payload.RefreshToken
	}
	if payload.TokenType != "" {
		updated.TokenType = payload.TokenType
	}
	if payload.ExpiresIn > 0 {
		updated.ExpiresAt = m.Store.currentTime().Add(time.Duration(payload.ExpiresIn) * time.Second)
	} else {
		updated.ExpiresAt = time.Time{}
	}
	return updated, nil
}

func (m *OAuthManager) registerClient(ctx context.Context, regURL, redirectURI string) (clientID, clientSecret string, err error) {
	payload := map[string]any{
		"client_name":                "tunneler",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, bytes.NewReader(raw))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient().Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("registration returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", err
	}
	if out.ClientID == "" {
		return "", "", errors.New("registration response missing client_id")
	}
	return out.ClientID, out.ClientSecret, nil
}

func (m *OAuthManager) probeServer(ctx context.Context, cfg ServerConfig) (status int, wwwAuth string, err error) {
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Try a minimal JSON-RPC POST first (Streamable HTTP servers typically answer POST),
	// falling back to GET (legacy SSE servers).
	initBody := []byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"tunneler","version":"0"}}}`)
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, cfg.URL, bytes.NewReader(initBody))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := m.httpClient().Do(req)
	if err == nil {
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		if resp.StatusCode != http.StatusMethodNotAllowed {
			return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), nil
		}
	}

	req2, err := http.NewRequestWithContext(probeCtx, http.MethodGet, cfg.URL, nil)
	if err != nil {
		return 0, "", err
	}
	req2.Header.Set("Accept", "text/event-stream, application/json")
	for k, v := range cfg.Headers {
		req2.Header.Set(k, v)
	}
	resp2, err := m.httpClient().Do(req2)
	if err != nil {
		return 0, "", err
	}
	defer resp2.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 4<<10))
	return resp2.StatusCode, resp2.Header.Get("WWW-Authenticate"), nil
}

func (m *OAuthManager) fetchJSON(ctx context.Context, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(out)
}

func authServerMetadataURLs(issuer string) ([]string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(issuer), "/"))
	if err != nil {
		return nil, err
	}
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimSuffix(u.Path, "/")
	var urls []string
	if p != "" && p != "/" {
		// RFC 8414 path-inserted form first, then path-appended forms.
		urls = append(urls,
			origin+"/.well-known/oauth-authorization-server"+p,
			origin+"/.well-known/openid-configuration"+p,
			origin+p+"/.well-known/oauth-authorization-server",
			origin+p+"/.well-known/openid-configuration",
		)
	} else {
		urls = append(urls,
			origin+"/.well-known/oauth-authorization-server",
			origin+"/.well-known/openid-configuration",
		)
	}
	return urls, nil
}

func parseWWWAuthenticate(header string) (resourceMetadata, scope string) {
	if header == "" {
		return "", ""
	}
	extract := func(key string) string {
		lower := strings.ToLower(header)
		idx := strings.Index(lower, key+"=")
		if idx < 0 {
			return ""
		}
		rest := strings.TrimSpace(header[idx+len(key)+1:])
		if rest == "" {
			return ""
		}
		if rest[0] == '"' {
			rest = rest[1:]
			if end := strings.IndexByte(rest, '"'); end >= 0 {
				return rest[:end]
			}
			return rest
		}
		if end := strings.IndexAny(rest, ", "); end >= 0 {
			return rest[:end]
		}
		return rest
	}
	return extract("resource_metadata"), extract("scope")
}

func resolveURL(base *url.URL, raw string) (string, error) {
	ref, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}
