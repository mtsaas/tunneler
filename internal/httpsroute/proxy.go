package httpsroute

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

type routeEntry struct {
	route     Route
	host      string
	peerLabel string
	transport *http.Transport
	proxy     *httputil.ReverseProxy
}

type routeSnapshot struct {
	byHost        map[string]*routeEntry
	peersOnly     bool
	allowIPs      map[netip.Addr]struct{}
	peerLabel     string
	domain        string
	publicPort    int
	displayRoutes []errorPageRoute
}

// Proxy is a hot-reloadable stdlib HTTPS reverse proxy handler backed by an
// atomic route table.
type Proxy struct {
	Log  *slog.Logger
	snap atomic.Pointer[routeSnapshot]
}

// NewProxy returns an empty Proxy ready for UpdateRoutes calls.
func NewProxy(log *slog.Logger) *Proxy {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &Proxy{Log: log}
	p.snap.Store(&routeSnapshot{byHost: map[string]*routeEntry{}})
	return p
}

// UpdateRoutes atomically swaps the active reverse proxy route table, reusing
// existing transports for unchanged routes and closing idle connections on
// replaced or removed routes.
func (p *Proxy) UpdateRoutes(routes []Route, peerLabel, domain string, peersOnly bool, allowedIPs []netip.Addr) {
	prev := p.snap.Load()
	prevStatus := make(map[string]string)
	publicPort := DefaultHTTPSPort
	if prev != nil {
		if prev.publicPort > 0 {
			publicPort = prev.publicPort
		}
		for _, dr := range prev.displayRoutes {
			prevStatus[strings.ToLower(dr.Host)] = dr.Status
		}
	}

	table := make(map[string]*routeEntry, len(routes))
	reused := make(map[*routeEntry]struct{})
	display := make([]errorPageRoute, 0, len(routes))
	for _, r := range routes {
		host := r.FullHost(peerLabel, domain)
		if host == "" {
			continue
		}
		targetURL, err := url.Parse(r.Target)
		if err != nil || targetURL.Host == "" {
			continue
		}
		lowerHost := strings.ToLower(host)
		var entry *routeEntry
		if prev != nil {
			if existing, ok := prev.byHost[lowerHost]; ok &&
				existing.route.Target == r.Target &&
				existing.route.ShouldPreserveHost() == r.ShouldPreserveHost() &&
				existing.route.InsecureUpstream == r.InsecureUpstream &&
				existing.peerLabel == peerLabel {
				entry = existing
				reused[existing] = struct{}{}
			}
		}
		if entry == nil {
			rp, tr := buildReverseProxy(r, targetURL, peerLabel, p.Log)
			entry = &routeEntry{
				route:     r,
				host:      host,
				peerLabel: peerLabel,
				transport: tr,
				proxy:     rp,
			}
		}
		table[lowerHost] = entry
		st := prevStatus[lowerHost]
		if st == "" {
			st = "up"
		}
		display = append(display, errorPageRoute{
			Name:   r.Name,
			Host:   host,
			URL:    r.PublicURL(peerLabel, domain, publicPort),
			Status: st,
		})
	}
	allow := make(map[netip.Addr]struct{}, len(allowedIPs))
	for _, ip := range allowedIPs {
		if ip.IsValid() {
			allow[ip.Unmap()] = struct{}{}
		}
	}
	p.snap.Store(&routeSnapshot{
		byHost:        table,
		peersOnly:     peersOnly,
		allowIPs:      allow,
		peerLabel:     peerLabel,
		domain:        domain,
		publicPort:    publicPort,
		displayRoutes: display,
	})
	if prev != nil {
		for _, old := range prev.byHost {
			if _, kept := reused[old]; !kept && old.transport != nil {
				old.transport.CloseIdleConnections()
			}
		}
	}
}

// UpdateDisplayRoutes refreshes the public-safe route listing (URLs and up/down
// status) shown on the 404 error page without rebuilding reverse proxies.
func (p *Proxy) UpdateDisplayRoutes(publicPort int, active []ActiveRoute) {
	prev := p.snap.Load()
	if prev == nil {
		return
	}
	display := make([]errorPageRoute, 0, len(active))
	for _, ar := range active {
		if ar.Host == "" {
			continue
		}
		display = append(display, errorPageRoute{
			Name:   ar.Name,
			Host:   ar.Host,
			URL:    ar.URL,
			Status: ar.Status,
		})
	}
	next := *prev
	if publicPort > 0 {
		next.publicPort = publicPort
	}
	next.displayRoutes = display
	p.snap.Store(&next)
}

// ServeHTTP dispatches incoming HTTPS requests by Host header to the matching
// reverse proxy route.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	snap := p.snap.Load()
	if snap == nil {
		http.Error(w, "tunneler: HTTPS proxy not initialized", http.StatusServiceUnavailable)
		return
	}

	if snap.peersOnly && !isAllowedRemote(r.RemoteAddr, snap.allowIPs) {
		http.Error(w, "tunneler: access restricted to paired peers", http.StatusForbidden)
		return
	}

	host := normalizeRequestHost(r.Host)
	if r.TLS != nil && r.TLS.ServerName != "" && normalizeRequestHost(r.TLS.ServerName) != host {
		http.Error(w, "tunneler: TLS SNI does not match Host header", http.StatusMisdirectedRequest)
		return
	}
	entry, ok := snap.byHost[host]
	if !ok {
		writeNotFoundPage(w, r, host, snap)
		return
	}
	entry.proxy.ServeHTTP(w, r)
}

// TLSConfig builds a tls.Config serving HTTP/2 and HTTP/1.1 with on-the-fly
// certificates from ca.
func TLSConfig(ca *LocalCA) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: ca.GetCertificate,
	}
}

func buildReverseProxy(route Route, targetURL *url.URL, peerLabel string, log *slog.Logger) (*httputil.ReverseProxy, *http.Transport) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Keep upstream connections on HTTP/1.1 so WebSocket upgrades ("Upgrade: websocket")
	// work seamlessly while client-facing connections still negotiate HTTP/2 + HTTP/1.1.
	tr.ForceAttemptHTTP2 = false
	tr.ResponseHeaderTimeout = 0
	tr.IdleConnTimeout = 90 * time.Second
	if strings.EqualFold(targetURL.Scheme, "https") && (route.InsecureUpstream || IsLoopbackHost(targetURL.Hostname())) {
		tr.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // loopback or explicitly configured dev upstream
		}
	}

	preserveHost := route.ShouldPreserveHost()
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // immediately flush SSE / streaming responses
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.SetXForwarded()
			if preserveHost {
				pr.Out.Host = pr.In.Host
			}
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if log != nil {
				log.Debug("HTTPS route upstream error", "host", req.Host, "target", route.Target, "error", err)
			}
			writeBadGatewayPage(w, req, route, peerLabel, err)
		},
	}
	return rp, tr
}

func normalizeRequestHost(raw string) string {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func isAllowedRemote(remoteAddr string, allow map[netip.Addr]struct{}) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	_, ok := allow[ip]
	return ok
}
