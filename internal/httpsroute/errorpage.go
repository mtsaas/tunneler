package httpsroute

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"strings"
)

// errorPageRoute holds public-safe display metadata for a registered route on
// the answering tunneler machine (deliberately omitting internal upstream
// target addresses and local PIDs).
type errorPageRoute struct {
	Name   string
	Host   string
	URL    string
	Status string
}

type notFoundPageData struct {
	Host          string
	PeerLabel     string
	Domain        string
	SuggestedName string
	Routes        []errorPageRoute
}

type badGatewayPageData struct {
	Host      string
	RouteName string
	PeerLabel string
}

var (
	notFoundTmpl = template.Must(template.New("tunneler-404").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>404 — Route not configured · tunneler</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --card: #ffffff;
  --border: #e2e6ec;
  --text: #111827;
  --muted: #6b7280;
  --code-bg: #f1f3f7;
  --accent: #2563eb;
  --accent-soft: rgba(37, 99, 235, 0.1);
  --badge-bg: #fef2f2;
  --badge-text: #b91c1c;
  --badge-border: #fecaca;
  --up: #16a34a;
  --down: #d97706;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0c0e14;
    --card: #151922;
    --border: #252b38;
    --text: #f3f4f6;
    --muted: #9ca3af;
    --code-bg: #0f1219;
    --accent: #60a5fa;
    --accent-soft: rgba(96, 165, 250, 0.12);
    --badge-bg: rgba(239, 68, 68, 0.14);
    --badge-text: #fca5a5;
    --badge-border: rgba(239, 68, 68, 0.3);
    --up: #4ade80;
    --down: #fbbf24;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  line-height: 1.5;
}
.card {
  width: 100%;
  max-width: 600px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 28px 30px;
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.08);
}
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  background: var(--badge-bg);
  color: var(--badge-text);
  border: 1px solid var(--badge-border);
}
.brand {
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
  letter-spacing: 0.02em;
}
h1 {
  margin: 0 0 8px;
  font-size: 20px;
  font-weight: 650;
  word-break: break-word;
}
.host {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  color: var(--accent);
}
.desc {
  margin: 0 0 20px;
  font-size: 14px;
  color: var(--muted);
}
.section-title {
  margin: 20px 0 8px;
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.routes {
  list-style: none;
  margin: 0;
  padding: 0;
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
}
.routes li {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  font-size: 14px;
}
.routes li:last-child { border-bottom: none; }
.route-link {
  color: var(--text);
  text-decoration: none;
  font-weight: 500;
  word-break: break-all;
}
.route-link:hover { color: var(--accent); text-decoration: underline; }
.status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
}
.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--up);
}
.dot.down { background: var(--down); }
.empty {
  padding: 12px 14px;
  border: 1px dashed var(--border);
  border-radius: 10px;
  font-size: 13px;
  color: var(--muted);
}
pre {
  margin: 0;
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  overflow-x: auto;
  font-size: 13px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.actions {
  margin-top: 20px;
  display: flex;
  gap: 10px;
}
.btn {
  display: inline-block;
  padding: 8px 14px;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 600;
  text-decoration: none;
  background: var(--accent-soft);
  color: var(--accent);
}
.btn:hover { opacity: 0.88; }
</style>
</head>
<body>
<main class="card">
  <div class="header">
    <span class="badge">404 · Route Not Found</span>
    <span class="brand">tunneler{{if .PeerLabel}} · {{.PeerLabel}}{{end}}</span>
  </div>
  <h1>No HTTPS route for <span class="host">{{.Host}}</span></h1>
  <p class="desc">
    Tunneler{{if .PeerLabel}} on <strong>{{.PeerLabel}}</strong>{{end}} received this request over HTTPS, but no route is currently registered for this hostname. If it was tied to a dev process (<code>--pid</code>), it may have stopped and been automatically removed.
  </p>

  <div class="section-title">Active routes{{if .PeerLabel}} on {{.PeerLabel}}{{end}}</div>
  {{if .Routes}}
  <ul class="routes">
    {{range .Routes}}
    <li>
      <a class="route-link" href="{{.URL}}">{{.Host}}</a>
      <span class="status"><span class="dot{{if eq .Status "down"}} down{{end}}"></span>{{if .Status}}{{.Status}}{{else}}up{{end}}</span>
    </li>
    {{end}}
  </ul>
  {{else}}
  <div class="empty">No HTTPS routes are currently registered{{if .PeerLabel}} on {{.PeerLabel}}{{end}}.</div>
  {{end}}

  <div class="section-title">Register this route</div>
  <pre>tunneler route add {{.SuggestedName}} &lt;port&gt;{{if .PeerLabel}} --on {{.PeerLabel}}{{end}}</pre>

  <div class="actions">
    <a class="btn" href="">Reload</a>
  </div>
</main>
</body>
</html>
`))

	badGatewayTmpl = template.Must(template.New("tunneler-502").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>502 — Upstream unreachable · tunneler</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --card: #ffffff;
  --border: #e2e6ec;
  --text: #111827;
  --muted: #6b7280;
  --code-bg: #f1f3f7;
  --accent: #2563eb;
  --accent-soft: rgba(37, 99, 235, 0.1);
  --badge-bg: #fffbeb;
  --badge-text: #b45309;
  --badge-border: #fde68a;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0c0e14;
    --card: #151922;
    --border: #252b38;
    --text: #f3f4f6;
    --muted: #9ca3af;
    --code-bg: #0f1219;
    --accent: #60a5fa;
    --accent-soft: rgba(96, 165, 250, 0.12);
    --badge-bg: rgba(245, 158, 11, 0.14);
    --badge-text: #fcd34d;
    --badge-border: rgba(245, 158, 11, 0.3);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  line-height: 1.5;
}
.card {
  width: 100%;
  max-width: 560px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 28px 30px;
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.08);
}
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  background: var(--badge-bg);
  color: var(--badge-text);
  border: 1px solid var(--badge-border);
}
.brand {
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
  letter-spacing: 0.02em;
}
h1 {
  margin: 0 0 8px;
  font-size: 20px;
  font-weight: 650;
  word-break: break-word;
}
.host {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  color: var(--accent);
}
.desc {
  margin: 0 0 20px;
  font-size: 14px;
  color: var(--muted);
}
.actions {
  display: flex;
  align-items: center;
  gap: 14px;
}
.btn {
  display: inline-block;
  padding: 9px 16px;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 600;
  text-decoration: none;
  background: var(--accent);
  color: #ffffff;
}
.btn:hover { opacity: 0.9; }
.hint {
  font-size: 12px;
  color: var(--muted);
}
code {
  padding: 2px 6px;
  border-radius: 5px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  font-size: 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
</style>
</head>
<body>
<main class="card">
  <div class="header">
    <span class="badge">502 · Upstream Unreachable</span>
    <span class="brand">tunneler{{if .PeerLabel}} · {{.PeerLabel}}{{end}}</span>
  </div>
  <h1><span class="host">{{.Host}}</span> isn't responding yet</h1>
  <p class="desc">
    The route <strong>{{.RouteName}}</strong> is registered{{if .PeerLabel}} on <strong>{{.PeerLabel}}</strong>{{end}}, but its local upstream service refused or closed the connection. If your dev server is still starting up, reload in a moment.
  </p>
  <div class="actions">
    <a class="btn" href="">Reload page</a>
    <span class="hint">Check status with <code>tunneler route list</code></span>
  </div>
</main>
</body>
</html>
`))
)

// wantsHTML reports whether the request prefers an HTML error page (e.g. a
// browser navigation) rather than plain text (e.g. curl or API clients).
func wantsHTML(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml")
}

func suggestedRouteName(host, peerLabel, domain string) string {
	if normalized, err := NormalizeRouteName(host, peerLabel, domain); err == nil && normalized != "" {
		return normalized
	}
	return "<name>"
}

func writeNotFoundPage(w http.ResponseWriter, r *http.Request, host string, snap *routeSnapshot) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !wantsHTML(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		if r.Method != http.MethodHead {
			_, _ = fmt.Fprintf(w, "tunneler: no HTTPS route configured for %q\nRun \"tunneler route list\" to inspect active routes.\n", host)
		}
		return
	}

	data := notFoundPageData{
		Host:          host,
		PeerLabel:     snap.peerLabel,
		Domain:        snap.domain,
		SuggestedName: suggestedRouteName(host, snap.peerLabel, snap.domain),
		Routes:        snap.displayRoutes,
	}
	var buf bytes.Buffer
	if err := notFoundTmpl.Execute(&buf, data); err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func writeBadGatewayPage(w http.ResponseWriter, r *http.Request, route Route, peerLabel string, upstreamErr error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !wantsHTML(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		if r.Method != http.MethodHead {
			_, _ = fmt.Fprintf(w, "tunneler: upstream %s is unreachable (%v)\n", route.Target, upstreamErr)
		}
		return
	}

	host := normalizeRequestHost(r.Host)
	if host == "" {
		host = route.Name
	}
	data := badGatewayPageData{
		Host:      host,
		RouteName: route.Name,
		PeerLabel: peerLabel,
	}
	var buf bytes.Buffer
	if err := badGatewayTmpl.Execute(&buf, data); err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusBadGateway)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}
