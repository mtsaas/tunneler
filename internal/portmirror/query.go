package portmirror

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/version"
)

const (
	peerMirrorsHandshakeTimeout = 3 * time.Second
	peerMirrorsHeaderTimeout    = 5 * time.Second
	maxPeerMirrorsBodyBytes     = 2 << 20
)

// PeerMirrors is the JSON payload returned by GET /v1/ports/mirrors. It
// describes how the responding peer is mirroring (or configured to mirror)
// ports belonging to the authenticated calling peer.
type PeerMirrors struct {
	Hostname    string         `json:"hostname,omitempty"`
	Connected   bool           `json:"connected"`
	Error       string         `json:"error,omitempty"`
	Rules       []Rule         `json:"rules"`
	Mirrors     []ActiveMirror `json:"mirrors"`
	Unsupported bool           `json:"-"`
}

// PortMapping describes how a local port on this machine appears on a paired
// peer, from the querying machine's perspective.
type PortMapping struct {
	LocalPort    int    `json:"local_port"`
	Peer         string `json:"peer"`
	PeerID       string `json:"peer_id,omitempty"`
	PeerHostname string `json:"peer_hostname,omitempty"`
	PeerPort     int    `json:"peer_port,omitempty"`
	PeerListen   string `json:"peer_listen,omitempty"`
	Status       string `json:"status"` // "mirrored", "configured", "excluded", "conflict", "error"
	Active       bool   `json:"active"`
	Process      string `json:"process,omitempty"`
	Rule         string `json:"rule,omitempty"`
	Error        string `json:"error,omitempty"`
}

// RuleMapping describes a mirror, range, or exclude rule configured on a paired
// peer for this machine, from the querying machine's perspective.
type RuleMapping struct {
	Peer       string `json:"peer"`
	PeerID     string `json:"peer_id,omitempty"`
	Type       string `json:"type"` // "mirror", "range", "exclude"
	LocalStart int    `json:"local_start"`
	LocalEnd   int    `json:"local_end"`
	PeerStart  int    `json:"peer_start,omitempty"`
	PeerEnd    int    `json:"peer_end,omitempty"`
	Offset     int    `json:"offset,omitempty"`
	Exclude    bool   `json:"exclude,omitempty"`
	Rule       string `json:"rule"`
}

// FetchPeerMirrors queries a paired peer's GET /v1/ports/mirrors endpoint over
// pinned mutual TLS to discover how that peer is mirroring this machine's ports.
// If the peer returns HTTP 404 (older tunneler version or --no-ports),
// FetchPeerMirrors succeeds with Unsupported=true.
func FetchPeerMirrors(ctx context.Context, peer authpeer.PeerConfig) (*PeerMirrors, error) {
	tr, addr, err := authpeer.NewPeerTransport(peer)
	if err != nil {
		return nil, err
	}
	tr.TLSHandshakeTimeout = peerMirrorsHandshakeTimeout
	tr.ResponseHeaderTimeout = peerMirrorsHeaderTimeout
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/v1/ports/mirrors", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(authpeer.HeaderClientVersion, version.String())

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &PeerMirrors{Unsupported: true}, nil
	}
	if resp.StatusCode >= 300 {
		return nil, authpeer.DecodeAgentError(resp.StatusCode, resp.Body)
	}

	var out PeerMirrors
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPeerMirrorsBodyBytes)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode peer mirrors response: %w", err)
	}
	if out.Rules == nil {
		out.Rules = []Rule{}
	}
	if out.Mirrors == nil {
		out.Mirrors = []ActiveMirror{}
	}
	return &out, nil
}

// ResolvePort evaluates a peer's live mirrors and configured rules to determine
// what localPort on this machine appears as on that peer.
func ResolvePort(peerName, peerID string, pm PeerMirrors, localPort int) []PortMapping {
	var out []PortMapping
	seenPeerPorts := make(map[int]bool)

	// 1. Live mirrors (mirrored, conflict, error) take precedence because they
	// carry live bind status, process name, and any conflict/error details.
	for _, m := range pm.Mirrors {
		if m.RemotePort != localPort {
			continue
		}
		seenPeerPorts[m.LocalPort] = true
		out = append(out, PortMapping{
			LocalPort:    localPort,
			Peer:         peerName,
			PeerID:       peerID,
			PeerHostname: pm.Hostname,
			PeerPort:     m.LocalPort,
			PeerListen:   fmt.Sprintf("localhost:%d", m.LocalPort),
			Status:       m.Status,
			Active:       m.Status == "mirrored",
			Process:      m.Process,
			Rule:         m.Rule,
			Error:        m.Error,
		})
	}

	// 2. Partition rules the same way Manager.computeDesiredLocked does so
	// un-mirrored (not yet listening) and excluded ports resolve accurately.
	var singles, ranges, excludes []Rule
	for _, r := range pm.Rules {
		switch {
		case r.Exclude:
			excludes = append(excludes, r)
		case r.IsRange():
			ranges = append(ranges, r)
		default:
			singles = append(singles, r)
		}
	}

	// Explicit single-port rules always override excludes and system-noise filters.
	for _, r := range singles {
		if !r.MatchesRemote(localPort) {
			continue
		}
		peerPort := r.LocalPortFor(localPort)
		if peerPort < 1 || peerPort > 65535 || seenPeerPorts[peerPort] {
			continue
		}
		seenPeerPorts[peerPort] = true
		out = append(out, PortMapping{
			LocalPort:    localPort,
			Peer:         peerName,
			PeerID:       peerID,
			PeerHostname: pm.Hostname,
			PeerPort:     peerPort,
			PeerListen:   fmt.Sprintf("localhost:%d", peerPort),
			Status:       "configured",
			Active:       false,
			Rule:         r.Display(),
		})
	}

	// Dynamic range rules (respecting excludes and reserved tunneler ports).
	if exRule, excluded := firstMatchingRule(excludes, localPort); excluded {
		if len(out) == 0 {
			out = append(out, PortMapping{
				LocalPort:    localPort,
				Peer:         peerName,
				PeerID:       peerID,
				PeerHostname: pm.Hostname,
				Status:       "excluded",
				Active:       false,
				Rule:         exRule.Display(),
			})
		}
	} else if !IsReservedTunnelerPort(localPort) {
		if matchedRange, ok := firstMatchingRule(ranges, localPort); ok {
			peerPort := matchedRange.LocalPortFor(localPort)
			if peerPort >= 1 && peerPort <= 65535 && !IsReservedTunnelerPort(peerPort) && !seenPeerPorts[peerPort] {
				seenPeerPorts[peerPort] = true
				out = append(out, PortMapping{
					LocalPort:    localPort,
					Peer:         peerName,
					PeerID:       peerID,
					PeerHostname: pm.Hostname,
					PeerPort:     peerPort,
					PeerListen:   fmt.Sprintf("localhost:%d", peerPort),
					Status:       "configured",
					Active:       false,
					Rule:         matchedRange.Display(),
				})
			}
		}
	}

	slices.SortFunc(out, func(a, b PortMapping) int {
		if a.LocalPort != b.LocalPort {
			return a.LocalPort - b.LocalPort
		}
		if c := strings.Compare(strings.ToLower(a.Peer), strings.ToLower(b.Peer)); c != 0 {
			return c
		}
		return a.PeerPort - b.PeerPort
	})
	return out
}

// ActiveMappings converts all live mirrors in pm into caller-perspective
// PortMapping entries.
func ActiveMappings(peerName, peerID string, pm PeerMirrors) []PortMapping {
	if len(pm.Mirrors) == 0 {
		return nil
	}
	out := make([]PortMapping, 0, len(pm.Mirrors))
	for _, m := range pm.Mirrors {
		out = append(out, PortMapping{
			LocalPort:    m.RemotePort,
			Peer:         peerName,
			PeerID:       peerID,
			PeerHostname: pm.Hostname,
			PeerPort:     m.LocalPort,
			PeerListen:   fmt.Sprintf("localhost:%d", m.LocalPort),
			Status:       m.Status,
			Active:       m.Status == "mirrored",
			Process:      m.Process,
			Rule:         m.Rule,
			Error:        m.Error,
		})
	}
	slices.SortFunc(out, func(a, b PortMapping) int {
		if a.LocalPort != b.LocalPort {
			return a.LocalPort - b.LocalPort
		}
		return a.PeerPort - b.PeerPort
	})
	return out
}

// RuleMappings converts all rules in pm into caller-perspective RuleMapping
// entries.
func RuleMappings(peerName, peerID string, pm PeerMirrors) []RuleMapping {
	if len(pm.Rules) == 0 {
		return nil
	}
	out := make([]RuleMapping, 0, len(pm.Rules))
	for _, r := range pm.Rules {
		rm := RuleMapping{
			Peer:       peerName,
			PeerID:     peerID,
			LocalStart: r.StartPort,
			LocalEnd:   r.EndPort,
			Exclude:    r.Exclude,
			Rule:       r.Display(),
		}
		switch {
		case r.Exclude:
			rm.Type = "exclude"
		case r.IsRange():
			rm.Type = "range"
			rm.PeerStart = r.LocalPortFor(r.StartPort)
			rm.PeerEnd = r.LocalPortFor(r.EndPort)
			rm.Offset = r.Offset()
		default:
			rm.Type = "mirror"
			rm.PeerStart = r.LocalPortFor(r.StartPort)
			rm.PeerEnd = r.LocalPortFor(r.EndPort)
			rm.Offset = r.Offset()
		}
		out = append(out, rm)
	}
	slices.SortFunc(out, func(a, b RuleMapping) int {
		if a.Exclude != b.Exclude {
			if !a.Exclude {
				return -1
			}
			return 1
		}
		if a.LocalStart != b.LocalStart {
			return a.LocalStart - b.LocalStart
		}
		if a.LocalEnd != b.LocalEnd {
			return a.LocalEnd - b.LocalEnd
		}
		return a.PeerStart - b.PeerStart
	})
	return out
}

// ParseLocalPortQuery parses a local port query argument such as "5173",
// ":5173", "localhost:5173", "127.0.0.1:5173", or "[::1]:5173".
func ParseLocalPortQuery(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("port cannot be empty")
	}
	if strings.Contains(s, ":") {
		host, portStr, err := net.SplitHostPort(s)
		if err != nil {
			return 0, fmt.Errorf("invalid port %q (expected PORT or localhost:PORT)", raw)
		}
		host = strings.TrimSpace(host)
		if host != "" && !strings.EqualFold(host, "localhost") {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Unmap().IsLoopback() {
				return 0, fmt.Errorf("invalid host %q in %q (only localhost/loopback ports are mirrored)", host, raw)
			}
		}
		p, err := parsePortNum(portStr)
		if err != nil {
			return 0, fmt.Errorf("invalid port %q: %w", raw, err)
		}
		return p, nil
	}
	p, err := parsePortNum(s)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q: %w", raw, err)
	}
	return p, nil
}
