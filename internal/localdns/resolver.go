package localdns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

// IPLookupFunc resolves a non-tunneler hostname (such as a MagicDNS name) to IP
// addresses when Tailscale CLI peer data is unavailable.
type IPLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// BuildInput holds the immutable inputs used to construct a resolution Table.
type BuildInput struct {
	Domain       string
	Peers        []authpeer.TrustedPeer
	Rules        []Rule
	SelfHostname string
	Tailscale    *authpeer.TailscaleNetworkStatus
	FallbackSelf []netip.Addr
	LookupIP     IPLookupFunc
}

// MatchResult describes how a queried hostname matched (or failed to match)
// against the local DNS Table.
type MatchResult struct {
	InZone   bool         // true when qname is under the configured domain suffix
	Found    bool         // true when an authoritative rule or peer zone matched
	Source   string       // "rule", "peer", "self", or ""
	RuleID   string       // custom rule ID when Source == "rule"
	Pattern  string       // matched pattern (e.g. "*.mac-studio.tunneler")
	Peer     string       // matched peer display name or "self"
	IPs      []netip.Addr // IPv4 ordered before IPv6
	Conflict bool         // true when multiple paired peers share the same DNS label
	Error    string       // non-empty when matched target has no resolvable IP or a conflict
}

type ruleEntry struct {
	rule   Rule
	suffix string // for wildcard "*.foo.tunneler" -> ".foo.tunneler"
	ips    []netip.Addr
	errMsg string
}

type peerEntry struct {
	zone PeerZone
	ips  []netip.Addr
}

// Table is an immutable, concurrency-safe snapshot of peer zones and custom
// DNS rules evaluated on every incoming DNS query.
type Table struct {
	domain        string
	exactRules    map[string]ruleEntry
	wildcardRules []ruleEntry // sorted longest suffix first for most-specific match
	peerZones     map[string]peerEntry
	selfZone      *peerEntry
	zoneList      []PeerZone
	ruleList      []ResolvedRule
}

// Domain returns the normalized domain suffix served by this table (e.g. "tunneler").
func (t *Table) Domain() string {
	if t == nil || t.domain == "" {
		return DefaultDomain
	}
	return t.domain
}

// PeerZones returns a copy of all peer and self zones in display order.
func (t *Table) PeerZones() []PeerZone {
	if t == nil {
		return nil
	}
	out := make([]PeerZone, len(t.zoneList))
	copy(out, t.zoneList)
	return out
}

// ResolvedRules returns a copy of all custom rules with their resolved IPs.
func (t *Table) ResolvedRules() []ResolvedRule {
	if t == nil {
		return nil
	}
	out := make([]ResolvedRule, len(t.ruleList))
	copy(out, t.ruleList)
	return out
}

// BuildTable constructs a resolution Table from paired peers, custom rules,
// local machine info, and Tailscale peer metadata.
func BuildTable(ctx context.Context, in BuildInput) *Table {
	domain, err := NormalizeDomain(in.Domain)
	if err != nil {
		domain = DefaultDomain
	}
	lookup := in.LookupIP
	if lookup == nil {
		lookup = defaultSystemLookup
	}

	var tsSelf *authpeer.TailscaleSelfInfo
	var tsPeers []authpeer.TailscalePeerInfo
	if in.Tailscale != nil {
		tsSelf = in.Tailscale.Self
		tsPeers = in.Tailscale.Peers
	}

	// Resolve local machine (self) label and Tailscale IPs.
	selfLabel := ""
	var selfIPs []netip.Addr
	if tsSelf != nil {
		if tsSelf.ShortName != "" {
			selfLabel = NormalizePeerLabel(tsSelf.ShortName)
		}
		selfIPs = dedupeAndSortIPs(tsSelf.IPs)
	}
	if selfLabel == "" && in.SelfHostname != "" {
		selfLabel = NormalizePeerLabel(in.SelfHostname)
	}
	if len(selfIPs) == 0 && len(in.FallbackSelf) > 0 {
		selfIPs = dedupeAndSortIPs(in.FallbackSelf)
	}

	// Resolve each paired peer's label and Tailscale IPs, tracking label collisions.
	type resolvedPeer struct {
		peer  authpeer.TrustedPeer
		label string
		ips   []netip.Addr
	}
	resolvedPeers := make([]resolvedPeer, 0, len(in.Peers))
	peerByKey := make(map[string]resolvedPeer, len(in.Peers))
	labelOwners := make(map[string][]resolvedPeer, len(in.Peers))

	for _, p := range in.Peers {
		label := peerDNSLabel(p)
		ips := resolvePeerIPs(ctx, p, tsPeers, domain, lookup)
		rp := resolvedPeer{peer: p, label: label, ips: ips}
		resolvedPeers = append(resolvedPeers, rp)

		// Index by name, ID, hostname, and TailscaleNode so custom rules find the peer.
		for _, k := range peerLookupKeys(p) {
			if _, exists := peerByKey[k]; !exists {
				peerByKey[k] = rp
			}
		}
		if label != "" {
			labelOwners[label] = append(labelOwners[label], rp)
		}
	}

	tbl := &Table{
		domain:     domain,
		exactRules: make(map[string]ruleEntry),
		peerZones:  make(map[string]peerEntry),
	}

	// Populate paired peer zones.
	labels := make([]string, 0, len(labelOwners))
	for label := range labelOwners {
		labels = append(labels, label)
	}
	slices.Sort(labels)

	for _, label := range labels {
		owners := labelOwners[label]
		pattern := "*." + label + "." + domain
		if len(owners) > 1 {
			names := make([]string, 0, len(owners))
			for _, o := range owners {
				names = append(names, o.peer.Name)
			}
			slices.Sort(names)
			zone := PeerZone{
				Label:    label,
				Pattern:  pattern,
				Peer:     strings.Join(names, ", "),
				Conflict: true,
				Error:    fmt.Sprintf("multiple paired peers normalize to DNS label %q (%s)", label, strings.Join(names, ", ")),
			}
			tbl.peerZones[label] = peerEntry{zone: zone}
			tbl.zoneList = append(tbl.zoneList, zone)
			continue
		}
		o := owners[0]
		zone := PeerZone{
			Label:   label,
			Pattern: pattern,
			Peer:    o.peer.Name,
			IPs:     formatIPs(o.ips),
		}
		if len(o.ips) == 0 {
			zone.Error = fmt.Sprintf("no IP address resolved for peer %q", o.peer.Name)
		}
		tbl.peerZones[label] = peerEntry{zone: zone, ips: o.ips}
		tbl.zoneList = append(tbl.zoneList, zone)
	}

	// Populate self zone (at lower precedence than paired peers, skipped if a
	// paired peer already owns the same label).
	if selfLabel != "" && len(selfIPs) > 0 {
		if _, collision := tbl.peerZones[selfLabel]; !collision {
			zone := PeerZone{
				Label:   selfLabel,
				Pattern: "*." + selfLabel + "." + domain,
				Peer:    SelfPeerName,
				Self:    true,
				IPs:     formatIPs(selfIPs),
			}
			entry := peerEntry{zone: zone, ips: selfIPs}
			tbl.selfZone = &entry
			tbl.zoneList = append(tbl.zoneList, zone)
		}
	}

	// Populate custom rules.
	for _, r := range in.Rules {
		pattern, err := NormalizePattern(r.Pattern, domain)
		if err != nil {
			// Rule belongs to a previous domain or is invalid; surface it in list
			// with an error so the user can see and remove it, but don't serve it.
			tbl.ruleList = append(tbl.ruleList, ResolvedRule{
				ID:      r.ShortID(),
				Pattern: r.Pattern,
				Peer:    r.Peer,
				IP:      r.IP,
				Error:   err.Error(),
			})
			continue
		}
		r.Pattern = pattern
		r.ID = r.ShortID()

		var ips []netip.Addr
		var errMsg string
		if ipStr := strings.TrimSpace(r.IP); ipStr != "" {
			if addr, parseErr := netip.ParseAddr(ipStr); parseErr == nil {
				ips = []netip.Addr{addr.Unmap()}
			} else {
				errMsg = fmt.Sprintf("invalid IP %q", ipStr)
			}
		} else if strings.EqualFold(strings.TrimSpace(r.Peer), SelfPeerName) {
			ips = selfIPs
			if len(ips) == 0 {
				errMsg = "no local Tailscale IP found for self"
			}
		} else {
			key := strings.ToLower(strings.TrimSpace(r.Peer))
			if rp, ok := peerByKey[key]; ok {
				ips = rp.ips
				if len(ips) == 0 {
					errMsg = fmt.Sprintf("no IP address resolved for peer %q", rp.peer.Name)
				}
			} else {
				errMsg = fmt.Sprintf("peer %q is not paired", r.Peer)
			}
		}

		entry := ruleEntry{
			rule:   r,
			ips:    ips,
			errMsg: errMsg,
		}
		if r.IsWildcard() {
			// "*.vantage.tunneler" -> suffix ".vantage.tunneler"
			entry.suffix = strings.TrimPrefix(r.Pattern, "*")
			tbl.wildcardRules = append(tbl.wildcardRules, entry)
		} else {
			tbl.exactRules[r.Pattern] = entry
		}
		tbl.ruleList = append(tbl.ruleList, ResolvedRule{
			ID:      r.ID,
			Pattern: r.Pattern,
			Peer:    r.Peer,
			IP:      r.IP,
			IPs:     formatIPs(ips),
			Error:   errMsg,
		})
	}

	// Sort wildcard rules by specificity (more labels / longer suffix first).
	slices.SortFunc(tbl.wildcardRules, func(a, b ruleEntry) int {
		aLabels := strings.Count(a.suffix, ".")
		bLabels := strings.Count(b.suffix, ".")
		if aLabels != bLabels {
			return bLabels - aLabels
		}
		if len(a.suffix) != len(b.suffix) {
			return len(b.suffix) - len(a.suffix)
		}
		return strings.Compare(a.rule.Pattern, b.rule.Pattern)
	})

	return tbl
}

// Lookup resolves qname against the table using precedence:
//  1. Exact custom rule
//  2. Most-specific wildcard custom rule
//  3. Paired peer zone (<peer>.<domain> and *.<peer>.<domain>)
//  4. Local self zone (<self>.<domain> and *.<self>.<domain>)
func (t *Table) Lookup(qname string) MatchResult {
	if t == nil {
		return MatchResult{}
	}
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if name == "" {
		return MatchResult{}
	}
	domainSuffix := "." + t.domain
	if name != t.domain && !strings.HasSuffix(name, domainSuffix) {
		return MatchResult{InZone: false}
	}

	// 1. Exact custom rule.
	if entry, ok := t.exactRules[name]; ok {
		return MatchResult{
			InZone:  true,
			Found:   true,
			Source:  "rule",
			RuleID:  entry.rule.ID,
			Pattern: entry.rule.Pattern,
			Peer:    entry.rule.TargetDisplay(),
			IPs:     entry.ips,
			Error:   entry.errMsg,
		}
	}

	// 2. Most-specific wildcard custom rule ("*.foo.tunneler" matches "a.foo.tunneler"
	// and "a.b.foo.tunneler", but not "foo.tunneler").
	for _, entry := range t.wildcardRules {
		if len(name) > len(entry.suffix) && strings.HasSuffix(name, entry.suffix) {
			return MatchResult{
				InZone:  true,
				Found:   true,
				Source:  "rule",
				RuleID:  entry.rule.ID,
				Pattern: entry.rule.Pattern,
				Peer:    entry.rule.TargetDisplay(),
				IPs:     entry.ips,
				Error:   entry.errMsg,
			}
		}
	}

	// Bare domain apex itself has no host record.
	if name == t.domain {
		return MatchResult{InZone: true, Found: false}
	}

	// Extract the rightmost label before ".<domain>":
	// "slot2.mac-studio.tunneler" -> prefix "slot2.mac-studio" -> peerLabel "mac-studio".
	// "mac-studio.tunneler"       -> prefix "mac-studio"       -> peerLabel "mac-studio".
	prefix := strings.TrimSuffix(name, domainSuffix)
	peerLabel := prefix
	if idx := strings.LastIndexByte(prefix, '.'); idx >= 0 {
		peerLabel = prefix[idx+1:]
	}

	// 3. Paired peer zone.
	if entry, ok := t.peerZones[peerLabel]; ok {
		return MatchResult{
			InZone:   true,
			Found:    true,
			Source:   "peer",
			Pattern:  entry.zone.Pattern,
			Peer:     entry.zone.Peer,
			IPs:      entry.ips,
			Conflict: entry.zone.Conflict,
			Error:    entry.zone.Error,
		}
	}

	// 4. Local self zone.
	if t.selfZone != nil && t.selfZone.zone.Label == peerLabel {
		return MatchResult{
			InZone:  true,
			Found:   true,
			Source:  "self",
			Pattern: t.selfZone.zone.Pattern,
			Peer:    SelfPeerName,
			IPs:     t.selfZone.ips,
		}
	}

	return MatchResult{InZone: true, Found: false}
}

func peerDNSLabel(p authpeer.TrustedPeer) string {
	for _, candidate := range []string{p.Name, p.Hostname, p.TailscaleNode} {
		if label := NormalizePeerLabel(candidate); label != "" {
			return label
		}
	}
	return NormalizePeerLabel(p.ID)
}

func peerLookupKeys(p authpeer.TrustedPeer) []string {
	var keys []string
	add := func(s string) {
		k := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		if k != "" {
			keys = append(keys, k)
		}
	}
	add(p.Name)
	add(p.ID)
	add(p.Hostname)
	add(p.TailscaleNode)
	if node := strings.TrimSuffix(strings.TrimSpace(p.TailscaleNode), "."); node != "" {
		if short, _, ok := strings.Cut(node, "."); ok {
			add(short)
		}
	}
	if label := peerDNSLabel(p); label != "" {
		add(label)
	}
	return keys
}

func resolvePeerIPs(ctx context.Context, p authpeer.TrustedPeer, tsPeers []authpeer.TailscalePeerInfo, domain string, lookup IPLookupFunc) []netip.Addr {
	var ips []netip.Addr
	reachableHost := hostFromAddress(p.ReachableAddress())

	// 1. If the peer's stored address is already a literal IP, use it and also
	// check Tailscale peer metadata to pick up any companion IPv4/IPv6 address.
	if addr, err := netip.ParseAddr(reachableHost); err == nil {
		addr = addr.Unmap()
		ips = append(ips, addr)
		for _, tp := range tsPeers {
			if slices.Contains(tp.IPs, addr) {
				ips = append(ips, tp.IPs...)
				break
			}
		}
		return dedupeAndSortIPs(ips)
	}

	// 2. Match against Tailscale CLI peer inventory (fast, local, includes v4 + v6).
	candidates := []string{
		p.TailscaleNode,
		reachableHost,
		p.Hostname,
		p.Name,
	}
	if matched := matchTailscalePeerIPs(candidates, tsPeers); len(matched) > 0 {
		return dedupeAndSortIPs(matched)
	}

	// 3. Fallback: resolve the peer's configured host via system DNS (guarded
	// against recursing into our own domain suffix).
	if reachableHost != "" && !isInsideDomain(reachableHost, domain) && lookup != nil {
		lookupCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		if resolved, err := lookup(lookupCtx, reachableHost); err == nil && len(resolved) > 0 {
			return dedupeAndSortIPs(resolved)
		}
	}
	return nil
}

func matchTailscalePeerIPs(candidates []string, tsPeers []authpeer.TailscalePeerInfo) []netip.Addr {
	for _, raw := range candidates {
		c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if c == "" {
			continue
		}
		cShort, _, _ := strings.Cut(c, ".")
		for _, tp := range tsPeers {
			if len(tp.IPs) == 0 {
				continue
			}
			dns := strings.ToLower(strings.TrimSuffix(tp.DNSName, "."))
			short := strings.ToLower(tp.ShortName)
			host := strings.ToLower(tp.HostName)
			if c == dns || c == short || c == host || (cShort != "" && (cShort == short || cShort == host)) {
				return tp.IPs
			}
		}
	}
	return nil
}

func hostFromAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.TrimSuffix(strings.TrimSpace(h), ".")
	}
	return strings.TrimSuffix(addr, ".")
}

func isInsideDomain(host, domain string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == domain || strings.HasSuffix(h, "."+domain)
}

func dedupeAndSortIPs(addrs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]bool, len(addrs))
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	slices.SortFunc(v4, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.SortFunc(v6, func(a, b netip.Addr) int { return a.Compare(b) })
	return append(v4, v6...)
}

func formatIPs(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func defaultSystemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
