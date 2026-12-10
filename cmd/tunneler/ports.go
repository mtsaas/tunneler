package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/portmirror"
)

const (
	daemonSyncWaitTimeout  = 1500 * time.Millisecond
	peerMirrorQueryTimeout = 3 * time.Second
)

func portsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ports",
		Short:   "Mirror localhost ports across paired peers",
		GroupID: groupCore,
		Long: `Mirror localhost TCP ports and port ranges from paired machines over your Tailnet,
and query what local ports on this machine appear as on paired peers.

Run "tunneler serve install" on both machines and pair them once with
"tunneler serve pair" + "tunneler auth login --via". From your daily driver,
you can mirror entire dev port ranges (only active listeners are bound locally)
or pin individual ports immediately:

  * Ranges (e.g. 5000-5999): dynamically watch the peer and mirror ports as
    services start and stop, skipping OS daemons like AirPlay automatically.
  * Single ports (e.g. 9222 or 15432:5432): bound immediately so scripts and
    coding agents can connect without waiting.

From the machine running services, use "tunneler ports resolve [port...]" to
discover what local ports appear as on paired peers (including --offset shifts
and explicit remappings).

Changes take effect automatically in your running "tunneler serve" daemon.`,
		Example: `$ tunneler ports add 5000-5999 --from mac-studio
$ tunneler ports add 5000-5999 --offset 10000 --from mac-studio
$ tunneler ports add 9222 15432:5432 --from mac-studio
$ tunneler ports exclude 5000 --from mac-studio
$ tunneler ports list
$ tunneler ports resolve 5173
$ tunneler ports remove 9222 --from mac-studio`,
	}
	cmd.AddCommand(
		portsAddCmd(),
		portsExcludeCmd(),
		portsRemoveCmd(),
		portsListCmd(),
		portsResolveCmd(),
	)
	return cmd
}

func portsAddCmd() *cobra.Command {
	var fromPeer string
	var offset int
	cmd := &cobra.Command{
		Use:   "add <port|start-end|local:remote>...",
		Short: "Mirror ports or ranges from a paired peer",
		Long: `Add one or more localhost port mirror rules for a paired peer.

Each argument can be:
  * A port range (5000-5999): mirrors any listening port in that range as it starts/stops.
  * A single port (9222): mirrors localhost:9222 immediately.
  * A remapped port or range (15432:5432 or 15000-15999:5000-5999): binds shifted local ports.

Use --offset N (positive or negative) to shift local ports relative to remote ports
(e.g. "5000-5999 --offset 10000" maps remote 5432 to local 15432).

If --from is omitted in an interactive terminal, you will be prompted to pick
from your paired peers.`,
		Example: `$ tunneler ports add 5000-5999 --from mac-studio
$ tunneler ports add 5000-5999 --offset 10000 --from mac-studio
$ tunneler ports add 9222 --from mac-studio
$ tunneler ports add 15432:5432 --from mac-studio`,
		Args: usage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPortsAdd(cmd.Context(), fromPeer, args, offset, false)
		},
	}
	cmd.Flags().StringVar(&fromPeer, "from", "", "paired peer name or ID to mirror ports from")
	cmd.Flags().IntVar(&offset, "offset", 0, "shift local ports by N relative to remote ports (e.g. 10000 maps 5000-5999 to 15000-15999)")
	return cmd
}

func portsExcludeCmd() *cobra.Command {
	var fromPeer string
	cmd := &cobra.Command{
		Use:   "exclude <port|start-end>...",
		Short: "Exclude ports or ranges from mirroring",
		Long: `Exclude specific ports or port ranges from being dynamically mirrored from a peer.

Exclusions override range rules (for example, mirroring 5000-5999 while
excluding 5000). If --from is omitted in an interactive terminal, you will be
prompted to pick from your paired peers.`,
		Example: `$ tunneler ports exclude 5000 --from mac-studio
$ tunneler ports exclude 5000-5010 --from mac-studio`,
		Args: usage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPortsAdd(cmd.Context(), fromPeer, args, 0, true)
		},
	}
	cmd.Flags().StringVar(&fromPeer, "from", "", "paired peer name or ID to exclude ports for")
	return cmd
}

func runPortsAdd(ctx context.Context, fromPeer string, specs []string, offset int, exclude bool) error {
	peerName, peerAddr, err := resolveOrPromptPeer(ctx, fromPeer, nil)
	if err != nil {
		return err
	}

	rules := make([]portmirror.Rule, 0, len(specs))
	for _, raw := range specs {
		sp, ep, lp, err := portmirror.ParsePortSpec(raw)
		if err != nil {
			return usageError{err}
		}
		if exclude && lp != 0 {
			return usageError{fmt.Errorf("exclude rule %q cannot use local:remote remapping", raw)}
		}
		lp, err = portmirror.ApplyOffset(sp, ep, lp, offset)
		if err != nil {
			return usageError{err}
		}
		r := portmirror.Rule{
			Peer:      peerName,
			StartPort: sp,
			EndPort:   ep,
			LocalPort: lp,
			Exclude:   exclude,
		}
		if err := r.Validate(); err != nil {
			return usageError{err}
		}
		rules = append(rules, r)
	}

	cfgPath, err := portsConfigPath()
	if err != nil {
		return err
	}
	cfg, err := portmirror.NewConfigStore(cfgPath).AddRules(ctx, rules...)
	if err != nil {
		return err
	}

	statePath, _ := portsStatePath()
	rt, daemonAlive := waitForDaemonRevision(ctx, statePath, cfg.Revision, daemonSyncWaitTimeout)

	displays := make([]string, 0, len(rules))
	for _, r := range rules {
		displays = append(displays, r.Display())
	}

	action := "Mirroring"
	event := "ports_added"
	if exclude {
		action = "Excluding"
		event = "ports_excluded"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s from %s", action, strings.Join(displays, ", "), printable(peerName))
	if peerAddr != "" {
		fmt.Fprintf(&b, " (%s)", printable(peerAddr))
	}
	if !daemonAlive {
		b.WriteString("\n\nNote: \"tunneler serve\" is not running locally. Start it with \"tunneler serve install\" (or \"tunneler serve\") to activate port mirroring.")
	} else {
		for _, r := range rules {
			if r.Exclude || r.IsRange() {
				continue
			}
			for _, m := range rt.Mirrors {
				if m.LocalPort == r.EffectiveLocalPort() && strings.EqualFold(m.Peer, peerName) {
					if m.Status == "conflict" || m.Status == "error" {
						fmt.Fprintf(&b, "\n  Warning: localhost:%d (%s): %s", m.LocalPort, m.Status, printable(m.Error))
					}
				}
			}
		}
	}

	result(map[string]any{
		"event":          event,
		"peer":           peerName,
		"peer_address":   peerAddr,
		"added":          rules,
		"daemon_running": daemonAlive,
		"revision":       cfg.Revision,
		"mirrors":        rt.Mirrors,
	}, b.String())
	return nil
}

func portsRemoveCmd() *cobra.Command {
	var fromPeer string
	var offset int
	var removeAll bool
	cmd := &cobra.Command{
		Use:     "remove [port|start-end|local:remote]...",
		Aliases: []string{"rm"},
		Short:   "Stop mirroring ports or ranges",
		Long: `Remove port mirror or exclude rules for a paired peer.

Pass one or more port specifications to remove specific rules, or --all to
remove every rule for that peer. Use --offset to match a rule added with
--offset (or pass its LOCAL-LOCAL:REMOTE-REMOTE display form directly). If
--from is omitted in an interactive terminal, you will be prompted to pick
from known peers.`,
		Example: `$ tunneler ports remove 9222 --from mac-studio
$ tunneler ports remove 5000-5999 --from mac-studio
$ tunneler ports remove 5000-5999 --offset 10000 --from mac-studio
$ tunneler ports remove --all --from mac-studio`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if removeAll && len(args) > 0 {
				return usageError{errors.New("cannot specify both port arguments and --all")}
			}
			if removeAll && offset != 0 {
				return usageError{errors.New("cannot combine --offset with --all")}
			}
			if !removeAll && len(args) == 0 {
				return usageError{errors.New("specify one or more ports/ranges to remove, or pass --all")}
			}

			cfgPath, err := portsConfigPath()
			if err != nil {
				return err
			}
			cfgStore := portmirror.NewConfigStore(cfgPath)
			existingCfg, err := cfgStore.Load(cmd.Context())
			if err != nil {
				return err
			}

			// Include peers referenced in ports.json so rules for revoked peers can still be removed.
			var extraPeers []string
			for _, r := range existingCfg.Rules {
				if r.Peer != "" {
					extraPeers = append(extraPeers, r.Peer)
				}
			}

			peerName, _, err := resolveOrPromptPeer(cmd.Context(), fromPeer, extraPeers)
			if err != nil {
				return err
			}

			var targets []portmirror.Rule
			for _, raw := range args {
				sp, ep, lp, err := portmirror.ParsePortSpec(raw)
				if err != nil {
					return usageError{err}
				}
				lp, err = portmirror.ApplyOffset(sp, ep, lp, offset)
				if err != nil {
					return usageError{err}
				}
				targets = append(targets, portmirror.Rule{
					Peer:      peerName,
					StartPort: sp,
					EndPort:   ep,
					LocalPort: lp,
				})
			}

			removed, cfg, err := cfgStore.RemoveRules(cmd.Context(), peerName, targets, removeAll)
			if err != nil {
				return err
			}
			if removed == 0 {
				result(map[string]any{
					"event":   "ports_unchanged",
					"peer":    peerName,
					"removed": 0,
				}, fmt.Sprintf("No matching port rules found for %s.", printable(peerName)))
				return nil
			}

			statePath, _ := portsStatePath()
			_, daemonAlive := waitForDaemonRevision(cmd.Context(), statePath, cfg.Revision, daemonSyncWaitTimeout)

			result(map[string]any{
				"event":          "ports_removed",
				"peer":           peerName,
				"removed":        removed,
				"daemon_running": daemonAlive,
				"revision":       cfg.Revision,
			}, fmt.Sprintf("Removed %d port rule(s) for %s.", removed, printable(peerName)))
			return nil
		},
	}
	cmd.Flags().StringVar(&fromPeer, "from", "", "paired peer name or ID to remove rules for")
	cmd.Flags().IntVar(&offset, "offset", 0, "match a rule added with --offset N")
	cmd.Flags().BoolVar(&removeAll, "all", false, "remove all rules for the selected peer")
	return cmd
}

func portsListCmd() *cobra.Command {
	var fromPeer string
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls", "status"},
		Short:   "Show mirror rules and active mirrored ports",
		Args:    usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfgPath, err := portsConfigPath()
			if err != nil {
				return err
			}
			cfg, err := portmirror.NewConfigStore(cfgPath).Load(cmd.Context())
			if err != nil {
				return err
			}

			filterPeer := strings.TrimSpace(fromPeer)
			if filterPeer != "" {
				if storePath, err := agentStatePath(); err == nil {
					store := authpeer.NewStore(storePath)
					if c, err := loadClient(); err == nil {
						adoptLegacyPeerState(cmd.Context(), store, c)
					}
					if p, err := store.ResolvePeer(cmd.Context(), filterPeer); err == nil && p != nil {
						filterPeer = p.Name
					}
				}
			}

			rules := make([]portmirror.Rule, 0, len(cfg.Rules))
			for _, r := range cfg.Rules {
				if filterPeer != "" && !strings.EqualFold(r.Peer, filterPeer) {
					continue
				}
				rules = append(rules, r)
			}

			var rt portmirror.RuntimeState
			daemonAlive := false
			if statePath, err := portsStatePath(); err == nil {
				if loaded, ok, err := portmirror.ReadRuntimeState(statePath); err == nil && ok && loaded.IsDaemonAlive() {
					rt = loaded
					daemonAlive = true
				}
			}

			peers := make([]portmirror.PeerStatus, 0, len(rt.Peers))
			for _, p := range rt.Peers {
				if filterPeer != "" && !strings.EqualFold(p.Peer, filterPeer) {
					continue
				}
				peers = append(peers, p)
			}
			mirrors := make([]portmirror.ActiveMirror, 0, len(rt.Mirrors))
			for _, m := range rt.Mirrors {
				if filterPeer != "" && !strings.EqualFold(m.Peer, filterPeer) {
					continue
				}
				mirrors = append(mirrors, m)
			}

			if outputJSON {
				result(map[string]any{
					"daemon_running": daemonAlive,
					"daemon_pid":     rt.DaemonPID,
					"rules":          rules,
					"peers":          peers,
					"mirrors":        mirrors,
				}, "")
				return nil
			}

			if len(rules) == 0 && len(mirrors) == 0 {
				if filterPeer != "" {
					fmt.Printf("No port mirror rules configured for %s.\n", printable(filterPeer))
				} else {
					fmt.Println("No port mirror rules configured.")
					fmt.Println(`Add one with: tunneler ports add 5000-5999 --from <peer>`)
				}
				return nil
			}

			if len(rules) > 0 {
				fmt.Println("RULES")
				w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
				fmt.Fprintln(w, "PEER\tTYPE\tPORTS")
				for _, r := range rules {
					kind := "mirror"
					if r.Exclude {
						kind = "exclude"
					} else if r.IsRange() {
						kind = "range"
					}
					fmt.Fprintf(w, "%s\t%s\t%s\n", printable(r.Peer), kind, r.Display())
				}
				w.Flush()
			}

			if !daemonAlive {
				fmt.Println("\nDaemon is not running. Start it with \"tunneler serve install\" (or \"tunneler serve\") to activate port mirroring.")
				return nil
			}

			if len(peers) > 0 {
				var offline []string
				for _, p := range peers {
					if !p.Connected {
						msg := printable(p.Peer)
						if p.Error != "" {
							msg += " (" + printable(p.Error) + ")"
						}
						offline = append(offline, msg)
					}
				}
				if len(offline) > 0 {
					fmt.Printf("\nDisconnected peers: %s\n", strings.Join(offline, ", "))
				}
			}

			fmt.Println("\nACTIVE MIRRORS")
			if len(mirrors) == 0 {
				fmt.Println("No remote ports currently listening in configured rules.")
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(w, "LOCAL\tREMOTE\tPEER\tPROCESS\tSTATUS")
			for _, m := range mirrors {
				status := m.Status
				if m.Error != "" && m.Status != "mirrored" {
					status = fmt.Sprintf("%s (%s)", m.Status, m.Error)
				}
				fmt.Fprintf(w, "localhost:%d\t:%d\t%s\t%s\t%s\n",
					m.LocalPort, m.RemotePort, printable(m.Peer), printable(orDash(m.Process)), printable(status))
			}
			w.Flush()
			return nil
		},
	}
	cmd.Flags().StringVar(&fromPeer, "from", "", "filter by paired peer name or ID")
	return cmd
}

type resolvedPeerStatus struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Hostname       string `json:"hostname,omitempty"`
	Address        string `json:"address,omitempty"`
	Status         string `json:"status"` // "connected", "offline", "revoked", "unsupported", "no-address"
	Connected      bool   `json:"connected"`
	WatchConnected bool   `json:"watch_connected,omitempty"`
	WatchError     string `json:"watch_error,omitempty"`
	RuleCount      int    `json:"rule_count"`
	MirrorCount    int    `json:"mirror_count"`
	Error          string `json:"error,omitempty"`
}

func portsResolveCmd() *cobra.Command {
	var targetPeer string
	cmd := &cobra.Command{
		Use:     "resolve [port...]",
		Aliases: []string{"lookup", "where"},
		Short:   "Show what local ports appear as on paired peers",
		Long: `Query paired peers over Tailscale to find out what local port(s) on this
machine appear as on those peers, including --offset shifts and explicit
local:remote remappings.

Pass one or more local port numbers (or localhost:PORT) to resolve where each
port appears on paired peers, whether actively mirrored right now ("mirrored"),
matched by a dynamic range rule ("configured"), excluded ("excluded"), or in
conflict ("conflict").

Omit port arguments to list all rules and active mirrors paired peers maintain
for this machine.`,
		Annotations: map[string]string{
			helpJSON: `{
  "query_ports": [5173],
  "peers": [{"id", "name", "hostname", "address", "status", "connected", "watch_connected", "rule_count", "mirror_count"}],
  "mappings": [{"local_port", "peer", "peer_id", "peer_hostname", "peer_port", "peer_listen", "status", "active", "process", "rule", "error"}],
  "rules": [{"peer", "peer_id", "type", "local_start", "local_end", "peer_start", "peer_end", "offset", "exclude", "rule"}]
}
mapping.status is one of: mirrored, configured, excluded, conflict, error.
mapping.active is true only when status is "mirrored".`,
		},
		Example: `$ tunneler ports resolve 5173
$ tunneler ports resolve 5173 5432 --output json
$ tunneler ports resolve 5173 --peer macbook-pro
$ tunneler ports resolve`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPortsResolve(cmd.Context(), targetPeer, args)
		},
	}
	cmd.Flags().StringVar(&targetPeer, "peer", "", "paired peer name or ID to query (default: all paired peers)")
	return cmd
}

func runPortsResolve(ctx context.Context, targetPeer string, rawPorts []string) error {
	queryPorts := make([]int, 0, len(rawPorts))
	seenPorts := make(map[int]bool, len(rawPorts))
	for _, raw := range rawPorts {
		p, err := portmirror.ParseLocalPortQuery(raw)
		if err != nil {
			return usageError{err}
		}
		if !seenPorts[p] {
			seenPorts[p] = true
			queryPorts = append(queryPorts, p)
		}
	}

	storePath, err := agentStatePath()
	if err != nil {
		return err
	}
	store := authpeer.NewStore(storePath)
	if c, loadErr := loadClient(); loadErr == nil {
		adoptLegacyPeerState(ctx, store, c)
	}
	allPeers, err := store.ListPeers(ctx)
	if err != nil {
		return err
	}

	var peers []authpeer.TrustedPeer
	if q := strings.TrimSpace(targetPeer); q != "" {
		resolved, err := store.ResolvePeer(ctx, q)
		if err != nil {
			if len(allPeers) > 0 {
				choices := make([]peerChoice, 0, len(allPeers))
				for _, p := range allPeers {
					choices = append(choices, peerChoice{name: p.Name, address: p.ReachableAddress()})
				}
				slices.SortFunc(choices, func(a, b peerChoice) int {
					return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
				})
				return fmt.Errorf("%w (paired peers: %s)", err, formatPeerChoiceNames(choices))
			}
			return fmt.Errorf("%w; pair a machine first with \"tunneler auth login --via\" or \"tunneler serve pair\"", err)
		}
		peers = []authpeer.TrustedPeer{*resolved}
	} else {
		peers = allPeers
	}

	slices.SortFunc(peers, func(a, b authpeer.TrustedPeer) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	if len(peers) == 0 {
		if outputJSON {
			payload := map[string]any{
				"peers":    []resolvedPeerStatus{},
				"mappings": []portmirror.PortMapping{},
				"rules":    []portmirror.RuleMapping{},
			}
			if len(queryPorts) > 0 {
				payload["query_ports"] = queryPorts
			}
			result(payload, "")
			return nil
		}
		fmt.Println(`No paired machines found. Pair one with "tunneler auth login --via" or "tunneler serve pair".`)
		return nil
	}

	localHost, _ := os.Hostname()
	certPEM, keyPEM, _, idErr := store.EnsureIdentityPEM(ctx, localHost)

	type queryOutcome struct {
		status resolvedPeerStatus
		result *portmirror.PeerMirrors
	}
	outcomes := make([]queryOutcome, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		addr := p.ReachableAddress()
		outcomes[i].status = resolvedPeerStatus{
			ID:       p.ID,
			Name:     p.Name,
			Hostname: p.Hostname,
			Address:  addr,
		}
		if addr == "" {
			outcomes[i].status.Status = "no-address"
			outcomes[i].status.Error = "no stored Tailscale address"
			continue
		}
		if idErr != nil {
			outcomes[i].status.Status = "offline"
			outcomes[i].status.Error = idErr.Error()
			continue
		}
		wg.Add(1)
		go func(idx int, tp authpeer.TrustedPeer, peerAddr string) {
			defer wg.Done()
			qCtx, cancel := context.WithTimeout(ctx, peerMirrorQueryTimeout)
			defer cancel()

			pm, err := portmirror.FetchPeerMirrors(qCtx, authpeer.PeerConfig{
				Address:           peerAddr,
				ServerFingerprint: tp.Fingerprint,
				ClientCertPEM:     certPEM,
				ClientKeyPEM:      keyPEM,
			})
			if err != nil {
				var ae *authpeer.AgentError
				if errors.As(err, &ae) && ae.Code == authpeer.CodePeerRevoked {
					outcomes[idx].status.Status = "revoked"
					outcomes[idx].status.Error = ae.Message
				} else {
					outcomes[idx].status.Status = "offline"
					outcomes[idx].status.Error = err.Error()
				}
				return
			}
			if pm.Unsupported {
				outcomes[idx].status.Status = "unsupported"
				outcomes[idx].status.Error = "peer runs an older tunneler version or has --no-ports"
				return
			}
			if pm.Hostname != "" {
				outcomes[idx].status.Hostname = pm.Hostname
			}
			outcomes[idx].status.Status = "connected"
			outcomes[idx].status.Connected = true
			outcomes[idx].status.WatchConnected = pm.Connected
			outcomes[idx].status.WatchError = pm.Error
			outcomes[idx].status.RuleCount = len(pm.Rules)
			outcomes[idx].status.MirrorCount = len(pm.Mirrors)
			outcomes[idx].result = pm
		}(i, p, addr)
	}
	wg.Wait()

	peerStatuses := make([]resolvedPeerStatus, 0, len(outcomes))
	mappings := []portmirror.PortMapping{}
	rules := []portmirror.RuleMapping{}
	connectedCount := 0

	for _, o := range outcomes {
		peerStatuses = append(peerStatuses, o.status)
		if !o.status.Connected || o.result == nil {
			continue
		}
		connectedCount++
		rules = append(rules, portmirror.RuleMappings(o.status.Name, o.status.ID, *o.result)...)
		if len(queryPorts) > 0 {
			for _, p := range queryPorts {
				mappings = append(mappings, portmirror.ResolvePort(o.status.Name, o.status.ID, *o.result, p)...)
			}
		} else {
			mappings = append(mappings, portmirror.ActiveMappings(o.status.Name, o.status.ID, *o.result)...)
		}
	}

	slices.SortFunc(mappings, func(a, b portmirror.PortMapping) int {
		if a.LocalPort != b.LocalPort {
			return a.LocalPort - b.LocalPort
		}
		if c := strings.Compare(strings.ToLower(a.Peer), strings.ToLower(b.Peer)); c != 0 {
			return c
		}
		return a.PeerPort - b.PeerPort
	})
	slices.SortFunc(rules, func(a, b portmirror.RuleMapping) int {
		if c := strings.Compare(strings.ToLower(a.Peer), strings.ToLower(b.Peer)); c != 0 {
			return c
		}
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

	if outputJSON {
		payload := map[string]any{
			"peers":    peerStatuses,
			"mappings": mappings,
			"rules":    rules,
		}
		if len(queryPorts) > 0 {
			payload["query_ports"] = queryPorts
		}
		result(payload, "")
		return nil
	}

	if len(queryPorts) > 0 {
		printResolvedPortMappings(queryPorts, peerStatuses, mappings, connectedCount, strings.TrimSpace(targetPeer) != "")
	} else {
		printAllPeerMirrors(peerStatuses, rules, mappings, connectedCount)
	}
	return nil
}

func printResolvedPortMappings(queryPorts []int, peers []resolvedPeerStatus, mappings []portmirror.PortMapping, connectedCount int, singlePeer bool) {
	if len(mappings) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "LOCAL\tPEER PORT\tPEER\tPROCESS\tSTATUS\tRULE")
		for _, m := range mappings {
			peerPort := "-"
			if m.PeerPort > 0 {
				peerPort = m.PeerListen
			}
			status := m.Status
			if m.Error != "" && m.Status != "mirrored" {
				status = fmt.Sprintf("%s (%s)", m.Status, m.Error)
			}
			fmt.Fprintf(w, ":%d\t%s\t%s\t%s\t%s\t%s\n",
				m.LocalPort, peerPort, printable(m.Peer), printable(orDash(m.Process)),
				printable(status), printable(orDash(m.Rule)))
		}
		w.Flush()

		matched := make(map[int]bool, len(mappings))
		for _, m := range mappings {
			matched[m.LocalPort] = true
		}
		var unmapped []string
		for _, p := range queryPorts {
			if !matched[p] {
				unmapped = append(unmapped, strconv.Itoa(p))
			}
		}
		if len(unmapped) > 0 {
			if len(unmapped) == 1 {
				fmt.Printf("\nPort %s is not mirrored by any connected peer.\n", unmapped[0])
			} else {
				fmt.Printf("\nPorts %s are not mirrored by any connected peer.\n", strings.Join(unmapped, ", "))
			}
		}
	} else if connectedCount == 0 {
		fmt.Println("Could not reach any paired peer to resolve ports.")
	} else if len(queryPorts) == 1 {
		if singlePeer && len(peers) == 1 {
			fmt.Printf("Port %d is not mirrored on %s.\n", queryPorts[0], printable(peers[0].Name))
		} else {
			fmt.Printf("Port %d is not mirrored by any connected peer.\n", queryPorts[0])
		}
	} else {
		portStrs := make([]string, len(queryPorts))
		for i, p := range queryPorts {
			portStrs[i] = strconv.Itoa(p)
		}
		if singlePeer && len(peers) == 1 {
			fmt.Printf("Ports %s are not mirrored on %s.\n", strings.Join(portStrs, ", "), printable(peers[0].Name))
		} else {
			fmt.Printf("Ports %s are not mirrored by any connected peer.\n", strings.Join(portStrs, ", "))
		}
	}

	printPeerResolveFootnotes(peers)
}

func printAllPeerMirrors(peers []resolvedPeerStatus, rules []portmirror.RuleMapping, mappings []portmirror.PortMapping, connectedCount int) {
	if connectedCount == 0 {
		fmt.Println("Could not reach any paired peer.")
		printPeerResolveFootnotes(peers)
		return
	}
	if len(rules) == 0 && len(mappings) == 0 {
		fmt.Println("No paired peers are currently configured to mirror ports from this machine.")
		printPeerResolveFootnotes(peers)
		return
	}
	if len(rules) > 0 {
		fmt.Println("PEER RULES")
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "PEER\tTYPE\tLOCAL PORTS\tPEER PORTS\tOFFSET")
		for _, r := range rules {
			localSpec := formatPortBounds(r.LocalStart, r.LocalEnd)
			peerSpec := "-"
			offsetSpec := "-"
			if !r.Exclude {
				peerSpec = formatPortBounds(r.PeerStart, r.PeerEnd)
				if r.Offset == 0 {
					offsetSpec = "0"
				} else {
					offsetSpec = fmt.Sprintf("%+d", r.Offset)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
				printable(r.Peer), r.Type, localSpec, peerSpec, offsetSpec)
		}
		w.Flush()
	}

	if len(rules) > 0 {
		fmt.Println("\nACTIVE PEER MIRRORS")
	} else {
		fmt.Println("ACTIVE PEER MIRRORS")
	}
	if len(mappings) == 0 {
		fmt.Println("No local ports are currently mirrored by connected peers.")
	} else {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "LOCAL\tPEER PORT\tPEER\tPROCESS\tSTATUS")
		for _, m := range mappings {
			status := m.Status
			if m.Error != "" && m.Status != "mirrored" {
				status = fmt.Sprintf("%s (%s)", m.Status, m.Error)
			}
			fmt.Fprintf(w, ":%d\t%s\t%s\t%s\t%s\n",
				m.LocalPort, m.PeerListen, printable(m.Peer), printable(orDash(m.Process)), printable(status))
		}
		w.Flush()
	}
	printPeerResolveFootnotes(peers)
}

func printPeerResolveFootnotes(peers []resolvedPeerStatus) {
	var unavailable []string
	var disconnectedWatch []resolvedPeerStatus
	for _, p := range peers {
		if !p.Connected {
			msg := fmt.Sprintf("%s (%s", printable(p.Name), printable(p.Status))
			if p.Error != "" {
				msg += ": " + printable(p.Error)
			}
			msg += ")"
			unavailable = append(unavailable, msg)
		} else if p.RuleCount > 0 && !p.WatchConnected {
			disconnectedWatch = append(disconnectedWatch, p)
		}
	}
	if len(unavailable) > 0 {
		fmt.Printf("\nUnavailable peers: %s\n", strings.Join(unavailable, ", "))
	}
	for _, p := range disconnectedWatch {
		if p.WatchError != "" {
			fmt.Printf("\nNote: %s is not currently watching this machine's ports (%s); make sure \"tunneler serve\" is running here.\n",
				printable(p.Name), printable(p.WatchError))
		} else {
			fmt.Printf("\nNote: %s is not currently watching this machine's ports; make sure \"tunneler serve\" is running here.\n",
				printable(p.Name))
		}
	}
}

func formatPortBounds(start, end int) string {
	if end > start {
		return fmt.Sprintf("%d-%d", start, end)
	}
	return strconv.Itoa(start)
}

type peerChoice struct {
	name    string
	address string
}

// resolveOrPromptPeer resolves an explicit --from flag against paired peers in
// agent.json, or prompts interactively when --from is omitted at a terminal.
// In non-interactive or JSON mode, omitting --from returns a clear usageError
// listing the available peers.
func resolveOrPromptPeer(ctx context.Context, fromPeer string, extraPeerNames []string) (name, address string, err error) {
	storePath, err := agentStatePath()
	if err != nil {
		return "", "", err
	}
	store := authpeer.NewStore(storePath)
	if c, loadErr := loadClient(); loadErr == nil {
		adoptLegacyPeerState(ctx, store, c)
	}
	peers, err := store.ListPeers(ctx)
	if err != nil {
		return "", "", err
	}

	// Build unified sorted choice list (paired peers + any extra peer names from ports.json for remove).
	choices := make([]peerChoice, 0, len(peers)+len(extraPeerNames))
	seen := make(map[string]bool)
	for _, p := range peers {
		k := strings.ToLower(strings.TrimSpace(p.Name))
		seen[k] = true
		choices = append(choices, peerChoice{
			name:    p.Name,
			address: p.ReachableAddress(),
		})
	}
	for _, extra := range extraPeerNames {
		trimmed := strings.TrimSpace(extra)
		if trimmed == "" {
			continue
		}
		k := strings.ToLower(trimmed)
		if !seen[k] {
			seen[k] = true
			choices = append(choices, peerChoice{name: trimmed})
		}
	}
	slices.SortFunc(choices, func(a, b peerChoice) int {
		return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
	})

	query := strings.TrimSpace(fromPeer)
	if query != "" {
		if resolved, err := store.ResolvePeer(ctx, query); err == nil && resolved != nil {
			return resolved.Name, resolved.ReachableAddress(), nil
		} else if len(extraPeerNames) > 0 {
			for _, extra := range extraPeerNames {
				if strings.EqualFold(strings.TrimSpace(extra), query) {
					return strings.TrimSpace(extra), "", nil
				}
			}
			return "", "", err
		} else {
			if len(choices) > 0 {
				return "", "", fmt.Errorf("%w (paired peers: %s)", err, formatPeerChoiceNames(choices))
			}
			return "", "", fmt.Errorf("%w; pair a machine first with \"tunneler auth login --via\" or \"tunneler serve pair\"", err)
		}
	}

	if len(choices) == 0 {
		return "", "", errors.New("no paired machines found; pair one first with \"tunneler auth login --via\" or \"tunneler serve pair\"")
	}

	if !interactive() || outputJSON {
		return "", "", usageError{fmt.Errorf("--from <peer> is required (paired peers: %s)", formatPeerChoiceNames(choices))}
	}

	picked, err := promptPeerChoice(choices, os.Stdin, os.Stderr)
	if err != nil {
		return "", "", err
	}
	return picked.name, picked.address, nil
}

func formatPeerChoiceNames(choices []peerChoice) string {
	names := make([]string, 0, len(choices))
	for _, c := range choices {
		names = append(names, c.name)
	}
	return strings.Join(names, ", ")
}

func promptPeerChoice(choices []peerChoice, in io.Reader, out io.Writer) (peerChoice, error) {
	if len(choices) == 0 {
		return peerChoice{}, errors.New("no paired peers available")
	}
	fmt.Fprintln(out, "Select a paired peer:")
	for i, c := range choices {
		if c.address != "" {
			fmt.Fprintf(out, "  %d) %s (%s)\n", i+1, printable(c.name), printable(c.address))
		} else {
			fmt.Fprintf(out, "  %d) %s\n", i+1, printable(c.name))
		}
	}
	if len(choices) == 1 {
		fmt.Fprintf(out, "Peer [1]: ")
	} else {
		fmt.Fprintf(out, "Peer [1-%d]: ", len(choices))
	}

	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return peerChoice{}, err
	}
	answer := strings.TrimSpace(line)
	if answer == "" {
		if len(choices) == 1 {
			return choices[0], nil
		}
		return peerChoice{}, usageError{errors.New("no peer selected; pass --from <peer>")}
	}
	if n, err := strconv.Atoi(answer); err == nil {
		if n >= 1 && n <= len(choices) {
			return choices[n-1], nil
		}
		return peerChoice{}, usageError{fmt.Errorf("selection %d out of range (1-%d)", n, len(choices))}
	}
	for _, c := range choices {
		if strings.EqualFold(c.name, answer) {
			return c, nil
		}
	}
	return peerChoice{}, usageError{fmt.Errorf("unknown peer %q", answer)}
}

// waitForDaemonRevision waits briefly for a running tunneler serve daemon to
// observe a ports.json revision so single-port mirrors are already bound before
// the CLI command returns.
func waitForDaemonRevision(ctx context.Context, statePath, targetRevision string, timeout time.Duration) (portmirror.RuntimeState, bool) {
	if statePath == "" {
		return portmirror.RuntimeState{}, false
	}
	st, ok, err := portmirror.ReadRuntimeState(statePath)
	if err != nil || !ok || !st.IsDaemonAlive() {
		return portmirror.RuntimeState{}, false
	}
	if targetRevision == "" || st.Revision == targetRevision {
		return st, true
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return st, true
		case <-time.After(40 * time.Millisecond):
		}
		latest, ok, err := portmirror.ReadRuntimeState(statePath)
		if err != nil || !ok || !latest.IsDaemonAlive() {
			return st, false
		}
		st = latest
		if st.Revision == targetRevision {
			return st, true
		}
	}
	return st, true
}
