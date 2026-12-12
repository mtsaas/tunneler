package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/httpsroute"
	"github.com/mtsaas/tunneler/internal/localdns"
)

const peerRouteQueryTimeout = 3 * time.Second

func routesConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "routes.json"), nil
}

func routesStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "routes-state.json"), nil
}

func routesTLSDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "tls"), nil
}

func routesPeerSyncTriggerPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "routes-peer-sync"), nil
}

func touchPeerRouteSyncTrigger() {
	path, err := routesPeerSyncTriggerPath()
	if err != nil || path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600)
}

func routeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "route",
		Aliases: []string{"routes"},
		Short:   "Expose local HTTP services over HTTPS",
		GroupID: groupCore,
		Long: `Expose local HTTP or HTTPS dev servers on clean, trusted HTTPS URLs under your
machine's split-DNS zone (https://<name>.<peer>.tunneler) with zero Caddy setup
and zero port collisions.

"tunneler serve" runs a lightweight stdlib HTTPS reverse proxy bound strictly to
your Tailscale IPs with a local X.509 Name-Constrained CA limited to .tunneler.
WebSockets, HTTP/2, SSE streaming, Host/X-Forwarded headers, and self-signed
localhost HTTPS upstreams (such as the Aspire Dashboard) work automatically.

Process-bound routes (--pid):
  Pass --pid <pid> to "tunneler route add" so "tunneler serve" monitors the
  owning process and automatically removes the route when that process exits.
  This is ideal for dev scripts and launchers so stale routes never linger.

Remote peer management (--on):
  Pass --on <peer> to "tunneler route add" or "tunneler route remove" to manage
  HTTPS routes hosted on a paired peer over mutual TLS without SSHing in.

Run "tunneler dns setup" (or "tunneler route setup") once per machine to trust
the .tunneler CA(s) in your OS trust store and enable standard port 443.`,
		Example: `$ tunneler route add slot2 5373
$ tunneler route add dashboard https://127.0.0.1:17200
$ tunneler route add slot2 5373 --pid "$APP_PID"
$ tunneler route add slot2 5373 --on clarks-mac-studio
$ tunneler route list
$ tunneler route remove slot2
$ tunneler route setup`,
	}
	cmd.AddCommand(
		routeAddCmd(),
		routeListCmd(),
		routeRemoveCmd(),
		routeSetupCmd(),
		routeUninstallCmd(),
		routeStatusCmd(),
		routeForwardCmd(),
	)
	return cmd
}

func routeAddCmd() *cobra.Command {
	var pidFlag int
	var onPeer string
	var noPreserveHost bool
	var insecureUpstream bool

	cmd := &cobra.Command{
		Use:   "add <name> <port|url>",
		Short: "Expose a local port or URL over HTTPS",
		Long: `Add or update an HTTPS reverse proxy route mapping a subdomain (or custom
.<domain> hostname) to a local HTTP or HTTPS target.

Target formats:
  * Bare port:  5373                    -> http://127.0.0.1:5373
  * Host:port:  127.0.0.1:5373          -> http://127.0.0.1:5373
  * Full URL:   https://127.0.0.1:17200 -> https://127.0.0.1:17200

Loopback https:// upstreams automatically accept self-signed dev certificates;
pass --insecure-upstream for non-loopback self-signed https:// targets.

Automatic cleanup with --pid:
  Pass --pid <pid> to bind a local route to a running process. "tunneler serve"
  watches that PID and automatically removes the route as soon as the process
  exits (and prunes it on daemon restart if the process is already gone).
  --pid only applies to local routes and cannot be combined with --on.

Managing routes on a paired peer with --on:
  Pass --on <peer> to create or update the route directly on a paired peer over
  mutual TLS. Traffic to the resulting URL routes straight to that peer's local
  target port.`,
		Example: `$ tunneler route add slot2 5373
$ tunneler route add api.slot2 127.0.0.1:8080
$ tunneler route add dashboard https://127.0.0.1:17200
$ tunneler route add slot2 5373 --pid "$APP_PID"
$ tunneler route add slot2 5373 --on clarks-mac-studio`,
		Args: usage(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			rawName := args[0]
			rawTarget := args[1]

			if cmd.Flags().Changed("pid") && pidFlag <= 0 {
				return usageError{fmt.Errorf("--pid must be a positive process ID, not %d", pidFlag)}
			}
			if pidFlag > 0 && strings.TrimSpace(onPeer) != "" {
				return usageError{errors.New("--pid cannot be combined with --on (process IDs are machine-local)")}
			}
			target, err := httpsroute.NormalizeTarget(rawTarget)
			if err != nil {
				return usageError{err}
			}

			var preserveHost *bool
			if noPreserveHost {
				f := false
				preserveHost = &f
			}

			if strings.TrimSpace(onPeer) != "" {
				return runRemoteRouteAdd(ctx, onPeer, rawName, target, preserveHost, insecureUpstream)
			}

			if pidFlag > 0 && !httpsroute.ProcessAlive(pidFlag) {
				return fmt.Errorf("process %d is not running", pidFlag)
			}

			domain := currentDNSDomain(ctx)
			peerLabel := currentSelfPeerLabel(ctx)
			name, err := httpsroute.NormalizeRouteName(rawName, peerLabel, domain)
			if err != nil {
				return usageError{err}
			}

			cfgPath, err := routesConfigPath()
			if err != nil {
				return err
			}
			route := httpsroute.Route{
				Name:             name,
				Target:           target,
				PID:              pidFlag,
				PreserveHost:     preserveHost,
				InsecureUpstream: insecureUpstream,
				CreatedAt:        time.Now().UTC(),
			}
			cfg, replaced, err := httpsroute.NewConfigStore(cfgPath).UpsertRoute(ctx, route)
			if err != nil {
				return err
			}

			statePath, _ := routesStatePath()
			rt, daemonAlive := waitForRoutesDaemonRevision(ctx, statePath, cfg.Revision, daemonSyncWaitTimeout)

			publicPort := rt.PublicPort
			if publicPort == 0 {
				publicPort = httpsroute.DefaultHTTPSPort
			}
			if rt.PeerLabel != "" {
				peerLabel = rt.PeerLabel
			}
			if rt.Domain != "" {
				domain = rt.Domain
			}
			fullURL := route.PublicURL(peerLabel, domain, publicPort)
			fullHost := route.FullHost(peerLabel, domain)

			verb := "Added"
			if replaced {
				verb = "Updated"
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%s HTTPS route:\n  %s  ->  %s", verb, printable(fullURL), printable(target))
			if pidFlag > 0 {
				fmt.Fprintf(&b, "  (auto-removes when pid %d exits)", pidFlag)
			}
			if !daemonAlive {
				b.WriteString("\n\nNote: \"tunneler serve\" is not running locally. Start it with \"tunneler serve install\" (or \"tunneler serve\") to activate HTTPS routing.")
			} else if publicPort != httpsroute.DefaultHTTPSPort {
				fmt.Fprintf(&b, "\n\nNote: listening on port %d. Run \"tunneler route setup\" (or \"tunneler dns setup\") for clean port 443 URLs and OS CA trust.", publicPort)
			}

			result(map[string]any{
				"event":          "route_added",
				"replaced":       replaced,
				"name":           name,
				"host":           fullHost,
				"url":            fullURL,
				"target":         target,
				"pid":            pidFlag,
				"daemon_running": daemonAlive && rt.Running,
				"public_port":    publicPort,
				"revision":       cfg.Revision,
			}, b.String())
			return nil
		},
	}

	cmd.Flags().IntVar(&pidFlag, "pid", 0, "owning process ID; route is automatically removed when this process exits")
	cmd.Flags().StringVar(&onPeer, "on", "", "paired peer name or ID to host this route on")
	cmd.Flags().BoolVar(&noPreserveHost, "no-preserve-host", false, "rewrite Host header to upstream host instead of preserving incoming Host")
	cmd.Flags().BoolVar(&insecureUpstream, "insecure-upstream", false, "skip TLS certificate verification for non-loopback https:// upstreams")
	return cmd
}

func canRewriteRemotePort443(rt httpsroute.RuntimeState, daemonAlive bool, host string) bool {
	if !daemonAlive || !rt.Running || !rt.HasLocal443 || strings.TrimSpace(host) == "" {
		return false
	}
	dnsRT, dnsAlive := readLiveDNSState()
	if !dnsAlive || !dnsRT.Running {
		return false
	}
	dnsDomain := strings.TrimSpace(dnsRT.Domain)
	if dnsDomain == "" {
		dnsDomain = localdns.DefaultDomain
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), "."+strings.ToLower(dnsDomain))
}

func runRemoteRouteAdd(ctx context.Context, onPeer, rawName, target string, preserveHost *bool, insecureUpstream bool) error {
	tp, peerCfg, err := resolvePeerClientConfig(ctx, onPeer)
	if err != nil {
		return err
	}
	resp, err := httpsroute.AddPeerRoute(ctx, peerCfg, httpsroute.AddRouteRequest{
		Name:             rawName,
		Target:           target,
		PreserveHost:     preserveHost,
		InsecureUpstream: insecureUpstream,
	})
	if err != nil {
		return err
	}
	touchPeerRouteSyncTrigger()
	if statePath, sErr := routesStatePath(); sErr == nil {
		if rt, alive := readRoutesDaemonState(statePath); canRewriteRemotePort443(rt, alive, resp.Route.Host) {
			resp.Route.URL = "https://" + resp.Route.Host
		}
	}
	verb := "Added"
	if resp.Replaced {
		verb = "Updated"
	}
	peerDisplay := tp.Name
	if resp.Hostname != "" {
		peerDisplay = resp.Hostname
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s HTTPS route on %s:\n  %s  ->  %s", verb, printable(peerDisplay), printable(resp.Route.URL), printable(resp.Route.Target))
	if resp.Route.Status == "down" {
		b.WriteString("  (upstream currently not listening)")
	}
	result(map[string]any{
		"event":    "route_added",
		"remote":   true,
		"peer":     peerDisplay,
		"replaced": resp.Replaced,
		"route":    resp.Route,
	}, b.String())
	return nil
}

func routeListCmd() *cobra.Command {
	var localOnly bool
	var peerFilter string

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List local and peer HTTPS routes",
		Long: `List active HTTPS routes on this machine and across all connected paired peers.

Use --local to show only routes hosted on this machine, or --peer <name> to
inspect routes hosted by a specific paired peer.`,
		Example: `$ tunneler route list
$ tunneler route list --local
$ tunneler route list --peer clarks-mac-studio
$ tunneler route list -o json`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if localOnly && strings.TrimSpace(peerFilter) != "" {
				return usageError{errors.New("cannot specify both --local and --peer")}
			}

			cfgPath, err := routesConfigPath()
			if err != nil {
				return err
			}
			cfg, err := httpsroute.NewConfigStore(cfgPath).Load(ctx)
			if err != nil {
				return err
			}
			statePath, _ := routesStatePath()
			rt, daemonAlive := readRoutesDaemonState(statePath)

			domain := currentDNSDomain(ctx)
			peerLabel := currentSelfPeerLabel(ctx)
			if rt.Domain != "" {
				domain = rt.Domain
			}
			if rt.PeerLabel != "" {
				peerLabel = rt.PeerLabel
			}
			publicPort := rt.PublicPort
			if publicPort == 0 {
				publicPort = httpsroute.DefaultHTTPSPort
			}

			localRoutes := rt.Routes
			if !daemonAlive {
				localRoutes = make([]httpsroute.ActiveRoute, 0, len(cfg.Routes))
				for _, r := range cfg.Routes {
					localRoutes = append(localRoutes, httpsroute.ActiveRoute{
						Name:             r.Name,
						Host:             r.FullHost(peerLabel, domain),
						URL:              r.PublicURL(peerLabel, domain, publicPort),
						Target:           r.Target,
						PID:              r.PID,
						PreserveHost:     r.ShouldPreserveHost(),
						InsecureUpstream: r.InsecureUpstream,
						Status:           "stopped",
					})
				}
			}
			if localRoutes == nil {
				localRoutes = []httpsroute.ActiveRoute{}
			}

			type remoteGroup struct {
				Peer       string                   `json:"peer"`
				PeerLabel  string                   `json:"peer_label,omitempty"`
				Domain     string                   `json:"domain,omitempty"`
				Connected  bool                     `json:"connected"`
				Running    bool                     `json:"running"`
				PublicPort int                      `json:"public_port,omitempty"`
				Routes     []httpsroute.ActiveRoute `json:"routes"`
				Error      string                   `json:"error,omitempty"`
			}

			remoteGroups := []remoteGroup{}
			if !localOnly {
				peers, idCert, idKey, idErr := loadAllPairedPeerConfigs(ctx)
				if strings.TrimSpace(peerFilter) != "" {
					tp, peerCfg, err := resolvePeerClientConfig(ctx, peerFilter)
					if err != nil {
						return err
					}
					peers = []peerWithConfig{{peer: tp, cfg: peerCfg}}
					idErr = nil
				} else {
					_ = idCert
					_ = idKey
				}

				if len(peers) > 0 {
					remoteGroups = make([]remoteGroup, len(peers))
					var wg sync.WaitGroup
					for i, item := range peers {
						remoteGroups[i] = remoteGroup{
							Peer:   item.peer.Name,
							Routes: []httpsroute.ActiveRoute{},
						}
						if item.cfg.Address == "" {
							remoteGroups[i].Error = "no stored Tailscale address"
							continue
						}
						if idErr != nil {
							remoteGroups[i].Error = idErr.Error()
							continue
						}
						wg.Add(1)
						go func(idx int, p peerWithConfig) {
							defer wg.Done()
							qCtx, cancel := context.WithTimeout(ctx, peerRouteQueryTimeout)
							defer cancel()
							resp, err := httpsroute.ListPeerRoutes(qCtx, p.cfg)
							if err != nil {
								remoteGroups[idx].Error = err.Error()
								return
							}
							remoteGroups[idx].Connected = true
							remoteGroups[idx].Running = resp.Running
							remoteGroups[idx].PeerLabel = resp.PeerLabel
							remoteGroups[idx].Domain = resp.Domain
							remoteGroups[idx].PublicPort = resp.PublicPort
							if resp.Routes != nil {
								routesCopy := append([]httpsroute.ActiveRoute(nil), resp.Routes...)
								for j := range routesCopy {
									if canRewriteRemotePort443(rt, daemonAlive, routesCopy[j].Host) {
										routesCopy[j].URL = "https://" + routesCopy[j].Host
									}
								}
								remoteGroups[idx].Routes = routesCopy
							}
							if resp.Hostname != "" {
								remoteGroups[idx].Peer = resp.Hostname
							}
						}(i, item)
					}
					wg.Wait()
				}
			}

			var b strings.Builder
			showLocal := strings.TrimSpace(peerFilter) == ""
			if showLocal {
				fmt.Fprintf(&b, "LOCAL (%s.%s)\n", printable(peerLabel), printable(domain))
				if len(localRoutes) == 0 {
					b.WriteString("  (no local HTTPS routes; add one with \"tunneler route add <name> <port>\")\n")
				} else {
					writeRouteTable(&b, localRoutes)
				}
			}

			for _, g := range remoteGroups {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				header := g.Peer
				if g.PeerLabel != "" && g.Domain != "" {
					header = fmt.Sprintf("%s.%s", g.PeerLabel, g.Domain)
				}
				fmt.Fprintf(&b, "REMOTE (%s)\n", printable(header))
				if !g.Connected {
					fmt.Fprintf(&b, "  (offline: %s)\n", printable(g.Error))
					continue
				}
				if len(g.Routes) == 0 {
					b.WriteString("  (no routes)\n")
					continue
				}
				writeRouteTable(&b, g.Routes)
			}

			result(map[string]any{
				"local": map[string]any{
					"peer_label":     peerLabel,
					"domain":         domain,
					"daemon_running": daemonAlive && rt.Running,
					"public_port":    publicPort,
					"routes":         localRoutes,
				},
				"remote": remoteGroups,
			}, strings.TrimRight(b.String(), "\n"))
			return nil
		},
	}

	cmd.Flags().BoolVar(&localOnly, "local", false, "show only routes hosted on this machine")
	cmd.Flags().StringVar(&peerFilter, "peer", "", "show routes hosted by a specific paired peer")
	return cmd
}

func writeRouteTable(b *strings.Builder, routes []httpsroute.ActiveRoute) {
	w := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "  URL\tTARGET\tPID\tSTATUS")
	for _, r := range routes {
		pidStr := "-"
		if r.PID > 0 {
			pidStr = fmt.Sprintf("%d", r.PID)
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n",
			printable(r.URL), printable(r.Target), pidStr, printable(r.Status))
	}
	w.Flush()
}

func routeRemoveCmd() *cobra.Command {
	var onPeer string
	var removeAll bool

	cmd := &cobra.Command{
		Use:     "remove [name|url]...",
		Aliases: []string{"rm"},
		Short:   "Remove one or more HTTPS routes",
		Long: `Remove one or more HTTPS routes by subdomain name, full hostname, or URL.

If a route is not found locally and --on is not specified, tunneler checks
connected paired peers and removes it automatically when it uniquely matches a
peer route (or matches a peer's full hostname/URL). Pass --on <peer> to target
a specific peer explicitly, or --all to remove every route on the target machine.`,
		Example: `$ tunneler route remove slot2
$ tunneler route remove https://demo.clarks-mac-studio.tunneler
$ tunneler route remove slot2 dashboard
$ tunneler route remove --all
$ tunneler route remove slot2 --on clarks-mac-studio`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if removeAll && len(args) > 0 {
				return usageError{errors.New("cannot specify both route names and --all")}
			}
			if !removeAll && len(args) == 0 {
				return usageError{errors.New("specify one or more route names to remove, or pass --all")}
			}

			cleanedArgs := make([]string, 0, len(args))
			for _, a := range args {
				if k := httpsroute.NormalizeRouteLookupKey(a); k != "" {
					cleanedArgs = append(cleanedArgs, k)
				}
			}
			if !removeAll && len(cleanedArgs) == 0 {
				return usageError{errors.New("specify one or more route names to remove, or pass --all")}
			}

			if strings.TrimSpace(onPeer) != "" {
				tp, peerCfg, err := resolvePeerClientConfig(ctx, onPeer)
				if err != nil {
					return err
				}
				resp, err := httpsroute.RemovePeerRoutes(ctx, peerCfg, httpsroute.RemoveRouteRequest{
					Names: cleanedArgs,
					All:   removeAll,
				})
				if err != nil {
					return err
				}
				touchPeerRouteSyncTrigger()
				peerDisplay := tp.Name
				if resp.Hostname != "" {
					peerDisplay = resp.Hostname
				}
				if len(resp.Removed) == 0 {
					return fmt.Errorf("no matching HTTPS route found on %s", peerDisplay)
				}
				names := make([]string, 0, len(resp.Removed))
				for _, r := range resp.Removed {
					names = append(names, r.Name)
				}
				result(map[string]any{
					"event":   "route_removed",
					"remote":  true,
					"peer":    peerDisplay,
					"removed": resp.Removed,
				}, fmt.Sprintf("Removed %d HTTPS route(s) on %s: %s", len(resp.Removed), printable(peerDisplay), printable(strings.Join(names, ", "))))
				return nil
			}

			domain := currentDNSDomain(ctx)
			peerLabel := currentSelfPeerLabel(ctx)
			cfgPath, err := routesConfigPath()
			if err != nil {
				return err
			}
			store := httpsroute.NewConfigStore(cfgPath)

			if removeAll {
				cfg, localRemoved, err := store.RemoveRoutes(ctx, nil, true, peerLabel, domain)
				if err != nil {
					return err
				}
				if len(localRemoved) == 0 {
					return errors.New("no local HTTPS routes found (pass --on <peer> to remove routes on a paired peer)")
				}
				statePath, _ := routesStatePath()
				_, _ = waitForRoutesDaemonRevision(ctx, statePath, cfg.Revision, daemonSyncWaitTimeout)
				names := make([]string, 0, len(localRemoved))
				for _, r := range localRemoved {
					names = append(names, r.Name)
				}
				result(map[string]any{
					"event":    "route_removed",
					"removed":  localRemoved,
					"revision": cfg.Revision,
				}, fmt.Sprintf("Removed %d HTTPS route(s): %s", len(localRemoved), printable(strings.Join(names, ", "))))
				return nil
			}

			// Plan all local and remote removals before mutating anything.
			existingCfg, err := store.Load(ctx)
			if err != nil {
				return err
			}
			localKeys := make(map[string]struct{}, len(existingCfg.Routes)*2)
			for _, r := range existingCfg.Routes {
				localKeys[strings.ToLower(r.Name)] = struct{}{}
				if h := r.FullHost(peerLabel, domain); h != "" {
					localKeys[strings.ToLower(h)] = struct{}{}
				}
			}

			var localArgs []string
			var unmatchedLocal []string
			for _, k := range cleanedArgs {
				matchedLocal := false
				if _, ok := localKeys[k]; ok {
					matchedLocal = true
				} else if norm, nErr := httpsroute.NormalizeRouteName(k, peerLabel, domain); nErr == nil {
					if _, ok := localKeys[strings.ToLower(norm)]; ok {
						matchedLocal = true
					}
				}
				if matchedLocal {
					localArgs = append(localArgs, k)
				} else {
					unmatchedLocal = append(unmatchedLocal, k)
				}
			}

			type peerListing struct {
				item peerWithConfig
				resp *httpsroute.PeerRoutesResponse
				err  error
			}
			var listings []peerListing
			toRemoveByPeer := make(map[int][]string)
			var offlinePeers []string
			var stillUnmatched []string

			if len(unmatchedLocal) > 0 {
				peers, _, _, idErr := loadAllPairedPeerConfigs(ctx)
				if idErr != nil {
					for _, p := range peers {
						offlinePeers = append(offlinePeers, p.peer.Name)
					}
				} else if len(peers) > 0 {
					listings = make([]peerListing, len(peers))
					var wg sync.WaitGroup
					for i, item := range peers {
						listings[i].item = item
						if item.cfg.Address == "" {
							listings[i].err = errors.New("no stored Tailscale address")
							continue
						}
						wg.Add(1)
						go func(idx int, p peerWithConfig) {
							defer wg.Done()
							qCtx, cancel := context.WithTimeout(ctx, peerRouteQueryTimeout)
							defer cancel()
							resp, qErr := httpsroute.ListPeerRoutes(qCtx, p.cfg)
							if qErr != nil {
								listings[idx].err = qErr
								return
							}
							listings[idx].resp = resp
						}(i, item)
					}
					wg.Wait()

					for _, l := range listings {
						if l.err != nil {
							offlinePeers = append(offlinePeers, l.item.peer.Name)
						}
					}

					type matchedPeerRoute struct {
						idx       int
						routeName string
						peerLabel string
					}
					for _, key := range unmatchedLocal {
						var hostMatches []matchedPeerRoute
						var nameMatches []matchedPeerRoute
						for i, l := range listings {
							if l.resp == nil {
								continue
							}
							pName := l.item.peer.Name
							if l.resp.PeerLabel != "" {
								pName = l.resp.PeerLabel
							} else if l.resp.Hostname != "" {
								pName = l.resp.Hostname
							}
							for _, ar := range l.resp.Routes {
								if strings.EqualFold(ar.Host, key) {
									hostMatches = append(hostMatches, matchedPeerRoute{idx: i, routeName: ar.Name, peerLabel: pName})
								} else if strings.EqualFold(ar.Name, key) {
									nameMatches = append(nameMatches, matchedPeerRoute{idx: i, routeName: ar.Name, peerLabel: pName})
								}
							}
						}
						matches := hostMatches
						matchedByShortName := false
						if len(matches) == 0 {
							matches = nameMatches
							matchedByShortName = len(nameMatches) > 0
						}
						if len(matches) > 1 {
							peerNames := make([]string, 0, len(matches))
							for _, m := range matches {
								peerNames = append(peerNames, m.peerLabel)
							}
							return fmt.Errorf("route %q exists on multiple paired peers (%s); specify --on <peer> or pass the full URL", key, strings.Join(peerNames, ", "))
						}
						if len(matches) == 1 {
							if matchedByShortName && len(offlinePeers) > 0 {
								return fmt.Errorf("route %q matched %s, but paired peer(s) %s could not be reached to confirm uniqueness; specify --on %s or pass the full URL",
									key, matches[0].peerLabel, strings.Join(offlinePeers, ", "), matches[0].peerLabel)
							}
							m := matches[0]
							if !slices.Contains(toRemoveByPeer[m.idx], m.routeName) {
								toRemoveByPeer[m.idx] = append(toRemoveByPeer[m.idx], m.routeName)
							}
						} else {
							stillUnmatched = append(stillUnmatched, key)
						}
					}
				} else {
					stillUnmatched = append(stillUnmatched, unmatchedLocal...)
				}
			}

			if len(localArgs) == 0 && len(toRemoveByPeer) == 0 {
				if len(offlinePeers) > 0 {
					return fmt.Errorf("no matching HTTPS route found locally or on online peers (unreachable peers: %s)", strings.Join(offlinePeers, ", "))
				}
				return errors.New("no matching HTTPS route found")
			}

			// All targets validated — apply local and remote mutations.
			var cfg httpsroute.Config
			localRemoved := []httpsroute.Route{}
			if len(localArgs) > 0 {
				var removed []httpsroute.Route
				cfg, removed, err = store.RemoveRoutes(ctx, localArgs, false, peerLabel, domain)
				if err != nil {
					return err
				}
				if removed != nil {
					localRemoved = removed
				}
				if len(localRemoved) > 0 {
					statePath, _ := routesStatePath()
					_, _ = waitForRoutesDaemonRevision(ctx, statePath, cfg.Revision, daemonSyncWaitTimeout)
				}
			}

			type remoteRemoval struct {
				Peer    string             `json:"peer"`
				Removed []httpsroute.Route `json:"removed"`
			}
			var remoteRemovals []remoteRemoval
			if len(toRemoveByPeer) > 0 {
				peerIdxs := make([]int, 0, len(toRemoveByPeer))
				for idx := range toRemoveByPeer {
					peerIdxs = append(peerIdxs, idx)
				}
				slices.Sort(peerIdxs)

				for _, idx := range peerIdxs {
					l := listings[idx]
					resp, rErr := httpsroute.RemovePeerRoutes(ctx, l.item.cfg, httpsroute.RemoveRouteRequest{
						Names: toRemoveByPeer[idx],
					})
					if rErr != nil {
						return rErr
					}
					if len(resp.Removed) > 0 {
						pDisplay := l.item.peer.Name
						if resp.Hostname != "" {
							pDisplay = resp.Hostname
						}
						remoteRemovals = append(remoteRemovals, remoteRemoval{
							Peer:    pDisplay,
							Removed: resp.Removed,
						})
					}
				}
				if len(remoteRemovals) > 0 {
					touchPeerRouteSyncTrigger()
				}
			}

			if len(localRemoved) == 0 && len(remoteRemovals) == 0 {
				return errors.New("no matching HTTPS route found")
			}

			// Single remote peer removed (and no local routes): match the --on output shape cleanly.
			if len(localRemoved) == 0 && len(remoteRemovals) == 1 {
				rr := remoteRemovals[0]
				names := make([]string, 0, len(rr.Removed))
				for _, r := range rr.Removed {
					names = append(names, r.Name)
				}
				msg := fmt.Sprintf("Removed %d HTTPS route(s) on %s: %s", len(rr.Removed), printable(rr.Peer), printable(strings.Join(names, ", ")))
				payload := map[string]any{
					"event":   "route_removed",
					"remote":  true,
					"peer":    rr.Peer,
					"removed": rr.Removed,
				}
				if len(stillUnmatched) > 0 {
					payload["unmatched"] = stillUnmatched
					msg += fmt.Sprintf("\nnote: no matching route found for: %s", printable(strings.Join(stillUnmatched, ", ")))
				}
				result(payload, msg)
				return nil
			}

			var lines []string
			if len(localRemoved) > 0 {
				names := make([]string, 0, len(localRemoved))
				for _, r := range localRemoved {
					names = append(names, r.Name)
				}
				lines = append(lines, fmt.Sprintf("Removed %d HTTPS route(s): %s", len(localRemoved), printable(strings.Join(names, ", "))))
			}
			for _, rr := range remoteRemovals {
				names := make([]string, 0, len(rr.Removed))
				for _, r := range rr.Removed {
					names = append(names, r.Name)
				}
				lines = append(lines, fmt.Sprintf("Removed %d HTTPS route(s) on %s: %s", len(rr.Removed), printable(rr.Peer), printable(strings.Join(names, ", "))))
			}
			if len(stillUnmatched) > 0 {
				lines = append(lines, fmt.Sprintf("note: no matching route found for: %s", printable(strings.Join(stillUnmatched, ", "))))
			}
			payload := map[string]any{
				"event":    "route_removed",
				"removed":  localRemoved,
				"revision": cfg.Revision,
			}
			if len(remoteRemovals) > 0 {
				payload["remote_removed"] = remoteRemovals
			}
			if len(stillUnmatched) > 0 {
				payload["unmatched"] = stillUnmatched
			}
			result(payload, strings.Join(lines, "\n"))
			return nil
		},
	}

	cmd.Flags().StringVar(&onPeer, "on", "", "paired peer name or ID to remove routes on")
	cmd.Flags().BoolVar(&removeAll, "all", false, "remove all HTTPS routes on the target machine")
	return cmd
}

func routeSetupCmd() *cobra.Command {
	var printOnly bool
	var noPort443 bool
	var noTrust bool
	var noPeers bool
	var binaryFlag string

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Trust local and peer CAs and enable port 443",
		Long: `Configure OS-level HTTPS trust and port 443 routing for .tunneler routes:

  1. Ensures this machine's X.509 Name-Constrained local CA (.tunneler only).
  2. Fetches and cryptographically verifies connected paired peers' .tunneler
     CAs over mutual TLS (rejecting any CA not constrained to .tunneler).
  3. Writes a combined ca-bundle.pem for Node/Python tools and installs the CAs
     into your OS trust store.
  4. Enables clean port 443 URLs (macOS LaunchDaemon forwarder to 127.0.0.1:15443,
     Linux ip_unprivileged_port_start=443 sysctl, Windows direct Winsock bind).

Use --print to inspect files and commands without modifying system files.`,
		Example: `$ tunneler route setup
$ tunneler route setup --print
$ tunneler route setup --no-port-443
$ tunneler route setup --no-trust`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRouteSetup(cmd.Context(), routeSetupOpts{
				printOnly:  printOnly,
				noPort443:  noPort443,
				noTrust:    noTrust,
				noPeers:    noPeers,
				binaryFlag: binaryFlag,
			})
		},
	}

	cmd.Flags().BoolVar(&printOnly, "print", false, "print trust/port-443 commands without modifying system files")
	cmd.Flags().BoolVar(&noPort443, "no-port-443", false, "trust CA certificates only without installing port 443 hooks")
	cmd.Flags().BoolVar(&noTrust, "no-trust", false, "install port 443 hooks only without modifying the OS CA trust store")
	cmd.Flags().BoolVar(&noPeers, "no-peers", false, "skip fetching paired peer CA certificates")
	cmd.Flags().StringVar(&binaryFlag, "binary", "", "path to tunneler executable for macOS port-443 forwarder")
	return cmd
}

type routeSetupOpts struct {
	printOnly      bool
	noPort443      bool
	noTrust        bool
	noPeers        bool
	binaryFlag     string
	domainOverride string
}

type routeSetupOutcome struct {
	Domain       string                       `json:"domain"`
	LocalCA      *httpsroute.LocalCA          `json:"-"`
	BundlePath   string                       `json:"ca_bundle_path"`
	Certs        []httpsroute.TrustCert       `json:"certs"`
	SyncedPeers  []string                     `json:"synced_peers,omitempty"`
	PeerWarnings []string                     `json:"peer_warnings,omitempty"`
	Plan         httpsroute.SystemHTTPSPlan   `json:"plan"`
	Status       httpsroute.SystemHTTPSStatus `json:"status"`
}

func prepareRouteSetup(ctx context.Context, opts routeSetupOpts) (*routeSetupOutcome, error) {
	tlsDir, err := routesTLSDir()
	if err != nil {
		return nil, err
	}
	domain := strings.TrimSpace(opts.domainOverride)
	if domain == "" {
		domain = currentDNSDomain(ctx)
	}
	peerLabel := currentSelfPeerLabel(ctx)

	ca, err := httpsroute.EnsureLocalCA(tlsDir, peerLabel, domain)
	if err != nil {
		return nil, err
	}

	syncedPeers := []string{}
	peerWarnings := []string{}
	if !opts.noPeers {
		peers, _, _, idErr := loadAllPairedPeerConfigs(ctx)
		if idErr == nil {
			for _, item := range peers {
				if item.cfg.Address == "" {
					continue
				}
				qCtx, cancel := context.WithTimeout(ctx, peerRouteQueryTimeout)
				resp, err := httpsroute.FetchPeerCA(qCtx, item.cfg)
				cancel()
				if err != nil {
					peerWarnings = append(peerWarnings, fmt.Sprintf("%s: %v", item.peer.Name, err))
					continue
				}
				if _, err := httpsroute.SavePeerCA(tlsDir, []byte(resp.CertPEM), domain); err != nil {
					peerWarnings = append(peerWarnings, fmt.Sprintf("%s: rejected CA (%v)", item.peer.Name, err))
					continue
				}
				syncedPeers = append(syncedPeers, item.peer.Name)
			}
		}
	}

	bundlePath, _ := httpsroute.WriteCABundle(tlsDir, ca.RootCertPEM())
	certs := collectTrustCerts(ca, tlsDir)
	if certs == nil {
		certs = []httpsroute.TrustCert{}
	}

	binPath := ""
	if !opts.noPort443 && (runtime.GOOS == "darwin" || strings.TrimSpace(opts.binaryFlag) != "") {
		if resolved, err := resolveServiceBinary(opts.binaryFlag); err == nil {
			binPath = resolved
		} else if opts.binaryFlag != "" {
			return nil, err
		}
	}

	planCerts := certs
	if opts.noTrust {
		planCerts = nil
	}
	plan := httpsroute.PlanSystemHTTPSInstall(planCerts, binPath, httpsroute.DefaultFallbackListenAddr, !opts.noPort443)
	return &routeSetupOutcome{
		Domain:       domain,
		LocalCA:      ca,
		BundlePath:   bundlePath,
		Certs:        certs,
		SyncedPeers:  syncedPeers,
		PeerWarnings: peerWarnings,
		Plan:         plan,
	}, nil
}

func runRouteSetup(ctx context.Context, opts routeSetupOpts) error {
	out, err := prepareRouteSetup(ctx, opts)
	if err != nil {
		return err
	}

	if opts.printOnly {
		var b strings.Builder
		fmt.Fprintf(&b, "OS HTTPS setup plan (%s) for *.%s\n", out.Plan.Platform, printable(out.Domain))
		fmt.Fprintf(&b, "  Local CA:   %s (SHA-256: %s)\n", printable(out.LocalCA.RootCertPath()), out.LocalCA.ShortFingerprint())
		fmt.Fprintf(&b, "  CA bundle:  %s (%d cert(s))\n", printable(out.BundlePath), len(out.Certs))
		if len(out.Plan.Commands) > 0 {
			b.WriteString("\nCommands:\n")
			for _, c := range out.Plan.Commands {
				fmt.Fprintf(&b, "  %s\n", c)
			}
		}
		result(map[string]any{
			"event":         "route_setup_plan",
			"domain":        out.Domain,
			"ca_bundle":     out.BundlePath,
			"certs":         out.Certs,
			"synced_peers":  out.SyncedPeers,
			"peer_warnings": out.PeerWarnings,
			"plan":          out.Plan,
		}, strings.TrimRight(b.String(), "\n"))
		return nil
	}

	if out.Plan.UnsupportedMsg != "" {
		return errors.New(out.Plan.UnsupportedMsg)
	}

	binPath := ""
	if !opts.noPort443 && (runtime.GOOS == "darwin" || strings.TrimSpace(opts.binaryFlag) != "") {
		binPath, err = resolveServiceBinary(opts.binaryFlag)
		if err != nil {
			return err
		}
	}
	certsToTrust := out.Certs
	if opts.noTrust {
		certsToTrust = nil
	}
	st, err := httpsroute.InstallSystemHTTPS(ctx, certsToTrust, binPath, httpsroute.DefaultFallbackListenAddr, out.BundlePath, !opts.noPort443, interactive())
	if err != nil {
		return err
	}
	if opts.noTrust {
		// Re-inspect with full cert list so reported trust count stays accurate.
		inspected := httpsroute.InspectSystemHTTPS(ctx, out.Certs, out.BundlePath)
		st.Certs = inspected.Certs
		st.LocalCATrusted = inspected.LocalCATrusted
	}
	out.Status = st

	var b strings.Builder
	fmt.Fprintf(&b, "Configured local HTTPS routes (%s)\n", st.Platform)
	fmt.Fprintf(&b, "  Domain:      *.%s (X.509 Name-Constrained CA)\n", printable(out.Domain))
	fmt.Fprintf(&b, "  CA trust:    %d/%d certificate(s) trusted\n", countTrustedCerts(st.Certs), len(st.Certs))
	fmt.Fprintf(&b, "  CA bundle:   %s\n", printable(out.BundlePath))
	if st.Port443Ready {
		fmt.Fprintf(&b, "  Port 443:    ready (%s)\n", printable(st.Port443Detail))
	} else if !opts.noPort443 {
		fmt.Fprintf(&b, "  Port 443:    %s\n", printable(st.Port443Detail))
	}
	if len(out.SyncedPeers) > 0 {
		fmt.Fprintf(&b, "  Peer CAs:    synced from %s\n", printable(strings.Join(out.SyncedPeers, ", ")))
	}
	if st.TrustWarning != "" {
		fmt.Fprintf(&b, "  Note:        %s\n", printable(st.TrustWarning))
	}
	for _, w := range out.PeerWarnings {
		fmt.Fprintf(&b, "  Warning:     %s\n", printable(w))
	}

	result(map[string]any{
		"event":         "route_configured",
		"domain":        out.Domain,
		"ca_bundle":     out.BundlePath,
		"synced_peers":  out.SyncedPeers,
		"peer_warnings": out.PeerWarnings,
		"status":        st,
	}, strings.TrimRight(b.String(), "\n"))
	return nil
}

func routeUninstallCmd() *cobra.Command {
	var printOnly bool

	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove OS CA trust and port 443 hooks",
		Long: `Remove tunneler-managed .tunneler CA certificates from your OS trust store and
remove the managed port-443 forwarder (macOS) or sysctl config (Linux).
Never removes certificates or system files not created by tunneler.`,
		Example: `$ tunneler route uninstall
$ tunneler route uninstall --print`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			tlsDir, err := routesTLSDir()
			if err != nil {
				return err
			}
			certs := collectExistingTrustCerts(tlsDir)
			plan := httpsroute.PlanSystemHTTPSUninstall(certs)

			if printOnly {
				var b strings.Builder
				fmt.Fprintf(&b, "OS HTTPS uninstall plan (%s)\n", plan.Platform)
				for _, c := range plan.Commands {
					fmt.Fprintf(&b, "  %s\n", c)
				}
				result(map[string]any{
					"event": "route_uninstall_plan",
					"plan":  plan,
				}, strings.TrimRight(b.String(), "\n"))
				return nil
			}
			if plan.UnsupportedMsg != "" {
				return errors.New(plan.UnsupportedMsg)
			}

			removedCerts, removedPort443, err := httpsroute.UninstallSystemHTTPS(ctx, certs, interactive())
			if err != nil {
				return err
			}
			result(map[string]any{
				"event":            "route_uninstalled",
				"removed_certs":    removedCerts,
				"removed_port_443": removedPort443,
			}, fmt.Sprintf("Removed %d trusted CA certificate(s) (port-443 hook removed: %v)", removedCerts, removedPort443))
			return nil
		},
	}

	cmd.Flags().BoolVar(&printOnly, "print", false, "print uninstall commands without modifying system files")
	return cmd
}

func routeStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show HTTPS proxy, CA trust, and port 443 status",
		Example: `$ tunneler route status
$ tunneler route status -o json`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			tlsDir, err := routesTLSDir()
			if err != nil {
				return err
			}
			cfgPath, err := routesConfigPath()
			if err != nil {
				return err
			}
			cfg, err := httpsroute.NewConfigStore(cfgPath).Load(ctx)
			if err != nil {
				return err
			}
			statePath, _ := routesStatePath()
			rt, daemonAlive := readRoutesDaemonState(statePath)

			certs := collectExistingTrustCerts(tlsDir)
			bundlePath := filepath.Join(tlsDir, "ca-bundle.pem")
			sysSt := httpsroute.InspectSystemHTTPS(ctx, certs, bundlePath)

			domain := currentDNSDomain(ctx)
			if rt.Domain != "" {
				domain = rt.Domain
			}
			peerLabel := currentSelfPeerLabel(ctx)
			if rt.PeerLabel != "" {
				peerLabel = rt.PeerLabel
			}

			var b strings.Builder
			if daemonAlive && rt.Running {
				fmt.Fprintf(&b, "HTTPS proxy:    running (pid %d, public port %d)\n", rt.DaemonPID, rt.PublicPort)
				if len(rt.ListenAddrs) > 0 {
					fmt.Fprintf(&b, "  Listening:    %s\n", printable(strings.Join(rt.ListenAddrs, ", ")))
				}
			} else if daemonAlive && rt.Error != "" {
				fmt.Fprintf(&b, "HTTPS proxy:    error (%s)\n", printable(rt.Error))
			} else {
				b.WriteString("HTTPS proxy:    not running (start with \"tunneler serve install\" or \"tunneler serve\")\n")
			}
			fmt.Fprintf(&b, "  Zone:         https://*.%s.%s\n", printable(peerLabel), printable(domain))
			fmt.Fprintf(&b, "  CA trust:     %d/%d trusted", countTrustedCerts(sysSt.Certs), len(sysSt.Certs))
			if len(sysSt.Certs) == 0 {
				b.WriteString(" (not initialized; run \"tunneler route setup\")")
			} else if countTrustedCerts(sysSt.Certs) < len(sysSt.Certs) {
				b.WriteString(" (run \"tunneler route setup\" to trust)")
			}
			b.WriteByte('\n')
			if _, err := os.Stat(bundlePath); err == nil {
				fmt.Fprintf(&b, "  CA bundle:    %s\n", printable(bundlePath))
			}
			if sysSt.Port443Ready && daemonAlive && rt.Running && rt.ForwarderActive && !rt.HasLocal443 {
				fmt.Fprintf(&b, "  Port 443:     forwarder running, but 127.0.0.1:443 is not reaching tunneler (restart with \"sudo launchctl kickstart -k system/%s\")\n", httpsroute.DarwinForwarderLabel)
			} else if sysSt.Port443Ready {
				fmt.Fprintf(&b, "  Port 443:     ready (%s)\n", printable(sysSt.Port443Detail))
			} else {
				fmt.Fprintf(&b, "  Port 443:     not configured (%s; run \"tunneler route setup\")\n", printable(sysSt.Port443Detail))
			}
			fmt.Fprintf(&b, "  Local routes: %d", len(cfg.Routes))

			listenAddrs := rt.ListenAddrs
			if listenAddrs == nil {
				listenAddrs = []string{}
			}
			result(map[string]any{
				"running":       daemonAlive && rt.Running,
				"daemon_pid":    rt.DaemonPID,
				"listen_addrs":  listenAddrs,
				"public_port":   rt.PublicPort,
				"has_local_443": rt.HasLocal443,
				"peer_label":    peerLabel,
				"domain":        domain,
				"routes_count":  len(cfg.Routes),
				"error":         rt.Error,
				"system":        sysSt,
			}, b.String())
			return nil
		},
	}
}

func routeForwardCmd() *cobra.Command {
	var port int
	var target string

	cmd := &cobra.Command{
		Use:    "forward",
		Short:  "Forward Tailscale port 443 to local proxy",
		Hidden: true,
		Args:   usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return httpsroute.RunForwarder(cmd.Context(), httpsroute.ForwarderOptions{
				Port:   port,
				Target: target,
				Log:    log,
			})
		},
	}
	cmd.Flags().IntVar(&port, "port", httpsroute.DefaultHTTPSPort, "Tailscale TCP port to bind")
	cmd.Flags().StringVar(&target, "target", httpsroute.DefaultFallbackListenAddr, "loopback host:port to forward connections to")
	return cmd
}

func formatServeRoutesSummary(rt httpsroute.RuntimeState, daemonAlive bool, routeCount int) string {
	if !daemonAlive || !rt.Running {
		if daemonAlive && rt.Error != "" {
			return fmt.Sprintf("error (%s)", rt.Error)
		}
		return fmt.Sprintf("not running (%d route(s))", routeCount)
	}
	zone := ""
	if rt.PeerLabel != "" && rt.Domain != "" {
		if rt.PublicPort > 0 && rt.PublicPort != httpsroute.DefaultHTTPSPort {
			zone = fmt.Sprintf("https://*.%s.%s:%d", rt.PeerLabel, rt.Domain, rt.PublicPort)
		} else {
			zone = fmt.Sprintf("https://*.%s.%s", rt.PeerLabel, rt.Domain)
		}
	}
	if zone != "" {
		return fmt.Sprintf("%d active (%s)", routeCount, zone)
	}
	return fmt.Sprintf("%d active (port %d)", routeCount, rt.PublicPort)
}

func collectTrustCerts(ca *httpsroute.LocalCA, tlsDir string) []httpsroute.TrustCert {
	certs := []httpsroute.TrustCert{{
		Fingerprint: ca.Fingerprint(),
		CommonName:  ca.RootCert().Subject.CommonName,
		Path:        ca.RootCertPath(),
		Local:       true,
	}}
	now := time.Now()
	peers, _ := httpsroute.ListPeerCAs(tlsDir)
	for _, p := range peers {
		if strings.EqualFold(p.Fingerprint, ca.Fingerprint()) {
			continue
		}
		if _, err := httpsroute.ValidatePeerCACert(p.CertPEM, ca.Domain(), now); err != nil {
			continue
		}
		certs = append(certs, httpsroute.TrustCert{
			Fingerprint: p.Fingerprint,
			CommonName:  p.CommonName,
			Path:        p.Path,
		})
	}
	return certs
}

func collectExistingTrustCerts(tlsDir string) []httpsroute.TrustCert {
	var certs []httpsroute.TrustCert
	localPath := filepath.Join(tlsDir, "ca-cert.pem")
	if data, err := os.ReadFile(localPath); err == nil {
		if cert, err := httpsroute.ParseCertPEM(data); err == nil {
			certs = append(certs, httpsroute.TrustCert{
				Fingerprint: httpsroute.CertSHA256Hex(cert),
				CommonName:  cert.Subject.CommonName,
				Path:        localPath,
				Local:       true,
			})
		}
	}
	peers, _ := httpsroute.ListPeerCAs(tlsDir)
	for _, p := range peers {
		dup := false
		for _, c := range certs {
			if strings.EqualFold(c.Fingerprint, p.Fingerprint) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		certs = append(certs, httpsroute.TrustCert{
			Fingerprint: p.Fingerprint,
			CommonName:  p.CommonName,
			Path:        p.Path,
		})
	}
	return certs
}

func countTrustedCerts(certs []httpsroute.TrustCert) int {
	n := 0
	for _, c := range certs {
		if c.Trusted {
			n++
		}
	}
	return n
}

func currentDNSDomain(ctx context.Context) string {
	cfgPath, err := dnsConfigPath()
	if err != nil {
		return localdns.DefaultDomain
	}
	cfg, err := localdns.NewConfigStore(cfgPath).Load(ctx)
	if err != nil {
		return localdns.DefaultDomain
	}
	return cfg.EffectiveDomain()
}

func currentSelfPeerLabel(ctx context.Context) string {
	statePath, _ := routesStatePath()
	if rt, alive := readRoutesDaemonState(statePath); alive && rt.PeerLabel != "" {
		return rt.PeerLabel
	}
	if tsSelf := authpeer.TailscaleSelf(); tsSelf != nil {
		if l := localdns.NormalizePeerLabel(tsSelf.DNSName); l != "" {
			return l
		}
		if l := localdns.NormalizePeerLabel(tsSelf.ShortName); l != "" {
			return l
		}
	}
	if h, err := os.Hostname(); err == nil {
		if l := localdns.NormalizePeerLabel(h); l != "" {
			return l
		}
	}
	return "local"
}

func readRoutesDaemonState(statePath string) (httpsroute.RuntimeState, bool) {
	if statePath == "" {
		return httpsroute.RuntimeState{}, false
	}
	rt, err := httpsroute.ReadRuntimeState(statePath)
	if err != nil || rt.DaemonPID <= 0 {
		return httpsroute.RuntimeState{}, false
	}
	if !httpsroute.ProcessAlive(rt.DaemonPID) {
		return rt, false
	}
	return rt, true
}

func waitForRoutesDaemonRevision(ctx context.Context, statePath string, wantRev int64, timeout time.Duration) (httpsroute.RuntimeState, bool) {
	rt, alive := readRoutesDaemonState(statePath)
	if !alive || rt.Revision >= wantRev {
		return rt, alive
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return rt, alive
		case <-time.After(40 * time.Millisecond):
		}
		rt, alive = readRoutesDaemonState(statePath)
		if !alive || rt.Revision >= wantRev {
			return rt, alive
		}
	}
	return rt, alive
}

type peerWithConfig struct {
	peer authpeer.TrustedPeer
	cfg  authpeer.PeerConfig
}

func loadAllPairedPeerConfigs(ctx context.Context) ([]peerWithConfig, string, string, error) {
	storePath, err := agentStatePath()
	if err != nil {
		return nil, "", "", err
	}
	store := authpeer.NewStore(storePath)
	if c, loadErr := loadClient(); loadErr == nil {
		adoptLegacyPeerState(ctx, store, c)
	}
	peers, err := store.ListPeers(ctx)
	if err != nil {
		return nil, "", "", err
	}
	if len(peers) == 0 {
		return nil, "", "", nil
	}
	localHost, _ := os.Hostname()
	certPEM, keyPEM, _, idErr := store.EnsureIdentityPEM(ctx, localHost)
	out := make([]peerWithConfig, 0, len(peers))
	for _, p := range peers {
		out = append(out, peerWithConfig{
			peer: p,
			cfg: authpeer.PeerConfig{
				Address:           p.ReachableAddress(),
				ServerFingerprint: p.Fingerprint,
				ClientCertPEM:     certPEM,
				ClientKeyPEM:      keyPEM,
			},
		})
	}
	slices.SortFunc(out, func(a, b peerWithConfig) int {
		return strings.Compare(strings.ToLower(a.peer.Name), strings.ToLower(b.peer.Name))
	})
	return out, certPEM, keyPEM, idErr
}

func resolvePeerClientConfig(ctx context.Context, query string) (authpeer.TrustedPeer, authpeer.PeerConfig, error) {
	storePath, err := agentStatePath()
	if err != nil {
		return authpeer.TrustedPeer{}, authpeer.PeerConfig{}, err
	}
	store := authpeer.NewStore(storePath)
	if c, loadErr := loadClient(); loadErr == nil {
		adoptLegacyPeerState(ctx, store, c)
	}
	q := strings.TrimSpace(query)
	var tp *authpeer.TrustedPeer
	if resolved, rErr := store.ResolvePeer(ctx, q); rErr == nil && resolved != nil {
		tp = resolved
	} else {
		// Also match normalized DNS peer label (e.g. "clarks-mac-studio" -> "Clarks-Mac-Studio.local").
		peers, lErr := store.ListPeers(ctx)
		if lErr != nil {
			return authpeer.TrustedPeer{}, authpeer.PeerConfig{}, lErr
		}
		normQ := localdns.NormalizePeerLabel(q)
		var matches []authpeer.TrustedPeer
		for _, p := range peers {
			if normQ != "" && (localdns.NormalizePeerLabel(p.Name) == normQ || localdns.NormalizePeerLabel(p.Hostname) == normQ) {
				matches = append(matches, p)
			}
		}
		if len(matches) == 1 {
			m := matches[0]
			tp = &m
		} else {
			return authpeer.TrustedPeer{}, authpeer.PeerConfig{}, rErr
		}
	}

	addr := tp.ReachableAddress()
	if addr == "" {
		return authpeer.TrustedPeer{}, authpeer.PeerConfig{}, fmt.Errorf("paired peer %q has no stored Tailscale address", tp.Name)
	}
	localHost, _ := os.Hostname()
	certPEM, keyPEM, _, err := store.EnsureIdentityPEM(ctx, localHost)
	if err != nil {
		return authpeer.TrustedPeer{}, authpeer.PeerConfig{}, err
	}
	return *tp, authpeer.PeerConfig{
		Address:           addr,
		ServerFingerprint: tp.Fingerprint,
		ClientCertPEM:     certPEM,
		ClientKeyPEM:      keyPEM,
	}, nil
}
