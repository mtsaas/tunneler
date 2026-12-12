package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/httpsroute"
	"github.com/mtsaas/tunneler/internal/localdns"
)

func dnsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "dns",
		Short:   "Resolve paired peer hostnames and wildcards locally",
		GroupID: groupCore,
		Long: `Resolve paired peers by hostname (including wildcards) directly to their
Tailscale IPs with zero local port binding.

"tunneler serve" runs an unprivileged local split-DNS responder on loopback
(127.0.0.1:15353 on macOS/Linux, 127.53.0.1:53 on Windows) that automatically
resolves <peer>.tunneler and *.<peer>.tunneler for every paired peer (plus this
machine's own Tailscale name).

Run "tunneler dns setup" once to hook your OS split-DNS resolver strictly for
the .tunneler suffix while leaving all other system and Tailscale DNS untouched.
Optional custom aliases and wildcards can be added with "tunneler dns add".`,
		Example: `$ tunneler dns setup
$ tunneler dns list
$ tunneler dns add '*.vantage.tunneler' --to mac-studio
$ tunneler dns resolve slot2.mac-studio.tunneler
$ tunneler dns status
$ tunneler dns uninstall`,
	}
	cmd.AddCommand(
		dnsSetupCmd(),
		dnsUninstallCmd(),
		dnsStatusCmd(),
		dnsListCmd(),
		dnsAddCmd(),
		dnsRemoveCmd(),
		dnsResolveCmd(),
	)
	return cmd
}

func dnsSetupCmd() *cobra.Command {
	var domainFlag string
	var portFlag int
	var listenFlag string
	var printOnly bool
	var noHTTPS bool

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Configure OS split-DNS and HTTPS trust locally",
		Long: `Configure your operating system's split-DNS resolver and HTTPS trust (one-time)
so queries for *.tunneler (or a custom --domain) route to tunneler's local DNS
responder and https://<name>.<peer>.tunneler URLs work without browser warnings
or port numbers.

Split-DNS:
  * macOS:   writes /etc/resolver/<domain> pointing to 127.0.0.1:<port>
  * Linux:   configures loopback-scoped systemd-resolved (~<domain>)
  * Windows: adds a managed NRPT rule for .<domain> -> 127.53.0.1:53

HTTPS routes (skipped with --no-https):
  * Trusts this machine's and connected peers' .<domain>-constrained CAs
  * Enables standard port 443 (macOS LaunchDaemon forwarder, Linux sysctl,
    Windows direct Winsock bind)

Use --print to inspect the config and manual commands without modifying system
files or invoking sudo.`,
		Example: `$ tunneler dns setup
$ tunneler dns setup --no-https
$ tunneler dns setup --domain dev.internal
$ tunneler dns setup --port 15354
$ tunneler dns setup --print`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			portChanged := cmd.Flags().Changed("port")
			if portChanged && strings.TrimSpace(listenFlag) != "" {
				return usageError{errors.New("cannot specify both --port and --listen")}
			}

			cfgPath, err := dnsConfigPath()
			if err != nil {
				return err
			}
			cfgStore := localdns.NewConfigStore(cfgPath)
			existing, err := cfgStore.Load(ctx)
			if err != nil {
				return err
			}

			prevDomain := existing.EffectiveDomain()
			targetDomain := prevDomain
			if strings.TrimSpace(domainFlag) != "" {
				targetDomain, err = localdns.NormalizeDomain(domainFlag)
				if err != nil {
					return usageError{err}
				}
			}

			targetListen := existing.EffectiveListen()
			if strings.TrimSpace(listenFlag) != "" {
				targetListen = strings.TrimSpace(listenFlag)
				if err := localdns.ValidateListenAddr(targetListen, false); err != nil {
					return usageError{err}
				}
			} else if portChanged {
				if portFlag < 1 || portFlag > 65535 {
					return usageError{fmt.Errorf("--port must be between 1 and 65535, not %d", portFlag)}
				}
				host := "127.0.0.1"
				if h, _, splitErr := net.SplitHostPort(targetListen); splitErr == nil && h != "" {
					host = h
				}
				targetListen = net.JoinHostPort(host, strconv.Itoa(portFlag))
			}

			plan := localdns.PlanSystemInstall(targetDomain, targetListen)
			if printOnly {
				var httpsPlan *routeSetupOutcome
				if !noHTTPS {
					if prep, prepErr := prepareRouteSetup(ctx, routeSetupOpts{
						printOnly:      true,
						noPeers:        true,
						domainOverride: targetDomain,
					}); prepErr == nil {
						httpsPlan = prep
					}
				}
				return reportDNSPlan("dns_setup_plan", targetDomain, targetListen, plan, httpsPlan)
			}
			if plan.UnsupportedMsg != "" {
				return errors.New(plan.UnsupportedMsg)
			}

			// Persist settings in dns.json if anything changed or if dns.json has no settings yet.
			cfg := existing
			if existing.Domain != targetDomain || existing.Listen != targetListen {
				cfg, err = cfgStore.UpdateSettings(ctx, targetDomain, targetListen)
				if err != nil {
					return err
				}
			}

			statePath, _ := dnsStatePath()
			rt, daemonAlive := waitForDNSDaemonRevision(ctx, statePath, cfg.Revision, daemonSyncWaitTimeout)

			currentSys := localdns.InspectSystemResolver(ctx, targetDomain, targetListen)
			if !(currentSys.Configured && currentSys.Managed) && interactive() && plan.RequiresAdmin {
				fmt.Fprintf(os.Stderr, "Configuring %s split-DNS for *.%s -> %s\n", plan.Platform, printable(targetDomain), printable(targetListen))
				if plan.Path != "" {
					fmt.Fprintf(os.Stderr, "Will write %s (requires administrator privileges):\n", printable(plan.Path))
				}
				if plan.ConfigContent != "" {
					fmt.Fprintln(os.Stderr)
					for line := range strings.Lines(strings.TrimRight(plan.ConfigContent, "\n")) {
						fmt.Fprintf(os.Stderr, "  %s\n", strings.TrimRight(line, "\r\n"))
					}
					fmt.Fprintln(os.Stderr)
				}
			}

			sysStatus, err := localdns.InstallSystemResolver(ctx, targetDomain, targetListen, interactive())
			if err != nil {
				return err
			}

			var httpsOut *routeSetupOutcome
			var httpsWarning string
			if !noHTTPS {
				if prep, prepErr := prepareRouteSetup(ctx, routeSetupOpts{domainOverride: targetDomain}); prepErr != nil {
					httpsWarning = prepErr.Error()
				} else if prep.Plan.UnsupportedMsg != "" {
					httpsWarning = prep.Plan.UnsupportedMsg
				} else {
					binPath := ""
					setupPort443 := true
					var binErr error
					if runtime.GOOS == "darwin" {
						binPath, binErr = resolveServiceBinary("")
						setupPort443 = binErr == nil
					}
					if st, hErr := httpsroute.InstallSystemHTTPS(ctx, prep.Certs, binPath, httpsroute.DefaultFallbackListenAddr, prep.BundlePath, setupPort443, interactive()); hErr != nil {
						httpsWarning = hErr.Error()
					} else {
						prep.Status = st
						httpsOut = prep
						if !setupPort443 && binErr != nil {
							httpsWarning = fmt.Sprintf("CA trusted, but skipped port-443 forwarder (%v); run \"tunneler route setup\" with an installed binary", binErr)
						}
					}
				}
			}

			// Refresh peer zones for output and optional live verification.
			zones, _ := loadDNSView(ctx, cfg, rt, daemonAlive)
			if zones == nil {
				zones = []localdns.PeerZone{}
			}
			var verifiedHost string
			verifiedIPs := []string{}
			var verifyErr string
			if daemonAlive && rt.Running {
				if sampleHost := pickVerificationHost(zones, targetDomain); sampleHost != "" {
					verifiedHost = sampleHost
					verifyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
					res, qErr := localdns.QueryServer(verifyCtx, targetListen, sampleHost)
					cancel()
					if qErr != nil {
						verifyErr = qErr.Error()
					} else if len(res.IPs) > 0 {
						for _, ip := range res.IPs {
							verifiedIPs = append(verifiedIPs, ip.String())
						}
					}
				}
			}

			var b strings.Builder
			fmt.Fprintf(&b, "Configured local split-DNS (%s)\n", sysStatus.Platform)
			fmt.Fprintf(&b, "  Domain:       *.%s\n", printable(targetDomain))
			if daemonAlive && rt.Running {
				fmt.Fprintf(&b, "  Responder:    %s (tunneler serve pid %d)\n", printable(rt.Listen), rt.DaemonPID)
			} else if daemonAlive && rt.Error != "" {
				fmt.Fprintf(&b, "  Responder:    error on %s (%s)\n", printable(targetListen), printable(rt.Error))
			} else {
				fmt.Fprintf(&b, "  Responder:    %s (tunneler serve not running)\n", printable(targetListen))
			}
			if sysStatus.Path != "" {
				fmt.Fprintf(&b, "  OS resolver:  %s (active)\n", printable(sysStatus.Path))
			} else {
				fmt.Fprintf(&b, "  OS resolver:  %s\n", printable(sysStatus.Detail))
			}
			if verifiedHost != "" && len(verifiedIPs) > 0 {
				fmt.Fprintf(&b, "  Verified:     %s -> %s\n", printable(verifiedHost), strings.Join(verifiedIPs, ", "))
			} else if verifiedHost != "" && verifyErr != "" {
				fmt.Fprintf(&b, "  Verified:     failed (%s)\n", printable(verifyErr))
			}
			if httpsOut != nil {
				fmt.Fprintf(&b, "  HTTPS CA:     %d/%d trusted (bundle: %s)\n",
					countTrustedCerts(httpsOut.Status.Certs), len(httpsOut.Status.Certs), printable(httpsOut.BundlePath))
				if httpsOut.Status.Port443Ready {
					fmt.Fprintf(&b, "  HTTPS :443:   ready (%s)\n", printable(httpsOut.Status.Port443Detail))
				}
				if httpsOut.Status.TrustWarning != "" {
					fmt.Fprintf(&b, "  HTTPS note:   %s\n", printable(httpsOut.Status.TrustWarning))
				}
			}
			if httpsWarning != "" {
				fmt.Fprintf(&b, "  HTTPS note:   %s\n", printable(httpsWarning))
			}

			if prevDomain != targetDomain {
				prevSys := localdns.InspectSystemResolver(ctx, prevDomain, targetListen)
				if prevSys.Managed {
					fmt.Fprintf(&b, "\nNote: previous domain .%s is still configured (%s). Remove it with \"tunneler dns uninstall --domain %s\".\n",
						printable(prevDomain), printable(prevSys.Path), printable(prevDomain))
				}
			}

			if len(zones) > 0 {
				fmt.Fprintf(&b, "\nPaired peers are now resolvable as <peer>.%s and *.<peer>.%s:\n", printable(targetDomain), printable(targetDomain))
				w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
				for _, z := range zones {
					if z.Conflict || len(z.IPs) == 0 {
						continue
					}
					fmt.Fprintf(w, "  %s\t->\t%s\n", printable(z.Pattern), strings.Join(z.IPs, ", "))
				}
				w.Flush()
			}
			if !daemonAlive {
				b.WriteString("\nStart the local responder with \"tunneler serve install\" (or \"tunneler serve\").")
			}

			payload := map[string]any{
				"event":          "dns_configured",
				"domain":         targetDomain,
				"listen":         targetListen,
				"daemon_running": daemonAlive && rt.Running,
				"daemon_pid":     rt.DaemonPID,
				"system":         sysStatus,
				"verified_host":  verifiedHost,
				"verified_ips":   verifiedIPs,
				"peer_zones":     zones,
			}
			if httpsOut != nil {
				payload["https"] = httpsOut.Status
			}
			if httpsWarning != "" {
				payload["https_warning"] = httpsWarning
			}
			result(payload, strings.TrimRight(b.String(), "\n"))
			return nil
		},
	}

	cmd.Flags().StringVar(&domainFlag, "domain", "", fmt.Sprintf("split-DNS domain suffix to configure (default: %q)", localdns.DefaultDomain))
	cmd.Flags().IntVar(&portFlag, "port", 0, fmt.Sprintf("loopback UDP/TCP port for the local DNS responder (default: %d on macOS/Linux)", localdns.DefaultUnixPort))
	cmd.Flags().StringVar(&listenFlag, "listen", "", fmt.Sprintf("loopback host:port for the local DNS responder (default: %s)", localdns.DefaultListenAddr()))
	cmd.Flags().BoolVar(&printOnly, "print", false, "print the OS resolver config and manual commands without modifying system files")
	cmd.Flags().BoolVar(&noHTTPS, "no-https", false, "configure split-DNS only without HTTPS CA trust or port 443 hooks")
	return cmd
}

func dnsUninstallCmd() *cobra.Command {
	var domainFlag string
	var printOnly bool

	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove OS split-DNS configuration",
		Long: `Remove the tunneler-managed OS split-DNS configuration installed by
"tunneler dns setup". Refuses to delete resolver files or rules not created by
tunneler. Custom rules in dns.json are preserved.`,
		Example: `$ tunneler dns uninstall
$ tunneler dns uninstall --domain dev.internal
$ tunneler dns uninstall --print`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			cfgPath, err := dnsConfigPath()
			if err != nil {
				return err
			}
			cfg, err := localdns.NewConfigStore(cfgPath).Load(ctx)
			if err != nil {
				return err
			}
			domain := cfg.EffectiveDomain()
			if strings.TrimSpace(domainFlag) != "" {
				domain, err = localdns.NormalizeDomain(domainFlag)
				if err != nil {
					return usageError{err}
				}
			}

			plan := localdns.PlanSystemUninstall(domain)
			if printOnly {
				return reportDNSPlan("dns_uninstall_plan", domain, cfg.EffectiveListen(), plan, nil)
			}

			removed, err := localdns.UninstallSystemResolver(ctx, domain, interactive())
			if err != nil {
				return err
			}
			if !removed {
				result(map[string]any{
					"event":   "dns_not_installed",
					"domain":  domain,
					"removed": false,
				}, fmt.Sprintf("No tunneler OS split-DNS configuration found for .%s.", printable(domain)))
				return nil
			}
			msg := fmt.Sprintf("Removed OS split-DNS configuration for .%s", printable(domain))
			if plan.Path != "" {
				msg = fmt.Sprintf("Removed %s.", printable(plan.Path))
			}
			msg += fmt.Sprintf("\nLocal DNS responder in \"tunneler serve\" remains available on %s (custom rules preserved in dns.json).", printable(cfg.EffectiveListen()))
			result(map[string]any{
				"event":   "dns_uninstalled",
				"domain":  domain,
				"path":    plan.Path,
				"removed": true,
			}, msg)
			return nil
		},
	}

	cmd.Flags().StringVar(&domainFlag, "domain", "", "split-DNS domain suffix to remove (default: configured domain)")
	cmd.Flags().BoolVar(&printOnly, "print", false, "print manual removal commands without modifying system files")
	return cmd
}

func dnsStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show local DNS responder and OS split-DNS status",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			cfgPath, err := dnsConfigPath()
			if err != nil {
				return err
			}
			cfg, err := localdns.NewConfigStore(cfgPath).Load(ctx)
			if err != nil {
				return err
			}
			rt, daemonAlive := readLiveDNSState()

			domain := cfg.EffectiveDomain()
			listen := cfg.EffectiveListen()
			if daemonAlive {
				if rt.Domain != "" {
					domain = rt.Domain
				}
				if rt.Listen != "" {
					listen = rt.Listen
				}
			}
			sysStatus := localdns.InspectSystemResolver(ctx, domain, listen)
			zones, rules := loadDNSView(ctx, cfg, rt, daemonAlive)

			pairedCount, selfCount, conflictCount := 0, 0, 0
			for _, z := range zones {
				if z.Self {
					selfCount++
				} else {
					pairedCount++
				}
				if z.Conflict {
					conflictCount++
				}
			}

			var b strings.Builder
			switch {
			case daemonAlive && rt.Running:
				fmt.Fprintf(&b, "Local DNS:      running on %s (pid %d)\n", printable(listen), rt.DaemonPID)
			case daemonAlive && rt.Error != "":
				fmt.Fprintf(&b, "Local DNS:      error on %s (%s)\n", printable(listen), printable(rt.Error))
			default:
				fmt.Fprintf(&b, "Local DNS:      not running (start with \"tunneler serve install\" or \"tunneler serve\")\n")
			}
			fmt.Fprintf(&b, "  Domain:       *.%s\n", printable(domain))
			if sysStatus.Configured {
				if sysStatus.Path != "" {
					fmt.Fprintf(&b, "  OS resolver:  configured (%s)\n", printable(sysStatus.Path))
				} else {
					fmt.Fprintf(&b, "  OS resolver:  configured (%s)\n", printable(sysStatus.Detail))
				}
			} else {
				fmt.Fprintf(&b, "  OS resolver:  not configured (run \"tunneler dns setup\")\n")
				if sysStatus.Detail != "" {
					fmt.Fprintf(&b, "                %s\n", printable(sysStatus.Detail))
				}
			}
			zoneSummary := fmt.Sprintf("%d", len(zones))
			if pairedCount > 0 || selfCount > 0 {
				parts := []string{}
				if pairedCount == 1 {
					parts = append(parts, "1 paired peer")
				} else if pairedCount > 1 {
					parts = append(parts, fmt.Sprintf("%d paired peers", pairedCount))
				}
				if selfCount > 0 {
					parts = append(parts, "self")
				}
				zoneSummary = fmt.Sprintf("%d (%s)", len(zones), strings.Join(parts, ", "))
			}
			fmt.Fprintf(&b, "  Peer zones:   %s\n", zoneSummary)
			fmt.Fprintf(&b, "  Custom rules: %d", len(rules))
			if conflictCount > 0 {
				fmt.Fprintf(&b, "\n  Warning:      %d peer DNS label collision(s) detected (see \"tunneler dns list\")", conflictCount)
			}

			if zones == nil {
				zones = []localdns.PeerZone{}
			}
			if rules == nil {
				rules = []localdns.ResolvedRule{}
			}
			result(map[string]any{
				"daemon_running": daemonAlive && rt.Running,
				"daemon_pid":     rt.DaemonPID,
				"domain":         domain,
				"listen":         listen,
				"error":          rt.Error,
				"system":         sysStatus,
				"peer_zones":     zones,
				"rules":          rules,
			}, b.String())
			return nil
		},
	}
}

func dnsListCmd() *cobra.Command {
	var toPeer string

	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List peer wildcard zones and custom DNS rules",
		Args:    usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			cfgPath, err := dnsConfigPath()
			if err != nil {
				return err
			}
			cfg, err := localdns.NewConfigStore(cfgPath).Load(ctx)
			if err != nil {
				return err
			}
			rt, daemonAlive := readLiveDNSState()
			domain := cfg.EffectiveDomain()
			if daemonAlive && rt.Domain != "" {
				domain = rt.Domain
			}
			zones, rules := loadDNSView(ctx, cfg, rt, daemonAlive)

			filterPeer := strings.TrimSpace(toPeer)
			if filterPeer != "" && !strings.EqualFold(filterPeer, localdns.SelfPeerName) {
				if storePath, err := agentStatePath(); err == nil {
					store := authpeer.NewStore(storePath)
					if c, err := loadClient(); err == nil {
						adoptLegacyPeerState(ctx, store, c)
					}
					if p, err := store.ResolvePeer(ctx, filterPeer); err == nil && p != nil {
						filterPeer = p.Name
					}
				}
			}

			if filterPeer != "" {
				filteredZones := make([]localdns.PeerZone, 0, len(zones))
				for _, z := range zones {
					if strings.EqualFold(z.Peer, filterPeer) || (z.Self && strings.EqualFold(filterPeer, localdns.SelfPeerName)) {
						filteredZones = append(filteredZones, z)
					}
				}
				zones = filteredZones

				filteredRules := make([]localdns.ResolvedRule, 0, len(rules))
				for _, r := range rules {
					if strings.EqualFold(r.Peer, filterPeer) {
						filteredRules = append(filteredRules, r)
					}
				}
				rules = filteredRules
			}

			if outputJSON {
				if zones == nil {
					zones = []localdns.PeerZone{}
				}
				if rules == nil {
					rules = []localdns.ResolvedRule{}
				}
				result(map[string]any{
					"daemon_running": daemonAlive && rt.Running,
					"daemon_pid":     rt.DaemonPID,
					"domain":         domain,
					"listen":         cfg.EffectiveListen(),
					"peer_zones":     zones,
					"rules":          rules,
				}, "")
				return nil
			}

			if len(zones) == 0 && len(rules) == 0 {
				if filterPeer != "" {
					fmt.Printf("No DNS zones or custom rules found for %s.\n", printable(filterPeer))
				} else {
					fmt.Println("No peer DNS zones or custom rules configured.")
					fmt.Println(`Pair a machine with "tunneler auth login --via" or add a rule with "tunneler dns add <pattern> --to <peer>".`)
				}
				return nil
			}

			if len(zones) > 0 {
				fmt.Println("PEER ZONES (automatic)")
				w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
				fmt.Fprintln(w, "PATTERN\tPEER\tTARGET IP")
				for _, z := range zones {
					target := strings.Join(z.IPs, ", ")
					if z.Conflict {
						target = "conflict (" + z.Error + ")"
					} else if target == "" {
						target = orDash(z.Error)
					}
					fmt.Fprintf(w, "%s\t%s\t%s\n", printable(z.Pattern), printable(z.Peer), printable(target))
				}
				w.Flush()
			}

			if len(rules) > 0 {
				if len(zones) > 0 {
					fmt.Println()
				}
				fmt.Println("CUSTOM RULES")
				w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
				fmt.Fprintln(w, "ID\tPATTERN\tTARGET\tTARGET IP")
				for _, r := range rules {
					targetName := r.Peer
					if targetName == "" {
						targetName = "ip"
					}
					targetIP := strings.Join(r.IPs, ", ")
					if targetIP == "" {
						targetIP = orDash(r.Error)
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
						printable(r.ID), printable(r.Pattern), printable(targetName), printable(targetIP))
				}
				w.Flush()
			}

			sysStatus := localdns.InspectSystemResolver(ctx, domain, cfg.EffectiveListen())
			if !daemonAlive {
				fmt.Println("\nNote: \"tunneler serve\" is not running locally. Start it with \"tunneler serve install\" (or \"tunneler serve\").")
			} else if !sysStatus.Configured {
				fmt.Println("\nNote: OS split-DNS is not configured yet. Run \"tunneler dns setup\" to enable system-wide resolution.")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&toPeer, "to", "", "filter by paired peer name or ID (or \"self\")")
	return cmd
}

func dnsAddCmd() *cobra.Command {
	var toPeer string
	var explicitIP string

	cmd := &cobra.Command{
		Use:   "add <pattern>...",
		Short: "Map a hostname or wildcard to a peer",
		Long: `Add one or more custom DNS rules under your configured domain suffix
(default: .tunneler).

Each pattern can be:
  * An exact hostname:  vantage.tunneler (or shorthand: vantage)
  * A wildcard pattern: *.vantage.tunneler (or shorthand: *.vantage)

Exact rules take precedence over wildcard rules, which take precedence over
automatic <peer>.tunneler peer zones. Wildcard rules match subdomains only
(for example "*.vantage.tunneler" matches "slot2.vantage.tunneler").

Target a paired peer with --to <peer> (or "--to self" for this machine), or
specify a literal address with --ip <addr>. If neither flag is given and only
one peer is paired, it is selected automatically.

Changes take effect automatically in your running "tunneler serve" daemon.`,
		Example: `$ tunneler dns add '*.vantage.tunneler' --to mac-studio
$ tunneler dns add studio.tunneler '*.studio.tunneler' --to mac-studio
$ tunneler dns add '*.localdev.tunneler' --to self
$ tunneler dns add custom.tunneler --ip 100.84.12.9`,
		Args: usage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if strings.TrimSpace(toPeer) != "" && strings.TrimSpace(explicitIP) != "" {
				return usageError{errors.New("cannot specify both --to and --ip")}
			}

			cfgPath, err := dnsConfigPath()
			if err != nil {
				return err
			}
			cfgStore := localdns.NewConfigStore(cfgPath)
			existing, err := cfgStore.Load(ctx)
			if err != nil {
				return err
			}
			domain := existing.EffectiveDomain()

			var targetPeer, targetAddr, targetIP string
			if strings.TrimSpace(explicitIP) != "" {
				parsed, parseErr := netip.ParseAddr(strings.TrimSpace(explicitIP))
				if parseErr != nil {
					return usageError{fmt.Errorf("invalid --ip %q: must be an IPv4 or IPv6 address", explicitIP)}
				}
				targetIP = parsed.Unmap().String()
			} else if strings.EqualFold(strings.TrimSpace(toPeer), localdns.SelfPeerName) {
				targetPeer = localdns.SelfPeerName
			} else {
				targetPeer, targetAddr, err = resolveOrPromptDNSPeer(ctx, toPeer, nil)
				if err != nil {
					return err
				}
			}

			rules := make([]localdns.Rule, 0, len(args))
			for _, raw := range args {
				pattern, err := localdns.NormalizePattern(raw, domain)
				if err != nil {
					return usageError{err}
				}
				r := localdns.Rule{
					Pattern: pattern,
					Peer:    targetPeer,
					IP:      targetIP,
				}
				if err := r.Validate(domain); err != nil {
					return usageError{err}
				}
				r.ID = r.ShortID()
				rules = append(rules, r)
			}

			cfg, err := cfgStore.AddRules(ctx, rules...)
			if err != nil {
				return err
			}

			statePath, _ := dnsStatePath()
			rt, daemonAlive := waitForDNSDaemonRevision(ctx, statePath, cfg.Revision, daemonSyncWaitTimeout)

			displays := make([]string, 0, len(rules))
			for _, r := range rules {
				displays = append(displays, fmt.Sprintf("%s (%s)", r.Pattern, r.ShortID()))
			}

			var b strings.Builder
			if targetIP != "" {
				fmt.Fprintf(&b, "Mapped %s -> %s", strings.Join(displays, ", "), targetIP)
			} else {
				fmt.Fprintf(&b, "Mapped %s -> %s", strings.Join(displays, ", "), printable(targetPeer))
				if targetAddr != "" {
					fmt.Fprintf(&b, " (%s)", printable(targetAddr))
				}
			}

			sysStatus := localdns.InspectSystemResolver(ctx, domain, cfg.EffectiveListen())
			if !daemonAlive {
				b.WriteString("\n\nNote: \"tunneler serve\" is not running locally. Start it with \"tunneler serve install\" (or \"tunneler serve\") to activate local DNS.")
			} else if !sysStatus.Configured {
				b.WriteString("\n\nNote: OS split-DNS is not configured yet. Run \"tunneler dns setup\" to enable system-wide resolution.")
			}

			result(map[string]any{
				"event":          "dns_rules_added",
				"domain":         domain,
				"peer":           targetPeer,
				"ip":             targetIP,
				"added":          rules,
				"daemon_running": daemonAlive && rt.Running,
				"revision":       cfg.Revision,
			}, b.String())
			return nil
		},
	}

	cmd.Flags().StringVar(&toPeer, "to", "", "paired peer name or ID to resolve to (or \"self\")")
	cmd.Flags().StringVar(&explicitIP, "ip", "", "explicit IPv4 or IPv6 address to resolve to")
	return cmd
}

func dnsRemoveCmd() *cobra.Command {
	var toPeer string
	var removeAll bool

	cmd := &cobra.Command{
		Use:     "remove [id|pattern]...",
		Aliases: []string{"rm"},
		Short:   "Remove custom DNS rules",
		Long: `Remove custom DNS rules previously added with "tunneler dns add".

Pass one or more rule IDs (shown in "tunneler dns list") or hostname/wildcard
patterns, or pass --all to remove every custom rule (optionally scoped with
--to <peer>). Automatic <peer>.tunneler peer zones are not affected.`,
		Example: `$ tunneler dns remove dns_3a91c0
$ tunneler dns remove '*.vantage.tunneler'
$ tunneler dns remove --all --to mac-studio`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDNSRemove(cmd.Context(), toPeer, args, removeAll)
		},
	}

	cmd.Flags().StringVar(&toPeer, "to", "", "filter rules by paired peer name or ID (or \"self\")")
	cmd.Flags().BoolVar(&removeAll, "all", false, "remove all custom DNS rules (for --to peer, or all rules if omitted)")
	return cmd
}

func runDNSRemove(ctx context.Context, toPeer string, args []string, removeAll bool) error {
	if removeAll && len(args) > 0 {
		return usageError{errors.New("cannot specify both rule arguments and --all")}
	}
	if !removeAll && len(args) == 0 && (!interactive() || outputJSON) {
		return usageError{errors.New("specify one or more rule IDs or patterns to remove, or pass --all")}
	}

	cfgPath, err := dnsConfigPath()
	if err != nil {
		return err
	}
	cfgStore := localdns.NewConfigStore(cfgPath)
	existingCfg, err := cfgStore.Load(ctx)
	if err != nil {
		return err
	}
	domain := existingCfg.EffectiveDomain()

	targets := make([]localdns.RemoveTarget, 0, len(args))
	for _, raw := range args {
		t, err := localdns.ParseRemoveTarget(raw, domain)
		if err != nil {
			return usageError{err}
		}
		targets = append(targets, t)
	}

	var peerFilter string
	scopeRules := existingCfg.Rules
	if strings.TrimSpace(toPeer) != "" {
		if strings.EqualFold(strings.TrimSpace(toPeer), localdns.SelfPeerName) {
			peerFilter = localdns.SelfPeerName
		} else {
			extraPeers := uniqueDNSRulePeers(existingCfg.Rules)
			peerFilter, _, err = resolveOrPromptDNSPeer(ctx, toPeer, extraPeers)
			if err != nil {
				return err
			}
		}
		scopeRules = dnsRulesForPeer(existingCfg.Rules, peerFilter)
		if len(scopeRules) == 0 {
			result(map[string]any{
				"event":   "dns_rules_unchanged",
				"peer":    peerFilter,
				"removed": 0,
			}, fmt.Sprintf("No custom DNS rules configured for %s.", printable(peerFilter)))
			return nil
		}
	} else if len(scopeRules) == 0 {
		result(map[string]any{
			"event":   "dns_rules_unchanged",
			"removed": 0,
		}, "No custom DNS rules configured.")
		return nil
	}

	if removeAll {
		var removed []localdns.Rule
		var cfg localdns.Config
		if peerFilter != "" {
			removed, cfg, err = cfgStore.DeletePeerRules(ctx, peerFilter)
		} else {
			removed, cfg, err = cfgStore.DeleteRules(ctx, scopeRules)
		}
		if err != nil {
			return err
		}
		return reportRemovedDNSRules(ctx, peerFilter, removed, nil, cfg.Revision)
	}

	if len(targets) == 0 {
		title := "Select DNS rule(s) to remove:"
		if peerFilter != "" {
			title = fmt.Sprintf("Select DNS rule(s) to remove for %s:", printable(peerFilter))
		}
		picked, err := promptDNSRuleSelection(ctx, title, scopeRules, os.Stdin, os.Stderr)
		if err != nil {
			return err
		}
		if len(picked) == 0 {
			result(map[string]any{
				"event":   "dns_rules_unchanged",
				"removed": 0,
			}, "No DNS rules removed.")
			return nil
		}
		removed, cfg, err := cfgStore.DeleteRules(ctx, picked)
		if err != nil {
			return err
		}
		return reportRemovedDNSRules(ctx, peerFilter, removed, nil, cfg.Revision)
	}

	var picked []localdns.Rule
	var unmatched []string
	seen := make(map[string]bool)
	for _, target := range targets {
		matches, ambiguous := localdns.MatchRemoveTarget(scopeRules, target)
		if len(matches) == 0 {
			unmatched = append(unmatched, target.Raw)
			continue
		}
		if ambiguous {
			ids := make([]string, 0, len(matches))
			for _, m := range matches {
				ids = append(ids, fmt.Sprintf("%s (%s)", m.ShortID(), m.Pattern))
			}
			return usageError{fmt.Errorf("multiple DNS rules match %q: %s; specify the full rule ID", target.Raw, strings.Join(ids, ", "))}
		}
		for _, r := range matches {
			if !seen[r.Key()] {
				seen[r.Key()] = true
				picked = append(picked, r)
			}
		}
	}

	if len(picked) == 0 {
		var b strings.Builder
		b.WriteString("No matching DNS rules found.")
		if len(scopeRules) > 0 {
			b.WriteString("\nConfigured rules:")
			w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			for _, r := range scopeRules {
				fmt.Fprintf(w, "\n  %s\t%s\t->\t%s", r.ShortID(), r.Pattern, printable(r.TargetDisplay()))
			}
			w.Flush()
		}
		result(map[string]any{
			"event":   "dns_rules_unchanged",
			"removed": 0,
		}, b.String())
		return nil
	}

	removed, cfg, err := cfgStore.DeleteRules(ctx, picked)
	if err != nil {
		return err
	}
	return reportRemovedDNSRules(ctx, peerFilter, removed, unmatched, cfg.Revision)
}

func reportRemovedDNSRules(ctx context.Context, peerFilter string, removed []localdns.Rule, unmatched []string, revision string) error {
	if len(removed) == 0 {
		result(map[string]any{
			"event":   "dns_rules_unchanged",
			"removed": 0,
		}, "No DNS rules removed.")
		return nil
	}

	statePath, _ := dnsStatePath()
	rt, daemonAlive := waitForDNSDaemonRevision(ctx, statePath, revision, daemonSyncWaitTimeout)

	noun := "DNS rule"
	if len(removed) != 1 {
		noun = "DNS rules"
	}
	labels := make([]string, 0, len(removed))
	for _, r := range removed {
		labels = append(labels, fmt.Sprintf("%s (%s)", r.ShortID(), r.Pattern))
	}

	var b strings.Builder
	if peerFilter != "" {
		fmt.Fprintf(&b, "Removed %d %s for %s: %s", len(removed), noun, printable(peerFilter), strings.Join(labels, ", "))
	} else {
		fmt.Fprintf(&b, "Removed %d %s: %s", len(removed), noun, strings.Join(labels, ", "))
	}
	if len(unmatched) > 0 {
		fmt.Fprintf(&b, "\nNote: no matching rule found for: %s", strings.Join(unmatched, ", "))
	}

	payload := map[string]any{
		"event":          "dns_rules_removed",
		"removed":        len(removed),
		"removed_rules":  removed,
		"daemon_running": daemonAlive && rt.Running,
		"revision":       revision,
	}
	if peerFilter != "" {
		payload["peer"] = peerFilter
	}
	result(payload, b.String())
	return nil
}

func dnsResolveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "resolve <hostname>",
		Short: "Test resolution through tunneler and the OS resolver",
		Long: `Test how a hostname resolves through both tunneler's local DNS responder and
your operating system's resolver (such as macOS /etc/resolver/<domain>).

Useful for verifying wildcard peer zones and custom aliases, especially on
macOS where tools like "dig" bypass /etc/resolver/* while browsers and curl
use it.`,
		Example: `$ tunneler dns resolve slot2.mac-studio.tunneler
$ tunneler dns resolve mac-studio.tunneler`,
		Args: usage(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			hostname := strings.TrimSuffix(strings.TrimSpace(args[0]), ".")
			if hostname == "" {
				return usageError{errors.New("hostname is required")}
			}

			cfgPath, err := dnsConfigPath()
			if err != nil {
				return err
			}
			cfg, err := localdns.NewConfigStore(cfgPath).Load(ctx)
			if err != nil {
				return err
			}
			rt, daemonAlive := readLiveDNSState()
			domain := cfg.EffectiveDomain()
			listen := cfg.EffectiveListen()
			if daemonAlive {
				if rt.Domain != "" {
					domain = rt.Domain
				}
				if rt.Listen != "" {
					listen = rt.Listen
				}
			}

			tbl := buildCurrentDNSTable(ctx, cfg)
			match := tbl.Lookup(hostname)
			sysStatus := localdns.InspectSystemResolver(ctx, domain, listen)

			// 1. Direct query to local DNS responder.
			respIPs := []string{}
			var respRCode string
			var respLatencyMs float64
			var respErr string
			qCtx, qCancel := context.WithTimeout(ctx, 2*time.Second)
			qRes, qErr := localdns.QueryServer(qCtx, listen, hostname)
			qCancel()
			if qErr != nil {
				respErr = qErr.Error()
			} else {
				respRCode = qRes.RCode.String()
				respLatencyMs = float64(qRes.Latency.Microseconds()) / 1000.0
				for _, ip := range qRes.IPs {
					respIPs = append(respIPs, ip.String())
				}
			}

			// 2. System OS resolver lookup.
			osIPs := []string{}
			var osErr string
			osCtx, osCancel := context.WithTimeout(ctx, 3*time.Second)
			lookedUp, lErr := net.DefaultResolver.LookupNetIP(osCtx, "ip", hostname)
			osCancel()
			if lErr != nil {
				osErr = lErr.Error()
			} else {
				for _, ip := range lookedUp {
					osIPs = append(osIPs, ip.Unmap().String())
				}
			}

			matchDesc := "none"
			switch {
			case !match.InZone:
				matchDesc = fmt.Sprintf("outside .%s (REFUSED)", domain)
			case match.Conflict:
				matchDesc = fmt.Sprintf("conflict on %s (%s)", match.Pattern, match.Error)
			case match.Found && match.Source == "rule":
				matchDesc = fmt.Sprintf("custom rule %s (%s -> %s)", match.Pattern, match.RuleID, match.Peer)
			case match.Found && match.Source == "self":
				matchDesc = fmt.Sprintf("self zone %s", match.Pattern)
			case match.Found && match.Source == "peer":
				matchDesc = fmt.Sprintf("peer zone %s (peer: %s)", match.Pattern, match.Peer)
			default:
				matchDesc = fmt.Sprintf("no matching peer or rule under .%s (NXDOMAIN)", domain)
			}

			var b strings.Builder
			fmt.Fprintf(&b, "Hostname:     %s\n", printable(hostname))
			fmt.Fprintf(&b, "Match:        %s\n", printable(matchDesc))
			if respErr != "" {
				fmt.Fprintf(&b, "Responder:    unreachable at %s (%s)\n", printable(listen), printable(respErr))
			} else if len(respIPs) > 0 {
				fmt.Fprintf(&b, "Responder:    %s  (%s, %.1fms)\n", strings.Join(respIPs, ", "), printable(listen), respLatencyMs)
			} else {
				fmt.Fprintf(&b, "Responder:    no addresses (%s, %s, %.1fms)\n", respRCode, printable(listen), respLatencyMs)
			}
			if osErr != "" {
				fmt.Fprintf(&b, "OS resolver:  failed (%s)", printable(osErr))
			} else {
				fmt.Fprintf(&b, "OS resolver:  %s  (ok)", strings.Join(osIPs, ", "))
			}

			if !daemonAlive && respErr != "" {
				b.WriteString("\n\nHint: \"tunneler serve\" is not running locally. Start it with \"tunneler serve install\" (or \"tunneler serve\").")
			} else if len(respIPs) > 0 && osErr != "" && !sysStatus.Configured {
				b.WriteString("\n\nHint: OS split-DNS is not configured yet. Run \"tunneler dns setup\".")
			}

			result(map[string]any{
				"hostname":       hostname,
				"domain":         domain,
				"listen":         listen,
				"in_zone":        match.InZone,
				"matched":        match.Found,
				"match_source":   match.Source,
				"match_pattern":  match.Pattern,
				"match_peer":     match.Peer,
				"match_rule_id":  match.RuleID,
				"match_error":    match.Error,
				"responder_ips":  respIPs,
				"responder_code": respRCode,
				"responder_ms":   respLatencyMs,
				"responder_err":  respErr,
				"os_ips":         osIPs,
				"os_err":         osErr,
				"os_configured":  sysStatus.Configured,
			}, b.String())
			return nil
		},
	}
}

func reportDNSPlan(event, domain, listen string, plan localdns.SystemAction, httpsPlan *routeSetupOutcome) error {
	var b strings.Builder
	if plan.UnsupportedMsg != "" {
		b.WriteString(plan.UnsupportedMsg)
	} else {
		fmt.Fprintf(&b, "OS split-DNS plan (%s) for *.%s -> %s\n", plan.Platform, printable(domain), printable(listen))
		if plan.Path != "" {
			fmt.Fprintf(&b, "  Target: %s\n", printable(plan.Path))
		}
		if plan.ConfigContent != "" {
			b.WriteString("\nFile contents:\n")
			for line := range strings.Lines(strings.TrimRight(plan.ConfigContent, "\n")) {
				fmt.Fprintf(&b, "  %s\n", strings.TrimRight(line, "\r\n"))
			}
		}
		if len(plan.Commands) > 0 {
			b.WriteString("\nCommands:\n")
			for _, c := range plan.Commands {
				fmt.Fprintf(&b, "  %s\n", c)
			}
		}
	}
	payload := map[string]any{
		"event":  event,
		"domain": domain,
		"listen": listen,
		"plan":   plan,
	}
	if httpsPlan != nil {
		fmt.Fprintf(&b, "\nOS HTTPS setup plan (%s) for *.%s\n", httpsPlan.Plan.Platform, printable(httpsPlan.Domain))
		if httpsPlan.LocalCA != nil {
			fmt.Fprintf(&b, "  Local CA:  %s (SHA-256: %s)\n", printable(httpsPlan.LocalCA.RootCertPath()), httpsPlan.LocalCA.ShortFingerprint())
		}
		if len(httpsPlan.Plan.Commands) > 0 {
			b.WriteString("\nHTTPS Commands:\n")
			for _, c := range httpsPlan.Plan.Commands {
				fmt.Fprintf(&b, "  %s\n", c)
			}
		}
		payload["https"] = map[string]any{
			"domain":    httpsPlan.Domain,
			"ca_bundle": httpsPlan.BundlePath,
			"certs":     httpsPlan.Certs,
			"plan":      httpsPlan.Plan,
		}
	}
	result(payload, strings.TrimRight(b.String(), "\n"))
	return nil
}

func readLiveDNSState() (localdns.RuntimeState, bool) {
	statePath, err := dnsStatePath()
	if err != nil {
		return localdns.RuntimeState{}, false
	}
	st, ok, err := localdns.ReadRuntimeState(statePath)
	if err != nil || !ok || !st.IsDaemonAlive() {
		return localdns.RuntimeState{}, false
	}
	return st, true
}

func loadDNSView(ctx context.Context, cfg localdns.Config, rt localdns.RuntimeState, daemonAlive bool) ([]localdns.PeerZone, []localdns.ResolvedRule) {
	if daemonAlive && rt.Revision == cfg.Revision && (len(rt.PeerZones) > 0 || len(rt.Rules) > 0) {
		return rt.PeerZones, rt.Rules
	}
	tbl := buildCurrentDNSTable(ctx, cfg)
	return tbl.PeerZones(), tbl.ResolvedRules()
}

func buildCurrentDNSTable(ctx context.Context, cfg localdns.Config) *localdns.Table {
	var peers []authpeer.TrustedPeer
	if storePath, err := agentStatePath(); err == nil {
		store := authpeer.NewStore(storePath)
		if c, err := loadClient(); err == nil {
			adoptLegacyPeerState(ctx, store, c)
		}
		if loaded, err := store.ListPeers(ctx); err == nil {
			peers = loaded
		}
	}
	tsStatus := authpeer.GetTailscaleNetworkStatus(ctx)
	var fallbackSelf []netip.Addr
	if tsStatus == nil || tsStatus.Self == nil || len(tsStatus.Self.IPs) == 0 {
		if ips, err := authpeer.FindTailscaleIPs(); err == nil {
			fallbackSelf = ips
		}
	}
	localHostname, _ := os.Hostname()
	return localdns.BuildTable(ctx, localdns.BuildInput{
		Domain:       cfg.EffectiveDomain(),
		Peers:        peers,
		Rules:        cfg.Rules,
		SelfHostname: localHostname,
		Tailscale:    tsStatus,
		FallbackSelf: fallbackSelf,
	})
}

func pickVerificationHost(zones []localdns.PeerZone, domain string) string {
	for _, z := range zones {
		if !z.Self && !z.Conflict && len(z.IPs) > 0 && z.Label != "" {
			return z.Label + "." + domain
		}
	}
	for _, z := range zones {
		if !z.Conflict && len(z.IPs) > 0 && z.Label != "" {
			return z.Label + "." + domain
		}
	}
	return ""
}

func waitForDNSDaemonRevision(ctx context.Context, statePath, targetRevision string, timeout time.Duration) (localdns.RuntimeState, bool) {
	if statePath == "" {
		return localdns.RuntimeState{}, false
	}
	st, ok, err := localdns.ReadRuntimeState(statePath)
	if err != nil || !ok || !st.IsDaemonAlive() {
		return localdns.RuntimeState{}, false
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
		latest, ok, err := localdns.ReadRuntimeState(statePath)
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

func resolveOrPromptDNSPeer(ctx context.Context, toPeer string, extraPeerNames []string) (name, address string, err error) {
	name, address, err = resolveOrPromptPeer(ctx, toPeer, extraPeerNames)
	if err != nil {
		// Adjust flag hint from --from (used by ports) to --to (used by dns).
		var ue usageError
		if errors.As(err, &ue) {
			return "", "", usageError{errors.New(strings.ReplaceAll(ue.Error(), "--from", "--to"))}
		}
		return "", "", err
	}
	return name, address, nil
}

func dnsRulesForPeer(rules []localdns.Rule, peerName string) []localdns.Rule {
	var out []localdns.Rule
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r.Peer), strings.TrimSpace(peerName)) {
			out = append(out, r)
		}
	}
	return out
}

func uniqueDNSRulePeers(rules []localdns.Rule) []string {
	seen := make(map[string]bool)
	var out []string
	for _, r := range rules {
		trimmed := strings.TrimSpace(r.Peer)
		if trimmed == "" || strings.EqualFold(trimmed, localdns.SelfPeerName) {
			continue
		}
		k := strings.ToLower(trimmed)
		if !seen[k] {
			seen[k] = true
			out = append(out, trimmed)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return out
}

func promptDNSRuleSelection(ctx context.Context, title string, rules []localdns.Rule, in io.Reader, out io.Writer) ([]localdns.Rule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	fmt.Fprintln(out, title)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for i, r := range rules {
		fmt.Fprintf(w, "  %d)\t%s\t%s\t->\t%s\n", i+1, r.ShortID(), r.Pattern, printable(r.TargetDisplay()))
	}
	w.Flush()
	if len(rules) == 1 {
		fmt.Fprintf(out, "Remove rule? [1/N]: ")
	} else {
		fmt.Fprintf(out, "Rule [1-%d, ID, comma-separated, all, or Enter to cancel]: ", len(rules))
	}

	line, err := readPromptLine(ctx, in)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintln(out)
			return nil, err
		}
		if errors.Is(err, io.EOF) && line == "" {
			fmt.Fprintln(out)
			return nil, nil
		}
		if !errors.Is(err, io.EOF) {
			return nil, err
		}
	}

	answer := strings.TrimSpace(line)
	if answer == "" || strings.EqualFold(answer, "n") || strings.EqualFold(answer, "no") {
		return nil, nil
	}
	if strings.EqualFold(answer, "all") || strings.EqualFold(answer, "*") {
		return slices.Clone(rules), nil
	}
	if len(rules) == 1 && (strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")) {
		return []localdns.Rule{rules[0]}, nil
	}

	tokens := strings.FieldsFunc(answer, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	selected := make([]localdns.Rule, 0, len(tokens))
	seen := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		if n, err := strconv.Atoi(tok); err == nil && n >= 1 && n <= len(rules) {
			r := rules[n-1]
			if !seen[r.Key()] {
				seen[r.Key()] = true
				selected = append(selected, r)
			}
			continue
		}
		matched := false
		for _, r := range rules {
			if strings.EqualFold(r.ShortID(), tok) || strings.EqualFold(r.Pattern, tok) {
				if !seen[r.Key()] {
					seen[r.Key()] = true
					selected = append(selected, r)
				}
				matched = true
			}
		}
		if !matched {
			return nil, usageError{fmt.Errorf("invalid DNS rule selection %q", tok)}
		}
	}
	return selected, nil
}

// formatServeDNSSummary builds the one-line summary shown in "tunneler serve status".
func formatServeDNSSummary(ctx context.Context, cfg localdns.Config, rt localdns.RuntimeState, daemonAlive bool) (summary string, sys localdns.SystemStatus) {
	domain := cfg.EffectiveDomain()
	listen := cfg.EffectiveListen()
	if daemonAlive {
		if rt.Domain != "" {
			domain = rt.Domain
		}
		if rt.Listen != "" {
			listen = rt.Listen
		}
	}
	sys = localdns.InspectSystemResolver(ctx, domain, listen)
	osPart := "OS resolver not configured"
	if sys.Configured {
		osPart = "OS resolver configured"
	} else if !sys.Supported {
		osPart = fmt.Sprintf("manual OS setup on %s", runtime.GOOS)
	}
	switch {
	case daemonAlive && rt.Running:
		return fmt.Sprintf("%s (*.%s, %s)", listen, domain, osPart), sys
	case daemonAlive && rt.Error != "":
		return fmt.Sprintf("error on %s (%s)", listen, rt.Error), sys
	default:
		return fmt.Sprintf("not running (*.%s, %s)", domain, osPart), sys
	}
}
