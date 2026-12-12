package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/azurepeer"
	"github.com/mtsaas/tunneler/internal/httpsroute"
	"github.com/mtsaas/tunneler/internal/localdns"
	"github.com/mtsaas/tunneler/internal/mcpgateway"
	"github.com/mtsaas/tunneler/internal/portmirror"
	"github.com/mtsaas/tunneler/internal/service"
	"github.com/mtsaas/tunneler/internal/version"
)

func agentStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "agent.json"), nil
}

func mcpConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "mcp.json"), nil
}

func mcpTokenPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "mcp-tokens.json"), nil
}

func portsConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "ports.json"), nil
}

func portsStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "ports-state.json"), nil
}

func dnsConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "dns.json"), nil
}

func dnsStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "dns-state.json"), nil
}

type serveOptions struct {
	listenAddr        string
	allowNonTailscale bool
	noInteractive     bool
	noAuth            bool
	noMCP             bool
	noPorts           bool
	noAzure           bool
	noDNS             bool
	noRoutes          bool
	logFile           string
	verbose           bool
}

func serveCmd() *cobra.Command {
	return newServeCmd(false)
}

func authServeCmd() *cobra.Command {
	return newServeCmd(true)
}

func newServeCmd(asAuthSubcommand bool) *cobra.Command {
	var opts serveOptions

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve auth, MCP, ports, DNS, and HTTPS routes",
		Long: `Serve short-lived ID tokens, Azure CLI access tokens, MCP servers, localhost port mirroring, local peer split-DNS, and built-in HTTPS routes across paired machines over your Tailnet.

Run "tunneler serve install" on each machine you want to link, then pair once
with "tunneler serve pair" + "tunneler auth login --via". That single mutual
pairing enables auth delegation, Azure CLI login sharing ("tunneler az"),
MCP sharing ("tunneler mcp"), localhost TCP port mirroring ("tunneler ports"),
peer wildcard split-DNS ("tunneler dns"), and local HTTPS reverse proxy routes
("tunneler route") across both machines.

On machines that use a peer-delegated login ("tunneler auth login --via"),
ID token and Azure CLI token serving are automatically disabled while port
mirroring, MCP, local DNS, and HTTPS routes remain active.

By default this server listens only on this machine's Tailscale IP and requires
mutual TLS with pinned Ed25519 keys. First-time peers are approved either
interactively with a matching verification code or with a one-time pairing
token from "tunneler serve pair".`,
		Example: `$ tunneler serve
$ tunneler serve install
$ tunneler serve pair --name mac-studio
$ tunneler serve status
$ tunneler serve peers
$ tunneler serve revoke mac-studio`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.verbose, _ = cmd.Flags().GetBool("verbose")
			return runServe(cmd.Context(), opts)
		},
	}
	if asAuthSubcommand {
		cmd.Aliases = []string{"agent"}
	} else {
		cmd.GroupID = groupCore
	}

	cmd.Flags().StringVar(&opts.listenAddr, "listen", "", fmt.Sprintf("address to listen on (default: local Tailscale IP on port %d)", authpeer.DefaultPort))
	cmd.Flags().BoolVar(&opts.allowNonTailscale, "allow-non-tailscale", false, "allow binding to a non-Tailscale, non-loopback address")
	cmd.Flags().BoolVar(&opts.noInteractive, "no-interactive", false, "disable interactive approval prompts and require codes from \"tunneler serve pair\"")
	cmd.Flags().BoolVar(&opts.noAuth, "no-auth", false, "disable ID token serving")
	cmd.Flags().BoolVar(&opts.noMCP, "no-mcp", false, "disable MCP server gateway")
	cmd.Flags().BoolVar(&opts.noPorts, "no-ports", false, "disable localhost port mirroring")
	cmd.Flags().BoolVar(&opts.noAzure, "no-azure", false, "disable Azure CLI access token serving")
	cmd.Flags().BoolVar(&opts.noDNS, "no-dns", false, "disable local split-DNS responder")
	cmd.Flags().BoolVar(&opts.noRoutes, "no-routes", false, "disable built-in HTTPS route reverse proxy")
	cmd.Flags().StringVar(&opts.logFile, "log-file", "", "append server output and logs to this file")

	cmd.AddCommand(
		servePairCmd(),
		servePeersCmd(),
		serveRevokeCmd(),
		serveInstallCmd(),
		serveUninstallCmd(),
		serveStatusCmd(),
		serveRestartCmd(),
		serveLogsCmd(),
	)
	return cmd
}

// adoptLegacyPeerState migrates an already-paired machine's client identity and
// server peer record from config.json into agent.json if missing, so existing
// pairings gain mutual port-mirroring support with zero re-pairing.
func adoptLegacyPeerState(ctx context.Context, store *authpeer.Store, c *client) {
	if store == nil || c == nil {
		return
	}
	if c.state.Peer.ClientCertPEM != "" && c.state.Peer.ClientKeyPEM != "" {
		_ = store.ImportIdentityIfMissing(ctx, c.state.Peer.ClientCertPEM, c.state.Peer.ClientKeyPEM)
	}
	if c.state.Peer.Address != "" && c.state.Peer.ServerFingerprint != "" {
		if existing, err := store.FindPeer(ctx, c.state.Peer.ServerFingerprint); err == nil && existing == nil {
			name := strings.TrimSpace(c.state.Peer.AgentHost)
			if name == "" {
				name = c.state.Peer.Address
			}
			_, _ = store.AddPeer(ctx, authpeer.TrustedPeer{
				Name:        name,
				Hostname:    strings.TrimSpace(c.state.Peer.AgentHost),
				Fingerprint: c.state.Peer.ServerFingerprint,
				Address:     c.state.Peer.Address,
			})
		}
	}
}

func runServe(ctx context.Context, opts serveOptions) (retErr error) {
	if opts.noAuth && opts.noMCP && opts.noPorts && opts.noAzure && opts.noDNS && opts.noRoutes {
		return usageError{errors.New("--no-auth, --no-mcp, --no-ports, --no-azure, --no-dns, and --no-routes cannot all be used together")}
	}
	if opts.logFile != "" {
		if err := os.MkdirAll(filepath.Dir(opts.logFile), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(opts.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		origStdout, origStderr, origLog := os.Stdout, os.Stderr, log
		os.Stdout, os.Stderr = f, f
		log = newLogger(false, opts.verbose)
		defer func() {
			if retErr != nil {
				log.Error("tunneler serve exited", "err", retErr)
			}
			os.Stdout, os.Stderr, log = origStdout, origStderr, origLog
			_ = f.Close()
		}()
	}

	listenAddr := opts.listenAddr
	if listenAddr == "" {
		var err error
		listenAddr, err = authpeer.DefaultListenAddr()
		if err != nil {
			return err
		}
	} else {
		var err error
		listenAddr, err = authpeer.NormalizeAddress(listenAddr)
		if err != nil {
			return usageError{err}
		}
	}
	if err := authpeer.ValidateListenAddr(listenAddr, opts.allowNonTailscale); err != nil {
		return usageError{err}
	}

	storePath, err := agentStatePath()
	if err != nil {
		return err
	}
	store := authpeer.NewStore(storePath)

	var coordServer string
	loggedIn := false
	c, clientErr := loadClient()
	if clientErr == nil {
		adoptLegacyPeerState(ctx, store, c)
		if c.state.Peer.Address != "" && !opts.noAzure {
			opts.noAzure = true
			log.Info("Azure CLI token serving disabled automatically (this machine uses a peer-delegated login)")
		}
	}
	if !opts.noAuth {
		if clientErr != nil {
			return clientErr
		}
		if c.state.Peer.Address != "" {
			// This machine uses a peer-delegated login (for example a secondary
			// workstation paired with a primary machine): disable auth token
			// serving automatically while keeping port mirroring and MCP active.
			opts.noAuth = true
			log.Info("Auth token serving disabled automatically (this machine uses a peer-delegated login)")
		} else {
			if c.Server != "" {
				if _, err := c.tokenWithMinValidity(ctx, peerTokenRefreshWindow); err == nil {
					loggedIn = true
				} else if errors.Is(err, errNotLoggedIn) && !opts.noInteractive && interactive() {
					if c, err = authed(ctx); err != nil {
						return err
					}
					loggedIn = true
				}
			}
			coordServer = c.Server
		}
	}

	localHostname, _ := os.Hostname()
	tsSelf := authpeer.TailscaleSelf()
	addrInfo := authpeer.ResolveAgentAddress(listenAddr, tsSelf, localHostname)

	isPeerValid := func(checkCtx context.Context, fp string) bool {
		p, err := store.FindPeer(checkCtx, fp)
		return err == nil && p != nil
	}

	var mcpCfgStore *mcpgateway.ConfigStore
	var mcpGW *mcpgateway.Gateway
	if !opts.noMCP {
		mcpCfgPath, err := mcpConfigPath()
		if err != nil {
			return err
		}
		mcpTokPath, err := mcpTokenPath()
		if err != nil {
			return err
		}
		mcpCfgStore = mcpgateway.NewConfigStore(mcpCfgPath)
		mcpOAuth := mcpgateway.NewOAuthManager(mcpgateway.NewTokenStore(mcpTokPath))
		mcpGW = &mcpgateway.Gateway{
			ConfigStore: mcpCfgStore,
			OAuth:       mcpOAuth,
			Hostname:    addrInfo.DisplayHost,
			Log:         log,
			IsPeerValid: isPeerValid,
		}
		defer mcpGW.Close()
	}

	var pmCfgStore *portmirror.ConfigStore
	var pmSrv *portmirror.Server
	var pmMgr *portmirror.Manager
	var pmMgrDone chan struct{}
	if !opts.noPorts {
		pCfgPath, err := portsConfigPath()
		if err != nil {
			return err
		}
		pStatePath, err := portsStatePath()
		if err != nil {
			return err
		}
		pmCfgStore = portmirror.NewConfigStore(pCfgPath)
		pmMgr = &portmirror.Manager{
			ConfigStore:  pmCfgStore,
			AuthStore:    store,
			StatePath:    pStatePath,
			Log:          log,
			SelfHostname: addrInfo.DisplayHost,
		}
		pmSrv = &portmirror.Server{
			Log:            log,
			Hostname:       addrInfo.DisplayHost,
			IgnorePorts:    pmMgr.BoundPorts,
			MirrorsForPeer: pmMgr.MirrorsForPeer,
			IsPeerValid:    isPeerValid,
		}
		defer pmSrv.Close()
	}

	var dnsCfgStore *localdns.ConfigStore
	var dnsMgr *localdns.Manager
	var dnsMgrDone chan struct{}
	if !opts.noDNS {
		dCfgPath, err := dnsConfigPath()
		if err != nil {
			return err
		}
		dStatePath, err := dnsStatePath()
		if err != nil {
			return err
		}
		dnsCfgStore = localdns.NewConfigStore(dCfgPath)
		dnsMgr = &localdns.Manager{
			ConfigStore:  dnsCfgStore,
			AuthStore:    store,
			StatePath:    dStatePath,
			Log:          log,
			SelfHostname: addrInfo.DisplayHost,
		}
	}

	var routeCfgStore *httpsroute.ConfigStore
	var routeMgr *httpsroute.Manager
	var routePeerSrv *httpsroute.PeerServer
	var routeMgrDone chan struct{}
	if !opts.noRoutes {
		rCfgPath, err := routesConfigPath()
		if err != nil {
			return err
		}
		rStatePath, err := routesStatePath()
		if err != nil {
			return err
		}
		rTLSDir, err := routesTLSDir()
		if err != nil {
			return err
		}
		dStore := dnsCfgStore
		if dStore == nil {
			if dCfgPath, dErr := dnsConfigPath(); dErr == nil {
				dStore = localdns.NewConfigStore(dCfgPath)
			}
		}
		rSyncTriggerPath, _ := routesPeerSyncTriggerPath()
		routeCfgStore = httpsroute.NewConfigStore(rCfgPath)
		routeMgr = &httpsroute.Manager{
			ConfigStore:         routeCfgStore,
			DNSStore:            dStore,
			AuthStore:           store,
			TLSDir:              rTLSDir,
			StatePath:           rStatePath,
			PeerSyncTriggerPath: rSyncTriggerPath,
			SelfHostname:        addrInfo.DisplayHost,
			Log:                 log,
		}
		if dnsMgr != nil {
			routeMgr.OnLoopbackRoutesChanged = dnsMgr.SetLoopbackHosts
			routeMgr.OnLoopbackZonesChanged = dnsMgr.SetLoopbackZones
		}
		routePeerSrv = &httpsroute.PeerServer{
			Manager:     routeMgr,
			ConfigStore: routeCfgStore,
			DNSStore:    dStore,
			Hostname:    addrInfo.DisplayHost,
			Log:         log,
		}
	}

	var approve func(context.Context, authpeer.ApprovalRequest) (bool, error)
	if !opts.noInteractive && interactive() {
		approve = interactiveApprover()
	}

	srv := &authpeer.Server{
		Store:       store,
		Hostname:    addrInfo.DisplayHost,
		Log:         log,
		DisableAuth: opts.noAuth,
		Approve:     approve,
	}
	if mcpGW != nil {
		srv.MCPHandler = mcpGW
	}
	if pmSrv != nil {
		srv.PortsHandler = pmSrv
	}
	if routePeerSrv != nil {
		srv.RoutesHandler = routePeerSrv
	}
	var azSrv *azurepeer.Server
	if !opts.noAzure {
		azSrv = &azurepeer.Server{
			Hostname: addrInfo.DisplayHost,
			Log:      log,
		}
		srv.AzureHandler = azSrv
	}
	if !opts.noAuth {
		srv.CurrentServer = func(context.Context) (string, error) {
			fresh, err := loadClient()
			if err != nil {
				return "", err
			}
			if fresh.state.Peer.Address != "" {
				return "", nil
			}
			return fresh.Server, nil
		}
		srv.TokenProvider = func(reqCtx context.Context) (string, string, time.Time, error) {
			fresh, err := loadClient()
			if err != nil {
				return "", "", time.Time{}, err
			}
			if fresh.Server == "" || fresh.state.Peer.Address != "" {
				return "", "", time.Time{}, authpeer.ErrReauthRequired
			}
			tok, err := fresh.tokenWithMinValidity(reqCtx, peerTokenRefreshWindow)
			if err != nil {
				if errors.Is(err, errNotLoggedIn) {
					return "", "", time.Time{}, authpeer.ErrReauthRequired
				}
				return "", "", time.Time{}, err
			}
			return fresh.Server, tok, jwtExpiry(tok), nil
		}
	}

	tlsCfg, fp, err := srv.TLSConfig(ctx)
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", listenAddr, tlsCfg)
	if err != nil {
		return err
	}
	defer ln.Close()

	actualAddr := ln.Addr().String()
	addrInfo = authpeer.ResolveAgentAddress(actualAddr, tsSelf, localHostname)
	srv.Hostname = addrInfo.DisplayHost
	if mcpGW != nil {
		mcpGW.Hostname = addrInfo.DisplayHost
	}
	if pmMgr != nil {
		pmMgr.SelfHostname = addrInfo.DisplayHost
	}
	if pmSrv != nil {
		pmSrv.Hostname = addrInfo.DisplayHost
	}
	if azSrv != nil {
		azSrv.Hostname = addrInfo.DisplayHost
	}
	if dnsMgr != nil {
		dnsMgr.SelfHostname = addrInfo.DisplayHost
	}
	if routeMgr != nil {
		routeMgr.SelfHostname = addrInfo.DisplayHost
	}
	if routePeerSrv != nil {
		routePeerSrv.Hostname = addrInfo.DisplayHost
	}

	if pmMgr != nil {
		pmMgrDone = make(chan struct{})
		go func() {
			defer close(pmMgrDone)
			_ = pmMgr.Run(ctx)
		}()
		defer func() { <-pmMgrDone }()
	}

	if dnsMgr != nil {
		dnsMgrDone = make(chan struct{})
		go func() {
			defer close(dnsMgrDone)
			_ = dnsMgr.Run(ctx)
		}()
		defer func() { <-dnsMgrDone }()
		select {
		case <-dnsMgr.Ready():
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
		}
	}

	if routeMgr != nil {
		routeMgrDone = make(chan struct{})
		go func() {
			defer close(routeMgrDone)
			_ = routeMgr.Run(ctx)
		}()
		defer func() { <-routeMgrDone }()
		select {
		case <-routeMgr.Ready():
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
		}
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		if mcpGW != nil {
			mcpGW.Close()
		}
		if pmSrv != nil {
			pmSrv.Close()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	mcpNames := []string{}
	mcpSummary := "disabled (--no-mcp)"
	if mcpGW != nil && mcpCfgStore != nil {
		mcpCfg, _ := mcpCfgStore.Load(ctx)
		mcpCatalog := mcpGW.CatalogFromConfig(ctx, mcpCfg)
		mcpNames = make([]string, 0, len(mcpCatalog))
		for _, s := range mcpCatalog {
			mcpNames = append(mcpNames, s.Name)
		}
		if len(mcpNames) == 0 {
			mcpSummary = `none (add with "tunneler mcp import" or "tunneler mcp add")`
		} else {
			mcpSummary = fmt.Sprintf("%d configured (%s)", len(mcpNames), printable(strings.Join(mcpNames, ", ")))
		}
	}

	portRuleCount := 0
	portsSummary := "disabled (--no-ports)"
	if pmCfgStore != nil {
		pCfg, _ := pmCfgStore.Load(ctx)
		portRuleCount = len(pCfg.Rules)
		if portRuleCount == 0 {
			portsSummary = `enabled (add rules with "tunneler ports add <port-or-range> --from <peer>")`
		} else {
			portsSummary = fmt.Sprintf("enabled (%d rule(s) configured)", portRuleCount)
		}
	}

	dnsRuleCount := 0
	dnsDomain := ""
	dnsListen := ""
	dnsSummary := "disabled (--no-dns)"
	if dnsMgr != nil && dnsCfgStore != nil {
		dCfg, _ := dnsCfgStore.Load(ctx)
		dnsRuleCount = len(dCfg.Rules)
		snap := dnsMgr.Snapshot()
		dnsDomain = dCfg.EffectiveDomain()
		dnsListen = dCfg.EffectiveListen()
		if snap.Domain != "" {
			dnsDomain = snap.Domain
		}
		if snap.Listen != "" {
			dnsListen = snap.Listen
		}
		dnsSummary, _ = formatServeDNSSummary(ctx, dCfg, snap, snap.Running || snap.Error != "")
	}

	routeCount := 0
	routePublicPort := 0
	routesSummary := "disabled (--no-routes)"
	if routeMgr != nil && routeCfgStore != nil {
		rCfg, _ := routeCfgStore.Load(ctx)
		routeCount = len(rCfg.Routes)
		rSnap := routeMgr.Snapshot()
		routePublicPort = rSnap.PublicPort
		routesSummary = formatServeRoutesSummary(rSnap, rSnap.Running || rSnap.Error != "", routeCount)
	}

	mode := "pairing-code only"
	if approve != nil {
		mode = "interactive approval or pairing code"
	}
	var viaLines strings.Builder
	for i, v := range addrInfo.Via {
		if i > 0 {
			viaLines.WriteByte('\n')
		}
		fmt.Fprintf(&viaLines, "    tunneler auth login --via %s", printable(v))
	}
	viaPrompt := "On another machine that can reach this address, run:"
	if addrInfo.IsTailscale {
		viaPrompt = "On another machine on your Tailnet, run:"
	}
	primaryVia := ""
	if len(addrInfo.Via) > 0 {
		primaryVia = addrInfo.Via[0]
	}

	var enabledServices []string
	if !opts.noAuth {
		enabledServices = append(enabledServices, "auth")
	}
	if !opts.noAzure {
		enabledServices = append(enabledServices, "azure")
	}
	if !opts.noMCP {
		enabledServices = append(enabledServices, "MCP")
	}
	if !opts.noPorts {
		enabledServices = append(enabledServices, "ports")
	}
	if !opts.noDNS {
		enabledServices = append(enabledServices, "DNS")
	}
	if !opts.noRoutes {
		enabledServices = append(enabledServices, "routes")
	}
	heading := "Serving " + strings.Join(enabledServices, ", ")

	var details strings.Builder
	fmt.Fprintf(&details, "%s on %s (%s)\n", heading, actualAddr, printable(addrInfo.DisplayHost))
	if !opts.noAuth {
		fmt.Fprintf(&details, "  Coordinator:  %s\n", printable(orDash(coordServer)))
		if !loggedIn {
			details.WriteString("  Login:        not logged in yet (run \"tunneler auth login\" in another terminal)\n")
		}
	}
	if !opts.noAzure {
		details.WriteString("  Azure CLI:    enabled (set up peers with \"tunneler az setup\")\n")
	}
	if !opts.noMCP {
		fmt.Fprintf(&details, "  MCP servers:  %s\n", mcpSummary)
	}
	if !opts.noPorts {
		fmt.Fprintf(&details, "  Port mirror:  %s\n", portsSummary)
	}
	if !opts.noDNS {
		fmt.Fprintf(&details, "  Local DNS:    %s\n", printable(dnsSummary))
	}
	if !opts.noRoutes {
		fmt.Fprintf(&details, "  HTTPS routes: %s\n", printable(routesSummary))
	}
	fmt.Fprintf(&details, "  Fingerprint:  %s\n", authpeer.ShortFingerprint(fp))
	fmt.Fprintf(&details, "  Pairing:      %s\n\n", mode)
	fmt.Fprintf(&details, "%s\n\n%s\n", viaPrompt, viaLines.String())
	if !opts.noMCP {
		details.WriteString("\nThen run \"tunneler mcp sync\" (or \"tunneler mcp proxy\") on that machine.\n")
	}
	details.WriteString("\nPress Ctrl-C to stop.")

	result(map[string]any{
		"event":              "listening",
		"listen":             actualAddr,
		"hostname":           addrInfo.DisplayHost,
		"via":                primaryVia,
		"via_addresses":      addrInfo.Via,
		"server":             coordServer,
		"logged_in":          loggedIn,
		"auth_enabled":       !opts.noAuth,
		"azure_enabled":      !opts.noAzure,
		"mcp_enabled":        !opts.noMCP,
		"ports_enabled":      !opts.noPorts,
		"dns_enabled":        !opts.noDNS,
		"routes_enabled":     !opts.noRoutes,
		"dns_domain":         dnsDomain,
		"dns_listen":         dnsListen,
		"dns_rules":          dnsRuleCount,
		"https_routes":       routeCount,
		"https_public_port":  routePublicPort,
		"port_rules":         portRuleCount,
		"server_fingerprint": fp,
		"pairing_mode":       mode,
		"mcp_servers":        mcpNames,
	}, details.String())

	err = httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func interactiveApprover() func(context.Context, authpeer.ApprovalRequest) (bool, error) {
	reader := bufio.NewReader(os.Stdin)
	return func(ctx context.Context, req authpeer.ApprovalRequest) (bool, error) {
		name := req.Name
		if name == "" {
			name = req.Hostname
		}
		if name == "" {
			name = req.RemoteAddr
		}
		var details []string
		if req.Username != "" && req.Hostname != "" {
			details = append(details, req.Username+"@"+req.Hostname)
		} else if req.Hostname != "" {
			details = append(details, req.Hostname)
		}
		if req.RemoteAddr != "" {
			details = append(details, req.RemoteAddr)
		}
		if req.WhoIs != nil && req.WhoIs.NodeName != "" {
			ts := "tailscale:" + req.WhoIs.NodeName
			if req.WhoIs.LoginName != "" {
				ts += " (" + req.WhoIs.LoginName + ")"
			}
			details = append(details, ts)
		}
		fmt.Fprintf(os.Stderr, "\nPairing request from %q (%s)\n  Verification code: %s\nApprove this machine to pair with this tunneler server? [y/N]: ",
			printable(name), printable(strings.Join(details, ", ")), req.SASCode)

		type answer struct {
			line string
			err  error
		}
		ch := make(chan answer, 1)
		go func() {
			line, err := reader.ReadString('\n')
			ch <- answer{line: line, err: err}
		}()
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "\nPairing request timed out or cancelled.")
			return false, ctx.Err()
		case ans := <-ch:
			if ans.err != nil {
				return false, ans.err
			}
			reply := strings.ToLower(strings.TrimSpace(ans.line))
			return reply == "y" || reply == "yes", nil
		}
	}
}

func servePairCmd() *cobra.Command {
	var name string
	var address string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Create a one-time pairing token",
		Long: `Create a one-time pairing token for an unenrolled machine.

Works even when "tunneler serve" is already running in another terminal or
as a background service. The token bundles this machine's Tailscale address,
pinned certificate fingerprint, and a single-use secret code.`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ttl <= 0 {
				return usageError{errors.New("--ttl must be positive")}
			}
			addr := address
			if addr == "" {
				var err error
				addr, err = authpeer.DefaultListenAddr()
				if err != nil {
					return err
				}
			} else {
				var err error
				addr, err = authpeer.NormalizeAddress(addr)
				if err != nil {
					return usageError{err}
				}
			}
			storePath, err := agentStatePath()
			if err != nil {
				return err
			}
			localHostname, _ := os.Hostname()
			addrInfo := authpeer.ResolveAgentAddress(addr, authpeer.TailscaleSelf(), localHostname)
			store := authpeer.NewStore(storePath)
			code, expiresAt, fp, err := store.CreatePairingCode(cmd.Context(), addrInfo.DisplayHost, name, ttl)
			if err != nil {
				return err
			}
			token, err := authpeer.EncodePairToken(addr, fp, code)
			if err != nil {
				return err
			}
			viaHint := addr
			if len(addrInfo.Via) > 0 {
				viaHint = addrInfo.Via[0]
			}
			result(map[string]any{
				"pairing_token":      token,
				"code":               code,
				"address":            addr,
				"via":                viaHint,
				"server_fingerprint": fp,
				"expires_at":         expiresAt,
			}, fmt.Sprintf(
				"One-time pairing token (expires %s):\n\n"+
					"    tunneler auth login --via %s\n\n"+
					"Or pass the code separately:\n\n"+
					"    tunneler auth login --via %s --code %s",
				expiresAt.Local().Format(time.TimeOnly), token, printable(viaHint), code,
			))
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "friendly name to assign to the paired machine")
	cmd.Flags().StringVar(&address, "address", "", fmt.Sprintf("address to embed in the token (default: local Tailscale IP on port %d)", authpeer.DefaultPort))
	cmd.Flags().DurationVar(&ttl, "ttl", 5*time.Minute, "how long the pairing token remains valid")
	return cmd
}

const peerProbeTimeout = 2 * time.Second

type peerStatusEntry struct {
	authpeer.TrustedPeer
	Connected bool     `json:"connected"`
	Status    string   `json:"status"` // "connected", "offline", "revoked", "no-address", "paired"
	OS        string   `json:"os,omitempty"`
	Arch      string   `json:"arch,omitempty"`
	Services  []string `json:"services,omitempty"`
	LatencyMs int64    `json:"latency_ms,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func probePeers(ctx context.Context, store *authpeer.Store, peers []authpeer.TrustedPeer, probe bool) ([]peerStatusEntry, int) {
	entries := make([]peerStatusEntry, len(peers))
	for i, p := range peers {
		status := "paired"
		if probe && p.ReachableAddress() == "" {
			status = "no-address"
		}
		entries[i] = peerStatusEntry{
			TrustedPeer: p,
			Status:      status,
		}
	}
	if !probe || len(peers) == 0 || store == nil {
		return entries, 0
	}

	localHost, _ := os.Hostname()
	certPEM, keyPEM, _, idErr := store.EnsureIdentityPEM(ctx, localHost)

	var wg sync.WaitGroup
	for i := range entries {
		addr := entries[i].ReachableAddress()
		if addr == "" {
			entries[i].Status = "no-address"
			continue
		}
		if idErr != nil {
			entries[i].Status = "offline"
			entries[i].Error = idErr.Error()
			continue
		}
		wg.Add(1)
		go func(idx int, peerAddr, serverFP string) {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, peerProbeTimeout)
			defer cancel()

			start := time.Now()
			info, err := authpeer.FetchInfo(probeCtx, authpeer.PeerConfig{
				Address:           peerAddr,
				ServerFingerprint: serverFP,
				ClientCertPEM:     certPEM,
				ClientKeyPEM:      keyPEM,
			})
			elapsedMs := time.Since(start).Milliseconds()
			if err != nil {
				var ae *authpeer.AgentError
				if errors.As(err, &ae) && ae.Code == authpeer.CodePeerRevoked {
					entries[idx].Status = "revoked"
					entries[idx].Error = ae.Message
				} else {
					entries[idx].Status = "offline"
					entries[idx].Error = err.Error()
				}
				return
			}

			entries[idx].Connected = true
			entries[idx].Status = "connected"
			entries[idx].LatencyMs = elapsedMs
			if info.InfoUnsupported {
				if entries[idx].Version == "" {
					entries[idx].Version = "older"
				}
				return
			}
			if info.Version != "" {
				entries[idx].Version = info.Version
			}
			entries[idx].OS = info.OS
			entries[idx].Arch = info.Arch
			var svcs []string
			if info.AuthEnabled {
				svcs = append(svcs, "auth")
			}
			if info.AzureEnabled {
				svcs = append(svcs, "azure")
			}
			if info.MCPEnabled {
				svcs = append(svcs, "mcp")
			}
			if info.PortsEnabled {
				svcs = append(svcs, "ports")
			}
			if info.RoutesEnabled {
				svcs = append(svcs, "routes")
			}
			entries[idx].Services = svcs
		}(i, addr, entries[i].Fingerprint)
	}
	wg.Wait()

	connected := 0
	for _, e := range entries {
		if e.Connected {
			connected++
		}
	}
	return entries, connected
}

func servePeersCmd() *cobra.Command {
	var noProbe bool
	cmd := &cobra.Command{
		Use:   "peers",
		Short: "List machines paired with this machine",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			storePath, err := agentStatePath()
			if err != nil {
				return err
			}
			store := authpeer.NewStore(storePath)
			if c, err := loadClient(); err == nil {
				adoptLegacyPeerState(cmd.Context(), store, c)
			}
			peers, err := store.ListPeers(cmd.Context())
			if err != nil {
				return err
			}
			entries, _ := probePeers(cmd.Context(), store, peers, !noProbe)
			if outputJSON {
				if entries == nil {
					entries = []peerStatusEntry{}
				}
				result(entries, "")
				return nil
			}
			if len(entries) == 0 {
				fmt.Println("No paired machines.")
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tSTATUS\tVERSION\tSERVICES\tADDRESS\tLAST USED")
			for _, e := range entries {
				addr := e.ReachableAddress()
				svcs := "-"
				if len(e.Services) > 0 {
					svcs = strings.Join(e.Services, ",")
				}
				lastUsed := "-"
				if !e.LastUsedAt.IsZero() {
					lastUsed = e.LastUsedAt.Local().Format(time.DateTime)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					printable(e.ID), printable(e.Name), printable(e.Status),
					printable(orDash(e.Version)), printable(svcs),
					printable(orDash(addr)), lastUsed)
			}
			w.Flush()
			return nil
		},
	}
	cmd.Flags().BoolVar(&noProbe, "no-probe", false, "skip live connectivity and version checks against paired peers")
	return cmd
}

func serveRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <id-or-name>",
		Short: "Revoke a paired machine",
		Args:  usage(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			storePath, err := agentStatePath()
			if err != nil {
				return err
			}
			removed, err := authpeer.NewStore(storePath).RevokePeer(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			result(map[string]any{
				"event": "revoked",
				"peer":  removed,
			}, fmt.Sprintf("Revoked paired machine %s (%s). It can no longer renew tokens, access Azure CLI tokens, use MCP servers, or mirror ports.", printable(removed.Name), printable(removed.ID)))
			return nil
		},
	}
}

func serveInstallCmd() *cobra.Command {
	var listenAddr string
	var allowNonTailscale bool
	var noAuth bool
	var noMCP bool
	var noPorts bool
	var noAzure bool
	var noDNS bool
	var noRoutes bool
	var binaryPath string

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install and start background service",
		Long: `Install "tunneler serve" as an always-on user background service.

On macOS this installs a launchd LaunchAgent under ~/Library/LaunchAgents/
and starts it immediately. On Linux it installs and enables a systemd --user
service under ~/.config/systemd/user/. On Windows it registers a per-user
Task Scheduler logon task (no administrator rights required) running headlessly
with logs in %LOCALAPPDATA%\tunneler\serve.log.

The background service runs non-interactively ("--no-interactive") and inherits
your current PATH so stdio MCP servers (npx, uvx, Homebrew tools, etc.) and
Azure CLI (az) work just like in your shell. Pair new machines anytime with
"tunneler serve pair".`,
		Example: `$ tunneler serve install
$ tunneler serve install --no-auth
$ tunneler serve install --listen 100.64.0.10:41920`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if noAuth && noMCP && noPorts && noAzure && noDNS && noRoutes {
				return usageError{errors.New("--no-auth, --no-mcp, --no-ports, --no-azure, --no-dns, and --no-routes cannot all be used together")}
			}
			if listenAddr != "" {
				var err error
				listenAddr, err = authpeer.NormalizeAddress(listenAddr)
				if err != nil {
					return usageError{err}
				}
				if err := authpeer.ValidateListenAddr(listenAddr, allowNonTailscale); err != nil {
					return usageError{err}
				}
			}

			bin, err := resolveServiceBinary(binaryPath)
			if err != nil {
				return err
			}

			args := []string{"serve", "--no-interactive"}
			if listenAddr != "" {
				args = append(args, "--listen", listenAddr)
			}
			if allowNonTailscale {
				args = append(args, "--allow-non-tailscale")
			}
			if noAuth {
				args = append(args, "--no-auth")
			}
			if noMCP {
				args = append(args, "--no-mcp")
			}
			if noPorts {
				args = append(args, "--no-ports")
			}
			if noAzure {
				args = append(args, "--no-azure")
			}
			if noDNS {
				args = append(args, "--no-dns")
			}
			if noRoutes {
				args = append(args, "--no-routes")
			}

			env := captureServiceEnv()
			st, err := service.Install(cmd.Context(), service.Spec{
				BinaryPath: bin,
				Args:       args,
				Env:        env,
			})
			if err != nil {
				return err
			}

			stateText := st.State
			if st.Running && st.PID > 0 {
				stateText = fmt.Sprintf("running (pid %d)", st.PID)
			}
			result(map[string]any{
				"event":  "service_installed",
				"status": st,
				"args":   args,
				"auth":   !noAuth,
				"azure":  !noAzure,
				"mcp":    !noMCP,
				"ports":  !noPorts,
				"dns":    !noDNS,
				"routes": !noRoutes,
			}, fmt.Sprintf(
				"Installed and started tunneler background service (%s)\n"+
					"  Status:   %s\n"+
					"  Binary:   %s\n"+
					"  Service:  %s\n"+
					"  Logs:     %s\n\n"+
					"To pair another machine:\n\n"+
					"    tunneler serve pair\n\n"+
					"Check logs anytime with \"tunneler serve logs -f\".",
				st.Platform, stateText, printable(st.BinaryPath), printable(st.ConfigPath), printable(st.LogPath),
			))
			return nil
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", "", fmt.Sprintf("address to listen on (default: resolve local Tailscale IP on port %d at startup)", authpeer.DefaultPort))
	cmd.Flags().BoolVar(&allowNonTailscale, "allow-non-tailscale", false, "allow binding to a non-Tailscale, non-loopback address")
	cmd.Flags().BoolVar(&noAuth, "no-auth", false, "disable ID token serving")
	cmd.Flags().BoolVar(&noMCP, "no-mcp", false, "disable MCP server gateway")
	cmd.Flags().BoolVar(&noPorts, "no-ports", false, "disable localhost port mirroring")
	cmd.Flags().BoolVar(&noAzure, "no-azure", false, "disable Azure CLI access token serving")
	cmd.Flags().BoolVar(&noDNS, "no-dns", false, "disable local split-DNS responder")
	cmd.Flags().BoolVar(&noRoutes, "no-routes", false, "disable built-in HTTPS route reverse proxy")
	cmd.Flags().StringVar(&binaryPath, "binary", "", "path to the tunneler binary to run (default: current executable)")
	return cmd
}

func serveUninstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove background service",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			removed, err := service.Uninstall(cmd.Context())
			if err != nil {
				return err
			}
			if !removed {
				result(map[string]any{"event": "service_not_installed", "removed": false}, "Background service is not installed.")
				return nil
			}
			result(map[string]any{"event": "service_uninstalled", "removed": true}, "Stopped and removed tunneler background service.")
			return nil
		},
	}
}

func serveStatusCmd() *cobra.Command {
	var noProbe bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show background service status",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := service.GetStatus(cmd.Context())
			if err != nil {
				return err
			}
			var peerEntries []peerStatusEntry
			connectedPeers := 0
			if storePath, err := agentStatePath(); err == nil {
				store := authpeer.NewStore(storePath)
				if c, err := loadClient(); err == nil {
					adoptLegacyPeerState(cmd.Context(), store, c)
				}
				if peers, err := store.ListPeers(cmd.Context()); err == nil {
					peerEntries, connectedPeers = probePeers(cmd.Context(), store, peers, !noProbe)
				}
			}
			if peerEntries == nil {
				peerEntries = []peerStatusEntry{}
			}
			peerCount := len(peerEntries)

			mcpCount := 0
			if cfgPath, err := mcpConfigPath(); err == nil {
				if cfg, err := mcpgateway.NewConfigStore(cfgPath).Load(cmd.Context()); err == nil {
					mcpCount = len(cfg.MCPServers)
				}
			}
			portRuleCount := 0
			if pCfgPath, err := portsConfigPath(); err == nil {
				if pCfg, err := portmirror.NewConfigStore(pCfgPath).Load(cmd.Context()); err == nil {
					portRuleCount = len(pCfg.Rules)
				}
			}
			activeMirrorCount := 0
			if pStatePath, err := portsStatePath(); err == nil {
				if rt, ok, err := portmirror.ReadRuntimeState(pStatePath); err == nil && ok && rt.IsDaemonAlive() {
					for _, m := range rt.Mirrors {
						if m.Status == "mirrored" {
							activeMirrorCount++
						}
					}
				}
			}

			var dnsCfg localdns.Config
			if dCfgPath, err := dnsConfigPath(); err == nil {
				if loaded, err := localdns.NewConfigStore(dCfgPath).Load(cmd.Context()); err == nil {
					dnsCfg = loaded
				}
			}
			dnsRT, dnsDaemonAlive := readLiveDNSState()
			dnsSummary, dnsSys := formatServeDNSSummary(cmd.Context(), dnsCfg, dnsRT, dnsDaemonAlive)
			dnsDomain := dnsCfg.EffectiveDomain()
			dnsListen := dnsCfg.EffectiveListen()
			if dnsDaemonAlive {
				if dnsRT.Domain != "" {
					dnsDomain = dnsRT.Domain
				}
				if dnsRT.Listen != "" {
					dnsListen = dnsRT.Listen
				}
			}

			var routeCfg httpsroute.Config
			if rCfgPath, err := routesConfigPath(); err == nil {
				if loaded, err := httpsroute.NewConfigStore(rCfgPath).Load(cmd.Context()); err == nil {
					routeCfg = loaded
				}
			}
			rStatePath, _ := routesStatePath()
			routeRT, routeDaemonAlive := readRoutesDaemonState(rStatePath)
			routesSummary := formatServeRoutesSummary(routeRT, routeDaemonAlive, len(routeCfg.Routes))

			localVersion := version.String()
			stateLine := st.State
			if st.Running && st.PID > 0 {
				stateLine = fmt.Sprintf("running (pid %d)", st.PID)
			} else if !st.Installed {
				stateLine = "not installed (run \"tunneler serve install\" to set up)"
			}

			peersSummary := fmt.Sprintf("%d", peerCount)
			if peerCount > 0 && !noProbe {
				peersSummary = fmt.Sprintf("%d (%d connected)", peerCount, connectedPeers)
			}

			var b strings.Builder
			fmt.Fprintf(&b, "Service (%s): %s\n", st.Platform, stateLine)
			fmt.Fprintf(&b, "  Version:       %s\n", printable(localVersion))
			if st.Installed {
				fmt.Fprintf(&b, "  Binary:        %s\n", printable(orDash(st.BinaryPath)))
				fmt.Fprintf(&b, "  Config:        %s\n", printable(st.ConfigPath))
				fmt.Fprintf(&b, "  Logs:          %s\n", printable(st.LogPath))
			}
			fmt.Fprintf(&b, "  Paired peers:  %s\n", peersSummary)
			fmt.Fprintf(&b, "  MCP servers:   %d\n", mcpCount)
			fmt.Fprintf(&b, "  Port mirrors:  %d active (%d rule(s))\n", activeMirrorCount, portRuleCount)
			fmt.Fprintf(&b, "  Local DNS:     %s\n", printable(dnsSummary))
			fmt.Fprintf(&b, "  HTTPS routes:  %s", printable(routesSummary))

			if len(peerEntries) > 0 {
				b.WriteString("\n\nPEERS\n")
				var tbl strings.Builder
				w := tabwriter.NewWriter(&tbl, 0, 0, 3, ' ', 0)
				fmt.Fprintln(w, "NAME\tSTATUS\tVERSION\tSERVICES\tADDRESS")
				for _, e := range peerEntries {
					svcs := "-"
					if len(e.Services) > 0 {
						svcs = strings.Join(e.Services, ",")
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
						printable(e.Name), printable(e.Status), printable(orDash(e.Version)),
						printable(svcs), printable(orDash(e.ReachableAddress())))
				}
				w.Flush()
				b.WriteString(strings.TrimRight(tbl.String(), "\n"))
			}

			routeListen := routeRT.ListenAddrs
			if routeListen == nil {
				routeListen = []string{}
			}
			result(map[string]any{
				"version":         localVersion,
				"service":         st,
				"paired_peers":    peerCount,
				"connected_peers": connectedPeers,
				"peers":           peerEntries,
				"mcp_servers":     mcpCount,
				"port_rules":      portRuleCount,
				"port_mirrors":    activeMirrorCount,
				"dns": map[string]any{
					"running":       dnsDaemonAlive && dnsRT.Running,
					"domain":        dnsDomain,
					"listen":        dnsListen,
					"rules":         len(dnsCfg.Rules),
					"error":         dnsRT.Error,
					"os_configured": dnsSys.Configured,
					"system":        dnsSys,
				},
				"routes": map[string]any{
					"running":     routeDaemonAlive && routeRT.Running,
					"public_port": routeRT.PublicPort,
					"listen":      routeListen,
					"count":       len(routeCfg.Routes),
					"error":       routeRT.Error,
				},
			}, b.String())
			return nil
		},
	}
	cmd.Flags().BoolVar(&noProbe, "no-probe", false, "skip live connectivity and version checks against paired peers")
	return cmd
}

func serveRestartCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restart",
		Short: "Restart background service",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := service.Restart(cmd.Context())
			if err != nil {
				return err
			}
			stateLine := st.State
			if st.Running && st.PID > 0 {
				stateLine = fmt.Sprintf("running (pid %d)", st.PID)
			}
			result(map[string]any{
				"event":  "service_restarted",
				"status": st,
			}, fmt.Sprintf("Restarted tunneler background service: %s\n  Logs: %s", stateLine, printable(st.LogPath)))
			return nil
		},
	}
}

func serveLogsCmd() *cobra.Command {
	var lines int
	var follow bool
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show background service logs",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if lines <= 0 {
				return usageError{errors.New("--lines must be positive")}
			}
			_, logPath, err := service.DefaultPaths()
			if err != nil {
				return err
			}
			return service.TailLogs(cmd.Context(), logPath, lines, follow, os.Stdout)
		},
	}
	cmd.Flags().IntVarP(&lines, "lines", "n", 50, "number of recent log lines to show")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "follow log output")
	return cmd
}

func resolveServiceBinary(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", err
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			abs = resolved
		}
		info, err := os.Stat(abs)
		if err != nil {
			return "", fmt.Errorf("--binary %s: %w", explicit, err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("--binary %s is a directory", explicit)
		}
		return abs, nil
	}

	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if isEphemeralBuildBinary(exe) {
		if installed, lookErr := exec.LookPath("tunneler"); lookErr == nil {
			if resolved, err := filepath.EvalSymlinks(installed); err == nil {
				installed = resolved
			}
			if !isEphemeralBuildBinary(installed) {
				return installed, nil
			}
		}
		return "", fmt.Errorf("cannot install temporary executable %s as a persistent service; install tunneler first (e.g. \"go install ./cmd/tunneler\") or pass --binary /path/to/tunneler", exe)
	}
	return exe, nil
}

func isEphemeralBuildBinary(path string) bool {
	cleaned := filepath.Clean(path)
	if strings.Contains(cleaned, string(filepath.Separator)+"go-build") {
		return true
	}
	tmpDir := filepath.Clean(os.TempDir())
	if tmpDir != "" && tmpDir != "/" && strings.HasPrefix(cleaned, tmpDir+string(filepath.Separator)) {
		return true
	}
	return false
}

func captureServiceEnv() map[string]string {
	env := make(map[string]string)
	for _, key := range []string{"PATH", "HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "TUNNELER_SERVER", "AZURE_CONFIG_DIR"} {
		if v := os.Getenv(key); v != "" {
			env[key] = v
		}
	}
	return env
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
