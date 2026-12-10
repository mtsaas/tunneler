package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/mcpgateway"
)

func mcpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "mcp",
		Short:   "Share and use MCP servers across paired machines",
		GroupID: groupCore,
		Long: `Share MCP servers from an enrolled machine to paired machines over Tailscale.

On your enrolled machine:
  1. Import or add MCP servers:  tunneler mcp import
  2. Sign in to OAuth MCPs:      tunneler mcp auth
  3. Run (or install) server:    tunneler serve install

On an unenrolled machine (already paired with "tunneler auth login --via"):
  1. See available servers:      tunneler mcp list
  2. Auto-configure AI clients:  tunneler mcp sync
     Or run a local HTTP proxy:  tunneler mcp proxy`,
	}
	cmd.AddCommand(
		mcpListCmd(),
		mcpConnectCmd(),
		mcpProxyCmd(),
		mcpSyncCmd(),
		mcpImportCmd(),
		mcpAddCmd(),
		mcpRemoveCmd(),
		mcpAuthCmd(),
	)
	return cmd
}

func loadMCPPeer() (authpeer.PeerConfig, string, error) {
	c, err := loadClient()
	if err != nil {
		return authpeer.PeerConfig{}, "", err
	}
	if c.state.Peer.Address == "" {
		return authpeer.PeerConfig{}, "", fmt.Errorf("%w: this machine is not paired with an enrolled machine; run \"tunneler auth login --via <host>\"", errNotLoggedIn)
	}
	host := c.state.Peer.AgentHost
	if host == "" {
		host = c.state.Peer.Address
	}
	return authpeer.PeerConfig{
		Address:           c.state.Peer.Address,
		ServerFingerprint: c.state.Peer.ServerFingerprint,
		ClientCertPEM:     c.state.Peer.ClientCertPEM,
		ClientKeyPEM:      c.state.Peer.ClientKeyPEM,
	}, host, nil
}

func wrapMCPPeerError(err error, peer authpeer.PeerConfig, peerHost string) error {
	if err == nil {
		return nil
	}
	var ae *authpeer.AgentError
	if errors.As(err, &ae) {
		host := ae.AgentHost
		if host == "" {
			host = peerHost
		}
		switch ae.Code {
		case authpeer.CodePeerRevoked, authpeer.CodeReauthRequired:
			return &peerError{
				err:         fmt.Errorf("%w: %w: %s", errNotLoggedIn, errPeerAuth, ae.Message),
				peerCode:    ae.Code,
				peerHost:    host,
				peerAddress: peer.Address,
			}
		case authpeer.CodeMCPNotFound, authpeer.CodeMCPAuthRequired, authpeer.CodeMCPUnavailable:
			return &peerError{
				err:         errors.New(ae.Message),
				peerCode:    ae.Code,
				peerHost:    host,
				peerAddress: peer.Address,
			}
		default:
			return &peerError{
				err:         fmt.Errorf("%w: %s", errPeerUnavailable, ae.Message),
				peerCode:    ae.Code,
				peerHost:    host,
				peerAddress: peer.Address,
			}
		}
	}
	return &peerError{
		err:         fmt.Errorf("%w: cannot reach enrolled machine %s: %w; make sure \"tunneler serve\" is running there", errPeerUnavailable, peerHost, err),
		peerCode:    "unreachable",
		peerHost:    peerHost,
		peerAddress: peer.Address,
	}
}

func loadLocalMCPStores() (*mcpgateway.ConfigStore, *mcpgateway.OAuthManager, error) {
	cfgPath, err := mcpConfigPath()
	if err != nil {
		return nil, nil, err
	}
	tokPath, err := mcpTokenPath()
	if err != nil {
		return nil, nil, err
	}
	return mcpgateway.NewConfigStore(cfgPath), mcpgateway.NewOAuthManager(mcpgateway.NewTokenStore(tokPath)), nil
}

func mcpListCmd() *cobra.Command {
	var localOnly bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List shared MCP servers",
		Long: `List MCP servers available from your paired enrolled machine, or the servers
configured locally on this machine when not paired (or with --local).`,
		Example: `$ tunneler mcp list
$ tunneler mcp list --local`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			c, err := loadClient()
			if err != nil {
				return err
			}
			if !localOnly && c.state.Peer.Address != "" {
				peer, host, err := loadMCPPeer()
				if err != nil {
					return err
				}
				resp, err := mcpgateway.ListServers(ctx, peer)
				if err != nil {
					return wrapMCPPeerError(err, peer, host)
				}
				if outputJSON {
					result(resp, "")
					return nil
				}
				if len(resp.Servers) == 0 {
					fmt.Printf("No MCP servers configured on %s.\nRun \"tunneler mcp import\" or \"tunneler mcp add\" on %s.\n",
						printable(resp.AgentHost), printable(resp.AgentHost))
					return nil
				}
				w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
				fmt.Fprintln(w, "NAME\tTRANSPORT\tAUTH\tVIA")
				for _, s := range resp.Servers {
					via := resp.AgentHost
					if s.URLHost != "" {
						via = fmt.Sprintf("%s (%s)", resp.AgentHost, s.URLHost)
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
						printable(s.Name), printable(s.Transport), printable(s.AuthStatus), printable(via))
				}
				w.Flush()
				return nil
			}

			cfgStore, oauthMgr, err := loadLocalMCPStores()
			if err != nil {
				return err
			}
			cfg, err := cfgStore.Load(ctx)
			if err != nil {
				return err
			}
			gw := &mcpgateway.Gateway{ConfigStore: cfgStore, OAuth: oauthMgr}
			servers := gw.CatalogFromConfig(ctx, cfg)
			if outputJSON {
				result(map[string]any{
					"source":  "local",
					"path":    cfgStore.Path(),
					"servers": servers,
				}, "")
				return nil
			}
			if len(servers) == 0 {
				fmt.Printf("No local MCP servers configured in %s.\nRun \"tunneler mcp import\" or \"tunneler mcp add\" to add servers.\n", printable(cfgStore.Path()))
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(w, "NAME\tTRANSPORT\tAUTH\tTARGET")
			for _, s := range servers {
				raw := cfg.MCPServers[s.Name]
				target := raw.URL
				if raw.Kind() == "stdio" {
					target = strings.TrimSpace(raw.Command + " " + strings.Join(raw.Args, " "))
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
					printable(s.Name), printable(s.Transport), printable(s.AuthStatus), printable(target))
			}
			w.Flush()
			return nil
		},
	}
	cmd.Flags().BoolVar(&localOnly, "local", false, "list locally configured MCP servers in mcp.json instead of querying a paired machine")
	return cmd
}

func mcpConnectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "connect <name>",
		Short: "Bridge an enrolled MCP server over stdio",
		Long: `Connect stdin/stdout to a named MCP server hosted on your paired enrolled
machine over pinned mutual TLS.

AI clients (Claude Code, Codex, Cursor, Claude Desktop) invoke this command
automatically after you run "tunneler mcp sync".`,
		Example: `$ tunneler mcp connect linear
$ tunneler mcp connect datadog`,
		Args: usage(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := mcpgateway.ValidateName(name); err != nil {
				return usageError{err}
			}
			peer, host, err := loadMCPPeer()
			if err != nil {
				return err
			}
			if err := mcpgateway.ConnectStdio(cmd.Context(), peer, name, os.Stdin, os.Stdout); err != nil {
				return wrapMCPPeerError(err, peer, host)
			}
			return nil
		},
	}
}

func mcpProxyCmd() *cobra.Command {
	var listenAddr string
	var allowNonLoopback bool
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Expose enrolled MCP servers locally over Streamable HTTP",
		Long: `Start a local Streamable HTTP proxy on this machine that forwards each
/mcp/<name> endpoint to your paired enrolled machine over pinned mutual TLS.

Point any HTTP-capable MCP client at http://127.0.0.1:41921/mcp/<name>, or run
"tunneler mcp sync --proxy http://127.0.0.1:41921" to configure your clients.`,
		Example: `$ tunneler mcp proxy
$ tunneler mcp proxy --listen 127.0.0.1:41921`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if err := validateLoopbackListen(listenAddr, allowNonLoopback); err != nil {
				return usageError{err}
			}
			peer, host, err := loadMCPPeer()
			if err != nil {
				return err
			}
			proxy, err := mcpgateway.NewLocalProxy(peer)
			if err != nil {
				return err
			}
			defer proxy.Close()

			ln, err := net.Listen("tcp", listenAddr)
			if err != nil {
				return err
			}
			defer ln.Close()

			httpSrv := &http.Server{
				Handler:           proxy.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() {
				<-ctx.Done()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shutdownCtx)
			}()

			baseURL := "http://" + ln.Addr().String()
			var serverLines strings.Builder
			var serverPayload []map[string]string
			if list, err := mcpgateway.ListServers(ctx, peer); err == nil {
				if list.AgentHost != "" {
					host = list.AgentHost
				}
				for _, s := range list.Servers {
					u := baseURL + "/mcp/" + url.PathEscape(s.Name)
					fmt.Fprintf(&serverLines, "  %-18s %s (%s)\n", printable(s.Name), u, printable(s.AuthStatus))
					serverPayload = append(serverPayload, map[string]string{
						"name":        s.Name,
						"url":         u,
						"transport":   s.Transport,
						"auth_status": s.AuthStatus,
					})
				}
			}

			body := fmt.Sprintf("Proxying MCP servers from %s on %s\n", printable(host), baseURL)
			if serverLines.Len() > 0 {
				body += "\n" + serverLines.String()
			} else {
				body += fmt.Sprintf("\n  Catalog: %s/mcp\n", baseURL)
			}
			body += "\nPress Ctrl-C to stop."

			result(map[string]any{
				"event":   "listening",
				"listen":  ln.Addr().String(),
				"url":     baseURL,
				"via":     host,
				"servers": serverPayload,
			}, body)

			err = httpSrv.Serve(ln)
			if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
				return nil
			}
			return err
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", fmt.Sprintf("127.0.0.1:%d", mcpgateway.DefaultProxyPort), "local address to listen on")
	cmd.Flags().BoolVar(&allowNonLoopback, "allow-non-loopback", false, "allow binding to a non-loopback address (no auth on local proxy)")
	return cmd
}

func validateLoopbackListen(addr string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: %w", addr, err)
	}
	if allowNonLoopback {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("refusing to bind unauthenticated local MCP proxy to non-loopback address %q (pass --allow-non-loopback to override)", addr)
	}
	return nil
}

func mcpSyncCmd() *cobra.Command {
	var targets []string
	var filePath string
	var proxyURL string
	var tunnelerBin string
	var dryRun bool
	var force bool

	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Configure local AI clients for enrolled MCPs",
		Long: `Query your paired enrolled machine for all configured MCP servers and write
ready-to-use entries into your local AI clients (Claude Code, Codex, Cursor,
Claude Desktop, and Antigravity).

Unrelated client settings and your own local MCP servers are preserved.
Previously synced entries removed on the enrolled machine are pruned.`,
		Example: `$ tunneler mcp sync
$ tunneler mcp sync --target claude,codex,antigravity
$ tunneler mcp sync --proxy http://127.0.0.1:41921
$ tunneler mcp sync --dry-run`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			peer, host, err := loadMCPPeer()
			if err != nil {
				return err
			}
			resp, err := mcpgateway.ListServers(ctx, peer)
			if err != nil {
				return wrapMCPPeerError(err, peer, host)
			}

			if proxyURL != "" {
				u, err := url.Parse(strings.TrimSpace(proxyURL))
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return usageError{fmt.Errorf("invalid --proxy URL %q", proxyURL)}
				}
			}

			bin := strings.TrimSpace(tunnelerBin)
			if bin == "" && proxyURL == "" {
				bin = resolveTunnelerBinary()
			}
			opts := mcpgateway.SyncOptions{
				TunnelerBin: bin,
				ProxyURL:    strings.TrimRight(strings.TrimSpace(proxyURL), "/"),
				Force:       force,
				DryRun:      dryRun,
			}

			var results []*mcpgateway.SyncResult
			if filePath != "" {
				r, err := mcpgateway.SyncToJSONFile(filePath, resp.Servers, opts)
				if err != nil {
					return err
				}
				results = append(results, r)
			} else {
				known, err := mcpgateway.KnownTools()
				if err != nil {
					return err
				}
				selected, err := selectTools(known, targets, false)
				if err != nil {
					return err
				}
				if len(selected) == 0 {
					return errors.New("no installed AI clients detected (pass --target claude|codex|cursor|claude-desktop|antigravity or --file <path>)")
				}
				for _, t := range selected {
					r, err := mcpgateway.SyncToTool(t, resp.Servers, opts)
					if err != nil {
						return fmt.Errorf("sync %s (%s): %w", t.Label, t.ConfigPath, err)
					}
					results = append(results, r)
				}
			}

			if outputJSON {
				result(map[string]any{
					"via":     resp.AgentHost,
					"dry_run": dryRun,
					"results": results,
				}, "")
				return nil
			}

			prefix := "Synced"
			if dryRun {
				prefix = "Dry run (no files modified) for"
			}
			fmt.Printf("%s %d MCP server(s) from %s:\n", prefix, len(resp.Servers), printable(resp.AgentHost))
			for _, r := range results {
				fmt.Printf("  %-15s %s  (+%d added, ~%d updated, -%d removed",
					printable(r.Tool), printable(r.Path), len(r.Added), len(r.Updated), len(r.Removed))
				if len(r.Skipped) > 0 {
					fmt.Printf(", %d skipped: %s", len(r.Skipped), printable(strings.Join(r.Skipped, ", ")))
				}
				fmt.Println(")")
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&targets, "target", nil, "clients to configure (claude, codex, cursor, claude-desktop, antigravity); defaults to auto-detected clients")
	cmd.Flags().StringVar(&filePath, "file", "", "write synced MCP entries into a specific JSON config file")
	cmd.Flags().StringVar(&proxyURL, "proxy", "", "point clients at a local \"tunneler mcp proxy\" URL instead of using the stdio shim")
	cmd.Flags().StringVar(&tunnelerBin, "tunneler-bin", "", "path to the tunneler binary to write in stdio client configs")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would change without modifying any files")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing non-tunneler MCP servers with the same name")
	return cmd
}

func mcpImportCmd() *cobra.Command {
	var fromTools []string
	var filePath string
	var overwrite bool
	var dryRun bool

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import MCP servers from local AI clients into tunneler",
		Long: `Import MCP server definitions from Claude Code, Codex, Cursor, Claude Desktop,
Antigravity, or a JSON file into ~/.config/tunneler/mcp.json so "tunneler serve"
shares them with your paired machines.

Changes take effect immediately on a running "tunneler serve".`,
		Example: `$ tunneler mcp import
$ tunneler mcp import --from claude,codex,antigravity
$ tunneler mcp import --file ./mcp.json`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			cfgStore, oauthMgr, err := loadLocalMCPStores()
			if err != nil {
				return err
			}

			incoming := map[string]mcpgateway.ServerConfig{}
			var sources []string
			var skippedInvalid []string

			if filePath != "" {
				imp, err := mcpgateway.ImportFromJSONFile(filePath)
				if err != nil {
					return err
				}
				sources = append(sources, imp.Path)
				for name, srv := range imp.Servers {
					incoming[name] = srv
				}
				skippedInvalid = append(skippedInvalid, imp.Skipped...)
			} else {
				known, err := mcpgateway.KnownTools()
				if err != nil {
					return err
				}
				selected, err := selectTools(known, fromTools, true)
				if err != nil {
					return err
				}
				if len(selected) == 0 {
					return errors.New("no AI client configs found to import (pass --from claude|codex|cursor|claude-desktop|antigravity or --file <path>)")
				}
				for _, t := range selected {
					imp, err := mcpgateway.ImportFromTool(t)
					if err != nil {
						if errors.Is(err, os.ErrNotExist) && len(fromTools) == 0 {
							continue
						}
						return fmt.Errorf("import %s (%s): %w", t.Label, t.ConfigPath, err)
					}
					sources = append(sources, fmt.Sprintf("%s (%s)", t.Label, t.ConfigPath))
					for name, srv := range imp.Servers {
						if _, exists := incoming[name]; !exists {
							incoming[name] = srv
						}
					}
					skippedInvalid = append(skippedInvalid, imp.Skipped...)
				}
			}

			if len(incoming) == 0 {
				result(map[string]any{
					"sources": sources,
					"added":   []string{},
					"updated": []string{},
					"skipped": skippedInvalid,
				}, "No MCP servers found to import.")
				return nil
			}

			var added, updated, skipped []string
			if dryRun {
				cur, err := cfgStore.Load(ctx)
				if err != nil {
					return err
				}
				names := make([]string, 0, len(incoming))
				for n := range incoming {
					names = append(names, n)
				}
				slices.Sort(names)
				for _, n := range names {
					if _, ok := cur.MCPServers[n]; ok {
						if overwrite {
							updated = append(updated, n)
						} else {
							skipped = append(skipped, n)
						}
					} else {
						added = append(added, n)
					}
				}
			} else {
				added, updated, skipped, err = cfgStore.Merge(ctx, incoming, overwrite)
				if err != nil {
					return err
				}
			}

			// Check if any imported HTTP servers lack static auth and tokens (hint tunneler mcp auth).
			var maybeOAuth []string
			for _, name := range append(append([]string(nil), added...), updated...) {
				srv := incoming[name]
				if srv.Kind() == "http" && !srv.HasStaticAuth() {
					if oauthMgr.AuthStatus(ctx, name, srv) != "authenticated" {
						maybeOAuth = append(maybeOAuth, name)
					}
				}
			}
			slices.Sort(maybeOAuth)

			var text strings.Builder
			if dryRun {
				fmt.Fprintf(&text, "Dry run (would update %s):\n", printable(cfgStore.Path()))
			} else {
				fmt.Fprintf(&text, "Updated %s:\n", printable(cfgStore.Path()))
			}
			if len(added) > 0 {
				fmt.Fprintf(&text, "  Added (%d):   %s\n", len(added), printable(strings.Join(added, ", ")))
			}
			if len(updated) > 0 {
				fmt.Fprintf(&text, "  Updated (%d): %s\n", len(updated), printable(strings.Join(updated, ", ")))
			}
			if len(skipped) > 0 {
				fmt.Fprintf(&text, "  Kept (%d):    %s (pass --overwrite to replace)\n", len(skipped), printable(strings.Join(skipped, ", ")))
			}
			if len(maybeOAuth) > 0 && !dryRun {
				fmt.Fprintf(&text, "\nIf any HTTP server requires OAuth sign-in (%s), run:\n\n    tunneler mcp auth\n", printable(strings.Join(maybeOAuth, ", ")))
			}

			result(map[string]any{
				"path":    cfgStore.Path(),
				"sources": sources,
				"dry_run": dryRun,
				"added":   added,
				"updated": updated,
				"skipped": skipped,
			}, strings.TrimRight(text.String(), "\n"))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&fromTools, "from", nil, "clients to import from (claude, codex, cursor, claude-desktop, antigravity); defaults to all detected configs")
	cmd.Flags().StringVar(&filePath, "file", "", "import MCP servers from a specific JSON file")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace existing entries in mcp.json with the same name")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "preview what would be imported without writing mcp.json")
	return cmd
}

func mcpAddCmd() *cobra.Command {
	var rawURL string
	var transport string
	var headers []string
	var envVars []string
	var cwd string
	var desc string
	var clientID string
	var clientSecret string
	var scopes []string
	var redirectPort int

	cmd := &cobra.Command{
		Use:   "add <name> [--url URL | -- COMMAND [ARGS...]]",
		Short: "Add or update an MCP server on this machine",
		Long: `Add or update a shared MCP server in ~/.config/tunneler/mcp.json.

Changes take effect immediately on a running "tunneler serve".`,
		Example: `$ tunneler mcp add linear --url https://mcp.linear.app/mcp
$ tunneler mcp add datadog --url https://mcp.datadoghq.com/api/unstable/mcp-server/mcp --header "DD-API-KEY=..."
$ tunneler mcp add mongodb --env "MDB_MCP_CONNECTION_STRING=..." -- npx -y mongodb-mcp-server`,
		Args: usage(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := mcpgateway.ValidateName(name); err != nil {
				return usageError{err}
			}
			cmdArgs := args[1:]

			srv := mcpgateway.ServerConfig{
				URL:         strings.TrimSpace(rawURL),
				Transport:   strings.TrimSpace(transport),
				Cwd:         strings.TrimSpace(cwd),
				Description: strings.TrimSpace(desc),
			}
			if len(cmdArgs) > 0 {
				srv.Command = cmdArgs[0]
				if len(cmdArgs) > 1 {
					srv.Args = cmdArgs[1:]
				}
			}
			if len(headers) > 0 {
				m, err := parseKeyValueFlags(headers, "--header")
				if err != nil {
					return usageError{err}
				}
				srv.Headers = m
			}
			if len(envVars) > 0 {
				m, err := parseKeyValueFlags(envVars, "--env")
				if err != nil {
					return usageError{err}
				}
				srv.Env = m
			}
			if clientID != "" || clientSecret != "" || len(scopes) > 0 || redirectPort > 0 {
				srv.OAuth = &mcpgateway.OAuthConfig{
					ClientID:     strings.TrimSpace(clientID),
					ClientSecret: strings.TrimSpace(clientSecret),
					Scopes:       scopes,
					RedirectPort: redirectPort,
				}
			}
			if err := srv.Validate(); err != nil {
				return usageError{err}
			}

			cfgStore, _, err := loadLocalMCPStores()
			if err != nil {
				return err
			}
			if err := cfgStore.Set(cmd.Context(), name, srv); err != nil {
				return err
			}

			note := ""
			if srv.Kind() == "http" && !srv.HasStaticAuth() {
				note = fmt.Sprintf("\nIf %s uses OAuth, sign in on this machine with:\n\n    tunneler mcp auth %s", printable(name), printable(name))
			}
			result(map[string]any{
				"event":     "added",
				"name":      name,
				"transport": srv.EffectiveTransport(),
				"path":      cfgStore.Path(),
			}, fmt.Sprintf("Saved MCP server %q (%s) to %s.%s", printable(name), srv.EffectiveTransport(), printable(cfgStore.Path()), note))
			return nil
		},
	}
	cmd.Flags().StringVar(&rawURL, "url", "", "HTTP/Streamable HTTP/SSE URL of the MCP server")
	cmd.Flags().StringVar(&transport, "transport", "", "HTTP transport override: http or sse")
	cmd.Flags().StringArrayVar(&headers, "header", nil, "HTTP header to send upstream (KEY=VALUE, repeatable)")
	cmd.Flags().StringArrayVar(&envVars, "env", nil, "environment variable for stdio MCP server (KEY=VALUE, repeatable)")
	cmd.Flags().StringVar(&cwd, "cwd", "", "working directory for stdio MCP server")
	cmd.Flags().StringVar(&desc, "description", "", "optional short description")
	cmd.Flags().StringVar(&clientID, "client-id", "", "optional OAuth client_id (if server does not support dynamic client registration)")
	cmd.Flags().StringVar(&clientSecret, "client-secret", "", "optional OAuth client_secret")
	cmd.Flags().StringSliceVar(&scopes, "scope", nil, "optional OAuth scopes")
	cmd.Flags().IntVar(&redirectPort, "redirect-port", 0, "optional fixed loopback port for OAuth callback")
	return cmd
}

func mcpRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "remove <name>",
		Aliases: []string{"rm"},
		Short:   "Remove a shared MCP server from this machine",
		Args:    usage(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			cfgStore, oauthMgr, err := loadLocalMCPStores()
			if err != nil {
				return err
			}
			removed, err := cfgStore.Remove(cmd.Context(), name)
			if err != nil {
				return err
			}
			if !removed {
				return fmt.Errorf("no MCP server named %q in %s", name, cfgStore.Path())
			}
			_ = oauthMgr.Store.Delete(cmd.Context(), name)
			result(map[string]any{
				"event": "removed",
				"name":  name,
			}, fmt.Sprintf("Removed MCP server %q.", printable(name)))
			return nil
		},
	}
}

func mcpAuthCmd() *cobra.Command {
	var logout bool
	var all bool
	cmd := &cobra.Command{
		Use:   "auth [name]",
		Short: "Sign in to OAuth-protected MCP servers",
		Long: `Sign in to OAuth 2.1-protected remote MCP servers in your browser on this
enrolled machine. Tokens are stored locally (0600) and injected automatically
when paired machines use those MCP servers through "tunneler serve".

With no server name, checks all configured HTTP MCP servers without static
headers and signs into each one that requires OAuth.`,
		Example: `$ tunneler mcp auth
$ tunneler mcp auth linear
$ tunneler mcp auth linear --logout`,
		Args: usage(cobra.MaximumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfgStore, oauthMgr, err := loadLocalMCPStores()
			if err != nil {
				return err
			}
			cfg, err := cfgStore.Load(ctx)
			if err != nil {
				return err
			}

			if len(args) == 1 {
				name := args[0]
				if logout {
					if err := oauthMgr.Store.Delete(ctx, name); err != nil {
						return err
					}
					result(map[string]any{"event": "logged_out", "server": name},
						fmt.Sprintf("Cleared stored OAuth token for MCP server %q.", printable(name)))
					return nil
				}
				srv, ok := cfg.MCPServers[name]
				if !ok {
					return fmt.Errorf("no MCP server named %q in %s", name, cfgStore.Path())
				}
				if srv.Kind() != "http" {
					return usageError{fmt.Errorf("MCP server %q uses stdio, not HTTP OAuth", name)}
				}
				rec, err := oauthMgr.Login(ctx, name, srv, openBrowser, result)
				if err != nil {
					return err
				}
				result(map[string]any{
					"event":      "authenticated",
					"server":     name,
					"expires_at": rec.ExpiresAt,
					"renewable":  rec.RefreshToken != "",
				}, fmt.Sprintf("Signed in to MCP server %q.", printable(name)))
				return nil
			}

			if logout {
				return usageError{errors.New("specify a server name with --logout")}
			}

			// Discover which configured HTTP MCP servers need OAuth sign-in.
			names := make([]string, 0, len(cfg.MCPServers))
			for name, srv := range cfg.MCPServers {
				if srv.Disabled || srv.Kind() != "http" || srv.HasStaticAuth() {
					continue
				}
				names = append(names, name)
			}
			slices.Sort(names)

			var targets []string
			for _, name := range names {
				srv := cfg.MCPServers[name]
				if !all && oauthMgr.AuthStatus(ctx, name, srv) == "authenticated" {
					continue
				}
				needs := srv.OAuth != nil
				if !needs {
					if probed, perr := oauthMgr.NeedsAuth(ctx, srv); perr == nil && probed {
						needs = true
					}
				}
				if needs || all {
					targets = append(targets, name)
				}
			}

			if len(targets) == 0 {
				result(map[string]any{"event": "up_to_date", "authenticated": []string{}},
					"No MCP servers need OAuth sign-in right now.")
				return nil
			}

			var authedServers []string
			for _, name := range targets {
				srv := cfg.MCPServers[name]
				rec, err := oauthMgr.Login(ctx, name, srv, openBrowser, result)
				if err != nil {
					return fmt.Errorf("sign in to %q: %w", name, err)
				}
				authedServers = append(authedServers, name)
				if !outputJSON {
					expNote := ""
					if !rec.ExpiresAt.IsZero() {
						expNote = fmt.Sprintf(" (expires %s)", rec.ExpiresAt.Local().Format(time.TimeOnly))
					}
					fmt.Printf("Signed in to MCP server %q%s.\n", printable(name), expNote)
				}
			}
			if outputJSON {
				result(map[string]any{"event": "authenticated", "servers": authedServers}, "")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&logout, "logout", false, "clear the stored OAuth token for the named server")
	cmd.Flags().BoolVar(&all, "all", false, "re-authenticate all HTTP MCP servers even if already signed in")
	return cmd
}

func selectTools(known []mcpgateway.ToolInfo, requested []string, forImport bool) ([]mcpgateway.ToolInfo, error) {
	if len(requested) == 0 {
		if forImport {
			return mcpgateway.DetectToolsForImport(known), nil
		}
		return mcpgateway.DetectToolsForSync(known), nil
	}
	seen := map[string]bool{}
	var out []mcpgateway.ToolInfo
	for _, raw := range requested {
		matches := mcpgateway.FindTools(known, raw)
		if len(matches) == 0 {
			return nil, usageError{fmt.Errorf("unknown client %q (choose from: claude, codex, cursor, claude-desktop, antigravity)", raw)}
		}
		for _, t := range matches {
			if !seen[t.ConfigPath] {
				seen[t.ConfigPath] = true
				out = append(out, t)
			}
		}
	}
	return out, nil
}

func parseKeyValueFlags(items []string, flagName string) (map[string]string, error) {
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("%s must be KEY=VALUE, got %q", flagName, item)
		}
		out[k] = v
	}
	return out, nil
}

func resolveTunnelerBinary() string {
	if p, err := exec.LookPath("tunneler"); err == nil && p != "" {
		return p
	}
	if p, err := os.Executable(); err == nil && p != "" {
		return p
	}
	return "tunneler"
}
