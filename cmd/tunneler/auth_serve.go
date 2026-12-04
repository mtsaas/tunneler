package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

func agentStatePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tunneler", "agent.json"), nil
}

func authServeCmd() *cobra.Command {
	var listenAddr string
	var allowNonTailscale bool
	var noInteractive bool

	cmd := &cobra.Command{
		Use:     "serve",
		Aliases: []string{"agent"},
		Short:   "Serve ID tokens to paired machines over Tailscale",
		Long: `Serve short-lived ID tokens to paired machines over your Tailnet.

Run this on an enrolled machine that can sign in with your identity provider.
Unenrolled machines on the same Tailnet can then run "tunneler auth login --via"
to borrow short-lived ID tokens while keeping your refresh token strictly on
this machine.

By default this server listens only on this machine's Tailscale IP and requires
mutual TLS with pinned Ed25519 keys. First-time peers are approved either
interactively with a matching verification code or with a one-time pairing
token from "tunneler auth serve pair".`,
		Example: `$ tunneler auth serve
$ tunneler auth serve pair --name build-box-01
$ tunneler auth serve peers
$ tunneler auth serve revoke build-box-01`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAuthServe(cmd.Context(), listenAddr, allowNonTailscale, noInteractive)
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", "", fmt.Sprintf("address to listen on (default: local Tailscale IP on port %d)", authpeer.DefaultPort))
	cmd.Flags().BoolVar(&allowNonTailscale, "allow-non-tailscale", false, "allow binding to a non-Tailscale, non-loopback address")
	cmd.Flags().BoolVar(&noInteractive, "no-interactive", false, "disable interactive approval prompts and require codes from \"tunneler auth serve pair\"")

	cmd.AddCommand(authServePairCmd(), authServePeersCmd(), authServeRevokeCmd())
	return cmd
}

func runAuthServe(ctx context.Context, listenAddr string, allowNonTailscale, noInteractive bool) error {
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
	if err := authpeer.ValidateListenAddr(listenAddr, allowNonTailscale); err != nil {
		return usageError{err}
	}

	c, err := loadClient()
	if err != nil {
		return err
	}
	if c.state.Peer.Address != "" {
		return errors.New("cannot run \"tunneler auth serve\" using a peer-delegated login; sign in directly on this machine with \"tunneler auth login\"")
	}
	loggedIn := false
	if c.Server != "" {
		if _, err := c.tokenWithMinValidity(ctx, peerTokenRefreshWindow); err == nil {
			loggedIn = true
		} else if errors.Is(err, errNotLoggedIn) && !noInteractive && interactive() {
			if c, err = authed(ctx); err != nil {
				return err
			}
			loggedIn = true
		}
	}

	storePath, err := agentStatePath()
	if err != nil {
		return err
	}
	store := authpeer.NewStore(storePath)
	localHostname, _ := os.Hostname()
	tsSelf := authpeer.TailscaleSelf()
	addrInfo := authpeer.ResolveAgentAddress(listenAddr, tsSelf, localHostname)

	var approve func(context.Context, authpeer.ApprovalRequest) (bool, error)
	if !noInteractive && interactive() {
		approve = interactiveApprover()
	}

	srv := &authpeer.Server{
		Store:    store,
		Hostname: addrInfo.DisplayHost,
		Log:      log,
		CurrentServer: func(context.Context) (string, error) {
			fresh, err := loadClient()
			if err != nil {
				return "", err
			}
			if fresh.state.Peer.Address != "" {
				return "", nil
			}
			return fresh.Server, nil
		},
		TokenProvider: func(reqCtx context.Context) (string, string, time.Time, error) {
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
		},
		Approve: approve,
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

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	actualAddr := ln.Addr().String()
	addrInfo = authpeer.ResolveAgentAddress(actualAddr, tsSelf, localHostname)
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
		viaPrompt = "On an unenrolled machine on your Tailnet, run:"
	}
	primaryVia := ""
	if len(addrInfo.Via) > 0 {
		primaryVia = addrInfo.Via[0]
	}
	statusNote := ""
	if !loggedIn {
		statusNote = "\n  Login:        not logged in yet (run \"tunneler auth login\" in another terminal)"
	}
	result(map[string]any{
		"event":              "listening",
		"listen":             actualAddr,
		"hostname":           addrInfo.DisplayHost,
		"via":                primaryVia,
		"via_addresses":      addrInfo.Via,
		"server":             c.Server,
		"logged_in":          loggedIn,
		"server_fingerprint": fp,
		"pairing_mode":       mode,
	}, fmt.Sprintf(
		"Serving auth on %s (%s)\n"+
			"  Coordinator:  %s%s\n"+
			"  Fingerprint:  %s\n"+
			"  Pairing:      %s\n\n"+
			"%s\n\n"+
			"%s\n\n"+
			"Press Ctrl-C to stop.",
		actualAddr, printable(addrInfo.DisplayHost), printable(orDash(c.Server)), statusNote, authpeer.ShortFingerprint(fp), mode, viaPrompt, viaLines.String(),
	))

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
		fmt.Fprintf(os.Stderr, "\nPairing request from %q (%s)\n  Verification code: %s\nApprove this machine to use your tunneler login? [y/N]: ",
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

func authServePairCmd() *cobra.Command {
	var name string
	var address string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Create a one-time pairing token",
		Long: `Create a one-time pairing token for an unenrolled machine.

Works even when "tunneler auth serve" is already running in another terminal or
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

func authServePeersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "peers",
		Short: "List machines paired with this machine",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			storePath, err := agentStatePath()
			if err != nil {
				return err
			}
			peers, err := authpeer.NewStore(storePath).ListPeers(cmd.Context())
			if err != nil {
				return err
			}
			if outputJSON {
				if peers == nil {
					peers = []authpeer.TrustedPeer{}
				}
				result(peers, "")
				return nil
			}
			if len(peers) == 0 {
				fmt.Println("No paired machines.")
				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tUSER@HOST\tTAILSCALE\tAPPROVED\tLAST USED")
			for _, p := range peers {
				userHost := p.Hostname
				if p.Username != "" && p.Hostname != "" {
					userHost = p.Username + "@" + p.Hostname
				}
				ts := p.TailscaleNode
				if ts == "" {
					ts = "-"
				}
				lastUsed := "-"
				if !p.LastUsedAt.IsZero() {
					lastUsed = p.LastUsedAt.Local().Format(time.DateTime)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					printable(p.ID), printable(p.Name), printable(orDash(userHost)),
					printable(ts), p.ApprovedAt.Local().Format(time.DateTime), lastUsed)
			}
			w.Flush()
			return nil
		},
	}
}

func authServeRevokeCmd() *cobra.Command {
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
			}, fmt.Sprintf("Revoked paired machine %s (%s). It can no longer renew tokens.", printable(removed.Name), printable(removed.ID)))
			return nil
		},
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
