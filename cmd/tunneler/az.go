package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/azurepeer"
)

func azCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "az",
		Short:   "Share Azure CLI login across paired machines",
		GroupID: groupCore,
		Long: `Use your enrolled machine's Azure CLI ("az") login from a paired peer over Tailscale.

Your refresh token and OS broker credentials stay on your enrolled machine
running "tunneler serve". On a paired peer (already linked with
"tunneler auth login --via"), run once:

    tunneler az setup

This installs a lightweight "az" shim on your PATH and runs "az login --identity".
Whenever you run "az ...", the shim starts an ephemeral local loopback identity
proxy for the duration of that single command, fetches short-lived access tokens
for each requested Azure resource over mutual TLS, and exits cleanly with no
background daemon or shell environment variables required.

Set TUNNELER_AZ_BYPASS=1 to invoke the real "az" binary directly.`,
		Example: `$ tunneler az setup
$ tunneler az status
$ tunneler az exec -- account show
$ tunneler az uninstall`,
	}
	cmd.AddCommand(
		azSetupCmd(),
		azStatusCmd(),
		azUninstallCmd(),
		azExecCmd(),
	)
	return cmd
}

func loadAzurePeer() (authpeer.PeerConfig, string, error) {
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

func wrapAzurePeerError(err error, peer authpeer.PeerConfig, peerHost string) error {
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
		case authpeer.CodeAzureReauthRequired, authpeer.CodeAzureDisabled, authpeer.CodeAzureUnavailable:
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
		err:         fmt.Errorf("%w: cannot reach peer %s (%s): %w; make sure \"tunneler serve\" is running there", errPeerUnavailable, peerHost, peer.Address, err),
		peerCode:    "unreachable",
		peerHost:    peerHost,
		peerAddress: peer.Address,
	}
}

func azSetupCmd() *cobra.Command {
	var shimDir string
	var noShim bool
	var noLogin bool
	var binaryPath string

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Configure Azure CLI to use your peer's login",
		Long: `Configure Azure CLI ("az") on this machine to borrow short-lived access tokens
from your paired enrolled machine.

This command:
  1. Verifies your paired machine is serving Azure CLI tokens.
  2. Installs a small "az" shim into a user directory on your PATH.
  3. Runs "az login --identity" through Tunneler's ephemeral identity proxy
     and selects the same default subscription as your enrolled machine.`,
		Example: `$ tunneler az setup
$ tunneler az setup --shim-dir ~/.local/bin
$ tunneler az setup --no-shim`,
		Args: usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			peer, peerHost, err := loadAzurePeer()
			if err != nil {
				return err
			}

			// Verify peer Azure token serving works before modifying local state.
			initialTok, err := azurepeer.FetchToken(ctx, peer, azurepeer.DefaultARMResource)
			if err != nil {
				return wrapAzurePeerError(err, peer, peerHost)
			}
			if initialTok.AgentHost != "" {
				peerHost = initialTok.AgentHost
			}

			pathEnv := os.Getenv("PATH")
			realAz, err := azurepeer.FindRealAz(pathEnv)
			if err != nil {
				return fmt.Errorf("Azure CLI (az) was not found on PATH; install Azure CLI first (for example \"brew install azure-cli\")")
			}

			homeDir, _ := os.UserHomeDir()
			installedShim := ""
			shimActiveInPath := false
			if !noShim {
				tunnelerBin, err := resolveServiceBinary(binaryPath)
				if err != nil {
					return err
				}
				targetDir := strings.TrimSpace(shimDir)
				if targetDir == "" {
					targetDir, _ = azurepeer.ChooseShimDir(pathEnv, realAz, homeDir)
				}
				if targetDir == "" {
					return errors.New("could not determine a directory for the az shim; pass --shim-dir")
				}
				installedShim, err = azurepeer.InstallShim(targetDir, tunnelerBin, realAz)
				if err != nil {
					return err
				}
				shimActiveInPath = azurepeer.PathPrecedes(pathEnv, installedShim, realAz)
			}

			loggedIn := false
			if !noLogin {
				if err := runAzIdentityLogin(ctx, peer, peerHost, realAz, initialTok); err != nil {
					return err
				}
				loggedIn = true
			}

			profile := azurepeer.InspectAzureProfile(azurepeer.DefaultAzureConfigDir())

			var details strings.Builder
			fmt.Fprintf(&details, "Configured Azure CLI via %s\n", printable(peerHost))
			fmt.Fprintf(&details, "  Real az:       %s\n", printable(realAz))
			if installedShim != "" {
				shimState := installedShim
				if shimActiveInPath {
					shimState += " (active on PATH)"
				} else {
					shimState += " (not ahead of real az on PATH)"
				}
				fmt.Fprintf(&details, "  Shim:          %s\n", printable(shimState))
			}
			if loggedIn {
				subLabel := profile.SubscriptionName
				if subLabel != "" && profile.SubscriptionID != "" {
					subLabel = fmt.Sprintf("%s (%s)", subLabel, profile.SubscriptionID)
				} else if profile.SubscriptionID != "" {
					subLabel = profile.SubscriptionID
				} else {
					subLabel = "(no default subscription)"
				}
				fmt.Fprintf(&details, "  Subscription:  %s\n", printable(subLabel))
				if profile.TenantID != "" {
					fmt.Fprintf(&details, "  Tenant:        %s\n", printable(profile.TenantID))
				}
			}
			if installedShim != "" && !shimActiveInPath {
				fmt.Fprintf(&details, "\nAdd the shim directory ahead of %s in your PATH:\n\n    export PATH=\"%s:$PATH\"\n",
					printable(filepath.Dir(realAz)), printable(filepath.Dir(installedShim)))
			} else if installedShim != "" {
				details.WriteString("\nYou can now run \"az\" normally (for example: az account show).")
			} else {
				details.WriteString("\nRun Azure CLI commands via: tunneler az exec -- account show")
			}

			result(map[string]any{
				"event":               "azure_configured",
				"peer":                peerHost,
				"peer_address":        peer.Address,
				"real_az":             realAz,
				"shim_path":           installedShim,
				"shim_active_in_path": shimActiveInPath,
				"logged_in":           loggedIn,
				"profile":             profile,
			}, strings.TrimRight(details.String(), "\n"))
			return nil
		},
	}

	cmd.Flags().StringVar(&shimDir, "shim-dir", "", "directory in which to install the az shim (default: earliest user bin dir on PATH before real az)")
	cmd.Flags().BoolVar(&noShim, "no-shim", false, "skip installing the az shim (still logs az in for \"tunneler az exec\")")
	cmd.Flags().BoolVar(&noLogin, "no-login", false, "install the az shim without running \"az login --identity\"")
	cmd.Flags().StringVar(&binaryPath, "binary", "", "path to the tunneler binary to embed in the shim (default: current executable)")
	return cmd
}

func runAzIdentityLogin(ctx context.Context, peer authpeer.PeerConfig, peerHost, realAz string, initialTok *azurepeer.TokenResponse) error {
	var proxyErrMu sync.Mutex
	var proxyErr error
	fetch := func(reqCtx context.Context, resource string) (*azurepeer.TokenResponse, error) {
		if initialTok != nil && strings.EqualFold(strings.TrimRight(resource, "/"), strings.TrimRight(initialTok.Resource, "/")) &&
			time.Until(time.Unix(initialTok.ExpiresOn, 0)) > time.Minute {
			return initialTok, nil
		}
		tok, err := azurepeer.FetchToken(reqCtx, peer, resource)
		if err != nil {
			return nil, wrapAzurePeerError(err, peer, peerHost)
		}
		return tok, nil
	}
	proxy, err := azurepeer.StartMSIProxy(fetch, func(err error) {
		proxyErrMu.Lock()
		proxyErr = err
		proxyErrMu.Unlock()
	})
	if err != nil {
		return err
	}
	defer proxy.Close()

	env := proxy.Env(os.Environ())
	runLogin := func(extraArgs ...string) error {
		args := append([]string{"login", "--identity", "--output", "none"}, extraArgs...)
		cmd := exec.CommandContext(ctx, realAz, args...)
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			proxyErrMu.Lock()
			pe := proxyErr
			proxyErrMu.Unlock()
			if pe != nil {
				return pe
			}
			msg := strings.TrimSpace(stderr.String())
			if msg != "" {
				return fmt.Errorf("az login --identity failed: %s", msg)
			}
			return fmt.Errorf("az login --identity failed: %w", err)
		}
		return nil
	}

	if err := runLogin(); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no subscriptions found") {
			if retryErr := runLogin("--allow-no-subscriptions"); retryErr != nil {
				return retryErr
			}
		} else {
			return err
		}
	}

	// Align default subscription with the enrolled machine's active subscription.
	if initialTok != nil && initialTok.Subscription != "" {
		setCmd := exec.CommandContext(ctx, realAz, "account", "set", "--subscription", initialTok.Subscription)
		setCmd.Env = env
		_ = setCmd.Run()
	}
	return nil
}

func azStatusCmd() *cobra.Command {
	var noProbe bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show Azure CLI peer-sharing status on this machine",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			pathEnv := os.Getenv("PATH")
			homeDir, _ := os.UserHomeDir()
			realAz, realAzErr := azurepeer.FindRealAz(pathEnv)
			shims := azurepeer.FindInstalledShims(pathEnv, homeDir)
			profile := azurepeer.InspectAzureProfile(azurepeer.DefaultAzureConfigDir())

			shimPath := ""
			shimActive := false
			if len(shims) > 0 {
				shimPath = shims[0]
				shimActive = azurepeer.PathPrecedes(pathEnv, shimPath, realAz)
			}

			peer, peerHost, peerErr := loadAzurePeer()
			peerPaired := peerErr == nil
			peerStatus := "not paired"
			peerErrorMsg := ""
			var peerSub, peerTenant string
			if peerPaired {
				peerStatus = "paired"
				if !noProbe {
					probeCtx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
					tok, err := azurepeer.FetchToken(probeCtx, peer, azurepeer.DefaultARMResource)
					cancel()
					if err != nil {
						wrapped := wrapAzurePeerError(err, peer, peerHost)
						peerStatus = "error"
						peerErrorMsg = wrapped.Error()
					} else {
						peerStatus = "ready"
						peerSub = tok.Subscription
						peerTenant = tok.Tenant
						if tok.AgentHost != "" {
							peerHost = tok.AgentHost
						}
					}
				}
			}

			var b strings.Builder
			if peerPaired {
				fmt.Fprintf(&b, "Peer:          %s (%s) — %s\n", printable(peerHost), printable(peer.Address), peerStatus)
			} else {
				fmt.Fprintf(&b, "Peer:          not paired (run \"tunneler auth login --via <host>\")\n")
			}
			if peerErrorMsg != "" {
				fmt.Fprintf(&b, "Peer error:    %s\n", printable(peerErrorMsg))
			}
			if realAzErr == nil {
				fmt.Fprintf(&b, "Real az:       %s\n", printable(realAz))
			} else {
				b.WriteString("Real az:       not installed\n")
			}
			if shimPath != "" {
				state := "inactive (not ahead of real az on PATH)"
				if shimActive {
					state = "active on PATH"
				}
				fmt.Fprintf(&b, "Shim:          %s (%s)\n", printable(shimPath), state)
			} else {
				b.WriteString("Shim:          not installed (run \"tunneler az setup\")\n")
			}
			if profile.LoggedIn {
				mode := profile.UserType
				if profile.ManagedIdentity {
					mode = "managed identity (tunneler peer)"
				}
				sub := profile.SubscriptionName
				if sub != "" && profile.SubscriptionID != "" {
					sub = fmt.Sprintf("%s (%s)", sub, profile.SubscriptionID)
				} else if profile.SubscriptionID != "" {
					sub = profile.SubscriptionID
				}
				fmt.Fprintf(&b, "Azure profile: %s — %s", printable(mode), printable(orDash(sub)))
			} else {
				b.WriteString("Azure profile: not logged in")
			}

			result(map[string]any{
				"peer_paired":         peerPaired,
				"peer_host":           peerHost,
				"peer_address":        peer.Address,
				"peer_status":         peerStatus,
				"peer_error":          peerErrorMsg,
				"peer_subscription":   peerSub,
				"peer_tenant":         peerTenant,
				"real_az":             realAz,
				"shims":               shims,
				"shim_path":           shimPath,
				"shim_active_in_path": shimActive,
				"profile":             profile,
			}, b.String())
			return nil
		},
	}
	cmd.Flags().BoolVar(&noProbe, "no-probe", false, "skip live Azure token check against the paired peer")
	return cmd
}

func azUninstallCmd() *cobra.Command {
	var logout bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the Tunneler az shim from this machine",
		Args:  usage(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			pathEnv := os.Getenv("PATH")
			homeDir, _ := os.UserHomeDir()
			shims := azurepeer.FindInstalledShims(pathEnv, homeDir)

			var removed []string
			for _, p := range shims {
				ok, err := azurepeer.RemoveShim(p)
				if err != nil {
					return err
				}
				if ok {
					removed = append(removed, p)
				}
			}

			loggedOut := false
			profile := azurepeer.InspectAzureProfile(azurepeer.DefaultAzureConfigDir())
			if logout && profile.ManagedIdentity {
				if realAz, err := azurepeer.FindRealAz(pathEnv); err == nil {
					logoutCmd := exec.CommandContext(cmd.Context(), realAz, "logout")
					logoutCmd.Env = append(os.Environ(), azurepeer.BypassEnvVar+"=1")
					if err := logoutCmd.Run(); err == nil {
						loggedOut = true
					}
				}
			}

			if len(removed) == 0 {
				msg := "No Tunneler az shim found."
				if loggedOut {
					msg += " Logged out managed identity profile."
				}
				result(map[string]any{
					"event":      "azure_shim_not_installed",
					"removed":    []string{},
					"logged_out": loggedOut,
				}, msg)
				return nil
			}

			var b strings.Builder
			fmt.Fprintf(&b, "Removed Tunneler az shim: %s", printable(strings.Join(removed, ", ")))
			if loggedOut {
				b.WriteString("\nLogged out managed identity Azure CLI profile.")
			} else if profile.ManagedIdentity {
				b.WriteString("\nRun \"az logout\" (or re-run with --logout) to clear the managed identity profile.")
			}
			result(map[string]any{
				"event":      "azure_shim_removed",
				"removed":    removed,
				"logged_out": loggedOut,
			}, b.String())
			return nil
		},
	}
	cmd.Flags().BoolVar(&logout, "logout", false, "also run \"az logout\" if logged in with a managed identity profile")
	return cmd
}

func azExecCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:                "exec [--] [az-args...]",
		Short:              "Run az using your paired peer's Azure login",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 && args[0] == "--" {
				args = args[1:]
			}

			realAz, err := azurepeer.FindRealAz(os.Getenv("PATH"))
			if err != nil {
				return fmt.Errorf("Azure CLI (az) was not found on PATH; install Azure CLI first")
			}

			if os.Getenv(azurepeer.BypassEnvVar) == "1" {
				return execAzProcess(cmd.Context(), realAz, args, os.Environ())
			}

			peer, peerHost, err := loadAzurePeer()
			if err != nil {
				return err
			}

			var errMu sync.Mutex
			lastPrinted := ""
			proxy, err := azurepeer.StartMSIProxy(func(reqCtx context.Context, resource string) (*azurepeer.TokenResponse, error) {
				tok, fetchErr := azurepeer.FetchToken(reqCtx, peer, resource)
				if fetchErr != nil {
					return nil, wrapAzurePeerError(fetchErr, peer, peerHost)
				}
				return tok, nil
			}, func(fetchErr error) {
				msg := fetchErr.Error()
				errMu.Lock()
				shouldPrint := msg != lastPrinted
				lastPrinted = msg
				errMu.Unlock()
				if shouldPrint {
					fmt.Fprintf(os.Stderr, "tunneler: %s\n", printable(msg))
				}
			})
			if err != nil {
				return err
			}
			defer proxy.Close()

			return execAzProcess(cmd.Context(), realAz, args, proxy.Env(os.Environ()))
		},
	}
	return cmd
}

func execAzProcess(ctx context.Context, realAz string, args, env []string) error {
	c := exec.CommandContext(ctx, realAz, args...)
	c.Env = env
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}
