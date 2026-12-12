package httpsroute

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	tailscaleV4Prefix = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleV6Prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// LocalTailscaleIPs inspects local network interfaces and returns all active
// Tailscale IPv4 (100.64.0.0/10) and IPv6 (fd7a:115c:a1e0::/48) addresses
// without shelling out to the tailscale CLI.
func LocalTailscaleIPs() []netip.Addr {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	for _, a := range ifAddrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !IsTailscaleIP(addr) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	return out
}

// IsTailscaleIP reports whether addr is in Tailscale's CGNAT IPv4 or ULA IPv6 range.
func IsTailscaleIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return tailscaleV4Prefix.Contains(addr) || tailscaleV6Prefix.Contains(addr)
}

// ForwarderOptions configures the stateless Tailscale-to-loopback TCP forwarder
// used by the macOS LaunchDaemon so unprivileged "tunneler serve" can receive
// port 443 traffic without running as root or modifying pf.conf.
type ForwarderOptions struct {
	Port            int
	Target          string
	RefreshInterval time.Duration
	DiscoverIPs     func() []netip.Addr
	Log             *slog.Logger
}

// ValidateForwarderTarget enforces that the forwarder only ever connects to a
// loopback host:port.
func ValidateForwarderTarget(target string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("invalid forwarder target %q: %w", target, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid forwarder target port %q", portStr)
	}
	if !IsLoopbackHost(host) {
		return fmt.Errorf("forwarder target %q must be a loopback address", target)
	}
	return nil
}

// RunForwarder listens on <tailscale-ip>:<port> for every local Tailscale IP
// and forwards raw TCP streams to opts.Target (a loopback address such as
// 127.0.0.1:15443) until ctx is canceled. Listeners are reconciled periodically
// so Tailscale interface changes and reboots are handled automatically.
func RunForwarder(ctx context.Context, opts ForwarderOptions) error {
	if opts.Port <= 0 {
		opts.Port = DefaultHTTPSPort
	}
	if strings.TrimSpace(opts.Target) == "" {
		opts.Target = DefaultFallbackListenAddr
	}
	if err := ValidateForwarderTarget(opts.Target); err != nil {
		return err
	}
	if opts.RefreshInterval <= 0 {
		opts.RefreshInterval = 5 * time.Second
	}
	if opts.DiscoverIPs == nil {
		opts.DiscoverIPs = func() []netip.Addr {
			ips := []netip.Addr{
				netip.AddrFrom4([4]byte{127, 0, 0, 1}),
				netip.MustParseAddr("::1"),
			}
			return append(ips, LocalTailscaleIPs()...)
		}
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	type activeListener struct {
		ln net.Listener
	}
	var (
		mu         sync.Mutex
		listeners  = make(map[string]*activeListener)
		lastErrLog = make(map[string]string)
		wg         sync.WaitGroup
	)

	closeAll := func() {
		mu.Lock()
		defer mu.Unlock()
		for addr, al := range listeners {
			_ = al.ln.Close()
			delete(listeners, addr)
		}
	}

	reconcile := func() {
		ips := opts.DiscoverIPs()
		want := make(map[string]struct{}, len(ips))
		for _, ip := range ips {
			want[net.JoinHostPort(ip.String(), strconv.Itoa(opts.Port))] = struct{}{}
		}

		mu.Lock()
		for addr, al := range listeners {
			if _, ok := want[addr]; !ok {
				_ = al.ln.Close()
				delete(listeners, addr)
				delete(lastErrLog, addr)
				opts.Log.Info("Stopped HTTPS port forwarder listener", "listen", addr)
			}
		}
		for addr := range want {
			if _, exists := listeners[addr]; exists {
				continue
			}
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				msg := err.Error()
				if lastErrLog[addr] != msg {
					lastErrLog[addr] = msg
					opts.Log.Warn("HTTPS port forwarder bind failed; will retry", "listen", addr, "error", err)
				}
				continue
			}
			delete(lastErrLog, addr)
			listeners[addr] = &activeListener{ln: ln}
			opts.Log.Info("HTTPS port forwarder listening", "listen", addr, "target", opts.Target)
			wg.Add(1)
			go func(l net.Listener, listenAddr string) {
				defer wg.Done()
				serveForwardListener(ctx, l, opts.Target, opts.Log)
				mu.Lock()
				if cur, ok := listeners[listenAddr]; ok && cur.ln == l {
					delete(listeners, listenAddr)
				}
				mu.Unlock()
			}(ln, addr)
		}
		mu.Unlock()
	}

	reconcile()
	ticker := time.NewTicker(opts.RefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			closeAll()
			wg.Wait()
			return nil
		case <-ticker.C:
			reconcile()
		}
	}
}

func serveForwardListener(ctx context.Context, ln net.Listener, target string, log *slog.Logger) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go spliceTCP(ctx, conn, target, log)
	}
}

func spliceTCP(ctx context.Context, client net.Conn, target string, log *slog.Logger) {
	defer client.Close()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		if log != nil {
			log.Debug("HTTPS forwarder dial target failed", "target", target, "error", err)
		}
		return
	}
	defer upstream.Close()

	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(upstream, client)
	go copyHalf(client, upstream)

	select {
	case <-done:
		// Wait briefly for the reverse direction to drain cleanly.
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}
}
