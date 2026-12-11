package portmirror

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
)

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		raw        string
		wantStart  int
		wantEnd    int
		wantLocal  int
		wantErr    bool
		wantString string
	}{
		{raw: "9222", wantStart: 9222, wantEnd: 9222, wantLocal: 0, wantString: "9222"},
		{raw: "5000-5999", wantStart: 5000, wantEnd: 5999, wantLocal: 0, wantString: "5000-5999"},
		{raw: "15432:5432", wantStart: 5432, wantEnd: 5432, wantLocal: 15432, wantString: "15432:5432"},
		{raw: "5432:5432", wantStart: 5432, wantEnd: 5432, wantLocal: 0, wantString: "5432"},
		{raw: " 3000 - 3010 ", wantStart: 3000, wantEnd: 3010, wantLocal: 0, wantString: "3000-3010"},
		{raw: "15000-15999:5000-5999", wantStart: 5000, wantEnd: 5999, wantLocal: 15000, wantString: "15000-15999:5000-5999"},
		{raw: "5000-5999:5000-5999", wantStart: 5000, wantEnd: 5999, wantLocal: 0, wantString: "5000-5999"},
		{raw: "", wantErr: true},
		{raw: "0", wantErr: true},
		{raw: "70000", wantErr: true},
		{raw: "5999-5000", wantErr: true},
		{raw: "15432:5000-5010", wantErr: true},
		{raw: "15000-15005:5000-5010", wantErr: true},
		{raw: "abc", wantErr: true},
		{raw: "1:2:3", wantErr: true},
	}

	for _, tc := range tests {
		sp, ep, lp, err := ParsePortSpec(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParsePortSpec(%q) = (%d,%d,%d,nil), want error", tc.raw, sp, ep, lp)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParsePortSpec(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if sp != tc.wantStart || ep != tc.wantEnd || lp != tc.wantLocal {
			t.Errorf("ParsePortSpec(%q) = (%d,%d,%d), want (%d,%d,%d)", tc.raw, sp, ep, lp, tc.wantStart, tc.wantEnd, tc.wantLocal)
		}
		r := Rule{Peer: "studio", StartPort: sp, EndPort: ep, LocalPort: lp}
		if got := r.Display(); got != tc.wantString {
			t.Errorf("Rule.Display() = %q, want %q", got, tc.wantString)
		}
	}
}

func TestConfigStoreCRUD(t *testing.T) {
	ctx := context.Background()
	store := NewConfigStore(filepath.Join(t.TempDir(), "ports.json"))

	cfg, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("Load missing file: %v", err)
	}
	if len(cfg.Rules) != 0 {
		t.Fatalf("expected empty rules, got %d", len(cfg.Rules))
	}

	cfg1, err := store.AddRules(ctx,
		Rule{Peer: "studio", StartPort: 5000, EndPort: 5999},
		Rule{Peer: "studio", StartPort: 9222, EndPort: 9222},
		Rule{Peer: "studio", StartPort: 5000, EndPort: 5000, Exclude: true},
	)
	if err != nil {
		t.Fatalf("AddRules: %v", err)
	}
	if len(cfg1.Rules) != 3 || cfg1.Revision == "" {
		t.Fatalf("unexpected cfg1: %+v", cfg1)
	}

	// Deduplicates identical rule.
	cfg2, err := store.AddRules(ctx, Rule{Peer: "STUDIO", StartPort: 9222, EndPort: 9222})
	if err != nil {
		t.Fatalf("AddRules duplicate: %v", err)
	}
	if len(cfg2.Rules) != 3 {
		t.Fatalf("expected 3 deduplicated rules, got %d", len(cfg2.Rules))
	}
	if cfg2.Revision == cfg1.Revision {
		t.Fatalf("expected revision to advance")
	}

	// Remove one rule.
	removed, cfg3, err := store.RemoveRules(ctx, "studio", []Rule{{StartPort: 9222, EndPort: 9222}}, false)
	if err != nil || removed != 1 || len(cfg3.Rules) != 2 {
		t.Fatalf("RemoveRules single: removed=%d len=%d err=%v", removed, len(cfg3.Rules), err)
	}

	// Remove all remaining rules for studio.
	removed, cfg4, err := store.RemoveRules(ctx, "studio", nil, true)
	if err != nil || removed != 2 || len(cfg4.Rules) != 0 {
		t.Fatalf("RemoveRules all: removed=%d len=%d err=%v", removed, len(cfg4.Rules), err)
	}
}

func TestParseLsofListenOutput(t *testing.T) {
	sample := strings.Join([]string{
		"p100",
		"ctunneler",
		"n127.0.0.1:41920",
		"p200",
		"cnode",
		"n127.0.0.1:5173",
		"n[::1]:5173",
		"n192.168.1.50:8080",
		"n127.0.0.1:5173->127.0.0.1:54321",
		"p300",
		"cControlCenter",
		"n*:5000",
		"p400",
		"cMy\\x20Server",
		"n[::]:8888",
	}, "\n")

	raw := ParseLsofListenOutput(strings.NewReader(sample), 100)
	got := NormalizeListeners(raw, nil)
	if len(got) != 3 {
		t.Fatalf("got %d listeners (%+v), want 3", len(got), got)
	}
	if got[0].Port != 5000 || got[0].Process != "ControlCenter" || !IsSystemNoiseProcess(got[0].Process) {
		t.Errorf("got[0] = %+v, want port 5000 ControlCenter", got[0])
	}
	if got[1].Port != 5173 || got[1].Process != "node" || got[1].Family != "" {
		t.Errorf("got[1] = %+v, want port 5173 node dual-family", got[1])
	}
	if got[2].Port != 8888 || got[2].Process != "My Server" {
		t.Errorf("got[2] = %+v, want port 8888 'My Server'", got[2])
	}
}

func TestParseProcNetTCP(t *testing.T) {
	// Format 127.0.0.1 and 10.0.0.1 in host byte order as Linux /proc/net/tcp does.
	loopbackU32 := binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})
	lanU32 := binary.NativeEndian.Uint32([]byte{10, 0, 0, 1})

	v4 := fmt.Sprintf(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: %08X:1388 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0 0\n"+
			"   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 23456 1 0 0\n"+
			"   2: %08X:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0 0\n"+
			"   3: %08X:2710 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 45678 1 0 0\n",
		loopbackU32, lanU32, loopbackU32,
	)

	entries := ParseProcNetTCP(strings.NewReader(v4), false)
	if len(entries) != 2 {
		t.Fatalf("ParseProcNetTCP v4 got %+v, want 2 entries", entries)
	}
	if entries[0].Port != 5000 || entries[0].Inode != "12345" {
		t.Errorf("entries[0] = %+v, want port 5000 inode 12345", entries[0])
	}
	if entries[1].Port != 8080 || entries[1].Inode != "23456" {
		t.Errorf("entries[1] = %+v, want port 8080 inode 23456", entries[1])
	}

	// IPv6 :: (wildcard) listening on port 3000 (0x0BB8).
	v6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0 0\n"
	entries6 := ParseProcNetTCP(strings.NewReader(v6), true)
	if len(entries6) != 1 || entries6[0].Port != 3000 || entries6[0].Inode != "99999" {
		t.Fatalf("ParseProcNetTCP v6 got %+v, want port 3000 inode 99999", entries6)
	}
}

func TestPIDWatcherExit(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("native PID watcher not implemented on this OS")
	}

	exited := make(chan struct{}, 1)
	w, err := NewPIDWatcher(func() {
		select {
		case exited <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatalf("NewPIDWatcher: %v", err)
	}
	defer w.Close()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "ping -n 10 127.0.0.1 >nul")
	} else {
		cmd = exec.Command("sleep", "10")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	w.SetPIDs([]int{cmd.Process.Pid})

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	_ = cmd.Wait()

	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PIDWatcher exit notification")
	}
}

// allocFreePorts finds n unused loopback TCP ports and releases them so the
// test can assign them as simulated remote/local mirror ports.
func allocFreePorts(t *testing.T, n int) []int {
	t.Helper()
	lns := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("allocFreePorts: %v", err)
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	return ports
}

func startEchoServer(t *testing.T, prefix string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startEchoServer: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err != nil && n == 0 {
					return
				}
				_, _ = conn.Write([]byte(prefix + string(buf[:n])))
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func roundTripTCP(port int, msg string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		return "", err
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func waitForState(t *testing.T, statePath string, desc string, pred func(RuntimeState) bool) RuntimeState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last RuntimeState
	for time.Now().Before(deadline) {
		st, ok, err := ReadRuntimeState(statePath)
		if err == nil && ok {
			last = st
			if pred(st) {
				return st
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; last state: %+v", desc, last)
	return last
}

func TestEndToEndMirroring(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	remoteAuthStore := authpeer.NewStore(filepath.Join(tmp, "remote-agent.json"))
	localAuthStore := authpeer.NewStore(filepath.Join(tmp, "local-agent.json"))
	portsCfgStore := NewConfigStore(filepath.Join(tmp, "ports.json"))
	statePath := filepath.Join(tmp, "ports-state.json")

	// Start two real backend echo servers on ephemeral ports.
	echoRangePort, stopEchoRange := startEchoServer(t, "range:")
	defer stopEchoRange()
	echoSinglePort, stopEchoSingle := startEchoServer(t, "single:")
	defer stopEchoSingle()

	// Pick free ports that simulate remote range listeners and local remap port.
	free := allocFreePorts(t, 4)
	simRangePort := free[0]
	simNoisePort := free[1]
	simExcludedPort := free[2]
	localRemapPort := free[3]

	// Simulated remote listener table controlled by the test.
	var listMu sync.Mutex
	simListeners := []ListenerInfo{
		{Port: simNoisePort, PID: 1001, Process: "ControlCenter"},
		{Port: simExcludedPort, PID: 1002, Process: "node"},
	}
	setSimListeners := func(list []ListenerInfo) {
		listMu.Lock()
		simListeners = list
		listMu.Unlock()
	}

	// Build remote portmirror.Server + authpeer.Server.
	pmServer := &Server{
		PollInterval:          40 * time.Millisecond,
		KeepaliveInterval:     2 * time.Second,
		DisableContainerWatch: true,
		ListListeners: func(context.Context) ([]ListenerInfo, error) {
			listMu.Lock()
			defer listMu.Unlock()
			return cloneListeners(simListeners), nil
		},
		DialLocal: func(dialCtx context.Context, port int, _ string) (net.Conn, error) {
			var d net.Dialer
			switch port {
			case simRangePort:
				return d.DialContext(dialCtx, "tcp4", fmt.Sprintf("127.0.0.1:%d", echoRangePort))
			case echoSinglePort:
				return d.DialContext(dialCtx, "tcp4", fmt.Sprintf("127.0.0.1:%d", echoSinglePort))
			default:
				return nil, fmt.Errorf("no test target for port %d", port)
			}
		},
	}
	defer pmServer.Close()

	authSrv := &authpeer.Server{
		Store:        remoteAuthStore,
		Hostname:     "mac-studio",
		DisableAuth:  true,
		PortsHandler: pmServer,
	}
	tlsCfg, remoteFP, err := authSrv.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("remote TLSConfig: %v", err)
	}
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen remote: %v", err)
	}
	httpSrv := &http.Server{Handler: authSrv.Handler()}
	go func() {
		_ = httpSrv.Serve(tls.NewListener(rawLn, tlsCfg))
	}()
	defer httpSrv.Close()
	remoteAddr := rawLn.Addr().String()

	// Mutual pairing between local and remote stores.
	_, _, localFP, err := localAuthStore.EnsureIdentityPEM(ctx, "macbook-pro")
	if err != nil {
		t.Fatalf("local EnsureIdentityPEM: %v", err)
	}
	if _, err := remoteAuthStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "macbook-pro",
		Fingerprint: localFP,
	}); err != nil {
		t.Fatalf("remote AddPeer: %v", err)
	}
	if _, err := localAuthStore.AddPeer(ctx, authpeer.TrustedPeer{
		Name:        "mac-studio",
		Fingerprint: remoteFP,
		Address:     remoteAddr,
	}); err != nil {
		t.Fatalf("local AddPeer: %v", err)
	}

	// Start local Manager.
	mgr := &Manager{
		ConfigStore:           portsCfgStore,
		AuthStore:             localAuthStore,
		StatePath:             statePath,
		SelfHostname:          "macbook-pro",
		ReloadInterval:        30 * time.Millisecond,
		ConflictRetryInterval: 80 * time.Millisecond,
	}
	mgrDone := make(chan struct{})
	go func() {
		defer close(mgrDone)
		_ = mgr.Run(ctx)
	}()
	defer func() {
		cancel()
		<-mgrDone
	}()

	// 1. Add a remapped single-port rule (eagerly bound immediately) + a range rule + an exclusion.
	minRange := min(simRangePort, min(simNoisePort, simExcludedPort))
	maxRange := max(simRangePort, max(simNoisePort, simExcludedPort))
	cfg, err := portsCfgStore.AddRules(ctx,
		Rule{Peer: "mac-studio", StartPort: echoSinglePort, EndPort: echoSinglePort, LocalPort: localRemapPort},
		Rule{Peer: "mac-studio", StartPort: minRange, EndPort: maxRange},
		Rule{Peer: "mac-studio", StartPort: simExcludedPort, EndPort: simExcludedPort, Exclude: true},
	)
	if err != nil {
		t.Fatalf("AddRules: %v", err)
	}

	// Wait until single-port remap is bound and peer SSE stream is connected.
	st := waitForState(t, statePath, "single port mirrored & peer connected", func(s RuntimeState) bool {
		if s.Revision != cfg.Revision {
			return false
		}
		connected := len(s.Peers) == 1 && s.Peers[0].Connected
		hasSingle := false
		for _, m := range s.Mirrors {
			if m.LocalPort == localRemapPort && m.Status == "mirrored" {
				hasSingle = true
			}
		}
		return connected && hasSingle
	})

	// Neither ControlCenter (noise) nor simExcludedPort should have been mirrored.
	for _, m := range st.Mirrors {
		if m.LocalPort == simNoisePort {
			t.Fatalf("ControlCenter noise port %d should not be mirrored", simNoisePort)
		}
		if m.LocalPort == simExcludedPort {
			t.Fatalf("excluded port %d should not be mirrored", simExcludedPort)
		}
	}

	// Verify real TCP traffic flows through the remapped single-port mirror!
	reply, err := roundTripTCP(localRemapPort, "hello-single")
	if err != nil {
		t.Fatalf("roundTripTCP single remap: %v", err)
	}
	if reply != "single:hello-single" {
		t.Fatalf("single remap reply = %q, want %q", reply, "single:hello-single")
	}

	// 2. Simulate a conflict on simRangePort BEFORE it appears on the remote peer.
	blocker, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", simRangePort))
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}

	// Now advertise simRangePort on the remote peer.
	setSimListeners([]ListenerInfo{
		{Port: simNoisePort, PID: 1001, Process: "ControlCenter"},
		{Port: simExcludedPort, PID: 1002, Process: "node"},
		{Port: simRangePort, PID: 1003, Process: "dotnet"},
	})

	// Manager should report a conflict without crashing.
	waitForState(t, statePath, "range port conflict reported", func(s RuntimeState) bool {
		for _, m := range s.Mirrors {
			if m.LocalPort == simRangePort && m.Status == "conflict" && m.Process == "dotnet" {
				return true
			}
		}
		return false
	})

	// Release the local conflict; Manager should automatically recover and mirror it.
	_ = blocker.Close()
	waitForState(t, statePath, "range port recovered from conflict", func(s RuntimeState) bool {
		for _, m := range s.Mirrors {
			if m.LocalPort == simRangePort && m.Status == "mirrored" && m.Process == "dotnet" {
				return true
			}
		}
		return false
	})

	// Verify real TCP traffic flows through the auto-mirrored range port!
	reply, err = roundTripTCP(simRangePort, "hello-range")
	if err != nil {
		t.Fatalf("roundTripTCP range: %v", err)
	}
	if reply != "range:hello-range" {
		t.Fatalf("range reply = %q, want %q", reply, "range:hello-range")
	}

	// Verify BoundPorts reports both mirrored local ports for loop prevention.
	bound := mgr.BoundPorts()
	if !bound[localRemapPort] || !bound[simRangePort] {
		t.Fatalf("BoundPorts() = %v, want %d and %d", bound, localRemapPort, simRangePort)
	}

	// 3. Stop the remote listener and confirm local mirror tears down automatically.
	setSimListeners(nil)
	waitForState(t, statePath, "range port torn down after remote exit", func(s RuntimeState) bool {
		for _, m := range s.Mirrors {
			if m.LocalPort == simRangePort {
				return false
			}
		}
		return true
	})

	// Dialing the torn-down port should now fail.
	if _, err := roundTripTCP(simRangePort, "should-fail"); err == nil {
		t.Fatalf("expected dial to torn-down port %d to fail", simRangePort)
	}

	// 4. Remove all rules via ConfigStore and confirm single-port mirror tears down cleanly.
	if _, _, err := portsCfgStore.RemoveRules(ctx, "mac-studio", nil, true); err != nil {
		t.Fatalf("RemoveRules all: %v", err)
	}
	waitForState(t, statePath, "all mirrors removed", func(s RuntimeState) bool {
		return len(s.Mirrors) == 0 && len(s.Peers) == 0
	})
}

func TestApplyOffsetAndOffsetRangeMirror(t *testing.T) {
	// Unit checks for ApplyOffset.
	if lp, err := ApplyOffset(5000, 5999, 0, 10000); err != nil || lp != 15000 {
		t.Fatalf("ApplyOffset(+10000) = (%d, %v), want (15000, nil)", lp, err)
	}
	if lp, err := ApplyOffset(5000, 5999, 0, -1000); err != nil || lp != 4000 {
		t.Fatalf("ApplyOffset(-1000) = (%d, %v), want (4000, nil)", lp, err)
	}
	if _, err := ApplyOffset(5432, 5432, 15432, 100); err == nil {
		t.Fatal("expected error combining --offset with explicit local:remote")
	}
	if _, err := ApplyOffset(60000, 65000, 0, 1000); err == nil {
		t.Fatal("expected error when offset exceeds 65535")
	}
	if _, err := ApplyOffset(100, 200, 0, -100); err == nil {
		t.Fatal("expected error when negative offset drops below 1")
	}

	// End-to-end Manager test: remote port in [simRemote-2, simRemote+2] shifted to local port simLocal.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	remoteAuthStore := authpeer.NewStore(filepath.Join(dir, "remote-agent.json"))
	localAuthStore := authpeer.NewStore(filepath.Join(dir, "local-agent.json"))
	portsCfgStore := NewConfigStore(filepath.Join(dir, "ports.json"))
	statePath := filepath.Join(dir, "ports-state.json")

	echoPort, stopEcho := startEchoServer(t, "offset:")
	defer stopEcho()
	simRemote := 5432
	simLocal := allocFreePorts(t, 1)[0]
	offset := simLocal - simRemote

	pmServer := &Server{
		PollInterval:          40 * time.Millisecond,
		KeepaliveInterval:     2 * time.Second,
		DisableContainerWatch: true,
		ListListeners: func(context.Context) ([]ListenerInfo, error) {
			return []ListenerInfo{{Port: simRemote, PID: 2001, Process: "postgres"}}, nil
		},
		DialLocal: func(dialCtx context.Context, port int, _ string) (net.Conn, error) {
			if port != simRemote {
				return nil, fmt.Errorf("unexpected remote port %d", port)
			}
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp4", fmt.Sprintf("127.0.0.1:%d", echoPort))
		},
	}
	defer pmServer.Close()

	authSrv := &authpeer.Server{
		Store:        remoteAuthStore,
		Hostname:     "mac-studio",
		DisableAuth:  true,
		PortsHandler: pmServer,
	}
	tlsCfg, remoteFP, err := authSrv.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	httpSrv := &http.Server{Handler: authSrv.Handler()}
	go func() { _ = httpSrv.Serve(tls.NewListener(rawLn, tlsCfg)) }()
	defer httpSrv.Close()

	_, _, localFP, err := localAuthStore.EnsureIdentityPEM(ctx, "macbook-pro")
	if err != nil {
		t.Fatalf("EnsureIdentityPEM: %v", err)
	}
	if _, err := remoteAuthStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "macbook-pro", Fingerprint: localFP}); err != nil {
		t.Fatalf("remote AddPeer: %v", err)
	}
	if _, err := localAuthStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "mac-studio", Fingerprint: remoteFP, Address: rawLn.Addr().String()}); err != nil {
		t.Fatalf("local AddPeer: %v", err)
	}

	localStart, err := ApplyOffset(simRemote-2, simRemote+2, 0, offset)
	if err != nil {
		t.Fatalf("ApplyOffset: %v", err)
	}
	if _, err := portsCfgStore.AddRules(ctx, Rule{
		Peer:      "mac-studio",
		StartPort: simRemote - 2,
		EndPort:   simRemote + 2,
		LocalPort: localStart,
	}); err != nil {
		t.Fatalf("AddRules: %v", err)
	}

	mgr := &Manager{
		ConfigStore:           portsCfgStore,
		AuthStore:             localAuthStore,
		StatePath:             statePath,
		SelfHostname:          "macbook-pro",
		ReloadInterval:        30 * time.Millisecond,
		ConflictRetryInterval: 80 * time.Millisecond,
	}
	mgrDone := make(chan struct{})
	go func() {
		defer close(mgrDone)
		_ = mgr.Run(ctx)
	}()
	defer func() {
		cancel()
		<-mgrDone
	}()

	waitForState(t, statePath, "offset range port mirrored", func(s RuntimeState) bool {
		for _, m := range s.Mirrors {
			if m.LocalPort == simLocal && m.RemotePort == simRemote && m.Status == "mirrored" && m.Process == "postgres" {
				return true
			}
		}
		return false
	})

	reply, err := roundTripTCP(simLocal, "hello-offset")
	if err != nil {
		t.Fatalf("roundTripTCP(%d): %v", simLocal, err)
	}
	if reply != "offset:hello-offset" {
		t.Fatalf("reply = %q, want %q", reply, "offset:hello-offset")
	}
}

func TestParseLocalPortQuery(t *testing.T) {
	valid := []struct {
		raw  string
		want int
	}{
		{"5173", 5173},
		{" 5432 ", 5432},
		{":5173", 5173},
		{"localhost:5173", 5173},
		{"LOCALHOST:8080", 8080},
		{"127.0.0.1:5173", 5173},
		{"[::1]:5173", 5173},
	}
	for _, tc := range valid {
		got, err := ParseLocalPortQuery(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("ParseLocalPortQuery(%q) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"0",
		"70000",
		"5000-5999",
		"15432:5432",
		"10.0.0.5:5173",
		"example.com:5173",
		"abc",
		"localhost:",
	}
	for _, raw := range invalid {
		if got, err := ParseLocalPortQuery(raw); err == nil {
			t.Errorf("ParseLocalPortQuery(%q) = (%d, nil), want error", raw, got)
		}
	}
}

func TestResolvePortAndRuleMappings(t *testing.T) {
	pm := PeerMirrors{
		Hostname:  "clarks-mbp",
		Connected: true,
		Rules: []Rule{
			{Peer: "mac-studio", StartPort: 5000, EndPort: 5999, LocalPort: 15000},
			{Peer: "mac-studio", StartPort: 5000, EndPort: 5000, Exclude: true},
			{Peer: "mac-studio", StartPort: 5432, EndPort: 5432, LocalPort: 25432},
			{Peer: "mac-studio", StartPort: 41900, EndPort: 41950},
		},
		Mirrors: []ActiveMirror{
			{Peer: "mac-studio", LocalPort: 15173, RemotePort: 5173, Process: "node", Rule: "15000-15999:5000-5999", Status: "mirrored"},
			{Peer: "mac-studio", LocalPort: 15200, RemotePort: 5200, Process: "python", Rule: "15000-15999:5000-5999", Status: "conflict", Error: "address already in use"},
			{Peer: "mac-studio", LocalPort: 25432, RemotePort: 5432, Process: "postgres", Rule: "25432:5432", Status: "mirrored"},
		},
	}

	// 1. Active mirrored range port -> single active mapping, not duplicated as configured.
	got := ResolvePort("macbook-pro", "id1", pm, 5173)
	if len(got) != 1 || got[0].PeerPort != 15173 || got[0].PeerListen != "localhost:15173" || got[0].Status != "mirrored" || !got[0].Active || got[0].Process != "node" {
		t.Fatalf("ResolvePort(5173) = %+v", got)
	}

	// 2. Range port not yet listening -> configured mapping with shifted peer_port.
	got = ResolvePort("macbook-pro", "id1", pm, 5174)
	if len(got) != 1 || got[0].PeerPort != 15174 || got[0].PeerListen != "localhost:15174" || got[0].Status != "configured" || got[0].Active {
		t.Fatalf("ResolvePort(5174) = %+v", got)
	}

	// 3. Excluded port -> excluded status with no peer port.
	got = ResolvePort("macbook-pro", "id1", pm, 5000)
	if len(got) != 1 || got[0].Status != "excluded" || got[0].PeerPort != 0 || got[0].Active {
		t.Fatalf("ResolvePort(5000) = %+v", got)
	}

	// 4. Conflicted mirror -> conflict status, active=false, error preserved.
	got = ResolvePort("macbook-pro", "id1", pm, 5200)
	if len(got) != 1 || got[0].Status != "conflict" || got[0].PeerPort != 15200 || got[0].Active || got[0].Error == "" {
		t.Fatalf("ResolvePort(5200) = %+v", got)
	}

	// 5. Port covered by BOTH explicit remap (25432) and offset range (15432) when range isn't bound yet.
	got = ResolvePort("macbook-pro", "id1", pm, 5432)
	if len(got) != 2 || got[0].PeerPort != 15432 || got[0].Status != "configured" || got[1].PeerPort != 25432 || got[1].Status != "mirrored" || !got[1].Active {
		t.Fatalf("ResolvePort(5432) = %+v", got)
	}

	// 6. Reserved tunneler port inside range -> skipped (not mirrored).
	got = ResolvePort("macbook-pro", "id1", pm, 41920)
	if len(got) != 0 {
		t.Fatalf("ResolvePort(41920) = %+v, want empty", got)
	}

	// 7. Unmapped port -> empty.
	got = ResolvePort("macbook-pro", "id1", pm, 8080)
	if len(got) != 0 {
		t.Fatalf("ResolvePort(8080) = %+v, want empty", got)
	}

	// 8. RuleMappings exposes caller-perspective local/peer bounds and offset.
	rules := RuleMappings("macbook-pro", "id1", pm)
	if len(rules) != 4 {
		t.Fatalf("RuleMappings len = %d, want 4: %+v", len(rules), rules)
	}
	foundOffsetRange := false
	for _, rm := range rules {
		if rm.Type == "range" && rm.LocalStart == 5000 && rm.LocalEnd == 5999 {
			if rm.PeerStart != 15000 || rm.PeerEnd != 15999 || rm.Offset != 10000 {
				t.Fatalf("unexpected offset range RuleMapping: %+v", rm)
			}
			foundOffsetRange = true
		}
	}
	if !foundOffsetRange {
		t.Fatalf("missing offset range rule in %+v", rules)
	}
}

func TestFetchPeerMirrorsEndToEndIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	studioStore := authpeer.NewStore(filepath.Join(dir, "studio-agent.json"))
	otherStore := authpeer.NewStore(filepath.Join(dir, "other-agent.json"))
	mbpStore := authpeer.NewStore(filepath.Join(dir, "mbp-agent.json"))
	mbpPortsCfg := NewConfigStore(filepath.Join(dir, "mbp-ports.json"))
	mbpStatePath := filepath.Join(dir, "mbp-ports-state.json")

	// Start Mac Studio's portmirror.Server advertising one listener on simRemote.
	simRemote := 5173
	free := allocFreePorts(t, 2)
	simLocalOnMBP := free[0]
	otherLocalOnMBP := free[1]
	offset := simLocalOnMBP - simRemote

	studioPM := &Server{
		Hostname:              "mac-studio",
		PollInterval:          40 * time.Millisecond,
		KeepaliveInterval:     2 * time.Second,
		DisableContainerWatch: true,
		ListListeners: func(context.Context) ([]ListenerInfo, error) {
			return []ListenerInfo{{Port: simRemote, PID: 3001, Process: "vite"}}, nil
		},
	}
	defer studioPM.Close()
	studioAuth := &authpeer.Server{
		Store:        studioStore,
		Hostname:     "mac-studio",
		DisableAuth:  true,
		PortsHandler: studioPM,
	}
	studioTLS, studioFP, err := studioAuth.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("studio TLSConfig: %v", err)
	}
	studioLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("studio listen: %v", err)
	}
	studioHTTP := &http.Server{Handler: studioAuth.Handler()}
	go func() { _ = studioHTTP.Serve(tls.NewListener(studioLn, studioTLS)) }()
	defer studioHTTP.Close()

	// Create Other peer's identity.
	otherCert, otherKey, otherFP, err := otherStore.EnsureIdentityPEM(ctx, "other-box")
	if err != nil {
		t.Fatalf("other EnsureIdentityPEM: %v", err)
	}
	studioCert, studioKey, _, err := studioStore.EnsureIdentityPEM(ctx, "mac-studio")
	if err != nil {
		t.Fatalf("studio EnsureIdentityPEM: %v", err)
	}

	// Start MacBook Pro's Manager + Server + authpeer.Server.
	mbpMgr := &Manager{
		ConfigStore:           mbpPortsCfg,
		AuthStore:             mbpStore,
		StatePath:             mbpStatePath,
		SelfHostname:          "macbook-pro",
		ReloadInterval:        30 * time.Millisecond,
		ConflictRetryInterval: 80 * time.Millisecond,
	}
	mbpPM := &Server{
		Hostname:              "macbook-pro",
		IgnorePorts:           mbpMgr.BoundPorts,
		MirrorsForPeer:        mbpMgr.MirrorsForPeer,
		DisableContainerWatch: true,
	}
	defer mbpPM.Close()
	mbpAuth := &authpeer.Server{
		Store:        mbpStore,
		Hostname:     "macbook-pro",
		DisableAuth:  true,
		PortsHandler: mbpPM,
	}
	mbpTLS, mbpFP, err := mbpAuth.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("mbp TLSConfig: %v", err)
	}
	mbpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mbp listen: %v", err)
	}
	mbpHTTP := &http.Server{Handler: mbpAuth.Handler()}
	go func() { _ = mbpHTTP.Serve(tls.NewListener(mbpLn, mbpTLS)) }()
	defer mbpHTTP.Close()

	// Mutual pairing: MBP <-> Studio, MBP <-> Other.
	if _, err := studioStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "macbook-pro", Fingerprint: mbpFP, Address: mbpLn.Addr().String()}); err != nil {
		t.Fatalf("studio AddPeer: %v", err)
	}
	if _, err := mbpStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "mac-studio", Fingerprint: studioFP, Address: studioLn.Addr().String()}); err != nil {
		t.Fatalf("mbp AddPeer(studio): %v", err)
	}
	if _, err := mbpStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "other-box", Fingerprint: otherFP, Address: "127.0.0.1:1"}); err != nil {
		t.Fatalf("mbp AddPeer(other): %v", err)
	}

	// Configure rules on MBP for BOTH mac-studio and other-box.
	localStart, err := ApplyOffset(simRemote-5, simRemote+5, 0, offset)
	if err != nil {
		t.Fatalf("ApplyOffset: %v", err)
	}
	if _, err := mbpPortsCfg.AddRules(ctx,
		Rule{Peer: "mac-studio", StartPort: simRemote - 5, EndPort: simRemote + 5, LocalPort: localStart},
		Rule{Peer: "mac-studio", StartPort: simRemote - 1, EndPort: simRemote - 1, Exclude: true},
		Rule{Peer: "other-box", StartPort: 9000, EndPort: 9000, LocalPort: otherLocalOnMBP},
	); err != nil {
		t.Fatalf("AddRules: %v", err)
	}

	mgrDone := make(chan struct{})
	go func() {
		defer close(mgrDone)
		_ = mbpMgr.Run(ctx)
	}()
	defer func() {
		cancel()
		<-mgrDone
	}()

	waitForState(t, mbpStatePath, "studio offset port mirrored on mbp", func(s RuntimeState) bool {
		for _, m := range s.Mirrors {
			if m.LocalPort == simLocalOnMBP && m.RemotePort == simRemote && m.Status == "mirrored" && m.Process == "vite" {
				return true
			}
		}
		return false
	})

	// 1. Mac Studio queries MBP's /v1/ports/mirrors -> sees ONLY Mac Studio's rules & mirrors.
	studioView, err := FetchPeerMirrors(ctx, authpeer.PeerConfig{
		Address:           mbpLn.Addr().String(),
		ServerFingerprint: mbpFP,
		ClientCertPEM:     studioCert,
		ClientKeyPEM:      studioKey,
	})
	if err != nil {
		t.Fatalf("FetchPeerMirrors(studio): %v", err)
	}
	if studioView.Unsupported || !studioView.Connected || studioView.Hostname != "macbook-pro" {
		t.Fatalf("unexpected studioView header: %+v", studioView)
	}
	if len(studioView.Rules) != 2 {
		t.Fatalf("studioView.Rules len = %d, want 2: %+v", len(studioView.Rules), studioView.Rules)
	}
	for _, r := range studioView.Rules {
		if r.Peer != "mac-studio" {
			t.Fatalf("studioView leaked rule for %q: %+v", r.Peer, r)
		}
	}
	if len(studioView.Mirrors) != 1 || studioView.Mirrors[0].LocalPort != simLocalOnMBP || studioView.Mirrors[0].RemotePort != simRemote {
		t.Fatalf("studioView.Mirrors = %+v, want single mirror %d->%d", studioView.Mirrors, simRemote, simLocalOnMBP)
	}

	// Resolve active port and inactive-in-range port from studioView.
	activeRes := ResolvePort("macbook-pro", "mbp1", *studioView, simRemote)
	if len(activeRes) != 1 || activeRes[0].PeerPort != simLocalOnMBP || !activeRes[0].Active || activeRes[0].Process != "vite" {
		t.Fatalf("ResolvePort(active) = %+v", activeRes)
	}
	inactiveRes := ResolvePort("macbook-pro", "mbp1", *studioView, simRemote+1)
	if len(inactiveRes) != 1 || inactiveRes[0].PeerPort != simLocalOnMBP+1 || inactiveRes[0].Status != "configured" || inactiveRes[0].Active {
		t.Fatalf("ResolvePort(inactive in range) = %+v", inactiveRes)
	}
	excludedRes := ResolvePort("macbook-pro", "mbp1", *studioView, simRemote-1)
	if len(excludedRes) != 1 || excludedRes[0].Status != "excluded" {
		t.Fatalf("ResolvePort(excluded) = %+v", excludedRes)
	}

	// 2. Other-box queries MBP's /v1/ports/mirrors -> sees ONLY other-box's rule/mirror, never mac-studio's!
	otherView, err := FetchPeerMirrors(ctx, authpeer.PeerConfig{
		Address:           mbpLn.Addr().String(),
		ServerFingerprint: mbpFP,
		ClientCertPEM:     otherCert,
		ClientKeyPEM:      otherKey,
	})
	if err != nil {
		t.Fatalf("FetchPeerMirrors(other): %v", err)
	}
	if len(otherView.Rules) != 1 || otherView.Rules[0].Peer != "other-box" || otherView.Rules[0].StartPort != 9000 {
		t.Fatalf("otherView.Rules = %+v, want only other-box:9000", otherView.Rules)
	}
	for _, m := range otherView.Mirrors {
		if m.Peer != "other-box" {
			t.Fatalf("otherView leaked mirror for %q: %+v", m.Peer, m)
		}
	}

	// 3. Peer running with --no-ports (PortsHandler == nil) returns Unsupported=true.
	noPortsStore := authpeer.NewStore(filepath.Join(dir, "noports-agent.json"))
	noPortsAuth := &authpeer.Server{Store: noPortsStore, Hostname: "old-peer", DisableAuth: true}
	npTLS, npFP, err := noPortsAuth.TLSConfig(ctx)
	if err != nil {
		t.Fatalf("noPorts TLSConfig: %v", err)
	}
	if _, err := noPortsStore.AddPeer(ctx, authpeer.TrustedPeer{Name: "mac-studio", Fingerprint: studioFP}); err != nil {
		t.Fatalf("noPorts AddPeer: %v", err)
	}
	npLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("noPorts listen: %v", err)
	}
	npHTTP := &http.Server{Handler: noPortsAuth.Handler()}
	go func() { _ = npHTTP.Serve(tls.NewListener(npLn, npTLS)) }()
	defer npHTTP.Close()

	npView, err := FetchPeerMirrors(ctx, authpeer.PeerConfig{
		Address:           npLn.Addr().String(),
		ServerFingerprint: npFP,
		ClientCertPEM:     studioCert,
		ClientKeyPEM:      studioKey,
	})
	if err != nil || !npView.Unsupported {
		t.Fatalf("FetchPeerMirrors(--no-ports) = (%+v, %v), want Unsupported=true", npView, err)
	}
}

func TestRuleShortIDAndLegacyLoad(t *testing.T) {
	r1 := Rule{Peer: "studio", StartPort: 1025, EndPort: 22900, LocalPort: 31025}
	r1Upper := Rule{Peer: "STUDIO", StartPort: 1025, EndPort: 22900, LocalPort: 31025}
	if r1.ShortID() != r1Upper.ShortID() {
		t.Fatalf("ShortID should be case-insensitive on peer: %q vs %q", r1.ShortID(), r1Upper.ShortID())
	}
	if !strings.HasPrefix(r1.ShortID(), "rule_") || len(r1.ShortID()) != 11 {
		t.Fatalf("unexpected ShortID format: %q", r1.ShortID())
	}

	rSame := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000}
	rSameExplicit := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000, LocalPort: 5000}
	rExclude := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000, Exclude: true}
	rOtherPeer := Rule{Peer: "linux", StartPort: 5000, EndPort: 5000}
	if rSame.ShortID() != rSameExplicit.ShortID() {
		t.Fatalf("canonical 1:1 rule should have identical ShortID: %q vs %q", rSame.ShortID(), rSameExplicit.ShortID())
	}
	if rSame.ShortID() == rExclude.ShortID() {
		t.Fatalf("mirror and exclude on same port should have distinct ShortIDs: %q", rSame.ShortID())
	}
	if rSame.ShortID() == rOtherPeer.ShortID() {
		t.Fatalf("rules on different peers should have distinct ShortIDs: %q", rSame.ShortID())
	}

	// Legacy ports.json without "id" field automatically gets ID populated on Load.
	cfgPath := filepath.Join(t.TempDir(), "ports.json")
	legacy := `{"rules":[{"peer":"studio","start_port":1025,"end_port":22900,"local_port":31025}],"revision":"rev1"}`
	if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
		t.Fatalf("WriteFile legacy ports.json: %v", err)
	}
	cfg, err := NewConfigStore(cfgPath).Load(context.Background())
	if err != nil {
		t.Fatalf("Load legacy ports.json: %v", err)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].ID != r1.ShortID() {
		t.Fatalf("loaded legacy rule ID = %q, want %q", cfg.Rules[0].ID, r1.ShortID())
	}
}

func TestMatchRemoveTarget(t *testing.T) {
	offsetRange := Rule{Peer: "studio", StartPort: 1025, EndPort: 22900, LocalPort: 31025}
	plainRange := Rule{Peer: "studio", StartPort: 5000, EndPort: 5999}
	offsetRangeSameRemote := Rule{Peer: "studio", StartPort: 5000, EndPort: 5999, LocalPort: 15000}
	remapA := Rule{Peer: "studio", StartPort: 5432, EndPort: 5432, LocalPort: 15432}
	remapB := Rule{Peer: "studio", StartPort: 5432, EndPort: 5432, LocalPort: 25432}
	remapChain := Rule{Peer: "studio", StartPort: 6432, EndPort: 6432, LocalPort: 5432}
	mirror5000 := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000}
	excl5000 := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000, Exclude: true}
	otherPeer9222 := Rule{Peer: "linux", StartPort: 9222, EndPort: 9222}
	studio9222 := Rule{Peer: "studio", StartPort: 9222, EndPort: 9222}

	mustTarget := func(raw string) RemoveTarget {
		t.Helper()
		target, err := ParseRemoveTarget(raw)
		if err != nil {
			t.Fatalf("ParseRemoveTarget(%q): %v", raw, err)
		}
		return target
	}

	// Invalid targets fail parsing.
	for _, bad := range []string{"", "rule_", "rule_a", "rule_zzzz", "not-a-port", "123456"} {
		if _, err := ParseRemoveTarget(bad); err == nil {
			t.Errorf("ParseRemoveTarget(%q) succeeded, want error", bad)
		}
	}

	// Bare 6-char hex containing a letter parses as a rule ID.
	if target := mustTarget("4f8a2c"); target.RuleID != "rule_4f8a2c" {
		t.Fatalf("ParseRemoveTarget(4f8a2c).RuleID = %q, want rule_4f8a2c", target.RuleID)
	}

	// Exact rule ID, uppercase rule ID, and unique prefix match unambiguously.
	offsetID := offsetRange.ShortID()
	for _, raw := range []string{offsetID, strings.ToUpper(offsetID), offsetID[:8]} {
		got, amb := MatchRemoveTarget([]Rule{offsetRange, plainRange, remapA}, mustTarget(raw))
		if amb || len(got) != 1 || got[0].Key() != offsetRange.Key() {
			t.Errorf("MatchRemoveTarget(by ID %q) = (%+v, %v), want [offsetRange], false", raw, got, amb)
		}
	}

	// Rule ID unambiguously selects one rule even when ports match across peers or mirror/exclude.
	got, amb := MatchRemoveTarget([]Rule{studio9222, otherPeer9222}, mustTarget(otherPeer9222.ShortID()))
	if amb || len(got) != 1 || got[0].Key() != otherPeer9222.Key() {
		t.Fatalf("MatchRemoveTarget(cross-peer ID) = (%+v, %v), want otherPeer9222", got, amb)
	}
	got, amb = MatchRemoveTarget([]Rule{mirror5000, excl5000}, mustTarget(excl5000.ShortID()))
	if amb || len(got) != 1 || got[0].Key() != excl5000.Key() {
		t.Fatalf("MatchRemoveTarget(exclude ID) = (%+v, %v), want excl5000", got, amb)
	}

	// Offset range matched by remote range, local range, and explicit local:remote.
	for _, raw := range []string{"1025-22900", "31025-52900", "31025-52900:1025-22900"} {
		got, amb := MatchRemoveTarget([]Rule{offsetRange}, mustTarget(raw))
		if amb || len(got) != 1 || got[0].Key() != offsetRange.Key() {
			t.Errorf("MatchRemoveTarget(offsetRange, %q) = (%+v, %v), want [offsetRange], false", raw, got, amb)
		}
	}

	// Single ports inside a range and wrong explicit local:remote do NOT match.
	for _, raw := range []string{"5373", "35373", "1025-22900:1025-22900", "rule_deadbe"} {
		got, amb := MatchRemoveTarget([]Rule{offsetRange}, mustTarget(raw))
		if amb || len(got) != 0 {
			t.Errorf("MatchRemoveTarget(offsetRange, %q) = (%+v, %v), want empty", raw, got, amb)
		}
	}

	// Exact 1:1 rule takes precedence over remapped rule sharing the same remote range.
	got, amb = MatchRemoveTarget([]Rule{plainRange, offsetRangeSameRemote}, mustTarget("5000-5999"))
	if amb || len(got) != 1 || got[0].Key() != plainRange.Key() {
		t.Fatalf("exact 1:1 precedence = (%+v, %v), want plainRange", got, amb)
	}
	// Local range still unambiguously selects the offset rule.
	got, amb = MatchRemoveTarget([]Rule{plainRange, offsetRangeSameRemote}, mustTarget("15000-15999"))
	if amb || len(got) != 1 || got[0].Key() != offsetRangeSameRemote.Key() {
		t.Fatalf("local range match = (%+v, %v), want offsetRangeSameRemote", got, amb)
	}

	// Two remapped rules sharing the same remote port -> ambiguous on remote, unambiguous on local or ID.
	got, amb = MatchRemoveTarget([]Rule{remapA, remapB}, mustTarget("5432"))
	if !amb || len(got) != 2 {
		t.Fatalf("ambiguous remote match = (%+v, %v), want 2 matches, ambiguous=true", got, amb)
	}
	got, amb = MatchRemoveTarget([]Rule{remapA, remapB}, mustTarget("15432"))
	if amb || len(got) != 1 || got[0].Key() != remapA.Key() {
		t.Fatalf("local port match = (%+v, %v), want remapA", got, amb)
	}

	// Remote of one rule equals local of another -> ambiguous.
	got, amb = MatchRemoveTarget([]Rule{remapA, remapChain}, mustTarget("5432"))
	if !amb || len(got) != 2 {
		t.Fatalf("cross remote/local match = (%+v, %v), want 2 matches, ambiguous=true", got, amb)
	}

	// Same port mirrored on two peers -> ambiguous without --from or rule ID.
	got, amb = MatchRemoveTarget([]Rule{studio9222, otherPeer9222}, mustTarget("9222"))
	if !amb || len(got) != 2 {
		t.Fatalf("cross-peer port match = (%+v, %v), want 2 matches, ambiguous=true", got, amb)
	}

	// Mirror and exclude on same port -> ambiguous by port, unambiguous by ID.
	got, amb = MatchRemoveTarget([]Rule{mirror5000, excl5000}, mustTarget("5000"))
	if !amb || len(got) != 2 {
		t.Fatalf("mirror+exclude port match = (%+v, %v), want 2 matches, ambiguous=true", got, amb)
	}

	// Exclude rule matched by exact port when unique.
	got, amb = MatchRemoveTarget([]Rule{offsetRange, excl5000}, mustTarget("5000"))
	if amb || len(got) != 1 || got[0].Key() != excl5000.Key() {
		t.Fatalf("exclude match = (%+v, %v), want excl5000", got, amb)
	}
}

func TestConfigStoreDeleteRules(t *testing.T) {
	ctx := context.Background()
	store := NewConfigStore(filepath.Join(t.TempDir(), "ports.json"))

	rMirror := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000}
	rExclude := Rule{Peer: "studio", StartPort: 5000, EndPort: 5000, Exclude: true}
	rOffset := Rule{Peer: "studio", StartPort: 1025, EndPort: 22900, LocalPort: 31025}
	rOther := Rule{Peer: "linux", StartPort: 9222, EndPort: 9222}

	if _, err := store.AddRules(ctx, rMirror, rExclude, rOffset, rOther); err != nil {
		t.Fatalf("AddRules: %v", err)
	}

	// DeleteRules removes only the exact key (exclude 5000, leaving mirror 5000 intact).
	removed, cfg, err := store.DeleteRules(ctx, []Rule{rExclude})
	if err != nil {
		t.Fatalf("DeleteRules: %v", err)
	}
	if len(removed) != 1 || removed[0].Key() != rExclude.Key() {
		t.Fatalf("removed = %+v, want [rExclude]", removed)
	}
	if len(cfg.Rules) != 3 {
		t.Fatalf("remaining rules = %d, want 3: %+v", len(cfg.Rules), cfg.Rules)
	}

	// DeletePeerRules removes all remaining studio rules without touching linux.
	removed, cfg, err = store.DeletePeerRules(ctx, "studio")
	if err != nil {
		t.Fatalf("DeletePeerRules: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("DeletePeerRules removed %d, want 2: %+v", len(removed), removed)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Peer != "linux" {
		t.Fatalf("remaining rules = %+v, want only linux", cfg.Rules)
	}
}
