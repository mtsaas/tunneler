package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/coordinator"
	"github.com/mtsaas/tunneler/internal/exit"
	"github.com/mtsaas/tunneler/internal/tcp"
)

func TestListenStable(t *testing.T) {
	s := &api.Session{Cluster: "prod", Service: "shop-postgres"}
	first, err := listenStable(s)
	if err != nil {
		t.Fatal(err)
	}
	port := first.Addr().(*net.TCPAddr).Port

	// A port held by another local process must not redirect saved clients
	// to a listener that tunneler does not own.
	second, err := listenStable(s)
	if second != nil {
		second.Close()
		t.Fatal("busy stable port opened a fallback listener")
	}
	if err == nil {
		t.Fatal("busy stable port did not fail")
	}
	first.Close()

	// Once free again, the same service gets the same port.
	again, err := listenStable(s)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if got := again.Addr().(*net.TCPAddr).Port; got != port {
		t.Errorf("port = %d, then %d; want the same", port, got)
	}
}

func TestBusyStablePortDoesNotProvisionSession(t *testing.T) {
	s := &api.Session{Cluster: "prod", Service: "busy-port-test"}
	occupied, err := listenStable(s)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	var created atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/clusters":
			json.NewEncoder(w).Encode([]api.Cluster{{Name: s.Cluster, Services: []api.Service{{
				Name: s.Service, Kind: "postgres", Ready: true,
				Labels: map[string]string{"cluster": s.Cluster, "name": s.Service},
			}}}})
		case "POST /v1/sessions":
			created.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(api.Error{Message: "session must not be created"})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	_, stderr, status := cli(t, srv.URL, "connect", "cluster="+s.Cluster, "name="+s.Service)
	if status == 0 || !strings.Contains(stderr, "address already in use") {
		t.Errorf("busy port: status %d, stderr %q", status, stderr)
	}
	if got := created.Load(); got != 0 {
		t.Errorf("session requests = %d, want 0", got)
	}
}

func TestRunCommandEnvironment(t *testing.T) {
	out := filepath.Join(t.TempDir(), "env")
	s := &api.Session{Kind: "postgres", Username: "tnl_me", Password: "s3cret", Database: "orders"}
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	err := runSessionCommand(context.Background(),
		[]string{"sh", "-c", `echo "$PGHOST $PGPORT $PGUSER $PGPASSWORD $PGDATABASE $PGSSLMODE $DATABASE_URL" > ` + out}, s, addr)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	want := "127.0.0.1 5555 tnl_me s3cret orders disable postgres://tnl_me:s3cret@127.0.0.1:5555/orders?sslmode=disable"
	if strings.TrimSpace(string(got)) != want {
		t.Errorf("environment = %q\nwant          %q", got, want)
	}

	// The command's own exit status comes back, for main to exit with.
	if err := runSessionCommand(context.Background(), []string{"sh", "-c", "exit 3"}, s, addr); err == nil || !strings.Contains(err.Error(), "3") {
		t.Errorf("exit status 3: err = %v", err)
	}
}

func TestSessionCommandArgs(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	s := &api.Session{Kind: "redis", Username: "tnl_me"}
	command := []string{"redis-cli", "GET", "key"}
	want := []string{"-h", "127.0.0.1", "-p", "5555", "--user", "tnl_me", "GET", "key"}
	if got := sessionCommandArgs(command, s, addr); !reflect.DeepEqual(got, want) {
		t.Errorf("standalone args = %v, want %v", got, want)
	}
	s.RedisMode = "sentinel"
	if got := sessionCommandArgs(command, s, addr); !reflect.DeepEqual(got, want) {
		t.Errorf("sentinel args = %v, want %v", got, want)
	}

	s.RedisMode = "cluster"
	want = []string{"-h", "127.0.0.1", "-p", "5555", "--user", "tnl_me", "-c", "GET", "key"}
	if got := sessionCommandArgs(command, s, addr); !reflect.DeepEqual(got, want) {
		t.Errorf("cluster args = %v, want %v", got, want)
	}

	command = []string{"sh", "-c", "redis-cli -u \"$REDIS_URL\""}
	if got := sessionCommandArgs(command, s, addr); !reflect.DeepEqual(got, command[1:]) {
		t.Errorf("other command args = %v, want %v", got, command[1:])
	}
}

func TestRedisCLICommand(t *testing.T) {
	for _, name := range []string{"redis-server", "redis-cli"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	listener.Close()
	port := strconv.Itoa(addr.Port)
	server := exec.Command("redis-server", "--bind", "127.0.0.1", "--port", port,
		"--save", "", "--appendonly", "no", "--loglevel", "warning")
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr.String(), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Redis did not listen on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	for _, args := range [][]string{
		{"ACL", "SETUSER", "tnl_test", "reset", "on", ">secret", "+ping"},
		{"ACL", "SETUSER", "default", "off"},
	} {
		output, err := exec.Command("redis-cli", append([]string{"-e", "-h", "127.0.0.1", "-p", port}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("configure Redis ACL: %v: %s", err, output)
		}
	}

	s := &api.Session{Kind: "redis", Username: "tnl_test", Password: "secret", Database: "0"}
	if err := runSessionCommand(context.Background(), []string{"redis-cli", "-e", "PING"}, s, addr); err != nil {
		t.Fatalf("redis-cli did not authenticate as the temporary user: %v", err)
	}
}

func TestTCPSessionHelpersAndCommandEnv(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	s := &api.Session{Kind: "tcp", Owner: "alice@example.com"}

	if got, want := sessionURL(s, addr), "tcp://127.0.0.1:54321"; got != want {
		t.Errorf("sessionURL = %q, want %q", got, want)
	}
	if got := auditNotice(s); !strings.Contains(got, "Connections are logged") || !strings.Contains(got, "alice@example.com") {
		t.Errorf("auditNotice = %q", got)
	}

	out := filepath.Join(t.TempDir(), "env")
	err := runSessionCommand(context.Background(),
		[]string{"sh", "-c", `echo "$TUNNELER_HOST $TUNNELER_PORT $TUNNELER_ADDR ${PGHOST:-unset} ${DATABASE_URL:-unset}" > ` + out}, s, addr)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	want := "127.0.0.1 54321 127.0.0.1:54321 unset unset"
	if strings.TrimSpace(string(got)) != want {
		t.Errorf("tcp environment = %q\nwant              %q", got, want)
	}
}

func TestConnectTCPHelperProcess(t *testing.T) {
	if os.Getenv("TUNNELER_TCP_HELPER") != "1" {
		return
	}
	addr := os.Getenv("TUNNELER_ADDR")
	if addr == "" || addr != net.JoinHostPort(os.Getenv("TUNNELER_HOST"), os.Getenv("TUNNELER_PORT")) {
		t.Fatalf("unexpected env: HOST=%q PORT=%q ADDR=%q",
			os.Getenv("TUNNELER_HOST"), os.Getenv("TUNNELER_PORT"), addr)
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := "ping-over-tunneler-tcp"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("TUNNELER_TCP_HELPER_OUT"), buf, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConnectTCPCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Private TCP echo backend.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	cfg := &coordinator.Config{
		Database:         filepath.Join(t.TempDir(), "tunneler.db"),
		SessionTTL:       coordinator.Duration(time.Hour),
		InsecureExitAuth: true,
		Grants: []coordinator.Grant{
			{User: "alice@example.com", Labels: map[string]string{"cluster": "dev", "kind": "tcp"}},
		},
	}
	auth := func(_ context.Context, _ string) (*coordinator.Identity, error) {
		return &coordinator.Identity{Subject: "1", Username: "alice@example.com"}, nil
	}
	discard := slog.New(slog.DiscardHandler)
	c, err := coordinator.New(cfg, auth, discard, slog.DiscardHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	exitCfg := filepath.Join(t.TempDir(), "exit.json")
	data, _ := json.Marshal(exit.Config{Services: []exit.ServiceConfig{
		{Name: "app/private-gw", Kind: "tcp", TCP: tcp.Config{Address: ln.Addr().String()}},
	}})
	if err := os.WriteFile(exitCfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	agent := &exit.Agent{Server: srv.URL, Cluster: "dev", Log: discard}
	if err := agent.LoadConfig(exitCfg); err != nil {
		t.Fatal(err)
	}
	agentCtx, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	go agent.Run(agentCtx)

	client := &coordinator.Client{Server: srv.URL, Token: func(context.Context) (string, error) { return "tok", nil }}
	for ctx.Err() == nil {
		clusters, err := client.Services(ctx)
		if err == nil && len(clusters) == 1 && len(clusters[0].Services) == 1 && clusters[0].Services[0].Ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	outFile := filepath.Join(t.TempDir(), "echo.txt")
	t.Setenv("TUNNELER_TCP_HELPER", "1")
	t.Setenv("TUNNELER_TCP_HELPER_OUT", outFile)
	_, stderr, status := cli(t, srv.URL, "connect", "cluster=dev", "kind=tcp", "--", os.Args[0], "-test.run=^TestConnectTCPHelperProcess$")
	if status != 0 {
		t.Fatalf("tunneler connect kind=tcp -- helper failed: status=%d stderr=%q", status, stderr)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping-over-tunneler-tcp" {
		t.Fatalf("echoed payload = %q, want %q", got, "ping-over-tunneler-tcp")
	}

	// Session was revoked when the command exited.
	sessions, err := client.Sessions(ctx)
	if err != nil || len(sessions) != 0 {
		t.Errorf("sessions after connect -- cmd exit = %+v, %v; want none", sessions, err)
	}
}
