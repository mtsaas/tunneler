package coordinator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/coordinator"
	"github.com/mtsaas/tunneler/internal/exit"
	"github.com/mtsaas/tunneler/internal/tcp"
)

func TestTCPSessionEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Stand-in private TCP service inside the cluster.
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
			{User: "alice@example.com", Labels: map[string]string{"cluster": "prod", "kind": "tcp", "team": "platform"}},
		},
	}
	auth := func(_ context.Context, token string) (*coordinator.Identity, error) {
		switch token {
		case "alice":
			return &coordinator.Identity{Subject: "1", Username: "alice@example.com"}, nil
		case "mallory":
			return &coordinator.Identity{Subject: "2", Username: "mallory@example.com"}, nil
		}
		return nil, errors.New("bad token")
	}

	var audit syncBuffer
	var failing atomic.Bool
	log := slog.New(slog.DiscardHandler)
	c, err := coordinator.New(cfg, auth, log, failingSink{slog.NewJSONHandler(&audit, nil), &failing})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	exitConfig := filepath.Join(t.TempDir(), "exit.json")
	data, _ := json.Marshal(exit.Config{Services: []exit.ServiceConfig{
		{
			Name:   "platform/private-gw",
			Kind:   "tcp",
			TCP:    tcp.Config{Address: ln.Addr().String()},
			Labels: map[string]string{"team": "platform"},
		},
	}})
	if err := os.WriteFile(exitConfig, data, 0o600); err != nil {
		t.Fatal(err)
	}
	agent := &exit.Agent{Server: srv.URL, Cluster: "prod", Log: log}
	if err := agent.LoadConfig(exitConfig); err != nil {
		t.Fatal(err)
	}
	agentCtx, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	go agent.Run(agentCtx)

	alice := &coordinator.Client{Server: srv.URL, Token: func(context.Context) (string, error) { return "alice", nil }}
	mallory := &coordinator.Client{Server: srv.URL, Token: func(context.Context) (string, error) { return "mallory", nil }}

	// Wait for the exit node to advertise the ready tcp service.
	var svc api.Service
	for ctx.Err() == nil {
		clusters, err := alice.Services(ctx)
		if err == nil && len(clusters) == 1 && len(clusters[0].Services) == 1 && clusters[0].Services[0].Ready {
			svc = clusters[0].Services[0]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if svc.Kind != "tcp" || svc.Access != api.AccessSession || !svc.Ready {
		t.Fatalf("advertised service = %+v; want ready tcp session service", svc)
	}

	// Mallory cannot see or open sessions to the service.
	if clusters, err := mallory.Services(ctx); err != nil || len(clusters) != 0 {
		t.Fatalf("mallory services = %+v, %v; want none", clusters, err)
	}
	if _, err := mallory.CreateSession(ctx, map[string]string{"cluster": "prod", "kind": "tcp"}); err == nil {
		t.Fatal("mallory created a tcp session")
	}

	// Fail-closed audit check: session creation fails if audit sink refuses records.
	failing.Store(true)
	if _, err := alice.CreateSession(ctx, map[string]string{"cluster": "prod", "kind": "tcp"}); err == nil {
		t.Fatal("session created while audit sink was failing")
	}
	failing.Store(false)

	// Alice opens a tcp session with no temporary account credentials.
	s, err := alice.CreateSession(ctx, map[string]string{"cluster": "prod", "kind": "tcp"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if s.Kind != "tcp" || s.Username != "" || s.Password != "" {
		t.Fatalf("tcp session = %+v; want empty username/password", s)
	}

	// Bidirectional TCP copy through coordinator -> exit -> private backend.
	conn, err := alice.DialSession(ctx, s.ID)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	payload := []byte("hello private tcp service")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reply, payload) {
		t.Fatalf("echo = %q, want %q", reply, payload)
	}

	// Revoking the session closes the active TCP connection immediately.
	if err := alice.RevokeSession(ctx, s.ID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("active TCP connection stayed open after revocation")
	}
	conn.Close()

	// Audit trail recorded session creation, connection open/close, and revocation.
	records := auditRecords(t, audit.String())
	for _, wantMsg := range []string{"session created", "connection opened", "connection closed", "session revoked"} {
		found := false
		for _, rec := range records {
			if rec["msg"] == wantMsg && rec["kind"] == "tcp" && rec["target_service"] == "platform/private-gw" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing audit record %q for tcp service:\n%s", wantMsg, audit.String())
		}
	}
}

func TestTCPSessionSkipsRoleOpsAndRevokesOnGrantWithdrawal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg := coordinator.Config{
		Database:         filepath.Join(t.TempDir(), "t.db"),
		SessionTTL:       coordinator.Duration(time.Hour),
		InsecureExitAuth: true,
		Grants: []coordinator.Grant{
			{User: "alice@example.com", Labels: map[string]string{"team": "platform"}, Roles: []string{"ignored-role"}},
		},
	}
	auth := func(_ context.Context, token string) (*coordinator.Identity, error) {
		if token == "alice" {
			return &coordinator.Identity{Subject: "1", Username: "alice@example.com"}, nil
		}
		return nil, errors.New("bad token")
	}
	var audit syncBuffer
	c, err := coordinator.New(&cfg, auth, slog.New(slog.DiscardHandler), slog.NewJSONHandler(&audit, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	tcpSvc := api.Service{Name: "gw", Kind: "tcp", Labels: map[string]string{"team": "platform"}, Ready: true}
	fe := startFakeExit(ctx, t, srv.URL, tcpSvc)
	alice := &coordinator.Client{Server: srv.URL, Token: func(context.Context) (string, error) { return "alice", nil }}

	for ctx.Err() == nil {
		clusters, _ := alice.Services(ctx)
		if len(clusters) == 1 && len(clusters[0].Services) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	s, err := alice.CreateSession(ctx, map[string]string{"name": "gw"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if got := fe.asked(api.OpCreateRole); len(got) != 0 {
		t.Fatalf("tcp CreateSession sent OpCreateRole: %+v", got)
	}

	// Dialing uses OpDial only.
	conn, err := alice.DialSession(ctx, s.ID)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	conn.Close()

	// Removing the grant revokes the session on next connect without calling OpDropRole.
	nextCfg := cfg
	nextCfg.Grants = nil
	c.Reload(&nextCfg)
	conn, err = alice.DialSession(ctx, s.ID)
	if err == nil {
		conn.Close()
	}
	if e := (*api.Error)(nil); !errors.As(err, &e) || e.Status != http.StatusForbidden {
		t.Fatalf("DialSession after grant withdrawal = %v, want 403", err)
	}
	if got := fe.asked(api.OpDropRole); len(got) != 0 {
		t.Fatalf("tcp revocation sent OpDropRole: %+v", got)
	}
	if !strings.Contains(audit.String(), "owner's grants no longer reach the service") {
		t.Errorf("revocation reason missing from audit:\n%s", audit.String())
	}
}
