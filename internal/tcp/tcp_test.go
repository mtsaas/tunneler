package tcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNewNamespaceServer(t *testing.T) {
	valid := []struct {
		ns   string
		name string
		port int
		want string
	}{
		{"default", "my-svc", 8443, "my-svc.default.svc.cluster.local:8443"},
		{"app-ns", "a", 1, "a.app-ns.svc.cluster.local:1"},
		{"123-ns", "svc1-2", 65535, "svc1-2.123-ns.svc.cluster.local:65535"},
		{"platform", strings.Repeat("a", 63), 443, strings.Repeat("a", 63) + ".platform.svc.cluster.local:443"},
	}
	for _, tc := range valid {
		s, err := NewNamespaceServer(tc.ns, Config{Service: &ServiceTarget{Name: tc.name, Port: tc.port}})
		if err != nil {
			t.Errorf("NewNamespaceServer(%q, %q, %d) error = %v", tc.ns, tc.name, tc.port, err)
			continue
		}
		if got := s.Addr(); got != tc.want {
			t.Errorf("Addr() = %q, want %q", got, tc.want)
		}
	}

	invalid := []struct {
		desc string
		ns   string
		cfg  Config
	}{
		{"nil service", "default", Config{}},
		{"address set", "default", Config{Address: "127.0.0.1:80", Service: &ServiceTarget{Name: "svc", Port: 80}}},
		{"address only", "default", Config{Address: "169.254.169.254:80"}},
		{"empty name", "default", Config{Service: &ServiceTarget{Name: "", Port: 80}}},
		{"dot cross-namespace", "default", Config{Service: &ServiceTarget{Name: "svc.other-ns", Port: 80}}},
		{"dot fqdn", "default", Config{Service: &ServiceTarget{Name: "svc.other.svc.cluster.local", Port: 80}}},
		{"trailing dot", "default", Config{Service: &ServiceTarget{Name: "svc.", Port: 80}}},
		{"slash", "default", Config{Service: &ServiceTarget{Name: "svc/path", Port: 80}}},
		{"ipv4 literal", "default", Config{Service: &ServiceTarget{Name: "127.0.0.1", Port: 80}}},
		{"metadata ip", "default", Config{Service: &ServiceTarget{Name: "169.254.169.254", Port: 80}}},
		{"ipv6 literal", "default", Config{Service: &ServiceTarget{Name: "::1", Port: 80}}},
		{"bracketed ipv6", "default", Config{Service: &ServiceTarget{Name: "[::1]", Port: 80}}},
		{"decimal ip literal", "default", Config{Service: &ServiceTarget{Name: "2130706433", Port: 80}}},
		{"hex ip literal", "default", Config{Service: &ServiceTarget{Name: "0x7f000001", Port: 80}}},
		{"leading digit", "default", Config{Service: &ServiceTarget{Name: "1svc", Port: 80}}},
		{"leading hyphen", "default", Config{Service: &ServiceTarget{Name: "-svc", Port: 80}}},
		{"trailing hyphen", "default", Config{Service: &ServiceTarget{Name: "svc-", Port: 80}}},
		{"uppercase", "default", Config{Service: &ServiceTarget{Name: "MySvc", Port: 80}}},
		{"colon port injection", "default", Config{Service: &ServiceTarget{Name: "svc:8080", Port: 80}}},
		{"whitespace", "default", Config{Service: &ServiceTarget{Name: "svc name", Port: 80}}},
		{"too long name", "default", Config{Service: &ServiceTarget{Name: strings.Repeat("a", 64), Port: 80}}},
		{"port zero", "default", Config{Service: &ServiceTarget{Name: "svc", Port: 0}}},
		{"port negative", "default", Config{Service: &ServiceTarget{Name: "svc", Port: -1}}},
		{"port too high", "default", Config{Service: &ServiceTarget{Name: "svc", Port: 65536}}},
		{"empty namespace", "", Config{Service: &ServiceTarget{Name: "svc", Port: 80}}},
		{"dot in namespace", "a.b", Config{Service: &ServiceTarget{Name: "svc", Port: 80}}},
		{"slash in namespace", "a/b", Config{Service: &ServiceTarget{Name: "svc", Port: 80}}},
	}
	for _, tc := range invalid {
		if s, err := NewNamespaceServer(tc.ns, tc.cfg); err == nil {
			t.Errorf("%s: expected error, got server %q", tc.desc, s.Addr())
		}
	}
}

func TestNewServer(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8080", "[::1]:8443", "svc.ns.svc.cluster.local:443"} {
		s, err := NewServer(Config{Address: addr})
		if err != nil {
			t.Errorf("NewServer(%q) error = %v", addr, err)
			continue
		}
		if s.Addr() != addr {
			t.Errorf("Addr() = %q, want %q", s.Addr(), addr)
		}
	}

	for _, cfg := range []Config{
		{},
		{Service: &ServiceTarget{Name: "svc", Port: 80}},
		{Address: "127.0.0.1"},
		{Address: ":8080"},
		{Address: "127.0.0.1:0"},
		{Address: "127.0.0.1:70000"},
		{Address: "127.0.0.1:http"},
	} {
		if s, err := NewServer(cfg); err == nil {
			t.Errorf("NewServer(%+v): expected error, got %q", cfg, s.Addr())
		}
	}
}

func TestServerPingAndConnect(t *testing.T) {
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

	srv, err := NewServer(Config{Address: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Ping(ctx); err != nil {
		t.Fatalf("Ping() = %v", err)
	}

	conn, err := srv.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect() = %v", err)
	}
	defer conn.Close()
	want := []byte("hello tcp")
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo = %q, want %q", got, want)
	}

	ln.Close()
	if err := srv.Ping(ctx); err == nil {
		t.Error("Ping() succeeded after listener closed")
	}
}

func TestProxyBidirectionalAndDialError(t *testing.T) {
	t.Run("bidirectional", func(t *testing.T) {
		clientEnd, proxyClient := net.Pipe()
		proxyUpstream, backendEnd := net.Pipe()
		defer clientEnd.Close()
		defer backendEnd.Close()

		done := make(chan error, 1)
		go func() {
			done <- Proxy(context.Background(), proxyClient, func(context.Context) (net.Conn, error) {
				return proxyUpstream, nil
			})
		}()

		msgToBackend := []byte("ping-from-client")
		msgToClient := []byte("pong-from-backend")
		errCh := make(chan error, 1)
		go func() {
			buf := make([]byte, len(msgToBackend))
			if _, err := io.ReadFull(backendEnd, buf); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(buf, msgToBackend) {
				errCh <- errors.New("backend got wrong payload")
				return
			}
			_, err := backendEnd.Write(msgToClient)
			errCh <- err
		}()

		if _, err := clientEnd.Write(msgToBackend); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msgToClient))
		if _, err := io.ReadFull(clientEnd, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msgToClient) {
			t.Fatalf("client got %q, want %q", got, msgToClient)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		clientEnd.Close()
		if err := <-done; err != nil {
			t.Fatalf("Proxy() = %v", err)
		}
	})

	t.Run("dial error closes client", func(t *testing.T) {
		clientEnd, proxyClient := net.Pipe()
		defer clientEnd.Close()

		wantErr := errors.New("dial refused")
		err := Proxy(context.Background(), proxyClient, func(context.Context) (net.Conn, error) {
			return nil, wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("Proxy() = %v, want %v", err, wantErr)
		}
		buf := make([]byte, 1)
		if _, err := clientEnd.Read(buf); !errors.Is(err, io.EOF) {
			t.Fatalf("client read after dial error = %v, want EOF", err)
		}
	})
}
