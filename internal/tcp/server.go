// Package tcp forwards raw TCP connections to a private service inside a
// cluster without provisioning per-session accounts or parsing an application
// protocol.
package tcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
)

// Config describes how the exit node reaches a TCP service.
//
// In a TunnelService resource, Service names a Kubernetes Service in the
// resource's own namespace and resolves to
// <name>.<namespace>.svc.cluster.local:<port>.
//
// In an operator-owned exit node config file, Address dials an explicit
// host:port.
type Config struct {
	Service *ServiceTarget `json:"service,omitempty"`
	Address string         `json:"address,omitempty"`
}

// ServiceTarget names a Kubernetes Service in the TunnelService's namespace.
type ServiceTarget struct {
	Name string `json:"name"`
	Port int    `json:"port"`
}

// Server is a private TCP target reached from inside the cluster by the exit
// node. It implements only the backend interface (Addr, Ping, Connect).
type Server struct {
	addr   string
	dialer net.Dialer
}

// NewNamespaceServer builds a TCP backend strictly scoped to namespace. It is
// used for TunnelService resources so that a tenant in one namespace can target
// only a Kubernetes Service in that same namespace.
func NewNamespaceServer(namespace string, cfg Config) (*Server, error) {
	if cfg.Address != "" {
		return nil, errors.New("tcp: a TunnelService must specify spec.tcp.service, not address")
	}
	if cfg.Service == nil {
		return nil, errors.New("tcp: spec.tcp.service is required")
	}
	if !isDNS1123Label(namespace) {
		return nil, fmt.Errorf("tcp: invalid namespace %q", namespace)
	}
	if !isDNS1035Label(cfg.Service.Name) {
		return nil, errors.New("tcp: service name must be a valid Kubernetes Service name (RFC 1035 DNS label; no dots, slashes, or IP addresses)")
	}
	if cfg.Service.Port < 1 || cfg.Service.Port > 65535 {
		return nil, fmt.Errorf("tcp: service port %d must be between 1 and 65535", cfg.Service.Port)
	}
	host := fmt.Sprintf("%s.%s.svc.cluster.local", cfg.Service.Name, namespace)
	return &Server{addr: net.JoinHostPort(host, strconv.Itoa(cfg.Service.Port))}, nil
}

// NewServer builds a TCP backend from an operator-owned config file.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Service != nil {
		return nil, errors.New("tcp: file config must use tcp.address (host:port); tcp.service is scoped to a TunnelService namespace")
	}
	if cfg.Address == "" {
		return nil, errors.New("tcp: address is required")
	}
	host, portStr, err := net.SplitHostPort(cfg.Address)
	if err != nil || host == "" {
		return nil, errors.New("tcp: address must be host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("tcp: address port %q must be between 1 and 65535", portStr)
	}
	return &Server{addr: net.JoinHostPort(host, strconv.Itoa(port))}, nil
}

// Addr returns the target TCP address, for logs.
func (s *Server) Addr() string { return s.addr }

// Ping checks that the target TCP service accepts a connection.
func (s *Server) Ping(ctx context.Context) error {
	conn, err := s.Connect(ctx)
	if err != nil {
		return err
	}
	return conn.Close()
}

// Connect opens a TCP connection to the target service.
func (s *Server) Connect(ctx context.Context) (net.Conn, error) {
	return s.dialer.DialContext(ctx, "tcp", s.addr)
}

// isDNS1035Label reports whether s is a valid RFC 1035 DNS label, as required
// for Kubernetes Service names: 1-63 bytes matching ^[a-z]([-a-z0-9]*[a-z0-9])?$.
// Starting with [a-z] and allowing only [a-z0-9-] rejects dots, slashes,
// colons, IPv4/IPv6 literals, and integer IP literals.
func isDNS1035Label(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	last := s[len(s)-1]
	if !isLowerAlnum(last) {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

// isDNS1123Label reports whether s is a valid RFC 1123 DNS label, as required
// for Kubernetes Namespace names: 1-63 bytes matching ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$.
func isDNS1123Label(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	if !isLowerAlnum(s[0]) || !isLowerAlnum(s[len(s)-1]) {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

func isLowerAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
}
