package localdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxUDPMessageSize  = 512
	maxEDNSBufferSize  = 1232
	tcpReadTimeout     = 3 * time.Second
	tcpWriteTimeout    = 3 * time.Second
	maxTCPMessageSize  = 65535
	maxTCPRequestBytes = 4096
	maxTCPConns        = 64
	rcodeBadVers       = dnsmessage.RCode(16)
)

// Server is an unprivileged local authoritative DNS responder (UDP + TCP)
// answering queries strictly under the configured tunneler suffix.
type Server struct {
	Addr string
	Log  *slog.Logger

	table         atomic.Pointer[Table]
	loopbackHosts atomic.Pointer[map[string]struct{}]
	loopbackZones atomic.Pointer[map[string]struct{}]

	mu        sync.Mutex
	udpConn   net.PacketConn
	tcpLn     net.Listener
	activeTCP map[net.Conn]struct{}
	boundAddr string
	closed    bool
	wg        sync.WaitGroup
}

// NewServer creates a DNS server bound to addr with an initial resolution table.
func NewServer(addr string, initial *Table, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{
		Addr: addr,
		Log:  logger,
	}
	if initial != nil {
		s.table.Store(initial)
	}
	return s
}

// SetTable atomically swaps the active resolution table without interrupting
// active listeners.
func (s *Server) SetTable(tbl *Table) {
	if tbl != nil {
		s.table.Store(tbl)
	}
}

// SetLoopbackHosts atomically updates the set of in-zone hostnames that should
// resolve to 127.0.0.1 so local HTTPS SNI passthrough can route them over port
// 443 without colliding with tailscale serve or other port-443 listeners.
func (s *Server) SetLoopbackHosts(hosts map[string]struct{}) {
	cp := make(map[string]struct{}, len(hosts))
	for h := range hosts {
		key := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if key != "" {
			cp[key] = struct{}{}
		}
	}
	s.loopbackHosts.Store(&cp)
}

// SetLoopbackZones atomically updates the set of zone roots (for example
// "clarks-mac-studio.tunneler") whose strict subdomains (*.\<zone\>) should
// resolve to 127.0.0.1 for HTTPS SNI passthrough. Bare zone apexes (such as
// "clarks-mac-studio.tunneler") continue resolving to the peer's Tailscale IP
// for SSH/non-HTTPS traffic, and explicit custom DNS rules retain precedence.
func (s *Server) SetLoopbackZones(zones map[string]struct{}) {
	cp := make(map[string]struct{}, len(zones))
	for z := range zones {
		key := strings.Trim(strings.ToLower(strings.TrimSpace(z)), ".")
		if key != "" {
			cp[key] = struct{}{}
		}
	}
	s.loopbackZones.Store(&cp)
}

// Table returns the currently active resolution table.
func (s *Server) Table() *Table {
	return s.table.Load()
}

// BoundAddr returns the actual bound loopback host:port once Start has succeeded.
func (s *Server) BoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boundAddr
}

// Start binds UDP and TCP listeners on s.Addr (strictly loopback) and starts
// background serve goroutines. Call Close to stop cleanly.
func (s *Server) Start() error {
	if err := ValidateListenAddr(s.Addr, true); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("DNS server already closed")
	}

	udpConn, err := net.ListenPacket("udp", s.Addr)
	if err != nil {
		return fmt.Errorf("bind local DNS UDP listener on %s: %w", s.Addr, err)
	}
	actualAddr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", actualAddr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("bind local DNS TCP listener on %s: %w", actualAddr, err)
	}

	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.activeTCP = make(map[net.Conn]struct{})
	s.boundAddr = actualAddr

	s.wg.Add(2)
	go s.serveUDP(udpConn)
	go s.serveTCP(tcpLn)
	return nil
}

// Close shuts down both UDP and TCP listeners, closes any active TCP connections,
// and waits for handler goroutines.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	conns := make([]net.Conn, 0, len(s.activeTCP))
	for c := range s.activeTCP {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var errs []error
	if udpConn != nil {
		if err := udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return errors.Join(errs...)
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) serveUDP(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	var backoff time.Duration
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.isClosed() {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(backoff*2, time.Second)
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		resp := s.HandlePacket(buf[:n], false)
		if len(resp) == 0 {
			continue
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.isClosed() {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(backoff*2, time.Second)
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		s.mu.Lock()
		if s.closed || len(s.activeTCP) >= maxTCPConns {
			s.mu.Unlock()
			_ = conn.Close()
			if s.isClosed() {
				return
			}
			continue
		}
		s.activeTCP[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.activeTCP, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			s.handleTCPConn(c)
		}(conn)
	}
}

func (s *Server) handleTCPConn(conn net.Conn) {
	var lenBuf [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(tcpReadTimeout))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > maxTCPRequestBytes {
			return
		}
		req := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		resp := s.HandlePacket(req, true)
		if len(resp) == 0 || len(resp) > maxTCPMessageSize {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
		_ = conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// HandlePacket parses a raw DNS wire query and constructs the wire response.
// Exported for direct unit testing.
func (s *Server) HandlePacket(raw []byte, isTCP bool) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil
	}
	if hdr.Response {
		return nil
	}

	respHdr := dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		OpCode:             hdr.OpCode,
		Authoritative:      true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: false,
	}

	// Only standard DNS queries (OPCODE 0) are supported.
	if hdr.OpCode != 0 {
		respHdr.RCode = dnsmessage.RCodeNotImplemented
		return packSimpleResponse(respHdr, dnsmessage.Question{}, false)
	}

	q, err := p.Question()
	if err != nil {
		respHdr.RCode = dnsmessage.RCodeFormatError
		return packSimpleResponse(respHdr, dnsmessage.Question{}, false)
	}

	// Inspect remaining sections for EDNS0 OPT record (UDP payload size & version).
	maxUDP := maxUDPMessageSize
	hasEDNS := false
	ednsBadVersion := false
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	for {
		rh, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		if rh.Type == dnsmessage.TypeOPT {
			hasEDNS = true
			if (rh.TTL>>16)&0xff != 0 {
				ednsBadVersion = true
			}
			if int(rh.Class) > maxUDP {
				maxUDP = min(int(rh.Class), maxEDNSBufferSize)
			}
		}
		if err := p.SkipAdditional(); err != nil {
			break
		}
	}
	if ednsBadVersion {
		respHdr.Authoritative = false
		respHdr.RCode = rcodeBadVers
		return packResponse(respHdr, q, nil, nil, true, isTCP, maxUDP)
	}

	if q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY {
		respHdr.RCode = dnsmessage.RCodeNotImplemented
		return packSimpleResponse(respHdr, q, true)
	}

	tbl := s.table.Load()
	if tbl == nil {
		respHdr.RCode = dnsmessage.RCodeServerFailure
		return packSimpleResponse(respHdr, q, true)
	}

	qname := q.Name.String()
	match := tbl.Lookup(qname)

	if !match.InZone {
		respHdr.Authoritative = false
		respHdr.RCode = dnsmessage.RCodeRefused
		return packResponse(respHdr, q, nil, nil, hasEDNS, isTCP, maxUDP)
	}
	if match.Conflict {
		respHdr.RCode = dnsmessage.RCodeServerFailure
		return packResponse(respHdr, q, nil, nil, hasEDNS, isTCP, maxUDP)
	}

	soa := syntheticSOA(tbl.Domain())

	ips := match.IPs
	found := match.Found
	key := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	overridden := false
	allowLoopbackHost := match.Source != "rule" || strings.EqualFold(match.Peer, SelfPeerName)
	if allowLoopbackHost {
		if lh := s.loopbackHosts.Load(); lh != nil && len(*lh) > 0 {
			if _, ok := (*lh)[key]; ok {
				ips = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
				found = true
				overridden = true
			}
		}
	}
	if !overridden && match.Source != "rule" {
		if lz := s.loopbackZones.Load(); lz != nil && len(*lz) > 0 {
			if matchesLoopbackZoneSubdomain(key, *lz) {
				ips = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
				found = true
				overridden = true
			}
		}
	}
	if !overridden && match.Error != "" {
		respHdr.RCode = dnsmessage.RCodeServerFailure
		return packResponse(respHdr, q, nil, nil, hasEDNS, isTCP, maxUDP)
	}

	if !found {
		respHdr.RCode = dnsmessage.RCodeNameError
		return packResponse(respHdr, q, nil, &soa, hasEDNS, isTCP, maxUDP)
	}

	// Matched an authoritative peer zone or custom rule.
	respHdr.RCode = dnsmessage.RCodeSuccess
	var answers []dnsmessage.Resource
	switch q.Type {
	case dnsmessage.TypeA:
		answers = buildARecords(q.Name, ips)
	case dnsmessage.TypeAAAA:
		answers = buildAAAARecords(q.Name, ips)
	case dnsmessage.TypeALL:
		answers = append(buildARecords(q.Name, ips), buildAAAARecords(q.Name, ips)...)
	case dnsmessage.TypeSOA:
		answers = []dnsmessage.Resource{soa}
	default:
		// NODATA (NOERROR with empty answer section) for HTTPS/SVCB/TXT/etc.
		// Essential so browsers & Happy Eyeballs don't treat missing AAAA/HTTPS as NXDOMAIN.
	}

	var authority *dnsmessage.Resource
	if len(answers) == 0 {
		authority = &soa
	}
	return packResponse(respHdr, q, answers, authority, hasEDNS, isTCP, maxUDP)
}

func buildARecords(name dnsmessage.Name, ips []netip.Addr) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is4() {
			continue
		}
		out = append(out, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   DefaultTTL,
			},
			Body: &dnsmessage.AResource{A: ip.As4()},
		})
	}
	return out
}

func buildAAAARecords(name dnsmessage.Name, ips []netip.Addr) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is6() {
			continue
		}
		out = append(out, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  name,
				Type:  dnsmessage.TypeAAAA,
				Class: dnsmessage.ClassINET,
				TTL:   DefaultTTL,
			},
			Body: &dnsmessage.AAAAResource{AAAA: ip.As16()},
		})
	}
	return out
}

func syntheticSOA(domain string) dnsmessage.Resource {
	base := strings.TrimSuffix(domain, ".") + "."
	zoneName, err := dnsmessage.NewName(base)
	if err != nil {
		zoneName = dnsmessage.MustNewName(DefaultDomain + ".")
	}
	nsName, err := dnsmessage.NewName("ns." + base)
	if err != nil {
		nsName = zoneName
	}
	mboxName, err := dnsmessage.NewName("hostmaster." + base)
	if err != nil {
		mboxName = zoneName
	}
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  zoneName,
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   NegativeTTL,
		},
		Body: &dnsmessage.SOAResource{
			NS:      nsName,
			MBox:    mboxName,
			Serial:  1,
			Refresh: 60,
			Retry:   15,
			Expire:  3600,
			MinTTL:  NegativeTTL,
		},
	}
}

func packSimpleResponse(hdr dnsmessage.Header, q dnsmessage.Question, includeQ bool) []byte {
	b := dnsmessage.NewBuilder(nil, hdr)
	if includeQ {
		_ = b.StartQuestions()
		_ = b.Question(q)
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func packResponse(hdr dnsmessage.Header, q dnsmessage.Question, answers []dnsmessage.Resource, authority *dnsmessage.Resource, includeEDNS, isTCP bool, maxUDP int) []byte {
	extRCode := hdr.RCode
	hdr.RCode = extRCode & 0x0f
	if extRCode > 0x0f {
		includeEDNS = true
	}
	build := func(h dnsmessage.Header, ans []dnsmessage.Resource, auth *dnsmessage.Resource) ([]byte, error) {
		b := dnsmessage.NewBuilder(nil, h)
		b.EnableCompression()
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(q); err != nil {
			return nil, err
		}
		if len(ans) > 0 {
			if err := b.StartAnswers(); err != nil {
				return nil, err
			}
			for _, r := range ans {
				switch body := r.Body.(type) {
				case *dnsmessage.AResource:
					if err := b.AResource(r.Header, *body); err != nil {
						return nil, err
					}
				case *dnsmessage.AAAAResource:
					if err := b.AAAAResource(r.Header, *body); err != nil {
						return nil, err
					}
				case *dnsmessage.SOAResource:
					if err := b.SOAResource(r.Header, *body); err != nil {
						return nil, err
					}
				}
			}
		}
		if auth != nil {
			if err := b.StartAuthorities(); err != nil {
				return nil, err
			}
			if soa, ok := auth.Body.(*dnsmessage.SOAResource); ok {
				if err := b.SOAResource(auth.Header, *soa); err != nil {
					return nil, err
				}
			}
		}
		if includeEDNS {
			if err := b.StartAdditionals(); err != nil {
				return nil, err
			}
			var optHdr dnsmessage.ResourceHeader
			_ = optHdr.SetEDNS0(maxEDNSBufferSize, extRCode, false)
			if err := b.OPTResource(optHdr, dnsmessage.OPTResource{}); err != nil {
				return nil, err
			}
		}
		return b.Finish()
	}

	out, err := build(hdr, answers, authority)
	if err != nil {
		return nil
	}
	if !isTCP && len(out) > maxUDP {
		hdr.Truncated = true
		truncated, err := build(hdr, nil, nil)
		if err == nil {
			return truncated
		}
	}
	return out
}

// QueryResult captures the outcome of directly querying a DNS server for A/AAAA records.
type QueryResult struct {
	RCode   dnsmessage.RCode
	IPs     []netip.Addr
	Latency time.Duration
}

// QueryServer directly queries the local DNS responder at addr for both A and
// AAAA records for hostname and returns the combined deduplicated IP addresses.
func QueryServer(ctx context.Context, addr, hostname string) (QueryResult, error) {
	start := time.Now()
	qname := strings.TrimSuffix(strings.TrimSpace(hostname), ".") + "."
	name, err := dnsmessage.NewName(qname)
	if err != nil {
		return QueryResult{}, fmt.Errorf("invalid hostname %q: %w", hostname, err)
	}

	aRCode, aIPs, err := exchangeQuery(ctx, addr, name, dnsmessage.TypeA)
	if err != nil {
		return QueryResult{}, err
	}
	aaaaRCode, aaaaIPs, err := exchangeQuery(ctx, addr, name, dnsmessage.TypeAAAA)
	if err != nil {
		return QueryResult{}, err
	}

	rcode := aRCode
	if rcode == dnsmessage.RCodeSuccess && aaaaRCode != dnsmessage.RCodeSuccess {
		rcode = aaaaRCode
	}
	ips := dedupeAndSortIPs(append(aIPs, aaaaIPs...))
	return QueryResult{
		RCode:   rcode,
		IPs:     ips,
		Latency: time.Since(start),
	}, nil
}

func exchangeQuery(ctx context.Context, addr string, name dnsmessage.Name, qtype dnsmessage.Type) (dnsmessage.RCode, []netip.Addr, error) {
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	id := binary.BigEndian.Uint16(idBuf[:])

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               id,
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return 0, nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return 0, nil, err
	}
	reqBytes, err := b.Finish()
	if err != nil {
		return 0, nil, err
	}

	var d net.Dialer
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(reqBytes); err != nil {
		return 0, nil, err
	}
	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return 0, nil, err
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(respBuf[:n])
	if err != nil {
		return 0, nil, err
	}
	if hdr.ID != id {
		return 0, nil, errors.New("DNS response transaction ID mismatch")
	}
	if hdr.Truncated {
		return exchangeQueryTCP(ctx, addr, id, reqBytes)
	}
	return parseAnswerIPs(&p, hdr.RCode)
}

func exchangeQueryTCP(ctx context.Context, addr string, id uint16, reqBytes []byte) (dnsmessage.RCode, []netip.Addr, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reqBytes)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return 0, nil, err
	}
	if _, err := conn.Write(reqBytes); err != nil {
		return 0, nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return 0, nil, err
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(respBuf)
	if err != nil {
		return 0, nil, err
	}
	if hdr.ID != id {
		return 0, nil, errors.New("DNS TCP response transaction ID mismatch")
	}
	return parseAnswerIPs(&p, hdr.RCode)
}

func parseAnswerIPs(p *dnsmessage.Parser, rcode dnsmessage.RCode) (dnsmessage.RCode, []netip.Addr, error) {
	if err := p.SkipAllQuestions(); err != nil {
		return rcode, nil, err
	}
	var ips []netip.Addr
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return rcode, ips, err
		}
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return rcode, ips, err
			}
			ips = append(ips, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return rcode, ips, err
			}
			ips = append(ips, netip.AddrFrom16(r.AAAA))
		default:
			if err := p.SkipAnswer(); err != nil {
				return rcode, ips, err
			}
		}
	}
	return rcode, ips, nil
}

// matchesLoopbackZoneSubdomain reports whether host is a strict subdomain of
// any zone in zones (e.g. "slot1.studio.tunneler" matches "studio.tunneler",
// while bare "studio.tunneler" does not).
func matchesLoopbackZoneSubdomain(host string, zones map[string]struct{}) bool {
	for z := range zones {
		if len(host) > len(z)+1 && strings.HasSuffix(host, "."+z) {
			return true
		}
	}
	return false
}
