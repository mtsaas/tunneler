package httpsroute

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sniPeekTimeout       = 5 * time.Second
	maxTLSRecordBytes    = 16384
	maxTLSHandshakeBytes = 64 << 10
	tlsRecordHeaderBytes = 5
	maxConcurrentSNIPeek = 256
)

// prefixedConn replays buffered bytes before reading from the underlying Conn.
type prefixedConn struct {
	net.Conn
	prefix *bytes.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if c.prefix != nil {
		if c.prefix.Len() > 0 {
			n, err := c.prefix.Read(p)
			if c.prefix.Len() == 0 {
				c.prefix = nil
			}
			return n, err
		}
		c.prefix = nil
	}
	return c.Conn.Read(p)
}

func (c *prefixedConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// PeekClientHelloSNI reads the initial TLS ClientHello (including across
// multiple TLS Handshake records up to 64 KiB), extracts the lowercased SNI
// hostname (if present), and returns a replayConn that replays all consumed
// bytes verbatim so TLS handshakes or raw TCP passthrough work transparently.
func PeekClientHelloSNI(conn net.Conn, timeout time.Duration) (string, net.Conn, error) {
	if timeout <= 0 {
		timeout = sniPeekTimeout
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var rawBuf []byte
	var hsBuf []byte
	expectedHS := -1

	for len(hsBuf) < maxTLSHandshakeBytes {
		var hdr [tlsRecordHeaderBytes]byte
		n, err := io.ReadFull(conn, hdr[:])
		rawBuf = append(rawBuf, hdr[:n]...)
		if err != nil {
			replay := &prefixedConn{Conn: conn, prefix: bytes.NewReader(rawBuf)}
			if len(hsBuf) > 0 {
				if sni := parseClientHelloSNI(hsBuf); sni != "" {
					return sni, replay, nil
				}
			}
			return "", replay, err
		}
		// 0x16 = Handshake, 0x03 = SSL3/TLS1.x record layer.
		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			replay := &prefixedConn{Conn: conn, prefix: bytes.NewReader(rawBuf)}
			if len(hsBuf) > 0 {
				return parseClientHelloSNI(hsBuf), replay, nil
			}
			return "", replay, nil
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > maxTLSRecordBytes || len(hsBuf)+recLen > maxTLSHandshakeBytes {
			replay := &prefixedConn{Conn: conn, prefix: bytes.NewReader(rawBuf)}
			if len(hsBuf) > 0 {
				return parseClientHelloSNI(hsBuf), replay, nil
			}
			return "", replay, nil
		}

		payload := make([]byte, recLen)
		readN, err := io.ReadFull(conn, payload)
		rawBuf = append(rawBuf, payload[:readN]...)
		hsBuf = append(hsBuf, payload[:readN]...)
		if err != nil {
			replay := &prefixedConn{Conn: conn, prefix: bytes.NewReader(rawBuf)}
			if sni := parseClientHelloSNI(hsBuf); sni != "" {
				return sni, replay, nil
			}
			return "", replay, err
		}

		if expectedHS < 0 && len(hsBuf) >= 4 {
			if hsBuf[0] != 0x01 { // not ClientHello
				break
			}
			expectedHS = 4 + (int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3]))
		}
		if expectedHS > 0 && len(hsBuf) >= expectedHS {
			break
		}
	}

	replay := &prefixedConn{Conn: conn, prefix: bytes.NewReader(rawBuf)}
	return parseClientHelloSNI(hsBuf), replay, nil
}

// parseClientHelloSNI parses the SNI hostname from a TLS Handshake record body.
func parseClientHelloSNI(handshake []byte) string {
	// Handshake header: 1 byte type (0x01 = ClientHello) + 3 bytes length.
	if len(handshake) < 4 || handshake[0] != 0x01 {
		return ""
	}
	hsLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	body := handshake[4:]
	if len(body) < hsLen {
		// Truncated across multiple TLS records; try parsing what we have.
		hsLen = len(body)
	}
	body = body[:hsLen]

	// ClientVersion (2) + Random (32) = 34 bytes.
	pos := 34
	if len(body) < pos+1 {
		return ""
	}
	// SessionID (1-byte length prefix).
	sessionIDLen := int(body[pos])
	pos += 1 + sessionIDLen
	if len(body) < pos+2 {
		return ""
	}
	// CipherSuites (2-byte length prefix).
	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + cipherLen
	if len(body) < pos+1 {
		return ""
	}
	// CompressionMethods (1-byte length prefix).
	compLen := int(body[pos])
	pos += 1 + compLen
	if len(body) < pos+2 {
		return ""
	}
	// Extensions (2-byte length prefix).
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+extTotalLen {
		extTotalLen = len(body) - pos
	}
	exts := body[pos : pos+extTotalLen]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if len(exts) < extLen {
			return ""
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		if extType != 0x0000 { // server_name extension
			continue
		}
		if len(extData) < 2 {
			return ""
		}
		listLen := int(binary.BigEndian.Uint16(extData[0:2]))
		list := extData[2:]
		if len(list) < listLen {
			list = list[:]
		} else {
			list = list[:listLen]
		}
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(binary.BigEndian.Uint16(list[1:3]))
			list = list[3:]
			if len(list) < nameLen {
				return ""
			}
			name := string(list[:nameLen])
			list = list[nameLen:]
			if nameType == 0x00 { // host_name
				return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
			}
		}
	}
	return ""
}

// SNIMuxListener wraps a raw TCP net.Listener and inspects each incoming TLS
// ClientHello SNI. Connections matching a remote peer HTTPS route are spliced
// verbatim (zero-MITM TLS passthrough) to the peer's unprivileged HTTPS proxy
// port (e.g. <peer-tailscale-ip>:15443), completely bypassing any port-443
// conflict such as tailscale serve on the remote peer. All other connections
// are yielded by Accept for local TLS termination.
type SNIMuxListener struct {
	base        net.Listener
	ctx         context.Context
	cancel      context.CancelFunc
	log         *slog.Logger
	remotes     atomic.Pointer[map[string]string]
	remoteZones atomic.Pointer[map[string]string]
	peekSem     chan struct{}

	mu        sync.Mutex
	closed    bool
	localCh   chan net.Conn
	closeOnce sync.Once
	closedCh  chan struct{}
}

// NewSNIMuxListener wraps base and starts peeking incoming TLS connections.
func NewSNIMuxListener(parentCtx context.Context, base net.Listener, initialRemotes map[string]string, log *slog.Logger) *SNIMuxListener {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	m := &SNIMuxListener{
		base:     base,
		ctx:      ctx,
		cancel:   cancel,
		log:      log,
		peekSem:  make(chan struct{}, maxConcurrentSNIPeek),
		localCh:  make(chan net.Conn, 64),
		closedCh: make(chan struct{}),
	}
	m.SetRemoteTargets(initialRemotes)
	go m.acceptLoop()
	return m
}

// SetRemoteTargets atomically updates the lowercased-hostname -> host:port map
// used for raw TLS SNI passthrough.
func (m *SNIMuxListener) SetRemoteTargets(targets map[string]string) {
	cp := make(map[string]string, len(targets))
	for k, v := range targets {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(k)), ".")
		if host != "" && strings.TrimSpace(v) != "" {
			cp[host] = strings.TrimSpace(v)
		}
	}
	m.remotes.Store(&cp)
}

// SetRemoteZones atomically updates the zone-root -> host:port map (for example
// "clarks-mac-studio.tunneler" -> "100.101.168.60:15443") used as a fallback
// when an incoming SNI is a strict subdomain of a paired peer's zone. This
// ensures freshly added or unregistered peer routes reach the peer's proxy
// immediately without waiting for periodic route sync.
func (m *SNIMuxListener) SetRemoteZones(zones map[string]string) {
	cp := make(map[string]string, len(zones))
	for k, v := range zones {
		zone := strings.Trim(strings.ToLower(strings.TrimSpace(k)), ".")
		if zone != "" && strings.TrimSpace(v) != "" {
			cp[zone] = strings.TrimSpace(v)
		}
	}
	m.remoteZones.Store(&cp)
}

func (m *SNIMuxListener) lookupRemote(sni string) (string, bool) {
	if sni == "" {
		return "", false
	}
	if tbl := m.remotes.Load(); tbl != nil {
		if target, ok := (*tbl)[sni]; ok {
			return target, true
		}
	}
	if ztbl := m.remoteZones.Load(); ztbl != nil && len(*ztbl) > 0 {
		bestLen := 0
		bestTarget := ""
		for zone, target := range *ztbl {
			if len(sni) > len(zone)+1 && strings.HasSuffix(sni, "."+zone) && len(zone) > bestLen {
				bestLen = len(zone)
				bestTarget = target
			}
		}
		if bestTarget != "" {
			return bestTarget, true
		}
	}
	return "", false
}

func (m *SNIMuxListener) acceptLoop() {
	defer m.closeInternal()
	var backoff time.Duration
	for {
		conn, err := m.base.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || m.ctx.Err() != nil {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(backoff*2, time.Second)
			}
			timer := time.NewTimer(backoff)
			select {
			case <-m.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		backoff = 0
		select {
		case m.peekSem <- struct{}{}:
			go m.dispatch(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (m *SNIMuxListener) dispatch(conn net.Conn) {
	stopCancel := context.AfterFunc(m.ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	sni, replay, err := PeekClientHelloSNI(conn, sniPeekTimeout)
	stopCancel()
	<-m.peekSem
	if err != nil {
		if sni == "" {
			_ = replay.Close()
			return
		}
	}
	if target, ok := m.lookupRemote(sni); ok {
		if m.log != nil {
			m.log.Debug("SNI passthrough to paired peer HTTPS proxy", "sni", sni, "target", target)
		}
		spliceTCP(m.ctx, replay, target, m.log)
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = replay.Close()
		return
	}
	select {
	case m.localCh <- replay:
		m.mu.Unlock()
		return
	default:
	}
	m.mu.Unlock()

	select {
	case m.localCh <- replay:
	case <-m.closedCh:
		_ = replay.Close()
	}
}

func (m *SNIMuxListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.localCh:
		return c, nil
	case <-m.closedCh:
		return nil, net.ErrClosed
	}
}

func (m *SNIMuxListener) closeInternal() {
	m.closeOnce.Do(func() {
		m.cancel()
		m.mu.Lock()
		m.closed = true
		close(m.closedCh)
		m.mu.Unlock()
		_ = m.base.Close()
		for {
			select {
			case c := <-m.localCh:
				_ = c.Close()
			default:
				return
			}
		}
	})
}

func (m *SNIMuxListener) Close() error {
	m.closeInternal()
	return nil
}

func (m *SNIMuxListener) Addr() net.Addr {
	return m.base.Addr()
}
