package mcpgateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/tunnel"
)

const (
	maxJSONRPCLineBytes   = 64 << 20 // 64 MiB safety cap per JSON-RPC frame
	defaultSessionIdleTTL = 30 * time.Minute
	peerCheckInterval     = 15 * time.Second
)

// StdioProcess manages a single running local stdio MCP server subprocess.
type StdioProcess struct {
	name   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	log    *slog.Logger

	writeMu sync.Mutex
	done    chan struct{}
	closeMu sync.Once
	waitErr error
}

// StartStdioProcess spawns a local stdio MCP server configured by cfg.
func StartStdioProcess(name string, cfg ServerConfig, logger *slog.Logger) (*StdioProcess, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cmd := exec.Command(cfg.Command, cfg.Args...)
	if cfg.Cwd != "" {
		cmd.Dir = cfg.Cwd
	}
	cmd.Env = mergeEnv(os.Environ(), cfg.Env)
	configureChildProc(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, fmt.Errorf("create stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		stdin.Close()
		stdout.Close()
		return nil, fmt.Errorf("create stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start MCP server %q (%s): %w", name, cfg.Command, err)
	}

	p := &StdioProcess{
		name:   name,
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		log:    logger,
		done:   make(chan struct{}),
	}
	go func() {
		defer stderr.Close()
		r := bufio.NewReader(stderr)
		for {
			line, err := readLineLimited(r, 64<<10)
			if len(line) > 0 {
				p.log.Debug("mcp stderr", "server", name, "line", strings.TrimRight(string(line), "\r\n"))
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		p.waitErr = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

// WriteLine writes one compact JSON-RPC message line to the subprocess stdin.
func (p *StdioProcess) WriteLine(data []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	trimmed := bytes.TrimRight(data, "\r\n")
	if len(trimmed) == 0 {
		return nil
	}
	if _, err := p.stdin.Write(trimmed); err != nil {
		return err
	}
	_, err := p.stdin.Write([]byte{'\n'})
	return err
}

// Done is closed once the subprocess has exited.
func (p *StdioProcess) Done() <-chan struct{} { return p.done }

// Close terminates the subprocess and its process group cleanly.
func (p *StdioProcess) Close() error {
	p.closeMu.Do(func() {
		_ = p.stdin.Close()
		stopChildProc(p.cmd, p.done)
		_ = p.stdout.Close()
	})
	return p.waitErr
}

func mergeEnv(base []string, extra map[string]string) []string {
	if len(extra) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(extra))
	seen := make(map[string]int, len(base))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			seen[k] = len(out)
		}
		out = append(out, kv)
	}
	for k, v := range extra {
		entry := k + "=" + v
		if idx, ok := seen[k]; ok {
			out[idx] = entry
		} else {
			seen[k] = len(out)
			out = append(out, entry)
		}
	}
	return out
}

// readLineLimited reads a single '\n'-terminated line up to limit bytes.
func readLineLimited(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 {
			if len(buf)+len(frag) > limit {
				return nil, fmt.Errorf("JSON-RPC frame exceeds %d bytes", limit)
			}
			buf = append(buf, frag...)
		}
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return buf, nil
			}
			return buf, err
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

// serveStdioWS bridges a WebSocket connection directly to a dedicated local
// stdio MCP subprocess.
func (g *Gateway) serveStdioWS(w http.ResponseWriter, r *http.Request, name string, cfg ServerConfig, peer *authpeer.TrustedPeer) {
	proc, err := StartStdioProcess(name, cfg, g.log())
	if err != nil {
		g.writeError(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, err.Error())
		return
	}
	wsConn, err := tunnel.Accept(w, r)
	if err != nil {
		_ = proc.Close()
		return
	}

	g.trackWS(wsConn, proc)
	defer func() {
		g.untrackWS(wsConn)
		_ = wsConn.Close()
		_ = proc.Close()
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Watch for peer revocation on long-lived streams.
	if g.IsPeerValid != nil && peer != nil {
		go func() {
			ticker := time.NewTicker(peerCheckInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !g.IsPeerValid(ctx, peer.Fingerprint) {
						cancel()
						_ = wsConn.Close()
						_ = proc.Close()
						return
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// WebSocket -> child stdin.
	go func() {
		defer wg.Done()
		defer cancel()
		reader := bufio.NewReaderSize(wsConn, 64<<10)
		for {
			line, err := readLineLimited(reader, maxJSONRPCLineBytes)
			if len(line) > 0 {
				if werr := proc.WriteLine(line); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// Child stdout -> WebSocket.
	go func() {
		defer wg.Done()
		defer cancel()
		reader := bufio.NewReaderSize(proc.stdout, 64<<10)
		for {
			line, err := readLineLimited(reader, maxJSONRPCLineBytes)
			if len(line) > 0 {
				frame := append(bytes.TrimRight(line, "\r\n"), '\n')
				if _, werr := wsConn.Write(frame); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
	case <-proc.Done():
	}
	_ = wsConn.Close()
	_ = proc.Close()
	wg.Wait()
}

// StdioSessionManager exposes local stdio MCP servers over MCP Streamable HTTP
// (POST / GET / DELETE with Mcp-Session-Id).
type StdioSessionManager struct {
	mu       sync.Mutex
	sessions map[string]*stdioSession
	idleTTL  time.Duration
	stopCh   chan struct{}
	stopOnce sync.Once
	log      *slog.Logger
	isValid  func(context.Context, string) bool
}

func newStdioSessionManager(idleTTL time.Duration, logger *slog.Logger, isValid func(context.Context, string) bool) *StdioSessionManager {
	if idleTTL <= 0 {
		idleTTL = defaultSessionIdleTTL
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m := &StdioSessionManager{
		sessions: make(map[string]*stdioSession),
		idleTTL:  idleTTL,
		stopCh:   make(chan struct{}),
		log:      logger,
		isValid:  isValid,
	}
	go m.reapLoop()
	return m
}

func (m *StdioSessionManager) reapLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapOnce()
		}
	}
}

func (m *StdioSessionManager) reapOnce() {
	now := time.Now()
	var expired []*stdioSession
	m.mu.Lock()
	for id, sess := range m.sessions {
		stale := now.Sub(sess.lastUsed()) > m.idleTTL
		revoked := m.isValid != nil && sess.peerFP != "" && !m.isValid(context.Background(), sess.peerFP)
		exited := false
		select {
		case <-sess.proc.Done():
			exited = true
		default:
		}
		if stale || revoked || exited {
			delete(m.sessions, id)
			expired = append(expired, sess)
		}
	}
	m.mu.Unlock()
	for _, sess := range expired {
		sess.close()
	}
}

// Close terminates all running stdio sessions.
func (m *StdioSessionManager) Close() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.mu.Lock()
		all := make([]*stdioSession, 0, len(m.sessions))
		for id, sess := range m.sessions {
			all = append(all, sess)
			delete(m.sessions, id)
		}
		m.mu.Unlock()
		for _, sess := range all {
			sess.close()
		}
	})
}

type stdioSession struct {
	id         string
	serverName string
	peerFP     string
	proc       *StdioProcess

	mu        sync.Mutex
	touchedAt time.Time
	pending   map[string]chan json.RawMessage
	sseSubs   map[chan []byte]struct{}
	closed    bool
	closedCh  chan struct{}
}

func newStdioSession(id, serverName, peerFP string, proc *StdioProcess) *stdioSession {
	s := &stdioSession{
		id:         id,
		serverName: serverName,
		peerFP:     peerFP,
		proc:       proc,
		touchedAt:  time.Now(),
		pending:    make(map[string]chan json.RawMessage),
		sseSubs:    make(map[chan []byte]struct{}),
		closedCh:   make(chan struct{}),
	}
	go s.readLoop()
	return s
}

func (s *stdioSession) touch() {
	s.mu.Lock()
	s.touchedAt = time.Now()
	s.mu.Unlock()
}

func (s *stdioSession) lastUsed() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.touchedAt
}

func (s *stdioSession) readLoop() {
	defer s.close()
	reader := bufio.NewReaderSize(s.proc.stdout, 64<<10)
	for {
		line, err := readLineLimited(reader, maxJSONRPCLineBytes)
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				s.dispatch(trimmed)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *stdioSession) dispatch(raw []byte) {
	var env struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}
	msgCopy := append([]byte(nil), raw...)

	// JSON-RPC responses have a non-empty id and no method.
	if env.Method == "" && len(env.ID) > 0 && string(env.ID) != "null" {
		key := canonicalJSONID(env.ID)
		s.mu.Lock()
		ch, ok := s.pending[key]
		if ok {
			delete(s.pending, key)
		}
		s.mu.Unlock()
		if ok {
			ch <- msgCopy
			return
		}
	}

	// Server-initiated notification or request: fan out to SSE listeners.
	s.mu.Lock()
	for sub := range s.sseSubs {
		select {
		case sub <- msgCopy:
		default:
		}
	}
	s.mu.Unlock()
}

func (s *stdioSession) addSubscriber() chan []byte {
	ch := make(chan []byte, 32)
	s.mu.Lock()
	if !s.closed {
		s.sseSubs[ch] = struct{}{}
	}
	s.mu.Unlock()
	return ch
}

func (s *stdioSession) removeSubscriber(ch chan []byte) {
	s.mu.Lock()
	delete(s.sseSubs, ch)
	s.mu.Unlock()
}

func (s *stdioSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for key, ch := range s.pending {
		close(ch)
		delete(s.pending, key)
	}
	for sub := range s.sseSubs {
		delete(s.sseSubs, sub)
	}
	close(s.closedCh)
	s.mu.Unlock()
	_ = s.proc.Close()
}

func (m *StdioSessionManager) getSession(id, serverName, peerFP string) *stdioSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || s.serverName != serverName || s.peerFP != peerFP {
		return nil
	}
	return s
}

func (m *StdioSessionManager) createSession(serverName, peerFP string, cfg ServerConfig) (*stdioSession, error) {
	proc, err := StartStdioProcess(serverName, cfg, m.log)
	if err != nil {
		return nil, err
	}
	id := rand.Text()
	sess := newStdioSession(id, serverName, peerFP, proc)
	m.mu.Lock()
	m.sessions[id] = sess
	m.mu.Unlock()
	return sess, nil
}

func (m *StdioSessionManager) deleteSession(id, serverName, peerFP string) bool {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok || s.serverName != serverName || s.peerFP != peerFP {
		m.mu.Unlock()
		return false
	}
	delete(m.sessions, id)
	m.mu.Unlock()
	s.close()
	return true
}

func (m *StdioSessionManager) serveHTTP(w http.ResponseWriter, r *http.Request, name string, cfg ServerConfig, peer *authpeer.TrustedPeer, writeErr func(http.ResponseWriter, int, string, string)) {
	peerFP := ""
	if peer != nil {
		peerFP = peer.Fingerprint
	}
	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))

	switch r.Method {
	case http.MethodDelete:
		if sessionID == "" {
			writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, "Mcp-Session-Id header is required")
			return
		}
		if !m.deleteSession(sessionID, name, peerFP) {
			writeErr(w, http.StatusNotFound, authpeer.CodeMCPNotFound, "unknown MCP session")
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case http.MethodGet:
		if sessionID == "" {
			writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, "Mcp-Session-Id header is required for SSE stream")
			return
		}
		sess := m.getSession(sessionID, name, peerFP)
		if sess == nil {
			writeErr(w, http.StatusNotFound, authpeer.CodeMCPNotFound, "unknown or expired MCP session")
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeErr(w, http.StatusInternalServerError, authpeer.CodeBadRequest, "streaming unsupported")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Mcp-Session-Id", sess.id)
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		sub := sess.addSubscriber()
		defer sess.removeSubscriber(sub)
		for {
			select {
			case <-r.Context().Done():
				return
			case <-sess.closedCh:
				return
			case msg := <-sub:
				sess.touch()
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				flusher.Flush()
			}
		}

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, maxJSONRPCLineBytes))
		if err != nil {
			writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
			return
		}
		body = bytes.TrimSpace(body)
		if len(body) == 0 {
			writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, "empty JSON-RPC body")
			return
		}

		var sess *stdioSession
		if sessionID != "" {
			sess = m.getSession(sessionID, name, peerFP)
			if sess == nil {
				writeErr(w, http.StatusNotFound, authpeer.CodeMCPNotFound, "unknown or expired MCP session")
				return
			}
		} else {
			sess, err = m.createSession(name, peerFP, cfg)
			if err != nil {
				writeErr(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, err.Error())
				return
			}
		}
		sess.touch()

		var messages []json.RawMessage
		isBatch := body[0] == '['
		if isBatch {
			if err := json.Unmarshal(body, &messages); err != nil {
				writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, fmt.Sprintf("invalid JSON-RPC batch: %v", err))
				return
			}
		} else {
			if !json.Valid(body) {
				writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, "invalid JSON-RPC payload")
				return
			}
			messages = []json.RawMessage{body}
		}

		type pendingReq struct {
			key string
			ch  chan json.RawMessage
		}
		var waiting []pendingReq

		// Register response waiters before writing to stdin to avoid races.
		for _, msg := range messages {
			var env struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(msg, &env); err != nil {
				writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, fmt.Sprintf("invalid JSON-RPC message: %v", err))
				return
			}
			if env.Method != "" && len(env.ID) > 0 && string(env.ID) != "null" {
				key := canonicalJSONID(env.ID)
				ch := make(chan json.RawMessage, 1)
				sess.mu.Lock()
				if sess.closed {
					sess.mu.Unlock()
					writeErr(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, "MCP subprocess exited")
					return
				}
				sess.pending[key] = ch
				sess.mu.Unlock()
				waiting = append(waiting, pendingReq{key: key, ch: ch})
			}
		}

		cleanupWaiting := func() {
			sess.mu.Lock()
			for _, wreq := range waiting {
				delete(sess.pending, wreq.key)
			}
			sess.mu.Unlock()
		}

		for _, msg := range messages {
			var compact bytes.Buffer
			if err := json.Compact(&compact, msg); err != nil {
				cleanupWaiting()
				writeErr(w, http.StatusBadRequest, authpeer.CodeBadRequest, err.Error())
				return
			}
			if err := sess.proc.WriteLine(compact.Bytes()); err != nil {
				cleanupWaiting()
				writeErr(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("write to MCP server %q: %v", name, err))
				return
			}
		}

		w.Header().Set("Mcp-Session-Id", sess.id)
		if len(waiting) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		responses := make([]json.RawMessage, 0, len(waiting))
		for _, wreq := range waiting {
			select {
			case <-r.Context().Done():
				cleanupWaiting()
				return
			case <-sess.closedCh:
				cleanupWaiting()
				writeErr(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("MCP server %q exited before responding", name))
				return
			case respMsg, ok := <-wreq.ch:
				if !ok {
					cleanupWaiting()
					writeErr(w, http.StatusBadGateway, authpeer.CodeMCPUnavailable, fmt.Sprintf("MCP server %q exited before responding", name))
					return
				}
				responses = append(responses, respMsg)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if isBatch {
			_ = json.NewEncoder(w).Encode(responses)
		} else {
			_, _ = w.Write(responses[0])
		}

	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeErr(w, http.StatusMethodNotAllowed, authpeer.CodeBadRequest, "method not allowed")
	}
}

func canonicalJSONID(raw json.RawMessage) string {
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err == nil {
		return compact.String()
	}
	return strings.TrimSpace(string(raw))
}
