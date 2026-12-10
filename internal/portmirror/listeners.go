package portmirror

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ListenerInfo describes a TCP port currently listening on localhost (or wildcard).
type ListenerInfo struct {
	Port    int    `json:"port"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	// Family hints whether the listener was observed on IPv4 ("tcp4"),
	// IPv6 ("tcp6"), or both/unspecified ("").
	Family string `json:"family,omitempty"`
}

// systemNoiseProcesses lists OS background daemons that listen on developer-
// adjacent ports (for example macOS AirPlay Receiver on :5000 and :7000) and
// should be skipped by range rules. Explicit single-port rules always override
// this filter.
var systemNoiseProcesses = map[string]struct{}{
	"controlcenter":    {},
	"airplayxpchelper": {},
	"rapportd":         {},
	"mdnsresponder":    {},
	"sharingd":         {},
	"identityservices": {},
}

// IsSystemNoiseProcess reports whether processName belongs to an OS daemon that
// should be ignored by dynamic port range rules.
func IsSystemNoiseProcess(processName string) bool {
	name := strings.ToLower(strings.TrimSpace(processName))
	if name == "" {
		return false
	}
	_, ok := systemNoiseProcesses[name]
	return ok
}

// IsReservedTunnelerPort reports whether port is one of tunneler's own default
// daemon/coordinator ports that range rules must never auto-mirror.
func IsReservedTunnelerPort(port int) bool {
	return port == 41920 || port == 41921
}

// NormalizeListeners deduplicates listeners by port, excludes ignored ports,
// and returns them sorted by ascending port number.
func NormalizeListeners(raw []ListenerInfo, ignorePorts map[int]bool) []ListenerInfo {
	byPort := make(map[int]ListenerInfo, len(raw))
	for _, li := range raw {
		if li.Port < 1 || li.Port > 65535 {
			continue
		}
		if ignorePorts[li.Port] {
			continue
		}
		if prev, exists := byPort[li.Port]; exists {
			if prev.Family != li.Family {
				prev.Family = ""
			}
			if prev.PID == 0 && li.PID > 0 {
				prev.PID = li.PID
			}
			if prev.Process == "" && li.Process != "" {
				prev.Process = li.Process
			}
			byPort[li.Port] = prev
		} else {
			byPort[li.Port] = li
		}
	}
	out := make([]ListenerInfo, 0, len(byPort))
	for _, li := range byPort {
		out = append(out, li)
	}
	slices.SortFunc(out, func(a, b ListenerInfo) int {
		return a.Port - b.Port
	})
	return out
}

// ListenersEqual reports whether two normalized listener slices are identical.
func ListenersEqual(a, b []ListenerInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ParseLsofListenOutput parses the field-formatted output of
// `lsof -nP -iTCP -sTCP:LISTEN -F pcn`, skipping entries owned by selfPID
// or bound to non-loopback, non-wildcard addresses.
func ParseLsofListenOutput(r io.Reader, selfPID int) []ListenerInfo {
	var out []ListenerInfo
	var curPID int
	var curCmd string

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			pid, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				curPID = 0
				continue
			}
			curPID = pid
			curCmd = ""
		case 'c':
			curCmd = unescapeLsofCommand(val)
		case 'n':
			if curPID <= 0 || (selfPID > 0 && curPID == selfPID) {
				continue
			}
			port, family, ok := parseLsofAddress(val)
			if !ok {
				continue
			}
			out = append(out, ListenerInfo{
				Port:    port,
				PID:     curPID,
				Process: curCmd,
				Family:  family,
			})
		}
	}
	return out
}

func unescapeLsofCommand(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), `\x20`, " ")
}

func parseLsofAddress(raw string) (port int, family string, ok bool) {
	// Listening entries look like "127.0.0.1:5000", "*:5000", "[::1]:5000", "[::]:5000".
	// Ignore connected entries containing "->".
	if strings.Contains(raw, "->") {
		return 0, "", false
	}
	idx := strings.LastIndexByte(raw, ':')
	if idx < 0 {
		return 0, "", false
	}
	host := strings.TrimSpace(raw[:idx])
	p, err := strconv.Atoi(strings.TrimSpace(raw[idx+1:]))
	if err != nil || p < 1 || p > 65535 {
		return 0, "", false
	}
	if host == "*" || host == "" {
		return p, "", true
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	// Strip IPv6 zone identifier if present.
	if pct := strings.IndexByte(trimmed, '%'); pct >= 0 {
		trimmed = trimmed[:pct]
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return 0, "", false
	}
	addr = addr.Unmap()
	if !addr.IsLoopback() && !addr.IsUnspecified() {
		return 0, "", false
	}
	if addr.Is4() {
		return p, "tcp4", true
	}
	if addr.IsUnspecified() {
		return p, "", true
	}
	return p, "tcp6", true
}

// ProcNetTCPEntry represents a parsed listening socket from /proc/net/tcp or tcp6.
type ProcNetTCPEntry struct {
	Port   int
	Inode  string
	Family string
}

// ParseProcNetTCP parses /proc/net/tcp (ipv6=false) or /proc/net/tcp6 (ipv6=true)
// and returns listening entries bound to loopback or wildcard addresses.
func ParseProcNetTCP(r io.Reader, ipv6 bool) []ProcNetTCPEntry {
	var out []ProcNetTCPEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		// State 0A is TCP_LISTEN.
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		hexIP, hexPort, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		port64, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil || port64 == 0 {
			continue
		}
		addr, ok := parseProcHexAddr(hexIP, ipv6)
		if !ok {
			continue
		}
		unmapped := addr.Unmap()
		if !unmapped.IsLoopback() && !unmapped.IsUnspecified() {
			continue
		}
		family := "tcp4"
		if ipv6 {
			if unmapped.IsUnspecified() {
				family = ""
			} else if unmapped.Is6() {
				family = "tcp6"
			}
		}
		out = append(out, ProcNetTCPEntry{
			Port:   int(port64),
			Inode:  fields[9],
			Family: family,
		})
	}
	return out
}

func parseProcHexAddr(hexIP string, ipv6 bool) (netip.Addr, bool) {
	if !ipv6 {
		if len(hexIP) != 8 {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), true
	}
	if len(hexIP) != 32 {
		return netip.Addr{}, false
	}
	raw, err := hex.DecodeString(hexIP)
	if err != nil || len(raw) != 16 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		w := binary.BigEndian.Uint32(raw[i*4 : (i+1)*4])
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], w)
	}
	return netip.AddrFrom16(b), true
}
