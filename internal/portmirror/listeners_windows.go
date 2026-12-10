//go:build windows

package portmirror

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet                   = 2
	afInet6                  = 23
	tcpTableOwnerPIDListener = 3
	errorInsufficientBuffer  = 122
)

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  [4]byte
	LocalPort  uint32
	RemoteAddr [4]byte
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

// ListLocalListeners enumerates listening TCP sockets on Windows via
// iphlpapi.dll GetExtendedTcpTable (pure Go, CGO_ENABLED=0).
func ListLocalListeners(ctx context.Context) ([]ListenerInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	selfPID := uint32(os.Getpid())
	procNames := make(map[uint32]string)
	lookupName := func(pid uint32) string {
		if name, ok := procNames[pid]; ok {
			return name
		}
		name := queryProcessName(pid)
		procNames[pid] = name
		return name
	}

	var out []ListenerInfo
	if rows4, err := getTCP4Listeners(); err == nil {
		for _, r := range rows4 {
			if r.OwningPID == selfPID {
				continue
			}
			addr := netip.AddrFrom4(r.LocalAddr)
			if !addr.IsLoopback() && !addr.IsUnspecified() {
				continue
			}
			port := ntohsPort(r.LocalPort)
			if port == 0 {
				continue
			}
			out = append(out, ListenerInfo{
				Port:    port,
				PID:     int(r.OwningPID),
				Process: lookupName(r.OwningPID),
				Family:  "tcp4",
			})
		}
	}
	if rows6, err := getTCP6Listeners(); err == nil {
		for _, r := range rows6 {
			if r.OwningPID == selfPID {
				continue
			}
			addr := netip.AddrFrom16(r.LocalAddr).Unmap()
			if !addr.IsLoopback() && !addr.IsUnspecified() {
				continue
			}
			port := ntohsPort(r.LocalPort)
			if port == 0 {
				continue
			}
			family := "tcp6"
			if addr.IsUnspecified() {
				family = ""
			} else if addr.Is4() {
				family = "tcp4"
			}
			out = append(out, ListenerInfo{
				Port:    port,
				PID:     int(r.OwningPID),
				Process: lookupName(r.OwningPID),
				Family:  family,
			})
		}
	}
	return out, nil
}

func ntohsPort(raw uint32) int {
	var b [2]byte
	b[0] = byte(raw & 0xff)
	b[1] = byte((raw >> 8) & 0xff)
	return int(binary.BigEndian.Uint16(b[:]))
}

func getExtendedTCPTableBytes(family uintptr) ([]byte, error) {
	var size uint32
	for attempts := 0; attempts < 5; attempts++ {
		var buf []byte
		var ptr uintptr
		if size > 0 {
			buf = make([]byte, size)
			ptr = uintptr(unsafe.Pointer(&buf[0]))
		}
		ret, _, _ := procGetExtendedTcpTable.Call(
			ptr,
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			family,
			tcpTableOwnerPIDListener,
			0,
		)
		if ret == 0 {
			return buf[:size], nil
		}
		if ret != errorInsufficientBuffer {
			return nil, windows.Errno(ret)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

func getTCP4Listeners() ([]mibTCPRowOwnerPID, error) {
	buf, err := getExtendedTCPTableBytes(afInet)
	if err != nil || len(buf) < 4 {
		return nil, err
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if count <= 0 || 4+count*rowSize > len(buf) {
		return nil, nil
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]mibTCPRowOwnerPID, count)
	copy(out, rows)
	return out, nil
}

func getTCP6Listeners() ([]mibTCP6RowOwnerPID, error) {
	buf, err := getExtendedTCPTableBytes(afInet6)
	if err != nil || len(buf) < 4 {
		return nil, err
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	if count <= 0 || 4+count*rowSize > len(buf) {
		return nil, nil
	}
	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]mibTCP6RowOwnerPID, count)
	copy(out, rows)
	return out, nil
}

func queryProcessName(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	base := filepath.Base(windows.UTF16ToString(buf[:size]))
	return strings.TrimSuffix(base, filepath.Ext(base))
}
