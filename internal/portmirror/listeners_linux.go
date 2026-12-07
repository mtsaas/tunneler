//go:build linux

package portmirror

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ListLocalListeners enumerates listening TCP sockets on Linux directly from
// /proc/net/tcp and /proc/net/tcp6 with zero external tools and CGO_ENABLED=0.
func ListLocalListeners(ctx context.Context) ([]ListenerInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var entries []ProcNetTCPEntry
	if f, err := os.Open("/proc/net/tcp"); err == nil {
		entries = append(entries, ParseProcNetTCP(f, false)...)
		_ = f.Close()
	}
	if f, err := os.Open("/proc/net/tcp6"); err == nil {
		entries = append(entries, ParseProcNetTCP(f, true)...)
		_ = f.Close()
	}
	if len(entries) == 0 {
		return nil, nil
	}

	needed := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if e.Inode != "" && e.Inode != "0" {
			needed[e.Inode] = struct{}{}
		}
	}
	inodeOwner := mapSocketInodesToOwners(ctx, needed)

	selfPID := os.Getpid()
	out := make([]ListenerInfo, 0, len(entries))
	for _, e := range entries {
		owner := inodeOwner[e.Inode]
		if owner.pid > 0 && owner.pid == selfPID {
			continue
		}
		out = append(out, ListenerInfo{
			Port:    e.Port,
			PID:     owner.pid,
			Process: owner.comm,
			Family:  e.Family,
		})
	}
	return out, nil
}

type procOwner struct {
	pid  int
	comm string
}

func mapSocketInodesToOwners(ctx context.Context, needed map[string]struct{}) map[string]procOwner {
	owners := make(map[string]procOwner, len(needed))
	if len(needed) == 0 {
		return owners
	}
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	remaining := len(needed)
	for _, de := range procEntries {
		if remaining == 0 || ctx.Err() != nil {
			break
		}
		if !de.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", de.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var comm string
		loadedComm := false
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := target[len("socket:[") : len(target)-1]
			if _, want := needed[inode]; !want {
				continue
			}
			if _, seen := owners[inode]; seen {
				continue
			}
			if !loadedComm {
				if data, err := os.ReadFile(filepath.Join("/proc", de.Name(), "comm")); err == nil {
					comm = strings.TrimSpace(string(data))
				}
				loadedComm = true
			}
			owners[inode] = procOwner{pid: pid, comm: comm}
			remaining--
			if remaining == 0 {
				break
			}
		}
	}
	return owners
}
