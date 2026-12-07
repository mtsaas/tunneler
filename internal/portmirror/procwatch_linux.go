//go:build linux

package portmirror

import (
	"sync"

	"golang.org/x/sys/unix"
)

// PIDWatcher monitors a set of local process IDs using Linux pidfd_open + poll
// and invokes onExit as soon as any watched process exits.
type PIDWatcher struct {
	wakeR  int
	wakeW  int
	onExit func()
	mu     sync.Mutex
	fds    map[int]int // pid -> pidfd
	closed bool
	done   chan struct{}
}

// NewPIDWatcher starts a pidfd-backed process exit watcher.
func NewPIDWatcher(onExit func()) (*PIDWatcher, error) {
	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	w := &PIDWatcher{
		wakeR:  pipeFDs[0],
		wakeW:  pipeFDs[1],
		onExit: onExit,
		fds:    make(map[int]int),
		done:   make(chan struct{}),
	}
	go w.loop()
	return w, nil
}

// SetPIDs reconciles the watched PID set.
func (w *PIDWatcher) SetPIDs(pids []int) {
	if w == nil {
		return
	}
	desired := make(map[int]struct{}, len(pids))
	for _, pid := range pids {
		if pid > 0 {
			desired[pid] = struct{}{}
		}
	}

	var changed, alreadyExited bool
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	for pid, fd := range w.fds {
		if _, keep := desired[pid]; !keep {
			_ = unix.Close(fd)
			delete(w.fds, pid)
			changed = true
		}
	}
	for pid := range desired {
		if _, exists := w.fds[pid]; exists {
			continue
		}
		fd, err := unix.PidfdOpen(pid, 0)
		if err == nil {
			unix.CloseOnExec(fd)
			w.fds[pid] = fd
			changed = true
		} else if err == unix.ESRCH {
			alreadyExited = true
		}
	}
	w.mu.Unlock()

	if changed {
		_, _ = unix.Write(w.wakeW, []byte{1})
	}
	if alreadyExited && w.onExit != nil {
		w.onExit()
	}
}

func (w *PIDWatcher) loop() {
	defer close(w.done)
	var drain [64]byte
	for {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return
		}
		pollFDs := make([]unix.PollFd, 0, 1+len(w.fds))
		pollFDs = append(pollFDs, unix.PollFd{Fd: int32(w.wakeR), Events: unix.POLLIN})
		fdToPID := make(map[int32]int, len(w.fds))
		for pid, fd := range w.fds {
			pollFDs = append(pollFDs, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
			fdToPID[int32(fd)] = pid
		}
		w.mu.Unlock()

		n, err := unix.Poll(pollFDs, -1)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		if pollFDs[0].Revents != 0 {
			for {
				if _, err := unix.Read(w.wakeR, drain[:]); err != nil {
					break
				}
			}
		}

		exited := false
		w.mu.Lock()
		for _, pfd := range pollFDs[1:] {
			if pfd.Revents == 0 {
				continue
			}
			if pid, ok := fdToPID[pfd.Fd]; ok {
				if curFD, exists := w.fds[pid]; exists && int32(curFD) == pfd.Fd {
					_ = unix.Close(curFD)
					delete(w.fds, pid)
				}
				exited = true
			}
		}
		closed := w.closed
		w.mu.Unlock()

		if closed {
			return
		}
		if exited && w.onExit != nil {
			w.onExit()
		}
	}
}

// Close stops the watcher and closes all open pidfds.
func (w *PIDWatcher) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.mu.Unlock()

	_, _ = unix.Write(w.wakeW, []byte{1})
	<-w.done

	w.mu.Lock()
	for pid, fd := range w.fds {
		_ = unix.Close(fd)
		delete(w.fds, pid)
	}
	w.mu.Unlock()

	_ = unix.Close(w.wakeW)
	return unix.Close(w.wakeR)
}
