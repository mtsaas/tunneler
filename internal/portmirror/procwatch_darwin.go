//go:build darwin

package portmirror

import (
	"sync"

	"golang.org/x/sys/unix"
)

// PIDWatcher monitors a set of local process IDs using macOS kqueue
// EVFILT_PROC / NOTE_EXIT and invokes onExit as soon as any watched process
// terminates, enabling instant teardown of mirrored ports.
type PIDWatcher struct {
	kq      int
	wakeR   int
	wakeW   int
	onExit  func()
	mu      sync.Mutex
	watched map[int]struct{}
	closed  bool
	done    chan struct{}
}

// NewPIDWatcher starts a kqueue-backed process exit watcher.
func NewPIDWatcher(onExit func()) (*PIDWatcher, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		_ = unix.Close(kq)
		return nil, err
	}
	unix.CloseOnExec(kq)
	unix.CloseOnExec(pipeFDs[0])
	unix.CloseOnExec(pipeFDs[1])

	_, err = unix.Kevent(kq, []unix.Kevent_t{{
		Ident:  uint64(pipeFDs[0]),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_ADD | unix.EV_ENABLE,
	}}, nil, nil)
	if err != nil {
		_ = unix.Close(pipeFDs[0])
		_ = unix.Close(pipeFDs[1])
		_ = unix.Close(kq)
		return nil, err
	}

	w := &PIDWatcher{
		kq:      kq,
		wakeR:   pipeFDs[0],
		wakeW:   pipeFDs[1],
		onExit:  onExit,
		watched: make(map[int]struct{}),
		done:    make(chan struct{}),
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

	var alreadyExited bool
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	// Remove PIDs no longer listening.
	for pid := range w.watched {
		if _, keep := desired[pid]; !keep {
			_, _ = unix.Kevent(w.kq, []unix.Kevent_t{{
				Ident:  uint64(pid),
				Filter: unix.EVFILT_PROC,
				Flags:  unix.EV_DELETE,
			}}, nil, nil)
			delete(w.watched, pid)
		}
	}
	// Add newly observed PIDs.
	for pid := range desired {
		if _, exists := w.watched[pid]; exists {
			continue
		}
		_, err := unix.Kevent(w.kq, []unix.Kevent_t{{
			Ident:  uint64(pid),
			Filter: unix.EVFILT_PROC,
			Flags:  unix.EV_ADD | unix.EV_ENABLE | unix.EV_ONESHOT,
			Fflags: unix.NOTE_EXIT,
		}}, nil, nil)
		if err == nil {
			w.watched[pid] = struct{}{}
		} else if err == unix.ESRCH {
			alreadyExited = true
		}
	}
	w.mu.Unlock()

	if alreadyExited && w.onExit != nil {
		w.onExit()
	}
}

func (w *PIDWatcher) loop() {
	defer close(w.done)
	events := make([]unix.Kevent_t, 32)
	for {
		n, err := unix.Kevent(w.kq, nil, events, nil)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		exited := false
		w.mu.Lock()
		for i := 0; i < n; i++ {
			ev := events[i]
			if ev.Filter == unix.EVFILT_READ && int(ev.Ident) == w.wakeR {
				w.mu.Unlock()
				return
			}
			if ev.Filter == unix.EVFILT_PROC {
				delete(w.watched, int(ev.Ident))
				exited = true
			}
		}
		w.mu.Unlock()
		if exited && w.onExit != nil {
			w.onExit()
		}
	}
}

// Close stops the watcher and releases kernel resources.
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
	wakeW := w.wakeW
	w.mu.Unlock()

	_, _ = unix.Write(wakeW, []byte{1})
	<-w.done
	_ = unix.Close(w.wakeW)
	_ = unix.Close(w.wakeR)
	return unix.Close(w.kq)
}
