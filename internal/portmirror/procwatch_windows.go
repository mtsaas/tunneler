//go:build windows

package portmirror

import (
	"sync"

	"golang.org/x/sys/windows"
)

type winWatchEntry struct {
	stopEvent windows.Handle
	done      chan struct{}
}

// PIDWatcher monitors a set of local process IDs on Windows using
// OpenProcess(SYNCHRONIZE) + WaitForMultipleObjects and invokes onExit when
// any watched process terminates.
type PIDWatcher struct {
	onExit  func()
	mu      sync.Mutex
	entries map[int]*winWatchEntry
	closed  bool
}

// NewPIDWatcher creates a Windows process exit watcher.
func NewPIDWatcher(onExit func()) (*PIDWatcher, error) {
	return &PIDWatcher{
		onExit:  onExit,
		entries: make(map[int]*winWatchEntry),
	}, nil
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

	var toStop []*winWatchEntry
	var alreadyExited bool

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	for pid, entry := range w.entries {
		if _, keep := desired[pid]; !keep {
			delete(w.entries, pid)
			toStop = append(toStop, entry)
		}
	}
	for pid := range desired {
		if _, exists := w.entries[pid]; exists {
			continue
		}
		procHandle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
		if err != nil {
			if err == windows.ERROR_INVALID_PARAMETER {
				alreadyExited = true
			}
			continue
		}
		stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			_ = windows.CloseHandle(procHandle)
			continue
		}
		entry := &winWatchEntry{
			stopEvent: stopEv,
			done:      make(chan struct{}),
		}
		w.entries[pid] = entry
		go w.watchOne(pid, procHandle, entry)
	}
	w.mu.Unlock()

	for _, e := range toStop {
		_ = windows.SetEvent(e.stopEvent)
	}
	if alreadyExited && w.onExit != nil {
		w.onExit()
	}
}

func (w *PIDWatcher) watchOne(pid int, procHandle windows.Handle, entry *winWatchEntry) {
	defer func() {
		_ = windows.CloseHandle(procHandle)
		_ = windows.CloseHandle(entry.stopEvent)
		close(entry.done)
	}()

	handles := []windows.Handle{procHandle, entry.stopEvent}
	ev, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
	if err == nil && ev == windows.WAIT_OBJECT_0 {
		w.mu.Lock()
		if cur, ok := w.entries[pid]; ok && cur == entry {
			delete(w.entries, pid)
		}
		w.mu.Unlock()
		if w.onExit != nil {
			w.onExit()
		}
	}
}

// Close stops all watched process waits.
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
	entries := make([]*winWatchEntry, 0, len(w.entries))
	for pid, e := range w.entries {
		entries = append(entries, e)
		delete(w.entries, pid)
	}
	w.mu.Unlock()

	for _, e := range entries {
		_ = windows.SetEvent(e.stopEvent)
	}
	for _, e := range entries {
		<-e.done
	}
	return nil
}
