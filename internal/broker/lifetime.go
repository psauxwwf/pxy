//go:build linux

package broker

import (
	"sync"

	"golang.org/x/sys/unix"
)

// lifetimeRegistry tracks processes that have loaded the shim. A process is
// registered by PID (and kept alive through a pidfd when the kernel supports
// it) plus the lifetime control connection it holds open as a fallback for
// kernels without pidfd_open. The connection may disappear when an application
// closes inherited descriptors for daemonization; the pidfd keeps the broker
// alive until the registered process actually exits.
type lifetimeRegistry struct {
	mu     sync.Mutex
	pids   map[int]*lifetimePid
	conns  int
	closed bool
	wake   int // eventfd waking the pidfd poller; -1 until first pid
	done   chan struct{}
	notify chan struct{}
}

type lifetimePid struct {
	fd int
}

func newLifetimeRegistry() *lifetimeRegistry {
	return &lifetimeRegistry{
		pids:   make(map[int]*lifetimePid),
		wake:   -1,
		notify: make(chan struct{}, 1),
	}
}

func (r *lifetimeRegistry) signalLocked() {
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

func (r *lifetimeRegistry) signal() {
	r.signalLocked()
}

func (r *lifetimeRegistry) wakeLocked() {
	if r.wake < 0 {
		return
	}
	var one [8]byte
	one[0] = 1
	for {
		_, err := unix.Write(r.wake, one[:])
		if err == unix.EINTR {
			continue
		}
		return
	}
}

// active reports whether any registered process is still alive or any shim
// lifetime connection remains open.
func (r *lifetimeRegistry) active() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pids) > 0 || r.conns > 0
}

// changes returns a channel notified whenever active() may have changed.
func (r *lifetimeRegistry) changes() <-chan struct{} {
	return r.notify
}

// addConn records one open shim lifetime connection and registers the caller
// PID. The connection lease is a fallback when pidfd_open is unavailable.
func (r *lifetimeRegistry) addConn(pid int) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.conns++
	r.mu.Unlock()
	r.signal()
	r.registerPID(pid)
}

func (r *lifetimeRegistry) removeConn() {
	r.mu.Lock()
	if r.conns > 0 {
		r.conns--
	}
	r.signalLocked()
	r.mu.Unlock()
}

func (r *lifetimeRegistry) registerPID(pid int) {
	if pid <= 0 {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	// A PID can be re-used after the old owner exits. If a previous entry is
	// already readable it is stale; drop it before opening a new pidfd.
	if entry, ok := r.pids[pid]; ok {
		pfd := []unix.PollFd{{Fd: int32(entry.fd), Events: unix.POLLIN}}
		if n, err := unix.Poll(pfd, 0); err == nil && n > 0 && pfd[0].Revents != 0 {
			unix.Close(entry.fd)
			delete(r.pids, pid)
		} else {
			r.mu.Unlock()
			return
		}
	}
	if r.wake < 0 {
		fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			r.mu.Unlock()
			return
		}
		r.wake = fd
		r.done = make(chan struct{})
		go r.watch(r.wake, r.done)
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		r.mu.Unlock()
		return
	}
	r.pids[pid] = &lifetimePid{fd: pidfd}
	r.wakeLocked()
	r.signalLocked()
	r.mu.Unlock()
}

func (r *lifetimeRegistry) watch(wake int, done chan struct{}) {
	defer close(done)
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		type watchedPid struct {
			pid int
			fd  int
		}
		fds := make([]unix.PollFd, 0, len(r.pids)+1)
		fds = append(fds, unix.PollFd{Fd: int32(wake), Events: unix.POLLIN})
		watched := make([]watchedPid, 0, len(r.pids))
		for pid, entry := range r.pids {
			fds = append(fds, unix.PollFd{Fd: int32(entry.fd), Events: unix.POLLIN})
			watched = append(watched, watchedPid{pid: pid, fd: entry.fd})
		}
		r.mu.Unlock()

		_, err := unix.Poll(fds, -1)
		if err != nil && err != unix.EINTR {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		if err == nil {
			// Drain the eventfd; readiness is level-triggered and any change
			// is picked up by rebuilding the poll set on the next iteration.
			var buf [8]byte
			for {
				_, readErr := unix.Read(wake, buf[:])
				if readErr == unix.EINTR {
					continue
				}
				break
			}
			changed := false
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				return
			}
			for i, pfd := range fds[1:] {
				if pfd.Revents == 0 {
					continue
				}
				entry := r.pids[watched[i].pid]
				if entry == nil || entry.fd != watched[i].fd {
					continue
				}
				delete(r.pids, watched[i].pid)
				unix.Close(entry.fd)
				changed = true
			}
			if changed {
				r.signalLocked()
			}
			r.mu.Unlock()
		}
	}
}

func (r *lifetimeRegistry) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	for pid, entry := range r.pids {
		unix.Close(entry.fd)
		delete(r.pids, pid)
	}
	r.conns = 0
	r.wakeLocked()
	r.signalLocked()
	wake := r.wake
	done := r.done
	r.wake = -1
	r.mu.Unlock()
	if done != nil {
		// The watcher closes the eventfd after observing closed. Wait for it
		// so a completed Serve leaves no poller goroutine behind. The wake
		// write above makes this immediate.
		<-done
		if wake >= 0 {
			unix.Close(wake)
		}
	}
}
