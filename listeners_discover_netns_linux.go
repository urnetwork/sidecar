//go:build linux && !android && !ios_extension && !sidecar_http

// An enclave's agents' container's socket tables (DESIGN-COMPUTE §26.4's Enclaves paragraph, §26.5's Linux row;
// LSTN-M14-01): the enclave's daemon, root outside the container, dumps the container's network namespace too, through
// Linux's discoverer (listeners_discover_linux.go) whose two netlink sockets are made inside that namespace.
//
//	switch   each netlink socket is made on an OS thread locked to its goroutine, moved into the network namespace of
//	         the container's first process and back to its own before it is released, so no other goroutine ever runs
//	         in the container's namespace; a thread that cannot return ends with its goroutine and serves nothing else
//	         (listenersInNamespace, which the tests replace). A socket's namespace is fixed when it is made, so its
//	         dumps read the container's tables from any thread after
//	owners   the host's /proc, read as root: the container's processes are the host's too, and their sockets' inodes the
//	         one kernel's
//	range    /proc/sys/net/ipv4/ip_local_port_range opened on the same switch, since the file shows the namespace of
//	         whoever opens it, and kept: its reads show the container's range from any thread after, which judges the
//	         container's UDP sockets (§26.5's UDP rule)
//
// Never a probe: as Linux's discoverer, it opens no socket but netlink's and sends nothing to any port (D-LSTN-2).

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Opens a file of /proc: os.Open, which the tests replace to see where the container's range is opened.
var listenersOpenProcFile = os.Open

// Runs work on an OS thread moved into pid's network namespace, which returns to its own namespace before it is
// released (the file's switch row): a seam the tests replace.
var listenersInNamespace = func(pid int, work func() error) error {
	errs := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		own, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errs <- err
			return
		}
		defer unix.Close(own)
		target, err := unix.Open(listenersProcRoot+"/"+strconv.Itoa(pid)+"/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errs <- err
			return
		}
		defer unix.Close(target)
		if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errs <- err
			return
		}
		workErr := work()
		if err := unix.Setns(own, unix.CLONE_NEWNET); err != nil {
			// still locked: the thread ends with this goroutine
			errs <- errors.Join(workErr, err)
			return
		}
		runtime.UnlockOSThread()
		errs <- workErr
	}()
	return <-errs
}

// Opens Linux's discoverer inside pid's network namespace (listenersNamespaceOpen): its two netlink sockets made there
// and its port range opened there, its owners read from the host's /proc.
func listenersOpenInNamespace(settings *ListenersSettings) listenersNamespaceOpen {
	return func(pid int) (ListenersDiscoverer, error) {
		discoverer, err := newListenersLinuxDiscovererOver(settings, listenersProcRoot, func() (*os.File, syscall.RawConn, error) {
			var file *os.File
			var conn syscall.RawConn
			err := listenersInNamespace(pid, func() error {
				var err error
				file, conn, err = listenersOpenNetlink()
				return err
			})
			return file, conn, err
		}, func() (*os.File, error) {
			var file *os.File
			err := listenersInNamespace(pid, func() error {
				var err error
				file, err = listenersOpenProcFile(filepath.Join(listenersProcRoot, listenersPortRangePath))
				return err
			})
			return file, err
		})
		if err != nil {
			return nil, err
		}
		return discoverer, nil
	}
}
