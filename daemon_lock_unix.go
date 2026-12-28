//go:build !ios_extension && (!js && !windows && !android && (!ios || macos))

// The instance lock (§5.8): an exclusive flock on <state>/lock, held for the daemon's life, so one daemon serves an
// instance. flock binds the lock to the open file, so a second open fails it even in one process, and the kernel
// drops it when the daemon dies. A purge deletes the file while it holds the lock (RemoveDaemonState), so a file that
// was opened before that and locked after it is no longer the instance's: the next daemon would make and lock another.

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The lock file's name in <state>.
const daemonLockFileName = "lock"

// Takes the instance's lock, making <state> 0700 if it is missing. ErrDaemonRunning when another holds it.
func acquireDaemonLock(stateDirectory string) (io.Closer, error) {
	path := filepath.Join(stateDirectory, daemonLockFileName)
	for {
		if err := os.MkdirAll(stateDirectory, 0o700); err != nil {
			return nil, err
		}
		file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		testHookBarrier("daemon_lock.opened", "")
		current, err := lockDaemonFile(file, path)
		if err != nil {
			file.Close()
			return nil, err
		}
		if current {
			return file, nil
		}
		// deleted since it was opened, with the state it locked: once more for each purge that ends just now
		file.Close()
	}
}

// Locks file, which was opened at path, and answers whether path names it still. ErrDaemonRunning when another holds it.
func lockDaemonFile(file *os.File, path string) (bool, error) {
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return false, ErrDaemonRunning
		}
		return false, err
	}
	locked, err := file.Stat()
	if err != nil {
		return false, err
	}
	named, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(locked, named), nil
}

// Whether a daemon has the instance's lock now. It makes nothing, and holds the lock for no longer than the look.
func DaemonLockHeld(stateDirectory string) (bool, error) {
	file, err := os.Open(filepath.Join(stateDirectory, daemonLockFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	err = unix.Flock(int(file.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}
