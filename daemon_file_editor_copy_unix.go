//go:build (darwin || linux) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A private 0700 directory identifies its owner through the daemon
// process. The directory and leaf are never reused for another edit.
package sidecar

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// Only an actual process exit allows recovery. Permission errors and a
// reused pid are conservative, leaving the original unmodified.
func fileLeaseExited(pid int) bool {
	return pid > 0 && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

// Prefer the per-login runtime directory when available.
func fileLeaseDirectory() (string, error) {
	parent := ""
	if runtime.GOOS == "linux" {
		if home := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(home) {
			parent = home
		}
	}

	return os.MkdirTemp(parent, "ur-open-")
}

// Remember the exact on-disk directory. Recovery additionally pins an
// os.Root and checks it against the result of Lstat before opening a file.
func fileLeasePin(path string, info os.FileInfo) (uint64, uint64, func(), error) {
	dev, ino := folderDiskId(info)
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || ino == 0 {
		return 0, 0, nil, ErrFileEditorReadOnly
	}
	return dev, ino, func() {}, nil
}

// Do not follow a preexisting entry even in the private directory.
func fileLeaseWrite(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	written, err := file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if written != len(data) {
		return io.ErrShortWrite
	}
	return closeErr
}
