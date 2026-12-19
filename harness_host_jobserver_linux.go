//go:build linux && !android && !ios_extension && !sidecar_http

// A named FIFO inside the existing agents' container. Neither side inherits
// a daemon descriptor. The name contains no argument or workspace input.
package sidecar

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

// The duplicate root survives until this exact pipe is removed.
type harnessLinuxJobPipe struct {
	root *os.File
	fd   int
	name string
	stat unix.Stat_t
}

// Validate the opened object before changing permissions or writing any bytes.
func newHarnessJobPipe(root harnessJobRoot, cores int) (harnessJobPipe, error) {
	if cores < 1 {
		return nil, errors.New("missing CPU tokens")
	}
	directory, err := root.RootHandle()
	if err != nil {
		return nil, err
	}
	dir := int(directory.Fd())
	name := ".ur-jobserver-" + NewId().String()
	if err := unix.Mkfifoat(dir, name, 0600); err != nil {
		directory.Close()
		return nil, err
	}
	fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(dir, name, 0)
		directory.Close()
		return nil, err
	}
	pipe := &harnessLinuxJobPipe{root: directory, fd: fd, name: name}
	if err := unix.Fstat(fd, &pipe.stat); err != nil || pipe.stat.Mode&unix.S_IFMT != unix.S_IFIFO || pipe.stat.Nlink != 1 || pipe.stat.Uid != uint32(os.Geteuid()) {
		pipe.close()
		return nil, errors.New("invalid jobserver pipe")
	}
	// Allow the container's mapped uid to use this FIFO in its own root.
	if err := unix.Fchmod(fd, 0666); err != nil {
		pipe.close()
		return nil, err
	}
	for range cores {
		if err := pipe.give(); err != nil {
			pipe.close()
			return nil, err
		}
	}
	return pipe, nil
}

// One byte is one grant. Do not block behind an engine's children.
func (self *harnessLinuxJobPipe) take() (bool, error) {
	var byteToken [1]byte
	n, err := unix.Read(self.fd, byteToken[:])
	if errors.Is(err, unix.EAGAIN) {
		return false, nil
	}
	return n == 1, err
}

// GNU make's normal token is a plus byte. No byte carries application data.
func (self *harnessLinuxJobPipe) give() error {
	n, err := unix.Write(self.fd, []byte{'+'})
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("jobserver token lost")
	}
	return nil
}

// Absolute only within the container root.
func (self *harnessLinuxJobPipe) path() string { return "/" + self.name }

// Do not unlink a replacement created after a container restart.
func (self *harnessLinuxJobPipe) close() error {
	defer self.root.Close()
	defer unix.Close(self.fd)
	var current unix.Stat_t
	dir := int(self.root.Fd())
	if err := unix.Fstatat(dir, self.name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if current.Dev != self.stat.Dev || current.Ino != self.stat.Ino {
		return errors.New("jobserver pipe replaced")
	}
	return unix.Unlinkat(dir, self.name, 0)
}
