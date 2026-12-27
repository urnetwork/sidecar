//go:build !ios_extension && !sidecar_http && linux

package sidecar

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// Makes name beneath root share source's blocks by FICLONE (ioctl_ficlonerange(2)): false with nothing left where the
// file system, or the two files' being on two of them, does not allow it.
func gitCloneFile(source *os.File, root *os.Root, name string, perm fs.FileMode) (bool, error) {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return false, err
	}
	err = unix.IoctlFileClone(int(file.Fd()), int(source.Fd()))
	closeErr := file.Close()
	if err == nil && closeErr == nil {
		return true, nil
	}
	return false, root.Remove(name)
}
