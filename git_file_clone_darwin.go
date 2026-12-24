//go:build !ios_extension && !sidecar_http && darwin

package sidecar

import (
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Makes name beneath root share source's blocks by fclonefileat(2), its mode set to perm: false with nothing left where
// the file system, or the two files' being on two of them, does not allow it.
func gitCloneFile(source *os.File, root *os.Root, name string, perm fs.FileMode) (bool, error) {
	directory, err := root.Open(filepath.Dir(name))
	if err != nil {
		return false, err
	}
	defer directory.Close()
	if err := unix.Fclonefileat(int(source.Fd()), int(directory.Fd()), filepath.Base(name), unix.CLONE_NOFOLLOW); err != nil {
		return false, nil
	}
	if err := root.Chmod(name, perm); err != nil {
		return false, root.Remove(name)
	}
	return true, nil
}
