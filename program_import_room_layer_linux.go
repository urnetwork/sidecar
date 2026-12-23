//go:build linux && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"

	"golang.org/x/sys/unix"
)

// The attributes of the layer that a snapshot keeps: what overlayfs marks a folder or a renamed file with, and a file's
// capabilities. The rest of overlayfs's are of this one mount.
func programImportLayerAttributes() []string {
	return []string{"trusted.overlay.opaque", "trusted.overlay.redirect", "trusted.overlay.metacopy", "security.capability"}
}

// The owner of a layer's file, whether it is a whiteout, and the inode of one with several names.
func programImportLayerStatOf(info fs.FileInfo) (*programImportLayerStat, error) {
	raw, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, ErrProgramImportSnapshot
	}
	stat := &programImportLayerStat{uid: int(raw.Uid), gid: int(raw.Gid)}
	stat.whiteout = raw.Mode&syscall.S_IFMT == syscall.S_IFCHR && raw.Rdev == 0
	if 1 < raw.Nlink && info.Mode().IsRegular() {
		stat.device, stat.inode = uint64(raw.Dev), raw.Ino
	}
	return stat, nil
}

// The extended attributes a layer may carry that name has, as an archive names them.
func programImportLayerXattrs(layer *os.Root, name string) (map[string]string, error) {
	file, err := layer.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	records := map[string]string{}
	value := make([]byte, 4096)
	for _, attribute := range programImportLayerAttributes() {
		n, err := unix.Fgetxattr(int(file.Fd()), attribute, value)
		switch {
		case err == nil:
			records[programImportLayerXattrPrefix+attribute] = string(value[:n])
		case !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP):
			return nil, err
		}
	}
	return records, nil
}

// Sets one extended attribute a layer may carry, and refuses any other.
func programImportLayerSetXattr(layer *os.Root, name, attribute, value string) error {
	for _, known := range programImportLayerAttributes() {
		if attribute != known {
			continue
		}
		file, err := layer.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		return unix.Fsetxattr(int(file.Fd()), attribute, []byte(value), 0)
	}
	return ErrProgramImportSnapshot
}

// Gives name its owner. A daemon that is not root, a test's, owns every file already.
func programImportLayerChown(layer *os.Root, name string, uid, gid int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return layer.Lchown(name, uid, gid)
}

// Makes the overlay's mark that name is removed.
func programImportLayerWhiteout(layer *os.Root, name string) error {
	folder, err := layer.Open(path.Dir(name))
	if err != nil {
		return err
	}
	defer folder.Close()
	return unix.Mknodat(int(folder.Fd()), path.Base(name), unix.S_IFCHR, 0)
}

// The container's root by the descriptor its daemon holds, which no name on the disk stands for.
func programImportRootName(handle *os.File) string {
	return fmt.Sprintf("/proc/self/fd/%d", handle.Fd())
}

// What changes whenever a file's content does. Its last word is the time of its last change of any kind, which only the
// kernel sets.
func programImportFileKey(info fs.FileInfo) ([5]uint64, bool) {
	raw, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return [5]uint64{}, false
	}
	return [5]uint64{uint64(raw.Dev), raw.Ino, uint64(raw.Size), uint64(raw.Mtim.Nano()), uint64(raw.Ctim.Nano())}, true
}
