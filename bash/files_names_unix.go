//go:build unix

package bash

import "syscall"

// What a disk's own answer says of a file's names.
func systemFileNames(sys any) (names FileNames, ok bool) {
	stat, ok := sys.(*syscall.Stat_t)
	if !ok || stat == nil {
		return FileNames{}, false
	}
	return FileNames{Count: int(stat.Nlink), Device: uint64(stat.Dev), Number: uint64(stat.Ino)}, true
}
