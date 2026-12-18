//go:build linux && !android && !ios_extension && !sidecar_http

// Hints never return bytes to the Harness. Treat everything in the
// agents' container as untrusted, even the cache index and filenames.
package sidecar

import (
	"encoding/hex"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Stay under the authenticated root without following links or crossing
// mounts. A missing facility or unusual cache layout disables read-ahead.
func harnessCacheOpen(parent *os.File, name string, flags int) *os.File {
	raw, err := parent.SyscallConn()
	if err != nil {
		return nil
	}
	var result *os.File
	if err := raw.Control(func(dir uintptr) {
		fd, err := unix.Openat2(int(dir), name, &unix.OpenHow{
			Flags:   uint64(flags | unix.O_CLOEXEC),
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if err == nil {
			result = os.NewFile(uintptr(fd), name)
		}
	}); err != nil {
		if result != nil {
			result.Close()
		}
		return nil
	}
	return result
}

// Pin the inode without opening a device or named pipe. The descriptor
// used for the hint refers to that same regular file even after rename.
func harnessAdviseObject(directory *os.File, name string, limit int64) int64 {
	file := harnessCacheOpen(directory, name, unix.O_PATH)
	if file == nil {
		return 0
	}
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 || stat.Size <= 0 {
		return 0
	}
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOATIME|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	defer unix.Close(fd)
	size := min(limit, stat.Size)
	if unix.Fadvise(fd, 0, size, unix.FADV_WILLNEED) != nil {
		return 0
	}
	return size
}

// Go's default build cache stores a SHA-256 object in a directory
// named for its first byte. Cycle the shard with the admission order.
// A bounded scan of that one shard limits even an all-invalid index.
func harnessWarmBuildCache(root harnessJobRoot, settings HarnessHostSettings, shard byte, allowed func() bool) int64 {
	if settings.PrefetchBytes <= 0 || settings.PrefetchEntries <= 0 || !allowed() {
		return 0
	}
	directory, err := root.RootHandle()
	if err != nil {
		return 0
	}
	defer directory.Close()
	prefix := fmt.Sprintf("%02x", shard)
	cache := harnessCacheOpen(directory, "root/.cache/go-build/"+prefix, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if cache == nil {
		return 0
	}
	defer cache.Close()
	names, _ := cache.Readdirnames(settings.PrefetchEntries)
	var total int64
	for _, name := range names {
		if total >= settings.PrefetchBytes || !allowed() {
			break
		}
		if len(name) != 66 || name[:2] != prefix || name[64:] != "-d" {
			continue
		}
		if _, err := hex.DecodeString(name[:64]); err != nil {
			continue
		}
		total += harnessAdviseObject(cache, name, settings.PrefetchBytes-total)
	}
	return total
}
