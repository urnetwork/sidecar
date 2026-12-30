//go:build linux && !ios_extension && !sidecar_http && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// Whether another program has a harness's file open, on Linux (DESIGN-COMPUTE §37.13's there row): each process's
// descriptors in /proc, as fuser reads them. Another account's process can't be read, and can't write a 0600 file.

package sidecar

import (
	"os"
	"path/filepath"
	"strconv"
)

// Whether a process other than this one has the file at name open. known is false where nothing could be read.
func scrubStoreOpenElsewhere(name string) (held bool, known bool) {
	info, err := os.Stat(name)
	if err != nil {
		return false, false
	}
	processes, err := os.ReadDir("/proc")
	if err != nil {
		return false, false
	}
	base := filepath.Base(name)
	for _, process := range processes {
		pid, err := strconv.Atoi(process.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		folder := filepath.Join("/proc", process.Name(), "fd")
		descriptors, err := os.ReadDir(folder)
		if err != nil {
			continue
		}
		for _, descriptor := range descriptors {
			link := filepath.Join(folder, descriptor.Name())
			if target, err := os.Readlink(link); err != nil || filepath.Base(target) != base {
				continue
			}
			if opened, err := os.Stat(link); err == nil && os.SameFile(info, opened) {
				return true, true
			}
		}
	}
	return false, true
}
