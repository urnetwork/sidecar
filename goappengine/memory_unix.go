//go:build ((darwin && (!ios || macos)) || (linux && !android)) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"errors"
	"math"

	"golang.org/x/sys/unix"
)

func reservePages(byteCount uint64) ([]byte, error) {
	if byteCount == 0 || math.MaxInt < byteCount {
		return nil, errors.New("no such memory")
	}
	return unix.Mmap(-1, 0, int(byteCount), unix.PROT_NONE, unix.MAP_ANON|unix.MAP_PRIVATE)
}

func usePages(pages []byte) error {
	return unix.Mprotect(pages, unix.PROT_READ|unix.PROT_WRITE)
}

func releasePages(reserved []byte) error {
	return unix.Munmap(reserved)
}
