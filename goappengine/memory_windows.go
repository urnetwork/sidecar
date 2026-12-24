//go:build windows && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"errors"
	"math"
	"unsafe"

	"golang.org/x/sys/windows"
)

func reservePages(byteCount uint64) ([]byte, error) {
	if byteCount == 0 || math.MaxInt < byteCount {
		return nil, errors.New("no such memory")
	}
	address, err := windows.VirtualAlloc(0, uintptr(byteCount), windows.MEM_RESERVE, windows.PAGE_NOACCESS)
	if err != nil {
		return nil, err
	}
	// the address is the system's, not one of the collector's, which go vet can't tell from the number
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&address)), int(byteCount)), nil
}

func usePages(pages []byte) error {
	_, err := windows.VirtualAlloc(uintptr(unsafe.Pointer(unsafe.SliceData(pages))), uintptr(len(pages)), windows.MEM_COMMIT, windows.PAGE_READWRITE)
	return err
}

func releasePages(reserved []byte) error {
	return windows.VirtualFree(uintptr(unsafe.Pointer(unsafe.SliceData(reserved))), 0, windows.MEM_RELEASE)
}

var globalMemoryStatus = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

func freeMemory() (int64, error) {
	// MEMORYSTATUSEX, whose numbers are bytes but for the first two
	status := struct {
		length, load                                                                                         uint32
		totalPhysical, availablePhysical, totalPage, availablePage, totalVirtual, availableVirtual, extended uint64
	}{}
	status.length = uint32(unsafe.Sizeof(status))
	if ok, _, err := globalMemoryStatus.Call(uintptr(unsafe.Pointer(&status))); ok == 0 {
		return 0, err
	}
	// what is promised counts there too, against the memory and the page file together
	return int64(min(status.availablePhysical, status.availablePage)), nil
}
