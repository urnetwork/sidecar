//go:build darwin && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Delivery from the serial FSEvents queue into the owning watch.
package fileevents

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FSEvents.h. A gap or changed mount invalidates the directory optimization.
const (
	mustScanSubDirs = 0x01
	userDropped     = 0x02
	kernelDropped   = 0x04
	idsWrapped      = 0x08
	historyDone     = 0x10
	rootChanged     = 0x20
	mounted         = 0x40
	unmounted       = 0x80
	gapFlags        = mustScanSubDirs | userDropped | kernelDropped | rootChanged | mounted | unmounted
)

// Only the key crosses the native boundary. The queue drains before
// unregistering, and a callback never holds the table lock during delivery.
var watches = struct {
	stateLock sync.Mutex
	next      uintptr
	byId      map[uintptr]*Watch
}{byId: make(map[uintptr]*Watch)}

// Allocate a distinct nonzero context for every active stream.
func register(watch *Watch) uintptr {
	watches.stateLock.Lock()
	defer watches.stateLock.Unlock()
	for {
		watches.next++
		if watches.next != 0 && watches.byId[watches.next] == nil {
			watches.byId[watches.next] = watch
			return watches.next
		}
	}
}

// Drop the last native reference after failure or shutdown.
func unregister(id uintptr) {
	watches.stateLock.Lock()
	delete(watches.byId, id)
	watches.stateLock.Unlock()
}

// Without UseCFTypes the paths are a char **. All three arrays belong
// to FSEvents and are valid only for the duration of this callback.
func deliver(_ uintptr, context uintptr, count uintptr, paths **byte, flags *uint32, ids *uint64) {
	watches.stateLock.Lock()
	watch := watches.byId[context]
	watches.stateLock.Unlock()
	if watch == nil || count == 0 {
		return
	}
	if paths == nil || flags == nil || ids == nil {
		watch.receive("", 0, true)
		return
	}
	names := unsafe.Slice(paths, count)
	eventIds := unsafe.Slice(ids, count)
	for i, event := range unsafe.Slice(flags, count) {
		if event&idsWrapped != 0 {
			// IDs from before a wrap are invalid. Request a full scan
			// and await a new ID before resuming from a checkpoint.
			watch.latest.Store(0)
			watch.receive("", 0, true)
			continue
		}
		gap := event&gapFlags != 0
		if !gap && event&historyDone != 0 {
			continue
		}
		if gap || names[i] == nil {
			watch.receive("", eventIds[i], true)
		} else {
			watch.receive(unix.BytePtrToString(names[i]), eventIds[i], false)
		}
	}
}
