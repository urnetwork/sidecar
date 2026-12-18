//go:build darwin && cgo && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

package fileevents

/*
#include <stdint.h>
*/
import "C"

import "runtime/cgo"

// The queue is drained before the Go handle is deleted.
//
//export urFolderEvent
func urFolderEvent(handle C.uintptr_t, path *C.char, eventId C.uint64_t, gap C.int) {
	watch := cgo.Handle(handle).Value().(*Watch)
	watch.receive(C.GoString(path), uint64(eventId), gap != 0)
}
