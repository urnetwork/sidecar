//go:build darwin && (!ios || macos) && !ios_extension && !sidecar_http && (!sdk_mobile_bind || macos || (darwin && !ios))

// Whether another program has a harness's file open, on macOS (DESIGN-COMPUTE §37.13's there row): libproc's
// proc_listpidspath, which lsof's answer comes from too, by purego with no cgo as listeners_discover_darwin.go does.

package sidecar

import (
	"encoding/binary"
	"os"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// The most processes one answer lists: more than any file here has readers.
const scrubStoreOpenPidCount = 1024

// proc_listpidspath, bound at the first use; nil where libproc does not load.
var scrubStoreListPidsPath = sync.OnceValue(func() (list func(kind uint32, typeInfo uint32, path string, flags uint32, buffer unsafe.Pointer, size int32) int32) {
	defer func() {
		// purego panics on a symbol it cannot bind: the file's use is unknown, never a crash
		if recover() != nil {
			list = nil
		}
	}()
	handle, err := purego.Dlopen(listenersLibSystemPath, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return nil
	}
	purego.RegisterLibFunc(&list, handle, "proc_listpidspath")
	return list
})

// Whether a process other than this one has the file at name open. known is false where nothing could be read.
func scrubStoreOpenElsewhere(name string) (held bool, known bool) {
	list := scrubStoreListPidsPath()
	if list == nil {
		return false, false
	}
	buffer := make([]byte, 4*scrubStoreOpenPidCount)
	filled := list(listenersProcUidOnly, uint32(os.Geteuid()), name, 0, unsafe.Pointer(&buffer[0]), int32(len(buffer)))
	if filled < 0 {
		return false, false
	}
	for offset := 0; offset+4 <= int(filled) && offset+4 <= len(buffer); offset += 4 {
		if pid := int(int32(binary.NativeEndian.Uint32(buffer[offset:]))); 0 < pid && pid != os.Getpid() {
			return true, true
		}
	}
	return false, true
}
