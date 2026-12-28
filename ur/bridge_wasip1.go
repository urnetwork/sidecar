//go:build wasip1

// The file's own boundary (§58.5): the pipe's two imports, one import for each area, and the export by which the app says
// that bytes wait. An area's import is named by one function alone, and that function by those that call the area, so a
// program that never sends mail has no ur.mail in its import list. No table may hold them: whatever names them all links
// them all.

package ur

import (
	"runtime"
	"unsafe"
)

const inGoApp = true

//go:wasmimport ur.pipe write
func pipeWrite(pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.pipe read
func pipeRead(pointer unsafe.Pointer, byteCount uint32) uint32

//go:wasmimport ur.device open
func deviceOpen(stream uint32)

//go:wasmimport ur.net open
func netOpen(stream uint32)

//go:wasmimport ur.tls open
func tlsOpen(stream uint32)

//go:wasmimport ur.evs open
func evsOpen(stream uint32)

//go:wasmimport ur.mail open
func mailOpen(stream uint32)

func openDevice(stream uint32) { deviceOpen(stream) }
func openNet(stream uint32)    { netOpen(stream) }
func openTls(stream uint32)    { tlsOpen(stream) }
func openEvs(stream uint32)    { evsOpen(stream) }
func openMail(stream uint32)   { mailOpen(stream) }

// The app copies the frames before the import returns, and never waits.
func sendFrames(frames []byte) {
	pipeWrite(unsafe.Pointer(unsafe.SliceData(frames)), uint32(len(frames)))
	runtime.KeepAlive(frames)
}

// The app has byteCount bytes for the file, which it keeps until this returns: read first, and all of them. Nothing before
// settle may wait, and taking them in never does.
//
//go:wasmexport ur_data
func urData(byteCount uint32) {
	frames := make([]byte, byteCount)
	count := pipeRead(unsafe.Pointer(unsafe.SliceData(frames)), byteCount)
	if err := host.Receive(frames[:min(count, byteCount)]); err != nil {
		// every stream ends by it; there is nobody else to tell
		host.Close(err)
	}
	settle()
}
