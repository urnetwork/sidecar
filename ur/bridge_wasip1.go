//go:build wasip1

// The bridge's own boundary: one import for each call, each area a module of its own, and the export that brings the
// answers (§58.5). A call's import is named by one function alone, and that function by the package's functions that
// make the call, so a program that never sends mail has no ur.mail in its import list. No table may hold them: whatever
// names them all links them all.

package ur

import (
	"runtime"
	"unsafe"
)

const inGoApp = true

//go:wasmimport ur.rt take
func rtTake(id uint32, pointer unsafe.Pointer, byteCount uint32) uint32

//go:wasmimport ur.app info
func appInfo(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.app cancel
func appCancel(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.tls listen
func tlsListen(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.tls accept
func tlsAccept(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.tls read
func tlsRead(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.tls write
func tlsWrite(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.tls close
func tlsClose(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.evs read
func evsRead(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.evs list
func evsList(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.evs write
func evsWrite(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.evs remove
func evsRemove(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.mail send
func mailSend(id uint32, pointer unsafe.Pointer, byteCount uint32)

// The host copies a request before its import returns, so the bytes need to live no longer.
func importedAppInfo(id uint32, request []byte) {
	appInfo(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedAppCancel(id uint32, request []byte) {
	appCancel(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedTlsListen(id uint32, request []byte) {
	tlsListen(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedTlsAccept(id uint32, request []byte) {
	tlsAccept(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedTlsRead(id uint32, request []byte) {
	tlsRead(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedTlsWrite(id uint32, request []byte) {
	tlsWrite(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedTlsClose(id uint32, request []byte) {
	tlsClose(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedEvsRead(id uint32, request []byte) {
	evsRead(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedEvsList(id uint32, request []byte) {
	evsList(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedEvsWrite(id uint32, request []byte) {
	evsWrite(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedEvsRemove(id uint32, request []byte) {
	evsRemove(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func importedMailSend(id uint32, request []byte) {
	mailSend(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

// The host has the answer to call id, byteCount bytes of it, which it keeps until this returns: taken first, whatever
// the code. Nothing before settle may wait.
//
//go:wasmexport ur_done
func urDone(id uint32, code int32, byteCount uint32) {
	content := make([]byte, byteCount)
	taken := rtTake(id, unsafe.Pointer(unsafe.SliceData(content)), byteCount)
	answerCall(id, code, content[:min(taken, byteCount)])
	settle()
}
