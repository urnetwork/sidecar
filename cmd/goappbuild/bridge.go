//go:build wasip1

// The program's own bridge to the page Worker, in the form that every Go app's has (package ur): a request goes out with an
// id, and ur_done brings its answer. ur itself isn't used, since a program that imports it names ur's calls too.

package main

import (
	"context"
	"fmt"
	"runtime"
	"unsafe"
)

//go:wasmimport ur.rt take
//go:noescape
func rtTake(id uint32, pointer unsafe.Pointer, byteCount uint32) uint32

//go:wasmimport ur.build begin
//go:noescape
func importedBegin(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.build progress
//go:noescape
func importedProgress(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.build fetch
//go:noescape
func importedFetch(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.build tool
//go:noescape
func importedTool(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.build kept
//go:noescape
func importedKept(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.build keep
//go:noescape
func importedKeep(id uint32, pointer unsafe.Pointer, byteCount uint32)

//go:wasmimport ur.build end
//go:noescape
func importedEnd(id uint32, pointer unsafe.Pointer, byteCount uint32)

// The host copies a request before its import returns, so the bytes need to live no longer.
func buildBegin(id uint32, request []byte) {
	importedBegin(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func buildProgress(id uint32, request []byte) {
	importedProgress(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func buildFetch(id uint32, request []byte) {
	importedFetch(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func buildTool(id uint32, request []byte) {
	importedTool(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func buildKept(id uint32, request []byte) {
	importedKept(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func buildKeep(id uint32, request []byte) {
	importedKeep(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

func buildEnd(id uint32, request []byte) {
	importedEnd(id, unsafe.Pointer(unsafe.SliceData(request)), uint32(len(request)))
	runtime.KeepAlive(request)
}

type hostAnswer struct {
	code    int32
	content []byte
}

// The calls that are out. One thread runs all of this, and nothing in here lets another goroutine in between, so there is
// no lock: a lock is what ur_done may not wait for.
var (
	lastCallId    uint32
	idHostAnswers = map[uint32]chan *hostAnswer{}
)

// Sends a request. Its answer waits on the channel, whether anybody reads it or not.
func startCall(call func(id uint32, request []byte), request []byte) <-chan *hostAnswer {
	lastCallId += 1
	id := lastCallId
	answers := make(chan *hostAnswer, 1)
	idHostAnswers[id] = answers
	call(id, request)
	return answers
}

func callHost(ctx context.Context, call func(id uint32, request []byte), request []byte) ([]byte, error) {
	answers := startCall(call, request)
	select {
	case answer := <-answers:
		if answer.code != 0 {
			return nil, fmt.Errorf("the page Worker answered %d", answer.code)
		}
		return answer.content, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// The host has the answer to call id, byteCount bytes of it, which it keeps until this returns.
//
//go:wasmexport ur_done
func urDone(id uint32, code int32, byteCount uint32) {
	content := make([]byte, byteCount)
	taken := rtTake(id, unsafe.Pointer(unsafe.SliceData(content)), byteCount)
	if answers := idHostAnswers[id]; answers != nil {
		delete(idHostAnswers, id)
		answers <- &hostAnswer{code: code, content: content[:min(taken, byteCount)]}
	}
	settle()
}
