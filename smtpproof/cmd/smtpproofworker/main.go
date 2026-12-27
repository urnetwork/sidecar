//go:build js && wasm && smtpproof_part

// smtpproofworker makes the proofs of ur.io's outside mail in a Worker of its own (owner decision 1340), so the page's own
// program neither holds the circuits nor stands still for the seconds a proof takes. It keeps nothing, asks no server for
// anything, and answers one request at a time: a part's statement and witness in, its proof out. The page ends its Worker
// to stop a proof. The tag smtpproof_part builds it without the rest of smtpproof, which needs the core:
//
//	GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -tags smtpproof_part ./cmd/smtpproofworker
//
// The other end is the sdk's js/cmd/sidecarwasm/smtp_prover_js.go.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"syscall/js"

	"github.com/urnetwork/sidecar/smtpproof"
	"github.com/urnetwork/sidecar/zk/vole"
)

const (
	// A MessagePort that the page's worker.js sets before it runs this program.
	portName = "urnetworkSidecarPort"
	// An answer's first octet, before the proof. notMade stands alone.
	proofMade    = 1
	proofNotMade = 0
	// What a proof keeps rather than works out again: about 3.5 million witness bits, more than any part of a mail but a
	// long header's needs. A phone's browser gives a page little more than a few hundred MiB.
	rowMemoryMaxByteCount = 64 << 20
)

func main() {
	port := js.Global().Get(portName)
	requests := make(chan []byte, 1)
	// setting onmessage also starts the port
	port.Set("onmessage", js.FuncOf(func(_ js.Value, args []js.Value) any {
		data := js.Global().Get("Uint8Array").New(args[0].Get("data"))
		request := make([]byte, data.Length())
		js.CopyBytesToGo(request, data)
		data.Call("fill", 0)
		go func() { requests <- request }()
		return nil
	}))
	settings := vole.DefaultProveSettings()
	settings.RowMemoryMaxByteCount = rowMemoryMaxByteCount
	// nothing else runs on this thread, and no message asks it to stop
	settings.Yield = nil
	for request := range requests {
		answer := prove(settings, request)
		clear(request)
		array := js.Global().Get("Uint8Array").New(len(answer))
		js.CopyBytesToJS(array, answer)
		buffer := array.Get("buffer")
		port.Call("postMessage", buffer, []any{buffer})
	}
}

// A request is the statement's length in 4 octets, the statement and the witness.
func prove(settings *vole.ProveSettings, request []byte) []byte {
	if len(request) < 4 {
		return []byte{proofNotMade}
	}
	statementByteCount := uint64(binary.BigEndian.Uint32(request))
	request = request[4:]
	if uint64(len(request)) < statementByteCount {
		return []byte{proofNotMade}
	}
	answer := &bytes.Buffer{}
	answer.WriteByte(proofMade)
	if err := smtpproof.ProveEncodedPart(context.Background(), settings, request[:statementByteCount], request[statementByteCount:], answer); err != nil {
		return []byte{proofNotMade}
	}
	return answer.Bytes()
}
