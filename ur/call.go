// One call over the bridge (§58.5): a request goes out with an id and returns at once, the calling goroutine waits, and
// the host's answer comes by ur_done with that id. A request and an answer have one form: the length of a JSON head in
// four little-endian bytes, the head, then raw bytes.
//
// The host never answers "waits for approval": it keeps the call open until the person has answered. A context ends the
// wait here, and tells the host that nobody waits any more.

package ur

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"sync"
)

// One of bridge_wasip1.go's imports: a call's id, and where its request lies.
type importedCall func(id uint32, request []byte)

type answer struct {
	code int32
	// a head and bytes, or nothing
	content []byte
}

// A call that is out. It is answered once.
type openCall struct {
	id    uint32
	name  string
	thing string
	// holds the answer until it is taken, so that whoever brings it never waits
	answered chan *answer
}

// The calls that wait. The lock is held for a map's change alone, so ur_done, which may not wait, never does.
var openCalls = struct {
	stateLock sync.Mutex
	lastId    uint32
	idCalls   map[uint32]*openCall
}{idCalls: map[uint32]*openCall{}}

// A request's head: the call's own id, which app.cancel names, and what it asks.
type requestHead struct {
	Call uint32 `json:"call"`
	Args any    `json:"args"`
}

// Sends a request. The answer comes on the call's channel, whether anybody still reads it or not.
func startCall(name string, imported importedCall, thing string, head any, content []byte) (*openCall, error) {
	if !inGoApp {
		return nil, ErrNotGoApp
	}
	call := &openCall{name: name, thing: thing, answered: make(chan *answer, 1)}
	func() {
		openCalls.stateLock.Lock()
		defer openCalls.stateLock.Unlock()
		// an id goes round after four billion calls, and one that still waits is passed over
		for {
			openCalls.lastId += 1
			if openCalls.lastId != 0 && openCalls.idCalls[openCalls.lastId] == nil {
				break
			}
		}
		call.id = openCalls.lastId
		openCalls.idCalls[call.id] = call
	}()
	headBytes, err := json.Marshal(&requestHead{Call: call.id, Args: head})
	if err != nil {
		openCalls.stateLock.Lock()
		defer openCalls.stateLock.Unlock()
		delete(openCalls.idCalls, call.id)
		return nil, err
	}
	request := make([]byte, 0, 4+len(headBytes)+len(content))
	request = binary.LittleEndian.AppendUint32(request, uint32(len(headBytes)))
	request = append(request, headBytes...)
	request = append(request, content...)
	imported(call.id, request)
	return call, nil
}

// The host's answer to a call. Never waits: it runs in the host's own call.
func answerCall(id uint32, code int32, content []byte) {
	openCalls.stateLock.Lock()
	call := openCalls.idCalls[id]
	delete(openCalls.idCalls, id)
	openCalls.stateLock.Unlock()
	if call != nil {
		call.answered <- &answer{code: code, content: content}
	}
}

// The head's fields that an error uses.
type errorHead struct {
	Message string   `json:"message"`
	Devices []string `json:"devices"`
}

// Reads an answer: its head into head, unless that is nil, and its bytes.
func (self *openCall) read(answered *answer, head any) ([]byte, error) {
	headBytes, content := []byte("{}"), []byte(nil)
	if 4 <= len(answered.content) {
		byteCount := uint64(binary.LittleEndian.Uint32(answered.content))
		if byteCount <= uint64(len(answered.content)-4) {
			headBytes, content = answered.content[4:4+byteCount], answered.content[4+byteCount:]
		}
	}
	if answered.code != 0 {
		failed := &errorHead{}
		// an answer whose head doesn't read still has its code
		_ = json.Unmarshal(headBytes, failed)
		cause := codeErrors[answered.code]
		if cause == nil {
			cause = ErrFailed
		}
		return nil, &Error{Call: self.name, Thing: self.thing, Message: failed.Message, Devices: failed.Devices, cause: cause}
	}
	if head != nil {
		if err := json.Unmarshal(headBytes, head); err != nil {
			return nil, &Error{Call: self.name, Thing: self.thing, Message: "the answer doesn't read: " + err.Error(), cause: ErrFailed}
		}
	}
	return content, nil
}

// Waits for the answer, or for ctx.
func (self *openCall) wait(ctx context.Context, head any) ([]byte, error) {
	select {
	case answered := <-self.answered:
		return self.read(answered, head)
	case <-ctx.Done():
		self.cancel()
		return nil, context.Cause(ctx)
	}
}

// Tells the host that nobody waits for this call. What it already did stays done.
func (self *openCall) cancel() {
	startCall("app.cancel", importedAppCancel, "", &struct {
		Canceled uint32 `json:"canceled"`
	}{Canceled: self.id}, nil)
}

// Sends a request and waits for its answer.
func callHost(ctx context.Context, name string, imported importedCall, thing string, request any, content []byte, head any) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	call, err := startCall(name, imported, thing, request, content)
	if err != nil {
		return nil, err
	}
	return call.wait(ctx, head)
}
