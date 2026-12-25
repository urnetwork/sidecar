// One call (§58.5): it opens a stream of its area, writes its request, and reads the answer to its end. The host never
// answers "waits for approval": it answers once the person has. A context that ends closes the stream, and the host
// hears by that that nobody waits any more. What was done till then stays done.

package ur

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// The file's end of the pipe.
var host = wire.NewPipe(&wire.PipeSettings{Send: sendFrames})

// Holds a stream's opening together with its telling: the host takes their numbers in order.
var openLock sync.Mutex

// One of bridge_wasip1.go's imports, by which an area opens a stream.
type areaOpen func(stream uint32)

type call struct {
	// as "evs.read"
	name string
	// what it is about: a path, a name or an address
	thing  string
	stream *wire.Stream
}

func openCall(area string, open areaOpen, name string, thing string) (*call, error) {
	if !inGoApp {
		return nil, ErrNotGoApp
	}
	call := &call{name: strings.TrimPrefix(area, "ur.") + "." + name, thing: thing}
	openLock.Lock()
	defer openLock.Unlock()
	stream, err := host.Open()
	if err != nil {
		return nil, call.failed(err)
	}
	open(stream.Id())
	call.stream = stream
	return call, nil
}

// What went wrong with the stream, as this package's errors.
func (self *call) failed(err error) error {
	failed := &Error{Call: self.name, Thing: self.thing, cause: ErrFailed}
	closed := &wire.ClosedError{}
	switch {
	case errors.As(err, &closed):
		failed.cause = codeError(closed.Code)
	case errors.Is(err, wire.ErrTooManyStreams):
		failed.cause = ErrTooMuch
	case errors.Is(err, io.EOF):
		failed.cause = fs.ErrClosed
	default:
		failed.Message = err.Error()
	}
	return failed
}

func (self *call) request(name string, args any) error {
	argsBytes, err := json.Marshal(args)
	if err != nil {
		return err
	}
	return wire.WriteMessage(self.stream, &wire.RequestHead{Call: name, Args: argsBytes}, nil)
}

// Reads the answer's head, and its result into result unless that is nil.
func (self *call) answer(result any) error {
	head := &wire.AnswerHead{}
	if err := wire.ReadHead(self.stream, head); err != nil {
		return self.failed(err)
	}
	if head.Code != 0 {
		return &Error{Call: self.name, Thing: self.thing, Message: head.Message, Devices: head.Devices, cause: codeError(head.Code)}
	}
	if result != nil && 0 < len(head.Result) {
		if err := json.Unmarshal(head.Result, result); err != nil {
			return self.failed(err)
		}
	}
	return nil
}

// Runs step, and closes the stream once ctx ends, which ends every wait on it.
func (self *call) within(ctx context.Context, step func() error) error {
	stop := context.AfterFunc(ctx, func() { self.stream.Close() })
	err := step()
	if !stop() {
		return context.Cause(ctx)
	}
	return err
}

// Asks and waits for the answer: its result into result unless that is nil, and its bytes.
func callHost(ctx context.Context, area string, open areaOpen, name string, thing string, args any, content []byte, result any) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	call, err := openCall(area, open, name, thing)
	if err != nil {
		return nil, err
	}
	defer call.stream.Close()
	var answered []byte
	err = call.within(ctx, func() error {
		// a host that has seen enough answers before the end of the content and takes no more of it, so the answer is read
		// whatever became of the writing
		if err := call.request(name, args); err == nil && 0 < len(content) {
			call.stream.Write(content)
		}
		call.stream.CloseWrite()
		if err := call.answer(result); err != nil {
			return err
		}
		var err error
		if answered, err = io.ReadAll(call.stream); err != nil {
			return call.failed(err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return answered, nil
}

// Asks for something that goes on: the call's stream stays open after the answer. ctx ends the wait for the answer alone.
func openHost(ctx context.Context, area string, open areaOpen, name string, thing string, args any, result any) (*call, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	call, err := openCall(area, open, name, thing)
	if err != nil {
		return nil, err
	}
	err = call.within(ctx, func() error {
		// what the host says of a request that it cut off is in the answer
		call.request(name, args)
		return call.answer(result)
	})
	if err != nil {
		call.stream.Close()
		return nil, err
	}
	return call, nil
}
