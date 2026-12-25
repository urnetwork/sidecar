//go:build !ios_extension && !sidecar_http

// The app's end of the pipe to a Go app's file (DESIGN-COMPUTE.md §58.5; CO-200; WASM-18): each stream that the file
// opens is one call, answered on a goroutine of its own, so a call that waits holds up nothing but itself. The frames,
// the streams and their credit are protocol/wire's.
//
// The pipe has no other door: no socket, no port and no file. It ends with the file, or with the run's context, whichever
// is first, and ends every stream with it.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// The file's frames broke the pipe's rules.
var errGoAppPipe = errors.New("go app: it broke the rules of its pipe")

// The engine's way to a run.
type goAppPipe struct {
	run *goAppRun
	// set once the engine attached
	pipe *wire.Pipe
}

var _ GoAppPipe = (*goAppPipe)(nil)

// Takes the way to the file, before its first instruction.
func (self *goAppPipe) Attach(send func(frames []byte)) {
	self.pipe = wire.NewPipe(&wire.PipeSettings{IsHost: true, Send: send})
}

// Starts what answers a stream that the file opened.
func (self *goAppPipe) Open(area string, id uint32) {
	stream, err := self.pipe.Opened(id)
	if err != nil {
		self.run.cancel(errors.Join(errGoAppPipe, err))
		return
	}
	if stream == nil || !self.run.begin() {
		// over the limit, which the file was told, or the run is over
		return
	}
	go func() {
		defer self.run.calls.Done()
		self.run.serveStream(self, area, stream)
	}()
}

// Takes frames of the file's.
func (self *goAppPipe) Write(frames []byte) {
	if err := self.pipe.Receive(frames); err != nil {
		self.run.cancel(errors.Join(errGoAppPipe, err))
	}
}

// Ends every stream, once the file is over.
func (self *goAppPipe) close() {
	if self.pipe != nil {
		self.pipe.Close(net.ErrClosed)
	}
}

// Notes that a call begins, false once the run is over.
func (self *goAppRun) begin() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return false
	}
	self.calls.Add(1)
	return true
}

// Answers the call of one stream. Its context ends when the file closes the stream, which gives the call up.
func (self *goAppRun) serveStream(pipe *goAppPipe, area string, stream *wire.Stream) {
	ctx, cancel := context.WithCancel(withSidecarProgramCaller(self.ctx))
	defer cancel()
	go func() {
		// ends with this function too: whatever it does, the stream is closed by then
		stream.WaitClosed()
		cancel()
	}()
	request, err := readGoAppRequest(area, stream)
	if err == nil && request.row.serve != nil {
		request.pipe = pipe.pipe
		if err = request.row.serve(ctx, self, request); request.answered {
			code := wire.Code(0)
			if err != nil {
				code = goAppErrorOf(err).Code
			}
			stream.CloseWithCode(code)
			return
		}
	} else if err == nil {
		var result any
		var content []byte
		if result, content, err = request.row.handle(ctx, self, request); err == nil {
			err = request.answer(result, content)
		}
	}
	if err != nil && (request == nil || !request.answered) {
		failed := goAppErrorOf(err)
		// nobody reads it where the file gave the call up
		_ = wire.WriteMessage(stream, &wire.AnswerHead{Code: failed.Code, Message: failed.Message, Devices: failed.Devices}, nil)
	}
	stream.Close()
}

// How long what a file wrote last may take to reach a connection's other side, once the file is done with it.
const goAppLingerTimeout = 30 * time.Second

// Joins a connection and a stream until both directions ended, either side is gone, or ctx ends. ctx is the run's, never
// a call's: that one ends with the stream, whose last bytes still go out. A side that stops reading holds up this one
// stream alone, since nothing more is read for it than its credit.
func joinGoAppStream(ctx context.Context, clock Clock, stream *wire.Stream, conn net.Conn) {
	defer context.AfterFunc(ctx, func() {
		stream.CloseWithCode(wire.CodeClosed)
		conn.Close()
	})()
	outward, over := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(outward)
		if _, err := io.Copy(conn, stream); err != nil {
			conn.Close()
			stream.CloseWithCode(wire.CodeClosed)
		} else if half, ok := conn.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		}
	}()
	go func() {
		defer close(over)
		stream.WaitClosed()
		// a connection's own deadline is held to the system's time, whatever clock tells it
		select {
		case <-outward:
		case <-clock.After(goAppLingerTimeout):
		}
		conn.Close()
		<-outward
	}()
	_, err := io.Copy(stream, conn)
	if closed := (*wire.ClosedError)(nil); err == nil {
		stream.CloseWrite()
	} else if !errors.As(err, &closed) && !errors.Is(err, net.ErrClosed) {
		// the connection broke. The file's own close is none of this: what it wrote before is still on its way out
		stream.CloseWithCode(wire.CodeClosed)
	}
	<-over
}
