// Package wire is what a Go app's file and the app around it say to each other (DESIGN-COMPUTE.md §58.5, CO-200): the
// pipe in memory that joins them, and the messages on it (message.go, messages.go). The ur package inside the file and the
// host outside of it both use it, so neither can drift from the other. It imports the standard library alone and no
// network engine, since every Go app carries what it imports.
//
// The pipe carries streams, each a net.Conn at both ends. A frame is a stream's number, a length, both four little-endian
// bytes, and the bytes; an empty frame ends the direction of the side that sends it. The file's streams have odd numbers
// and the host's even ones. Stream 0 is the pipe's own, each of its frames three numbers:
//
//	1 stream count    the reader has room for so many more bytes
//	2 stream code     the sender reads and writes no more; 0 is a plain close, else why
//	3 stream parent   the host opens a stream under one of the file's: a visitor, under his listener
//
// Nothing here holds the file's one thread. Each direction of a stream begins with a credit, a writer sends within it, and
// past it that goroutine waits until the other side has read. So an end holds no more than the credit of its open streams,
// and a visitor who stops reading holds up his own stream alone.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// The numbers of the format. Both sides hold them, so changing one makes another format.
const (
	// The most bytes in one frame.
	FrameByteCount = 64 * 1024
	// What a side may send on a stream before the other has read any of it. A file that opens all of its streams makes the
	// app hold as many times this, and on Android that is the VPN's process too.
	CreditByteCount = 64 * 1024
	// The most that the app may let a file send so, where it gives a stream more room (AddRoom). A file gives no more than
	// CreditByteCount.
	RoomByteCount = 16 * 1024 * 1024
	// How many streams that one side opened are open at once.
	OpenStreamCount = 1024

	frameHeadByteCount = 8
	controlByteCount   = 12

	controlCredit = 1
	controlClose  = 2
	controlOpen   = 3
)

// The other side broke the pipe's rules, and nothing it sends can be read any more.
var ErrBroken = errors.New("the pipe is broken")

// Too many of this side's streams are open.
var ErrTooManyStreams = errors.New("too many streams are open")

// The other side closed the stream and said why.
type ClosedError struct {
	Code Code
}

func (self *ClosedError) Error() string {
	return "closed by the other side: " + self.Code.String()
}

type PipeSettings struct {
	// the app's end, whose streams have even numbers
	IsHost bool
	// Takes whole frames to the other side, in the order of its calls. It is called under the pipe's lock, so it neither
	// waits nor calls the pipe, and content is not its own once it returned.
	Send func(content []byte)
}

// One end. Safe for concurrent use.
type Pipe struct {
	settings *PipeSettings

	stateLock sync.Mutex
	idStreams map[uint32]*Stream
	// the numbers that each side's next stream has at least, this one's and the other's
	nextId      uint32
	otherNextId uint32
	// how many of the open streams each side opened
	openCount      int
	otherOpenCount int
	// the start of a frame whose rest isn't here yet
	partial []byte
	err     error
}

func NewPipe(settings *PipeSettings) *Pipe {
	pipe := &Pipe{settings: settings, idStreams: map[uint32]*Stream{}, nextId: 1, otherNextId: 2}
	if settings.IsHost {
		pipe.nextId, pipe.otherNextId = 2, 1
	}
	return pipe
}

// At the file's end: opens a stream. The file names its number to the area's import before it writes to it.
func (self *Pipe) Open() (*Stream, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.open()
}

func (self *Pipe) open() (*Stream, error) {
	if self.err != nil {
		return nil, self.err
	}
	// a number is never used twice, and a run that used up two billion of them opens no more
	if OpenStreamCount <= self.openCount || ^uint32(0)-2 < self.nextId {
		return nil, ErrTooManyStreams
	}
	stream := self.add(self.nextId, true)
	self.nextId += 2
	return stream, nil
}

func (self *Pipe) add(id uint32, isOwn bool) *Stream {
	stream := &Stream{pipe: self, id: id, isOwn: isOwn, receiveCredit: CreditByteCount, sendCredit: CreditByteCount, readDeadline: newDeadline(), writeDeadline: newDeadline()}
	self.idStreams[id] = stream
	if isOwn {
		self.openCount += 1
	} else {
		self.otherOpenCount += 1
	}
	return stream
}

// The stream is over for the pipe: nothing more comes for it, and nothing is sent. What came can still be read.
func (self *Pipe) forget(stream *Stream) {
	if self.idStreams[stream.id] != stream {
		return
	}
	delete(self.idStreams, stream.id)
	if stream.isOwn {
		self.openCount -= 1
	} else {
		self.otherOpenCount -= 1
	}
}

// At the app's end: the file opened stream id, as its area's import says. One over the limit is closed at once, and nil.
// An error is ErrBroken, after which the pipe is closed.
func (self *Pipe) Opened(id uint32) (*Stream, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	if id%2 != 1 || id < self.otherNextId {
		return nil, self.broken("stream %d is not a new one", id)
	}
	self.otherNextId = nextStreamId(id)
	if OpenStreamCount <= self.otherOpenCount {
		self.control(controlClose, id, uint32(CodeTooMuch))
		return nil, nil
	}
	return self.add(id, false), nil
}

// At the app's end: opens a stream under one of the file's, whose Accept answers it there.
func (self *Pipe) OpenUnder(parent *Stream) (*Stream, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err == nil && self.idStreams[parent.id] != parent {
		return nil, net.ErrClosed
	}
	stream, err := self.open()
	if err != nil {
		return nil, err
	}
	self.control(controlOpen, stream.id, parent.id)
	return stream, nil
}

// How many streams are open, either side's. A file whose goroutines all wait, with no timer and none of these, waits for
// nothing that could come.
func (self *Pipe) OpenCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.idStreams)
}

// Ends every stream with err, and the pipe with them. Nothing is sent: the other side is gone, or about to be.
func (self *Pipe) Close(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.close(err)
}

func (self *Pipe) close(err error) {
	if self.err != nil {
		return
	}
	self.err, self.partial = err, nil
	for _, stream := range self.idStreams {
		stream.changed()
	}
	clear(self.idStreams)
	self.openCount, self.otherOpenCount = 0, 0
}

func (self *Pipe) broken(format string, args ...any) error {
	err := fmt.Errorf("%w: "+format, append([]any{ErrBroken}, args...)...)
	self.close(err)
	return err
}

// Takes what came from the other side, frames in any cut. It never waits. An error is ErrBroken, after which the pipe is
// closed.
func (self *Pipe) Receive(content []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return self.err
	}
	if 0 < len(self.partial) {
		content = append(self.partial, content...)
		self.partial = nil
	}
	for frameHeadByteCount <= len(content) {
		id, byteCount := binary.LittleEndian.Uint32(content), binary.LittleEndian.Uint32(content[4:])
		if FrameByteCount < byteCount {
			return self.broken("a frame of %d bytes", byteCount)
		}
		end := frameHeadByteCount + int(byteCount)
		if len(content) < end {
			break
		}
		receive := self.receiveData
		if id == 0 {
			receive = self.receiveControl
		}
		if err := receive(id, content[frameHeadByteCount:end]); err != nil {
			return err
		}
		content = content[end:]
	}
	if 0 < len(content) {
		self.partial = append([]byte(nil), content...)
	}
	return nil
}

// The number after id on its side. The last ones stay unused, so it never comes round.
func nextStreamId(id uint32) uint32 {
	if ^uint32(0)-2 < id {
		return ^uint32(0)
	}
	return id + 2
}

// Whether a stream had this number once. What still comes for one that is over is dropped.
func (self *Pipe) isPast(id uint32) bool {
	if id == 0 {
		return false
	}
	if id%2 == self.nextId%2 {
		return id < self.nextId
	}
	return id < self.otherNextId
}

func (self *Pipe) receiveData(id uint32, content []byte) error {
	stream := self.idStreams[id]
	if stream == nil {
		if !self.isPast(id) {
			return self.broken("bytes for stream %d, which was never opened", id)
		}
		return nil
	}
	switch {
	case stream.receiveEnded:
		return self.broken("bytes for stream %d after its end", id)
	case len(content) == 0:
		stream.receiveEnded = true
		if stream.sendEnded {
			self.forget(stream)
		}
	case stream.receiveCredit < len(content):
		return self.broken("more bytes for stream %d than it has room for", id)
	default:
		stream.receiveCredit -= len(content)
		stream.received = append(stream.received, content...)
	}
	stream.changed()
	return nil
}

func (self *Pipe) receiveControl(_ uint32, content []byte) error {
	if len(content) != controlByteCount {
		return self.broken("a control frame of %d bytes", len(content))
	}
	kind, id, value := binary.LittleEndian.Uint32(content), binary.LittleEndian.Uint32(content[4:]), binary.LittleEndian.Uint32(content[8:])
	if kind == controlOpen {
		return self.receiveOpen(id, value)
	}
	if kind != controlCredit && kind != controlClose {
		return self.broken("a control frame of kind %d", kind)
	}
	stream := self.idStreams[id]
	if stream == nil {
		if !self.isPast(id) {
			return self.broken("stream %d was never opened", id)
		}
		return nil
	}
	if kind == controlClose {
		stream.otherClosed, stream.closeCode = true, Code(int32(value))
		self.forget(stream)
	} else {
		limit := RoomByteCount
		if self.settings.IsHost {
			limit = CreditByteCount
		}
		if value == 0 || uint64(limit-stream.sendCredit) < uint64(value) {
			return self.broken("room for %d more bytes on stream %d", value, id)
		}
		stream.sendCredit += int(value)
	}
	stream.changed()
	return nil
}

func (self *Pipe) receiveOpen(id uint32, parentId uint32) error {
	if self.settings.IsHost || id == 0 || id%2 != 0 || id < self.otherNextId {
		return self.broken("stream %d is not one to open", id)
	}
	self.otherNextId = nextStreamId(id)
	parent := self.idStreams[parentId]
	if parent == nil {
		if !self.isPast(parentId) {
			return self.broken("a stream under stream %d, which was never opened", parentId)
		}
		// the listener was closed while the visitor was on the way
		self.control(controlClose, id, uint32(CodeClosed))
		return nil
	}
	if OpenStreamCount <= self.otherOpenCount {
		return self.broken("more than %d streams of the host's", OpenStreamCount)
	}
	parent.waiting = append(parent.waiting, self.add(id, false))
	parent.changed()
	return nil
}

func (self *Pipe) control(kind uint32, id uint32, value uint32) {
	content := make([]byte, 0, frameHeadByteCount+controlByteCount)
	for _, number := range []uint32{0, controlByteCount, kind, id, value} {
		content = binary.LittleEndian.AppendUint32(content, number)
	}
	self.settings.Send(content)
}

// One stream. The pipe's lock holds everything but its deadlines.
type Stream struct {
	pipe *Pipe
	id   uint32
	// this side opened it
	isOwn bool

	// what came and wasn't read
	received []byte
	// how much more may come, and what was read since the other side last heard of it
	receiveCredit int
	readCount     int
	receiveEnded  bool

	sendCredit int
	sendEnded  bool

	// this side's Close
	closed bool
	// the other side's, and why
	otherClosed bool
	closeCode   Code

	// opened under this one and not accepted yet
	waiting []*Stream
	// closed at the next change, for who waits for one; nil while nobody does
	change chan struct{}

	readDeadline  *deadline
	writeDeadline *deadline
}

var _ net.Conn = (*Stream)(nil)

// Its number, which an area's import names.
func (self *Stream) Id() uint32 {
	return self.id
}

func (self *Stream) changed() {
	if self.change != nil {
		close(self.change)
		self.change = nil
	}
}

// Runs step under the lock until it answers true, and waits for a change between two tries. Once passed is closed it
// answers os.ErrDeadlineExceeded without another step; a nil one never is.
func (self *Stream) wait(passed <-chan struct{}, step func() bool) error {
	try := func() <-chan struct{} {
		self.pipe.stateLock.Lock()
		defer self.pipe.stateLock.Unlock()
		if step() {
			return nil
		}
		if self.change == nil {
			self.change = make(chan struct{})
		}
		return self.change
	}
	for {
		select {
		case <-passed:
			return os.ErrDeadlineExceeded
		default:
		}
		change := try()
		if change == nil {
			return nil
		}
		select {
		case <-change:
		case <-passed:
		}
	}
}

// Why nothing more comes, nil where something may.
func (self *Stream) readErr() error {
	switch {
	case self.closed:
		return net.ErrClosed
	case self.otherClosed && self.closeCode != 0:
		return &ClosedError{Code: self.closeCode}
	case self.receiveEnded || self.otherClosed:
		return io.EOF
	}
	return self.pipe.err
}

// Why nothing can be written, nil where something can.
func (self *Stream) writeErr() error {
	switch {
	case self.closed || self.sendEnded:
		return net.ErrClosed
	case self.otherClosed && self.closeCode != 0:
		return &ClosedError{Code: self.closeCode}
	case self.otherClosed:
		return &ClosedError{Code: CodeClosed}
	}
	return self.pipe.err
}

// Reads what came. After the last byte it answers io.EOF, or the other side's reason as a ClosedError.
func (self *Stream) Read(p []byte) (int, error) {
	count, err := 0, error(nil)
	waitErr := self.wait(self.readDeadline.wait(), func() bool {
		if self.closed || len(self.received) == 0 {
			err = self.readErr()
			return err != nil || len(p) == 0
		}
		count = copy(p, self.received)
		self.received = self.received[count:]
		if len(self.received) == 0 {
			// the next bytes get a place of their own, so a long wait keeps no room that a busy time needed
			self.received = nil
		}
		self.readCount += count
		if CreditByteCount/2 <= self.readCount && !self.receiveEnded && self.pipe.idStreams[self.id] == self {
			self.pipe.control(controlCredit, self.id, uint32(self.readCount))
			self.receiveCredit += self.readCount
			self.readCount = 0
		}
		return true
	})
	if waitErr != nil {
		return 0, waitErr
	}
	return count, err
}

// Writes all of p, waiting while the other side is behind. Where it ends early, the count says how much was sent.
func (self *Stream) Write(p []byte) (int, error) {
	written, err := 0, error(nil)
	step := func() bool {
		if err = self.writeErr(); err != nil || len(p) == 0 {
			return true
		}
		part := p[written:min(len(p), written+FrameByteCount, written+self.sendCredit)]
		if len(part) == 0 {
			return false
		}
		frame := make([]byte, 0, frameHeadByteCount+len(part))
		frame = binary.LittleEndian.AppendUint32(frame, self.id)
		frame = binary.LittleEndian.AppendUint32(frame, uint32(len(part)))
		self.pipe.settings.Send(append(frame, part...))
		self.sendCredit -= len(part)
		written += len(part)
		return true
	}
	for {
		if waitErr := self.wait(self.writeDeadline.wait(), step); waitErr != nil {
			return written, waitErr
		}
		if err != nil || len(p) <= written {
			return written, err
		}
	}
}

// At the app's end: lets the file send byteCount more on this stream before any of it is read, up to RoomByteCount in all.
// A big upload to a reader that is quick waits less then.
func (self *Stream) AddRoom(byteCount int) {
	self.pipe.stateLock.Lock()
	defer self.pipe.stateLock.Unlock()
	byteCount = min(byteCount, RoomByteCount-self.receiveCredit-self.readCount-len(self.received))
	if !self.pipe.settings.IsHost || byteCount <= 0 || self.receiveEnded || self.pipe.idStreams[self.id] != self {
		return
	}
	self.pipe.control(controlCredit, self.id, uint32(byteCount))
	self.receiveCredit += byteCount
}

// Ends this side's direction: the other side reads what was written, then io.EOF, and may still write.
func (self *Stream) CloseWrite() error {
	self.pipe.stateLock.Lock()
	defer self.pipe.stateLock.Unlock()
	if self.closed || self.sendEnded || self.pipe.idStreams[self.id] != self {
		return nil
	}
	self.sendEnded = true
	self.pipe.settings.Send(binary.LittleEndian.AppendUint64(nil, uint64(self.id)))
	if self.receiveEnded {
		self.pipe.forget(self)
	}
	self.changed()
	return nil
}

// Ends the stream here. The other side still reads what was written before.
func (self *Stream) Close() error {
	return self.CloseWithCode(0)
}

// Close with a reason, which the other side gets as a ClosedError. What was opened under this stream and never accepted
// is closed too.
func (self *Stream) CloseWithCode(code Code) error {
	self.pipe.stateLock.Lock()
	defer self.pipe.stateLock.Unlock()
	self.close(code)
	return nil
}

func (self *Stream) close(code Code) {
	if self.closed {
		return
	}
	self.closed, self.received = true, nil
	if self.pipe.idStreams[self.id] == self {
		self.pipe.control(controlClose, self.id, uint32(code))
		self.pipe.forget(self)
	}
	for _, stream := range self.waiting {
		stream.close(CodeClosed)
	}
	self.waiting = nil
	self.changed()
}

// Waits for the next stream that the other side opens under this one. After this side's Close it answers net.ErrClosed,
// after the other side's its reason, or io.EOF. The read deadline holds for it too.
func (self *Stream) Accept() (*Stream, error) {
	var accepted *Stream
	var err error
	waitErr := self.wait(self.readDeadline.wait(), func() bool {
		if 0 < len(self.waiting) {
			accepted = self.waiting[0]
			self.waiting[0] = nil
			self.waiting = self.waiting[1:]
			return true
		}
		err = self.readErr()
		return err != nil
	})
	if waitErr != nil {
		return nil, waitErr
	}
	return accepted, err
}

// Returns once the stream is over: closed by either side, ended in both directions, or gone with the pipe. A file gives a
// call up by closing its stream, and what works on the call can stop then.
func (self *Stream) WaitClosed() {
	self.wait(nil, func() bool { return self.pipe.idStreams[self.id] != self })
}

// The two ends are in one app, so there is no address to tell.
type pipeAddr struct{}

func (self pipeAddr) Network() string { return "ur" }
func (self pipeAddr) String() string  { return "pipe" }

func (self *Stream) LocalAddr() net.Addr  { return pipeAddr{} }
func (self *Stream) RemoteAddr() net.Addr { return pipeAddr{} }

func (self *Stream) SetDeadline(t time.Time) error {
	self.readDeadline.set(t)
	self.writeDeadline.set(t)
	return nil
}

func (self *Stream) SetReadDeadline(t time.Time) error {
	self.readDeadline.set(t)
	return nil
}

func (self *Stream) SetWriteDeadline(t time.Time) error {
	self.writeDeadline.set(t)
	return nil
}
