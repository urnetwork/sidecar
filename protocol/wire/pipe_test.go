package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The frames that one end sent and the other doesn't have yet.
type testQueue struct {
	stateLock sync.Mutex
	frames    []byte
	arrived   chan struct{}
}

func (self *testQueue) send(frames []byte) {
	self.stateLock.Lock()
	self.frames = append(self.frames, frames...)
	self.stateLock.Unlock()
	select {
	case self.arrived <- struct{}{}:
	default:
	}
}

func (self *testQueue) take() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	frames := self.frames
	self.frames = nil
	return frames
}

// The two ends of one pipe with an engine's check between them, which finds nothing.
type testPipe struct {
	file *Pipe
	app  *Pipe

	checkLock sync.Mutex
	check     *Check
}

// ended stops it.
func newTestPipe(t *testing.T) (pipe *testPipe, ended func()) {
	toFile, toApp := &testQueue{arrived: make(chan struct{}, 1)}, &testQueue{arrived: make(chan struct{}, 1)}
	pipe = &testPipe{
		file:  NewPipe(&PipeSettings{Send: toApp.send}),
		app:   NewPipe(&PipeSettings{IsHost: true, Send: toFile.send}),
		check: NewCheck(4 * OpenStreamCount),
	}
	done := make(chan struct{})
	carry := func(queue *testQueue, checked func(frames []byte) error, receiver *Pipe) {
		for {
			select {
			case <-queue.arrived:
			case <-done:
				return
			}
			frames := queue.take()
			pipe.checkLock.Lock()
			err := checked(frames)
			pipe.checkLock.Unlock()
			if err != nil {
				t.Errorf("the check: %v", err)
			}
			if err := receiver.Receive(frames); err != nil {
				t.Errorf("receiving: %v", err)
			}
		}
	}
	go carry(toApp, pipe.check.FromFile, pipe.app)
	go carry(toFile, pipe.check.FromHost, pipe.file)
	return pipe, func() { close(done) }
}

// Opens a stream of the file's as an area's import does.
func (self *testPipe) open(t *testing.T) (inFile *Stream, inApp *Stream) {
	self.checkLock.Lock()
	defer self.checkLock.Unlock()
	inFile, err := self.file.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := self.check.Opened(inFile.Id()); err != nil {
		t.Fatal(err)
	}
	if inApp, err = self.app.Opened(inFile.Id()); err != nil || inApp == nil {
		t.Fatal(inApp, err)
	}
	return inFile, inApp
}

func testContent(byteCount int) []byte {
	content := make([]byte, byteCount)
	for i := range content {
		content[i] = byte(i * 31 >> 3)
	}
	return content
}

// More than a stream's room goes both ways at once, each side ends its own direction, and nothing stays open.
func TestAStreamCarriesBothWays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe, ended := newTestPipe(t)
		defer ended()
		inFile, inApp := pipe.open(t)
		content := testContent(5*CreditByteCount + 17)
		waitGroup := sync.WaitGroup{}
		for _, stream := range []*Stream{inFile, inApp} {
			waitGroup.Go(func() {
				if n, err := stream.Write(content); n != len(content) || err != nil {
					t.Errorf("wrote %d, %v", n, err)
				}
				stream.CloseWrite()
				if _, err := stream.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
					t.Errorf("a write after its own end: %v", err)
				}
			})
			waitGroup.Go(func() {
				if got, err := io.ReadAll(stream); err != nil || !bytes.Equal(got, content) {
					t.Errorf("read %d bytes, %v", len(got), err)
				}
			})
		}
		waitGroup.Wait()
		synctest.Wait()
		if pipe.file.OpenCount() != 0 || pipe.app.OpenCount() != 0 || pipe.check.OpenCount() != 0 {
			t.Errorf("%d, %d and %d streams are open", pipe.file.OpenCount(), pipe.app.OpenCount(), pipe.check.OpenCount())
		}
	})
}

// A visitor who stops reading holds up his own stream alone, whose writer waits with its room used up (WASM-18).
func TestAStalledReaderHoldsUpItsOwnStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe, ended := newTestPipe(t)
		defer ended()
		stalled, unread := pipe.open(t)
		wrote := make(chan int, 1)
		go func() {
			n, err := stalled.Write(testContent(4 * CreditByteCount))
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("the stalled write: %v", err)
			}
			wrote <- n
		}()
		synctest.Wait()
		other, answering := pipe.open(t)
		go func() {
			io.Copy(answering, answering)
			answering.CloseWrite()
		}()
		content := testContent(3 * CreditByteCount)
		go func() {
			other.Write(content)
			other.CloseWrite()
		}()
		if got, err := io.ReadAll(other); err != nil || !bytes.Equal(got, content) {
			t.Errorf("beside the stalled one: %d bytes, %v", len(got), err)
		}
		stalled.SetWriteDeadline(time.Now().Add(time.Second))
		if n := <-wrote; n != CreditByteCount {
			t.Errorf("it sent %d bytes that nobody reads", n)
		}
		// more room, as the app gives a quick reader, lets as much more go
		stalled.SetWriteDeadline(time.Time{})
		unread.AddRoom(2 * CreditByteCount)
		if n, err := stalled.Write(testContent(2 * CreditByteCount)); n != 2*CreditByteCount || err != nil {
			t.Errorf("with more room: %d, %v", n, err)
		}
		if n, err := io.CopyN(io.Discard, unread, 3*CreditByteCount); err != nil {
			t.Errorf("its reader: %d, %v", n, err)
		}
	})
}

// A close reaches the other side after what was written before it, with its reason, and ends every wait on the stream.
func TestAStreamIsClosedWithItsReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe, ended := newTestPipe(t)
		defer ended()
		for _, code := range []Code{0, CodeRefused} {
			inFile, inApp := pipe.open(t)
			isOver := false
			go func() {
				inFile.WaitClosed()
				isOver = true
			}()
			inApp.Write([]byte("the last"))
			inApp.CloseWithCode(code)
			synctest.Wait()
			got, err := io.ReadAll(inFile)
			closed := &ClosedError{}
			if string(got) != "the last" || code == 0 && err != nil || code != 0 && (!errors.As(err, &closed) || closed.Code != code) {
				t.Errorf("closed with %v: %q, %v", code, got, err)
			}
			if _, err := inFile.Write([]byte("more")); !errors.As(err, &closed) {
				t.Errorf("a write after it: %v", err)
			}
			if !isOver {
				t.Error("nobody heard that it is over")
			}
		}
		inFile, _ := pipe.open(t)
		read := make(chan error)
		go func() {
			_, err := inFile.Read(make([]byte, 1))
			read <- err
		}()
		synctest.Wait()
		inFile.Close()
		if err := <-read; !errors.Is(err, net.ErrClosed) {
			t.Errorf("a read that waited: %v", err)
		}
		inFile, _ = pipe.open(t)
		go func() {
			_, err := inFile.Read(make([]byte, 1))
			read <- err
		}()
		synctest.Wait()
		gone := errors.New("the file ended")
		pipe.file.Close(gone)
		if err := <-read; err != gone {
			t.Errorf("a read as the pipe ended: %v", err)
		}
		if _, err := pipe.file.Open(); err != gone {
			t.Errorf("opening after it: %v", err)
		}
	})
}

// Visitors come in order under their listener, and what it never accepted is closed with it.
func TestAListenerTakesItsVisitors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe, ended := newTestPipe(t)
		defer ended()
		listener, inApp := pipe.open(t)
		other, _ := pipe.open(t)
		visitors := []*Stream{}
		for _, words := range []string{"first", "second", "third"} {
			visitor, err := pipe.app.OpenUnder(inApp)
			if err != nil {
				t.Fatal(err)
			}
			visitor.Write([]byte(words))
			visitors = append(visitors, visitor)
		}
		for _, words := range []string{"first", "second"} {
			stream, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(words))
			if _, err := io.ReadFull(stream, got); err != nil || string(got) != words {
				t.Errorf("%q, %v", got, err)
			}
		}
		other.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := other.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("another listener got a visitor: %v", err)
		}
		listener.Close()
		synctest.Wait()
		closed := &ClosedError{}
		if _, err := visitors[2].Read(make([]byte, 1)); !errors.As(err, &closed) || closed.Code != CodeClosed {
			t.Errorf("a visitor nobody accepted: %v", err)
		}
		if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("accept after the close: %v", err)
		}
		if _, err := pipe.app.OpenUnder(inApp); !errors.Is(err, net.ErrClosed) {
			t.Errorf("a visitor after the close: %v", err)
		}
		// the first two go on
		if _, err := visitors[0].Write([]byte("more")); err != nil {
			t.Error(err)
		}
	})
}

// A visitor who was on his way as the listener closed is sent back, and the pipe goes on.
func TestAVisitorComesTooLate(t *testing.T) {
	sent := []byte{}
	file := NewPipe(&PipeSettings{Send: func(content []byte) { sent = append(sent, content...) }})
	listener, err := file.Open()
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	if err := file.Receive(slices.Concat(testControl(controlOpen, 2, 1), testFrame(2, []byte("hello")))); err != nil {
		t.Error(err)
	}
	if want := slices.Concat(testControl(controlClose, 1, 0), testControl(controlClose, 2, uint32(CodeClosed))); !bytes.Equal(sent, want) || file.OpenCount() != 0 {
		t.Errorf("the file sent %v, with %d open", sent, file.OpenCount())
	}
	if err := file.Receive(testControl(controlOpen, 4, 0)); !errors.Is(err, ErrBroken) {
		t.Errorf("a visitor without a listener: %v", err)
	}
}

// Past its streams the file is refused one at a time and goes on.
func TestTooManyStreamsAreRefused(t *testing.T) {
	sent := []byte{}
	file := NewPipe(&PipeSettings{Send: func(content []byte) {}})
	app := NewPipe(&PipeSettings{IsHost: true, Send: func(content []byte) { sent = append(sent, content...) }})
	for range OpenStreamCount {
		stream, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		if inApp, err := app.Opened(stream.Id()); inApp == nil || err != nil {
			t.Fatal(inApp, err)
		}
	}
	if _, err := file.Open(); !errors.Is(err, ErrTooManyStreams) {
		t.Errorf("the file's own end: %v", err)
	}
	// a file that doesn't count
	id := uint32(2*OpenStreamCount + 1)
	if inApp, err := app.Opened(id); inApp != nil || err != nil || !bytes.Equal(sent, testControl(controlClose, id, uint32(CodeTooMuch))) {
		t.Errorf("the app's end: %v, %v, and it sent %v", inApp, err, sent)
	}
}

func testFrame(id uint32, content []byte) []byte {
	frame := binary.LittleEndian.AppendUint32(nil, id)
	frame = binary.LittleEndian.AppendUint32(frame, uint32(len(content)))
	return append(frame, content...)
}

func testControl(kind uint32, id uint32, value uint32) []byte {
	content := binary.LittleEndian.AppendUint32(nil, kind)
	content = binary.LittleEndian.AppendUint32(content, id)
	return testFrame(0, binary.LittleEndian.AppendUint32(content, value))
}

// What no honest file sends ends the pipe, at the app's end and in an engine's check alike. Stream 1 is open and stream 3 is
// over.
func TestAFileThatBreaksTheRules(t *testing.T) {
	for _, c := range []struct {
		name   string
		frames []byte
		isFine bool
	}{
		{"bytes", testFrame(1, []byte("x")), true},
		{"all its room", slices.Concat(testFrame(1, make([]byte, FrameByteCount)), testFrame(1, nil)), true},
		{"bytes for one that is over", testFrame(3, []byte("x")), true},
		{"a close of one that is over", testControl(controlClose, 3, 0), true},
		{"past its room", slices.Concat(testFrame(1, make([]byte, FrameByteCount)), testFrame(1, []byte("x"))), false},
		{"after its end", slices.Concat(testFrame(1, nil), testFrame(1, []byte("x"))), false},
		{"a second end", slices.Concat(testFrame(1, nil), testFrame(1, nil)), false},
		{"never opened", testFrame(5, []byte("x")), false},
		{"the app's own, never opened", testFrame(2, []byte("x")), false},
		{"a frame too large", testFrame(1, make([]byte, FrameByteCount+1)), false},
		{"room for nothing", testControl(controlCredit, 1, 0), false},
		{"room past what there is", testControl(controlCredit, 1, 1), false},
		{"room for one never opened", testControl(controlCredit, 7, 1), false},
		{"room for the pipe itself", testControl(controlCredit, 0, 1), false},
		{"opening as the app does", testControl(controlOpen, 2, 1), false},
		{"another kind", testControl(9, 1, 0), false},
		{"half a control frame", testFrame(0, make([]byte, controlByteCount/2)), false},
	} {
		app := NewPipe(&PipeSettings{IsHost: true, Send: func(content []byte) {}})
		check := NewCheck(16)
		for _, id := range []uint32{1, 3} {
			if _, err := app.Opened(id); err != nil {
				t.Fatal(err)
			}
			if err := check.Opened(id); err != nil {
				t.Fatal(err)
			}
		}
		over := testControl(controlClose, 3, 0)
		if err := errors.Join(app.Receive(over), check.FromFile(over)); err != nil {
			t.Fatal(err)
		}
		received, checked := app.Receive(c.frames), check.FromFile(c.frames)
		if errors.Is(received, ErrBroken) == c.isFine || errors.Is(checked, ErrBroken) == c.isFine {
			t.Errorf("%s: the app's end says %v, the check %v", c.name, received, checked)
		}
	}
	for _, id := range []uint32{0, 2, 1} {
		app, check := NewPipe(&PipeSettings{IsHost: true, Send: func(content []byte) {}}), NewCheck(16)
		app.Opened(1)
		check.Opened(1)
		if _, err := app.Opened(id); !errors.Is(err, ErrBroken) {
			t.Errorf("the app's end opened stream %d: %v", id, err)
		}
		if err := check.Opened(id); !errors.Is(err, ErrBroken) {
			t.Errorf("the check opened stream %d: %v", id, err)
		}
	}
	check := NewCheck(16)
	var err error
	for id := uint32(1); err == nil && id < 200; id += 2 {
		err = check.Opened(id)
	}
	if !errors.Is(err, ErrBroken) || check.OpenCount() != 16 {
		t.Errorf("one that opens without end: %v with %d open", err, check.OpenCount())
	}
	if err := check.FromFile(testFrame(1, []byte("cut off"))[:9]); !errors.Is(err, ErrBroken) {
		t.Errorf("a frame that is cut off: %v", err)
	}
}

// Frames come in any cut: an engine passes on what it has.
func TestFramesComeInAnyCut(t *testing.T) {
	frames := slices.Concat(testFrame(1, []byte("one ")), testFrame(1, []byte("and two")), testFrame(1, nil))
	for cut := 1; cut <= len(frames); cut += 1 {
		app := NewPipe(&PipeSettings{IsHost: true, Send: func(content []byte) {}})
		stream, err := app.Opened(1)
		if err != nil {
			t.Fatal(err)
		}
		for part := range slices.Chunk(frames, cut) {
			if err := app.Receive(part); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := io.ReadAll(stream); string(got) != "one and two" || err != nil {
			t.Fatalf("in parts of %d: %q, %v", cut, got, err)
		}
	}
}

// A head is read and nothing after it, and one that is cut off or too long is no head.
func TestMessagesReadBack(t *testing.T) {
	message := &bytes.Buffer{}
	if err := WriteMessage(message, &AnswerHead{Code: CodeCannotListen, Devices: []string{"studio"}}, []byte("the rest")); err != nil {
		t.Fatal(err)
	}
	whole := bytes.Clone(message.Bytes())
	head := &AnswerHead{}
	if err := ReadHead(message, head); err != nil || head.Code != CodeCannotListen || !slices.Equal(head.Devices, []string{"studio"}) || message.String() != "the rest" {
		t.Errorf("%+v, %v, then %q", head, err, message)
	}
	if err := ReadHead(strings.NewReader(""), head); err != io.EOF {
		t.Errorf("no head at all: %v", err)
	}
	for _, text := range []string{string(whole[:2]), string(whole[:9]), "\xff\xff\xff\xff{}", "\x02\x00\x00\x00{]"} {
		if err := ReadHead(strings.NewReader(text), head); !errors.Is(err, ErrHead) {
			t.Errorf("%q: %v", text, err)
		}
	}
}
