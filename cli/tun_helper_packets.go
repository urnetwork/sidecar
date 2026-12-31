// ur's end of the helper's connection where the packets go over it too, beside the messages (tunhelper/packets.go;
// §17.11.1): on Windows, whose tunnel has no descriptor to hand over. One reader takes both apart. An answer of the
// helper's never waits for the packets in front of it to be taken: packets that find no room are dropped, as a network
// card drops them, so a tunnel whose reader stands still for a while keeps its helper.

package cli

import (
	"bufio"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/tunhelper"
)

// ur's end of the pipe, or a test's.
type urTunHelperPipe interface {
	io.WriteCloser
	SetWriteDeadline(deadline time.Time) error
}

var _ urTunHelperConn = (*urTunHelperPackets)(nil)
var _ urTunHelperDevice = (*urTunHelperPackets)(nil)

// The connection to a helper and the packets of the one tunnel it opened. Read is for one caller at a time, and so is
// next; everything else is for any.
type urTunHelperPackets struct {
	conn         urTunHelperPipe
	reader       *bufio.Reader
	writeTimeout time.Duration

	// frames of packets that wait for Read, and buffers that are done with
	frames    chan []byte
	unused    chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	// the frame that Read is in the middle of
	frame []byte
	rest  []byte
	// how many frames found no room
	droppedCount atomic.Uint64

	// the packets and the messages take turns
	writeLock   sync.Mutex
	writeBuffer []byte
}

// The packets of conn, read through reader, which may hold some already.
func newUrTunHelperPackets(conn urTunHelperPipe, reader *bufio.Reader, settings *urTunSettings) *urTunHelperPackets {
	return &urTunHelperPackets{
		conn:         conn,
		reader:       reader,
		writeTimeout: settings.PlatformTimeout,
		frames:       make(chan []byte, settings.HelperFrameCount),
		unused:       make(chan []byte, settings.HelperFrameCount+1),
		closed:       make(chan struct{}),
	}
}

// Reads on until a message comes, and reads that. One goroutine calls it, over and over: it is what the packets come by.
func (self *urTunHelperPackets) next(message any) error {
	var buffer []byte
	for {
		if buffer == nil {
			select {
			case buffer = <-self.unused:
			default:
				buffer = make([]byte, tunhelper.FrameMaxByteCount)
			}
		}
		body, isPackets, err := tunhelper.ReadFrame(self.reader, buffer[:cap(buffer)])
		if err != nil {
			return err
		}
		if !isPackets {
			err := tunhelper.Decode(body, message)
			self.release(buffer)
			return err
		}
		select {
		case self.frames <- body:
			buffer = nil
		default:
			self.droppedCount.Add(1)
		}
	}
}

func (self *urTunHelperPackets) release(buffer []byte) {
	select {
	case self.unused <- buffer:
	default:
	}
}

// Takes the packets of one frame, as many as bufs has room for, each behind offset bytes, and waits for the first.
func (self *urTunHelperPackets) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	count := 0
	for count == 0 {
		if len(self.rest) == 0 {
			if self.frame != nil {
				self.release(self.frame)
				self.frame = nil
			}
			select {
			case <-self.closed:
				return 0, os.ErrClosed
			default:
			}
			select {
			case self.frame = <-self.frames:
				self.rest = self.frame
			case <-self.closed:
				return 0, os.ErrClosed
			}
		}
		for count < len(bufs) && 0 < len(self.rest) {
			packet, rest, err := tunhelper.NextPacket(self.rest)
			if err != nil {
				return count, err
			}
			self.rest = rest
			if len(bufs[count]) < offset+len(packet) {
				continue
			}
			sizes[count] = copy(bufs[count][offset:], packet)
			count += 1
		}
	}
	return count, nil
}

// Sends the packets that lie in bufs behind offset bytes, in as few writes as they fit.
func (self *urTunHelperPackets) Write(bufs [][]byte, offset int) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	frame := self.writeBuffer[:0]
	defer func() { self.writeBuffer = frame }()
	for i, buf := range bufs {
		next, ok := tunhelper.AppendPacket(frame, buf[offset:])
		if !ok && 0 < len(frame) {
			if err := self.writeWithLock(frame); err != nil {
				return i, err
			}
			next, ok = tunhelper.AppendPacket(frame[:0], buf[offset:])
		}
		if ok {
			frame = next
		} else {
			// no packet, or one longer than any
			frame = frame[:0]
		}
	}
	if len(frame) == 0 {
		return len(bufs), nil
	}
	if err := self.writeWithLock(frame); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

// Writes a frame whole, or ends the connection: a helper that reads no more is as good as gone, and half a frame would be
// read as something else.
func (self *urTunHelperPackets) writeWithLock(frame []byte) error {
	self.conn.SetWriteDeadline(time.Now().Add(self.writeTimeout))
	_, err := self.conn.Write(frame)
	if err != nil {
		self.Close()
	}
	return err
}

// Sends a message.
func (self *urTunHelperPackets) send(message any) error {
	wire, err := tunhelper.Encode(message)
	if err != nil {
		return err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	return self.writeWithLock(wire)
}

// Asks for nothing, and the helper answers once it has taken everything off.
func (self *urTunHelperPackets) finish() error {
	return self.send(&tunhelper.Set{})
}

func (self *urTunHelperPackets) BatchSize() int {
	return urTunHelperBatchCount
}

// The most packets one Read takes: what a full frame of the tunnel's MTU has.
const urTunHelperBatchCount = tunhelper.FrameMaxByteCount / tunhelper.Mtu

// Ends Read, Write and next.
func (self *urTunHelperPackets) Close() error {
	var err error
	self.closeOnce.Do(func() {
		close(self.closed)
		err = self.conn.Close()
	})
	return err
}
