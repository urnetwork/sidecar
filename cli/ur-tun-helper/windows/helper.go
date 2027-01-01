// ur-tun-helper for Windows: the one program of ur's with an administrator's rights (DESIGN.md §17.11.1). It opens ur
// tun's tunnel for one person's daemon, sets the tunnel's addresses, routes and names, and passes the packets on, since
// a Wintun adapter has no descriptor to hand over. It looks into no packet.
//
//	install  Windows' permission window starts this program with "install" and a person's SID: it copies itself and
//	         wintun.dll under Program Files and makes that person's service (install_windows.go). "remove" undoes it
//	start    ur starts the service, which the person may start and not change. It ends once nobody has called for a while
//	caller   that person alone: the service listens on a pipe that no other account may open (main_windows.go)
//	ask      tunhelper.go: hello, then set as often as the tunnel changes, held to that file's bounds. The packets go
//	         over the same pipe, both ways (packets.go)
//	end      when the connection ends, for whatever reason, all that was set comes off, and the adapter goes
//	crash    Windows starts the service once more, and it takes off what outlived the crash (tunnel.go, left)
//	log      starts, ends and why, held so that no caller can fill the disk with it (log.go). Never an address, a range, a
//	         name or an interface (I-13)
//
// It opens no network connection, starts no program, and reads nothing but the routing table and its own notes. This
// file and tunnel.go run on any system, so their tests do; what asks Windows is in the files named for it.

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	// How long the other end has for its hello.
	helloTimeout = 10 * time.Second
	// How long the service waits for a call while it has no tunnel, before it ends.
	idleTimeout = 30 * time.Second
	// The most tunnels at once: each instance of the person's ur has one.
	tunnelMaxCount = 8
)

// Where the service writes what it does (serve). Wintun's own lines, which name the adapter, go to log's, which goes nowhere.
var logger = log.New(io.Discard, "", log.LstdFlags)

// Why the system didn't do what it was asked, where that is no fault.
var (
	errThere = errors.New("it is there already")
	errGone  = errors.New("it isn't there")
)

// What this program asks of Windows.
type system interface {
	// Keep connections on the adapter while installing and repairing
	// routes. The exception for the caller comes from the pipe alone.
	guard(caller connection, luid uint64) (release func() error, err error)
	// A host-wide claim that lasts until release or process exit.
	claimDefault() (release func(), err error)
	// Opens the adapter of a tunnel's number, up.
	open(number int) (adapter, error)
	// Puts an address on the adapter luid, or takes it off: errGone where it isn't there.
	address(luid uint64, address netip.Addr, on bool) error
	// Puts a route on, or takes it off: errThere where the very same is on, and errGone where it isn't.
	route(route route, on bool) error
	// Every route the computer has.
	table() ([]heldRoute, error)
	// Has the computer ask resolver for the names of zones and of no other, in place of what a tunnel of this number had
	// it do before. No zones, no names.
	names(number int, zones []string, resolver netip.Addr) error
	// Notes the routes of a tunnel's number that would outlive a crash, until the computer restarts, and reads them.
	remember(number int, routes []route) error
	remembered(number int) ([]route, error)
}

// An open tunnel, as its packets go.
type adapter interface {
	ipv6() (bool, error)
	name() string
	luid() uint64
	// Waits for packets that the computer sends into the tunnel, and puts them into an empty frame. An error once the
	// adapter is closed.
	receive(frame []byte) ([]byte, error)
	// Hands the computer a packet that came out of the tunnel, or drops it where the computer doesn't keep up.
	send(packet []byte)
	close()
}

// Only a confirmed disabled family may skip setup. A late or inaccessible row must not be mistaken for one.
func prepareIpv6(disabled func() (bool, error), setup func() error) (bool, error) {
	off, err := disabled()
	if err != nil || off {
		return false, err
	}
	if err := setup(); err != nil {
		return false, err
	}
	return true, nil
}

// The other end of the pipe.
type connection interface {
	io.ReadWriteCloser
	SetReadDeadline(deadline time.Time) error
}

// Waits for the next caller, and answers nil where none came in time.
type listener interface {
	accept(ctx context.Context, timeout time.Duration) (connection, error)
}

// The service of one person.
type helper struct {
	system system
	// what it writes of its callers
	log *tunhelper.Log

	stateLock sync.Mutex
	// which numbers have a tunnel
	open [tunnelMaxCount]bool
}

func newHelper(system system) *helper {
	return &helper{system: system, log: tunhelper.NewLog(func(line string) { logger.Print(line) })}
}

// Serves whoever calls, until ctx ends or nobody called and no call was left for a whole timeout.
func (self *helper) run(ctx context.Context, listener listener, timeout time.Duration) error {
	defer self.log.End()
	self.clearLeft()
	ctx, cancel := context.WithCancel(ctx)
	serving := sync.WaitGroup{}
	defer serving.Wait()
	defer cancel()
	servingCount := atomic.Int64{}
	for {
		conn, err := listener.accept(ctx, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if conn == nil {
			if servingCount.Load() == 0 {
				return nil
			}
			continue
		}
		servingCount.Add(1)
		serving.Go(func() {
			defer servingCount.Add(-1)
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			if err := self.serve(conn); err != nil && ctx.Err() == nil {
				self.log.Print(fmt.Sprintf("a call ended: %v", err))
			}
		})
	}
}

// Answers conn until it ends or asks for something out of bounds.
func (self *helper) serve(conn connection) error {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, tunhelper.FrameMaxByteCount)
	conn.SetReadDeadline(time.Now().Add(helloTimeout))
	hello := &tunhelper.Hello{}
	if err := tunhelper.Read(reader, hello); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	if hello.Protocol < 1 {
		return errors.New("a hello with no protocol")
	}
	conn.SetReadDeadline(time.Time{})
	// the packets and the answers take turns
	writeLock := sync.Mutex{}
	write := func(frame []byte) error {
		writeLock.Lock()
		defer writeLock.Unlock()
		n, err := conn.Write(frame)
		if err == nil && n != len(frame) {
			return io.ErrShortWrite
		}
		return err
	}
	answer := func(message any) error {
		wire, err := tunhelper.Encode(message)
		if err != nil {
			return err
		}
		return write(wire)
	}
	welcome := &tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: tunhelper.Build}
	if !hello.Open {
		return answer(welcome)
	}

	tunnel, err := self.openTunnel()
	if err != nil {
		errno := syscall.Errno(0)
		errors.As(err, &errno)
		welcome.Errno = int(errno)
		return errors.Join(err, answer(welcome))
	}
	tunnel.caller = conn
	lines, passed := self.log.Tunnel(), make(chan struct{})
	defer func() {
		// a write to a caller that no longer reads ends with the connection
		conn.Close()
		tunnel.close()
		<-passed
		lines.End()
		self.log.Print("a tunnel is closed")
	}()
	self.log.Print("a tunnel is open")
	welcome.Device = tunnel.adapter.name()
	err = answer(welcome)
	go func() {
		defer close(passed)
		// Wake an idle control read on either terminal forwarding error.
		defer conn.Close()
		for frame := []byte{}; ; {
			var err error
			if frame, err = tunnel.adapter.receive(frame[:0]); err != nil || write(frame) != nil {
				return
			}
		}
	}()
	if err != nil {
		return err
	}
	for buffer := make([]byte, tunhelper.FrameMaxByteCount); ; {
		body, packets, err := tunhelper.ReadFrame(reader, buffer)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if packets {
			for 0 < len(body) {
				var packet []byte
				if packet, body, err = tunhelper.NextPacket(body); err != nil {
					return err
				}
				tunnel.adapter.send(packet)
			}
			continue
		}
		wanted := &tunhelper.Set{}
		if err := tunhelper.Decode(body, wanted); err != nil {
			return err
		}
		if err := wanted.Check(); err != nil {
			return err
		}
		done := tunnel.set(wanted)
		if why := done.Why(); why != "" {
			lines.Print("Windows refused " + why)
		}
		if err := answer(done); err != nil {
			return err
		}
	}
}
