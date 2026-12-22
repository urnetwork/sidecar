// One device's way onto the network (INTEGRATION.md 10.2 and 10.8 item 2): named links, such as wifi and cellular, of
// which it stands on one or on none. Give its DialContext and ListenPacket to the device's network settings, and every
// connection the device opens is on the link it stood on at the time: moving to another, or going down as the device
// sleeps, ends them the way a phone's do, and what the device opens next is on the new link.
//
// A cut counts what it ended and what it refused, so a case can say its fault acted: one that ended no connection and
// refused no dial moved nothing, and Down and Move answer how many.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
)

// What a dial gets on a device that stands on no link.
var ErrCaseLinkDown = errors.New("the device has no network")

type CaseLinkSettings struct {
	// Each link by name, with the local address its connections leave from: loopback addresses apart from one another
	// let a server see the device move. An empty address is the system's choice.
	LinkAddresses map[string]string
	// The link the device starts on.
	Start string
	// Dials for the device: nil is a net.Dialer's, from the link's address.
	Dial func(ctx context.Context, network string, address string, localAddress string) (net.Conn, error)
}

// A phone on wifi with cellular to move to. Linux answers for all of 127.0.0.0/8, so its links leave from addresses of
// their own where addressed says so.
func DefaultCaseLinkSettings(addressed bool) *CaseLinkSettings {
	settings := &CaseLinkSettings{LinkAddresses: map[string]string{"wifi": "", "cellular": ""}, Start: "wifi"}
	if addressed {
		settings.LinkAddresses = map[string]string{"wifi": "127.0.0.21", "cellular": "127.0.0.22"}
	}
	return settings
}

// What a link's cuts did.
type CaseLinkCounts struct {
	// Dials and sockets the device opened, and those refused as it stood on no link.
	Opened  int
	Refused int
	// Connections and sockets a Down or a Move ended.
	Ended int
}

// Safe for concurrent use.
type CaseLink struct {
	device   string
	settings *CaseLinkSettings
	log      *CaseLog

	stateLock sync.Mutex
	// empty while the device has no network
	link    string
	closers map[*caseLinkCloser]bool
	counts  CaseLinkCounts
}

// What one open connection or socket ends by.
type caseLinkCloser struct {
	close func() error
}

func NewCaseLink(log *CaseLog, device string, settings *CaseLinkSettings) (*CaseLink, error) {
	if log == nil {
		log = NewCaseLog()
	}
	if settings == nil {
		settings = DefaultCaseLinkSettings(false)
	}
	if _, ok := settings.LinkAddresses[settings.Start]; !ok {
		return nil, &CaseUnscriptedError{Piece: device + " link", Call: "start on " + settings.Start, Why: "the settings name no such link"}
	}
	return &CaseLink{device: device, settings: settings, log: log, link: settings.Start, closers: map[*caseLinkCloser]bool{}}, nil
}

// The link the device stands on, empty for none.
func (self *CaseLink) Link() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.link
}

func (self *CaseLink) Counts() CaseLinkCounts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.counts
}

func (self *CaseLink) standing() (link string, address string, returnErr error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.link == "" {
		self.counts.Refused += 1
		return "", "", ErrCaseLinkDown
	}
	return self.link, self.settings.LinkAddresses[self.link], nil
}

// Keeps what was opened on link, or refuses it when the device has left that link since.
func (self *CaseLink) hold(link string, close func() error) (*caseLinkCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.link != link {
		self.counts.Refused += 1
		return nil, ErrCaseLinkDown
	}
	self.counts.Opened += 1
	closer := &caseLinkCloser{close: close}
	self.closers[closer] = true
	return closer, nil
}

func (self *CaseLink) release(closer *caseLinkCloser) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.closers, closer)
}

// A connection from the link the device stands on.
func (self *CaseLink) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	link, localAddress, err := self.standing()
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	dial := self.settings.Dial
	if dial == nil {
		dial = caseLinkDial
	}
	conn, err := dial(ctx, network, address, localAddress)
	if err != nil {
		return nil, err
	}
	closer, err := self.hold(link, conn.Close)
	if err != nil {
		conn.Close()
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	return &caseLinkConn{Conn: conn, release: func() { self.release(closer) }}, nil
}

func caseLinkDial(ctx context.Context, network string, address string, localAddress string) (net.Conn, error) {
	dialer := &net.Dialer{}
	if localAddress != "" {
		ip := net.ParseIP(localAddress)
		if ip == nil {
			return nil, fmt.Errorf("the link's address %q is no IP address", localAddress)
		}
		if strings.HasPrefix(network, "udp") {
			dialer.LocalAddr = &net.UDPAddr{IP: ip}
		} else {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	return dialer.DialContext(ctx, network, address)
}

// A datagram socket on the link the device stands on. address's host gives way to the link's own address.
func (self *CaseLink) ListenPacket(ctx context.Context, network string, address string) (net.PacketConn, error) {
	link, localAddress, err := self.standing()
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if localAddress != "" {
		port := "0"
		if address != "" {
			if _, port, err = net.SplitHostPort(address); err != nil {
				return nil, err
			}
		}
		address = net.JoinHostPort(localAddress, port)
	}
	listen := &net.ListenConfig{}
	conn, err := listen.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	closer, err := self.hold(link, conn.Close)
	if err != nil {
		conn.Close()
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	return &caseLinkPacketConn{PacketConn: conn, release: func() { self.release(closer) }}, nil
}

// Takes the device off its link, as sleep or a tunnel does, and answers how many connections that ended. A device
// already off is refused.
func (self *CaseLink) Down() (int, error) {
	return self.switchTo("down", "")
}

// Puts the device on link, from none or from another, and answers how many connections leaving the last one ended.
func (self *CaseLink) Move(link string) (int, error) {
	if link == "" {
		link = "none"
	}
	return self.switchTo("move to "+link, link)
}

func (self *CaseLink) switchTo(call string, link string) (int, error) {
	from, closers, err := func() (string, []*caseLinkCloser, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		from := self.link
		if _, ok := self.settings.LinkAddresses[link]; !ok && link != "" {
			return from, nil, &CaseUnscriptedError{Piece: self.device + " link", Call: call, Why: "the settings name no such link"}
		}
		if from == link {
			return from, nil, &CaseUnscriptedError{Piece: self.device + " link", Call: call, Why: "the device already stands there"}
		}
		self.link = link
		closers := slices.Collect(maps.Keys(self.closers))
		clear(self.closers)
		self.counts.Ended += len(closers)
		return from, closers, nil
	}()
	for _, closer := range closers {
		closer.close()
	}
	self.log.Add(self.device+" link", call, fmt.Sprintf("from %q, %d connections ended", from, len(closers)), err)
	return len(closers), err
}

type caseLinkConn struct {
	net.Conn
	release func()
}

func (self *caseLinkConn) Close() error {
	self.release()
	return self.Conn.Close()
}

type caseLinkPacketConn struct {
	net.PacketConn
	release func()
}

func (self *caseLinkPacketConn) Close() error {
	self.release()
	return self.PacketConn.Close()
}
