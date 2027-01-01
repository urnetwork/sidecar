// Names, by systemd-resolved: it is told which resolver answers the names of our zones on the tunnel, and that no other
// name goes there. It takes that over the system's bus (D-Bus), of which this file speaks the little that five calls
// need: a sign-in, a message out, and its answer. What resolved holds of a tunnel goes with the tunnel.

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	busTimeout = 5 * time.Second
	// more than any answer to these calls has
	busMessageMaxByteCount = 64 * 1024

	// the kinds of message, and the fields of a message's head, that are used here
	busCall, busReturn, busError                                                                 = 1, 2, 3
	busPath, busInterface, busMember, busErrorName, busReplyTo, busDestination, busBodySignature = 1, 2, 3, 4, 5, 6, 8
)

// Has resolved ask resolver for the names of zones and of what is below them, by the interface at index, and search for
// hosts on that link (mDNS) where mdns is true. With no zones it forgets the interface.
func setResolved(socketPath string, index int, zones []string, resolver netip.Addr, mdns bool) error {
	bus, err := openBus(socketPath)
	if err != nil {
		return err
	}
	defer bus.conn.Close()
	call := func(method string, signature string, arguments func(body *busWire)) error {
		body := &busWire{}
		body.number(uint32(index))
		if arguments != nil {
			arguments(body)
		}
		err := bus.call("org.freedesktop.resolve1", "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager", method, signature, body)
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		return nil
	}
	search := func() error {
		return call("SetLinkMulticastDNS", "is", func(body *busWire) { body.text(map[bool]string{false: "no", true: "yes"}[mdns]) })
	}
	if len(zones) == 0 {
		err := call("RevertLink", "i", nil)
		if mdns {
			err = errors.Join(err, search())
		}
		return err
	}
	if err := call("SetLinkDNS", "ia(iay)", func(body *busWire) {
		body.list(8, func() {
			body.number(uint32(family(resolver)))
			body.list(1, func() { body.bytes = append(body.bytes, resolver.AsSlice()...) })
		})
	}); err != nil {
		return err
	}
	if err := call("SetLinkDomains", "ia(sb)", func(body *busWire) {
		body.list(8, func() {
			for _, zone := range zones {
				body.align(8)
				body.text(zone)
				// for these names alone, and not one to complete a short name with
				body.number(1)
			}
		})
	}); err != nil {
		return err
	}
	// a resolved that doesn't have these two yet sends the names here all the same
	full := slices.Contains(zones, ".")
	err = call("SetLinkDefaultRoute", "ib", func(body *busWire) {
		if full {
			body.number(1)
		} else {
			body.number(0)
		}
	})
	if full && err != nil {
		return err
	}
	search()
	return nil
}

// A connection to the bus, signed in as this account.
type bus struct {
	conn   net.Conn
	reader *bufio.Reader
	serial uint32
}

func openBus(socketPath string) (*bus, error) {
	conn, err := net.DialTimeout("unix", socketPath, busTimeout)
	if err != nil {
		return nil, errors.New("no system bus")
	}
	conn.SetDeadline(time.Now().Add(busTimeout))
	self := &bus{conn: conn, reader: bufio.NewReader(conn)}
	if err := func() error {
		// a zero byte, then who signs in: the account's number, each of its digits in hexadecimal
		if _, err := fmt.Fprintf(conn, "\x00AUTH EXTERNAL %x\r\n", fmt.Sprint(os.Geteuid())); err != nil {
			return err
		}
		if answer, err := self.reader.ReadSlice('\n'); err != nil || !strings.HasPrefix(string(answer), "OK ") {
			return errors.New("the system bus let nobody in")
		}
		if _, err := io.WriteString(conn, "BEGIN\r\n"); err != nil {
			return err
		}
		return self.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &busWire{})
	}(); err != nil {
		conn.Close()
		return nil, err
	}
	return self, nil
}

// Calls method and waits for its answer. An error's name says what was wrong; its text, which may have more, is left.
func (self *bus) call(destination string, path string, of string, method string, signature string, body *busWire) error {
	self.serial += 1
	message := &busWire{bytes: []byte{'l', busCall, 0, 1}}
	message.number(uint32(len(body.bytes)))
	message.number(self.serial)
	message.list(8, func() {
		field := func(code byte, kind string, value string) {
			message.align(8)
			message.bytes = append(message.bytes, code)
			message.signature(kind)
			if kind == "g" {
				message.signature(value)
			} else {
				message.text(value)
			}
		}
		field(busPath, "o", path)
		field(busDestination, "s", destination)
		field(busInterface, "s", of)
		field(busMember, "s", method)
		if signature != "" {
			field(busBodySignature, "g", signature)
		}
	})
	message.align(8)
	if _, err := self.conn.Write(append(message.bytes, body.bytes...)); err != nil {
		return err
	}
	for {
		kind, replyTo, errorName, err := self.read()
		switch {
		case err != nil:
			return err
		case replyTo != self.serial:
			// a signal, or another's
		case kind == busReturn:
			return nil
		case kind == busError:
			return errors.New(errorName)
		}
	}
}

// Reads one message, and of its head what an answer needs.
func (self *bus) read() (kind byte, replyTo uint32, errorName string, err error) {
	start := make([]byte, 16)
	if _, err := io.ReadFull(self.reader, start); err != nil {
		return 0, 0, "", err
	}
	order := binary.ByteOrder(binary.LittleEndian)
	if start[0] == 'B' {
		order = binary.BigEndian
	}
	bodyByteCount, headByteCount := order.Uint32(start[4:8]), order.Uint32(start[12:16])
	if busMessageMaxByteCount < bodyByteCount || busMessageMaxByteCount < headByteCount {
		return 0, 0, "", errors.New("the system bus said too much")
	}
	rest := make([]byte, (headByteCount+7)&^7+bodyByteCount)
	if _, err := io.ReadFull(self.reader, rest); err != nil {
		return 0, 0, "", err
	}
	// each field: its code, the kind of its value ("s" and its like), and the value, all in steps of 8 bytes. A field
	// that doesn't fit ends the reading
	head := rest[:headByteCount]
	for at := 0; at+8 <= len(head) && head[at+1] == 1; at = (at + 7) &^ 7 {
		code := head[at]
		switch head[at+2] {
		case 'u':
			if code == busReplyTo {
				replyTo = order.Uint32(head[at+4 : at+8])
			}
			at += 8
		case 's', 'o':
			end := at + 8 + int(order.Uint32(head[at+4:at+8]))
			if len(head) < end {
				return 0, 0, "", errors.New("the system bus broke off")
			}
			if code == busErrorName {
				errorName = string(head[at+8 : end])
			}
			at = end + 1
		case 'g':
			at += 6 + int(head[at+4])
		default:
			return 0, 0, "", errors.New("the system bus said something else")
		}
	}
	return start[1], replyTo, errorName, nil
}

// A message as it is written, little endian, each value at a multiple of its own size.
type busWire struct {
	bytes []byte
}

func (self *busWire) align(byteCount int) {
	for len(self.bytes)%byteCount != 0 {
		self.bytes = append(self.bytes, 0)
	}
}

func (self *busWire) number(value uint32) {
	self.align(4)
	self.bytes = binary.LittleEndian.AppendUint32(self.bytes, value)
}

func (self *busWire) text(value string) {
	self.number(uint32(len(value)))
	self.bytes = append(append(self.bytes, value...), 0)
}

func (self *busWire) signature(value string) {
	self.bytes = append(append(append(self.bytes, byte(len(value))), value...), 0)
}

// A list: its length in bytes, without the gap before a first entry that starts at a multiple of alignment.
func (self *busWire) list(alignment int, entries func()) {
	self.number(0)
	at := len(self.bytes) - 4
	self.align(alignment)
	start := len(self.bytes)
	entries()
	binary.LittleEndian.PutUint32(self.bytes[at:], uint32(len(self.bytes)-start))
}
