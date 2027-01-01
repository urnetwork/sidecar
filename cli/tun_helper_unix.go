//go:build darwin || linux

// How ur calls its tunnel helper on macOS and Linux (tun_helper.go; §17.11.1): a Unix socket of the person's own, and the
// tunnel's descriptor, which comes over it beside the helper's welcome.

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

// What one's own build of ur hears from a helper that an ur of ours installed.
var errUrTunHelperNotOurs = errors.New("ur tun's helper answers only an ur signed by URnetwork. For your own build, run its own ur tun helper install")

// Calls the helper, which launchd or systemd starts for the call: its welcome, and the tunnel's descriptor where open asks for one.
func urTunHelperCall(socketPath string, open bool, timeout time.Duration) (*net.UnixConn, *tunhelper.Welcome, *os.File, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, nil, nil, err
	}
	welcome, device, err := func() (*tunhelper.Welcome, *os.File, error) {
		conn.SetDeadline(time.Now().Add(timeout))
		wire, err := tunhelper.Encode(&tunhelper.Hello{Protocol: tunhelper.Protocol, Open: open})
		if err != nil {
			return nil, nil, err
		}
		if _, err := conn.Write(wire); err != nil {
			return nil, nil, err
		}
		// a descriptor comes beside the welcome's first bytes, closed on exec by net
		start, rights := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
		count, rightsByteCount, _, _, err := conn.ReadMsgUnix(start, rights)
		if err == nil && count == 0 {
			err = io.EOF
		}
		if err != nil {
			return nil, nil, err
		}
		var device *os.File
		if messages, err := unix.ParseSocketControlMessage(rights[:rightsByteCount]); err == nil && 0 < len(messages) {
			if fds, err := unix.ParseUnixRights(&messages[0]); err == nil && 0 < len(fds) {
				// as wireguard's own is, so that a close ends a read
				unix.SetNonblock(fds[0], true)
				device = os.NewFile(uintptr(fds[0]), "tunnel")
			}
		}
		welcome := &tunhelper.Welcome{}
		err = tunhelper.Read(io.MultiReader(bytes.NewReader(start), conn), welcome)
		if err == nil && welcome.Refused {
			return nil, nil, errUrTunHelperNotOurs
		}
		if err == nil && open && device == nil {
			err = errors.New("no descriptor came with it")
		}
		if err == nil && open && welcome.Build < tunhelper.OldestBuild {
			err = errUrTunHelperOld
		}
		if err != nil {
			device.Close()
			return nil, nil, err
		}
		return welcome, device, nil
	}()
	if err != nil {
		conn.Close()
		if err == errUrTunHelperNotOurs || err == errUrTunHelperOld {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("ur's tunnel helper did not answer: %w", err)
	}
	conn.SetDeadline(time.Time{})
	return conn, welcome, device, nil
}

// The connection to a helper that opened a tunnel (tun_helper.go's urTunHelperConn).
type urTunHelperSocket struct {
	conn         *net.UnixConn
	writeTimeout time.Duration
}

func (self *urTunHelperSocket) send(wanted any) error {
	wire, err := tunhelper.Encode(wanted)
	if err != nil {
		return err
	}
	self.conn.SetWriteDeadline(time.Now().Add(self.writeTimeout))
	_, err = self.conn.Write(wire)
	return err
}

func (self *urTunHelperSocket) next(done any) error {
	return tunhelper.Read(self.conn, done)
}

// The helper takes everything off when the connection ends, and then ends it from its side.
func (self *urTunHelperSocket) finish() error {
	return self.conn.CloseWrite()
}

func (self *urTunHelperSocket) Close() error {
	return self.conn.Close()
}
