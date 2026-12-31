// ur-tun-helper opens ur's tunnel on Linux (DESIGN.md §17.11.1), since only CAP_NET_ADMIN may. systemd starts one run of
// it for each connection to a person's socket, as root with that capability alone, and gives it the connection as its
// standard input. It ends with the connection, and nothing of the tunnel stays.
//
//	socket   /run/ur-tun-helper/<uid>.sock, which systemd makes for that person alone. Its name says whose it is
//	hello    opens a tunnel and hands its descriptor over
//	set      all that is wanted, each time
//	end      of the connection, by either side: everything comes off
//
// The journal has its starts, ends and why, each reason once for a tunnel. No line has an address, a range, a name or an
// interface.

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	// How long a caller may take to say hello.
	helloTimeout = 10 * time.Second
	// When a tunnel's link gets its settings once more: udev gives a new interface those of sysctl.d a moment after it is
	// there.
	settleAgainAfter = 5 * time.Second
)

func main() {
	// the journal adds the time
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Printf("ended: %v", err)
		os.Exit(1)
	}
	log.Print("ended")
}

func run() error {
	if os.Geteuid() != 0 {
		return errors.New("systemd starts this program, as root")
	}
	passed, err := net.FileConn(os.Stdin)
	if err != nil {
		return errors.New("systemd passed no connection")
	}
	conn, ok := passed.(*net.UnixConn)
	if !ok {
		return errors.New("systemd passed another kind of connection")
	}
	defer conn.Close()
	uid, folder, err := personOf(conn)
	if err != nil {
		return err
	}
	// systemd ends the program at a shutdown or its removal: the connection closes, and serve takes everything off
	terminate := make(chan os.Signal, 1)
	signal.Notify(terminate, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-terminate
		conn.Close()
	}()
	return (&helper{uid: uid, kernel: &linuxKernel{busPath: "/run/dbus/system_bus_socket", ipv6ConfPath: "/proc/sys/net/ipv6/conf"}, runDirectory: folder,
		settleAgainAfter: settleAgainAfter}).serve(conn)
}

// Whose socket the connection came by, the number in its name, and the folder that every person's socket is in, which only
// root can write to.
func personOf(conn *net.UnixConn) (uint32, string, error) {
	path := conn.LocalAddr().String()
	folder, name := filepath.Split(path)
	uid, err := strconv.ParseUint(strings.TrimSuffix(name, ".sock"), 10, 32)
	if err != nil || name != fmt.Sprintf("%d.sock", uid) || !filepath.IsAbs(folder) {
		return 0, "", errors.New("a socket with no person's number")
	}
	return uint32(uid), folder, nil
}

// One run of the program. A test gives it a folder of its own and a kernel that only writes down what it is asked.
type helper struct {
	uid              uint32
	kernel           kernel
	runDirectory     string
	settleAgainAfter time.Duration
}

// One connected Unix socket carries both the control stream and descriptor rights.
type helperConnection interface {
	io.Reader
	syscall.Conn
	SetReadDeadline(time.Time) error
	WriteMsgUnix([]byte, []byte, *net.UnixAddr) (int, int, error)
}

// Answers conn until it ends or asks for something out of bounds.
func (self *helper) serve(conn helperConnection) error {
	// the socket's mode keeps others out already: this asks the kernel as well
	if peerUid, err := accountOf(conn); err != nil || peerUid != self.uid && peerUid != 0 {
		return errors.New("another account called")
	}
	self.clearLeft()
	conn.SetReadDeadline(time.Now().Add(helloTimeout))
	hello := &tunhelper.Hello{}
	if err := tunhelper.Read(conn, hello); err != nil {
		return err
	}
	if hello.Protocol < 1 {
		return errors.New("a hello with no protocol")
	}
	conn.SetReadDeadline(time.Time{})
	welcome := &tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: tunhelper.Build}
	if !hello.Open {
		return write(conn, welcome, nil)
	}

	tunnel, device, err := self.open()
	if err != nil {
		return err
	}
	defer tunnel.close()
	welcome.Device = tunnel.name
	err = write(conn, welcome, unix.UnixRights(int(device.Fd())))
	// the daemon's is the only one from here on, so the tunnel goes with the daemon
	device.Close()
	if err != nil {
		return err
	}
	log.Print("a tunnel is open")
	// what refuses them then, the next set says
	defer time.AfterFunc(self.settleAgainAfter, func() { self.kernel.settle(tunnel.index) }).Stop()
	// each reason once, however often ur asks again
	lines := tunhelper.NewLog(func(line string) { log.Print(line) }).Tunnel()
	defer lines.End()
	for {
		wanted := &tunhelper.Set{}
		if err := tunhelper.Read(conn, wanted); errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			return err
		}
		if err := wanted.Check(); err != nil {
			return err
		}
		done := tunnel.set(wanted)
		if why := done.Why(); why != "" {
			lines.Print("Linux refused " + why)
		}
		if err := write(conn, done, nil); err != nil {
			return err
		}
	}
}

// Writes message, with rights, a descriptor's, beside it.
func write(conn helperConnection, message any, rights []byte) error {
	wire, err := tunhelper.Encode(message)
	if err != nil {
		return err
	}
	_, _, err = conn.WriteMsgUnix(wire, rights, nil)
	return err
}

// The account of the program that connected.
func accountOf(conn syscall.Conn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if peerErr != nil {
		return 0, peerErr
	}
	return peer.Uid, nil
}
