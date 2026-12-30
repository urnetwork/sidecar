// ur-tun-helper: the one program of ur's that runs as root (DESIGN.md §17.11.1). It opens ur tun's tunnel for one
// person's daemon, hands it the tunnel's descriptor, and sets the tunnel's addresses, routes and names. The daemon reads
// and writes the packets. This program never sees one.
//
//	start    launchd listens on a socket that only that person may open, and starts one of these for each connection,
//	         with the connection as its standard input (install.sh's plist, cli/tun_helper_install_darwin.go)
//	ask      tunhelper.go: hello, then set as often as the tunnel changes. Each set is held to that file's bounds
//	end      when the connection ends, for whatever reason, all that was set comes off and the program ends
//	crash    the next one to start takes off what one that died left (left_darwin.go)
//	log      starts, ends and why. Never an address, a range or a name (I-13)
//
// It opens no network connection, starts no program, and reads nothing but the routing table, its own small files and
// the files of names it wrote.

package main

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/cli/tunhelper"
)

// How long the other end has for its hello.
const helloTimeout = 10 * time.Second

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetPrefix("[" + strconv.Itoa(os.Getpid()) + "] ")
	if err := run(os.Args[1:]); err != nil {
		log.Fatalf("ended: %v", err)
	}
	log.Print("ended")
}

// Serves the connection launchd passed, for the person whose number root wrote into the plist.
func run(args []string) error {
	if len(args) != 1 {
		return errors.New("launchd starts this program, with a person's number")
	}
	uid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return errors.New("no person's number")
	}
	passed, err := net.FileConn(os.Stdin)
	if err != nil {
		return errors.New("launchd passed no connection")
	}
	conn, ok := passed.(*net.UnixConn)
	if !ok {
		return errors.New("launchd passed another kind of connection")
	}
	defer conn.Close()
	// launchd ends the program at a shutdown or its removal: the connection closes, and serve takes everything off
	terminate := make(chan os.Signal, 1)
	signal.Notify(terminate, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-terminate
		conn.Close()
	}()
	return (&helper{
		uid:            uint32(uid),
		kernel:         &darwinKernel{},
		runDirectory:   "/var/run",
		namesDirectory: "/etc/resolver",
	}).serve(conn)
}

// The account at the other end, by the kernel's word.
func peerUidOf(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer *unix.Xucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if peerErr != nil {
		return 0, peerErr
	}
	return peer.Uid, nil
}

// One run of the program. A test gives it folders of its own and a kernel that only writes down what it is asked.
type helper struct {
	uid            uint32
	kernel         kernel
	runDirectory   string
	namesDirectory string
}

// Answers conn until it ends or asks for something out of bounds.
func (self *helper) serve(conn *net.UnixConn) error {
	// the socket's mode keeps others out already: this asks the kernel as well
	if peerUid, err := peerUidOf(conn); err != nil || peerUid != self.uid && peerUid != 0 {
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
		if err := write(conn, tunnel.set(wanted), nil); err != nil {
			return err
		}
	}
}

// Writes message, with rights, a descriptor's, beside it.
func write(conn *net.UnixConn, message any, rights []byte) error {
	wire, err := tunhelper.Encode(message)
	if err != nil {
		return err
	}
	_, _, err = conn.WriteMsgUnix(wire, rights, nil)
	return err
}
