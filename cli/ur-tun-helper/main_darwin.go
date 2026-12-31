// ur-tun-helper: the one program of ur's that runs as root (DESIGN.md §17.11.1). It opens ur tun's tunnel for one
// person's daemon, hands it the tunnel's descriptor, and sets the tunnel's addresses, routes and names. The daemon reads
// and writes the packets. This program never sees one.
//
//	start    launchd listens on a socket that only that person may open, and starts one of these for each connection,
//	         with the connection as its standard input (the plist of cli/tun_helper_install_darwin.go)
//	caller   that person's account, and an ur that we signed, asked of the kernel after each message (caller_darwin.go)
//	ask      tunhelper.go: hello, then set as often as the tunnel changes. Each set is held to that file's bounds
//	end      when the connection ends, for whatever reason, all that was set comes off and the program ends
//	crash    the next one to start takes off what one that died left (left_darwin.go)
//	log      starts, ends and why. Never an address, a range or a name (I-13)
//
// It opens no network connection, starts no program, and reads nothing but the routing table, its own small files, and the
// first line of every file of names in /etc/resolver, by which it knows its own.

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar/tunhelper"
)

// How long the other end has for its hello.
const helloTimeout = 10 * time.Second

// The word behind the person's number that lets a program we didn't sign call: one's own build of ur. It stands in the
// plist, which only root writes, after the person's password.
const ownBuild = "own-build"

var errNotOurs = errors.New("a program that URnetwork didn't sign called")

func main() {
	log.SetFlags(0)
	log.SetOutput(&dated{to: os.Stderr})
	if err := run(os.Args[1:]); err != nil {
		log.Fatalf("ended: %v", err)
	}
	log.Print("ended")
}

// Puts the computer's time, with its offset, and the run's number before each line of the log, for a person to read.
type dated struct {
	to io.Writer
}

func (self *dated) Write(line []byte) (int, error) {
	_, err := fmt.Fprintf(self.to, "%s [%d] %s", time.Now().Format("2006-01-02 15:04:05 -07:00"), os.Getpid(), line)
	return len(line), err
}

// Serves the connection launchd passed, for the person whose number root wrote into the plist.
func run(args []string) error {
	if len(args) != 1 && (len(args) != 2 || args[1] != ownBuild) {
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
		ownBuild:       len(args) == 2,
		kernel:         &darwinKernel{},
		runDirectory:   "/var/run",
		namesDirectory: "/etc/resolver",
	}).serve(conn)
}

// One run of the program. A test gives it folders of its own and a kernel that only writes down what it is asked.
type helper struct {
	uid uint32
	// Whether any program of that account may call.
	ownBuild bool
	// Whose files this program's are, 0.
	root           uint32
	kernel         kernel
	runDirectory   string
	namesDirectory string
}

// Answers conn until it ends or asks for something out of bounds.
func (self *helper) serve(conn *net.UnixConn) error {
	// the socket's mode keeps others out already: this asks the kernel as well
	if peerUid, err := accountOf(conn); err != nil || peerUid != self.uid && peerUid != 0 {
		return errors.New("another account called")
	}
	self.clearLeft()
	conn.SetReadDeadline(time.Now().Add(helloTimeout))
	hello := &tunhelper.Hello{}
	if err := self.read(conn, hello); err != nil {
		if errors.Is(err, errNotOurs) {
			write(conn, &tunhelper.Welcome{Protocol: tunhelper.Protocol, Build: tunhelper.Build, Refused: true}, nil)
		}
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
	refused := ""
	for {
		wanted := &tunhelper.Set{}
		if err := self.read(conn, wanted); errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			return err
		}
		if err := wanted.Check(); err != nil {
			return err
		}
		done := tunnel.set(wanted)
		// once for each reason, however often ur asks again
		if why := done.Why(); why != "" && why != refused {
			log.Printf("macOS refused %s", why)
			refused = why
		}
		if err := write(conn, done, nil); err != nil {
			return err
		}
	}
}

// Reads one message, and refuses it from a program that may not call.
func (self *helper) read(conn *net.UnixConn, message any) error {
	if err := tunhelper.Read(conn, message); err != nil || self.ownBuild {
		return err
	}
	if signed, err := signatureOf(conn); err != nil || !signed.ours() {
		return errNotOurs
	}
	return nil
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
