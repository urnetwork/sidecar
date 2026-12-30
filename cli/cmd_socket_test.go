package cli

// ur socket (SOCK-M5-14) against an in-process daemon whose socket methods a test stands in for: a pending approval
// prints ur approve <id>; an address's <net> rides the call's network argument; ls prints unsealed names and says what
// it dropped; and ur socket dial with no --listen relays stdin and stdout for an ssh-like exchange, its stdin's end a
// FIN, while the real daemon's refusal reaches stderr and leaves stdout empty.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon whose method name answers with answer, recording each call's params.
type testUrSocketDaemon struct {
	stateLock sync.Mutex
	params    []json.RawMessage
}

func (self *testUrSocketDaemon) method(name string, answer func(params json.RawMessage) (any, error)) *sidecar.DaemonMethod {
	rule, _ := sidecar.DaemonMethodRuleOf(name)
	return &sidecar.DaemonMethod{
		Name:    name,
		Confirm: rule.Confirms(),
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			self.params = append(self.params, append(json.RawMessage{}, call.Params...))
			self.stateLock.Unlock()
			return answer(call.Params)
		},
	}
}

func (self *testUrSocketDaemon) lastParams(t *testing.T, params any) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.params) == 0 {
		t.Fatal("no call")
	}
	if err := json.Unmarshal(self.params[len(self.params)-1], params); err != nil {
		t.Fatal(err)
	}
}

// Starts a daemon with methods registered, and a ur on it.
func startTestUrSocketCli(t *testing.T, methods ...*sidecar.DaemonMethod) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return newTestUrCli(started.socketPath)
}

// An outward listen whose gate waits prints the approval's id, for ur approve <id>, and exits 1 having listened on
// nothing; an address's <net> rides the call's network argument.
func TestUrSocketListenPrintsApprovalId(t *testing.T) {
	daemon := &testUrSocketDaemon{}
	approvalId := sidecar.NewId()
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodSocketListen, func(params json.RawMessage) (any, error) {
		return &sidecar.DaemonSocketListenReply{ApprovalId: &approvalId}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "socket", "listen", "acme:tls/443/blog", "127.0.0.1:8443"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(out.String(), "ur approve "+approvalId.String()) {
		t.Errorf("stdout %q", out.String())
	}
	params := &sidecar.DaemonSocketListenParams{}
	daemon.lastParams(t, params)
	if params.Network != "acme" || params.Address != "acme:tls/443/blog" || params.Target != "127.0.0.1:8443" {
		t.Errorf("params %+v", params)
	}
}

// A listen that holds prints its forward and how it ends; a dial forward on every interface warns it is LAN-exposed.
func TestUrSocketListenAndDialForwardPrint(t *testing.T) {
	daemon := &testUrSocketDaemon{}
	cli, out, _ := startTestUrSocketCli(t,
		daemon.method(sidecar.DaemonMethodSocketListen, func(params json.RawMessage) (any, error) {
			return &sidecar.DaemonSocketListenReply{Status: &sidecar.DaemonSocketStatus{Kind: sidecar.DaemonSocketKindListen, Name: "db/primary", Target: "127.0.0.1:5432"}}, nil
		}),
		daemon.method(sidecar.DaemonMethodSocketDial, func(params json.RawMessage) (any, error) {
			return &sidecar.DaemonSocketStatus{Kind: sidecar.DaemonSocketKindDial, Name: "db/primary", LocalAddresses: []string{"[::]:15432"}, LanExposed: true, Serving: true}, nil
		}),
	)
	if code := cli.main(context.Background(), []string{"ur", "socket", "listen", "db/primary", "5432"}); code != urExitOk {
		t.Fatalf("listen exit %d", code)
	}
	if !strings.Contains(out.String(), "listen  db/primary to 127.0.0.1:5432 (not serving: the local target refuses)") {
		t.Errorf("listen printed %q", out.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "socket", "dial", "db/primary", "--listen=15432"}); code != urExitOk {
		t.Fatalf("dial exit %d", code)
	}
	if !strings.Contains(out.String(), "LAN-exposed") || !strings.Contains(out.String(), "warning: hosts on the LAN") {
		t.Errorf("dial printed %q", out.String())
	}
	params := &sidecar.DaemonSocketDialParams{}
	daemon.lastParams(t, params)
	if params.Listen != "15432" || params.Address != "db/primary" || params.Network != "" {
		t.Errorf("params %+v", params)
	}
}

// A call the daemon has not answered in time says that what it asks for may stand all the same, and what shows it and
// ends it: a person who read a bare deadline took a forward on their LAN, or a share, for one that was never made.
func TestUrSocketAndShareSayWhatAnUnansweredCallMayLeave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.bin")
	if err := os.WriteFile(path, []byte("synthetic file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method string
		argv   []string
		wants  []string
	}{
		{method: sidecar.DaemonMethodSocketListen, argv: []string{"ur", "socket", "listen", "db/primary", "5432"},
			wants: []string{"ur socket shows whether it listens", "ur socket drain db/primary"}},
		{method: sidecar.DaemonMethodSocketDial, argv: []string{"ur", "socket", "dial", "db/primary", "--listen=15432"},
			wants: []string{"ur socket shows whether it forwards", "ur socket drain db/primary"}},
		{method: sidecar.DaemonMethodShareAdd, argv: []string{"ur", "share", "add", path},
			wants: []string{"ur share ls shows whether it is served", "ur share rm "}},
		{method: sidecar.DaemonMethodShareRemove, argv: []string{"ur", "share", "rm", strings.Repeat("a", 26)},
			wants: []string{"ur share ls shows whether its link still redeems"}},
	} {
		func() {
			daemon := &testUrSocketDaemon{}
			release := make(chan struct{})
			// before the daemon's own end, which waits for the call
			defer close(release)
			cli, stdout, stderr := startTestUrSocketCli(t, daemon.method(c.method, func(params json.RawMessage) (any, error) {
				<-release
				return nil, errors.New("the call was given up")
			}))
			cli.settings.CallTimeout = 500 * time.Millisecond
			if code := cli.main(context.Background(), c.argv); code != urExitFailed {
				t.Errorf("%s: exit %d", c.method, code)
			}
			for _, want := range append([]string{"had not answered after 500ms and may still do it"}, c.wants...) {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("%s: stderr %q names no %q", c.method, stderr.String(), want)
				}
			}
			if strings.Contains(stdout.String()+stderr.String(), "#") {
				t.Errorf("%s: a link was printed", c.method)
			}
		}()
	}
}

// The daemon bounds a call before ur does, so it is the daemon that says the call timed out, and it finishes the call all
// the same; and a daemon that ends has answered nothing, whatever it did. Both say what may stand, as ur's own deadline
// does. One that takes no call was asked for nothing, and one that refuses did nothing: neither says that it may stand.
func TestUrSocketAndShareTellAnUnansweredCallFromOneNeverTaken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.bin")
	if err := os.WriteFile(path, []byte("synthetic file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := []struct {
		method string
		argv   []string
		next   string
	}{
		{method: sidecar.DaemonMethodSocketListen, argv: []string{"ur", "socket", "listen", "db/primary", "5432"}, next: "ur socket shows whether it listens"},
		{method: sidecar.DaemonMethodSocketDial, argv: []string{"ur", "socket", "dial", "db/primary", "--listen=15432"}, next: "ur socket shows whether it forwards"},
		{method: sidecar.DaemonMethodShareAdd, argv: []string{"ur", "share", "add", path}, next: "ur share ls shows whether it is served"},
		{method: sidecar.DaemonMethodShareRemove, argv: []string{"ur", "share", "rm", strings.Repeat("a", 26)}, next: "ur share ls shows whether its link still redeems"},
	}
	run := func(socketPath string, callTimeout time.Duration, argv []string) string {
		t.Helper()
		cli, _, stderr := newTestUrCli(socketPath)
		cli.settings.CallTimeout = callTimeout
		if code := cli.main(context.Background(), argv); code != urExitFailed {
			t.Errorf("%v: exit %d", argv, code)
		}
		return stderr.String()
	}

	local := sidecar.DefaultSidecarSettings().LocalSettings
	local.RequestTimeout = 200 * time.Millisecond
	release := make(chan struct{})
	stand := &testUrSocketDaemon{}
	bounded := startTestUrDaemonLocal(t, shortTestDirectory(t), local, func(daemon *sidecar.Daemon) {
		for _, c := range calls {
			if err := daemon.RegisterMethod(stand.method(c.method, func(params json.RawMessage) (any, error) {
				<-release
				return nil, errors.New("the call was given up")
			})); err != nil {
				t.Fatal(err)
			}
		}
	})
	defer close(release)
	refusing := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, c := range calls {
			if err := daemon.RegisterMethod(stand.method(c.method, func(params json.RawMessage) (any, error) {
				return nil, errors.New("refused in this test")
			})); err != nil {
				t.Fatal(err)
			}
		}
	})
	// takes each session's hello and its call, and ends
	ending := serveTestUrSocketPeer(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := reader.ReadString('\n'); err != nil {
			return
		}
		io.WriteString(conn, "{\"ur_local\":1,\"version\":\"synthetic\"}\n")
		reader.ReadString('\n')
	})
	// takes the connection and nothing on it, as a daemon that hangs
	hanging := serveTestUrSocketPeer(t, func(conn net.Conn) { io.Copy(io.Discard, conn) })

	const timeout = 30 * time.Second
	for _, c := range calls {
		if said := run(bounded.socketPath, timeout, c.argv); !strings.Contains(said, "had not finished in time and may still do it: "+c.next) {
			t.Errorf("%s, timed out by the daemon: stderr %q", c.method, said)
		}
		if said := run(ending, timeout, c.argv); !strings.Contains(said, "may have done it: "+c.next) {
			t.Errorf("%s of a daemon that ended: stderr %q", c.method, said)
		}
		if said := run(refusing.socketPath, timeout, c.argv); !strings.Contains(said, "refused in this test") || strings.Contains(said, c.next) {
			t.Errorf("%s refused: stderr %q", c.method, said)
		}
		if said := run(hanging, 200*time.Millisecond, c.argv); !strings.Contains(said, "nothing was asked of it") || strings.Contains(said, c.next) {
			t.Errorf("%s of a daemon that takes no call: stderr %q", c.method, said)
		}
	}
}

// A call beside a daemon that has the instance's lock and neither answers nor ends says which lock is held, once the wait
// for it is over. To run the command again, as a call that found no answer in time says, would wait for the same daemon.
func TestUrCallBesideADaemonThatNeverClosesNamesItsLock(t *testing.T) {
	directory := shortTestDirectory(t)
	held, err := sidecar.LockDaemonState(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	cli, _, stderr := newTestUrCli(filepath.Join(directory, "s"))
	cli.settings.CloseTimeout = 20 * time.Millisecond
	if code := cli.main(t.Context(), []string{"ur", "socket", "dial", "db/primary", "--listen=15432"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	if said := stderr.String(); !strings.Contains(said, "it neither answers nor ends") || !strings.Contains(said, filepath.Join(directory, "lock")) ||
		strings.Contains(said, "run this again") {
		t.Errorf("a call beside a daemon that never closes: %q", said)
	}
}

// A socket in a directory of its own whose every connection serve runs on and then ends: a daemon that does not behave.
func serveTestUrSocketPeer(t *testing.T, serve func(conn net.Conn)) string {
	t.Helper()
	path := filepath.Join(shortTestDirectory(t), "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var served sync.WaitGroup
	served.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			served.Go(func() {
				defer conn.Close()
				serve(conn)
			})
		}
	})
	t.Cleanup(func() {
		listener.Close()
		served.Wait()
	})
	return path
}

// ur socket ls prints each unsealed name, marks this daemon's, and says what did not open and that a listing stopped
// short.
func TestUrSocketLsPrintsUnsealedNames(t *testing.T) {
	daemon := &testUrSocketDaemon{}
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodSocketList, func(params json.RawMessage) (any, error) {
		return &sidecar.DaemonSocketListReply{
			Names:        []*sidecar.DaemonSocketName{{Name: "db/primary", Local: true}, {Name: "tls/443/blog"}},
			DroppedCount: 1,
			Error:        &sidecar.SocketError{Code: sidecar.SocketErrorCodeUnavailable},
		}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "socket", "ls", "acme"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	want := "db/primary  (this daemon listens)\ntls/443/blog\n1 sealed names did not open on this device and are not shown\n" +
		"warning: the listing is incomplete, a page was refused: unavailable\n"
	if out.String() != want {
		t.Errorf("stdout %q", out.String())
	}
	params := &sidecar.DaemonSocketListParams{}
	daemon.lastParams(t, params)
	if params.Network != "acme" {
		t.Errorf("params %+v", params)
	}
}

// Two ends of a loopback TCP connection, each with its halves, as a Unix socket session has.
func testUrSocketPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := listener.Accept()
		accepted <- conn
	}()
	near, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	far := <-accepted
	t.Cleanup(func() {
		near.Close()
		far.Close()
	})
	return near.(*net.TCPConn), far.(*net.TCPConn)
}

// ur socket dial with no --listen relays stdin and stdout for an ssh-like exchange: the client's banner and packets
// reach the far side, its answers reach stdout alone, stdin's end arrives as io.EOF, and the far side's last bytes
// and end finish the relay.
func TestUrSocketDialRelaysStdio(t *testing.T) {
	cli, stdout, _ := newTestUrCli("/nonexistent")
	near, far := testUrSocketPair(t)
	var hello *sidecar.DaemonHello
	cli.openSocketSession = func(ctx context.Context, opened *sidecar.DaemonHello) (sidecar.DaemonSessionStream, func(), error) {
		hello = opened
		return near, func() { near.Close() }, nil
	}
	stdinReader, stdinWriter := io.Pipe()
	cli.stdin = stdinReader
	farDone := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(far)
		banner, err := reader.ReadString('\n')
		if err != nil || banner != "SSH-2.0-synthetic_client\r\n" {
			farDone <- err
			return
		}
		far.Write([]byte("SSH-2.0-synthetic_server\r\n\x00\x00\x00\x0cbinary\x01\x02"))
		rest, err := io.ReadAll(reader)
		if err != nil || string(rest) != "\x00\x01packet" {
			farDone <- err
			return
		}
		far.Write([]byte("goodbye"))
		far.Close()
		farDone <- nil
	}()
	go func() {
		stdinWriter.Write([]byte("SSH-2.0-synthetic_client\r\n"))
		stdinWriter.Write([]byte("\x00\x01packet"))
		stdinWriter.Close()
	}()
	if code := cli.main(context.Background(), []string{"ur", "socket", "dial", "acme:ssh/host"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if err := <-farDone; err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "SSH-2.0-synthetic_server\r\n\x00\x00\x00\x0cbinary\x01\x02goodbye" {
		t.Errorf("stdout %q", stdout.String())
	}
	if hello == nil || hello.Mode != sidecar.DaemonModeSocket || hello.Socket != "acme:ssh/host" || hello.SocketSidecarId != nil {
		t.Errorf("hello %+v", hello)
	}
}

// Through the real daemon's socket mode a dial it cannot make is its status line's refusal: stderr names it and stdout
// stays empty, as ssh must see nothing of ur's own.
func TestUrSocketDialRefusalReachesStderr(t *testing.T) {
	started := startTestUrDaemon(t, shortTestDirectory(t), nil)
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "socket", "dial", "db/primary"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "ur socket:") {
		t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

// ur socket listeners prints each verified listener, an evs/store holder's mark and Genesis hash among them, says how
// many entries did not verify and that a listing is a hint, and sends the address and its <net>.
func TestSocketListenersPrintsVerifiedListeners(t *testing.T) {
	daemon := &testUrSocketDaemon{}
	sidecarId := sidecar.NewId()
	clientId := sidecar.NewId()
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodSocketListeners, func(params json.RawMessage) (any, error) {
		return &sidecar.SocketListeners{
			Listeners: []*sidecar.SocketListenerInfo{{
				SidecarId:        sidecarId,
				ListenerClientId: clientId,
				Protocol:         sidecar.SocketStoreProtocol,
				Version:          sidecar.SocketStoreProtocolVersion,
				AppMode:          sidecar.SocketStoreAppModeNetwork,
				StoreGenesis:     []byte{0xab, 0xcd},
				Serving:          true,
			}},
			DroppedCount: 2,
			Complete:     true,
		}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "socket", "listeners", "acme:evs/store"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	want := "sidecar " + sidecarId.String() + "  client " + clientId.String() + "  network  genesis abcd  evs-store v1\n" +
		"2 entries did not verify against their listeners' bindings and are not shown\n" +
		"a listing is a hint: compare safety numbers before trusting a listener\n"
	if out.String() != want {
		t.Errorf("stdout %q", out.String())
	}
	params := &sidecar.DaemonSocketListenersParams{}
	daemon.lastParams(t, params)
	if params.Network != "acme" || params.Address != "acme:evs/store" {
		t.Errorf("params %+v", params)
	}
}
