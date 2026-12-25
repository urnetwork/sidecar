//go:build !sidecar_http && !js && !ios_extension

// MAIL-M7-23's direct listener on MAIL-M7-14's session world: a session through MailDirectListener greets, refuses
// plaintext MAIL with 530, takes STARTTLS, then deposits and answers 250 with a MailIngress built locally; a byte behind
// STARTTLS resets; the caps answer 421 before the greeting; and a plaintext command after a failed handshake gets 451.

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A pipe end that reads as a TCP connection from a sender's address.
type mailDirectTestConn struct {
	net.Conn
	remote *net.TCPAddr
}

func (self *mailDirectTestConn) RemoteAddr() net.Addr {
	return self.remote
}

// A direct listener over the session world's receiver and sessions.
func newMailDirectTestListener(t *testing.T, world *mailSessionTestWorld, settings *MailDirectSettings) *MailDirectListener {
	t.Helper()
	listener, err := NewMailDirectListener(&MailDirectListenerArgs{
		Receiver: world.receiver, Sessions: world.server, HostName: "mx.acme.root.example", Clock: world.clock, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

// A sender's TCP connection to the listener from address, the listener's end served on its own goroutine.
func dialMailDirectTest(t *testing.T, world *mailSessionTestWorld, listener *MailDirectListener, address string) (net.Conn, chan struct{}) {
	t.Helper()
	senderEnd, listenerEnd := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		listener.serveConn(world.ctx, &mailDirectTestConn{Conn: listenerEnd, remote: &net.TCPAddr{IP: net.ParseIP(address), Port: 40000}})
	}()
	t.Cleanup(func() {
		senderEnd.Close()
		<-done
	})
	return senderEnd, done
}

// A session through the listener: the greeting, plaintext MAIL refused with 530, STARTTLS, then EHLO, the envelope and
// DATA over TLS, deposited and answered 250, the trailer's MailIngress built from the connection.
func TestMailDirectListenerDepositsAndAnswers250(t *testing.T) {
	checkMailDirectDeposit(t, nil, 0)
}

// A sender offering only an older group still deposits through STARTTLS. The
// receiver counts it once, just as it would a connection through the edge.
func TestMailDirectListenerCountsAnOlderSender(t *testing.T) {
	checkMailDirectDeposit(t, []tls.CurveID{tls.X25519}, 1)
}

// Complete the dialog and check the received message and local session count.
func checkMailDirectDeposit(t *testing.T, groups []tls.CurveID, count uint64) {
	t.Helper()
	world := newMailSessionTestWorld(t, nil)
	listener := newMailDirectTestListener(t, world, nil)
	conn, _ := dialMailDirectTest(t, world, listener, "192.0.2.25")
	plain := textproto.NewConn(conn)
	if code, message, err := plain.ReadResponse(220); err != nil || !strings.Contains(message, "mx.acme.root.example") {
		t.Fatalf("the greeting %d %q: %v", code, message, err)
	}
	command := func(text *textproto.Conn, line string, want int) string {
		t.Helper()
		if err := text.PrintfLine("%s", line); err != nil {
			t.Fatal(err)
		}
		code, message, err := text.ReadResponse(want)
		if err != nil {
			t.Fatalf("%q answered %d %q: %v", line, code, message, err)
		}
		return message
	}
	if message := command(plain, "EHLO out.sender.example", 250); !strings.Contains(message, "STARTTLS") {
		t.Fatalf("EHLO lists no STARTTLS: %q", message)
	}
	command(plain, "MAIL FROM:<bounce@sender.example>", 530)
	command(plain, "STARTTLS", 220)
	tlsConn := tls.Client(conn, &tls.Config{ServerName: testMailReceiverServerName, CurvePreferences: groups, InsecureSkipVerify: true})
	if err := tlsConn.HandshakeContext(world.ctx); err != nil {
		t.Fatal(err)
	}
	sender := &mailSessionTestSender{t: t, conn: tlsConn, text: textproto.NewConn(tlsConn)}
	sender.envelope(testMailSessionAlice)
	message := testMailSessionMessage("direct")
	codes, messages := sender.data(message)
	if code := <-codes; code != 250 {
		t.Fatalf("reply %d %s", code, <-messages)
	}
	if got := world.receiver.OlderTlsSessionCount(); got != count {
		t.Fatalf("counted %d older senders, want %d", got, count)
	}
	deposits := world.takenDeposits()
	if len(deposits) != 1 || !bytes.Equal(deposits[0].message, message) {
		t.Fatalf("deposits %+v", deposits)
	}
	ingress := deposits[0].trailer.GetIngress()
	if ingress.GetVersion() != mailFormatVersion || !bytes.Equal(ingress.GetSenderIp(), []byte{192, 0, 2, 25}) || ingress.GetSenderPort() != 40000 ||
		ingress.GetSni() != testMailReceiverServerName || ingress.GetEhloName() != "out.sender.example" || ingress.GetPtrName() != "" ||
		len(ingress.GetIpListings()) != 0 || ingress.GetReceiveTimeMillis() == 0 {
		t.Fatalf("the ingress %v", ingress)
	}
	if !slices.Equal(deposits[0].trailer.GetRecipients(), []string{testMailSessionAlice}) {
		t.Fatalf("recipients %v", deposits[0].trailer.GetRecipients())
	}
}

// A sender whose handshake failed here and that comes back without TLS is told to try again later, from any address of
// its /24, for an hour: a lasting refusal would end the mail it was to send again. A sender with no such handshake has
// the lasting one, and the record holds no more senders than its bound.
func TestMailDirectListenerAsksASenderToTryAgainAfterAFailedHandshake(t *testing.T) {
	world := newMailSessionTestWorld(t, nil)
	clock := newMailReceiverTestClock()
	settings := DefaultMailDirectSettings()
	settings.ClosedHandshakeMaxCount = 1
	listener, err := NewMailDirectListener(&MailDirectListenerArgs{
		Receiver: world.receiver, Sessions: world.server, HostName: "mx.acme.root.example", Clock: clock, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	// ends the handshake at once where fails says, else sends MAIL without TLS, and answers its code
	connect := func(address string, fails bool) int {
		t.Helper()
		conn, done := dialMailDirectTest(t, world, listener, address)
		plain := textproto.NewConn(conn)
		if _, _, err := plain.ReadResponse(220); err != nil {
			t.Fatal(err)
		}
		if err := plain.PrintfLine("EHLO out.sender.example"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := plain.ReadResponse(250); err != nil {
			t.Fatal(err)
		}
		line := "MAIL FROM:<bounce@sender.example>"
		if fails {
			line = "STARTTLS"
		}
		if err := plain.PrintfLine("%s", line); err != nil {
			t.Fatal(err)
		}
		code, _, err := plain.ReadResponse(0)
		if code == 0 {
			t.Fatalf("%q was not answered: %v", line, err)
		}
		conn.Close()
		<-done
		return code
	}
	if code := connect("192.0.2.40", false); code != 530 {
		t.Fatalf("a sender that never tried TLS got %d", code)
	}
	if code := connect("192.0.2.40", true); code != 220 {
		t.Fatalf("STARTTLS answered %d", code)
	}
	for address, want := range map[string]int{"192.0.2.40": 451, "192.0.2.41": 451, "198.51.100.40": 530} {
		if code := connect(address, false); code != want {
			t.Errorf("%s got %d, want %d", address, code, want)
		}
	}
	clock.Advance(settings.ClosedHandshakeTimeout)
	if code := connect("192.0.2.40", false); code != 530 {
		t.Errorf("an hour later the sender got %d", code)
	}
	// past the bound the newest failure stands
	connect("192.0.2.40", true)
	clock.Advance(time.Second)
	connect("198.51.100.40", true)
	if code := connect("198.51.100.40", false); code != 451 {
		t.Errorf("the newest failed handshake is not held: %d", code)
	}
	if held := len(listener.closedHandshakeEndTimes); held != 1 {
		t.Errorf("%d senders held past a bound of one", held)
	}
}

// A byte behind STARTTLS resets the connection with no 220, and a command not of the dialog gets 502.
func TestMailDirectListenerResetsAByteBehindStartTls(t *testing.T) {
	world := newMailSessionTestWorld(t, nil)
	listener := newMailDirectTestListener(t, world, nil)
	conn, done := dialMailDirectTest(t, world, listener, "192.0.2.26")
	plain := textproto.NewConn(conn)
	if _, _, err := plain.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	if err := plain.PrintfLine("VRFY someone"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := plain.ReadResponse(502); code != 502 {
		t.Fatalf("VRFY answered %d", code)
	}
	if err := plain.PrintfLine("EHLO out.sender.example"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := plain.ReadResponse(250); err != nil {
		t.Fatal(err)
	}
	// STARTTLS and a smuggled command in one write
	if _, err := io.WriteString(conn, "STARTTLS\r\nMAIL FROM:<x@sender.example>\r\n"); err != nil {
		t.Fatal(err)
	}
	<-done
	if line, err := plain.ReadLine(); err == nil {
		t.Fatalf("a reply after a smuggled byte: %q", line)
	}
}

// Past the per-sender cap a connection gets 421 before any greeting, while another sender is still served.
func TestMailDirectListenerCapsAnswer421(t *testing.T) {
	world := newMailSessionTestWorld(t, nil)
	settings := DefaultMailDirectSettings()
	settings.SenderSessionCount = 1
	listener := newMailDirectTestListener(t, world, settings)
	first, _ := dialMailDirectTest(t, world, listener, "192.0.2.30")
	if _, _, err := textproto.NewConn(first).ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	second, _ := dialMailDirectTest(t, world, listener, "192.0.2.30")
	if code, _, _ := textproto.NewConn(second).ReadResponse(421); code != 421 {
		t.Fatalf("the second session from one sender answered %d", code)
	}
	other, _ := dialMailDirectTest(t, world, listener, "198.51.100.30")
	if _, _, err := textproto.NewConn(other).ReadResponse(220); err != nil {
		t.Fatalf("another sender: %v", err)
	}
}

// A public listener supplied by the test's binder. Connections use in-memory pipes.
type mailDirectBoundTestListener struct {
	endpoint string
	conns    chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (self *mailDirectBoundTestListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

func (self *mailDirectBoundTestListener) Close() error {
	self.once.Do(func() { close(self.closed) })
	return nil
}

func (self *mailDirectBoundTestListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(self.endpoint))
}

// Pending receiver assignments bind their own public addresses. Removing one tears down even a conn stalled
// before STARTTLS and keeps its sibling serving. Ending the approved listener closes the remainder.
func TestMailDirectAssignmentsBindAndWithdrawTheirPublicListeners(t *testing.T) {
	world := newMailSessionTestWorld(t, nil)
	direct := newMailDirectTestListener(t, world, nil)
	clock := newMailReceiverTestClock()
	direct.clock = clock
	ctx, cancel := context.WithCancel(world.ctx)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	assignments := make(chan []netip.Addr)
	bound := make(chan *mailDirectBoundTestListener, 2)
	interval := 37 * time.Second
	go func() {
		defer close(done)
		direct.runAssigned(ctx, interval, func(ctx context.Context) []netip.Addr {
			select {
			case addresses := <-assignments:
				return addresses
			case <-ctx.Done():
				return nil
			}
		}, func(_ context.Context, network string, endpoint string) (net.Listener, error) {
			if network != "tcp" {
				t.Errorf("listener network %q", network)
			}
			listener := &mailDirectBoundTestListener{endpoint: endpoint, closed: make(chan struct{}), conns: make(chan net.Conn)}
			bound <- listener
			return listener, nil
		})
	}()
	first, second := netip.MustParseAddr("192.0.2.25"), netip.MustParseAddr("2001:db8::25")
	assignments <- []netip.Addr{first, second}
	one, two := <-bound, <-bound
	if one.endpoint != "192.0.2.25:25" || two.endpoint != "[2001:db8::25]:25" {
		t.Fatalf("direct endpoints %q %q", one.endpoint, two.endpoint)
	}
	sender, receiver := net.Pipe()
	defer sender.Close()
	one.conns <- &mailDirectTestConn{Conn: receiver, remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.14"), Port: 41000}}
	if _, _, err := textproto.NewConn(sender).ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	clock.awaitWaitAt(clock.Now().Add(interval))
	clock.Advance(interval)
	assignments <- []netip.Addr{second}
	<-one.closed
	if _, err := sender.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("withdrawn address kept a connection: %v", err)
	}
	clock.awaitWaitAt(clock.Now().Add(interval))
	select {
	case <-two.closed:
		t.Fatal("withdrawing the first address closed the second")
	default:
	}
	cancel()
	<-two.closed
}
