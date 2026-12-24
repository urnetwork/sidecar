// A name at the TLS edge, as a net.Listener (§58.5, §58.7). TLS ends on the device, with the network's own key, which
// this program never sees; what it accepts are connections that carry plain HTTP/1.1, so http.Serve reads them.

package ur

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// The most a read asks for at once, and a write sends in one call.
const streamByteCount = 64 * 1024

// Who may open a published name. The person sees what the program proposes and chooses.
const (
	// people of the network, signed in. The one that is proposed where a program names none
	AudienceMembers = "members"
	// anybody signed in with a URnetwork account
	AudienceAccounts = "accounts"
	// the accounts that the person invited
	AudienceInvited = "invited"
	// anybody who has the link
	AudienceLink = "link"
	// anybody
	AudiencePublic = "public"
)

// How a name is published.
type ListenConfig struct {
	// an Audience, proposed to the person
	Audience string
	// how long, proposed to the person; zero for the network's own default
	Duration time.Duration
}

// Publishes a name of the person's network, as "tls/443/notes" for https://notes.<network>.ur.network, or "tls/443/@"
// for the network's own name. The first time, the person is asked who may open it and for how long, and the call waits.
// ErrRefused is a no. In a browser it is ErrCannotListen, which names the devices that can.
func ListenTls(address string) (*TlsListener, error) {
	return (&ListenConfig{}).ListenTls(context.Background(), address)
}

// See the function ListenTls.
func (self *ListenConfig) ListenTls(ctx context.Context, address string) (*TlsListener, error) {
	request := &struct {
		Address        string `json:"address"`
		Audience       string `json:"audience,omitempty"`
		DurationMillis int64  `json:"durationMillis,omitempty"`
	}{Address: address, Audience: self.Audience, DurationMillis: self.Duration.Milliseconds()}
	head := &struct {
		Listener      uint64 `json:"listener"`
		Url           string `json:"url"`
		Audience      string `json:"audience"`
		ExpiresMillis int64  `json:"expiresMillis"`
	}{}
	if _, err := callHost(ctx, "tls.listen", importedTlsListen, address, request, nil, head); err != nil {
		return nil, err
	}
	listener := &TlsListener{id: head.Listener, address: address, url: head.Url, audience: head.Audience, closed: make(chan struct{})}
	if head.ExpiresMillis != 0 {
		listener.expires = time.UnixMilli(head.ExpiresMillis)
	}
	return listener, nil
}

// A published name.
type TlsListener struct {
	id       uint64
	address  string
	url      string
	audience string
	expires  time.Time

	closeOnce sync.Once
	closed    chan struct{}
}

var _ net.Listener = (*TlsListener)(nil)

// Where visitors open it, as "https://notes.home.ur.network".
func (self *TlsListener) Url() string {
	return self.url
}

// Who may open it, as the person chose.
func (self *TlsListener) Audience() string {
	return self.audience
}

// When it ends, the zero time for a name that stays.
func (self *TlsListener) Expires() time.Time {
	return self.expires
}

type streamRequest struct {
	Id           uint64 `json:"id"`
	MaxByteCount int    `json:"maxByteCount,omitempty"`
}

// The next visitor's connection.
func (self *TlsListener) Accept() (net.Conn, error) {
	call, err := startCall("tls.accept", importedTlsAccept, self.address, &streamRequest{Id: self.id}, nil)
	if err != nil {
		return nil, self.failed("accept", err)
	}
	select {
	case answered := <-call.answered:
		head := &struct {
			Id uint64 `json:"id"`
		}{}
		if _, err := call.read(answered, head); err != nil {
			return nil, self.failed("accept", err)
		}
		return newTlsConn(head.Id, self.address), nil
	case <-self.closed:
		// the host answers the call that is out with an end of its own, and a connection that came with it is closed there
		return nil, self.failed("accept", net.ErrClosed)
	}
}

func (self *TlsListener) failed(op string, err error) error {
	select {
	case <-self.closed:
		// what http.Server looks for once it was shut down
		err = net.ErrClosed
	default:
	}
	return &net.OpError{Op: op, Net: "ur", Addr: self.Addr(), Err: err}
}

// Takes the name back at once. Connections that are open go on.
func (self *TlsListener) Close() error {
	self.closeOnce.Do(func() {
		close(self.closed)
		startCall("tls.close", importedTlsClose, self.address, &streamRequest{Id: self.id}, nil)
	})
	return nil
}

// The name as it was asked for.
func (self *TlsListener) Addr() net.Addr {
	return streamAddr(self.address)
}

type streamAddr string

func (self streamAddr) Network() string { return "ur" }
func (self streamAddr) String() string  { return string(self) }

// When a read or a write gives up. The channel is closed at that time, and a new time gives a new channel to whoever
// waits next, as net.Pipe does.
type streamDeadline struct {
	stateLock sync.Mutex
	timer     *time.Timer
	passed    chan struct{}
}

func newStreamDeadline() *streamDeadline {
	return &streamDeadline{passed: make(chan struct{})}
}

func (self *streamDeadline) set(deadline time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.timer != nil && !self.timer.Stop() {
		// it closes this channel, or did
		<-self.passed
	}
	self.timer = nil
	isPassed := false
	select {
	case <-self.passed:
		isPassed = true
	default:
	}
	if deadline.IsZero() {
		if isPassed {
			self.passed = make(chan struct{})
		}
		return
	}
	if wait := time.Until(deadline); 0 < wait {
		if isPassed {
			self.passed = make(chan struct{})
		}
		passed := self.passed
		self.timer = time.AfterFunc(wait, func() { close(passed) })
		return
	}
	if !isPassed {
		close(self.passed)
	}
}

func (self *streamDeadline) wait() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.passed
}

// One visitor's connection. A read that gave up leaves its call out, and the next read takes what that call brings, so
// a deadline loses no byte. A write that gave up may have sent its bytes, so no write follows it.
type tlsConn struct {
	id      uint64
	address string

	readDeadline  *streamDeadline
	writeDeadline *streamDeadline

	readLock sync.Mutex
	// a read that is out, and what came and wasn't read yet
	reading *openCall
	rest    []byte
	readErr error

	writeLock sync.Mutex
	writeErr  error

	closeOnce sync.Once
	closed    chan struct{}
}

var _ net.Conn = (*tlsConn)(nil)

func newTlsConn(id uint64, address string) *tlsConn {
	return &tlsConn{id: id, address: address, readDeadline: newStreamDeadline(), writeDeadline: newStreamDeadline(), closed: make(chan struct{})}
}

func (self *tlsConn) failed(op string, err error) error {
	return &net.OpError{Op: op, Net: "ur", Addr: self.LocalAddr(), Err: err}
}

func (self *tlsConn) Read(p []byte) (int, error) {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	select {
	case <-self.closed:
		return 0, self.failed("read", net.ErrClosed)
	default:
	}
	passed := self.readDeadline.wait()
	select {
	case <-passed:
		return 0, self.failed("read", os.ErrDeadlineExceeded)
	default:
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(self.rest) == 0 {
		if self.readErr != nil {
			return 0, self.readErr
		}
		if self.reading == nil {
			call, err := startCall("tls.read", importedTlsRead, self.address, &streamRequest{Id: self.id, MaxByteCount: min(max(len(p), 4096), streamByteCount)}, nil)
			if err != nil {
				return 0, self.failed("read", err)
			}
			self.reading = call
		}
		select {
		case answered := <-self.reading.answered:
			call := self.reading
			self.reading = nil
			head := &struct {
				End bool `json:"end"`
			}{}
			content, err := call.read(answered, head)
			if err != nil {
				self.readErr = self.failed("read", err)
				return 0, self.readErr
			}
			if head.End {
				self.readErr = io.EOF
			}
			self.rest = content
			if len(content) == 0 {
				return 0, self.readErr
			}
		case <-passed:
			return 0, self.failed("read", os.ErrDeadlineExceeded)
		case <-self.closed:
			return 0, self.failed("read", net.ErrClosed)
		}
	}
	n := copy(p, self.rest)
	self.rest = self.rest[n:]
	return n, nil
}

func (self *tlsConn) Write(p []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	written := 0
	for written < len(p) {
		if self.writeErr != nil {
			return written, self.writeErr
		}
		passed := self.writeDeadline.wait()
		select {
		case <-self.closed:
			return written, self.failed("write", net.ErrClosed)
		case <-passed:
			return written, self.failed("write", os.ErrDeadlineExceeded)
		default:
		}
		part := p[written:min(len(p), written+streamByteCount)]
		call, err := startCall("tls.write", importedTlsWrite, self.address, &streamRequest{Id: self.id}, part)
		if err != nil {
			return written, self.failed("write", err)
		}
		select {
		case answered := <-call.answered:
			if _, err := call.read(answered, nil); err != nil {
				self.writeErr = self.failed("write", err)
				return written, self.writeErr
			}
			written += len(part)
		case <-passed:
			self.writeErr = self.failed("write", os.ErrDeadlineExceeded)
			return written, self.writeErr
		case <-self.closed:
			return written, self.failed("write", net.ErrClosed)
		}
	}
	return written, nil
}

func (self *tlsConn) Close() error {
	self.closeOnce.Do(func() {
		close(self.closed)
		startCall("tls.close", importedTlsClose, self.address, &streamRequest{Id: self.id}, nil)
	})
	return nil
}

func (self *tlsConn) LocalAddr() net.Addr { return streamAddr(self.address) }

// The visitor isn't named: the edge's own answer is the same.
func (self *tlsConn) RemoteAddr() net.Addr { return streamAddr("visitor") }

func (self *tlsConn) SetDeadline(t time.Time) error {
	self.readDeadline.set(t)
	self.writeDeadline.set(t)
	return nil
}

func (self *tlsConn) SetReadDeadline(t time.Time) error {
	self.readDeadline.set(t)
	return nil
}

func (self *tlsConn) SetWriteDeadline(t time.Time) error {
	self.writeDeadline.set(t)
	return nil
}
