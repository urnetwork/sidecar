package curl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Sends requests, each over a connection of its own.
type Sender interface {
	// Connects, and answers once the request is on its way. An error is a *Failure with curl's status and words.
	Send(ctx context.Context, request *Request) (*Reply, error)
}

// One request as it goes on the wire.
type Request struct {
	Method string
	// The whole address, without credentials and fragment.
	Url      string
	IsSecure bool
	// A name in ASCII, or an address without brackets.
	Host string
	Port uint16
	// What stands after the method: the path and the query, as they are written.
	Target string
	// 1.1, or 1.0.
	Version string
	// The lines after the first, without their ends.
	Headers []string
	// Nil for none. How many bytes it has, -1 where only its end tells, which goes in chunks.
	Body          io.Reader
	BodyByteCount int64
	// The site that was asked before sent the call here, and its host.
	IsRedirect   bool
	RedirectHost string
	// The oldest and newest TLS that the call takes, 0 for any.
	TlsVersion     uint16
	TlsMostVersion uint16
	// -k: the call takes any certificate. A Sender that checks them all the same says so and sends nothing.
	IsInsecure bool
}

// The first line and the headers, with the empty line that ends them.
func (self *Request) Head() []byte {
	head := []byte(self.Method + " " + self.Target + " HTTP/" + self.Version + "\r\n")
	for _, line := range self.Headers {
		head = append(append(head, line...), "\r\n"...)
	}
	return append(head, "\r\n"...)
}

// The most bytes of a body that go in one write with the head, as in curl. A site that answers before it has read a body
// that comes later, and closes, resets the connection.
const togetherByteCount = 64 * 1024

// Writes the head and the body.
func (self *Request) Write(writer io.Writer) error {
	if self.Body != nil && 0 <= self.BodyByteCount && self.BodyByteCount <= togetherByteCount {
		body, err := io.ReadAll(self.Body)
		if err != nil {
			return err
		}
		_, err = writer.Write(append(self.Head(), body...))
		return err
	}
	if _, err := writer.Write(self.Head()); err != nil {
		return err
	}
	return self.WriteBody(writer)
}

// Writes the body as it goes on the wire, in chunks where only its end tells its size.
func (self *Request) WriteBody(writer io.Writer) error {
	if self.Body == nil {
		return nil
	}
	if 0 <= self.BodyByteCount {
		_, err := io.Copy(writer, self.Body)
		return err
	}
	chunk := make([]byte, 16*1024)
	for {
		count, err := self.Body.Read(chunk)
		if 0 < count {
			framed := append(fmt.Appendf(nil, "%x\r\n", count), chunk[:count]...)
			if _, err := writer.Write(append(framed, "\r\n"...)); err != nil {
				return err
			}
		}
		if err == io.EOF {
			_, err := io.WriteString(writer, "0\r\n\r\n")
			return err
		}
		if err != nil {
			return err
		}
	}
}

// What came back.
type Reply struct {
	// The bytes from the status line on, those of answers before the last among them. Close ends the connection.
	Stream io.ReadCloser
	Remote netip.AddrPort
	Local  netip.AddrPort
	// When the name was looked up, the connection stood and its TLS did, zero for what wasn't.
	Resolved  time.Time
	Connected time.Time
	Secured   time.Time
	// What was wrong with a certificate that -k took, by OpenSSL's number, 0 for nothing.
	CertificateFault int
	// What -v tells of the way, a line each.
	Notes []string
}

// A Sender that dials.
type DialSender struct {
	// Looks a host's name up and answers where it leads, nil for the device's own resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Nil for the device's own network.
	Dial func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
	// Nil for the device's roots.
	Roots *x509.CertPool
	Clock Clock
	// The time that certificates are checked at, nil for now.
	Now func() time.Time
	// Whether -k is taken.
	TakesInsecure bool
}

// What a Sender that checks every certificate says to -k.
const InsecureText = "certificates are always checked here, and a good one needs no option. Leave -k out"

func (self *DialSender) Send(ctx context.Context, request *Request) (*Reply, error) {
	clock := self.Clock
	if clock == nil {
		clock = systemClock{}
	}
	start := clock.Now()
	if request.IsInsecure && !self.TakesInsecure {
		return nil, failed(StatusDenied, "%s", InsecureText)
	}
	addresses, err := self.resolve(ctx, request.Host)
	if err != nil {
		return nil, asFailure(err, StatusNoHost)
	}
	reply := &Reply{Resolved: clock.Now()}
	conn := net.Conn(nil)
	for _, address := range addresses {
		reply.Remote = netip.AddrPortFrom(address, request.Port)
		if conn, err = self.dial(ctx, reply.Remote); err == nil {
			break
		}
	}
	if err != nil {
		return nil, connectFailure(request, clock.Now().Sub(start), err)
	}
	reply.Connected = clock.Now()
	if local, err := netip.ParseAddrPort(conn.LocalAddr().String()); err == nil {
		reply.Local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	}
	if request.IsSecure {
		config := TlsConfig(request, self.Roots)
		config.Time = self.Now
		if request.IsInsecure {
			config.InsecureSkipVerify = true
			config.VerifyConnection = func(state tls.ConnectionState) error {
				self.noteFault(reply, state)
				return nil
			}
		}
		secured := tls.Client(conn, config)
		if err := secured.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, TlsFailure(request.Host, err)
		}
		conn = secured
		reply.Secured = clock.Now()
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	stream := &sentStream{conn: conn, stop: stop}
	go func() {
		if err := request.Write(conn); err != nil {
			stream.fail(err)
		}
	}()
	reply.Stream = stream
	return reply, nil
}

func isOwnIssuer(certificate *x509.Certificate) bool {
	return certificate.Subject.String() == certificate.Issuer.String()
}

// Checks a certificate that is taken either way, for -v and -w to say what is wrong with it.
func (self *DialSender) noteFault(reply *Reply, state tls.ConnectionState) {
	chain := state.PeerCertificates
	options := x509.VerifyOptions{Roots: self.Roots, Intermediates: x509.NewCertPool()}
	if self.Now != nil {
		options.CurrentTime = self.Now()
	}
	for _, one := range chain[1:] {
		options.Intermediates.AddCert(one)
	}
	_, err := chain[0].Verify(options)
	unknown, invalid := x509.UnknownAuthorityError{}, x509.CertificateInvalidError{}
	fault, text := 0, ""
	switch {
	case errors.As(err, &unknown) && len(chain) == 1 && isOwnIssuer(chain[0]):
		fault, text = 18, "self-signed certificate"
	case errors.As(err, &unknown) && isOwnIssuer(chain[len(chain)-1]):
		fault, text = 19, "self-signed certificate in certificate chain"
	case errors.As(err, &unknown):
		fault, text = 20, "unable to get local issuer certificate"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired && strings.Contains(invalid.Detail, "is before"):
		fault, text = 9, "certificate is not yet valid"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		fault, text = 10, "certificate has expired"
	case err != nil:
		// OpenSSL's for anything that it has no better one for
		fault, text = 1, "unspecified certificate verification error"
	default:
		return
	}
	reply.CertificateFault = fault
	reply.Notes = append(reply.Notes, fmt.Sprintf("SSL certificate verify result: %s (%d), continuing anyway.", text, fault))
}

func (self *DialSender) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address}, nil
	}
	resolve := self.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addresses, err := resolve(ctx, host)
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		return nil, failure
	}
	if err != nil || len(addresses) == 0 {
		return nil, failed(StatusNoHost, "Could not resolve host: %s", host)
	}
	return addresses, nil
}

func (self *DialSender) dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	if self.Dial != nil {
		return self.Dial(ctx, address)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", address.String())
}

// Why no connection came about, in curl's words.
func connectFailure(request *Request, took time.Duration, err error) *Failure {
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		return failure
	}
	failure := failed(StatusNoConnection, "Failed to connect to %s port %d after %d ms: Could not connect to server", request.Host, request.Port, took.Milliseconds())
	failure.IsRefused = errors.Is(err, syscall.ECONNREFUSED)
	return failure
}

// The TLS of a request: certificates are checked, and HTTP/1.1 is all that is spoken.
func TlsConfig(request *Request, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		ServerName: request.Host,
		RootCAs:    roots,
		NextProtos: []string{"http/1.1"},
		MinVersion: max(request.TlsVersion, tls.VersionTLS12),
		MaxVersion: request.TlsMostVersion,
	}
}

// Why TLS didn't stand, in curl's words.
func TlsFailure(host string, err error) *Failure {
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		return failure
	}
	unknown, name, invalid := x509.UnknownAuthorityError{}, x509.HostnameError{}, x509.CertificateInvalidError{}
	switch {
	case errors.As(err, &name):
		return failed(StatusCertificate, "SSL: no alternative certificate subject name matches target hostname '%s'", host)
	case errors.As(err, &unknown):
		if unknown.Cert != nil && isOwnIssuer(unknown.Cert) {
			return failed(StatusCertificate, "SSL certificate problem: self-signed certificate")
		}
		return failed(StatusCertificate, "SSL certificate problem: unable to get local issuer certificate")
	case errors.As(err, &invalid):
		if invalid.Reason == x509.Expired {
			text := "certificate has expired"
			if strings.Contains(invalid.Detail, "is before") {
				text = "certificate is not yet valid"
			}
			return failed(StatusCertificate, "SSL certificate problem: %s", text)
		}
		return failed(StatusCertificate, "SSL certificate problem: %s", strings.TrimPrefix(invalid.Error(), "x509: "))
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return failed(StatusTls, "TLS connect error: unexpected eof while reading")
	}
	return failed(StatusTls, "TLS connect error: %s", strings.TrimPrefix(err.Error(), "tls: "))
}

// A connection as its answers are read, while the request may still be written.
type sentStream struct {
	conn net.Conn
	stop func() bool

	stateLock sync.Mutex
	err       error
}

func (self *sentStream) fail(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		// what was to be sent couldn't be read, so no answer will come
		self.conn.Close()
	}
}

func (self *sentStream) Read(buffer []byte) (int, error) {
	count, err := self.conn.Read(buffer)
	if err == nil || err == io.EOF {
		return count, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if failure := (*Failure)(nil); errors.As(self.err, &failure) {
		return count, failure
	}
	return count, err
}

func (self *sentStream) Close() error {
	self.stop()
	return self.conn.Close()
}
