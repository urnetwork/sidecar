//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.7's evidence tunnel, the device's side (R-ATTEST-1, D-ATTEST-6, IC-13; ATTEST-M14-03). The broker's
// GET compute/v1/tunnel?host=<host:port> relays one byte stream, a WebSocket of binary messages, to one host on its
// allowlist, and the device runs its own session to that host inside it, so the broker sees the host, the sizes and the
// times and neither reads nor changes what passes:
//
//	DialTls  a provider's evidence host on 443 (api.chutes.ai first, NRAS's host with ATTEST-M15-01): the device's own
//	         TLS inside the tunnel, the host's WebPKI certificate checked against this device's roots, so a broker that
//	         terminated the tunnel would fail the handshake
//	DialRaw  an enclave VM's setup address, under setup over SSH, which the broker relays only for a sidecar of the
//	         enclave's network while its incarnation is creating or attesting (§11.7, D-ENC-18): the stream alone, on
//	         which ENC's EnclaveSetupSsh runs its own SSH and checks the server-bound report
//
// A tunnel opens over the Sidecar's compute service client (ComputeServiceClient, INFER-M12-01): its broker url, its
// service token for the compute audience and the ClientKey's DPoP proof of the upgrade, its transport; a 401 drops the
// token and asks once more under a new one, and a 503 or a connection that failed before any answer is asked again as
// the client's own calls are. Any other refusal comes back as the broker's *ComputeServiceError, the code naming it:
// tunnel_refused for a host the allowlist does not hold for this sidecar, rate_limited past §5.7's 20 a minute.
//
// One tunnel carries one connection: the broker dials the far end once, and the tunnel ends when either end closes.
// A message carries at most TunnelMessageMaxByteCount bytes either way, the tunnel's one wire limit, which the broker
// reads at the same default. Nothing here logs a byte or a byte count.
//
// AttestTunnel is safe for concurrent use; each connection it gives is one reader's and one writer's at a time, as a
// net.Conn is.

package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// The tunnel's route and its one parameter, as the broker's engine names them (computeservice's ComputeRouteTunnel):
// identifiers of the compute service's wire.
const (
	attestTunnelPath          = "/v1/tunnel"
	AttestTunnelHostParameter = "host"
)

var (
	// A target the device does not ask a tunnel for: not host:port, a port outside 1-65535, or a host that is neither a
	// lowercase DNS name nor an address with no zone.
	ErrAttestTunnelTarget = errors.New("evidence tunnel target refused")
	// What the tunnel does not carry: a text message from the far end, a message past TunnelMessageMaxByteCount, or a
	// tunnel whose settings bound no message.
	ErrAttestTunnelMessage = errors.New("evidence tunnel message refused")
)

// One end a tunnel reaches: a host, a lowercase DNS name or an address, and a port. The broker parses the host
// parameter with ParseAttestTunnelTarget too, so both ends name a target by the same canonical string.
type AttestTunnelTarget struct {
	// A lowercase DNS name with no trailing dot, or an address's canonical text.
	Host string
	Port uint16
	// Whether Host is an address.
	Address netip.Addr
}

// The canonical host:port, an IPv6 address in brackets.
func (self *AttestTunnelTarget) String() string {
	return net.JoinHostPort(self.Host, strconv.Itoa(int(self.Port)))
}

// Whether Host is an address literal rather than a name.
func (self *AttestTunnelTarget) IsAddress() bool {
	return self.Address.IsValid()
}

// target, host:port, as the tunnel names it: a name is lowercased and must be DNS labels of letters, digits and inner
// hyphens, at most 253 bytes with no label over 63; an address must carry no zone; the port is 1-65535 in decimal with
// no sign or leading zero. ErrAttestTunnelTarget otherwise.
func ParseAttestTunnelTarget(target string) (*AttestTunnelTarget, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("%w: not host:port", ErrAttestTunnelTarget)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || portText != strconv.FormatUint(port, 10) {
		return nil, fmt.Errorf("%w: a port outside 1-65535", ErrAttestTunnelTarget)
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if address.Zone() != "" {
			return nil, fmt.Errorf("%w: a scoped address", ErrAttestTunnelTarget)
		}
		address = address.Unmap()
		return &AttestTunnelTarget{Host: address.String(), Port: uint16(port), Address: address}, nil
	}
	host = strings.ToLower(host)
	if !attestTunnelHostName(host) {
		return nil, fmt.Errorf("%w: a host that is no DNS name", ErrAttestTunnelTarget)
	}
	return &AttestTunnelTarget{Host: host, Port: uint16(port)}, nil
}

// Whether host is a lowercase DNS name: labels of a-z, 0-9 and inner hyphens, 1-63 bytes each, 253 in all, no trailing
// dot, and at least two labels, since no evidence host or setup address is a bare label.
func attestTunnelHostName(host string) bool {
	if host == "" || 253 < len(host) {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || 63 < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i += 1 {
			c := label[i]
			if !(('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// What a host that holds its own credentials gives NewAttestTunnel: the compute audience's service token and the
// ClientKey's DPoP proof of one request (DESIGN §7.8). A Sidecar's tunnel uses its own (Sidecar.AttestTunnel).
// Implementations are safe for concurrent use.
type AttestTunnelCredentials interface {
	// A service token for the compute audience, kept where one is.
	Token(ctx context.Context) (string, error)
	// Drops the kept token, which the broker answered 401 to.
	Forget()
	// The proof of one request to url with method, bound to accessToken.
	Proof(method string, url string, accessToken string) (string, error)
}

// The compute service client's credentials over an AttestTunnelCredentials.
type attestTunnelCredentials struct {
	credentials AttestTunnelCredentials
}

// See computeServiceCredentials.
func (self *attestTunnelCredentials) token(ctx context.Context) (string, error) {
	return self.credentials.Token(ctx)
}

// See computeServiceCredentials.
func (self *attestTunnelCredentials) forget() {
	self.credentials.Forget()
}

// See computeServiceCredentials.
func (self *attestTunnelCredentials) proof(method string, url string, accessToken string) (string, error) {
	return self.credentials.Proof(method, url, accessToken)
}

// What NewAttestTunnel builds on.
type AttestTunnelArgs struct {
	// The broker's base url, https://<host>[:port] with no path, InferSettings.ComputeServiceUrl's form. Empty refuses
	// every dial ErrComputeServiceUnconfigured.
	BrokerUrl string
	// Required: the token and proof of each upgrade.
	Credentials AttestTunnelCredentials
	// How the broker is reached: a *http.Transport's dialer and TLS config are the WebSocket's. nil: the standard ones.
	BrokerHttpClient *http.Client
	// The compute service client's retries and refusal words. nil: DefaultInferSettings.
	InferSettings *InferSettings
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
	// The roots an evidence host's certificate must chain to under DialTls. nil: the system's.
	RootCAs *x509.CertPool
	// nil reads real time.
	Clock Clock
	// nil logs nothing.
	Log Logger
}

// Opens evidence tunnels. See the file header.
type AttestTunnel struct {
	client   *ComputeServiceClient
	settings *AttestSettings
	rootCAs  *x509.CertPool
	log      Logger
}

// A tunnel over args, for a host that holds its own credentials; a Sidecar's is Sidecar.AttestTunnel.
func NewAttestTunnel(args *AttestTunnelArgs) (*AttestTunnel, error) {
	if args == nil || args.Credentials == nil {
		return nil, errors.New("evidence tunnel: credentials")
	}
	inferSettings := args.InferSettings
	if inferSettings == nil {
		inferSettings = DefaultInferSettings()
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	client, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     args.BrokerUrl,
		Credentials: &attestTunnelCredentials{credentials: args.Credentials},
		Settings:    inferSettings,
		HttpClient:  args.BrokerHttpClient,
		Clock:       args.Clock,
		Log:         args.Log,
	})
	if err != nil {
		return nil, err
	}
	return &AttestTunnel{client: client, settings: settings, rootCAs: args.RootCAs, log: loggerOrDefault(args.Log)}, nil
}

// This Sidecar's evidence tunnel, over its compute service client, or an error wrapping ErrComputeComponentUnavailable
// that says why there is none.
func (self *Sidecar) AttestTunnel() (*AttestTunnel, error) {
	client, err := self.ComputeServiceClient()
	if err != nil {
		return nil, err
	}
	settings := self.settings.Attest
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	return &AttestTunnel{client: client, settings: settings, log: self.log}, nil
}

// A tunnel to address, an evidence host's host:port, with the device's own TLS inside it, handshaken: the host's
// certificate checked against this device's roots for the host's name, TLS 1.2 or later, offering HTTP/1.1 alone, as
// the evidence reads are (§5.3). The caller closes the connection, which ends the tunnel.
func (self *AttestTunnel) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	target, err := ParseAttestTunnelTarget(address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	raw, err := self.client.dialTunnel(ctx, target, self.settings)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: target.Host,
		RootCAs:    self.rootCAs,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("evidence tunnel: the host's TLS did not verify: %w", err)
	}
	return tlsConn, nil
}

// A tunnel to address, an enclave's setup address as host:port, the byte stream alone: ENC runs its own SSH on it and
// checks the server-bound report (§11.7). The caller closes it, which ends the tunnel.
func (self *AttestTunnel) DialRaw(ctx context.Context, address string) (net.Conn, error) {
	target, err := ParseAttestTunnelTarget(address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return self.client.dialTunnel(ctx, target, self.settings)
}

// ctx bounded by TunnelOpenTimeout, where it is positive.
func (self *AttestTunnel) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	if self.settings.TunnelOpenTimeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, self.settings.TunnelOpenTimeout)
}

// One tunnel to target through the broker: the WebSocket upgrade under the compute audience's token and the ClientKey's
// proof, its refusals, renewals and retries as call's, then the stream. ctx bounds the upgrade alone.
func (self *ComputeServiceClient) dialTunnel(ctx context.Context, target *AttestTunnelTarget, settings *AttestSettings) (net.Conn, error) {
	route := http.MethodGet + " " + attestTunnelPath
	if self.base == nil {
		return nil, ErrComputeServiceUnconfigured
	}
	if settings.TunnelMessageMaxByteCount <= 0 {
		return nil, fmt.Errorf("%w: the settings bound no message", ErrAttestTunnelMessage)
	}
	// the proof names the request's url without its query, as RFC 9449's htu does
	proofUrl := *self.base
	proofUrl.Path = attestTunnelPath
	socketUrl := proofUrl
	socketUrl.Scheme = "wss"
	socketUrl.RawQuery = url.Values{AttestTunnelHostParameter: []string{target.String()}}.Encode()
	dialer := self.tunnelDialer()
	renewed := false
	for attempt := 0; ; attempt += 1 {
		accessToken, err := self.credentials.token(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errComputeServiceCredentials, err)
		}
		proof, err := self.credentials.proof(http.MethodGet, proofUrl.String(), accessToken)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errComputeServiceCredentials, err)
		}
		header := http.Header{}
		header.Set("Authorization", "Bearer "+accessToken)
		header.Set(computeServiceDpopHeader, proof)
		socket, response, err := dialer.DialContext(ctx, socketUrl.String(), header)
		if err == nil {
			socket.SetReadLimit(int64(settings.TunnelMessageMaxByteCount))
			return newAttestTunnelConn(socket, settings.TunnelMessageMaxByteCount), nil
		}
		if response == nil {
			// no answer came: a connection that failed before any, asked again as call asks
			if attempt < self.settings.ComputeServiceRetryCount && ctx.Err() == nil {
				if err := self.wait(ctx, 0); err != nil {
					return nil, err
				}
				continue
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// the error names the broker's url, which holds no id beyond the route's
			return nil, fmt.Errorf("compute %s: %w", route, err)
		}
		// the dialer kept at most the first KiB of a refusal's body, past any refusal's JSON
		body, _ := io.ReadAll(response.Body)
		refusal := self.refusal(route, response.StatusCode, response.Header, body)
		switch {
		case response.StatusCode == http.StatusUnauthorized && !renewed:
			self.credentials.forget()
			renewed = true
			continue
		case response.StatusCode == http.StatusServiceUnavailable && attempt < self.settings.ComputeServiceRetryCount:
			if err := self.wait(ctx, refusal.RetryAfter); err != nil {
				return nil, err
			}
			continue
		}
		return nil, refusal
	}
}

// The WebSocket dialer over the client's transport: its dialer and TLS config where it is an *http.Transport, HTTP/1.1
// alone so ALPN never picks a protocol the upgrade cannot ride, and never a proxy.
func (self *ComputeServiceClient) tunnelDialer() *websocket.Dialer {
	dialer := &websocket.Dialer{Proxy: nil}
	var tlsConfig *tls.Config
	if transport, ok := self.client.Transport.(*http.Transport); ok {
		dialer.NetDialContext = transport.DialContext
		if transport.TLSClientConfig != nil {
			tlsConfig = transport.TLSClientConfig.Clone()
		}
	}
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	tlsConfig.MinVersion = max(tlsConfig.MinVersion, tls.VersionTLS12)
	tlsConfig.NextProtos = []string{"http/1.1"}
	dialer.TLSClientConfig = tlsConfig
	return dialer
}

// A tunnel's stream as a net.Conn: each Write sends its bytes as binary messages of at most messageMaxByteCount, each
// Read reads on from the current message. A text message from the far end is refused and ends the tunnel, and the
// broker's normal close reads as io.EOF. Close ends the tunnel at once.
type attestTunnelConn struct {
	socket              *websocket.Conn
	messageMaxByteCount int

	readLock sync.Mutex
	// the message being read, nil between messages
	reader io.Reader

	writeLock sync.Mutex

	closeOnce sync.Once
	closeErr  error
}

// The stream over socket.
func newAttestTunnelConn(socket *websocket.Conn, messageMaxByteCount int) *attestTunnelConn {
	return &attestTunnelConn{socket: socket, messageMaxByteCount: messageMaxByteCount}
}

// See net.Conn.
func (self *attestTunnelConn) Read(data []byte) (int, error) {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	if len(data) == 0 {
		return 0, nil
	}
	for {
		if self.reader == nil {
			messageType, reader, err := self.socket.NextReader()
			if err != nil {
				return 0, attestTunnelReadError(err)
			}
			if messageType != websocket.BinaryMessage {
				self.Close()
				return 0, fmt.Errorf("%w: a text message", ErrAttestTunnelMessage)
			}
			self.reader = reader
		}
		n, err := self.reader.Read(data)
		if errors.Is(err, io.EOF) {
			self.reader = nil
			if 0 < n {
				return n, nil
			}
			continue
		}
		if err != nil {
			return n, attestTunnelReadError(err)
		}
		return n, nil
	}
}

// The broker's or the far end's normal close as io.EOF, so the session inside reads its end; anything else as it is.
func attestTunnelReadError(err error) error {
	if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
		return io.EOF
	}
	if errors.Is(err, websocket.ErrReadLimit) {
		return fmt.Errorf("%w: past the message bound", ErrAttestTunnelMessage)
	}
	return err
}

// See net.Conn: data in messages of at most the message bound, in order.
func (self *attestTunnelConn) Write(data []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	written := 0
	for written < len(data) {
		end := min(len(data), written+self.messageMaxByteCount)
		if err := self.socket.WriteMessage(websocket.BinaryMessage, data[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

// Ends the tunnel: the connection to the broker closes, which ends the far end's. Safe more than once.
func (self *attestTunnelConn) Close() error {
	self.closeOnce.Do(func() {
		self.closeErr = self.socket.Close()
	})
	return self.closeErr
}

// The device's end of its connection to the broker.
func (self *attestTunnelConn) LocalAddr() net.Addr {
	return self.socket.LocalAddr()
}

// The broker's address, never the far end's, which only the broker dials.
func (self *attestTunnelConn) RemoteAddr() net.Addr {
	return self.socket.RemoteAddr()
}

// See net.Conn.
func (self *attestTunnelConn) SetDeadline(deadline time.Time) error {
	if err := self.socket.SetReadDeadline(deadline); err != nil {
		return err
	}
	return self.socket.SetWriteDeadline(deadline)
}

// See net.Conn.
func (self *attestTunnelConn) SetReadDeadline(deadline time.Time) error {
	return self.socket.SetReadDeadline(deadline)
}

// See net.Conn.
func (self *attestTunnelConn) SetWriteDeadline(deadline time.Time) error {
	return self.socket.SetWriteDeadline(deadline)
}
