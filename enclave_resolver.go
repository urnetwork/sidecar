//go:build !ios_extension && !sidecar_http

// The enclave's daemon's resolver, which its agents' container resolves through (DESIGN-COMPUTE §11.10's container's
// boundary, §11.8's Default egress and An import's setup rows; D-ENC-3, IC-8; ENC-1, IMP-10, IMP-11): the DNS port at
// the container's gateway, the one input the enclave's own namespaces take from the container's veth.
//
//	private   a name under the network's private zones, or the block's reverse zone, goes as it came to the overlay's
//	          resolver, which answers it by policy (DESIGN §12.9), in every mode
//	public    a public name's A records come from the mode in force alone, through the session a web fetch of the
//	          enclave would leave by (fetch_enclave.go): the exit's own path under auto and exits, the provider's
//	          network under direct, and nowhere under none, where every public name is refused. The enclave's provider's
//	          resolver is never asked. An answer with an address the egress's checks refuse is refused whole (§22.4)
//	types     A only: AAAA answers no address, since the container's veth carries no IPv6, and any other type of a
//	          public name is answered as not implemented, never as absent
//	window    one session is kept for the lookups of one mode and exit, SessionIdleTimeout past the last, so a burst of
//	          lookups opens one window; the next question after the mode moved, or a session that failed, ends it, and a
//	          lookup answers only where the mode it began under still stands
//
// An import's setup resolves its approved hosts here too (PublicAddresses, ProgramImportResolver). Nothing logs a name.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The resolver's settings (QD-702).
type EnclaveResolverSettings struct {
	// How long one question may take, the opening of its session among it: 20 s, a window's own bound.
	LookupTimeout time.Duration
	// How long a session with no question is kept: 2 min.
	SessionIdleTimeout time.Duration
	// The time to live an answer carries: 30 s, short since a mode or an exit may move under it.
	AnswerTtl time.Duration
	// Questions answered at once: 64; one past it is dropped, which its asker sends again.
	QuestionMaxCount int
	// The largest question taken: 4096 bytes; and the largest answer over UDP to an asker that says it takes more than
	// 512: 1232, what crosses every path unfragmented. A larger answer says to ask again over TCP.
	QuestionMaxByteCount  int
	UdpAnswerMaxByteCount int
	// TCP connections at once: 16, and how long one may wait between questions, or leave an answer unread: 10 s.
	ConnectionMaxCount int
	ConnectionTimeout  time.Duration
}

// The design's values.
func DefaultEnclaveResolverSettings() *EnclaveResolverSettings {
	return &EnclaveResolverSettings{
		LookupTimeout:         20 * time.Second,
		SessionIdleTimeout:    2 * time.Minute,
		AnswerTtl:             30 * time.Second,
		QuestionMaxCount:      64,
		QuestionMaxByteCount:  4096,
		UdpAnswerMaxByteCount: 1232,
		ConnectionMaxCount:    16,
		ConnectionTimeout:     10 * time.Second,
	}
}

// The answer a UDP asker takes where it says nothing of its size (RFC 1035 4.2.1): a fact of the protocol.
const enclaveResolverPlainUdpByteCount = 512

// The largest message TCP's two-byte length names: a fact of the protocol.
const enclaveResolverTcpByteCount = 1<<16 - 1

// Where the overlay's resolver answers and the zones it answers for, the block's reverse zone among them.
type EnclaveResolverPrivate struct {
	Resolver netip.AddrPort
	Zones    []string
}

// What newEnclaveResolver takes.
type enclaveResolverArgs struct {
	// Nil is DefaultEnclaveResolverSettings.
	Settings *EnclaveResolverSettings
	// The mode in force as web fetch reads it, an error where none leaves.
	Route func() (*WebFetchEnclaveRoute, error)
	// Opens a session under the mode in force.
	Open FetchSessionOpener
	// The overlay's resolver, nil while the tun has none.
	Private func() *EnclaveResolverPrivate
	// Reaches the overlay's resolver over the tun; nil is the daemon's own network.
	Dial func(ctx context.Context, network string, address string) (net.Conn, error)
	// Nil is real time.
	Clock Clock
	// Nil is no logging.
	Log Logger
}

// See the file header.
type EnclaveResolver struct {
	args     *enclaveResolverArgs
	settings *EnclaveResolverSettings
	clock    Clock
	log      Logger
	ctx      context.Context
	cancel   context.CancelFunc
	// a place per question being answered
	questions chan struct{}

	stateLock sync.Mutex
	window    *enclaveResolverWindow
	// sessions still opening or closing, which Close joins
	windows sync.WaitGroup
	closed  bool
}

var _ ProgramImportResolver = (*EnclaveResolver)(nil)

// The session one mode's lookups share.
type enclaveResolverWindow struct {
	route  WebFetchEnclaveRoute
	cancel context.CancelFunc
	// closed once session or err is set
	opened  chan struct{}
	session FetchSession
	err     error
	// stops the idle timer, nil before the first lookup ends; under the resolver's lock
	stopIdle func() bool
}

// This enclave's resolver, answering private names through private's resolver. Refused as ErrEnclaveEgressNotApplied on
// a Sidecar whose host installed no enclave's egress, since its lookups would leave by the policy's route.
func (self *Sidecar) NewEnclaveResolver(private func() *EnclaveResolverPrivate) (*EnclaveResolver, error) {
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return nil, err
	}
	if component.installedEgress() == nil {
		return nil, ErrEnclaveEgressNotApplied
	}
	var settings *EnclaveResolverSettings
	if self.settings.Enclave != nil {
		settings = self.settings.Enclave.Resolver
	}
	return newEnclaveResolver(self.ctx, &enclaveResolverArgs{
		Settings: settings, Private: private, Clock: self.clock, Log: self.log,
		Route: func() (*WebFetchEnclaveRoute, error) {
			route, err := component.enclaveRoute()
			if err == nil && route == nil {
				err = ErrEnclaveEgressNotApplied
			}
			return route, err
		},
		Open: func(ctx context.Context) (FetchSession, error) {
			if component.installedEgress() == nil {
				return nil, ErrEnclaveEgressNotApplied
			}
			return component.open(ctx, nil)
		},
	}), nil
}

// A resolver over args, living until ctx ends or Close.
func newEnclaveResolver(ctx context.Context, args *enclaveResolverArgs) *EnclaveResolver {
	self := &EnclaveResolver{args: args, settings: args.Settings, clock: args.Clock, log: loggerOrDefault(args.Log)}
	if self.settings == nil {
		self.settings = DefaultEnclaveResolverSettings()
	}
	if self.clock == nil {
		self.clock = RealClock{}
	}
	self.ctx, self.cancel = context.WithCancel(ctx)
	self.questions = make(chan struct{}, self.settings.QuestionMaxCount)
	return self
}

// Ends every lookup and the session, joined.
func (self *EnclaveResolver) Close() {
	self.cancel()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		self.retireWithLock(self.window)
	}()
	self.windows.Wait()
}

// host's public IPv4 addresses, each one checked, by the mode in force (the file header's public row): what an import's
// setup may dial. A refusal under none, and wherever the mode moved while the lookup ran.
func (self *EnclaveResolver) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.LookupTimeout)
	defer cancel()
	route, err := self.args.Route()
	if err != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.retireWithLock(self.window)
		}()
		return nil, err
	}
	window, err := self.windowFor(ctx, *route)
	if err != nil {
		return nil, err
	}
	addrs, err := window.session.Resolve(ctx, host)
	self.used(window, err)
	if err != nil {
		return nil, err
	}
	if now, err := self.args.Route(); err != nil || *now != *route {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "the enclave's egress moved as it resolved")
	}
	addrs = slices.DeleteFunc(slices.Clone(addrs), func(addr netip.Addr) bool { return !addr.Unmap().Is4() })
	if len(addrs) == 0 {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "the name has no IPv4 address")
	}
	return addrs, nil
}

// The session route's lookups share, opened by the first of them.
func (self *EnclaveResolver) windowFor(ctx context.Context, route WebFetchEnclaveRoute) (*enclaveResolverWindow, error) {
	window, err := func() (*enclaveResolverWindow, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the enclave's resolver has closed")
		}
		if self.window != nil && self.window.route != route {
			self.retireWithLock(self.window)
		}
		if self.window == nil {
			windowCtx, cancel := context.WithCancel(self.ctx)
			self.window = &enclaveResolverWindow{route: route, cancel: cancel, opened: make(chan struct{})}
			self.windows.Add(1)
			go self.open(windowCtx, self.window)
		}
		if self.window.stopIdle != nil {
			self.window.stopIdle()
			self.window.stopIdle = nil
		}
		return self.window, nil
	}()
	if err != nil {
		return nil, err
	}
	select {
	case <-window.opened:
	case <-ctx.Done():
		// the session is held for the next lookup, its idle wait running again
		self.used(window, nil)
		return nil, sidecarEgressRefusal(SidecarEgressCodeTimeout, ctx.Err(), "no session opened in time")
	}
	if window.err != nil {
		return nil, window.err
	}
	return window, nil
}

// Opens window's session and holds it until the window is retired, then closes it.
func (self *EnclaveResolver) open(ctx context.Context, window *enclaveResolverWindow) {
	defer self.windows.Done()
	defer window.cancel()
	openCtx, cancel := context.WithTimeout(ctx, self.settings.LookupTimeout)
	window.session, window.err = self.args.Open(openCtx)
	cancel()
	if window.err != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.retireWithLock(window)
		}()
		close(window.opened)
		return
	}
	close(window.opened)
	<-ctx.Done()
	window.session.Close()
}

// Notes a lookup of window's that ended with err: one its session failed retires it, so the next leaves by another; any
// other starts its idle wait again.
func (self *EnclaveResolver) used(window *enclaveResolverWindow, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch SidecarEgressCodeOf(err) {
	case "", SidecarEgressCodeNoSuchHost, SidecarEgressCodeNameRefused, SidecarEgressCodeAddressRefused:
	default:
		self.retireWithLock(window)
		return
	}
	if self.window != window {
		return
	}
	if window.stopIdle != nil {
		window.stopIdle()
	}
	window.stopIdle = self.clock.AfterFunc(self.settings.SessionIdleTimeout, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.retireWithLock(window)
	})
}

// Ends window, which its goroutine closes, where it is still the one held. Under stateLock.
func (self *EnclaveResolver) retireWithLock(window *enclaveResolverWindow) {
	if window == nil || self.window != window {
		return
	}
	self.window = nil
	if window.stopIdle != nil {
		window.stopIdle()
		window.stopIdle = nil
	}
	window.cancel()
}

// The answer to one question as it came off the wire, over UDP or TCP; nil for one that is no question, which is
// dropped.
func (self *EnclaveResolver) Answer(ctx context.Context, message []byte, udp bool) []byte {
	parser := dnsmessage.Parser{}
	header, err := parser.Start(message)
	if err != nil || header.Response {
		return nil
	}
	reply := &enclaveResolverReply{header: dnsmessage.Header{ID: header.ID, Response: true, OpCode: header.OpCode,
		RecursionDesired: header.RecursionDesired, RecursionAvailable: true}, limit: enclaveResolverTcpByteCount}
	if udp {
		reply.limit = enclaveResolverPlainUdpByteCount
	}
	if header.OpCode != 0 {
		return reply.pack(dnsmessage.RCodeNotImplemented, nil, 0)
	}
	question, err := parser.Question()
	if err != nil {
		return reply.pack(dnsmessage.RCodeFormatError, nil, 0)
	}
	if _, err := parser.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return reply.pack(dnsmessage.RCodeFormatError, nil, 0)
	}
	reply.question = &question
	if err := reply.readSize(&parser, udp, self.settings); err != nil {
		return reply.pack(dnsmessage.RCodeFormatError, nil, 0)
	}
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	var private *EnclaveResolverPrivate
	if self.args.Private != nil {
		private = self.args.Private()
	}
	if private != nil && private.Resolver.IsValid() && EgressPrivateName(name, private.Zones) {
		answer, err := self.forward(ctx, private.Resolver, message, udp)
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[enclave]the overlay's resolver did not answer the container: %v", err)
			}
			return reply.pack(dnsmessage.RCodeServerFailure, nil, 0)
		}
		return answer
	}
	if question.Class != dnsmessage.ClassINET {
		return reply.pack(dnsmessage.RCodeNotImplemented, nil, 0)
	}
	switch question.Type {
	case dnsmessage.TypeA:
	case dnsmessage.TypeAAAA:
		// refused where the mode reaches nothing, as the name's A is; else no address, the veth carrying no IPv6
		if _, err := self.args.Route(); err != nil {
			return reply.pack(dnsmessage.RCodeRefused, nil, 0)
		}
		return reply.pack(dnsmessage.RCodeSuccess, nil, 0)
	default:
		return reply.pack(dnsmessage.RCodeNotImplemented, nil, 0)
	}
	if _, err := self.args.Route(); err != nil {
		return reply.pack(dnsmessage.RCodeRefused, nil, 0)
	}
	addrs, err := self.PublicAddresses(ctx, name)
	switch SidecarEgressCodeOf(err) {
	case "":
		if err != nil {
			return reply.pack(dnsmessage.RCodeServerFailure, nil, 0)
		}
		return reply.pack(dnsmessage.RCodeSuccess, addrs, self.settings.AnswerTtl)
	case SidecarEgressCodeNoSuchHost:
		// the name has no address, which says nothing of its other records
		return reply.pack(dnsmessage.RCodeSuccess, nil, 0)
	case SidecarEgressCodeNameRefused, SidecarEgressCodeAddressRefused:
		return reply.pack(dnsmessage.RCodeRefused, nil, 0)
	}
	return reply.pack(dnsmessage.RCodeServerFailure, nil, 0)
}

// The overlay's resolver's own answer to message, as it came, over the transport it came by.
func (self *EnclaveResolver) forward(ctx context.Context, resolver netip.AddrPort, message []byte, udp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.LookupTimeout)
	defer cancel()
	network := "tcp"
	if udp {
		network = "udp"
	}
	dial := self.args.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	connection, err := dial(ctx, network, resolver.String())
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	defer stop()
	if !udp {
		if err := writeEnclaveResolverTcp(connection, message); err != nil {
			return nil, err
		}
		answer, err := readEnclaveResolverTcp(connection, enclaveResolverTcpByteCount)
		if err != nil || !enclaveResolverAnswers(message, answer) {
			return nil, errors.Join(err, errors.New("no answer to the question"))
		}
		return answer, nil
	}
	if _, err := connection.Write(message); err != nil {
		return nil, err
	}
	buffer := make([]byte, enclaveResolverTcpByteCount)
	for {
		count, err := connection.Read(buffer)
		if err != nil {
			return nil, err
		}
		if enclaveResolverAnswers(message, buffer[:count]) {
			return slices.Clone(buffer[:count]), nil
		}
	}
}

// Whether answer is a response of message's id.
func enclaveResolverAnswers(message []byte, answer []byte) bool {
	return 12 <= len(answer) && 12 <= len(message) && answer[0] == message[0] && answer[1] == message[1] && answer[2]&0x80 != 0
}

// What one answer is packed from.
type enclaveResolverReply struct {
	header   dnsmessage.Header
	question *dnsmessage.Question
	// the largest answer its asker takes, and the size to say back where the question carried EDNS, zero for none
	limit    int
	ednsSize int
}

// Reads the asker's size from the question's EDNS record, where it carries one.
func (self *enclaveResolverReply) readSize(parser *dnsmessage.Parser, udp bool, settings *EnclaveResolverSettings) error {
	if err := errors.Join(parser.SkipAllAnswers(), parser.SkipAllAuthorities()); err != nil {
		return err
	}
	for {
		resource, err := parser.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return nil
		}
		if err != nil {
			return err
		}
		if resource.Type == dnsmessage.TypeOPT {
			self.ednsSize = settings.UdpAnswerMaxByteCount
			if udp {
				self.limit = max(enclaveResolverPlainUdpByteCount, min(int(resource.Class), settings.UdpAnswerMaxByteCount))
			}
		}
		if err := parser.SkipAdditional(); err != nil {
			return err
		}
	}
}

// The answer's bytes: code with addrs, or, where they do not fit, none of them and the bit that says to ask over TCP.
// Nil where it does not pack, which drops the question.
func (self *enclaveResolverReply) pack(code dnsmessage.RCode, addrs []netip.Addr, ttl time.Duration) []byte {
	header := self.header
	header.RCode = code
	build := func(header dnsmessage.Header, addrs []netip.Addr) ([]byte, error) {
		builder := dnsmessage.NewBuilder(nil, header)
		builder.EnableCompression()
		if self.question != nil {
			if err := errors.Join(builder.StartQuestions(), builder.Question(*self.question)); err != nil {
				return nil, err
			}
		}
		if err := builder.StartAnswers(); err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			resource := dnsmessage.ResourceHeader{Name: self.question.Name, Class: dnsmessage.ClassINET, TTL: uint32(ttl / time.Second)}
			if err := builder.AResource(resource, dnsmessage.AResource{A: addr.Unmap().As4()}); err != nil {
				return nil, err
			}
		}
		if self.ednsSize != 0 {
			edns := dnsmessage.ResourceHeader{}
			if err := errors.Join(builder.StartAdditionals(), edns.SetEDNS0(self.ednsSize, dnsmessage.RCodeSuccess, false),
				builder.OPTResource(edns, dnsmessage.OPTResource{})); err != nil {
				return nil, err
			}
		}
		return builder.Finish()
	}
	answer, err := build(header, addrs)
	if err == nil && self.limit < len(answer) {
		header.Truncated = true
		answer, err = build(header, nil)
	}
	if err != nil {
		return nil
	}
	return answer
}

// One listening resolver, until Close or its resolver's end.
type EnclaveResolverService struct {
	// Closed once it answers nothing more.
	Done <-chan struct{}
	// Stops it, joined.
	Close func()
}

// Answers client alone, the container's own address, at address over UDP and TCP.
func (self *EnclaveResolver) Listen(ctx context.Context, address netip.AddrPort, client netip.Addr) (*EnclaveResolverService, error) {
	if !address.IsValid() || !client.IsValid() {
		return nil, fmt.Errorf("%w: a resolver with no address or container", ErrEnclaveEgressNotApplied)
	}
	config := net.ListenConfig{}
	packets, err := config.ListenPacket(ctx, "udp", address.String())
	if err != nil {
		return nil, err
	}
	// a test's port zero takes the port UDP was given
	bound, err := netip.ParseAddrPort(packets.LocalAddr().String())
	if err != nil {
		packets.Close()
		return nil, err
	}
	connections, err := config.Listen(ctx, "tcp", bound.String())
	if err != nil {
		packets.Close()
		return nil, err
	}
	return self.serve(packets, connections, client), nil
}

// Answers client's questions from packets and connections, both closed with it.
func (self *EnclaveResolver) serve(packets net.PacketConn, connections net.Listener, client netip.Addr) *EnclaveResolverService {
	ctx, cancel := context.WithCancel(self.ctx)
	stop := context.AfterFunc(ctx, func() {
		packets.Close()
		connections.Close()
	})
	var answers sync.WaitGroup
	answers.Add(2)
	go func() {
		defer answers.Done()
		defer cancel()
		self.servePackets(ctx, packets, client, &answers)
	}()
	go func() {
		defer answers.Done()
		defer cancel()
		self.serveConnections(ctx, connections, client, &answers)
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		answers.Wait()
		stop()
	}()
	return &EnclaveResolverService{Done: done, Close: func() {
		cancel()
		<-done
	}}
}

// Whether a peer is the container.
func enclaveResolverClient(peer net.Addr, client netip.Addr) bool {
	address, err := netip.ParseAddrPort(peer.String())
	return err == nil && address.Addr().Unmap() == client.Unmap()
}

// Answers each datagram, dropping one past the count at once; ends when packets close or fail.
func (self *EnclaveResolver) servePackets(ctx context.Context, packets net.PacketConn, client netip.Addr, answers *sync.WaitGroup) {
	buffer := make([]byte, self.settings.QuestionMaxByteCount+1)
	for {
		count, peer, err := packets.ReadFrom(buffer)
		if err != nil {
			// closed, or a socket that fails, which ends the service rather than leave it half up
			return
		}
		if count == 0 || self.settings.QuestionMaxByteCount < count || !enclaveResolverClient(peer, client) {
			continue
		}
		select {
		case self.questions <- struct{}{}:
		default:
			continue
		}
		message := slices.Clone(buffer[:count])
		answers.Add(1)
		go func() {
			defer answers.Done()
			defer func() { <-self.questions }()
			if answer := self.Answer(ctx, message, true); answer != nil {
				packets.WriteTo(answer, peer)
			}
		}()
	}
}

// Answers each connection's questions in turn; ends when connections close.
func (self *EnclaveResolver) serveConnections(ctx context.Context, connections net.Listener, client netip.Addr, answers *sync.WaitGroup) {
	places := make(chan struct{}, self.settings.ConnectionMaxCount)
	for {
		connection, err := connections.Accept()
		if err != nil {
			return
		}
		held := false
		if enclaveResolverClient(connection.RemoteAddr(), client) {
			select {
			case places <- struct{}{}:
				held = true
			default:
			}
		}
		if !held {
			connection.Close()
			continue
		}
		answers.Add(1)
		go func() {
			defer answers.Done()
			defer func() { <-places }()
			defer connection.Close()
			stop := context.AfterFunc(ctx, func() { connection.Close() })
			defer stop()
			for {
				// the wait between questions, by the socket's own clock
				connection.SetReadDeadline(RealClock{}.Now().Add(self.settings.ConnectionTimeout))
				message, err := readEnclaveResolverTcp(connection, self.settings.QuestionMaxByteCount)
				if err != nil {
					return
				}
				select {
				case self.questions <- struct{}{}:
				case <-ctx.Done():
					return
				}
				answer := self.Answer(ctx, message, false)
				<-self.questions
				// an answer that is not read holds its connection's place no longer than a question that does not come
				connection.SetWriteDeadline(RealClock{}.Now().Add(self.settings.ConnectionTimeout))
				if answer == nil || writeEnclaveResolverTcp(connection, answer) != nil {
					return
				}
			}
		}()
	}
}

// One message of DNS over TCP, its two-byte length first (RFC 1035 4.2.2), refused past limit.
func readEnclaveResolverTcp(reader io.Reader, limit int) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	count := int(binary.BigEndian.Uint16(length[:]))
	if count == 0 || limit < count {
		return nil, fmt.Errorf("a message of %d bytes", count)
	}
	message := make([]byte, count)
	_, err := io.ReadFull(reader, message)
	return message, err
}

// See readEnclaveResolverTcp.
func writeEnclaveResolverTcp(writer io.Writer, message []byte) error {
	if len(message) == 0 || enclaveResolverTcpByteCount < len(message) {
		return fmt.Errorf("a message of %d bytes", len(message))
	}
	framed := make([]byte, 2, 2+len(message))
	binary.BigEndian.PutUint16(framed, uint16(len(message)))
	_, err := writer.Write(append(framed, message...))
	return err
}
