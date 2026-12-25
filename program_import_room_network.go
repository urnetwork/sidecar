//go:build !ios_extension && !sidecar_http

// The one way out of an import's setup container (§43.9's second phase; Q-IMP-13). That container has no interface but
// its loopback, where the daemon alone listens:
//
//	resolver    the container's one nameserver. It answers a name the review lists, once the enclave's own exits
//	            resolved it to public addresses, with an address of the loopback that stands for that name while
//	            setup runs. Every other name gets no answer, and the log says it was tried
//	carriers    at each such address, TCP 443: a connection's bytes go to the public address behind the name and back,
//	            as they are. Nothing here ends TLS or reads what passes. A side that ends its sending alone still gets
//	            what the other sends, until that one is silent for HalfCloseTimeout
//
// So the container reaches exactly the addresses the resolver gave, on TCP 443, whatever the network's default egress,
// and every byte is counted under its host. Closing the gate ends the resolver, the carriers and each connection.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Where a setup's names stand on its loopback, and the gate's bounds.
type ProgramImportGateSettings struct {
	// The addresses the approved names stand at, one each, below the resolver's own.
	HostPrefix netip.Prefix
	// The resolver's port, which every library asks.
	DnsPort uint16
	// How many names one setup may be given an address for, and how many of its connections run at once. A connection
	// past them waits until one ends. A name nobody is connected to takes no place among them.
	HostMaxCount       int
	ConnectionMaxCount int
	QueryMaxCount      int
	// Each question over TCP, and each public dial.
	QueryTimeout time.Duration
	DialTimeout  time.Duration
	// How long a connection stays open with one side's sending ended and the other's silent.
	HalfCloseTimeout time.Duration
	// How long a program may keep an answer.
	AnswerTtl time.Duration
	// The most bytes of one question by datagram. What is past them is dropped, and the question then has no answer.
	QueryMaxByteCount int
}

// The defaults: a loopback range no program uses by itself.
func DefaultProgramImportGateSettings() *ProgramImportGateSettings {
	return &ProgramImportGateSettings{
		HostPrefix: netip.MustParsePrefix("127.83.1.0/24"), DnsPort: 53,
		HostMaxCount: 250, ConnectionMaxCount: 64, QueryMaxCount: 64,
		QueryTimeout: 20 * time.Second, DialTimeout: 30 * time.Second, HalfCloseTimeout: 2 * time.Minute, AnswerTtl: time.Minute,
		QueryMaxByteCount: 4096,
	}
}

// What a gate runs on.
type programImportGateArgs struct {
	Settings *ProgramImportGateSettings
	// Where the container's one nameserver is (EnclaveContainerSettings.SetupResolverAddress).
	ResolverAddress netip.Addr
	// The setup's approved names, its answers and its byte log.
	Network *ProgramImportNetwork
	// Listen inside the setup container, on its loopback. Packet may be nil where the system takes no datagrams there.
	Listen func(network, address string) (net.Listener, error)
	Packet func(network, address string) (net.PacketConn, error)
	// Dials one of the addresses the resolver gave for host, on TCP 443, through the enclave's own exits.
	Dial func(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error)
}

// One setup's gate. Safe for concurrent use.
type programImportGate struct {
	args     programImportGateArgs
	settings ProgramImportGateSettings
	ctx      context.Context
	cancel   context.CancelFunc
	running  sync.WaitGroup
	// One slot for each connection and for each question under way.
	connections chan struct{}
	queries     chan struct{}

	stateLock sync.Mutex
	closed    bool
	closers   map[io.Closer]bool
	// Each listed name asked for so far, and the last address given.
	hosts map[string]*programImportGateHost
	last  netip.Addr
}

// One listed name.
type programImportGateHost struct {
	// Held while the name resolves. A program asks for one name twice at once, and only the latest of two lookups
	// answers (ProgramImportNetwork).
	resolving chan struct{}
	// Where the name stands on the loopback, zero until its first answer. Under the gate's lock.
	address netip.Addr
}

// Opens the resolver. Close it once setup ended, before its container stops.
func openProgramImportGate(ctx context.Context, args *programImportGateArgs) (*programImportGate, error) {
	if args == nil || args.Settings == nil || args.Network == nil || args.Listen == nil || args.Dial == nil ||
		!args.ResolverAddress.IsLoopback() || !args.Settings.HostPrefix.Addr().IsLoopback() || args.Settings.HostPrefix.Contains(args.ResolverAddress) {
		return nil, ErrProgramImportUnavailable
	}
	gateCtx, cancel := context.WithCancel(ctx)
	self := &programImportGate{
		args: *args, settings: *args.Settings, ctx: gateCtx, cancel: cancel,
		connections: make(chan struct{}, args.Settings.ConnectionMaxCount), queries: make(chan struct{}, args.Settings.QueryMaxCount),
		closers: map[io.Closer]bool{}, hosts: map[string]*programImportGateHost{}, last: args.Settings.HostPrefix.Masked().Addr(),
	}
	address := net.JoinHostPort(args.ResolverAddress.String(), strconv.Itoa(int(args.Settings.DnsPort)))
	listener, err := args.Listen("tcp4", address)
	if err != nil {
		cancel()
		return nil, err
	}
	if !self.hold(listener) {
		return nil, ErrProgramImportUnavailable
	}
	self.accept(listener, self.queries, self.answerStream)
	if args.Packet != nil {
		packets, err := args.Packet("udp4", address)
		if err != nil {
			self.Close()
			return nil, err
		}
		if !self.hold(packets) {
			return nil, ErrProgramImportUnavailable
		}
		self.running.Go(func() { self.answerPackets(packets) })
	}
	return self, nil
}

// Ends every listener and connection, and waits until nothing of the gate runs.
func (self *programImportGate) Close() {
	self.cancel()
	closers := func() []io.Closer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		closers := []io.Closer{}
		for closer := range self.closers {
			closers = append(closers, closer)
		}
		return closers
	}()
	for _, closer := range closers {
		closer.Close()
	}
	self.running.Wait()
}

// Keeps closer until it is dropped or the gate closes. A closed gate closes it at once and answers false.
func (self *programImportGate) hold(closer io.Closer) bool {
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.closers[closer] = true
		return true
	}()
	if !held {
		closer.Close()
	}
	return held
}

// Closes a held closer.
func (self *programImportGate) drop(closer io.Closer) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.closers, closer)
	}()
	closer.Close()
}

// Serves a held listener's connections, each in a slot of slots, until it closes.
func (self *programImportGate) accept(listener net.Listener, slots chan struct{}, serve func(net.Conn)) {
	self.running.Go(func() {
		defer self.drop(listener)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if !self.hold(conn) {
				return
			}
			// taken for a connection and never for the wait for one, or as many quiet names as slots would end every other
			select {
			case slots <- struct{}{}:
			case <-self.ctx.Done():
				self.drop(conn)
				return
			}
			self.running.Go(func() {
				defer func() {
					self.drop(conn)
					<-slots
				}()
				serve(conn)
			})
		}
	})
}

// Answers the questions of one connection, each behind its length (RFC 1035 4.2.2).
func (self *programImportGate) answerStream(conn net.Conn) {
	for {
		conn.SetDeadline(RealClock{}.Now().Add(self.settings.QueryTimeout))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		answer := self.answer(query)
		if answer == nil {
			return
		}
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)); err != nil {
			return
		}
	}
}

// Answers each datagram. An answer holds one address, so none is cut.
func (self *programImportGate) answerPackets(packets net.PacketConn) {
	defer self.drop(packets)
	buffer := make([]byte, self.settings.QueryMaxByteCount)
	for {
		n, from, err := packets.ReadFrom(buffer)
		if err != nil {
			return
		}
		query := slices.Clone(buffer[:n])
		select {
		case self.queries <- struct{}{}:
		case <-self.ctx.Done():
			return
		}
		self.running.Go(func() {
			defer func() { <-self.queries }()
			if answer := self.answer(query); answer != nil {
				packets.WriteTo(answer, from)
			}
		})
	}
}

// One question's answer, nil for bytes that are no question. A name the review does not list, or that resolves to
// nothing public, does not exist here. One that could not be looked up now is a failure of this server, which a program
// may ask again.
func (self *programImportGate) answer(query []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: header.ID, Response: true, OpCode: header.OpCode, RecursionDesired: header.RecursionDesired, RecursionAvailable: true},
		Questions: []dnsmessage.Question{question},
	}
	switch {
	case header.OpCode != 0 || question.Class != dnsmessage.ClassINET:
		reply.RCode = dnsmessage.RCodeNotImplemented
	case question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA:
		// only an address is ever given, so another kind of record tells nothing
	default:
		// Resolving either kind says whether the name is listed, and a name has no address but its IPv4 one here.
		address, err := self.resolve(strings.ToLower(strings.TrimSuffix(question.Name.String(), ".")))
		if errors.Is(err, ErrProgramImportTree) {
			reply.RCode = dnsmessage.RCodeNameError
		} else if err != nil {
			reply.RCode = dnsmessage.RCodeServerFailure
		} else if question.Type == dnsmessage.TypeA {
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: uint32(self.settings.AnswerTtl / time.Second)},
				Body:   &dnsmessage.AResource{A: address.As4()},
			}}
		}
	}
	packed, err := reply.Pack()
	if err != nil {
		return nil
	}
	return packed
}

// The loopback address that stands for host, its carrier listening, once its public addresses are known.
func (self *programImportGate) resolve(host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.QueryTimeout)
	defer cancel()
	if _, err := self.lookup(ctx, host); err != nil {
		return netip.Addr{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.hosts[host]
	if entry.address.IsValid() {
		return entry.address, nil
	}
	address := self.last.Next()
	if self.closed || !self.settings.HostPrefix.Contains(address) {
		return netip.Addr{}, ErrProgramImportUnavailable
	}
	listener, err := self.args.Listen("tcp4", net.JoinHostPort(address.String(), strconv.Itoa(serviceEgressHttpsPort)))
	if err != nil {
		return netip.Addr{}, err
	}
	entry.address, self.last, self.closers[listener] = address, address, true
	self.accept(listener, self.connections, func(conn net.Conn) { self.carry(host, conn) })
	return address, nil
}

// Host's checked public addresses, each one a connection may be made to, one lookup of a name at a time. A name the
// review does not list is refused, and said so in the log, before it takes a place here.
func (self *programImportGate) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if !self.args.Network.listed(host) {
		return self.args.Network.Resolve(ctx, host)
	}
	entry := func() *programImportGateHost {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.hosts[host]
		if entry == nil && len(self.hosts) < self.settings.HostMaxCount {
			entry = &programImportGateHost{resolving: make(chan struct{}, 1)}
			self.hosts[host] = entry
		}
		return entry
	}()
	if entry == nil {
		return nil, ErrProgramImportUnavailable
	}
	select {
	case entry.resolving <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-entry.resolving }()
	addresses, err := self.args.Network.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	// permitted before the next lookup of the name begins, which has no address until its own answer
	return slices.DeleteFunc(addresses, func(address netip.Addr) bool {
		return !self.args.Network.Permit(host, "tcp", netip.AddrPortFrom(address, serviceEgressHttpsPort), 0)
	}), nil
}

// Carries one connection to host's public address and back, and counts its bytes both ways.
func (self *programImportGate) carry(host string, inside net.Conn) {
	dialCtx, cancel := context.WithTimeout(self.ctx, self.settings.DialTimeout)
	defer cancel()
	// Resolved again, since an answer may have changed since the name was given its address.
	addresses, err := self.lookup(dialCtx, host)
	if err != nil || len(addresses) == 0 {
		return
	}
	outside, err := self.args.Dial(dialCtx, host, addresses)
	if err != nil {
		return
	}
	if !self.hold(outside) {
		return
	}
	defer self.drop(outside)
	half := &atomic.Bool{}
	sent := make(chan int64, 1)
	self.running.Go(func() {
		sent <- (&programImportWay{from: inside, to: outside, half: half, timeout: self.settings.HalfCloseTimeout}).carry()
	})
	total := (&programImportWay{from: outside, to: inside, half: half, timeout: self.settings.HalfCloseTimeout}).carry()
	total += <-sent
	if 0 < total {
		self.args.Network.carried(host, uint64(total))
	}
}

// One way of a carried connection. Once either way ended, each read and each write of the other has timeout to come
// about: an answer that goes on is carried whole, and a side that says nothing more holds no connection until setup ends.
type programImportWay struct {
	from net.Conn
	to   net.Conn
	// Whether one of the connection's two ways ended, which both share.
	half    *atomic.Bool
	timeout time.Duration
}

// Carries what is read to this way's end, and answers how many bytes that was.
func (self *programImportWay) carry() int64 {
	n, _ := io.Copy(self, self)
	self.half.Store(true)
	// a read or write of the other way that is already waiting is bounded here, and each later one as it begins
	(&programImportWay{from: self.to, to: self.from, half: self.half, timeout: self.timeout}).bound()
	// The other way may still carry an answer, so only this one ends.
	if half, ok := self.to.(interface{ CloseWrite() error }); !ok || half.CloseWrite() != nil {
		self.to.Close()
	}
	return n
}

// Gives the next read and write of this way their time, where the other way ended.
func (self *programImportWay) bound() {
	if self.half.Load() {
		until := RealClock{}.Now().Add(self.timeout)
		self.from.SetReadDeadline(until)
		self.to.SetWriteDeadline(until)
	}
}

// Reads from the side this way comes from.
func (self *programImportWay) Read(part []byte) (int, error) {
	self.bound()
	return self.from.Read(part)
}

// Writes to the side this way goes to.
func (self *programImportWay) Write(part []byte) (int, error) {
	self.bound()
	return self.to.Write(part)
}
