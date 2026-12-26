//go:build !ios_extension && !sidecar_http && !js

// The setup container's way out (§43.9, Q-IMP-13) over a loopback in memory: what its resolver answers, where a
// connection goes, what the log says, and that nothing is left once setup ends.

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
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A listener of the loopback in memory.
type importGateTestListener struct {
	address string
	conns   chan net.Conn
	done    chan struct{}
	once    sync.Once
}

// The next connection dialed, until the listener closes.
func (self *importGateTestListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.done:
		return nil, net.ErrClosed
	}
}

// Closes once.
func (self *importGateTestListener) Close() error {
	self.once.Do(func() { close(self.done) })
	return nil
}

// The address it was opened at.
func (self *importGateTestListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(self.address))
}

// The inside of a setup container, whose loopback only the gate listens on, and the public side it dials.
type importGateTestWorld struct {
	stateLock sync.Mutex
	listeners map[string]*importGateTestListener
	answers   map[string][]netip.Addr
	// What each dial was for, "host address".
	dials []string
	// How many addresses each was given.
	offered []int
	// Serves the public side of a dial.
	serve func(conn net.Conn)
	// Makes the two ends of every connection, nil for a pipe, which can only be closed whole.
	pair func() (net.Conn, net.Conn)
}

// The two ends of a new connection.
func (self *importGateTestWorld) ends() (net.Conn, net.Conn) {
	if self.pair != nil {
		return self.pair()
	}
	return net.Pipe()
}

// One end of a connection that can end its sending alone, as TCP's can: a pipe for each way.
type importGateTestHalves struct {
	// What this end reads, and its deadlines.
	net.Conn
	sending net.Conn
}

// Both ends of a connection over two pipes.
func newImportGateTestHalves() (net.Conn, net.Conn) {
	nearSends, farReads := net.Pipe()
	farSends, nearReads := net.Pipe()
	return &importGateTestHalves{Conn: nearReads, sending: nearSends}, &importGateTestHalves{Conn: farReads, sending: farSends}
}

// Sends on this end's own pipe.
func (self *importGateTestHalves) Write(part []byte) (int, error) { return self.sending.Write(part) }

// The deadline of the sending pipe.
func (self *importGateTestHalves) SetWriteDeadline(until time.Time) error {
	return self.sending.SetWriteDeadline(until)
}

// Ends the sending alone.
func (self *importGateTestHalves) CloseWrite() error { return self.sending.Close() }

// Ends both ways.
func (self *importGateTestHalves) Close() error {
	return errors.Join(self.sending.Close(), self.Conn.Close())
}

// The addresses the test set for host.
func (self *importGateTestWorld) PublicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.answers[host]), nil
}

// A listener at address, refused where one stands.
func (self *importGateTestWorld) listen(network, address string) (net.Listener, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listeners[address] != nil {
		return nil, errors.New("the address is taken")
	}
	listener := &importGateTestListener{address: address, conns: make(chan net.Conn), done: make(chan struct{})}
	self.listeners[address] = listener
	return listener, nil
}

// Notes the dial, and serves its far end as the test does.
func (self *importGateTestWorld) dial(ctx context.Context, host string, addresses []netip.Addr) (net.Conn, error) {
	near, far := self.ends()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dials = append(self.dials, host+" "+addresses[0].String())
	self.offered = append(self.offered, len(addresses))
	go self.serve(far)
	return near, nil
}

// Connects from inside the container. No listener there refuses.
func (self *importGateTestWorld) connect(address string) (net.Conn, error) {
	listener := func() *importGateTestListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.listeners[address]
	}()
	if listener == nil {
		return nil, errors.New("connection refused")
	}
	near, far := self.ends()
	select {
	case listener.conns <- far:
		return near, nil
	case <-listener.done:
		return nil, net.ErrClosed
	}
}

// Asks the resolver over TCP, as a library that heeds use-vc does.
func (self *importGateTestWorld) ask(t *testing.T, kind dnsmessage.Type, name string) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	conn, err := self.connect("127.83.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := importGateTestQuery(t, kind, name)
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, answer); err != nil {
		t.Fatal(err)
	}
	return importGateTestAnswer(t, answer)
}

// A room's DNS question for name.
func importGateTestQuery(t *testing.T, kind dnsmessage.Type, name string) []byte {
	t.Helper()
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET}},
	}
	query, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// The code and the addresses of an answer, once it is held to the question above.
func importGateTestAnswer(t *testing.T, answer []byte) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(answer); err != nil || message.ID != 7 || !message.Response || len(message.Questions) != 1 {
		t.Fatal(message, err)
	}
	addresses := []netip.Addr{}
	for _, resource := range message.Answers {
		body, ok := resource.Body.(*dnsmessage.AResource)
		if !ok {
			t.Fatal(resource)
		}
		addresses = append(addresses, netip.AddrFrom4(body.A))
	}
	return message.RCode, addresses
}

// A gate over that world that lets an import reach one host by name and another's subdomains.
func newImportGateTest(t *testing.T) (*programImportGate, *importGateTestWorld, *ProgramImportNetwork) {
	t.Helper()
	world := &importGateTestWorld{
		listeners: map[string]*importGateTestListener{},
		answers: map[string][]netip.Addr{
			"registry.example": {netip.MustParseAddr("192.0.2.10")}, "files.mirror.example": {netip.MustParseAddr("192.0.2.11")},
			"inside.mirror.example": {netip.MustParseAddr("10.0.0.7")}, "other.example": {netip.MustParseAddr("192.0.2.12")},
		},
		serve: func(conn net.Conn) {
			defer conn.Close()
			var hello [5]byte
			if _, err := io.ReadFull(conn, hello[:]); err == nil {
				conn.Write([]byte("package bytes"))
			}
		},
	}
	network := &ProgramImportNetwork{
		resolver: world, check: importGateTestCheck(t), allowed: []string{"registry.example", "*.mirror.example"},
		lookups: map[string]*importLookup{}, usageMaxCount: 4,
	}
	gate, err := openProgramImportGate(t.Context(), &programImportGateArgs{
		Settings: DefaultProgramImportGateSettings(), ResolverAddress: DefaultEnclaveContainerSettings().SetupResolverAddress,
		Network: network, Listen: world.listen, Dial: world.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.Close)
	return gate, world, network
}

// The product's own check of a public answer, which takes the documentation addresses these tests use.
func importGateTestCheck(t *testing.T) *EgressAddressCheck {
	t.Helper()
	return (&importRunnerFixture{}).AddressCheck()
}

// An approved host is reached on TCP 443 at the address its answer gave, its bytes counted, and nothing else is.
func TestProgramImportGate(t *testing.T) {
	gate, world, network := newImportGateTest(t)
	code, addresses := world.ask(t, dnsmessage.TypeA, "Registry.example")
	if code != dnsmessage.RCodeSuccess || !slices.Equal(addresses, []netip.Addr{netip.MustParseAddr("127.83.1.1")}) {
		t.Fatal(code, addresses)
	}
	if _, again := world.ask(t, dnsmessage.TypeA, "registry.example"); !slices.Equal(again, addresses) {
		t.Fatal(again)
	}
	if code, addresses := world.ask(t, dnsmessage.TypeAAAA, "registry.example"); code != dnsmessage.RCodeSuccess || len(addresses) != 0 {
		t.Fatal(code, addresses)
	}
	conn, err := world.connect("127.83.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(conn); err != nil || string(body) != "package bytes" {
		t.Fatal(string(body), err)
	}
	conn.Close()
	if !slices.Equal(world.dials, []string{"registry.example 192.0.2.10"}) {
		t.Fatal(world.dials)
	}
	// only 443 stands at the address
	if _, err := world.connect("127.83.1.1:80"); err == nil {
		t.Fatal("another port was open")
	}
	gate.Close()
	if usage := network.close(); !slices.Equal(usage, []ProgramImportUsage{{Host: "registry.example", Bytes: 18}}) {
		t.Fatal(usage)
	}
	if _, err := world.connect("127.83.1.1:443"); err == nil {
		t.Fatal("a carrier outlived its setup")
	}
	if _, err := world.connect("127.83.0.1:53"); err == nil {
		t.Fatal("the resolver outlived its setup")
	}
}

// Lets time pass on a bubble's clock.
func importGateTestPass(duration time.Duration) {
	passed, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	<-passed.Done()
}

// A side that ends its sending alone gets the whole answer, however long that takes, while the other says something
// within HalfCloseTimeout. Whichever side ended first, one that says nothing more, or takes nothing more, holds the
// connection no longer. One that goes on keeps it until setup ends, as it could with neither side ended.
func TestProgramImportGateHalfClose(t *testing.T) {
	const request, piece, pieces = "a request that ends with its sending", "a piece of the answer", 5
	silence := DefaultProgramImportGateSettings().HalfCloseTimeout
	synctest.Test(t, func(t *testing.T) {
		gate, world, network := newImportGateTest(t)
		world.pair = newImportGateTestHalves
		if code, _ := world.ask(t, dnsmessage.TypeA, "registry.example"); code != dnsmessage.RCodeSuccess {
			t.Fatal(code)
		}
		connect := func(serve func(conn net.Conn)) net.Conn {
			t.Helper()
			world.serve = serve
			conn, err := world.connect("127.83.1.1:443")
			if err != nil {
				t.Fatal(err)
			}
			return conn
		}
		carried := func() int {
			synctest.Wait()
			// a listener takes a place for a connection it has, never for the one it waits for
			return len(gate.connections)
		}
		ask := func(conn net.Conn) (string, time.Duration) {
			t.Helper()
			began := time.Now()
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			conn.(*importGateTestHalves).CloseWrite()
			answer, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			return string(answer), time.Since(began)
		}

		conn := connect(func(conn net.Conn) {
			defer conn.Close()
			if asked, err := io.ReadAll(conn); err != nil || string(asked) != request {
				t.Errorf("the host was asked %q, %v", asked, err)
			}
			for range pieces {
				importGateTestPass(silence - time.Second)
				io.WriteString(conn, piece)
			}
		})
		if answer, took := ask(conn); answer != strings.Repeat(piece, pieces) || took != pieces*(silence-time.Second) || carried() != 0 {
			t.Errorf("the program got %q after %s, and %d connections are left", answer, took, carried())
		}
		conn.Close()

		done := make(chan struct{})
		conn = connect(func(conn net.Conn) {
			// asked, and never answers
			io.ReadAll(conn)
			<-done
			conn.Close()
		})
		if answer, took := ask(conn); answer != "" || took != silence || carried() != 0 {
			t.Errorf("a host that never answers said %q after %s, and %d connections are left", answer, took, carried())
		}
		close(done)
		conn.Close()

		conn = connect(func(conn net.Conn) {
			io.WriteString(conn, piece)
			conn.Close()
		})
		if answer, err := io.ReadAll(conn); err != nil || string(answer) != piece {
			t.Fatal(string(answer), err)
		}
		// this program heeds the host's end no more than it closes its own
		importGateTestPass(silence - time.Second)
		if left := carried(); left != 1 {
			t.Errorf("%d connections are carried while the program may still send", left)
		}
		importGateTestPass(2 * time.Second)
		if left := carried(); left != 0 {
			t.Errorf("a program that never closes still holds %d connections", left)
		}
		conn.Close()

		conn = connect(func(conn net.Conn) {
			defer conn.Close()
			io.ReadAll(conn)
			io.WriteString(conn, piece)
		})
		// this program asks and never takes the answer
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatal(err)
		}
		conn.(*importGateTestHalves).CloseWrite()
		importGateTestPass(silence - time.Second)
		if left := carried(); left != 1 {
			t.Errorf("%d connections are carried while the program may still take its answer", left)
		}
		importGateTestPass(2 * time.Second)
		if left := carried(); left != 0 {
			t.Errorf("a program that never takes its answer still holds %d connections", left)
		}
		conn.Close()

		conn = connect(func(conn net.Conn) {
			defer conn.Close()
			io.WriteString(conn, piece)
			conn.(*importGateTestHalves).CloseWrite()
			io.Copy(io.Discard, conn)
		})
		if answer, err := io.ReadAll(conn); err != nil || string(answer) != piece {
			t.Fatal(string(answer), err)
		}
		for range pieces {
			importGateTestPass(silence - time.Second)
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
		}
		if left := carried(); left != 1 {
			t.Errorf("%d connections are carried while the program goes on", left)
		}
		gate.Close()
		if _, err := io.WriteString(conn, request); err == nil {
			t.Error("a program that sends now and then kept its connection past its setup")
		}
		conn.Close()

		if usage, want := network.close(), uint64((3+pieces)*len(request)+(pieces+2)*len(piece)); len(usage) != 1 || usage[0].Bytes != want {
			t.Errorf("the log has %+v, want %d bytes", usage, want)
		}
	})
}

// A name the review does not list, and one that answers with a private address, do not exist in setup. The log says so.
func TestProgramImportGateDenies(t *testing.T) {
	gate, world, network := newImportGateTest(t)
	for _, host := range []string{"other.example", "mirror.example", "inside.mirror.example"} {
		if code, addresses := world.ask(t, dnsmessage.TypeA, host); code != dnsmessage.RCodeNameError || len(addresses) != 0 {
			t.Fatal(host, code, addresses)
		}
	}
	if code, _ := world.ask(t, dnsmessage.TypeTXT, "registry.example"); code != dnsmessage.RCodeSuccess {
		t.Fatal(code)
	}
	// names without end stop at the log's bound
	for _, host := range []string{"a.other.example", "b.other.example", "c.other.example"} {
		world.ask(t, dnsmessage.TypeA, host)
	}
	if gate.answer([]byte("no question")) != nil {
		t.Fatal("bytes that ask nothing were answered")
	}
	want := []ProgramImportUsage{
		{Host: "other.example", Denied: true}, {Host: "mirror.example", Denied: true},
		{Host: "inside.mirror.example", Denied: true}, {Host: "a.other.example", Denied: true},
	}
	if usage := network.close(); !slices.Equal(usage, want) || len(world.dials) != 0 {
		t.Fatal(usage, world.dials)
	}
}

// Two programs, or one that asks for both kinds of address, resolve one name at once and both are answered.
func TestProgramImportGateOverlappingLookups(t *testing.T) {
	gate, _, _ := newImportGateTest(t)
	query := importGateTestQuery(t, dnsmessage.TypeA, "files.mirror.example")
	answers := make(chan []byte, 16)
	for range cap(answers) {
		go func() { answers <- gate.answer(query) }()
	}
	for range cap(answers) {
		if code, addresses := importGateTestAnswer(t, <-answers); code != dnsmessage.RCodeSuccess || len(addresses) != 1 {
			t.Fatal(code, addresses)
		}
	}
}

// A package manager opens many connections to one host at once. The lookup of the next takes no address from the one
// before it, so each is dialed at every address its own lookup gave.
func TestProgramImportGateOverlappingConnections(t *testing.T) {
	gate, world, network := newImportGateTest(t)
	// so many that another connection's lookup would begin before they are all permitted
	answers := []netip.Addr{}
	for address := netip.MustParseAddr("192.0.2.1"); address != netip.MustParseAddr("192.0.2.255"); address = address.Next() {
		answers = append(answers, address)
	}
	world.answers["registry.example"] = answers
	_, addresses := world.ask(t, dnsmessage.TypeA, "registry.example")
	if len(addresses) != 1 {
		t.Fatal(addresses)
	}
	const connections = 64
	results := make(chan error, connections)
	for range connections {
		go func() {
			results <- func() error {
				conn, err := world.connect(netip.AddrPortFrom(addresses[0], serviceEgressHttpsPort).String())
				if err != nil {
					return err
				}
				defer conn.Close()
				if _, err := conn.Write([]byte("hello")); err != nil {
					return err
				}
				if body, err := io.ReadAll(conn); err != nil || string(body) != "package bytes" {
					return errors.Join(errors.New("it carried "+string(body)), err)
				}
				return nil
			}()
		}()
	}
	for range connections {
		if err := <-results; err != nil {
			t.Errorf("a connection beside others: %v", err)
		}
	}
	gate.Close()
	if want := slices.Repeat([]int{len(answers)}, connections); !slices.Equal(world.offered, want) {
		t.Errorf("the connections were dialed at %v of their %d addresses", world.offered, len(answers))
	}
	if usage := network.close(); !slices.Equal(usage, []ProgramImportUsage{{Host: "registry.example", Bytes: connections * 18}}) {
		t.Errorf("the setup's log is %+v", usage)
	}
}

// A name that a setup asked for and is not connected to keeps no other from its connection, however many there are. Each
// waits for its connection before the next is asked for, so the last alone could find no place.
func TestProgramImportGateQuietNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, world, _ := newImportGateTest(t)
		quiet := DefaultProgramImportGateSettings().ConnectionMaxCount
		last := netip.Addr{}
		for i := range quiet + 1 {
			synctest.Wait()
			host := fmt.Sprintf("part%d.mirror.example", i)
			func() {
				world.stateLock.Lock()
				defer world.stateLock.Unlock()
				world.answers[host] = []netip.Addr{netip.MustParseAddr("192.0.2.10")}
			}()
			_, addresses := world.ask(t, dnsmessage.TypeA, host)
			if len(addresses) != 1 {
				t.Fatal(host, addresses)
			}
			last = addresses[0]
		}
		result := make(chan error, 1)
		go func() {
			result <- func() error {
				conn, err := world.connect(netip.AddrPortFrom(last, serviceEgressHttpsPort).String())
				if err != nil {
					return err
				}
				defer conn.Close()
				if _, err := conn.Write([]byte("hello")); err != nil {
					return err
				}
				if body, err := io.ReadAll(conn); err != nil || string(body) != "package bytes" {
					return errors.Join(errors.New("it carried "+string(body)), err)
				}
				return nil
			}()
		}()
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%d quiet names keep the next one from its connection", quiet)
		}
	})
}

// A public address that turned private since its answer is not dialled.
func TestProgramImportGateChecksEachConnection(t *testing.T) {
	_, world, network := newImportGateTest(t)
	world.ask(t, dnsmessage.TypeA, "registry.example")
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.answers["registry.example"] = []netip.Addr{netip.MustParseAddr("192.168.7.7")}
	}()
	conn, err := world.connect("127.83.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
	if usage := network.close(); len(world.dials) != 0 || !slices.Equal(usage, []ProgramImportUsage{{Host: "registry.example", Denied: true}}) {
		t.Fatal(world.dials, usage)
	}
}

// The setup container has no socket, no interface and one nameserver, on its loopback, and no firewall rule is made
// for it. Everything else is the agents' container's own.
func TestEnclaveContainerSetupPlan(t *testing.T) {
	settings := DefaultEnclaveContainerSettings()
	agents, err := NewEnclaveContainerPlan(settings, EnclaveContainerRoleAgents, "")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := NewEnclaveContainerPlan(settings, EnclaveContainerRoleSetup, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.MachineName != agents.MachineName || plan.RootPath != agents.RootPath || plan.UidBase != agents.UidBase || plan.Network != nil {
		t.Fatal(plan)
	}
	for _, mount := range plan.Mounts {
		if mount.Target == "/run/ur" || mount.Source == "/run/ur/container" {
			t.Fatal("setup has the container socket", mount)
		}
	}
	if content := string(plan.Files[plan.ResolvConfPath]); content != "nameserver 127.83.0.1\noptions use-vc\n" {
		t.Fatal(content)
	}
	runtime, err := NewEnclaveContainerRuntime(settings)
	if err != nil {
		t.Fatal(err)
	}
	command, err := runtime.StartCommand(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !enclaveTestHas(command.Argv, "--private-network") || enclaveTestHas(command.Argv, "--network-veth") {
		t.Fatal(command.Argv)
	}
	system := &enclaveContainerTestSystem{t: t, terminates: true}
	container, err := NewEnclaveContainer(&EnclaveContainerArgs{Settings: settings, Role: EnclaveContainerRoleSetup, System: system})
	if err != nil {
		t.Fatal(err)
	}
	if err := container.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := container.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if noted := system.noted(); !slices.Equal(noted, []string{"kernel", "root", "start", "leader", "cgroup", "open root", "terminate", "kill", "release"}) {
		t.Fatal(noted)
	}
}
