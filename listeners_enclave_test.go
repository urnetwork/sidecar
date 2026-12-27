//go:build !ios_extension && !sidecar_http && !js

// An enclave's entries (LSTN-M14-01; DESIGN-COMPUTE §26.4's Enclaves, §26.8, §12.8, §11.10): the agents' container's
// sockets in the sponsor's own view alone, never in the file or the hook's set; the container's namespace dumped behind
// its opener's seam, again at a new first process and not while it runs not; the daemon's and the container's sockets
// joined; the enclave's SSH server, the indexer's admitting no one; "map it" run as the person's own act over the
// sponsor's root session, its expose waiting for the approval; opening the section asking the sponsor's enclaves; and
// the map gone with its incarnation.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The container's address in these tests, a documentation-like private address as the agents' veth's.
var testListenersContainerAddress = netip.MustParseAddr("10.88.0.2")

// A socket of the agents' container, its program named.
func testListenersContainerSocket(proto protocol.ListenersProtocol, bind string, port uint16, identity uint64, program string) *sidecar.ListenersSocket {
	return &sidecar.ListenersSocket{Protocol: proto, Bind: netip.MustParseAddr(bind), Port: port, Inode: identity, Program: program,
		Owner: sidecar.ListenersOwnerProgram, ContainerAddress: testListenersContainerAddress}
}

// §26.4's Enclaves: a container socket an agent opens on every interface, or at the container's address, is listed
// `<container address>:<port> (program)` in the enclave's own view with map it, once a port; one on the container's
// loopback, which no map reaches, and a UDP client's are not; none is in the file, the listed set, or a host socket's
// shared mark, and the file names no container address.
func TestListenersEnclaveContainerSocketsInTheSponsorsViewOnly(t *testing.T) {
	settings := sidecar.DefaultListenersSettings()
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	dump := &sidecar.ListenersDump{EphemeralFirstPort: 32768, Sockets: []*sidecar.ListenersSocket{
		{Protocol: tcp, Bind: netip.IPv4Unspecified(), Port: 5432, Inode: 1, Program: "postgres", Owner: sidecar.ListenersOwnerProgram},
		testListenersContainerSocket(tcp, "0.0.0.0", 8000, 2, "python3"),
		testListenersContainerSocket(tcp, "::", 8000, 3, "python3"),
		testListenersContainerSocket(tcp, "10.88.0.2", 8001, 4, "node"),
		testListenersContainerSocket(tcp, "127.0.0.1", 9000, 5, "jupyter"),
		testListenersContainerSocket(tcp, "127.0.0.1", 5432, 6, "postgres"),
		testListenersContainerSocket(udp, "0.0.0.0", 40000, 7, "resolver"),
		testListenersContainerSocket(udp, "0.0.0.0", 53, 8, "dnsmasq"),
	}}
	list := sidecar.BuildListenersList(&sidecar.ListenersInputs{SidecarId: sidecar.NewId(), Now: sidecartest.DefaultClockStart(), Dump: dump}, settings)
	entries := list.File.GetEntries()
	if len(entries) != 1 || entries[0].GetPort() != 5432 || entries[0].GetShared() {
		t.Fatalf("the file: %v", list.File)
	}
	if ports := list.Listed.Ports(); len(ports) != 1 || ports[0].Port != 5432 {
		t.Fatalf("the listed set %v", ports)
	}
	own := map[string]*protocol.ListenersEntry{}
	for _, entry := range list.Own {
		if entry.GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER {
			t.Errorf("an own-view entry that is no container's: %v", entry)
			continue
		}
		own[sidecar.ListenersPortText(entry.GetProto(), uint16(entry.GetPort()))] = entry
	}
	if len(own) != 3 || len(list.Own) != 3 {
		t.Fatalf("the own view: %v", list.Own)
	}
	for port, desc := range map[string]string{"8000": "python3", "8001": "node", "53/udp": "dnsmasq"} {
		entry := own[port]
		if entry == nil || entry.GetBind() != "10.88.0.2" || entry.GetDesc() != desc ||
			entry.GetDescBy() != protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM {
			t.Errorf("%s: %v", port, entry)
			continue
		}
		if badge := sidecar.ListenersOwnBadgeOf(entry); badge.Kind != sidecar.ListenersBadgeMapIt || !badge.MapIt {
			t.Errorf("%s's badge: %+v", port, badge)
		}
	}
	data, err := sidecar.MarshalListenersFile(list.File, settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "10.88.0.2") || strings.Contains(string(data), "python3") {
		t.Fatalf("the file names the container: %s", data)
	}
}

// The enclave's SSH server is listed `ssh` at port 22 with its own words, and the indexer enclave's says it admits no
// one (§11.10); readers take both, and neither is in the listed set.
func TestListenersEnclaveSshEntry(t *testing.T) {
	settings := sidecar.DefaultListenersSettings()
	sidecarId := sidecar.NewId()
	for _, admitsNone := range []bool{false, true} {
		list := sidecar.BuildListenersList(&sidecar.ListenersInputs{SidecarId: sidecarId, Now: sidecartest.DefaultClockStart(), SshServer: true,
			SshAdmitsNone: admitsNone}, settings)
		want := sidecar.ListenersDescriptionSsh
		if admitsNone {
			want = sidecar.ListenersDescriptionSshAdmitsNone
		}
		entries := list.File.GetEntries()
		if len(entries) != 1 || entries[0].GetKind() != protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH || entries[0].GetPort() != 22 ||
			entries[0].GetDesc() != want || entries[0].GetDescBy() != protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_FIXED {
			t.Fatalf("admits none %t: %v", admitsNone, list.File)
		}
		if len(list.Listed.Ports()) != 0 {
			t.Errorf("an ssh entry in the listed set: %v", list.Listed.Ports())
		}
		data, err := sidecar.MarshalListenersFile(list.File, settings)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.ParseListenersFile(data, sidecarId, settings); err != nil {
			t.Errorf("a reader refuses the ssh entry: %v", err)
		}
	}
}

// An agents' container as a test sets it: its first process, or none while it runs not, and its address.
type testListenersContainer struct {
	stateLock sync.Mutex
	pid       int
	err       error
}

func (self *testListenersContainer) LeaderPid() (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pid, self.err
}

func (self *testListenersContainer) Address() netip.Addr {
	return testListenersContainerAddress
}

func (self *testListenersContainer) set(pid int, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pid, self.err = pid, err
}

// A namespace opener as a test sets it: each pid's tables a fake discoverer of the sockets given, answering the
// namespace's first ephemeral port where one is set, each open recorded.
type testListenersNamespaces struct {
	stateLock sync.Mutex
	opened    []int
	inner     map[int]*testListenersDiscoverer
	refused   map[int]bool
	sockets   []*sidecar.ListenersSocket
	ephemeral uint16
}

func newTestListenersNamespaces(sockets ...*sidecar.ListenersSocket) *testListenersNamespaces {
	return &testListenersNamespaces{inner: map[int]*testListenersDiscoverer{}, refused: map[int]bool{}, sockets: sockets}
}

func (self *testListenersNamespaces) open(pid int) (sidecar.ListenersDiscoverer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.opened = append(self.opened, pid)
	if self.refused[pid] {
		return nil, errors.New("the namespace does not open")
	}
	discoverer := newTestListenersDiscoverer()
	discoverer.set(self.sockets, nil)
	discoverer.owners[2] = "python3"
	discoverer.ephemeral = self.ephemeral
	self.inner[pid] = discoverer
	return discoverer, nil
}

// The pids opened so far, and pid's discoverer.
func (self *testListenersNamespaces) state(pid int) ([]int, *testListenersDiscoverer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.opened), self.inner[pid]
}

// Whether a fake discoverer was closed.
func testListenersDiscovererClosed(discoverer *testListenersDiscoverer) bool {
	discoverer.stateLock.Lock()
	defer discoverer.stateLock.Unlock()
	return discoverer.closed
}

// The container's tables are dumped in its first process's namespace through the opener's seam, each socket marked
// with the container's address; the same namespace is opened once; a restarted container's new first process is
// opened anew, the old closed; a container that runs not holds no socket; a namespace that does not open fails the
// container's dump, which the enclave's discoverer leaves out of its own.
func TestListenersContainerDiscovererDumpsTheNamespace(t *testing.T) {
	ctx := context.Background()
	container := &testListenersContainer{pid: 100}
	namespaces := newTestListenersNamespaces(testListenersSocket(8000, 2))
	discoverer := sidecar.NewListenersContainerDiscovererForTest(container, namespaces.open)
	for range 2 {
		sockets, err := discoverer.Dump(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(sockets) != 1 || sockets[0].ContainerAddress != testListenersContainerAddress {
			t.Fatalf("the container's sockets: %+v", sockets)
		}
	}
	if opened, _ := namespaces.state(100); !slices.Equal(opened, []int{100}) {
		t.Fatalf("opened %v", opened)
	}
	sockets, _ := discoverer.Dump(ctx)
	if err := discoverer.Owners(ctx, sockets); err != nil || sockets[0].Program != "python3" {
		t.Fatalf("the owners: %+v, %v", sockets, err)
	}
	// a restart: a new first process, a new namespace
	container.set(200, nil)
	if _, err := discoverer.Dump(ctx); err != nil {
		t.Fatal(err)
	}
	opened, first := namespaces.state(100)
	if !slices.Equal(opened, []int{100, 200}) || !testListenersDiscovererClosed(first) {
		t.Fatalf("after a restart: opened %v, the first closed %t", opened, testListenersDiscovererClosed(first))
	}
	// stopped: no socket, the namespace's discoverer closed
	container.set(0, sidecar.ErrEnclaveContainerState)
	if sockets, err := discoverer.Dump(ctx); err != nil || len(sockets) != 0 {
		t.Fatalf("a stopped container: %v, %v", sockets, err)
	}
	if _, second := namespaces.state(200); !testListenersDiscovererClosed(second) {
		t.Fatal("a stopped container's namespace stays open")
	}
	// a namespace that does not open fails the dump
	namespaces.refused[300] = true
	container.set(300, nil)
	if _, err := discoverer.Dump(ctx); err == nil {
		t.Fatal("a namespace that does not open dumped")
	}
	if err := discoverer.Close(); err != nil {
		t.Fatal(err)
	}
}

// A bounded wait for a forwarded notice; never a sleep.
var testListenersNoticeWait = sidecar.ScaledForTest(30 * time.Second)

// Waits for a notice on notices, which a bounded wait must see.
func testListenersExpectNotice(t *testing.T, notices <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-notices:
	case <-time.After(testListenersNoticeWait):
		t.Fatalf("no notice for %s", what)
	}
}

// The container's namespace's destruction notices reach the container's discoverer's one channel (LSTN-M14-01), so a
// closed container socket leaves at once as the daemon's own do: a restarted container's new namespace forwards its
// notices and the old one's no longer, and a stopped container's none; each socket carries its namespace's first
// ephemeral port as that dump read it.
func TestListenersContainerDiscovererForwardsTheNamespacesNotices(t *testing.T) {
	ctx := context.Background()
	container := &testListenersContainer{pid: 100}
	namespaces := newTestListenersNamespaces(testListenersSocket(8000, 2))
	namespaces.ephemeral = 45000
	discoverer := sidecar.NewListenersContainerDiscovererForTest(container, namespaces.open)
	t.Cleanup(func() { discoverer.Close() })
	notices := discoverer.Destroyed()
	if notices == nil {
		t.Fatal("the container's discoverer offers no notices")
	}
	sockets, err := discoverer.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sockets) != 1 || sockets[0].EphemeralFirstPort != 45000 {
		t.Fatalf("the container's sockets: %+v", sockets)
	}
	_, first := namespaces.state(100)
	first.destroyed <- struct{}{}
	testListenersExpectNotice(t, notices, "the namespace's destroyed socket")

	// a restart: the new namespace's notices are forwarded, the old one's no longer read
	container.set(200, nil)
	if _, err := discoverer.Dump(ctx); err != nil {
		t.Fatal(err)
	}
	_, second := namespaces.state(200)
	first.destroyed <- struct{}{}
	second.destroyed <- struct{}{}
	testListenersExpectNotice(t, notices, "the new namespace's destroyed socket")
	if len(first.destroyed) != 1 {
		t.Fatal("the old namespace's notice was taken after the restart")
	}
	<-first.destroyed

	// stopped: the namespace's discoverer is closed and its notices no longer read
	container.set(0, sidecar.ErrEnclaveContainerState)
	if _, err := discoverer.Dump(ctx); err != nil {
		t.Fatal(err)
	}
	second.destroyed <- struct{}{}
	if len(second.destroyed) != 1 || len(notices) != 0 {
		t.Fatal("a stopped container's namespace's notice was forwarded")
	}
}

// A container's UDP socket is judged by the container's own ephemeral range, which its dump read in its namespace
// (§26.5's UDP rule): one under that range is in the sponsor's view though the daemon's would leave it out, and one at
// or past it is not though the daemon's would list it; a socket with no range of its own takes the dump's.
func TestListenersEnclaveContainerUdpByItsOwnRange(t *testing.T) {
	udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	under := testListenersContainerSocket(udp, "0.0.0.0", 40000, 1, "game-server")
	under.EphemeralFirstPort = 45000
	past := testListenersContainerSocket(udp, "0.0.0.0", 30000, 2, "resolver")
	past.EphemeralFirstPort = 20000
	dumps := testListenersContainerSocket(udp, "0.0.0.0", 31000, 3, "streamer")
	dump := &sidecar.ListenersDump{EphemeralFirstPort: 32768, Sockets: []*sidecar.ListenersSocket{under, past, dumps}}
	list := sidecar.BuildListenersList(&sidecar.ListenersInputs{SidecarId: sidecar.NewId(), Now: sidecartest.DefaultClockStart(), Dump: dump},
		sidecar.DefaultListenersSettings())
	ports := []uint32{}
	for _, entry := range list.Own {
		ports = append(ports, entry.GetPort())
	}
	slices.Sort(ports)
	if !slices.Equal(ports, []uint32{31000, 40000}) {
		t.Fatalf("the container's UDP entries: %v", list.Own)
	}
}

// The enclave daemon's discoverer: its own sockets and the container's in one dump, each socket's owner asked of its own
// namespace's discoverer, the daemon's notices, and both closed with it. A failed dump of the container's namespace
// leaves the daemon's own sockets in the dump, logged once until the namespace dumps again; a cut of the daemon's own
// tables, or of the dump's context, cuts the dump.
func TestListenersEnclaveDiscovererJoinsTheDaemonsAndTheContainers(t *testing.T) {
	ctx := context.Background()
	own := newTestListenersDiscoverer()
	own.set([]*sidecar.ListenersSocket{testListenersSocket(5432, 1)}, nil)
	container := &testListenersContainer{pid: 100}
	namespaces := newTestListenersNamespaces(testListenersSocket(8000, 2))
	log := &testListenersEnclaveLog{}
	joined := sidecar.NewListenersEnclaveDiscovererForTest(own, sidecar.NewListenersContainerDiscovererForTest(container, namespaces.open), log)
	sockets, err := joined.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sockets) != 2 || sockets[0].ContainerAddress.IsValid() || sockets[1].ContainerAddress != testListenersContainerAddress {
		t.Fatalf("the joined dump: %+v", sockets)
	}
	if err := joined.Owners(ctx, sockets); err != nil {
		t.Fatal(err)
	}
	_, inner := namespaces.state(100)
	ownAsked, _ := own.record()
	innerAsked, _ := inner.record()
	if !slices.EqualFunc(ownAsked, [][]uint64{{1}}, slices.Equal) || !slices.EqualFunc(innerAsked, [][]uint64{{2}}, slices.Equal) {
		t.Fatalf("owners asked of the daemon %v, of the container %v", ownAsked, innerAsked)
	}
	if joined.EphemeralFirstPort() != 32768 {
		t.Error("the daemon's ephemeral range is not the joined discoverer's")
	}
	// the daemon's own notices and the container's both reach the joined discoverer's one channel
	notices := joined.Destroyed()
	if notices == nil {
		t.Fatal("the joined discoverer offers no notices")
	}
	own.destroyed <- struct{}{}
	testListenersExpectNotice(t, notices, "the daemon's own destroyed socket")
	inner.destroyed <- struct{}{}
	testListenersExpectNotice(t, notices, "the container's destroyed socket")
	if lines := log.taken(); len(lines) != 0 {
		t.Fatalf("dumps that read logged %q", lines)
	}
	// the container's namespace does not open: the daemon's own sockets alone, one line for both failures
	namespaces.refused[300] = true
	container.set(300, nil)
	for range 2 {
		sockets, err := joined.Dump(ctx)
		if err != nil {
			t.Fatalf("a failed dump of the container's namespace cut the daemon's own: %v", err)
		}
		if len(sockets) != 1 || sockets[0].Port != 5432 || sockets[0].ContainerAddress.IsValid() {
			t.Fatalf("the dump beside a failed container's: %+v", sockets)
		}
	}
	if lines := log.taken(); len(lines) != 1 || strings.Contains(lines[0], "8000") || strings.Contains(lines[0], testListenersContainerAddress.String()) {
		t.Fatalf("the failures logged %q", lines)
	}
	// a context that ended cuts the dump, the container's failing in it
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := joined.Dump(ended); err == nil {
		t.Fatal("a dump whose context ended passed")
	}
	// the container restarts: its sockets are back, one line for it
	container.set(400, nil)
	if sockets, err := joined.Dump(ctx); err != nil || len(sockets) != 2 || sockets[1].ContainerAddress != testListenersContainerAddress {
		t.Fatalf("the dump after a restart: %+v, %v", sockets, err)
	}
	if lines := log.taken(); len(lines) != 1 {
		t.Fatalf("the namespace's dumping again logged %q", lines)
	}
	// the daemon's own cut dump cuts the joined one
	own.set(nil, errors.New("cut"))
	if _, err := joined.Dump(ctx); err == nil {
		t.Fatal("a cut dump of the daemon's own tables passed")
	}
	if err := joined.Close(); err != nil {
		t.Fatal(err)
	}
	if !testListenersDiscovererClosed(own) {
		t.Fatal("the joined discoverer left the daemon's own discoverer open")
	}
	if _, last := namespaces.state(400); !testListenersDiscovererClosed(inner) || !testListenersDiscovererClosed(last) {
		t.Fatal("the joined discoverer left a namespace's discoverer open")
	}
}

// A Logger that keeps its lines, for the enclave discoverer's failures.
type testListenersEnclaveLog struct {
	stateLock sync.Mutex
	lines     []string
}

func (self *testListenersEnclaveLog) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

// The lines logged since the last take.
func (self *testListenersEnclaveLog) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lines := self.lines
	self.lines = nil
	return lines
}

func (self *testListenersEnclaveLog) Info(args ...any) {
	self.add(fmt.Sprint(args...))
}

func (self *testListenersEnclaveLog) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *testListenersEnclaveLog) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *testListenersEnclaveLog) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

func (self *testListenersEnclaveLog) V(level int32) sidecar.Verbose {
	return sidecar.NewNoopLogger().V(level)
}

// A live asker as a test sets it: each host's answer, every ask recorded.
type testListenersEnclaveAsker struct {
	stateLock sync.Mutex
	answers   map[sidecar.Id]*protocol.ListenersResult
	asked     map[sidecar.Id]bool
}

func (self *testListenersEnclaveAsker) Ask(ctx context.Context, hostId sidecar.Id, includeOwnView bool) (*protocol.ListenersResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked[hostId] = includeOwnView
	answer, ok := self.answers[hostId]
	if !ok {
		return nil, sidecar.ErrListenersDeviceNotFound
	}
	return answer, nil
}

// Who was asked, and with the own view or not.
func (self *testListenersEnclaveAsker) record() map[sidecar.Id]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	record := map[sidecar.Id]bool{}
	for hostId, includeOwnView := range self.asked {
		record[hostId] = includeOwnView
	}
	return record
}

// An enclave's live answer: its file, publishing nothing yet, and in its own view its container's sockets.
func testListenersEnclaveAnswer(t *testing.T, enclaveId sidecar.Id, now time.Time, settings *sidecar.ListenersSettings, entries ...*protocol.ListenersEntry) *protocol.ListenersResult {
	t.Helper()
	data, err := sidecar.MarshalListenersFile(&protocol.ListenersFile{V: sidecar.ListenersFileVersion, Sidecar: enclaveId.Bytes(), Updated: now.UnixMilli()}, settings)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.ListenersResult{File: data, OwnViewEntries: entries}
}

// A container socket's own-view entry, as an enclave answers its sponsor.
func testListenersContainerEntry(proto protocol.ListenersProtocol, port uint32, desc string) *protocol.ListenersEntry {
	return &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: proto, Port: port,
		Bind: testListenersContainerAddress.String(), Desc: desc, DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM,
		OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER}
}

// A sponsor's world: the view world's network with the member's agents' enclave and another member's, a tagged server
// the member sponsors that is no enclave, and a viewer that asks live.
type testListenersSponsorWorld struct {
	*testListenersViewWorld
	enclave, otherEnclave, sponsoredServer *sidecar.ListenersViewDevice
	asker                                  *testListenersEnclaveAsker
	viewer                                 *sidecar.ListenersViewer
}

func newTestListenersSponsorWorld(t *testing.T) *testListenersSponsorWorld {
	t.Helper()
	world := &testListenersSponsorWorld{testListenersViewWorld: newTestListenersViewWorld(t)}
	world.enclave = &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: "agents", PrivateName: "agents.net.ur.example",
		TagIds: []sidecar.Id{sidecar.NewId(), sidecar.NewId()}, SponsorId: world.member, Enclave: true, Address: netip.MustParseAddr("100.64.0.6")}
	world.otherEnclave = &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: "theirs", TagIds: []sidecar.Id{sidecar.NewId()},
		SponsorId: world.otherMember, Enclave: true, Address: netip.MustParseAddr("100.64.0.7")}
	world.sponsoredServer = &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: "ci", TagIds: []sidecar.Id{sidecar.NewId()},
		SponsorId: world.member, Address: netip.MustParseAddr("100.64.0.8")}
	world.network.config.Devices = append(world.network.config.Devices, world.enclave, world.otherEnclave, world.sponsoredServer)
	now := world.clock.Now()
	world.asker = &testListenersEnclaveAsker{asked: map[sidecar.Id]bool{}, answers: map[sidecar.Id]*protocol.ListenersResult{
		world.enclave.SidecarId: testListenersEnclaveAnswer(t, world.enclave.SidecarId, now, world.settings,
			testListenersContainerEntry(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 8000, "python3"),
			testListenersContainerEntry(protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP, 53, "dnsmasq")),
		world.laptop.SidecarId: testListenersEnclaveAnswer(t, world.laptop.SidecarId, now, world.settings),
	}}
	viewer, err := sidecar.NewListenersViewer(&sidecar.ListenersViewerArgs{
		ViewerId: func() (sidecar.Id, bool) { return world.phone.SidecarId, true },
		Settings: world.settings,
		Clock:    world.clock,
		Network:  world.network,
		Files:    world.files,
		Ask:      world.asker,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.viewer = viewer
	return world
}

// An own view is in no file, so a live answer's is held to an entry's checks as it is read: a hidden tls entry whose name
// leads to another site, a hidden socket name past its grammar, and an entry that names no address show nowhere, a
// container's own beside them as before.
func TestListenersLiveOwnViewIsHeldToAnEntrysChecks(t *testing.T) {
	world := newTestListenersSponsorWorld(t)
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	hidden := protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN
	tls := func(name string) *protocol.ListenersEntry {
		return &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, Proto: tcp, Port: 443, Name: name,
			Audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, OwnView: hidden}
	}
	unnamed := testListenersContainerEntry(tcp, 9000, "node")
	unnamed.Bind = "other.example"
	world.asker.answers[world.enclave.SidecarId] = testListenersEnclaveAnswer(t, world.enclave.SidecarId, world.clock.Now(), world.settings,
		testListenersContainerEntry(tcp, 8000, "python3"), tls("shop"), tls("other.example/shop#"), unnamed,
		&protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK, Proto: tcp, Name: "read:this", OwnView: hidden})
	if err := world.viewer.RefreshOwn(context.Background()); err != nil {
		t.Fatal(err)
	}
	view, err := world.viewer.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	shown := []string{}
	for _, entryView := range testListenersDeviceIn(t, view, world.enclave).Entries {
		shown = append(shown, entryView.Entry.GetName()+" "+entryView.Entry.GetBind())
	}
	slices.Sort(shown)
	if !slices.Equal(shown, []string{" " + testListenersContainerAddress.String(), "shop "}) {
		t.Errorf("the enclave's own view shows %q", shown)
	}
}

// §18's case: opening the section asks the person's own devices and the agents' enclaves they sponsor, never another
// member's enclave or a tagged server that is no enclave; the enclave's container sockets then show in its sponsor's
// view, `<container address>:<port>` with map it, only where the own view is asked for.
func TestListenersOpeningAsksTheSponsorsEnclaves(t *testing.T) {
	world := newTestListenersSponsorWorld(t)
	if err := world.viewer.RefreshOwn(context.Background()); err != nil {
		t.Fatal(err)
	}
	asked := world.asker.record()
	if len(asked) != 2 || !asked[world.laptop.SidecarId] || !asked[world.enclave.SidecarId] {
		t.Fatalf("opening asked %v", asked)
	}
	view, err := world.viewer.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	enclave := testListenersDeviceIn(t, view, world.enclave)
	if enclave.Group != sidecar.ListenersGroupTagged || len(enclave.Entries) != 2 {
		t.Fatalf("the enclave in its sponsor's view: %+v", enclave)
	}
	answer := sidecar.ListenersAppListOf(view, nil, &sidecar.ListenersAppListOptions{IncludeOwnView: true}, true, world.settings)
	var container *sidecar.ListenersAppEntry
	for _, device := range answer.Devices {
		if device.Sidecar == world.enclave.SidecarId.String() {
			for _, entry := range device.Entries {
				if entry.Port == 8000 {
					container = entry
				}
			}
		}
	}
	if container == nil || container.Address != "10.88.0.2:8000" || container.Badge != "map_it" || !container.MapIt || container.Desc != "python3" {
		t.Fatalf("the container's socket: %+v", container)
	}
	for _, device := range sidecar.ListenersAppListOf(view, nil, &sidecar.ListenersAppListOptions{}, true, world.settings).Devices {
		if device.Sidecar == world.enclave.SidecarId.String() && len(device.Entries) != 0 {
			t.Fatalf("the container's sockets shown without the own view: %+v", device.Entries)
		}
	}
}

// One root run a test answers: the enclave asked of, the command, and where its end goes.
type testListenersRootCall struct {
	enclaveId sidecar.Id
	argv      []string
	end       chan *sidecar.ListenersRootRun
}

// The sponsor's root session as a test drives it: each run reported, then held until the test ends it, as an expose
// waiting for its approval is.
type testListenersRootSession struct {
	calls chan *testListenersRootCall
}

func (self *testListenersRootSession) RunAsRoot(ctx context.Context, enclaveId sidecar.Id, argv []string) (*sidecar.ListenersRootRun, error) {
	call := &testListenersRootCall{enclaveId: enclaveId, argv: slices.Clone(argv), end: make(chan *sidecar.ListenersRootRun, 1)}
	self.calls <- call
	select {
	case run := <-call.end:
		return run, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A sponsor's component over the sponsor world, viewing as the member's phone and asking live.
func testListenersSponsorComponent(t *testing.T, world *testListenersSponsorWorld) *sidecar.ListenersComponent {
	t.Helper()
	component, err := sidecar.NewListenersComponent(&sidecar.ListenersComponentArgs{
		SidecarId:   func() (sidecar.Id, bool) { return world.phone.SidecarId, true },
		Clock:       world.clock,
		Store:       func() (sidecar.SidecarStore, error) { return testListenersAppStore(t), nil },
		ViewNetwork: world.network,
		ViewFiles:   world.files,
		Ask:         world.asker,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
	return component
}

// "map it" (D-LSTN-9): the person's own act alone; the address the enclave's live answer gave, none before one; no run
// where no root session is installed; then `ur bridge expose` on the enclave over the session, returning only once the
// expose ends, as its wait for the sponsor's approval does, and a failure where the expose failed.
func TestListenersMapRunsTheExposeOverTheRootSession(t *testing.T) {
	world := newTestListenersSponsorWorld(t)
	component := testListenersSponsorComponent(t, world)
	ctx := context.Background()
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	session := &testListenersRootSession{calls: make(chan *testListenersRootCall, 4)}
	enclaveId := world.enclave.SidecarId
	if _, err := component.Map(ctx, sidecar.SidecarActConfirmed, false, enclaveId, tcp, 8000, session); !errors.Is(err, sidecar.ErrListenersMapNoEntry) {
		t.Fatalf("before the enclave answered: %v", err)
	}
	viewer, err := component.Viewer()
	if err != nil {
		t.Fatal(err)
	}
	if err := viewer.Refresh(ctx, enclaveId); err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		origin  sidecar.SidecarActOrigin
		harness bool
	}{{origin: sidecar.SidecarActUnconfirmed}, {origin: sidecar.SidecarActMcp}, {origin: sidecar.SidecarActHook}, {origin: sidecar.SidecarActConfirmed, harness: true}} {
		if _, err := component.Map(ctx, refused.origin, refused.harness, enclaveId, tcp, 8000, session); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("%v under a harness %t: %v", refused.origin, refused.harness, err)
		}
	}
	if _, err := component.Map(ctx, sidecar.SidecarActConfirmed, false, enclaveId, tcp, 8000, nil); !errors.Is(err, sidecar.ErrListenersMapUnavailable) {
		t.Errorf("no root session: %v", err)
	}
	if _, err := component.Map(ctx, sidecar.SidecarActConfirmed, false, enclaveId, tcp, 9999, session); !errors.Is(err, sidecar.ErrListenersMapNoEntry) {
		t.Errorf("a port the container does not listen on: %v", err)
	}
	if len(session.calls) != 0 {
		t.Fatal("a refused map ran a command")
	}

	type mapped struct {
		run *sidecar.ListenersRootRun
		err error
	}
	done := make(chan mapped, 1)
	go func() {
		run, err := component.Map(ctx, sidecar.SidecarActConfirmed, false, enclaveId, tcp, 8000, session)
		done <- mapped{run: run, err: err}
	}()
	call := <-session.calls
	if call.enclaveId != enclaveId || !slices.Equal(call.argv, []string{"ur", "bridge", "expose", ":8000=10.88.0.2:8000"}) {
		t.Fatalf("the run: %v on %s", call.argv, call.enclaveId)
	}
	// the expose waits for the sponsor's approval, and so does the map
	select {
	case result := <-done:
		t.Fatalf("the map ended before its expose: %+v", result)
	default:
	}
	call.end <- &sidecar.ListenersRootRun{Output: "exposed    100.64.0.6:8000, rule cc03"}
	if result := <-done; result.err != nil || result.run.ExitCode != 0 {
		t.Fatalf("the map: %+v", result)
	}

	// a UDP socket's expose names --udp; an expose that fails fails the map
	go func() {
		run, err := component.Map(ctx, sidecar.SidecarActConfirmed, false, enclaveId, udp, 53, session)
		done <- mapped{run: run, err: err}
	}()
	call = <-session.calls
	if !slices.Equal(call.argv, []string{"ur", "bridge", "expose", ":53=10.88.0.2:53", "--udp"}) {
		t.Fatalf("the UDP run: %v", call.argv)
	}
	call.end <- &sidecar.ListenersRootRun{ExitCode: 1, Output: "approval 0a is still pending"}
	if result := <-done; !errors.Is(result.err, sidecar.ErrListenersMapFailed) || result.run.ExitCode != 1 {
		t.Fatalf("a failed expose: %+v", result)
	}
}

// The map ends with its incarnation (§26.4's Enclaves): the enclave's file lists its map while the incarnation stands,
// and once the incarnation leaves the network's standing sidecars its list goes from its sponsor's view, map and all.
func TestListenersEnclaveMapEndsWithItsIncarnation(t *testing.T) {
	world := newTestListenersSponsorWorld(t)
	now := world.clock.Now()
	mapEntry := &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
		Port: 8000, Target: "10.88.0.2:8000", Desc: "python3", DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_TARGET_PROGRAM}
	world.files.write(world.enclave.SidecarId, world.enclave.SidecarId, world.file(world.enclave, now, 0, mapEntry))
	view, err := world.viewer.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if enclave := testListenersDeviceIn(t, view, world.enclave); len(enclave.Entries) != 1 || enclave.Entries[0].Entry.GetKind() != protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP ||
		enclave.Entries[0].Endpoint != "100.64.0.6:8000" {
		t.Fatalf("the enclave's map: %+v", enclave)
	}
	// the incarnation ends: its admission no longer stands in the config
	world.network.stateLock.Lock()
	world.network.config.Devices = slices.DeleteFunc(slices.Clone(world.network.config.Devices), func(device *sidecar.ListenersViewDevice) bool {
		return device.SidecarId == world.enclave.SidecarId
	})
	world.network.stateLock.Unlock()
	view, err = world.viewer.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range view.Devices {
		if device.SidecarId == world.enclave.SidecarId {
			t.Fatalf("an ended incarnation's map still shows: %+v", device)
		}
	}
}
