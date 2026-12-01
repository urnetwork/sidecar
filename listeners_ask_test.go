//go:build !ios_extension && !sidecar_http && !js

// The live ask's host and its wire (LSTN-M13-12; DESIGN-COMPUTE §26.8, D-LSTN-7, D-PROTO-18): who the host answers and
// whom it gives its own view, over §8.5's consent on the ACL fixture's cast; the refusals, none saying what is hidden;
// each asker's interval on a fake clock; the answer held to the asker's reassembly bound; the ask riding control-class
// contracts both ways through two real dispatchers; and no edge taking either type.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
)

// The cast's state with the rows the rights table adds: a member's ephemeral and parked devices, a suspended one, a
// device whose not_after has passed, and a tagged sidecar the other member sponsors.
type testListenersAskCast struct {
	*aclStatementCast
	state          *AclState
	ephemeral      Id
	parked         Id
	suspended      Id
	expired        Id
	strangerAgent  Id
	orphanedAgent  Id
	expiredAtMs    int64
	unknownSidecar Id
}

func newTestListenersAskCast(t *testing.T) *testListenersAskCast {
	t.Helper()
	cast := &testListenersAskCast{aclStatementCast: newAclStatementCast(), unknownSidecar: NewId()}
	fixture := cast.fixture
	cast.ephemeral = fixture.device(cast.member, cast.laptop.Bytes())
	fixture.admission(cast.ephemeral).Ephemeral = true
	fixture.admission(cast.ephemeral).Row.Ephemeral = true
	cast.parked = fixture.device(cast.member, cast.laptop.Bytes())
	fixture.view.parked[cast.parked] = true
	cast.suspended = fixture.device(cast.member, cast.laptop.Bytes())
	fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{
		Subject: cast.suspended.Bytes(), SuspendId: aclTestSuspendId("listeners"), SignerClass: AclSuspendClassAdmin,
		Signer: cast.adminDevice.Bytes(), At: fixture.next(),
	})
	cast.expiredAtMs = time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	cast.expired = fixture.agent(cast.member, fixture.tag(cast.member))
	fixture.admission(cast.expired).Row.NotAfter = cast.expiredAtMs
	cast.strangerAgent = fixture.agent(cast.strangerUser, fixture.tag(cast.strangerUser))
	// a tagged sidecar whose sponsor the rows no longer hold
	cast.orphanedAgent = fixture.agent(NewId(), fixture.tag(cast.member))
	delete(fixture.view.sponsors, cast.orphanedAgent)
	cast.state = fixture.state(t)
	return cast
}

// The authority over the cast's state.
func (self *testListenersAskCast) authority() *listenersAclAskAuthority {
	return &listenersAclAskAuthority{acl: func() (*AclState, error) { return self.state, nil }}
}

// §26.8's answer row, who stands and who sees a host's own view: every admitted sidecar of the network stands, the
// ephemeral, tagged and read_only ones among them, and none revoked, parked, suspended or past its not_after; the own
// view goes only to a consented device of an untagged host's member, or of a tagged host's sponsor.
func TestListenersAskRightsByAsker(t *testing.T) {
	cast := newTestListenersAskCast(t)
	authority := cast.authority()
	now := time.UnixMilli(cast.expiredAtMs)
	cases := []struct {
		name    string
		host    Id
		asker   Id
		stands  bool
		ownView bool
	}{
		// the member's laptop, an untagged desktop
		{name: "the member's other device", host: cast.laptop, asker: cast.phone, stands: true, ownView: true},
		{name: "another member's device", host: cast.laptop, asker: cast.stranger, stands: true},
		{name: "the owner's device", host: cast.laptop, asker: cast.ownerDevice, stands: true},
		{name: "a tagged agent the member sponsors", host: cast.laptop, asker: cast.agent, stands: true},
		{name: "another member's tagged agent", host: cast.laptop, asker: cast.strangerAgent, stands: true},
		{name: "an admin's read_only device", host: cast.laptop, asker: cast.pageWorker, stands: true},
		{name: "the member's ephemeral device", host: cast.laptop, asker: cast.ephemeral, stands: true},
		{name: "the member's revoked device", host: cast.laptop, asker: cast.revoked},
		{name: "the member's parked device", host: cast.laptop, asker: cast.parked},
		{name: "the member's suspended device", host: cast.laptop, asker: cast.suspended},
		{name: "the member's agent past its not_after", host: cast.laptop, asker: cast.expired},
		{name: "a sidecar the network never admitted", host: cast.laptop, asker: cast.unknownSidecar},
		// a tagged host the member sponsors
		{name: "the sponsor's laptop", host: cast.agent, asker: cast.laptop, stands: true, ownView: true},
		{name: "the sponsor's second device", host: cast.agent, asker: cast.phone, stands: true, ownView: true},
		{name: "another member's device, of a tagged host", host: cast.agent, asker: cast.stranger, stands: true},
		{name: "a tagged stranger", host: cast.agent, asker: cast.strangerAgent, stands: true},
		{name: "the sponsor's ephemeral device", host: cast.agent, asker: cast.ephemeral, stands: true},
		// a tagged host whose sponsor is gone shows its own view to no one
		{name: "an orphaned agent's would-be sponsor", host: cast.orphanedAgent, asker: cast.laptop, stands: true},
		// a host never shows its own view to itself over the ask
		{name: "the host itself", host: cast.laptop, asker: cast.laptop, stands: true},
	}
	for _, c := range cases {
		stands, err := authority.Stands(c.asker, now)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if stands != c.stands {
			t.Errorf("%s stands %t, want %t", c.name, stands, c.stands)
		}
		if ownView := authority.SeesOwnView(c.asker, c.host); ownView != c.ownView {
			t.Errorf("%s sees the own view %t, want %t", c.name, ownView, c.ownView)
		}
	}
	// no state, no answer: the closed direction
	none := &listenersAclAskAuthority{acl: func() (*AclState, error) { return nil, ErrListenersNoState }}
	if stands, err := none.Stands(cast.phone, now); stands || !errors.Is(err, ErrListenersNoState) {
		t.Errorf("with no state: %t %v", stands, err)
	}
	if none.SeesOwnView(cast.phone, cast.laptop) {
		t.Error("an own view with no state")
	}
}

// A host's list in the ask tests: one listed socket, and in its own view a loopback socket and a hidden one.
func testListenersAskList(hostId Id, updated time.Time) *ListenersList {
	return &ListenersList{
		File: &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: hostId.Bytes(), Updated: updated.UnixMilli(), Entries: []*protocol.ListenersEntry{{
			Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: 5432, Bind: "0.0.0.0", Desc: "postgres", DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM,
		}}},
		Own: []*protocol.ListenersEntry{{
			Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: 6379, Bind: "127.0.0.1", Desc: "redis-server", DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM,
			OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK,
		}, {
			Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: 8080, Bind: "0.0.0.0", Desc: "node", DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM,
			OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN,
		}},
	}
}

// A host's ask server in a test: its dump answers the list it holds, counted, or err.
type testListenersAskHost struct {
	t      *testing.T
	hostId Id
	clock  *testEnvelopeClock
	server *ListenersAskServer

	stateLock sync.Mutex
	list      *ListenersList
	err       error
	dumps     int
}

func newTestListenersAskHost(t *testing.T, hostId Id, authority ListenersAskAuthority) *testListenersAskHost {
	t.Helper()
	host := &testListenersAskHost{t: t, hostId: hostId, clock: newTestEnvelopeClock()}
	host.list = testListenersAskList(hostId, host.clock.Now())
	server, err := NewListenersAskServer(&ListenersAskServerArgs{
		HostId: func() (Id, bool) { return hostId, true },
		Dump: func(ctx context.Context) (*ListenersList, error) {
			host.stateLock.Lock()
			defer host.stateLock.Unlock()
			host.dumps += 1
			return host.list, host.err
		},
		Authority: authority,
		Clock:     host.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	host.server = server
	return host
}

// The number of dumps so far.
func (self *testListenersAskHost) dumpCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dumps
}

// The host's answer to askerId's ask of scope, including its own view where ownView, held to maxByteCount.
func (self *testListenersAskHost) ask(askerId Id, scope Id, ownView bool, maxByteCount uint32) (*protocol.ListenersResult, error) {
	self.t.Helper()
	body, err := proto.Marshal(&protocol.ListenersRequest{DeviceScope: scope.Bytes(), IncludeOwnView: ownView})
	if err != nil {
		self.t.Fatal(err)
	}
	response, err := self.server.handle(context.Background(), &SubprotocolRequest{
		SourceId:    NewId(),
		Peer:        &SubprotocolPeerIdentity{SidecarId: askerId, MaxBodyByteCount: maxByteCount},
		MessageType: protocol.MessageType_LISTENERS,
		Body:        body,
	})
	if err != nil {
		return nil, err
	}
	result := &protocol.ListenersResult{}
	if err := proto.Unmarshal(response, result); err != nil {
		self.t.Fatal(err)
	}
	return result, nil
}

// The ports an answer's own view carries.
func testListenersAskOwnPorts(result *protocol.ListenersResult) []uint32 {
	ports := []uint32{}
	for _, entry := range result.GetOwnViewEntries() {
		ports = append(ports, entry.GetPort())
	}
	return ports
}

// §26.8's answer: every standing asker gets the list as the host would publish it; the own view, its loopback and
// hidden entries, goes only to the host's person's consented devices that ask for it, or a tagged host's sponsor's,
// and an asker refused it gets the published list alone with no error.
func TestListenersAskAnswersTheOwnViewOnlyToTheHostsPerson(t *testing.T) {
	cast := newTestListenersAskCast(t)
	for _, c := range []struct {
		name    string
		host    Id
		asker   Id
		ask     bool
		ownView bool
	}{
		{name: "the member's other device", host: cast.laptop, asker: cast.phone, ask: true, ownView: true},
		{name: "the member's other device, not asking", host: cast.laptop, asker: cast.phone},
		{name: "another member's device", host: cast.laptop, asker: cast.stranger, ask: true},
		{name: "the sponsor of a tagged host", host: cast.agent, asker: cast.laptop, ask: true, ownView: true},
		{name: "a tagged stranger", host: cast.agent, asker: cast.strangerAgent, ask: true},
	} {
		host := newTestListenersAskHost(t, c.host, cast.authority())
		result, err := host.ask(c.asker, c.host, c.ask, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		file, err := ParseListenersFile(result.GetFile(), c.host, DefaultListenersSettings())
		if err != nil {
			t.Fatalf("%s: the file does not parse for the host: %v", c.name, err)
		}
		if len(file.GetEntries()) != 1 || file.GetEntries()[0].GetPort() != 5432 {
			t.Errorf("%s: the file %v", c.name, file)
		}
		wantOwn := []uint32{}
		if c.ownView {
			wantOwn = []uint32{6379, 8080}
		}
		if own := testListenersAskOwnPorts(result); !slices.Equal(own, wantOwn) {
			t.Errorf("%s: the own view %v, want %v", c.name, own, wantOwn)
		}
		for _, entry := range result.GetOwnViewEntries() {
			if entry.GetOwnView() == protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED {
				t.Errorf("%s: an own-view entry with no reason: %v", c.name, entry)
			}
		}
		if counts := host.server.Counts(); (counts.OwnViews == 1) != c.ownView || counts.Dumped != 1 || counts.Refused != 0 {
			t.Errorf("%s: counts %+v", c.name, counts)
		}
	}
}

// A withheld host answers withheld with no entries, as it publishes, and still gives its person's devices its own view.
func TestListenersAskAnswersAWithheldHostAsItPublishes(t *testing.T) {
	cast := newTestListenersAskCast(t)
	host := newTestListenersAskHost(t, cast.laptop, cast.authority())
	func() {
		host.stateLock.Lock()
		defer host.stateLock.Unlock()
		host.list.File = &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: cast.laptop.Bytes(), Updated: host.clock.Now().UnixMilli(),
			Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE}
	}()
	for _, asker := range []Id{cast.phone, cast.stranger} {
		result, err := host.ask(asker, cast.laptop, true, 0)
		if err != nil {
			t.Fatal(err)
		}
		file, err := ParseListenersFile(result.GetFile(), cast.laptop, DefaultListenersSettings())
		if err != nil {
			t.Fatal(err)
		}
		if file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE || len(file.GetEntries()) != 0 {
			t.Errorf("a withheld host answered %v", file)
		}
		if own := testListenersAskOwnPorts(result); (asker == cast.phone) != (len(own) == 2) {
			t.Errorf("own view %v for %s", own, asker)
		}
	}
}

// The ask's refusals: no verified peer, a body that does not read, a scope naming another device and an asker that
// does not stand are refused, and none dumps; no identity or state here, and a dump that fails, answer UNAVAILABLE.
func TestListenersAskRefusals(t *testing.T) {
	cast := newTestListenersAskCast(t)
	host := newTestListenersAskHost(t, cast.laptop, cast.authority())
	code := func(err error) protocol.ErrorCode {
		var subprotocolError *SubprotocolError
		if !errors.As(err, &subprotocolError) {
			t.Fatalf("not a subprotocol error: %v", err)
		}
		return subprotocolError.Code
	}
	if _, err := host.server.handle(context.Background(), &SubprotocolRequest{Body: []byte{}}); code(err) != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Errorf("no verified peer: %v", err)
	}
	garbage := &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: cast.phone}, Body: []byte{0xff, 0xff, 0xff}}
	if _, err := host.server.handle(context.Background(), garbage); code(err) != protocol.ErrorCode_ERR_INVALID_ARGUMENT {
		t.Errorf("a body that does not read: %v", err)
	}
	if _, err := host.ask(cast.phone, cast.phone, true, 0); code(err) != protocol.ErrorCode_ERR_NOT_FOUND {
		t.Errorf("another device's scope: %v", err)
	}
	if _, err := host.ask(cast.phone, Id{}, true, 0); code(err) != protocol.ErrorCode_ERR_NOT_FOUND {
		t.Errorf("an empty scope: %v", err)
	}
	for _, asker := range []Id{cast.revoked, cast.parked, cast.suspended, cast.unknownSidecar} {
		if _, err := host.ask(asker, cast.laptop, true, 0); code(err) != protocol.ErrorCode_ERR_PERMISSION_DENIED {
			t.Errorf("an asker that does not stand: %v", err)
		}
	}
	if count := host.dumpCount(); count != 0 {
		t.Errorf("%d dumps for refused asks", count)
	}
	if counts := host.server.Counts(); counts.Refused != 8 || counts.Dumped != 0 {
		t.Errorf("counts %+v", counts)
	}

	// no verified state here
	noState := newTestListenersAskHost(t, cast.laptop, &listenersAclAskAuthority{acl: func() (*AclState, error) { return nil, ErrListenersNoState }})
	if _, err := noState.ask(cast.phone, cast.laptop, false, 0); code(err) != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Errorf("no state: %v", err)
	}
	// a dump that fails, as with no host bound, keeps no interval: the next ask dumps again
	func() {
		host.stateLock.Lock()
		defer host.stateLock.Unlock()
		host.err = ErrListenersUnbound
	}()
	for range 2 {
		if _, err := host.ask(cast.phone, cast.laptop, false, 0); code(err) != protocol.ErrorCode_ERR_UNAVAILABLE {
			t.Errorf("a failed dump: %v", err)
		}
	}
	if count := host.dumpCount(); count != 2 {
		t.Errorf("%d dumps after two failed asks", count)
	}
	// no identity yet
	server, err := NewListenersAskServer(&ListenersAskServerArgs{
		HostId:    func() (Id, bool) { return Id{}, false },
		Dump:      func(ctx context.Context) (*ListenersList, error) { return nil, ErrListenersUnbound },
		Authority: cast.authority(),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := proto.Marshal(&protocol.ListenersRequest{DeviceScope: cast.laptop.Bytes()})
	if _, err := server.handle(context.Background(), &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: cast.phone}, Body: body}); code(err) != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Errorf("no identity: %v", err)
	}
}

// §26.8's interval: each asker is answered from a dump of its own at most once an AskMinInterval, a repeat inside it
// from the newest list a dump gave, another asker's newer one included; past it the asker's next ask dumps again.
func TestListenersAskAnswersEachAskerFromADumpOnceAnInterval(t *testing.T) {
	cast := newTestListenersAskCast(t)
	host := newTestListenersAskHost(t, cast.laptop, cast.authority())
	interval := host.server.settings.AskMinInterval
	setPort := func(port uint32) {
		host.stateLock.Lock()
		defer host.stateLock.Unlock()
		list := testListenersAskList(cast.laptop, host.clock.Now())
		list.File.Entries[0].Port = port
		host.list = list
	}
	answered := func(asker Id) uint32 {
		t.Helper()
		result, err := host.ask(asker, cast.laptop, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		file, err := ParseListenersFile(result.GetFile(), cast.laptop, DefaultListenersSettings())
		if err != nil {
			t.Fatal(err)
		}
		return file.GetEntries()[0].GetPort()
	}
	if port := answered(cast.phone); port != 5432 || host.dumpCount() != 1 {
		t.Fatalf("the first ask: %d, %d dumps", port, host.dumpCount())
	}
	// the host's list changes; the phone's repeat inside the interval is answered from its last answer, no dump
	setPort(5433)
	host.clock.Advance(interval - time.Millisecond)
	if port := answered(cast.phone); port != 5432 || host.dumpCount() != 1 {
		t.Fatalf("a repeat inside the interval: %d, %d dumps", port, host.dumpCount())
	}
	// another asker dumps at once, and the phone's next repeat takes that newer list, still with no dump of its own
	if port := answered(cast.stranger); port != 5433 || host.dumpCount() != 2 {
		t.Fatalf("another asker: %d, %d dumps", port, host.dumpCount())
	}
	if port := answered(cast.phone); port != 5433 || host.dumpCount() != 2 {
		t.Fatalf("a repeat after another's dump: %d, %d dumps", port, host.dumpCount())
	}
	// once the interval has passed since its own dump, the phone's ask dumps again
	setPort(5434)
	host.clock.Advance(time.Millisecond)
	if port := answered(cast.phone); port != 5434 || host.dumpCount() != 3 {
		t.Fatalf("past the interval: %d, %d dumps", port, host.dumpCount())
	}
	if counts := host.server.Counts(); counts.Dumped != 3 || counts.Repeated != 2 {
		t.Errorf("counts %+v", counts)
	}
}

// §26.8's bounds: an answer is held to the asker's reassembly bound, own-view entries past it left out from the last, and
// a file that alone passes it answers RESOURCE_EXHAUSTED.
func TestListenersAskHeldToTheAskersBound(t *testing.T) {
	cast := newTestListenersAskCast(t)
	host := newTestListenersAskHost(t, cast.laptop, cast.authority())
	whole, err := host.ask(cast.phone, cast.laptop, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	wholeByteCount := proto.Size(whole)
	lastByteCount := proto.Size(whole.GetOwnViewEntries()[1])
	// a bound one byte short of the whole answer drops the last own-view entry alone
	cut, err := host.ask(cast.phone, cast.laptop, true, uint32(wholeByteCount-1))
	if err != nil {
		t.Fatal(err)
	}
	if own := testListenersAskOwnPorts(cut); !slices.Equal(own, []uint32{6379}) || proto.Size(cut) != wholeByteCount-lastByteCount-2 {
		t.Errorf("held to one byte short: %v, %d bytes", own, proto.Size(cut))
	}
	if exact, err := host.ask(cast.phone, cast.laptop, true, uint32(wholeByteCount)); err != nil || len(exact.GetOwnViewEntries()) != 2 {
		t.Errorf("held to the whole answer's size: %v %v", exact, err)
	}
	// a file that alone passes the bound
	fileOnly := proto.Size(&protocol.ListenersResult{File: whole.GetFile()})
	var subprotocolError *SubprotocolError
	if _, err := host.ask(cast.stranger, cast.laptop, false, uint32(fileOnly-1)); !errors.As(err, &subprotocolError) ||
		subprotocolError.Code != protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED {
		t.Errorf("a file past the bound: %v", err)
	}
}

// The live ask rides the control-class contract both ways (D-PROTO-18): a viewer the policy keeps from the host asks,
// the host's dispatcher passes LISTENERS on control, and the viewer's passes LISTENERS_RESULT back; the answer is
// taken only from the asked device's peer.
func TestListenersAskRidesTheControlClass(t *testing.T) {
	cast := newTestListenersAskCast(t)
	pair := newTestRpcPair(t)
	askerIdentity := newTestRpcIdentity()
	askerIdentity.sidecarId = cast.stranger
	hostIdentity := newTestRpcIdentity()
	hostIdentity.sidecarId = cast.laptop
	asker := pair.add(askerIdentity, nil)
	hostSide := pair.add(hostIdentity, nil)
	asker.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	hostSide.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	host := newTestListenersAskHost(t, cast.laptop, cast.authority())
	if err := host.server.attach(t.Context(), hostSide.subprotocol); err != nil {
		t.Fatal(err)
	}
	resolve := func(ctx context.Context) (Id, error) { return Id(hostSide.clientId), nil }
	result, err := askListenersHost(t.Context(), asker.subprotocol, resolve, cast.laptop, true, DefaultListenersSettings().AskTimeout)
	if err != nil {
		t.Fatalf("the ask on control: %v", err)
	}
	file, err := ParseListenersFile(result.GetFile(), cast.laptop, DefaultListenersSettings())
	if err != nil || len(file.GetEntries()) != 1 || len(result.GetOwnViewEntries()) != 0 {
		t.Fatalf("the answer on control: %v %v %v", file, result.GetOwnViewEntries(), err)
	}
	if refused := hostSide.subprotocol.stats.contractClassRefusedCount.Load() + asker.subprotocol.stats.contractClassRefusedCount.Load(); refused != 0 {
		t.Errorf("%d refused at step 6", refused)
	}
	// a device that is not the one asked: its peer names another sidecar
	if _, err := askListenersHost(t.Context(), asker.subprotocol, resolve, cast.phone, true, DefaultListenersSettings().AskTimeout); !errors.Is(err, errListenersAskPeer) {
		t.Errorf("an answer from another sidecar's client: %v", err)
	}
}

// LISTENERS and LISTENERS_RESULT pass only between sidecars of one network: no Service-mode source, an edge or a share's
// path, may send either to a sidecar or an edge, and a sidecar sends neither to an edge.
func TestListenersAskIsSidecarOnly(t *testing.T) {
	ask := uint32(protocol.MessageType_LISTENERS)
	result := uint32(protocol.MessageType_LISTENERS_RESULT)
	for _, role := range []SubprotocolRole{SubprotocolRoleSidecar, SubprotocolRoleEdge} {
		if serviceMessageAdmits(role, ask, 0) || serviceMessageAdmits(role, result, EnvelopeFlagResponse) {
			t.Errorf("a Service-mode source may send the live ask to role %v", role)
		}
		if provideModeAdmits(role, connectprotocol.ProvideMode_FriendsAndFamily, ask, 0) {
			t.Errorf("a share's path may send the live ask to role %v", role)
		}
	}
	if edgeMessageType(protocol.MessageType_LISTENERS) || edgeMessageType(protocol.MessageType_LISTENERS_RESULT) {
		t.Error("a sidecar may send the live ask to an edge")
	}
	pair := newTestRpcPair(t)
	side := pair.add(nil, nil)
	body, _ := proto.Marshal(&protocol.ListenersRequest{})
	_, err := side.subprotocol.Call(t.Context(), NewId(), protocol.MessageType_LISTENERS, body, &CallOptions{Edge: true})
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_INVALID_ARGUMENT {
		t.Errorf("a call of the live ask marked for an edge: %v", err)
	}
}
