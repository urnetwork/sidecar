//go:build !ios_extension && !sidecar_http && !js

// FS-148's listeners clause (storage-listeners-community; DESIGN §8's D-ACL-28 and D-ACL-29, §6.4's Local stores,
// DESIGN-COMPUTE §26.8's Community island row, D-LSTN-14; listeners_ask.go's other, paired, asker and viewer rows): a
// Community host classes an asker by its own store, another island's device an other client of the network and an
// admission that no longer stands refused; a restricted peer gets the file and asker_view alone, never the own view,
// whatever it asks, and a non-client nothing; a paired device gets asker_view, and its own view only as the host's
// member's; off Community nothing changes; over two real dispatchers the asker takes the host as a restricted peer;
// the other client's badges follow the listener rules every client of the network is given; and the viewer shows
// another island's device by its answer alone, its address checked as the host's derivation, routed only while the
// answer is held and dropped with the last view.

package sidecar

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The ask cast with the admissions Community adds (D-ACL-29): a device the host's island admits paired under the
// laptop's member, one under the other member, and a paired one revoked.
type testListenersAskCommunityCast struct {
	*testListenersAskCast
	pairedMine     Id
	pairedStranger Id
	pairedRevoked  Id
}

func newTestListenersAskCommunityCast(t *testing.T) *testListenersAskCommunityCast {
	t.Helper()
	cast := &testListenersAskCommunityCast{testListenersAskCast: newTestListenersAskCast(t)}
	fixture := cast.fixture
	paired := func(memberId Id, signer Id) Id {
		sidecarId := fixture.device(memberId, signer.Bytes())
		fixture.admission(sidecarId).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
		return sidecarId
	}
	cast.pairedMine = paired(cast.member, cast.laptop)
	cast.pairedStranger = paired(cast.strangerUser, cast.stranger)
	cast.pairedRevoked = paired(cast.member, cast.laptop)
	fixture.admission(cast.pairedRevoked).Row.RevokedAt = fixture.next()
	cast.state = fixture.state(t)
	return cast
}

// The other row's and the paired row's classes (listenersAskOutside): a sidecar the host's store never admitted is an
// other client of the network; an admission that does not stand gets nothing, a paired one revoked among them; a
// standing bit-5 admission is paired, and any other standing one inside. A paired device sees the host's own view
// only as the device of the member whose devices see it, never by consent, which no paired device holds.
func TestListenersAskRestrictedClassesAskersByTheHostsStore(t *testing.T) {
	cast := newTestListenersAskCommunityCast(t)
	authority := cast.authority()
	now := time.UnixMilli(cast.expiredAtMs)
	for _, c := range []struct {
		name  string
		asker Id
		class ListenersAskerClass
	}{
		{name: "another island's device, which the store never admitted", asker: cast.unknownSidecar, class: ListenersAskerOther},
		{name: "the member's other device", asker: cast.phone, class: ListenersAskerInside},
		{name: "another member's device", asker: cast.stranger, class: ListenersAskerInside},
		{name: "a tagged agent", asker: cast.agent, class: ListenersAskerInside},
		{name: "an ephemeral device", asker: cast.ephemeral, class: ListenersAskerInside},
		{name: "a device paired under the member", asker: cast.pairedMine, class: ListenersAskerPaired},
		{name: "a device paired under another member", asker: cast.pairedStranger, class: ListenersAskerPaired},
		{name: "a paired device revoked", asker: cast.pairedRevoked, class: ListenersAskerRefused},
		{name: "a revoked device", asker: cast.revoked, class: ListenersAskerRefused},
		{name: "a parked device", asker: cast.parked, class: ListenersAskerRefused},
		{name: "a suspended device", asker: cast.suspended, class: ListenersAskerRefused},
		{name: "an agent past its not_after", asker: cast.expired, class: ListenersAskerRefused},
	} {
		class, err := authority.Outside(c.asker, now)
		if err != nil || class != c.class {
			t.Errorf("%s: %d, %v; want %d", c.name, class, err, c.class)
		}
	}
	for _, c := range []struct {
		name    string
		asker   Id
		host    Id
		ownView bool
	}{
		{name: "paired under the laptop's member", asker: cast.pairedMine, host: cast.laptop, ownView: true},
		{name: "paired under the sponsor of a tagged host", asker: cast.pairedMine, host: cast.agent, ownView: true},
		{name: "paired under another member", asker: cast.pairedStranger, host: cast.laptop},
		{name: "paired and revoked", asker: cast.pairedRevoked, host: cast.laptop},
		{name: "a device the store admits unpaired", asker: cast.phone, host: cast.laptop},
		{name: "another island's device", asker: cast.unknownSidecar, host: cast.laptop},
		{name: "the host itself", asker: cast.laptop, host: cast.laptop},
	} {
		if ownView := authority.PairedSeesOwnView(c.asker, c.host); ownView != c.ownView {
			t.Errorf("%s: paired own view %t, want %t", c.name, ownView, c.ownView)
		}
	}
	if authority.SeesOwnView(cast.pairedMine, cast.laptop) {
		t.Error("a paired device consented for its member")
	}
	none := &listenersAclAskAuthority{acl: func() (*AclState, error) { return nil, ErrListenersNoState }}
	if class, err := none.Outside(cast.unknownSidecar, now); class != ListenersAskerRefused || !errors.Is(err, ErrListenersNoState) {
		t.Errorf("with no state: %d %v", class, err)
	}
	if none.PairedSeesOwnView(cast.pairedMine, cast.laptop) {
		t.Error("a paired own view with no state")
	}
}

// A Community host's ask server in a test: the ask host's, its Community predicate a switch, and its asker_view a fixed
// one, each question kept.
type testListenersAskCommunityHost struct {
	*testListenersAskHost
	community atomic.Bool

	viewLock  sync.Mutex
	viewErr   error
	questions []*ListenersAskerQuestion
}

func newTestListenersAskCommunityHost(t *testing.T, hostId Id, authority ListenersAskAuthority) *testListenersAskCommunityHost {
	t.Helper()
	host := &testListenersAskCommunityHost{testListenersAskHost: newTestListenersAskHost(t, hostId, authority)}
	host.community.Store(true)
	host.server.args.Community = host.community.Load
	host.server.args.AskerView = func(ctx context.Context, question *ListenersAskerQuestion) (*protocol.ListenersAskerView, error) {
		host.viewLock.Lock()
		defer host.viewLock.Unlock()
		host.questions = append(host.questions, question)
		if host.viewErr != nil {
			return nil, host.viewErr
		}
		return testListenersAskerViewOf(len(question.File.GetEntries())), nil
	}
	return host
}

// A host's asker_view in a test: an address, a derivation, a private name and a reachable badge each of count entries.
func testListenersAskerViewOf(count int) *protocol.ListenersAskerView {
	view := &protocol.ListenersAskerView{OverlayAddress: "100.65.1.2", DerivationI: 3, PrivateName: "laptop.home.ur.example"}
	for range count {
		view.Badges = append(view.Badges, &protocol.ListenersAskerBadge{
			Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_REACHABLE, Admits: protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_LISTENERS_RULE,
		})
	}
	return view
}

// The questions asked of the asker_view so far.
func (self *testListenersAskCommunityHost) asked() []*ListenersAskerQuestion {
	self.viewLock.Lock()
	defer self.viewLock.Unlock()
	return slices.Clone(self.questions)
}

// The host's answer to peer's ask of the host, including its own view where ownView.
func (self *testListenersAskCommunityHost) askAs(peer *SubprotocolPeerIdentity, ownView bool) (*protocol.ListenersResult, error) {
	self.t.Helper()
	body, err := proto.Marshal(&protocol.ListenersRequest{DeviceScope: self.hostId.Bytes(), IncludeOwnView: ownView})
	if err != nil {
		self.t.Fatal(err)
	}
	response, err := self.server.handle(context.Background(), &SubprotocolRequest{SourceId: NewId(), Peer: peer,
		MessageType: protocol.MessageType_LISTENERS, Body: body})
	if err != nil {
		return nil, err
	}
	result := &protocol.ListenersResult{}
	if err := proto.Unmarshal(response, result); err != nil {
		self.t.Fatal(err)
	}
	return result, nil
}

// Requires err to be the code's refusal.
func testListenersAskRefused(t *testing.T, name string, err error, code protocol.ErrorCode) {
	t.Helper()
	if got, ok := SubprotocolErrorCode(err); !ok || got != code {
		t.Errorf("%s: %v, want %s", name, err, code)
	}
}

// FS-148's listeners clause at the host: another island's device over the restricted session gets the file and
// asker_view alone, never the own view though it asks; a restricted peer the store admits, or one whose admission no
// longer stands, gets nothing; an ordinary peer the store does not admit gets nothing; a paired device gets asker_view
// and its own view only as the member's; an inside device gets no asker_view.
func TestListenersAskRestrictedAnswersTheFileAndAskerViewAlone(t *testing.T) {
	cast := newTestListenersAskCommunityCast(t)
	restricted := func(sidecarId Id) *SubprotocolPeerIdentity {
		return &SubprotocolPeerIdentity{SidecarId: sidecarId, Restricted: true}
	}
	ordinary := func(sidecarId Id) *SubprotocolPeerIdentity { return &SubprotocolPeerIdentity{SidecarId: sidecarId} }
	for _, c := range []struct {
		name      string
		peer      *SubprotocolPeerIdentity
		refused   bool
		askerView bool
		paired    bool
		ownView   bool
	}{
		{name: "another island's device", peer: restricted(cast.unknownSidecar), askerView: true},
		{name: "a restricted peer the store admits", peer: restricted(cast.phone), refused: true},
		{name: "a restricted peer revoked", peer: restricted(cast.revoked), refused: true},
		{name: "a restricted peer paired", peer: restricted(cast.pairedMine), refused: true},
		{name: "an ordinary peer the store never admitted", peer: ordinary(cast.unknownSidecar), refused: true},
		{name: "a device paired under the member", peer: ordinary(cast.pairedMine), askerView: true, paired: true, ownView: true},
		{name: "a device paired under another member", peer: ordinary(cast.pairedStranger), askerView: true, paired: true},
		{name: "a paired device revoked", peer: ordinary(cast.pairedRevoked), refused: true},
		{name: "the member's other device", peer: ordinary(cast.phone), ownView: true},
	} {
		host := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
		result, err := host.askAs(c.peer, true)
		if c.refused {
			testListenersAskRefused(t, c.name, err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
			if host.dumpCount() != 0 || len(host.asked()) != 0 {
				t.Errorf("%s: a refused asker dumped %d and asked %d", c.name, host.dumpCount(), len(host.asked()))
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		file, err := ParseListenersFile(result.GetFile(), cast.laptop, DefaultListenersSettings())
		if err != nil || len(file.GetEntries()) != 1 {
			t.Fatalf("%s: the file %v, %v", c.name, file, err)
		}
		if (result.GetAskerView() != nil) != c.askerView {
			t.Errorf("%s: asker_view %v", c.name, result.GetAskerView())
		}
		if c.askerView {
			if !proto.Equal(result.GetAskerView(), testListenersAskerViewOf(1)) {
				t.Errorf("%s: asker_view %v", c.name, result.GetAskerView())
			}
			asked := host.asked()
			if len(asked) != 1 || asked[0].AskerId != c.peer.SidecarId || asked[0].Paired != c.paired ||
				len(asked[0].File.GetEntries()) != 1 {
				t.Errorf("%s: the asker_view's question %+v", c.name, asked)
			}
		}
		wantOwn := []uint32{}
		if c.ownView {
			wantOwn = []uint32{6379, 8080}
		}
		if own := testListenersAskOwnPorts(result); !slices.Equal(own, wantOwn) {
			t.Errorf("%s: the own view %v, want %v", c.name, own, wantOwn)
		}
		counts := host.server.Counts()
		if (counts.AskerViews == 1) != c.askerView || (counts.OwnViews == 1) != c.ownView {
			t.Errorf("%s: counts %+v", c.name, counts)
		}
	}
}

// An authority that answers only ListenersAskAuthority, as one built before Community: it takes no asker outside its
// store.
type testListenersAskInsideOnly struct {
	ListenersAskAuthority
}

// Pro and Team are unchanged: with the Community predicate off, or nil, or an authority or asker_view that cannot
// answer an outside asker, a restricted peer is refused and a paired admission answered as any standing asker, with
// no asker_view and no own view, which consent alone gives. A failed asker_view answers UNAVAILABLE, naming nothing;
// and an asker_view counts toward the asker's reassembly bound.
func TestListenersAskRestrictedRefusesOffCommunity(t *testing.T) {
	cast := newTestListenersAskCommunityCast(t)
	for name, setup := range map[string]func(host *testListenersAskCommunityHost){
		"the predicate off": func(host *testListenersAskCommunityHost) { host.community.Store(false) },
		"no predicate":      func(host *testListenersAskCommunityHost) { host.server.args.Community = nil },
		"no asker_view":     func(host *testListenersAskCommunityHost) { host.server.args.AskerView = nil },
		"an authority of the inside alone": func(host *testListenersAskCommunityHost) {
			host.server.args.Authority = &testListenersAskInsideOnly{ListenersAskAuthority: cast.authority()}
		},
	} {
		host := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
		setup(host)
		_, err := host.askAs(&SubprotocolPeerIdentity{SidecarId: cast.unknownSidecar, Restricted: true}, false)
		testListenersAskRefused(t, name+": a restricted peer", err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
		result, err := host.askAs(&SubprotocolPeerIdentity{SidecarId: cast.pairedMine}, true)
		if err != nil || result.GetAskerView() != nil || len(result.GetOwnViewEntries()) != 0 {
			t.Errorf("%s: a paired admission's answer %v, %v", name, result, err)
		}
	}

	host := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
	host.viewErr = errors.New("no compiled state yet")
	_, err := host.askAs(&SubprotocolPeerIdentity{SidecarId: cast.unknownSidecar, Restricted: true}, false)
	testListenersAskRefused(t, "a failed asker_view", err, protocol.ErrorCode_ERR_UNAVAILABLE)
	if counts := host.server.Counts(); counts.Failed != 1 || counts.AskerViews != 0 {
		t.Errorf("a failed asker_view's counts %+v", counts)
	}

	// the bound: a file that fits alone, with asker_view past it
	bounded := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
	fileOnly, err := listenersAskAnswer(bounded.list, false, nil, 0, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	_, err = bounded.askAs(&SubprotocolPeerIdentity{SidecarId: cast.unknownSidecar, Restricted: true, MaxBodyByteCount: uint32(len(fileOnly))}, false)
	testListenersAskRefused(t, "an asker_view past the bound", err, protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED)
}

// FS-148's listeners clause over two real dispatchers, each its own island: the asker's Hello takes the host as a
// restricted peer and the host the asker, the ask crosses, and the answer holds the file and asker_view with no own
// view, though it asked; a client of another network gets no session and so nothing; and with the host's restricted
// sessions off, no answer.
func TestListenersAskRestrictedOverTwoIslands(t *testing.T) {
	cast := newTestListenersAskCommunityCast(t)
	pair := newTestRpcPair(t)
	hostIdentity := newTestRpcIdentity()
	hostIdentity.sidecarId = cast.laptop
	askerIdentity := newTestRpcIdentity()
	hostSide := pair.addViewing(hostIdentity, newTestAdmissionView(hostIdentity))
	askerSide := pair.addViewing(askerIdentity, newTestAdmissionView(askerIdentity))
	testRestrictedOn(hostSide, askerSide)
	hostSide.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	askerSide.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	host := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
	if err := host.server.attach(t.Context(), hostSide.subprotocol); err != nil {
		t.Fatal(err)
	}
	resolve := func(ctx context.Context) (Id, error) { return Id(hostSide.clientId), nil }
	result, err := askListenersHost(t.Context(), askerSide.subprotocol, resolve, cast.laptop, true, DefaultListenersSettings().AskTimeout)
	if err != nil {
		t.Fatalf("the ask: %v", err)
	}
	if peer, ok := askerSide.subprotocol.PeerIdentity(Id(hostSide.clientId)); !ok || !peer.Restricted || peer.SidecarId != cast.laptop {
		t.Errorf("the asker's view of the host: %+v", peer)
	}
	if peer, ok := hostSide.subprotocol.PeerIdentity(Id(askerSide.clientId)); !ok || !peer.Restricted || peer.SidecarId != askerIdentity.sidecarId {
		t.Errorf("the host's view of the asker: %+v", peer)
	}
	file, err := ParseListenersFile(result.GetFile(), cast.laptop, DefaultListenersSettings())
	if err != nil || len(file.GetEntries()) != 1 || len(result.GetOwnViewEntries()) != 0 || !proto.Equal(result.GetAskerView(), testListenersAskerViewOf(1)) {
		t.Fatalf("the answer: %v %v %v %v", file, result.GetOwnViewEntries(), result.GetAskerView(), err)
	}
	if asked := host.asked(); len(asked) != 1 || asked[0].AskerId != askerIdentity.sidecarId || asked[0].Paired {
		t.Errorf("the host's question: %+v", asked)
	}
	// the viewer's next ask finds the host's client by its standing restricted Hello, which no ordinary lookup takes
	if clientId, ok := listenersRestrictedClientOf(askerSide.subprotocol, cast.laptop); !ok || clientId != Id(hostSide.clientId) {
		t.Errorf("the host's restricted client: %s, %t", clientId, ok)
	}
	if _, ok := listenersRestrictedClientOf(askerSide.subprotocol, cast.phone); ok {
		t.Error("a restricted client of a sidecar with no Hello")
	}
	if _, ok := askerSide.subprotocol.verifiedClientOf(cast.laptop); ok {
		t.Error("an ordinary lookup took the restricted host")
	}
	// the dispatcher's own list holds every other type off the session, the answer's way included
	if _, err := askerSide.subprotocol.Call(t.Context(), Id(hostSide.clientId), protocol.MessageType_HEAD_CHECK, nil, &CallOptions{}); err == nil {
		t.Error("a HEAD_CHECK crossed the listeners session")
	}

	// a client of another network: its binding fails the host's Hello, so it gets no session and no answer
	dumps := host.dumpCount()
	network := pair.networkId
	pair.networkId = NewId()
	strangerIdentity := newTestRpcIdentity()
	strangerSide := pair.addViewing(strangerIdentity, newTestAdmissionView(strangerIdentity))
	pair.networkId = network
	testRestrictedOn(strangerSide)
	strangerSide.setContractClass(connectprotocol.ContractClass_ContractClassControl)
	if err := strangerSide.subprotocol.EnsureHello(t.Context(), Id(hostSide.clientId)); err == nil {
		t.Error("a client of another network held a session")
	}
	if _, err := askListenersHost(t.Context(), strangerSide.subprotocol, resolve, cast.laptop, false, DefaultListenersSettings().AskTimeout); err == nil {
		t.Error("a client of another network was answered")
	}
	if _, ok := hostSide.subprotocol.PeerIdentity(Id(strangerSide.clientId)); ok {
		t.Error("the host holds a client of another network as its peer")
	}
	if host.dumpCount() != dumps {
		t.Error("a client of another network made the host dump")
	}

	// with the host's restricted sessions off, the asker's Hello is refused
	offPair := newTestRpcPair(t)
	offHostIdentity := newTestRpcIdentity()
	offHostIdentity.sidecarId = cast.laptop
	offAskerIdentity := newTestRpcIdentity()
	offHostSide := offPair.addViewing(offHostIdentity, newTestAdmissionView(offHostIdentity))
	offAskerSide := offPair.addViewing(offAskerIdentity, newTestAdmissionView(offAskerIdentity))
	testRestrictedOn(offAskerSide)
	offHost := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
	if err := offHost.server.attach(t.Context(), offHostSide.subprotocol); err != nil {
		t.Fatal(err)
	}
	offResolve := func(ctx context.Context) (Id, error) { return Id(offHostSide.clientId), nil }
	_, err = askListenersHost(t.Context(), offAskerSide.subprotocol, offResolve, cast.laptop, false, DefaultListenersSettings().AskTimeout)
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED || offHost.dumpCount() != 0 {
		t.Errorf("with the host's restricted sessions off: %v, %d dumps", err, offHost.dumpCount())
	}
}

// A compiled state holding address as the host's own.
func testListenersAskCompiled(t *testing.T, address netip.Addr) *bridge.BridgeState {
	t.Helper()
	rules := &bridge.BridgeRules{}
	if address.IsValid() {
		rules.Addresses = []uint32{bridgePairedBits(address)}
	}
	data, err := proto.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	return &bridge.BridgeState{Rules: data}
}

// sidecarId's i-th derivation in networkId's derived block (§17.4's Community addresses).
func testListenersDerived(t *testing.T, networkId Id, sidecarId Id, i int) netip.Addr {
	t.Helper()
	hostBits, err := CommunityBridgeAddress(networkId, sidecarId, i)
	if err != nil {
		t.Fatal(err)
	}
	return bridgePairedAddr(CommunityBridgeBlock(networkId).GetAddress() | hostBits)
}

// A sidecar one of whose derivations in networkId's derived block is address, and which: two hosts whose addresses meet,
// which §17.4's derivation makes rare but never impossible.
func testListenersColliding(t *testing.T, networkId Id, address netip.Addr) (Id, uint32) {
	t.Helper()
	block := CommunityBridgeBlock(networkId).GetAddress()
	for range 1 << 20 {
		sidecarId := NewId()
		for i := range CommunityBridgeDerivationCount {
			if hostBits, err := CommunityBridgeAddress(networkId, sidecarId, i); err == nil && bridgePairedAddr(block|hostBits) == address {
				return sidecarId, uint32(i)
			}
		}
	}
	t.Fatal("no colliding sidecar found")
	return Id{}, 0
}

// An entry of a kind for the badge tests, valid in a file.
func testListenersAskEntry(kind protocol.ListenersEntryKind, proto protocol.ListenersProtocol, port uint32) *protocol.ListenersEntry {
	entry := &protocol.ListenersEntry{Kind: kind, Proto: proto, Port: port}
	switch kind {
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET:
		entry.Bind = "0.0.0.0"
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP:
		entry.Target = "127.0.0.1:5432"
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD:
		entry.Bind, entry.To = "0.0.0.0", "desk:5432"
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK:
		entry.Port, entry.Name = 0, "db"
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS:
		entry.Name = "www"
	}
	return entry
}

// The badges' kinds, admits and fixes, for comparing.
func testListenersAskerBadgeWords(view *protocol.ListenersAskerView) []string {
	words := []string{}
	for _, badge := range view.GetBadges() {
		word := badge.GetKind().String()
		switch badge.GetKind() {
		case protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_REACHABLE:
			word += " " + badge.GetAdmits().String()
		case protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_BLOCKED:
			word += " " + badge.GetFix().String()
		}
		words = append(words, word)
	}
	return words
}

// The other row's badges (D-ACL-28: an other client of the network dials the listed entries the listener rules give
// every client): a listed socket or map reachable by a listener rule whose sources take an untagged client, a shared
// one shared port; one an admin's narrowing to members, or a rule's ports, leaves out blocked narrowed, and with no
// listeners rule blocked no_listeners_rule; with no document every listed socket reachable by DESIGN's allow-all; a
// forward blocked, being listed to no one; a public tls entry reachable by its audience, a members' one, a socket name
// and ssh unevaluated. The address is the host's compiled one as the derivation of its id it is, and with an address
// no derivation names, none, every overlay entry no address.
func TestListenersAskRestrictedOtherClientBadges(t *testing.T) {
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	untagged := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_UNTAGGED)
	tagged := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED)
	everyHost := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
	dial := protocol.AclAction_ACL_ACTION_DIAL
	tcp, udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	shared := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, tcp, 8080)
	shared.Shared = true
	publicTls := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, tcp, 443)
	publicTls.Audience = protocol.AclAudience_ACL_AUDIENCE_PUBLIC
	membersTls := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, tcp, 8443)
	membersTls.Audience = protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	file := &protocol.ListenersFile{V: ListenersFileVersion, Updated: aclTestNow.UnixMilli(), Entries: []*protocol.ListenersEntry{
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, tcp, 5432),
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, udp, 5353),
		shared,
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP, tcp, 9000),
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD, tcp, 2222),
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK, tcp, 0),
		publicTls,
		membersTls,
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH, tcp, 22),
	}}
	const (
		reachableRule     = "LISTENERS_ASKER_BADGE_KIND_REACHABLE LISTENERS_ASKER_ADMITS_LISTENERS_RULE"
		reachableNoPolicy = "LISTENERS_ASKER_BADGE_KIND_REACHABLE LISTENERS_ASKER_ADMITS_NO_POLICY"
		reachableAudience = "LISTENERS_ASKER_BADGE_KIND_REACHABLE LISTENERS_ASKER_ADMITS_AUDIENCE"
		sharedPort        = "LISTENERS_ASKER_BADGE_KIND_SHARED_PORT"
		noAddress         = "LISTENERS_ASKER_BADGE_KIND_NO_ADDRESS"
		narrowed          = "LISTENERS_ASKER_BADGE_KIND_BLOCKED LISTENERS_ASKER_FIX_NARROWED"
		noListenersRule   = "LISTENERS_ASKER_BADGE_KIND_BLOCKED LISTENERS_ASKER_FIX_NO_LISTENERS_RULE"
		unevaluated       = "LISTENERS_ASKER_BADGE_KIND_BLOCKED LISTENERS_ASKER_FIX_UNEVALUATED"
	)
	for _, c := range []struct {
		name     string
		document bool
		// adds the case's rules, answering the device's local policy
		rules func(cast *testListenersReachCast) *AclLocalPolicy
		want  []string
	}{
		{name: "Team's starting rule", document: true, rules: func(cast *testListenersReachCast) *AclLocalPolicy {
			cast.fixture.rule([]Id{member, untagged, tagged}, testListenerTarget(everyHost), dial)
			return nil
		}, want: []string{reachableRule, reachableRule, sharedPort, reachableRule, narrowed, unevaluated, reachableAudience, unevaluated, unevaluated}},
		{name: "members' sources alone", document: true, rules: func(cast *testListenersReachCast) *AclLocalPolicy {
			cast.fixture.rule([]Id{member}, testListenerTarget(everyHost), dial)
			return nil
		}, want: []string{narrowed, narrowed, narrowed, narrowed, narrowed, unevaluated, reachableAudience, unevaluated, unevaluated}},
		{name: "a rule whose ports take 5432/tcp alone", document: true, rules: func(cast *testListenersReachCast) *AclLocalPolicy {
			rule := cast.fixture.rule([]Id{untagged}, testListenerTarget(everyHost), dial)
			rule.PortsLimited = true
			return &AclLocalPolicy{HasDocument: true, Rules: []AclLocalRule{{RuleId: Id(rule.RuleId), Ports: []AclPortRange{{Protocol: aclIpProtocolTcp, First: 5432, Last: 5432}}}}}
		}, want: []string{reachableRule, narrowed, narrowed, narrowed, narrowed, unevaluated, reachableAudience, unevaluated, unevaluated}},
		{name: "no listeners rule", document: true, rules: func(cast *testListenersReachCast) *AclLocalPolicy { return nil },
			want: []string{noListenersRule, noListenersRule, noListenersRule, noListenersRule, noListenersRule, unevaluated, reachableAudience, unevaluated, unevaluated}},
		{name: "no document", rules: func(cast *testListenersReachCast) *AclLocalPolicy { return nil },
			want: []string{reachableNoPolicy, reachableNoPolicy, sharedPort, reachableNoPolicy, noListenersRule, unevaluated, reachableAudience, unevaluated, unevaluated}},
	} {
		cast := newTestListenersReachCast()
		local := c.rules(cast)
		cast.fixture.rows.HasDocument = c.document
		state := cast.fixture.state(t)
		networkId := NewId()
		address := testListenersDerived(t, networkId, cast.laptop, 2)
		wantI, err := CommunityBridgeDerivationOf(networkId, cast.laptop, bridgePairedBits(address))
		if err != nil {
			t.Fatal(err)
		}
		file.Sidecar = cast.laptop.Bytes()
		source := &listenersAskerViewSource{networkId: networkId, hostId: cast.laptop, acl: state, local: local,
			compiled: testListenersAskCompiled(t, address), privateName: "laptop.home.ur.example"}
		view := listenersAskerViewOf(source, &ListenersAskerQuestion{AskerId: NewId(), File: file, Now: aclTestNow})
		if view.GetOverlayAddress() != address.String() || view.GetDerivationI() != uint32(wantI) || view.GetPrivateName() != "laptop.home.ur.example" {
			t.Errorf("%s: the view's address %q at %d, name %q", c.name, view.GetOverlayAddress(), view.GetDerivationI(), view.GetPrivateName())
		}
		if words := testListenersAskerBadgeWords(view); !slices.Equal(words, c.want) {
			t.Errorf("%s: badges\n%v\nwant\n%v", c.name, words, c.want)
		}
		// an address no derivation of the host's id names, or none: no address, every overlay entry no address
		for _, compiled := range []*bridge.BridgeState{testListenersAskCompiled(t, netip.MustParseAddr("100.64.0.3")), nil} {
			source.compiled = compiled
			view := listenersAskerViewOf(source, &ListenersAskerQuestion{AskerId: NewId(), File: file, Now: aclTestNow})
			words := testListenersAskerBadgeWords(view)
			if view.GetOverlayAddress() != "" || view.GetDerivationI() != 0 || len(words) != len(c.want) {
				t.Fatalf("%s: with no derived address: %v", c.name, view)
			}
			for i, entry := range file.GetEntries() {
				switch entry.GetKind() {
				case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP,
					protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH:
					if words[i] != noAddress {
						t.Errorf("%s: entry %d with no derived address: %s", c.name, i, words[i])
					}
				default:
					if words[i] != c.want[i] {
						t.Errorf("%s: entry %d with no derived address: %s, want %s", c.name, i, words[i], c.want[i])
					}
				}
			}
		}
	}
}

// A listener rule's port (AclListenerRuleTakesPort): a rule that names no ports takes each; a ports-limited one its
// detail's, held to the protocol it names; an expired one, a grant's, port 0 and a rule with no detail none.
func TestListenersAskRestrictedListenerRuleTakesPort(t *testing.T) {
	ruleId := NewId()
	local := &AclLocalPolicy{Rules: []AclLocalRule{{RuleId: ruleId, Ports: []AclPortRange{{Protocol: aclIpProtocolTcp, First: 5000, Last: 5999}, {First: 53, Last: 53}}}}}
	nowMs := aclTestNow.UnixMilli()
	for _, c := range []struct {
		name       string
		rule       AclReachRule
		ipProtocol uint32
		port       uint16
		takes      bool
	}{
		{name: "every port", rule: AclReachRule{RuleId: NewId().Bytes()}, ipProtocol: aclIpProtocolUdp, port: 1, takes: true},
		{name: "in the range", rule: AclReachRule{RuleId: ruleId.Bytes(), PortsLimited: true}, ipProtocol: aclIpProtocolTcp, port: 5432, takes: true},
		{name: "in the range, udp", rule: AclReachRule{RuleId: ruleId.Bytes(), PortsLimited: true}, ipProtocol: aclIpProtocolUdp, port: 5432},
		{name: "a port of any protocol", rule: AclReachRule{RuleId: ruleId.Bytes(), PortsLimited: true}, ipProtocol: aclIpProtocolUdp, port: 53, takes: true},
		{name: "outside the ranges", rule: AclReachRule{RuleId: ruleId.Bytes(), PortsLimited: true}, ipProtocol: aclIpProtocolTcp, port: 6000},
		{name: "no detail", rule: AclReachRule{RuleId: NewId().Bytes(), PortsLimited: true}, ipProtocol: aclIpProtocolTcp, port: 5432},
		{name: "a grant's", rule: AclReachRule{RuleId: ruleId.Bytes(), GrantId: ruleId.Bytes(), PortsLimited: true}, ipProtocol: aclIpProtocolTcp, port: 5432},
		{name: "expired", rule: AclReachRule{RuleId: NewId().Bytes(), ExpiresMs: nowMs}, ipProtocol: aclIpProtocolTcp, port: 5432},
		{name: "port 0", rule: AclReachRule{RuleId: NewId().Bytes()}, ipProtocol: aclIpProtocolTcp},
	} {
		if takes := AclListenerRuleTakesPort(local, c.rule, c.ipProtocol, c.port, nowMs); takes != c.takes {
			t.Errorf("%s: %t, want %t", c.name, takes, c.takes)
		}
	}
	// the other client is a client of the network with no member (8.4's class, as an app device is)
	if subject := AclOtherClientSubject(); subject.Kind != AclSubjectClient || subject.Id != (Id{}) || subject.MemberId != (Id{}) {
		t.Errorf("the other client: %+v", subject)
	}
}

// The paired row's badges: by the hook's own code over the host's compiled state, which holds the paired asker's
// subject, each verdict its word; the listeners rule's absence named where nothing admits it.
func TestListenersAskRestrictedPairedBadgesByTheHooksCode(t *testing.T) {
	cast := newTestListenersReachCast()
	state := cast.fixture.state(t)
	networkId := NewId()
	address := testListenersDerived(t, networkId, cast.laptop, 0)
	compiled := testListenersAskCompiled(t, address)
	grantId := make([]byte, 32)
	grantId[0] = 7
	asker := cast.desktop
	reach := func(query *ListenersReachQuery) ListenersReach {
		if query.State != compiled || query.Viewer != asker {
			return ListenersReach{Verdict: ListenersReachBlocked}
		}
		switch query.Port {
		case 5432:
			return ListenersReach{Verdict: ListenersReachListenersRule}
		case 6000:
			return ListenersReach{Verdict: ListenersReachRule, RuleId: grantId}
		}
		return ListenersReach{Verdict: ListenersReachBlocked}
	}
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	file := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: cast.laptop.Bytes(), Entries: []*protocol.ListenersEntry{
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, tcp, 5432),
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, tcp, 6000),
		testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, tcp, 7000),
	}}
	source := &listenersAskerViewSource{networkId: networkId, hostId: cast.laptop, acl: state, state: nil, compiled: compiled, reach: reach}
	view := listenersAskerViewOf(source, &ListenersAskerQuestion{AskerId: asker, Paired: true, File: file, Now: aclTestNow})
	want := []string{
		"LISTENERS_ASKER_BADGE_KIND_REACHABLE LISTENERS_ASKER_ADMITS_LISTENERS_RULE",
		"LISTENERS_ASKER_BADGE_KIND_REACHABLE LISTENERS_ASKER_ADMITS_RULE",
		"LISTENERS_ASKER_BADGE_KIND_BLOCKED LISTENERS_ASKER_FIX_NO_LISTENERS_RULE",
	}
	if words := testListenersAskerBadgeWords(view); !slices.Equal(words, want) || view.GetOverlayAddress() != address.String() {
		t.Fatalf("the paired badges %v at %q", words, view.GetOverlayAddress())
	}
	if grant := view.GetBadges()[1].GetGrantId(); !slices.Equal(grant, grantId) {
		t.Errorf("the rule's grant id %x", grant)
	}
	// with no hook's code, nothing reads reachable
	source.reach = nil
	view = listenersAskerViewOf(source, &ListenersAskerQuestion{AskerId: asker, Paired: true, File: file, Now: aclTestNow})
	for i, word := range testListenersAskerBadgeWords(view) {
		if word != "LISTENERS_ASKER_BADGE_KIND_BLOCKED LISTENERS_ASKER_FIX_UNEVALUATED" {
			t.Errorf("entry %d with no hook: %s", i, word)
		}
	}
}

// The badge's wire form both ways (listenersAskerBadgeWire, listenersAskerBadgeOf): each host's word reads back as it
// was; the asker's own kinds and an unknown word read blocked unevaluated; and the viewer's own conditions, offline,
// no address and not from here, come before the host's word, a tls entry needing no address.
func TestListenersAskRestrictedAskerBadgeWords(t *testing.T) {
	socket := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 5432)
	tls := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 443)
	address := netip.MustParseAddr("100.65.1.2")
	grantId := make([]byte, 32)
	for _, badge := range []ListenersBadge{
		{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsNoPolicy},
		{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsListenersRule},
		{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsRule, GrantId: grantId},
		{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsAudience},
		{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsSocketRule},
		{Kind: ListenersBadgeBlocked, Fix: ListenersFixNoListenersRule},
		{Kind: ListenersBadgeBlocked, Fix: ListenersFixNarrowed},
		{Kind: ListenersBadgeBlocked, Fix: ListenersFixNetworkAck},
		{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated},
		{Kind: ListenersBadgeSharedPort},
		{Kind: ListenersBadgeNoAddress},
	} {
		got := listenersAskerBadgeOf(socket, listenersAskerBadgeWire(badge), address, false, true)
		if got.Kind != badge.Kind || got.Admits != badge.Admits || got.Fix != badge.Fix || !slices.Equal(got.GrantId, badge.GrantId) {
			t.Errorf("%+v read back as %+v", badge, got)
		}
	}
	unevaluated := ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated}
	for _, badge := range []ListenersBadge{{Kind: ListenersBadgeOffline}, {Kind: ListenersBadgeNotFromHere}, {Kind: ListenersBadgeWaiting}} {
		if got := listenersAskerBadgeOf(socket, listenersAskerBadgeWire(badge), address, false, true); got.Kind != unevaluated.Kind || got.Fix != unevaluated.Fix {
			t.Errorf("the asker's own kind %s read as %+v", badge.Kind, got)
		}
	}
	for name, badge := range map[string]*protocol.ListenersAskerBadge{
		"none":            nil,
		"an unknown kind": {Kind: 99},
		"an unknown fix":  {Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_BLOCKED, Fix: 99},
		"no admits":       {Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_REACHABLE},
	} {
		if got := listenersAskerBadgeOf(socket, badge, address, false, true); got.Kind != unevaluated.Kind || got.Fix != unevaluated.Fix {
			t.Errorf("%s read as %+v", name, got)
		}
	}
	// a grant id of no length a row holds is dropped
	short := &protocol.ListenersAskerBadge{Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_REACHABLE,
		Admits: protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_RULE, GrantId: []byte{1, 2, 3}}
	if got := listenersAskerBadgeOf(socket, short, address, false, true); got.Kind != ListenersBadgeReachable || got.GrantId != nil {
		t.Errorf("a short grant id read as %+v", got)
	}
	reachable := listenersAskerBadgeWire(ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsListenersRule})
	for _, c := range []struct {
		name    string
		entry   *protocol.ListenersEntry
		address netip.Addr
		offline bool
		overlay bool
		want    ListenersBadgeKind
	}{
		{name: "offline", entry: socket, address: address, offline: true, overlay: true, want: ListenersBadgeOffline},
		{name: "no address", entry: socket, overlay: true, want: ListenersBadgeNoAddress},
		{name: "not from here", entry: socket, address: address, want: ListenersBadgeNotFromHere},
		{name: "tls needs no address", entry: tls, overlay: false, want: ListenersBadgeReachable},
		{name: "the host's word", entry: socket, address: address, overlay: true, want: ListenersBadgeReachable},
	} {
		if got := listenersAskerBadgeOf(c.entry, reachable, c.address, c.offline, c.overlay); got.Kind != c.want {
			t.Errorf("%s: %s, want %s", c.name, got.Kind, c.want)
		}
	}
}

// The network as an island viewer test sets it.
type testListenersIslandNetwork struct {
	stateLock sync.Mutex
	config    *ListenersViewConfig
}

// See ListenersViewNetwork.
func (self *testListenersIslandNetwork) Config(ctx context.Context, viewerId Id) (*ListenersViewConfig, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.config, nil
}

// An island's repo before any file: an island lists its peers' by the ask alone.
type testListenersIslandNoFiles struct{}

// See ListenersViewFiles.
func (testListenersIslandNoFiles) Read(ctx context.Context, known []Id) (Id, []*ListenersFileRead, error) {
	return Id{}, nil, ErrListenersRepoNoState
}

// See ListenersViewFiles.
func (testListenersIslandNoFiles) Lease(changed func()) (func(), error) {
	return nil, ErrListenersRepoNoState
}

// One ask an island viewer test saw.
type testListenersIslandAsk struct {
	hostId  Id
	ownView bool
}

// The hosts' answers as an island viewer test sets them, each ask kept.
type testListenersIslandAsker struct {
	ask       func(ctx context.Context, hostId Id) (*protocol.ListenersResult, error)
	stateLock sync.Mutex
	answers   map[Id]*protocol.ListenersResult
	asks      []testListenersIslandAsk
}

// See ListenersAsker.
func (self *testListenersIslandAsker) Ask(ctx context.Context, hostId Id, includeOwnView bool) (*protocol.ListenersResult, error) {
	if self.ask != nil {
		return self.ask(ctx, hostId)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks = append(self.asks, testListenersIslandAsk{hostId: hostId, ownView: includeOwnView})
	answer, ok := self.answers[hostId]
	if !ok {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "no answer"}
	}
	return answer, nil
}

// Sets hostId's answer, nil for none.
func (self *testListenersIslandAsker) answer(hostId Id, result *protocol.ListenersResult) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if result == nil {
		delete(self.answers, hostId)
		return
	}
	self.answers[hostId] = result
}

// The asks so far, in id order, and forgets them.
func (self *testListenersIslandAsker) taken() []testListenersIslandAsk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asks := self.asks
	self.asks = nil
	slices.SortFunc(asks, func(a testListenersIslandAsk, b testListenersIslandAsk) int { return a.hostId.Cmp(b.hostId) })
	return asks
}

// An island viewer's world: this device, its person's paired device the config names, and another island's device
// its island peers' source names, on a fake clock.
type testListenersIslandWorld struct {
	t         *testing.T
	clock     *testEnvelopeClock
	networkId Id
	me        Id
	member    Id
	paired    *ListenersViewDevice
	outside   Id
	network   *testListenersIslandNetwork
	asker     *testListenersIslandAsker
	viewer    *ListenersViewer
}

func newTestListenersIslandWorld(t *testing.T, ask bool) *testListenersIslandWorld {
	t.Helper()
	world := &testListenersIslandWorld{t: t, clock: newTestEnvelopeClock(), networkId: NewId(), me: NewId(), member: NewId(), outside: NewId(),
		asker: &testListenersIslandAsker{answers: map[Id]*protocol.ListenersResult{}}}
	world.paired = &ListenersViewDevice{SidecarId: NewId(), ClientName: "tablet", PrivateName: "tablet.home.ur.example", MemberId: world.member, Paired: true}
	world.network = &testListenersIslandNetwork{config: &ListenersViewConfig{
		ViewerMemberId: world.member,
		Zone:           "home.ur.example",
		NetworkId:      world.networkId,
		Island:         true,
		Devices: []*ListenersViewDevice{
			{SidecarId: world.me, ClientName: "phone", PrivateName: "phone.home.ur.example", MemberId: world.member,
				Address: testListenersDerived(t, world.networkId, world.me, 0)},
			world.paired,
		},
	}}
	args := &ListenersViewerArgs{
		ViewerId: func() (Id, bool) { return world.me, true },
		Clock:    world.clock,
		Network:  world.network,
		Files:    testListenersIslandNoFiles{},
		Overlay:  func() bool { return true },
	}
	if ask {
		args.Ask = world.asker
	}
	viewer, err := NewListenersViewer(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(viewer.close)
	world.viewer = viewer
	viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) {
		// the config's own are asked as before, never again as peers
		return []Id{world.outside, world.me, world.paired.SidecarId}, nil
	})
	return world
}

// hostId's answer: its file, a socket on 5432 and a public tls name, and its asker_view at address, derivation i, with
// name, a badge each entry and one past them; its own view too where own.
func (self *testListenersIslandWorld) answer(hostId Id, address netip.Addr, i uint32, name string, own bool) *protocol.ListenersResult {
	self.t.Helper()
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	tls := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, tcp, 443)
	tls.Audience = protocol.AclAudience_ACL_AUDIENCE_PUBLIC
	socket := testListenersAskEntry(protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, tcp, 5432)
	data, err := MarshalListenersFile(&protocol.ListenersFile{V: ListenersFileVersion, Sidecar: hostId.Bytes(), Updated: self.clock.Now().UnixMilli(),
		Entries: []*protocol.ListenersEntry{socket, tls}}, DefaultListenersSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	view := &protocol.ListenersAskerView{DerivationI: i, PrivateName: name, Badges: []*protocol.ListenersAskerBadge{
		listenersAskerBadgeWire(ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsListenersRule}),
		listenersAskerBadgeWire(ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsAudience}),
		listenersAskerBadgeWire(ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixNarrowed}),
	}}
	if address.IsValid() {
		view.OverlayAddress = address.String()
	}
	result := &protocol.ListenersResult{File: data, AskerView: view}
	if own {
		result.OwnViewEntries = []*protocol.ListenersEntry{{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: tcp, Port: 6379,
			Bind: "127.0.0.1", OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK}}
	}
	return result
}

// The view now, and the device's in it, nil for none.
func (self *testListenersIslandWorld) deviceIn(sidecarId Id) (*ListenersView, *ListenersDeviceView) {
	self.t.Helper()
	view, err := self.viewer.List(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	for _, device := range view.Devices {
		if device.SidecarId == sidecarId {
			return view, device
		}
	}
	return view, nil
}

// The routes held now.
func (self *testListenersIslandWorld) routes() []*ListenersAskedRoute {
	self.t.Helper()
	routes, err := self.viewer.AskedRoutes(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return routes
}

// The viewer row on an island (§26.8's Community island row; §17.4's route row): RefreshOwn asks the person's paired
// device for its own view and another island's device, from the peers' source, for none; the list holds the outside
// device by its answer alone, in the member group with the asker_view's private name and no entry named, its badges
// the host's words; the paired device by its answer too, named as the config names it; and AskedRoutes holds the
// outside device's /32 at the derivation it named, never the paired device's, which its pairing routes.
func TestListenersAskRestrictedViewerShowsAnotherIslandsDevice(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	outsideAddress := testListenersDerived(t, world.networkId, world.outside, 1)
	pairedAddress := testListenersDerived(t, world.networkId, world.paired.SidecarId, 0)
	// another island's host that gives an own view no one asked for, a container entry among it, which a map would act on
	outsideAnswer := world.answer(world.outside, outsideAddress, 1, "Desk.Home.UR.Example", true)
	outsideAnswer.OwnViewEntries = append(outsideAnswer.OwnViewEntries, &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
		Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 8888, Bind: "172.17.0.2", OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER})
	world.asker.answer(world.outside, outsideAnswer)
	world.asker.answer(world.paired.SidecarId, world.answer(world.paired.SidecarId, pairedAddress, 0, "tablet.other.ur.example", true))

	if err := world.viewer.RefreshOwn(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []testListenersIslandAsk{{hostId: world.outside}, {hostId: world.paired.SidecarId, ownView: true}}
	slices.SortFunc(want, func(a testListenersIslandAsk, b testListenersIslandAsk) int { return a.hostId.Cmp(b.hostId) })
	if asks := world.asker.taken(); !slices.Equal(asks, want) {
		t.Fatalf("the asks %+v, want %+v", asks, want)
	}

	view, outside := world.deviceIn(world.outside)
	if !view.Island || outside == nil {
		t.Fatalf("the island's view: %t, %+v", view.Island, outside)
	}
	if outside.Group != ListenersGroupMember || outside.PrivateName != "desk.home.ur.example" || outside.ClientName != "" ||
		outside.Address != outsideAddress || !outside.Listed || len(outside.Entries) != 2 {
		t.Fatalf("another island's device: %+v", outside)
	}
	if _, ok := world.viewer.liveContainerAddress(world.outside, protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 8888); ok {
		t.Error("an own view no one asked for was kept")
	}
	socket, tls := outside.Entries[0], outside.Entries[1]
	if socket.Named != "" || socket.Endpoint != netip.AddrPortFrom(outsideAddress, 5432).String() ||
		socket.Badge.Kind != ListenersBadgeReachable || socket.Badge.Admits != ListenersAdmitsListenersRule {
		t.Errorf("its socket: %+v", socket)
	}
	if tls.Badge.Kind != ListenersBadgeReachable || tls.Badge.Admits != ListenersAdmitsAudience || tls.Endpoint != "www.home.ur.example:443" {
		t.Errorf("its tls name: %+v", tls)
	}
	_, paired := world.deviceIn(world.paired.SidecarId)
	if paired == nil || paired.Address != pairedAddress || paired.PrivateName != "tablet.home.ur.example" || len(paired.Entries) != 3 {
		t.Fatalf("the paired device: %+v", paired)
	}
	if paired.Entries[0].Named != "tablet.home.ur.example:5432" || paired.Entries[0].Badge.Kind != ListenersBadgeReachable ||
		paired.Entries[2].Entry.GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK {
		t.Errorf("the paired device's entries: %+v %+v", paired.Entries[0], paired.Entries[2])
	}
	routes := world.routes()
	if len(routes) != 1 || routes[0].SidecarId != world.outside || routes[0].Address != outsideAddress || routes[0].Derivation != 1 ||
		!routes[0].At.Equal(world.clock.Now()) {
		t.Fatalf("the routes: %+v", routes)
	}

	// a peers' source that fails names no device: the config's own are asked still, and the error says which failed
	world.viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) { return nil, errors.New("api unreachable") })
	err := world.viewer.RefreshOwn(context.Background())
	if !errors.Is(err, ErrListenersIslandPeers) || errors.Is(err, ErrListenersDeviceNotFound) {
		t.Errorf("a failed peers' source: %v", err)
	}
	if asks := world.asker.taken(); !slices.Equal(asks, []testListenersIslandAsk{{hostId: world.paired.SidecarId, ownView: true}}) {
		t.Errorf("the asks with a failed peers' source: %+v", asks)
	}
	world.viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) { return []Id{world.outside}, nil })

	// the daemon's and the sdk's names: another island's device by its id, or by the private name its answer gave
	for _, name := range []string{world.outside.String(), "desk.home.ur.example", "DESK.home.ur.example"} {
		if hostId, err := world.viewer.resolveDevice(context.Background(), name); err != nil || hostId != world.outside {
			t.Errorf("resolving %q: %s, %v", name, hostId, err)
		}
	}
	if err := world.viewer.Refresh(context.Background(), world.outside); err != nil {
		t.Fatal(err)
	}
	if asks := world.asker.taken(); !slices.Equal(asks, []testListenersIslandAsk{{hostId: world.outside}}) {
		t.Errorf("a refresh of another island's device: %+v", asks)
	}
}

// An answer's address counts only as the host's derivation, at the i it names, held by no other: another derivation's
// i, an address outside the network's block, one a sidecar of this island holds, and two answers naming one address
// each give no address and no route, the overlay entries reading no address and a tls name the host's word. A host
// whose ask goes unanswered shows offline, with no entry and no route, until it answers again. Off an island no route
// is held and an unknown device is refused.
func TestListenersAskRestrictedViewerChecksTheAnswersAddress(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	outsideAddress := testListenersDerived(t, world.networkId, world.outside, 1)
	other := NewId()
	world.viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) { return []Id{world.outside, other}, nil })
	noAddress := func(name string) {
		t.Helper()
		if err := world.viewer.RefreshOwn(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, outside := world.deviceIn(world.outside)
		if outside == nil || outside.Address.IsValid() || len(outside.Entries) != 2 ||
			outside.Entries[0].Badge.Kind != ListenersBadgeNoAddress || outside.Entries[0].Endpoint != "" ||
			outside.Entries[1].Badge.Kind != ListenersBadgeReachable {
			t.Errorf("%s: %+v", name, outside)
		}
		if routes := world.routes(); 0 < len(routes) && slices.ContainsFunc(routes, func(route *ListenersAskedRoute) bool { return route.SidecarId == world.outside }) {
			t.Errorf("%s: routes %+v", name, routes)
		}
	}
	world.asker.answer(other, world.answer(other, testListenersDerived(t, world.networkId, other, 0), 0, "", false))
	pairedAddress := testListenersDerived(t, world.networkId, world.paired.SidecarId, 0)
	world.asker.answer(world.paired.SidecarId, world.answer(world.paired.SidecarId, pairedAddress, 0, "", true))

	// another derivation's i: unless the two derivations meet, the address is not the one it names
	if testListenersDerived(t, world.networkId, world.outside, 2) != outsideAddress {
		world.asker.answer(world.outside, world.answer(world.outside, outsideAddress, 2, "desk.home.ur.example", false))
		noAddress("another derivation's i")
	}
	world.asker.answer(world.outside, world.answer(world.outside, outsideAddress, 9, "desk.home.ur.example", false))
	noAddress("an i past the derivations")
	world.asker.answer(world.outside, world.answer(world.outside, netip.MustParseAddr("100.64.0.9"), 0, "desk.home.ur.example", false))
	noAddress("an address outside the block")
	// another answer naming the address falsely takes nothing from it
	world.asker.answer(other, world.answer(other, outsideAddress, 1, "", false))
	world.asker.answer(world.outside, world.answer(world.outside, outsideAddress, 1, "desk.home.ur.example", false))
	if err := world.viewer.RefreshOwn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if routes := world.routes(); len(routes) != 1 || routes[0].SidecarId != world.outside {
		t.Fatalf("an address another answer names falsely: %+v", routes)
	}
	// two hosts whose derivations meet: neither's answer gives the address
	collider, j := testListenersColliding(t, world.networkId, outsideAddress)
	world.viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) { return []Id{world.outside, collider}, nil })
	world.asker.answer(collider, world.answer(collider, outsideAddress, j, "", false))
	noAddress("an address another host's derivation is too")
	if _, device := world.deviceIn(collider); device == nil || device.Address.IsValid() {
		t.Errorf("the colliding host: %+v", device)
	}
	// a colliding host that no longer answers holds nothing, its answer offline
	world.viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) { return []Id{world.outside}, nil })
	world.asker.answer(collider, nil)
	if err := world.viewer.Refresh(context.Background(), collider); err == nil {
		t.Fatal("an unanswered refresh of the colliding host")
	}
	if routes := world.routes(); len(routes) != 1 || routes[0].SidecarId != world.outside {
		t.Fatalf("once the colliding host no longer answers: %+v", routes)
	}
	world.asker.answer(other, nil)
	if err := world.viewer.Refresh(context.Background(), other); err == nil {
		t.Fatal("an unanswered refresh of the other host")
	}
	// an address a sidecar of this island holds
	world.network.stateLock.Lock()
	world.network.config.Devices = append(world.network.config.Devices, &ListenersViewDevice{SidecarId: NewId(), MemberId: world.member, Address: outsideAddress})
	world.network.stateLock.Unlock()
	world.asker.answer(world.outside, world.answer(world.outside, outsideAddress, 1, "desk.home.ur.example", false))
	_ = world.viewer.RefreshOwn(context.Background())
	_, outside := world.deviceIn(world.outside)
	if outside == nil || outside.Address.IsValid() || len(world.routes()) != 0 {
		t.Errorf("an address this island holds: %+v, %+v", outside, world.routes())
	}
	world.network.stateLock.Lock()
	world.network.config.Devices = world.network.config.Devices[:2]
	world.network.stateLock.Unlock()
	if routes := world.routes(); len(routes) != 1 || routes[0].Address != outsideAddress {
		t.Fatalf("the address once held by none: %+v", routes)
	}

	// unanswered: offline, no entry, no route; answered again, back
	world.asker.answer(world.outside, nil)
	if err := world.viewer.Refresh(context.Background(), world.outside); err == nil {
		t.Fatal("an unanswered refresh")
	}
	_, outside = world.deviceIn(world.outside)
	if outside == nil || outside.Badge.Kind != ListenersBadgeOffline || len(outside.Entries) != 0 || len(world.routes()) != 0 {
		t.Errorf("an unanswered device: %+v, %+v", outside, world.routes())
	}
	world.asker.answer(world.outside, world.answer(world.outside, outsideAddress, 1, "desk.home.ur.example", false))
	if err := world.viewer.Refresh(context.Background(), world.outside); err != nil {
		t.Fatal(err)
	}
	if _, outside = world.deviceIn(world.outside); outside == nil || outside.Badge.Kind == ListenersBadgeOffline || len(world.routes()) != 1 {
		t.Errorf("answered again: %+v, %+v", outside, world.routes())
	}
	// an answer older than OfflineAge shows offline, its route held until the next ask or the section's close
	world.clock.Advance(DefaultListenersSettings().OfflineAge + time.Minute)
	if _, outside = world.deviceIn(world.outside); outside == nil || outside.Badge.Kind != ListenersBadgeOffline ||
		outside.Entries[0].Badge.Kind != ListenersBadgeOffline {
		t.Errorf("an old answer: %+v", outside)
	}

	// off an island: an unknown device is not asked, and no route is held
	world.network.stateLock.Lock()
	world.network.config.Island = false
	world.network.stateLock.Unlock()
	if err := world.viewer.Refresh(context.Background(), NewId()); !errors.Is(err, ErrListenersDeviceNotFound) {
		t.Errorf("an unknown device off an island: %v", err)
	}
	if _, err := world.viewer.resolveDevice(context.Background(), world.outside.String()); !errors.Is(err, ErrListenersDeviceNotFound) {
		t.Errorf("resolving another island's device off an island: %v", err)
	}
	if view, outside := world.deviceIn(world.outside); view.Island || outside != nil || len(world.routes()) != 0 {
		t.Errorf("off an island: %t, %+v, %+v", view.Island, outside, world.routes())
	}
}

// The answers from outside this store are never stored: TakeLive keeps a cleaned asker_view, a private name that reads
// as none dropped and a badge past the file's entries dropped; and the last view's close drops every such answer and
// the routes they gave, a host of this store's answer kept.
func TestListenersAskRestrictedViewerDropsAnswersWithTheLastView(t *testing.T) {
	world := newTestListenersIslandWorld(t, false)
	outsideAddress := testListenersDerived(t, world.networkId, world.outside, 1)
	answer := world.answer(world.outside, outsideAddress, 1, "Not a name!", false)
	if err := world.viewer.TakeLive(world.outside, answer); err != nil {
		t.Fatal(err)
	}
	inside := NewId()
	world.network.stateLock.Lock()
	world.network.config.Devices = append(world.network.config.Devices, &ListenersViewDevice{SidecarId: inside, MemberId: world.member,
		Address: testListenersDerived(t, world.networkId, inside, 0)})
	world.network.stateLock.Unlock()
	insideAnswer := world.answer(inside, netip.Addr{}, 0, "", false)
	insideAnswer.AskerView = nil
	if err := world.viewer.TakeLive(inside, insideAnswer); err != nil {
		t.Fatal(err)
	}
	held := func() *listenersLive {
		world.viewer.stateLock.Lock()
		defer world.viewer.stateLock.Unlock()
		return world.viewer.live[world.outside]
	}
	if live := held(); live == nil || live.askerView.GetPrivateName() != "" || len(live.askerView.GetBadges()) != 2 {
		t.Fatalf("the kept asker_view: %+v", live)
	}
	_, outside := world.deviceIn(world.outside)
	if outside == nil || outside.PrivateName != "" || len(world.routes()) != 1 {
		t.Fatalf("before the close: %+v, %+v", outside, world.routes())
	}

	first, err := world.viewer.Open(func() {})
	if err != nil {
		t.Fatal(err)
	}
	second, err := world.viewer.Open(func() {})
	if err != nil {
		t.Fatal(err)
	}
	first()
	if held() == nil {
		t.Fatal("an answer dropped while a view stays open")
	}
	second()
	if held() != nil || len(world.routes()) != 0 {
		t.Fatalf("after the last view's close: %+v, %+v", held(), world.routes())
	}
	if _, outside := world.deviceIn(world.outside); outside != nil {
		t.Errorf("another island's device listed after the close: %+v", outside)
	}
	if _, device := world.deviceIn(inside); device == nil || !device.Listed {
		t.Errorf("this store's device's answer after the close: %+v", device)
	}
}

func TestListenersAskRestrictedViewerDiscardsAnAnswerFromAClosedView(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	world.network.config.Devices[0].Address = netip.Addr{}
	address := testListenersDerived(t, world.networkId, world.outside, 0)
	oldAnswer := world.answer(world.outside, address, 0, "old.example", false)
	newAnswer := world.answer(world.outside, address, 0, "new.example", false)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseFirst) })
	defer release()
	var asks atomic.Int32
	world.asker.ask = func(ctx context.Context, hostId Id) (*protocol.ListenersResult, error) {
		if hostId != world.outside {
			return nil, ErrListenersDeviceNotFound
		}
		if asks.Add(1) != 1 {
			return newAnswer, nil
		}
		close(firstStarted)
		select {
		case <-releaseFirst:
			return oldAnswer, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	first, err := world.viewer.Open(func() {})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstStarted:
	case <-time.After(DefaultListenersSettings().AskTimeout):
		t.Fatal("opening the first view did not start a live ask")
	}
	first()

	secondChanged := make(chan struct{}, 1)
	second, err := world.viewer.Open(func() {
		select {
		case secondChanged <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	select {
	case <-secondChanged:
	case <-time.After(DefaultListenersSettings().AskTimeout):
		t.Fatal("reopening the view did not refresh the listeners")
	}
	if routes := world.routes(); len(routes) != 1 || routes[0].Address != address {
		t.Fatalf("reopened view's routes: %+v, want %s", routes, address)
	}

	release()
	world.viewer.asks.Wait()
	if _, device := world.deviceIn(world.outside); device == nil || device.PrivateName != "new.example" {
		t.Fatalf("late answer replaced the reopened view's answer: %+v", device)
	}
}

// The host must check the immediate local refusal after preparing the outside view, even before the
// verified config replaces the paired admission with its tombstone.
func TestListenersAskRestrictedUnpairDuringAnswer(t *testing.T) {
	cast := newTestListenersAskCommunityCast(t)
	host := newTestListenersAskCommunityHost(t, cast.laptop, cast.authority())
	refused := false
	host.server.args.PairRefused = func(id Id) bool { return id == cast.pairedMine && refused }
	build := host.server.args.AskerView
	host.server.args.AskerView = func(ctx context.Context, query *ListenersAskerQuestion) (*protocol.ListenersAskerView, error) {
		view, err := build(ctx, query)
		refused = true
		return view, err
	}
	peer := &SubprotocolPeerIdentity{SidecarId: cast.pairedMine}
	_, err := host.askAs(peer, true)
	testListenersAskRefused(t, "unpaired while answering", err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
	_, err = host.askAs(peer, true)
	testListenersAskRefused(t, "already unpaired", err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
	if calls := host.asked(); len(calls) != 1 {
		t.Fatalf("built %d outside views, want only the in-flight one", len(calls))
	}
}

// A slow successful answer or failure cannot replace the next answer in the same open view.
func TestListenersAskRestrictedOverlappingAsks(t *testing.T) {
	for _, lateFailure := range []bool{false, true} {
		world := newTestListenersIslandWorld(t, true)
		world.network.config.Devices[0].Address = netip.Addr{}
		address := testListenersDerived(t, world.networkId, world.outside, 0)
		oldAnswer := world.answer(world.outside, address, 0, "old.example", false)
		newAnswer := world.answer(world.outside, address, 0, "new.example", false)
		if err := world.viewer.TakeLive(world.outside, oldAnswer); err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{})
		unblock := make(chan struct{})
		release := sync.OnceFunc(func() { close(unblock) })
		defer release()
		var calls atomic.Int32
		world.asker.ask = func(ctx context.Context, hostId Id) (*protocol.ListenersResult, error) {
			if calls.Add(1) == 1 {
				close(started)
				select {
				case <-unblock:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if lateFailure {
					return nil, ErrListenersAskUnavailable
				}
				return oldAnswer, nil
			}
			return newAnswer, nil
		}
		done := make(chan error, 1)
		go func() { done <- world.viewer.Refresh(t.Context(), world.outside) }()
		<-started
		if routes := world.routes(); len(routes) != 0 {
			t.Errorf("route still held during next ask: %v", routes)
		}
		if err := world.viewer.Refresh(t.Context(), world.outside); err != nil {
			t.Fatal(err)
		}
		release()
		if err := <-done; (err != nil) != lateFailure {
			t.Fatalf("late failure %v, got %v", lateFailure, err)
		}
		if _, device := world.deviceIn(world.outside); device == nil || device.PrivateName != "new.example" ||
			!device.AskedLive || len(world.routes()) != 1 {
			t.Errorf("late failure %v replaced newer answer: %+v", lateFailure, device)
		}
	}
}

// The first failed ask shows a peer offline. An absent asker_view cannot import a remote file into the local store.
func TestListenersAskRestrictedFirstFailureAndMissingView(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	if err := world.viewer.RefreshOwn(t.Context()); err == nil {
		t.Fatal("two unanswered peers succeeded")
	}
	for _, id := range []Id{world.paired.SidecarId, world.outside} {
		_, device := world.deviceIn(id)
		if device == nil || device.Badge.Kind != ListenersBadgeOffline || device.Listed || len(device.Entries) != 0 {
			t.Fatalf("first unanswered peer %v: %+v", id, device)
		}
		result := world.answer(id, netip.Addr{}, 0, "", true)
		result.AskerView = nil
		world.asker.answer(id, result)
		if err := world.viewer.Refresh(t.Context(), id); !errors.Is(err, errListenersAskPeer) {
			t.Errorf("missing outside view: %v", err)
		}
	}
	if routes := world.routes(); len(routes) != 0 {
		t.Errorf("offline peers gave routes: %v", routes)
	}
}

// A paired answer belongs to one admission. Neither removal, re-pairing nor moving to a network store
// may turn it into an unpaired route, expose an old own view, or resolve the old private name.
func TestListenersAskRestrictedWithdrawsPairedAnswer(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	world.network.config.Devices[0].Address = netip.Addr{}
	paired := world.paired
	paired.pairAdmission = "first"
	id := paired.SidecarId
	world.asker.answer(id, world.answer(id, testListenersDerived(t, world.networkId, id, 0), 0, "old.example", true))
	if err := world.viewer.Refresh(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	view, device := world.deviceIn(id)
	if device == nil || len(device.Entries) != 3 || !device.AskedLive {
		t.Fatalf("paired answer missing: %+v", device)
	}
	app := ListenersAppListOf(view, nil, nil, true, DefaultListenersSettings())
	if len(app.Devices) != 2 || !app.Devices[1].AskedLive || len(app.Devices[1].Entries) != 2 {
		t.Fatalf("app list: %+v", app)
	}
	paired.pairRefused = true
	if _, device := world.deviceIn(id); device != nil {
		t.Fatalf("paired answer survived local unpair: %+v", device)
	}
	if _, err := world.viewer.resolveDevice(t.Context(), paired.ClientName); !errors.Is(err, ErrListenersDeviceNotFound) {
		t.Errorf("withdrawn pair still resolves: %v", err)
	}
	if err := world.viewer.Refresh(t.Context(), id); !errors.Is(err, ErrListenersDeviceNotFound) {
		t.Errorf("asked a withdrawn pair: %v", err)
	}
	paired.pairRefused = false
	world.network.config.Devices = world.network.config.Devices[:1]
	if _, device := world.deviceIn(id); device != nil || len(world.routes()) != 0 {
		t.Fatalf("paired answer survived removal: %+v", device)
	}
	if _, err := world.viewer.resolveDevice(t.Context(), "old.example"); !errors.Is(err, ErrListenersDeviceNotFound) {
		t.Errorf("old name still resolves: %v", err)
	}
	world.network.config.Devices = append(world.network.config.Devices, paired)
	paired.pairAdmission = "second"
	if _, device := world.deviceIn(id); device == nil || device.Listed || len(device.Entries) != 0 {
		t.Fatalf("old answer reused after re-pair: %+v", device)
	}
	world.network.config.Island = false
	paired.Paired = false
	if _, device := world.deviceIn(id); device == nil || device.Listed || len(device.Entries) != 0 {
		t.Fatalf("old answer appeared in a network store: %+v", device)
	}
}

// Online clients are candidates only when their signed binding agrees with every requested id.
func TestListenersAskRestrictedResolvesOnlineClients(t *testing.T) {
	identity := &SidecarIdentity{NetworkId: NewId(), ClientId: NewId(), SidecarId: NewId()}
	host := NewId()
	binding, client, key := testBridgeSignedBinding(t, identity.NetworkId, host, "island", "online", 1)
	foreign, wrongNetwork, foreignKey := testBridgeSignedBinding(t, NewId(), host, "island", "foreign", 1)
	wrongClient, unbound := NewId(), NewId()
	wrongHostBinding, wrongHost, wrongKey := testBridgeSignedBinding(t, identity.NetworkId, NewId(), "another", "another", 1)
	lookups := 0
	lookup := func(ctx context.Context, id Id) (*SidecarIdentityRecord, error) {
		lookups += 1
		switch id {
		case wrongNetwork:
			return &SidecarIdentityRecord{SidecarId: host, Binding: foreign, Status: "active", IdentityPublicKey: foreignKey}, nil
		case wrongHost:
			return &SidecarIdentityRecord{SidecarId: host, Binding: wrongHostBinding, Status: "active", IdentityPublicKey: wrongKey}, nil
		case unbound:
			return nil, &SidecarApiError{Status: 404}
		}
		return &SidecarIdentityRecord{SidecarId: host, Binding: binding, Status: "active", IdentityPublicKey: key}, nil
	}
	clients := []Id{identity.ClientId, {}, unbound, client, client}
	ids, err := listenersIslandPeerIds(t.Context(), identity, clients, lookup)
	if err != nil || lookups != 2 || !slices.Equal(ids, []Id{host}) {
		t.Fatalf("resolved clients %v after %d calls: %v", ids, lookups, err)
	}
	ids, err = listenersIslandPeerIds(t.Context(), identity, []Id{wrongNetwork, wrongHost, wrongClient, client}, lookup)
	if !errors.Is(err, ErrListenersIslandPeers) || !slices.Equal(ids, []Id{host}) {
		t.Fatalf("partial resolution: %v, %v", ids, err)
	}
}

// An ordinary bit-5 Hello is valid for the listeners ask even though it cannot witness a HeadCheck.
func TestListenersAskRestrictedPairedHelloStandsWithoutApi(t *testing.T) {
	network, host := NewId(), NewId()
	_, client, public := testBridgeSignedBinding(t, network, host, "tablet", "tablet", 1)
	hash := bridge.SigningKeyHash(public)
	admission := &AclSidecar{Row: &bridge.SidecarRow{Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED),
		IdentityKeySha256: hash[:], AdmissionSha256: []byte("first")}}
	peer := &SubprotocolPeerIdentity{SidecarId: host, IdentityPublicKey: public, Admission: admission}
	clock := newTestEnvelopeClock()
	dispatcher := &Subprotocol{clock: clock, sourceIdIdentities: map[connect.Id]subprotocolPeerIdentity{
		connect.Id(client): {peer: peer, expireTime: clock.Now().Add(time.Minute)},
	}}
	if got, ok := listenersAdmittedClientOf(dispatcher, host, admission); !ok || got != client {
		t.Fatalf("paired Hello absent: %v %v", got, ok)
	}
	peer.Restricted = true
	if _, ok := listenersAdmittedClientOf(dispatcher, host, admission); ok {
		t.Error("took a restricted Hello for a paired ask")
	}
	peer.Restricted = false
	next := &AclSidecar{Row: proto.Clone(admission.Row).(*bridge.SidecarRow)}
	next.Row.AdmissionSha256 = []byte("second")
	if _, ok := listenersAdmittedClientOf(dispatcher, host, next); ok {
		t.Error("reused a previous pairing")
	}
	next.Row.AdmissionSha256 = admission.Row.AdmissionSha256
	next.Row.IdentityKeySha256[0] ^= 1
	if _, ok := listenersAdmittedClientOf(dispatcher, host, next); ok {
		t.Error("reused a different identity")
	}
}

// A complete online list withdraws absent peers' old answers. Partial lists and stale observations do not.
func TestListenersAskRestrictedOnlineListWithdrawsAbsentPeer(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	world.network.config.Devices = world.network.config.Devices[:1]
	world.network.config.Devices[0].Address = netip.Addr{}
	address := testListenersDerived(t, world.networkId, world.outside, 0)
	world.asker.answer(world.outside, world.answer(world.outside, address, 0, "d.example", false))
	supply := func(ctx context.Context) ([]Id, error) { return []Id{world.outside}, nil }
	world.viewer.SetIslandPeers(supply)
	if err := world.viewer.RefreshOwn(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.viewer.SetIslandPeers(func(context.Context) ([]Id, error) { return nil, ErrListenersIslandPeers })
	if err := world.viewer.RefreshOwn(t.Context()); !errors.Is(err, ErrListenersIslandPeers) || len(world.routes()) != 1 {
		t.Fatalf("incomplete listing changed routes: %v", err)
	}
	world.viewer.SetIslandPeers(func(ctx context.Context) ([]Id, error) {
		return nil, world.viewer.Refresh(ctx, world.outside)
	})
	if err := world.viewer.RefreshOwn(t.Context()); err != nil || len(world.routes()) != 1 {
		t.Fatalf("listing withdrew a newer answer: %v", err)
	}
	world.viewer.SetIslandPeers(func(context.Context) ([]Id, error) { return nil, nil })
	if err := world.viewer.RefreshOwn(t.Context()); err != nil || len(world.routes()) != 1 {
		t.Fatalf("listing withdrew a direct ask: %v", err)
	}
	world.viewer.SetIslandPeers(supply)
	if err := world.viewer.RefreshOwn(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.viewer.SetIslandPeers(func(context.Context) ([]Id, error) { return nil, nil })
	if err := world.viewer.RefreshOwn(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, device := world.deviceIn(world.outside); device == nil || device.Badge.Kind != ListenersBadgeOffline ||
		device.AskedLive || device.PrivateName != "" || len(device.Entries) != 0 || len(world.routes()) != 0 {
		t.Fatalf("absent peer still live: %+v", device)
	}
}

// An internal retry of a live ask cannot change hosts, keys or session classes.
func TestListenersAskRestrictedRetryChecksHost(t *testing.T) {
	peer := &SubprotocolPeerIdentity{SidecarId: NewId(), IdentityPublicKey: []byte("first"), Restricted: true}
	retry := *peer
	if !listenersSamePeer(peer, &retry) || listenersSamePeer(peer, nil) {
		t.Fatal("standing restricted Hello check")
	}
	retry.SidecarId = NewId()
	if listenersSamePeer(peer, &retry) {
		t.Error("retried on a different host")
	}
	retry = *peer
	retry.IdentityPublicKey = []byte("second")
	if listenersSamePeer(peer, &retry) {
		t.Error("retried under a different host key")
	}
	retry = *peer
	retry.Restricted = false
	if listenersSamePeer(peer, &retry) {
		t.Error("retried after admission")
	}
}

// A bridge reach answer already holds its address before the first LISTENERS reply. The two answers
// from one paired device agree on one holder. A collision with another island suppresses its route.
func TestListenersAskRestrictedReservesPairedBridgeAddress(t *testing.T) {
	world := newTestListenersIslandWorld(t, true)
	config := world.network.config
	config.Devices[0].Address = netip.Addr{}
	id := world.paired.SidecarId
	address := testListenersDerived(t, world.networkId, id, 0)
	collider, derivation := testListenersColliding(t, world.networkId, address)
	world.asker.answer(collider, world.answer(collider, address, derivation, "other.example", false))
	if err := world.viewer.Refresh(t.Context(), collider); err != nil {
		t.Fatal(err)
	}
	if len(world.routes()) != 1 {
		t.Fatal("missing route before the pairing's reach answer")
	}
	peer := &BridgePairedPeer{SidecarId: id, Address: address.String(), Derivation: 0}
	listenersPairAddresses(config, []*BridgePairedPeer{peer})
	if _, outside := world.deviceIn(collider); outside == nil || outside.Address.IsValid() || len(world.routes()) != 0 {
		t.Fatalf("paired address given to another host: %+v", outside)
	}
	if _, paired := world.deviceIn(id); paired == nil || paired.Listed || paired.Address.IsValid() {
		t.Fatalf("a reach answer supplied listener fields: %+v", paired)
	}
	world.asker.answer(collider, nil)
	if err := world.viewer.Refresh(t.Context(), collider); err == nil {
		t.Fatal("expected the other host to be offline")
	}
	world.asker.answer(id, world.answer(id, address, 0, "paired.example", true))
	if err := world.viewer.Refresh(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, paired := world.deviceIn(id); paired == nil || paired.Address != address || len(world.routes()) != 0 {
		t.Fatalf("counted a paired host twice: %+v", paired)
	}
}
