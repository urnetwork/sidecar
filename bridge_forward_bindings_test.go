// The Forwarder's bindings read again (DESIGN-DETAILS 12.2.4's current row; bridge_forward_compile.go): a peer that pairs
// again keeps its sidecar_id and takes a new client, which no entry of the log tells a phone's VPN component. Each held
// binding is read again BindingRefreshInterval after api last answered for it, over a restart too, and a peer's at once
// when the device role refused what its new client would explain. A first binding whose fetch api did not answer is asked
// for again too, over a restart as well, and one past the most a fetch asks for is asked for in its turn. None of the
// reads needs a source of the peer's identity key. All in the test clock's time, which moves only here.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Forwarder's world whose peer pairs again, counting api's answers for it and keeping the state the sink last took.
type testForwarderPairingWorld struct {
	*testForwarderWorld

	// under the world's stateLock: the reads of the peer's binding, and the errors the next of them get, first to last
	peerReads  int
	peerErrors []error
	// under the world's stateLock: what every read of the peer's binding gets while it is set, api being down
	peerOutage error
	// under the world's stateLock: the client the sink's last state links the peer by, zero for no link
	peerLink Id
	// under the world's stateLock: the peer's clients in the sink's last state
	peerClients []Id
	// what check counts from (mark)
	readsBefore    int
	compilesBefore uint64
}

func newTestForwarderPairingWorld(t *testing.T) *testForwarderPairingWorld {
	self := &testForwarderPairingWorld{testForwarderWorld: newTestForwarderWorld(t)}
	self.rotate(self.recipient())
	// inside the read, which holds the world's lock
	self.onBinding = func(sidecarId Id) error {
		if sidecarId != self.peer.sidecarId {
			return nil
		}
		self.peerReads += 1
		if self.peerOutage != nil {
			return self.peerOutage
		}
		if len(self.peerErrors) == 0 {
			return nil
		}
		err := self.peerErrors[0]
		self.peerErrors = self.peerErrors[1:]
		return err
	}
	self.sink.onState = func(state *bridge.BridgeState) error {
		rules := &bridge.BridgeRules{}
		if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
			return err
		}
		link, clients := Id{}, []Id{}
		for _, entry := range rules.GetEntries() {
			for _, entryLink := range entry.GetLinks() {
				if Id(entryLink.GetTargetSidecarId()) == self.peer.sidecarId {
					link = Id(entryLink.GetTargetClientId())
				}
			}
		}
		for _, clientId := range testBridgeCompileSubject(rules, self.peer.sidecarId).GetClientIds() {
			clients = append(clients, Id(clientId))
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.peerLink, self.peerClients = link, clients
		return nil
	}
	return self
}

// Pairs the peer with a client of its own from label, as api then answers for it, signed by the key of signer.
func (self *testForwarderPairingWorld) pairBy(signer testConfigDevice, label string, generation int64) Id {
	self.t.Helper()
	clientSeed := sha256.Sum256([]byte("forwarder pairing " + label))
	clientId := Id(clientSeed[:len(Id{})])
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: self.net.networkId, SidecarId: self.peer.sidecarId, ClientId: clientId, Generation: generation,
		IssuedAt: time.UnixMilli(testConfigStartMs),
	}, signer.key.Seed(), clientSeed[:])
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bindings[self.peer.sidecarId] = signed
	return clientId
}

// pairBy the peer itself.
func (self *testForwarderPairingWorld) pair(label string, generation int64) Id {
	self.t.Helper()
	return self.pairBy(self.peer, label, generation)
}

// Fails the next reads of the peer's binding, one for each error.
func (self *testForwarderPairingWorld) failReads(errs ...error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peerErrors = errs
}

// Fails every read of the peer's binding with err from now on, or none with nil.
func (self *testForwarderPairingWorld) setOutage(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peerOutage = err
}

// Counts what check counts from now on, forwarder's compiles among it.
func (self *testForwarderPairingWorld) mark(forwarder *Forwarder) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readsBefore, self.compilesBefore = self.peerReads, forwarder.Status().CompileCount
}

// Fails the test unless, since the mark, the peer's binding was read reads times and forwarder compiled compiles states,
// and the last state links the peer by linked and has its clients.
func (self *testForwarderPairingWorld) check(what string, forwarder *Forwarder, reads int, compiles uint64, linked Id, clients ...Id) {
	self.t.Helper()
	self.stateLock.Lock()
	peerReads, peerLink, peerClients := self.peerReads-self.readsBefore, self.peerLink, self.peerClients
	compilesBefore := self.compilesBefore
	self.stateLock.Unlock()
	if status := forwarder.Status(); peerReads != reads || status.CompileCount-compilesBefore != compiles || status.CompileErrorCount != 0 {
		self.t.Fatalf("%s: %d reads of the peer's binding, want %d; %d compiles, want %d; status %+v", what, peerReads, reads, status.CompileCount-compilesBefore, compiles, status)
	}
	slices.SortFunc(clients, Id.Cmp)
	if peerLink != linked || !slices.Equal(peerClients, clients) {
		self.t.Fatalf("%s: the state links the peer by %s with clients %v, want %s with %v", what, peerLink, peerClients, linked, clients)
	}
}

// A phone that reaches a peer it seldom hears of finds the client the peer took meanwhile BindingRefreshInterval after
// api last answered for it, and not before; the same binding again wants no compile and is read an interval later.
func TestTheForwarderReadsAHeldBindingAgainAtItsRefresh(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	refresh := world.settings.BindingRefreshInterval
	first := world.pair("first", 1)
	forwarder := world.forwarder()
	world.mark(forwarder)
	world.check("the first state", forwarder, 0, 0, first, first)

	second := world.pair("second", 2)
	world.advance(forwarder, refresh-time.Millisecond)
	world.check("short of the refresh", forwarder, 0, 0, first, first)
	world.advance(forwarder, time.Millisecond)
	world.check("at the refresh", forwarder, 1, 1, second, first, second)
	world.advance(forwarder, refresh-time.Millisecond)
	world.check("short of the next refresh", forwarder, 1, 1, second, first, second)
	world.advance(forwarder, time.Millisecond)
	world.check("at the next refresh", forwarder, 2, 1, second, first, second)
}

// The first refusal that a replaced client would explain has the peer's binding read at once, hours before its refresh.
// The same binding again changes nothing. Where api does not answer, the read is tried again as a failed compile is, and
// a refusal meanwhile asks no more often.
func TestTheForwarderReadsARefusedPeersBindingAtOnce(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	retry := world.settings.CompileRetryInterval
	first := world.pair("first", 1)
	forwarder := world.forwarder()
	world.mark(forwarder)
	world.check("the first state", forwarder, 0, 0, first, first)
	refuse := func() {
		t.Helper()
		forwarder.ReadBindingAgain(world.peer.sidecarId)
		world.settle(forwarder)
	}

	refuse()
	world.check("a refusal with the binding unchanged", forwarder, 1, 0, first, first)
	second := world.pair("second", 2)
	refuse()
	world.check("a refusal after the peer paired again", forwarder, 2, 1, second, first, second)

	third := world.pair("third", 3)
	world.failReads(errors.New("the test's api is unreachable"), &SidecarApiError{Status: http.StatusServiceUnavailable})
	refuse()
	world.check("a read api did not answer", forwarder, 3, 1, second, first, second)
	refuse()
	world.advance(forwarder, retry-time.Millisecond)
	world.check("a refusal inside the retry's wait", forwarder, 3, 1, second, first, second)
	world.advance(forwarder, time.Millisecond)
	world.check("the first retry", forwarder, 4, 1, second, first, second)
	world.advance(forwarder, 2*retry-time.Millisecond)
	world.check("short of the second retry", forwarder, 4, 1, second, first, second)
	world.advance(forwarder, time.Millisecond)
	world.check("the second retry", forwarder, 5, 2, third, first, second, third)
	if alarms := forwarder.Status().Alarms; len(alarms) != 0 {
		t.Errorf("the refusals raised %v", alarms)
	}
}

// An answer that holds no binding that verifies, one under another device's key or none at all, changes nothing and is
// not asked for again before the refresh, counted from it.
func TestTheForwarderKeepsABindingWhoseSuccessorDoesNotVerify(t *testing.T) {
	for _, answer := range []struct {
		name string
		err  error
	}{
		{name: "a binding another device signed"},
		{name: "no binding", err: &SidecarApiError{Status: http.StatusNotFound}},
	} {
		world := newTestForwarderPairingWorld(t)
		refresh := world.settings.BindingRefreshInterval
		first := world.pair("first", 1)
		forwarder := world.forwarder()
		world.mark(forwarder)
		world.check(answer.name+", the first state", forwarder, 0, 0, first, first)
		if answer.err != nil {
			world.failReads(answer.err)
		} else {
			world.pairBy(world.host, "forged", 2)
		}
		world.advance(forwarder, time.Hour)
		forwarder.ReadBindingAgain(world.peer.sidecarId)
		world.settle(forwarder)
		world.check(answer.name, forwarder, 1, 0, first, first)
		second := world.pair("second", 3)
		world.advance(forwarder, refresh-time.Millisecond)
		world.check(answer.name+", short of the refresh from it", forwarder, 1, 0, first, first)
		world.advance(forwarder, time.Millisecond)
		world.check(answer.name+", at the refresh from it", forwarder, 2, 1, second, first, second)
	}
}

// A VPN component the system restarts, with no new entry to compile, still reads its peers' bindings when they are due:
// its store keeps when api last answered, and one compile loads them. A restart alone compiles and reads nothing, and a
// refusal after one is read at once.
func TestTheForwarderReadsItsBindingsAgainAfterARestart(t *testing.T) {
	for _, refused := range []bool{false, true} {
		world := newTestForwarderPairingWorld(t)
		refresh := world.settings.BindingRefreshInterval
		first := world.pair("first", 1)
		forwarder := world.forwarder()
		world.mark(forwarder)
		world.check("the first state", forwarder, 0, 0, first, first)
		forwarder.Close()

		second := world.pair("second", 2)
		world.clock.Advance(refresh - time.Hour)
		restarted := world.forwarder()
		// its own count of compiles starts at none
		world.compilesBefore = 0
		world.check("the restart", restarted, 0, 0, first, first)
		if refused {
			restarted.ReadBindingAgain(world.peer.sidecarId)
			world.settle(restarted)
		} else {
			world.advance(restarted, time.Hour-time.Millisecond)
			world.check("short of the refresh", restarted, 0, 0, first, first)
			world.advance(restarted, time.Millisecond)
		}
		// the compile that loads the bindings, and the one the new client wants
		world.check("the read after the restart", restarted, 1, 2, second, first, second)
	}
}

// A peer that had no binding when the last compile waited for one, as one that enrolls its client later, is refused as a
// client of no device: the refusal has its binding read and verified under the key that compile admitted for it, found
// between compiles in the store its log keeps its keys in, the forwarder's own as in an app or one the log settings name.
// A sidecar the state does not know is not asked for.
func TestTheForwarderReadsARefusedPeersFirstBinding(t *testing.T) {
	for _, keys := range []struct {
		name  string
		store *SigningKeyStore
	}{
		{name: "keys in the forwarder's own store"},
		{name: "keys in the log settings' store", store: newConfigSigningKeyStore(nil)},
	} {
		world := newTestForwarderPairingWorld(t)
		world.settings.ConfigLog.SigningKeys = keys.store
		forwarder := world.forwarder()
		world.mark(forwarder)
		world.check(keys.name+", a state without the peer", forwarder, 0, 0, Id{})
		first := world.pair("first", 1)
		stranger := testConfigId("a sidecar of no network")
		world.stateLock.Lock()
		onBinding := world.onBinding
		world.onBinding = func(sidecarId Id) error {
			if sidecarId == stranger {
				t.Errorf("%s: the binding of a sidecar the state does not know was read", keys.name)
			}
			return onBinding(sidecarId)
		}
		world.stateLock.Unlock()
		forwarder.ReadBindingAgain(stranger)
		forwarder.ReadBindingAgain(world.peer.sidecarId)
		world.settle(forwarder)
		world.check(keys.name+", the peer's first binding", forwarder, 1, 1, first, first)
	}
}

// A phone whose VPN comes up while api does not answer compiles a state without its peers' links. Each binding that
// compile could not fetch is asked for again after a failed compile's wait, 30 s doubling to 10 min, with no other entry
// of the log and no refusal, and the first answer links the peer. Compiles meanwhile ask too and do not put the wait off,
// and a refusal is read at once.
func TestTheForwarderAsksAgainForAFirstBindingApiDidNotAnswer(t *testing.T) {
	for _, outage := range []struct {
		name string
		err  error
	}{
		{name: "api out of reach", err: errors.New("the test's api is unreachable")},
		{name: "api unwell", err: &SidecarApiError{Status: http.StatusServiceUnavailable}},
	} {
		world := newTestForwarderPairingWorld(t)
		retry, longest := world.settings.CompileRetryInterval, world.settings.CompileRetryMaxInterval
		first := world.pair("first", 1)
		world.setOutage(outage.err)
		forwarder := world.forwarder()
		world.mark(forwarder)
		if world.readsBefore == 0 {
			t.Fatalf("CONTROL FAILED: %s: no compile asked for the peer's binding", outage.name)
		}
		world.check(outage.name+", the first state", forwarder, 0, 0, Id{})

		// one more entry, whose compile asks by itself and leaves the wait where it was
		world.clock.Advance(retry / 2)
		world.net.consentedMember("one more entry")
		world.hint(forwarder)
		world.check(outage.name+", a compile inside the wait", forwarder, 1, 1, Id{})
		world.advance(forwarder, retry-retry/2-time.Millisecond)
		world.check(outage.name+", short of the first retry", forwarder, 1, 1, Id{})
		world.advance(forwarder, time.Millisecond)
		world.check(outage.name+", the first retry", forwarder, 2, 1, Id{})

		reads := 2
		for wait := 2 * retry; ; wait = min(2*wait, longest) {
			world.advance(forwarder, wait-time.Millisecond)
			world.check(outage.name+", short of a retry after "+wait.String(), forwarder, reads, 1, Id{})
			world.advance(forwarder, time.Millisecond)
			reads += 1
			world.check(outage.name+", a retry after "+wait.String(), forwarder, reads, 1, Id{})
			if wait == longest {
				break
			}
		}
		forwarder.ReadBindingAgain(world.peer.sidecarId)
		world.settle(forwarder)
		reads += 1
		world.check(outage.name+", a refusal inside the longest wait", forwarder, reads, 1, Id{})

		world.setOutage(nil)
		world.advance(forwarder, longest-time.Millisecond)
		world.check(outage.name+", api back, short of the retry", forwarder, reads, 1, Id{})
		world.advance(forwarder, time.Millisecond)
		reads += 1
		world.check(outage.name+", the first answer", forwarder, reads, 2, first, first)
		world.advance(forwarder, 2*longest)
		world.check(outage.name+", the binding held", forwarder, reads, 2, first, first)
		if alarms := forwarder.Status().Alarms; len(alarms) != 0 {
			t.Errorf("%s: the reads raised %v", outage.name, alarms)
		}
	}
}

// The key route of an api that is away.
type testForwarderAwayKeys struct{}

func (self testForwarderAwayKeys) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	return nil, errors.New("the test's api is unreachable")
}

// A peer the last compile waited for, whose identity key no source answers for between compiles, as once the key store
// lost it while api's key route is away, is read as any other: its binding carries the key, which the row's hash admits.
// One whose first read api did not answer is linked at the retry, a failed compile's wait later, and one that takes its
// first client later is linked at its first refusal. Each was dropped for want of the key and left without a link until
// the next compile or start. A binding another device signed for the peer is refused by the same hash.
func TestTheForwarderReadsAPeersBindingWhoseIdentityKeyNoSourceAnswersFor(t *testing.T) {
	for _, readBy := range []string{"a retry", "a refusal"} {
		world := newTestForwarderPairingWorld(t)
		retry := world.settings.CompileRetryInterval
		keys := newConfigSigningKeyStoreOn(nil, nil, testForwarderAwayKeys{})
		world.settings.ConfigLog.SigningKeys = keys
		peerKeyHash := bridge.SigningKeyHash(world.peer.publicKey())
		if readBy == "a retry" {
			world.setOutage(errors.New("the test's api is unreachable"))
		}
		forwarder := world.forwarder()
		world.mark(forwarder)
		if world.readsBefore == 0 {
			t.Fatalf("CONTROL FAILED: %s: no compile asked for the peer's binding", readBy)
		}
		// the compile's judge kept the key as the peer's admission carried it
		keys.forget(peerKeyHash)
		if _, err := keys.Lookup(t.Context(), peerKeyHash); err == nil || errors.Is(err, ErrSigningKeyUnknown) {
			t.Fatalf("CONTROL FAILED: %s: the peer's key read with %v, want no answer", readBy, err)
		}

		linked, reads := Id{}, 1
		if readBy == "a retry" {
			linked = world.pair("first", 1)
			world.setOutage(nil)
			world.advance(forwarder, retry-time.Millisecond)
			world.check(readBy+", short of its wait", forwarder, 0, 0, Id{})
			world.advance(forwarder, time.Millisecond)
		} else {
			world.pairBy(world.net.owner, "a client another device's key signed for", 1)
			forwarder.ReadBindingAgain(world.peer.sidecarId)
			world.settle(forwarder)
			world.check(readBy+", a binding under another key", forwarder, 1, 0, Id{})
			linked, reads = world.pair("first", 1), 2
			forwarder.ReadBindingAgain(world.peer.sidecarId)
			world.settle(forwarder)
		}
		world.check(readBy+", the peer's first binding", forwarder, reads, 1, linked, linked)
		world.advance(forwarder, retry)
		world.check(readBy+", a wait later", forwarder, reads, 1, linked, linked)
	}
}

// api's answer that it holds no binding of a peer is an answer: it is not asked for again by a wait, neither where the
// compile's own fetch had it nor where a retry did.
func TestTheForwarderDoesNotAskAgainForABindingApiHasNone(t *testing.T) {
	for _, late := range []bool{false, true} {
		world := newTestForwarderPairingWorld(t)
		if late {
			world.setOutage(errors.New("the test's api is unreachable"))
		}
		forwarder := world.forwarder()
		world.mark(forwarder)
		reads := 0
		if late {
			world.setOutage(&SidecarApiError{Status: http.StatusNotFound})
			world.advance(forwarder, world.settings.CompileRetryInterval)
			reads = 1
			world.check("the retry api answers with none", forwarder, reads, 0, Id{})
			world.setOutage(nil)
		}
		world.pair("first", 1)
		for range 3 {
			world.advance(forwarder, world.settings.CompileRetryMaxInterval)
		}
		world.check("the waits after an answer of none", forwarder, reads, 0, Id{})
	}
}

// A compile between two refreshes, whose fetch asks for what the state lacks, does not put a held binding's refresh off:
// it comes BindingRefreshInterval after api last answered for that binding, one read in the interval.
func TestACompileDoesNotPutOffAHeldBindingsRefresh(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	refresh := world.settings.BindingRefreshInterval
	first := world.pair("first", 1)
	forwarder := world.forwarder()
	world.mark(forwarder)
	second := world.pair("second", 2)
	world.advance(forwarder, refresh/2)
	if err := forwarder.SetNameZones([]string{"net.zone.example"}); err != nil {
		t.Fatal(err)
	}
	world.settle(forwarder)
	world.check("a compile between two refreshes", forwarder, 0, 1, first, first)
	world.advance(forwarder, refresh-refresh/2-time.Millisecond)
	world.check("short of the refresh", forwarder, 0, 1, first, first)
	world.advance(forwarder, time.Millisecond)
	world.check("at the refresh", forwarder, 1, 2, second, first, second)
}

// A phone whose compile waits for more peers than one fetch asks for, api holding a binding of none of them, comes to
// them all: the first compile's fetch asks for BindingFetchMaxCount, the loop's next turns for the rest, and each later
// compile goes on from where the last one's fetch stopped, so a peer that enrolls its client later is linked within as
// many compiles as it takes to come round. A refusal of any of them has it read. In the worst case, with api holding
// none, that is one request for each peer after the phone's start and BindingFetchMaxCount for each later compile, each
// sent once the one before it is answered.
func TestTheForwarderComesToEveryBindingItsCompileWaitsFor(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	const limit = 2
	world.settings.BindingFetchMaxCount = limit
	for i := range 2 * limit {
		world.net.admitDevice(world.host, world.net.device(fmt.Sprintf("m tablet %d", i), world.peer.memberId), 0)
	}
	world.publish()
	// under the world's stateLock
	reads := map[Id]int{}
	onBinding := world.onBinding
	world.onBinding = func(sidecarId Id) error {
		reads[sidecarId] += 1
		return onBinding(sidecarId)
	}
	// the reads of each binding since the last call, and of all
	taken := func() (map[Id]int, int) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		counts, total := reads, 0
		for _, count := range counts {
			total += count
		}
		reads = map[Id]int{}
		return counts, total
	}
	// one more compile, for no entry of the log
	compileCount := 0
	compile := func(forwarder *Forwarder) {
		t.Helper()
		compileCount += 1
		if err := forwarder.SetNameZones([]string{fmt.Sprintf("net%d.zone.example", compileCount)}); err != nil {
			t.Fatal(err)
		}
		world.settle(forwarder)
	}

	forwarder := world.forwarder()
	waiting := []Id{}
	for _, wait := range forwarder.Status().Waits {
		if wait.Kind == BridgeCompileWaitBinding {
			waiting = append(waiting, wait.SidecarId)
		}
	}
	if len(waiting) <= 2*limit || !slices.Contains(waiting, world.peer.sidecarId) {
		t.Fatalf("CONTROL FAILED: the state waits for %v, want the peer and more than two fetches ask for", waiting)
	}
	counts, total := taken()
	for _, sidecarId := range waiting {
		if counts[sidecarId] == 0 {
			t.Errorf("the start never asked for the binding of %s: %v", sidecarId, counts)
		}
	}
	if most := len(waiting) + (int(forwarder.Status().CompileCount)-1)*limit; most < total {
		t.Errorf("the start sent %d requests for %d bindings, want at most %d", total, len(waiting), most)
	}

	for _, sidecarId := range waiting {
		forwarder.ReadBindingAgain(sidecarId)
		world.settle(forwarder)
		if counts, total := taken(); counts[sidecarId] != 1 || total != 1 {
			t.Errorf("a refusal of %s had %v read, want its binding once", sidecarId, counts)
		}
	}

	// as many compiles as come round to every binding once
	rounds := (len(waiting) + limit - 1) / limit
	counts = map[Id]int{}
	for range rounds {
		compile(forwarder)
		asked, total := taken()
		if total != limit {
			t.Errorf("one compile sent %d requests, want %d: %v", total, limit, asked)
		}
		for sidecarId, count := range asked {
			counts[sidecarId] += count
		}
	}
	for _, sidecarId := range waiting {
		if counts[sidecarId] == 0 {
			t.Errorf("%d compiles never came to the binding of %s: %v", rounds, sidecarId, counts)
		}
	}

	first := world.pair("first", 1)
	for range rounds {
		compile(forwarder)
	}
	world.stateLock.Lock()
	peerLink := world.peerLink
	world.stateLock.Unlock()
	if status := forwarder.Status(); peerLink != first || status.CompileErrorCount != 0 {
		t.Errorf("%d compiles after the peer enrolled the state links it by %s, want %s: %+v", rounds, peerLink, first, status)
	}
}

// A phone out of reach of api sends one request for the bindings its compile waits for, not one for each, since any of
// them can hold the Forwarder's loop, and the app's calls into it, for FetchTimeout: so does the compile a restart then
// wants. Each of the others is read at the retry all the same, one api had answered it has none of included, which the
// compile would have asked for again.
func TestACompilesFetchEndsAtTheFirstReadThatDoesNotReachApi(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	for i := range 3 {
		world.net.admitDevice(world.host, world.net.device(fmt.Sprintf("m tablet %d", i), world.peer.memberId), 0)
	}
	world.publish()
	// under the world's stateLock
	away, reads := false, map[Id]int{}
	world.onBinding = func(sidecarId Id) error {
		reads[sidecarId] += 1
		if away {
			return errors.New("the test's api is unreachable")
		}
		return nil
	}
	setAway := func(value bool) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		away = value
	}
	// checks the reads since the last call: count of them, or with each, one of every binding waited for
	waiting := []Id{}
	check := func(what string, count int, each bool) {
		t.Helper()
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		total := 0
		for _, sidecarCount := range reads {
			total += sidecarCount
		}
		if total != count {
			t.Fatalf("%s: %d reads, want %d: %v", what, total, count, reads)
		}
		for _, sidecarId := range waiting {
			if each && reads[sidecarId] != 1 {
				t.Fatalf("%s: the binding of %s was read %d times, want once: %v", what, sidecarId, reads[sidecarId], reads)
			}
		}
		reads = map[Id]int{}
	}

	forwarder := world.forwarder()
	for _, wait := range forwarder.Status().Waits {
		if wait.Kind == BridgeCompileWaitBinding {
			waiting = append(waiting, wait.SidecarId)
		}
	}
	if len(waiting) < 4 {
		t.Fatalf("CONTROL FAILED: the state waits for %v, want four bindings or more", waiting)
	}
	// api answered the start's reads: it has none of them
	world.stateLock.Lock()
	away, reads = true, map[Id]int{}
	world.stateLock.Unlock()
	if err := forwarder.SetNameZones([]string{"net.zone.example"}); err != nil {
		t.Fatal(err)
	}
	world.settle(forwarder)
	check("a compile with api out of reach", 1, false)
	setAway(false)
	world.advance(forwarder, world.settings.CompileRetryInterval-time.Millisecond)
	check("short of the retry", 0, false)
	world.advance(forwarder, time.Millisecond)
	check("the retry", len(waiting), true)

	setAway(true)
	if err := forwarder.SetNameZones([]string{"net.ur.example"}); err != nil {
		t.Fatal(err)
	}
	world.settle(forwarder)
	check("one more compile with api out of reach", 1, false)
	forwarder.Close()
	restarted := world.forwarder()
	if status := restarted.Status(); status.CompileCount != 1 {
		t.Fatalf("CONTROL FAILED: the restart compiled %d states, want one", status.CompileCount)
	}
	check("the restart's compile with api out of reach", 1, false)
	setAway(false)
	world.advance(restarted, world.settings.CompileRetryInterval)
	check("the retry after the restart", len(waiting), true)
}

// api's reply for one peer is none of the route's, however often it is asked: that ends no fetch, since api was reached,
// and every other binding the compile waits for is read. A fetch that ended there would end there each time.
func TestAReplyThatIsNotTheRoutesEndsNoFetch(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	first := world.pair("first", 1)
	// under the world's stateLock: the first sidecar asked for, which a fetch that ends there never gets past
	odd, reads := Id{}, map[Id]int{}
	world.net.admitDevice(world.host, world.net.device("m tablet", world.peer.memberId), 0)
	world.publish()
	world.onBinding = func(sidecarId Id) error {
		if odd == (Id{}) && sidecarId != world.peer.sidecarId {
			odd = sidecarId
		}
		reads[sidecarId] += 1
		if sidecarId == odd {
			return fmt.Errorf("the test's api: %w", ErrSidecarApiReply)
		}
		return nil
	}
	forwarder := world.forwarder()
	world.advance(forwarder, world.settings.CompileRetryInterval)
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	if odd == (Id{}) || world.peerLink != first {
		t.Errorf("the state links the peer by %s, want %s; the odd reply was for %s; reads %v", world.peerLink, first, odd, reads)
	}
	for _, wait := range forwarder.Status().Waits {
		if wait.Kind == BridgeCompileWaitBinding && reads[wait.SidecarId] == 0 {
			t.Errorf("the binding of %s was never read: %v", wait.SidecarId, reads)
		}
	}
}

// A VPN component the system restarts while api does not answer, with no new entry to compile, still asks for the
// binding the state in force lacks: its record tells that api never answered, the start wants one compile, which asks
// once, and a read without an answer is tried again after a failed compile's wait, 30 s doubling to 10 min. So the worst
// case is one request at the start and one a wait. The first answer links the peer, and the next restart compiles and
// asks nothing.
func TestTheForwarderAsksAfterARestartForAFirstBindingApiDidNotAnswer(t *testing.T) {
	world := newTestForwarderPairingWorld(t)
	retry, longest := world.settings.CompileRetryInterval, world.settings.CompileRetryMaxInterval
	first := world.pair("first", 1)
	world.setOutage(errors.New("the test's api is unreachable"))
	forwarder := world.forwarder()
	world.mark(forwarder)
	if world.readsBefore == 0 {
		t.Fatal("CONTROL FAILED: no compile asked for the peer's binding")
	}
	forwarder.Close()

	restarted := world.forwarder()
	// its own count of compiles starts at none
	world.compilesBefore = 0
	world.check("the restart", restarted, 1, 1, Id{})
	reads := 1
	for wait := retry; ; wait = min(2*wait, longest) {
		world.advance(restarted, wait-time.Millisecond)
		world.check("short of a retry after "+wait.String(), restarted, reads, 1, Id{})
		world.advance(restarted, time.Millisecond)
		reads += 1
		world.check("a retry after "+wait.String(), restarted, reads, 1, Id{})
		if wait == longest {
			break
		}
	}
	world.setOutage(nil)
	world.advance(restarted, longest)
	reads += 1
	world.check("the first answer", restarted, reads, 2, first, first)
	restarted.Close()

	again := world.forwarder()
	world.check("a restart with the binding held", again, reads, 0, first, first)
}
