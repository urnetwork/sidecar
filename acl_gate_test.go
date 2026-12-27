//go:build !sidecar_http

// The gate cache on a fake source and a fake clock (T2's shape, no sleeps): a miss touches no store; an unloaded
// network is never allowed; a revocation is seen by its event and, with the event lost, by the poll; triggers during a
// load coalesce to one more; a run with a gap or a second A_n at a held position is refused with an alarm while the old
// state serves; a cold start never lands below the pin the cache last held; and the byte budget evicts the network read
// longest ago, keeping its pin. FS-62's {acl_}e case runs on the direct source in acl_gate_source_test.go.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock whose one timer the test fires: After reports what was armed and answers a channel the test sends on.
type aclGateTestClock struct {
	stateLock sync.Mutex
	current   time.Time
	armed     chan time.Duration
	fire      chan time.Time
}

func newAclGateTestClock() *aclGateTestClock {
	return &aclGateTestClock{current: aclTestNow, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
}

func (self *aclGateTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

func (self *aclGateTestClock) After(timeout time.Duration) <-chan time.Time {
	self.armed <- timeout
	return self.fire
}

func (self *aclGateTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	return func() bool { return false }
}

// A source over test networks' published entries: what a test publishes, a load reads. Entries may be held, counted
// and rewritten.
type aclGateTestSource struct {
	stateLock sync.Mutex
	// by network: its genesis, its entries from position 1, its rows by hash
	genesis map[Id][]byte
	entries map[Id][][]byte
	rows    map[Id]ConfigRowsSource
	// each Entries call, counted, and while hold is set, waiting on it after reporting on started
	entriesCalls int
	hold         chan struct{}
	started      chan struct{}
	// rewrites what Entries answers
	rewrite func(networkId Id, after *bridge.AuthPin, entries [][]byte) [][]byte
	// where set, each Rows call reports here and answers once its ctx ended
	rowsStarted chan struct{}
}

func newAclGateTestSource() *aclGateTestSource {
	return &aclGateTestSource{genesis: map[Id][]byte{}, entries: map[Id][][]byte{}, rows: map[Id]ConfigRowsSource{}, started: make(chan struct{}, 64)}
}

// Publishes a test network's log as it stands.
func (self *aclGateTestSource) publish(net *testConfigNet) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.genesis[net.networkId] = net.signedGenesis
	self.entries[net.networkId] = slices.Clone(net.entries)
	self.rows[net.networkId] = net.rowsOnlySource()
}

func (self *aclGateTestSource) Genesis(ctx context.Context, networkId Id) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	genesis, found := self.genesis[networkId]
	if !found {
		return nil, ErrBlobNotFound
	}
	return genesis, nil
}

func (self *aclGateTestSource) Entries(ctx context.Context, networkId Id, after *bridge.AuthPin) ([][]byte, error) {
	hold, entries, rewrite := func() (chan struct{}, [][]byte, func(Id, *bridge.AuthPin, [][]byte) [][]byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.entriesCalls += 1
		entries := self.entries[networkId]
		from := uint64(0)
		if after != nil {
			from = after.GetVersion()
		}
		if uint64(len(entries)) < from {
			from = uint64(len(entries))
		}
		return self.hold, slices.Clone(entries[from:]), self.rewrite
	}()
	self.started <- struct{}{}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if rewrite != nil {
		entries = rewrite(networkId, after, entries)
	}
	return entries, nil
}

func (self *aclGateTestSource) Rows(ctx context.Context, networkId Id, rowsSha256 []byte) ([]byte, error) {
	self.stateLock.Lock()
	rows, started := self.rows[networkId], self.rowsStarted
	self.stateLock.Unlock()
	if started != nil {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if rows == nil {
		return nil, ErrBlobNotFound
	}
	return rows.Rows(networkId, rowsSha256)
}

// How many Entries calls ran.
func (self *aclGateTestSource) calls() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.entriesCalls
}

// One finished load, as the cache's hook reports it.
type aclGateTestLoad struct {
	networkId Id
	pin       *bridge.AuthPin
	err       error
}

// A cache over source on clock, whose loads report on the returned channel, closed at the test's end.
func newAclGateTestCache(t *testing.T, source AclGateSource, clock Clock, settings *AclGateSettings) (*AclGateCache, chan aclGateTestLoad) {
	if settings == nil {
		settings = DefaultAclGateSettings()
	}
	settings.Log = NewNoopLogger()
	loads := make(chan aclGateTestLoad, 64)
	settings.OnLoad = func(networkId Id, pin *bridge.AuthPin, err error) {
		loads <- aclGateTestLoad{networkId: networkId, pin: pin, err: err}
	}
	cache := NewAclGateCache(context.Background(), source, clock, settings)
	t.Cleanup(cache.Close)
	return cache, loads
}

// Waits for the next load to finish, failing the test after a real-time bound that only a broken cache reaches.
func aclGateTestNextLoad(t *testing.T, loads chan aclGateTestLoad) aclGateTestLoad {
	t.Helper()
	select {
	case load := <-loads:
		return load
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("no load finished")
	}
	return aclGateTestLoad{}
}

// A network the cache holds nothing of costs one map read: no source call, no load, no store touched (R-ACL-8).
func TestAclGateMissTouchesNoStore(t *testing.T) {
	source := newAclGateTestSource()
	clock := newAclGateTestClock()
	cache, _ := newAclGateTestCache(t, source, clock, nil)
	<-clock.armed
	missing := NewId()
	for range 100 {
		if snapshot, status := cache.State(missing); snapshot != nil || status != AclGateUnknown {
			t.Fatalf("%v, %d", snapshot, status)
		}
	}
	if source.calls() != 0 || cache.Stats() != (AclGateStats{}) {
		t.Errorf("a miss read: %d calls, %+v", source.calls(), cache.Stats())
	}
	if allocations := testing.AllocsPerRun(100, func() { cache.State(missing) }); 0 < allocations {
		t.Errorf("a miss allocates %v", allocations)
	}
}

// Cold state is no pass: a network the cache tracks reads not loaded, with no snapshot to allow from, until its first
// verified state installs.
func TestAclGateUnloadedNetworkIsNeverAllowed(t *testing.T) {
	net := newTestConfigNet(t)
	source := newAclGateTestSource()
	source.publish(net)
	source.hold = make(chan struct{})
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	cache.Changed(net.networkId)
	<-source.started
	if snapshot, status := cache.State(net.networkId); snapshot != nil || status != AclGateNotLoaded {
		t.Fatalf("while loading: %v, %d", snapshot, status)
	}
	close(source.hold)
	load := aclGateTestNextLoad(t, loads)
	snapshot, status := cache.State(net.networkId)
	if load.err != nil || status != AclGateLoaded || !proto.Equal(snapshot.Pin, net.log.Pin()) || !proto.Equal(load.pin, snapshot.Pin) {
		t.Fatalf("after the load: %v, %d", load.err, status)
	}
}

// A revocation reaches the gate by its {acl_}v event, and with the event lost by the poll, which fires at
// PollInterval plus at most PollJitter.
func TestAclGateSeesARevocationByEventAndByPoll(t *testing.T) {
	net := newTestConfigNet(t)
	first, second := net.admitMemberDevice("event revoked"), net.admitMemberDevice("poll revoked")
	source := newAclGateTestSource()
	source.publish(net)
	clock := newAclGateTestClock()
	settings := DefaultAclGateSettings()
	cache, loads := newAclGateTestCache(t, source, clock, settings)
	armed := <-clock.armed
	if armed < settings.PollInterval || settings.PollInterval+settings.PollJitter < armed {
		t.Fatalf("the poll armed %v", armed)
	}
	cache.Changed(net.networkId)
	aclGateTestNextLoad(t, loads)
	revoked := func(sidecarId Id) bool {
		snapshot, status := cache.State(net.networkId)
		if status != AclGateLoaded {
			t.Fatalf("status %d", status)
		}
		return snapshot.Config.SidecarRow(sidecarId).GetRevokedAt() != 0
	}

	// by event: api's INCR reaches Changed
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	source.publish(net)
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !revoked(first.sidecarId) {
		t.Fatalf("the event's revocation: %v", load.err)
	}

	// by poll: no event, and the next poll loads it
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	source.publish(net)
	if revoked(second.sidecarId) {
		t.Fatal("seen before any trigger")
	}
	clock.fire <- clock.Now().Add(armed)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !revoked(second.sidecarId) || !proto.Equal(load.pin, net.log.Pin()) {
		t.Fatalf("the poll's revocation: %v", load.err)
	}
	<-clock.armed
}

// Triggers while a load runs coalesce: however many arrive, one more load follows it, and no two load at once.
func TestAclGateLoadsCoalesce(t *testing.T) {
	net := newTestConfigNet(t)
	source := newAclGateTestSource()
	source.publish(net)
	source.hold = make(chan struct{})
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	cache.Changed(net.networkId)
	<-source.started
	for range 20 {
		cache.Changed(net.networkId)
	}
	close(source.hold)
	aclGateTestNextLoad(t, loads)
	aclGateTestNextLoad(t, loads)
	select {
	case load := <-loads:
		t.Fatalf("a third load: %+v", load)
	default:
	}
	if calls := source.calls(); calls != 2 || cache.Stats().LoadCount != 2 {
		t.Errorf("%d reads, %+v", calls, cache.Stats())
	}
}

// A running gate can consume the same signed retained base as a cold one,
// carrying forward its pin and the membership changes the base folded.
func TestAclGateResumesAboveItsPinAfterRetention(t *testing.T) {
	net := newTestConfigNet(t)
	source := newAclGateTestSource()
	source.publish(net)
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil {
		t.Fatal(load.err)
	}
	held := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("new-member"))
	net.foldPast(held)
	source.publish(net)
	retained := net.log.Retained().Entries
	source.stateLock.Lock()
	source.rewrite = func(_ Id, _ *bridge.AuthPin, _ [][]byte) [][]byte { return retained }
	source.stateLock.Unlock()
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
		t.Fatalf("retained log after %d: %+v, %v", held, load.pin, load.err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("later-member"))
	source.publish(net)
	source.stateLock.Lock()
	source.rewrite = nil
	source.stateLock.Unlock()
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
		t.Fatalf("entry after the restored base: %+v, %v", load.pin, load.err)
	}
}

// A log restored from a base past the held log's pin keeps the held log's keys: the base's rows name a device's key by its
// hash alone, and an entry after it that this device signs, here the admission of its member's second device, applies.
func TestAclGateRestoredLogKeepsTheHeldKeys(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("restored member")
	source := newAclGateTestSource()
	source.publish(net)
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil {
		t.Fatal(load.err)
	}
	// folded too, so that what is retained starts past the entry after the gate's pin and no run applies to its log
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("folded member"))
	net.foldPast(net.n)
	source.publish(net)
	retained := net.log.Retained().Entries
	source.stateLock.Lock()
	source.rewrite = func(_ Id, _ *bridge.AuthPin, _ [][]byte) [][]byte { return retained }
	source.stateLock.Unlock()
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
		t.Fatalf("the retained log: %+v, %v", load.pin, load.err)
	}
	phone := net.device("restored member phone", member)
	net.admitDevice(laptop, phone, 0)
	source.publish(net)
	source.stateLock.Lock()
	source.rewrite = nil
	source.stateLock.Unlock()
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
		t.Fatalf("the admission after the restored base: %+v, %v", load.pin, load.err)
	}
	if snapshot, _ := cache.State(net.networkId); snapshot == nil || !snapshot.Acl.Admitted(phone.sidecarId) {
		t.Fatal("the restored log refused an admission a device of its base signed")
	}
}

// A gate that starts at a base holds every device to its own key, the first device's or another's: before the base, in the
// base's tail and after it, while it runs and when it starts anew. So the next base's rows are the gate's own too.
func TestAclGateStartedAtABaseTakesWhatEachDeviceSigned(t *testing.T) {
	net, tag, _ := newTestConfigTagNet(t)
	member, laptop := net.consentedMember("ann")
	delegation := net.delegate(net.owner, "ci", []Id{tag}, 5, net.timeMs+testConfigHourMs)
	fold := func() {
		t.Helper()
		if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	admit := func(label string) testConfigDevice {
		t.Helper()
		device := net.device(label, member)
		net.admitDevice(laptop, device, 0)
		return device
	}
	fold()
	phone, agent := admit("ann phone"), net.device("ci agent", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.agentAdmission(delegation, agent, true, net.timeMs+testConfigHourMs)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}

	source := newAclGateTestSource()
	same := func(what string, cache *AclGateCache, loads chan aclGateTestLoad) *ConfigState {
		t.Helper()
		source.publish(net)
		cache.Changed(net.networkId)
		if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
			t.Fatalf("%s: %v at %v, want %v", what, load.err, load.pin, net.log.Pin())
		}
		snapshot, status := cache.State(net.networkId)
		if status != AclGateLoaded {
			t.Fatalf("%s: status %d", what, status)
		}
		testConfigStatesEqual(t, snapshot.Config, net.log.State())
		return snapshot.Config
	}
	running, runningLoads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	if state := same("started at the base", running, runningLoads); state.SidecarRow(phone.sidecarId) == nil || state.SidecarRow(agent.sidecarId) == nil {
		t.Fatal("a device let in after the base is missing")
	}
	tablet := admit("ann tablet")
	same("while it runs", running, runningLoads)
	fold()
	same("at the next base", running, runningLoads)

	net.mustPost(tablet, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	started, startedLoads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	for what, state := range map[string]*ConfigState{
		"the one that runs": same("a device removed while it runs", running, runningLoads),
		"one started anew":  same("a device removed before it started", started, startedLoads),
	} {
		if state.SidecarRow(phone.sidecarId).GetRevokedAt() == 0 {
			t.Errorf("%s still has the removed device", what)
		}
	}
}

// The keys a gate keeps of a run are those its statements bring, proposed ones too, and past the start only those a row
// names.
func TestAclGateKeepsTheKeysOfARun(t *testing.T) {
	net := newTestConfigNet(t)
	_, laptop := net.consentedMember("ann")
	proposed := net.device("a proposed device", net.ownerMemberId)
	proposal := net.makeEntry(bridge.AuthEntryKindStatement, net.sign(net.owner, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, &protocol.AuthorityProposal{
		Header: net.header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT),
		Statement: testConfigMarshal(t, net.admission(proposed, nil, false, 0, 0)),
	}))
	store := newConfigSigningKeyStore(nil)
	aclGateKeepSigningKeys(store, append(slices.Clone(net.entries), proposal, []byte("no entry")))
	held := func(device testConfigDevice) bool {
		return store.inMemory([bridge.SigningKeyHashSize]byte(testSigningKeyHash(device.publicKey()))) != nil
	}
	if !held(laptop) || !held(proposed) {
		t.Fatalf("after the run: the laptop's %t, the proposed device's %t", held(laptop), held(proposed))
	}
	aclGateForgetSigningKeys(store, net.log.State())
	if !held(laptop) || held(proposed) {
		t.Fatalf("past the start: the laptop's %t, the proposed device's %t", held(laptop), held(proposed))
	}
}

// A run with a gap, or carrying a second A_n at a position the gate holds, is refused with an alarm, and the old state
// keeps serving; proj/'s true run then moves it on.
func TestAclGateRefusesAGapAndAForkWithAnAlarm(t *testing.T) {
	net := newTestConfigNet(t)
	source := newAclGateTestSource()
	source.publish(net)
	settings := DefaultAclGateSettings()
	settings.FailureBackoff = 0
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), settings)
	cache.Changed(net.networkId)
	aclGateTestNextLoad(t, loads)
	held, _ := cache.State(net.networkId)
	for i := range 3 {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement(string(rune('a'+i))))
	}
	source.publish(net)

	cases := []struct {
		name    string
		rewrite func(networkId Id, after *bridge.AuthPin, entries [][]byte) [][]byte
	}{
		{name: "a gap", rewrite: func(networkId Id, after *bridge.AuthPin, entries [][]byte) [][]byte {
			return append(slices.Clone(entries[:1]), entries[2:]...)
		}},
		{name: "a second A_n at a held position", rewrite: func(networkId Id, after *bridge.AuthPin, entries [][]byte) [][]byte {
			forged := &bridge.AuthEntry{}
			if err := proto.Unmarshal(net.entries[after.GetVersion()-1], forged); err != nil {
				t.Fatal(err)
			}
			forged.TimeMs += 1
			return append([][]byte{testConfigMarshal(t, forged)}, entries...)
		}},
	}
	for i, c := range cases {
		source.stateLock.Lock()
		source.rewrite = c.rewrite
		source.stateLock.Unlock()
		cache.Changed(net.networkId)
		load := aclGateTestNextLoad(t, loads)
		snapshot, _ := cache.State(net.networkId)
		if !errors.Is(load.err, ErrConfigRunRefused) || snapshot != held || cache.Stats().AlarmCount != uint64(i+1) {
			t.Errorf("%s: %v, alarms %d, pin %d", c.name, load.err, cache.Stats().AlarmCount, snapshot.Pin.GetVersion())
		}
	}
	source.stateLock.Lock()
	source.rewrite = nil
	source.stateLock.Unlock()
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
		t.Errorf("the true run: %v", load.err)
	}
}

// A base's rows whose read the gate's close or its time limit ended are a load that failed, never an alarm of a fork: a
// store that stops while it reads would else report its own log as forked.
func TestAclGateReadThatEndedIsNoFork(t *testing.T) {
	net := newTestConfigNet(t)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("a"))
	for _, c := range []struct {
		name    string
		timeout time.Duration
		ended   error
	}{
		{name: "the gate closes", ended: context.Canceled},
		{name: "the time limit", timeout: time.Millisecond, ended: context.DeadlineExceeded},
	} {
		source := newAclGateTestSource()
		source.publish(net)
		source.rowsStarted = make(chan struct{}, 1)
		settings := DefaultAclGateSettings()
		settings.LoadTimeout = c.timeout
		cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), settings)
		cache.Changed(net.networkId)
		select {
		case <-source.rowsStarted:
		case load := <-loads:
			t.Fatalf("%s: the load read no rows: %v", c.name, load.err)
		}
		if c.timeout == 0 {
			cache.Close()
		}
		load := aclGateTestNextLoad(t, loads)
		if stats := cache.Stats(); !errors.Is(load.err, c.ended) || !errors.Is(load.err, ErrConfigFork) || stats.AlarmCount != 0 || stats.LoadFailureCount != 1 {
			t.Errorf("%s: %v, %+v", c.name, load.err, stats)
		}
	}
}

// The same for a gate that holds a log: the read that ended is that of a base above its pin, reached entry by entry or
// in a log retained from that base on.
func TestAclGateHeldReadThatEndedIsNoFork(t *testing.T) {
	for _, retained := range []bool{false, true} {
		net := newTestConfigNet(t)
		source := newAclGateTestSource()
		source.publish(net)
		cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
		cache.Changed(net.networkId)
		if load := aclGateTestNextLoad(t, loads); load.err != nil {
			t.Fatal(load.err)
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("a"))
		net.foldPast(net.n)
		source.publish(net)
		source.stateLock.Lock()
		if retained {
			entries := net.log.Retained().Entries
			source.rewrite = func(_ Id, _ *bridge.AuthPin, _ [][]byte) [][]byte { return entries }
		}
		source.rowsStarted = make(chan struct{}, 1)
		source.stateLock.Unlock()
		cache.Changed(net.networkId)
		select {
		case <-source.rowsStarted:
		case load := <-loads:
			t.Fatalf("retained %t: the load read no rows: %v", retained, load.err)
		}
		cache.Close()
		load := aclGateTestNextLoad(t, loads)
		if stats := cache.Stats(); !errors.Is(load.err, context.Canceled) || stats.AlarmCount != 0 || stats.LoadFailureCount != 1 {
			t.Errorf("retained %t: %v, %+v", retained, load.err, stats)
		}
	}
}

// Past its byte budget the cache drops the loaded state of the network read longest ago, never the one it just
// loaded; that network reads not loaded, keeps its pin, reloads on the next scope check, and a cold start below its pin is
// refused with an alarm.
func TestAclGateEvictsUnderItsByteBudgetAndKeepsPins(t *testing.T) {
	source := newAclGateTestSource()
	nets := []*testConfigNet{}
	for _, label := range []string{"x", "y", "z"} {
		net := newTestConfigNetNamed(t, label)
		for i := range 2 {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement(label+string(rune('0'+i))))
		}
		source.publish(net)
		nets = append(nets, net)
	}
	probe, probeLoads := newAclGateTestCache(t, source, newAclGateTestClock(), nil)
	probe.Changed(nets[0].networkId)
	aclGateTestNextLoad(t, probeLoads)
	oneNetwork := probe.byteTotal.Load()

	settings := DefaultAclGateSettings()
	settings.ByteBudget = 2*oneNetwork + oneNetwork/2
	settings.PollInterval = 0
	settings.FailureBackoff = 0
	settings.PollInterval = 0
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), settings)
	for _, net := range nets[:2] {
		cache.Changed(net.networkId)
		if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
			t.Fatalf("loading network %s: %+v", net.networkId, load)
		}
	}
	// Wait for both loaders to retire before testing their eviction order.
	cache.goroutines.Wait()
	cache.epoch.Add(1)
	cache.State(nets[0].networkId)
	cache.Changed(nets[2].networkId)
	aclGateTestNextLoad(t, loads)
	statuses := []AclGateStatus{}
	for _, net := range nets {
		_, status := cache.State(net.networkId)
		statuses = append(statuses, status)
	}
	if !slices.Equal(statuses, []AclGateStatus{AclGateLoaded, AclGateNotLoaded, AclGateLoaded}) || cache.Stats().EvictionCount != 1 {
		t.Fatalf("statuses %v, %+v", statuses, cache.Stats())
	}

	// the evicted network keeps its pin: a stale store's cold start below it is refused with an alarm, the true one
	// reloads
	evicted := nets[1]
	source.stateLock.Lock()
	source.entries[evicted.networkId] = slices.Clone(evicted.entries[:len(evicted.entries)-1])
	source.stateLock.Unlock()
	checkScope := func() AclScopeAnswer {
		return cache.HonorScope(evicted.networkId, evicted.owner.sidecarId, evicted.configRepoId(), AclEvsAdmin, AclTokenAudienceEvs, aclTestNow)
	}
	if answer := checkScope(); answer != AclScopeUnknown {
		t.Fatalf("scope after eviction: %v", answer)
	}
	if load := aclGateTestNextLoad(t, loads); !errors.Is(load.err, ErrConfigBelowPin) || cache.Stats().AlarmCount != 1 {
		t.Fatalf("a cold start below the pin: %v", load.err)
	}
	if _, status := cache.State(evicted.networkId); status != AclGateNotLoaded {
		t.Errorf("after the refused cold start: %d", status)
	}
	source.publish(evicted)
	if answer := checkScope(); answer != AclScopeUnknown {
		t.Fatalf("scope before the pinned log reloads: %v", answer)
	}
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, evicted.log.Pin()) {
		t.Fatalf("the reload: %v", load.err)
	}
	if answer := checkScope(); answer != AclScopeHonored {
		t.Fatalf("owner's scope after reload: %v", answer)
	}
}

func TestAclGateRejectsAnotherNetworksSignedLog(t *testing.T) {
	requested := newTestConfigNetNamed(t, "requested network")
	other := newTestConfigNetNamed(t, "other network")
	other.mustPost(other.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, other.memberAdmitStatement("extra member"))
	source := newAclGateTestSource()
	source.publish(other)
	// A valid log returned at the wrong source address.
	source.genesis[requested.networkId] = other.signedGenesis
	source.entries[requested.networkId] = other.entries
	settings := DefaultAclGateSettings()
	settings.PollInterval = 0
	settings.FailureBackoff = 0
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), settings)
	RequestAclGateSnapshot(cache, requested.networkId)
	if load := aclGateTestNextLoad(t, loads); !errors.Is(load.err, ErrConfigRunRefused) || load.pin != nil {
		t.Fatalf("loaded another network's signed log: %+v", load)
	}
	if snapshot, _ := cache.State(requested.networkId); snapshot != nil {
		t.Fatal("published the other network's state")
	}
	source.publish(requested)
	RequestAclGateSnapshot(cache, requested.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, requested.log.Pin()) {
		t.Fatalf("recovering the requested network: %+v", load)
	}
	held, _ := cache.State(requested.networkId)
	requested.mustPost(requested.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, requested.memberAdmitStatement("added after pin"))
	requested.foldPast(held.Pin.GetVersion())
	source.publish(requested)
	retained := requested.log.Retained().Entries
	// The source has compacted past the pin, but serves another network's rows for the new base.
	source.stateLock.Lock()
	source.rewrite = func(_ Id, _ *bridge.AuthPin, _ [][]byte) [][]byte { return retained }
	source.rows[requested.networkId] = ConfigRowsOnlySource(func(_ Id, _ []byte) ([]byte, error) {
		return other.source.Rows(other.networkId, other.log.State().Base().GetRowsSha256())
	})
	source.stateLock.Unlock()
	cache.Changed(requested.networkId)
	if load := aclGateTestNextLoad(t, loads); !errors.Is(load.err, ErrConfigFork) {
		t.Fatalf("accepted a retained rebuild with another network's rows: %+v", load)
	}
	if current, _ := cache.State(requested.networkId); current != held {
		t.Fatal("lost the last verified snapshot")
	}
	source.publish(requested)
	cache.Changed(requested.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, requested.log.Pin()) {
		t.Fatalf("rebuilding after the requested network's rows returned: %+v", load)
	}
}

// newTestConfigNet's network under ids of its own, so several share one cache.
func newTestConfigNetNamed(t *testing.T, label string) *testConfigNet {
	self := &testConfigNet{
		t:             t,
		networkId:     testConfigId(label + " network"),
		ownerMemberId: testConfigId(label + " owner member"),
		source:        newTestConfigRowsSource(),
		timeMs:        testConfigStartMs,
		statesAt:      map[uint64]*ConfigState{},
		verdicts:      map[uint64]ConfigVerdict{},
	}
	self.owner = testConfigDevice{sidecarId: testConfigId(label + " owner device"), memberId: self.ownerMemberId, key: testConfigDeviceKey(label + " owner device")}
	genesis := &bridge.Genesis{
		NetworkId:              self.networkId.Bytes(),
		ConfigRepoId:           testConfigId(label + " config repo").Bytes(),
		OwnerMemberId:          self.ownerMemberId.Bytes(),
		OwnerSidecarId:         self.owner.sidecarId.Bytes(),
		OwnerIdentityPublicKey: self.owner.publicKey(),
		TimeMs:                 testConfigStartMs,
	}
	self.signedGenesis = self.sign(self.owner, bridge.SignedType_SIGNED_GENESIS, genesis)
	self.chain = bridge.GenesisChain(self.signedGenesis)
	log, err := NewConfigLog(testConfigLogSettings(), self.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	self.log = log
	self.statesAt[0] = log.State()
	rows := &bridge.ProjectionRows{
		Members: []*bridge.MemberRow{{MemberId: self.ownerMemberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}},
		Sidecars: []*bridge.SidecarRow{{
			SidecarId:         self.owner.sidecarId.Bytes(),
			AdmissionSigners:  [][]byte{self.owner.sidecarId.Bytes()},
			IdentityKeySha256: testSigningKeyHash(self.owner.publicKey()),
			IdentityAlg:       configIdentityAlgDouble,
			MemberId:          self.ownerMemberId.Bytes(),
			AdmissionSha256:   self.chain[:],
		}},
	}
	if verdict := self.pushBase(self.owner, rows, 0, 1, 0); !verdict.Accepted() {
		t.Fatalf("base 1: %v", verdict.Refusal)
	}
	return self
}

// A load that fails holds the network's next load back by FailureBackoff, every trigger meanwhile coalescing into it,
// so a gate asking on each request while the source fails costs one read a wait.
func TestAclGateBacksOffAfterAFailedLoad(t *testing.T) {
	net := newTestConfigNet(t)
	source := newAclGateTestSource()
	clock := newAclGateTestClock()
	settings := DefaultAclGateSettings()
	settings.PollInterval = 0
	cache, loads := newAclGateTestCache(t, source, clock, settings)
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err == nil {
		t.Fatal("a load of an unpublished network read")
	}
	if armed := <-clock.armed; armed != settings.FailureBackoff {
		t.Fatalf("the back-off armed %v", armed)
	}
	source.publish(net)
	for range 20 {
		cache.Changed(net.networkId)
	}
	if calls := source.calls(); calls != 0 {
		t.Fatalf("%d reads during the back-off", calls)
	}
	clock.fire <- clock.Now().Add(settings.FailureBackoff)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || !proto.Equal(load.pin, net.log.Pin()) {
		t.Fatalf("the load after the back-off: %v", load.err)
	}
	select {
	case load := <-loads:
		t.Fatalf("another load: %+v", load)
	default:
	}
}
