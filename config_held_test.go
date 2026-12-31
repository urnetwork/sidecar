//go:build !ios_extension

// What a held log still learns (owner decision 1247): a policy's unknown word holds a release as a feature it lacks does,
// removals go on past the hold and across a restart, and an update takes the log up where it stopped.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A policy with an action that this release does not know.
const testConfigHeldPolicy = `{"grants": [{"src": ["autogroup:member"], "dst": ["*"], "allow": ["a-later-action"]}]}`

// Compiles as registerTestConfigAclCompiler does, from a head whose policy this release reads.
func registerTestConfigHeldCompiler(t testing.TB) {
	t.Helper()
	t.Cleanup(RegisterConfigAclCompiler(func(head *ConfigHead, rows *ConfigCompileRows) (*protocol.AclRows, error) {
		if err := aclHeadUnknownWord(head); err != nil {
			return nil, err
		}
		aclSortRows(rows.AclStatements)
		return rows.AclStatements, nil
	}))
}

// One client that holds at a policy it can't read, with who is in its network.
type testConfigHeldWorld struct {
	*testConfigClientWorld
	// the member who stays, and their two devices; the member who goes, and theirs
	member       Id
	first        testConfigDevice
	second       testConfigDevice
	leaver       Id
	leaverDevice testConfigDevice
	baseAt       uint64
	settings     *ConfigClientSettings
}

// A world caught up at a base this release reads, whose next base holds an unknown word and stands in api unpublished.
func newTestConfigHeldWorld(t *testing.T) (*testConfigHeldWorld, *ConfigClient) {
	t.Helper()
	world := &testConfigHeldWorld{testConfigClientWorld: newTestConfigClientWorld(t)}
	registerTestConfigHeldCompiler(t)
	net := world.net
	world.settings = DefaultConfigClientSettings()
	world.member, world.first = net.consentedMember("m")
	world.second = net.device("m second", world.member)
	net.admitDevice(world.first, world.second, 0)
	world.leaver, world.leaverDevice = net.consentedMember("p")
	net.fold(net.owner, net.n, 2)
	world.publish()
	client := world.client(world.settings)
	world.caughtUp(client)
	world.heads.holdPolicy(testConfigHeldPolicy, net.n)
	net.fold(net.owner, net.n, 3)
	world.baseAt = net.n
	return world, client
}

// Publishes and has client follow to its stop.
func (self *testConfigHeldWorld) follow(client *ConfigClient) {
	self.t.Helper()
	self.publish()
	ctx, cancel := context.WithTimeout(self.t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := client.CatchUp(ctx); !errors.Is(err, ErrConfigUpgradeRequired) {
		self.t.Fatalf("a follow of a held log: %v", err)
	}
}

func (self *testConfigHeldWorld) revoke(device testConfigDevice) {
	self.t.Helper()
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, self.net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
}

func (self *testConfigHeldWorld) removeLeaver() {
	self.t.Helper()
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: self.net.header(), MemberId: self.leaver.Bytes()})
}

// What client answers at the hold: its own position, everybody but the removed devices, and the leaver only where stays.
func (self *testConfigHeldWorld) checkHeld(client *ConfigClient, removed []testConfigDevice, stays bool) {
	self.t.Helper()
	hold := client.Fork()
	if !hold.Held() || hold.Rederiving || !hold.UnknownWord || hold.UpgradeRequired != 0 || hold.N != self.baseAt || errors.Is(hold, ErrConfigFork) {
		self.t.Fatalf("the client's stop is %v", hold)
	}
	state := client.State()
	if state.Pin().GetVersion() != self.baseAt-1 {
		self.t.Fatalf("the position moved to %d", state.Pin().GetVersion())
	}
	for _, device := range []testConfigDevice{self.first, self.second, self.leaverDevice} {
		gone := slices.ContainsFunc(removed, func(other testConfigDevice) bool { return other.sidecarId == device.sidecarId })
		if state.SidecarRow(device.sidecarId).GetRevokedAt() != 0 != gone {
			self.t.Fatalf("device %s removed: %t", device.sidecarId, !gone)
		}
		// what was signed at the position is judged as it stood there
		judged, err := state.StateAt(state.Pin())
		if err != nil || judged.SidecarRow(device.sidecarId).GetRevokedAt() != 0 {
			self.t.Fatalf("device %s at the position itself: %v", device.sidecarId, err)
		}
	}
	if state.Member(self.leaver) != nil != stays {
		self.t.Fatalf("the member who left still stands: %t", !stays)
	}
}

// The network's policy gains a word this release does not know: it asks for an update, keeps what it held, admits nobody,
// and people and devices that are removed since lose their rights here too, at once, after a restart and until the update,
// which takes up the log where it stopped.
func TestUnknownPolicyWordHoldsAndRemovalsGoOn(t *testing.T) {
	world, client := newTestConfigHeldWorld(t)
	net := world.net
	entries := make(chan *SidecarAuthorityEntry, 16)
	client.AddEntryCallback(func(entry *SidecarAuthorityEntry) { entries <- entry })
	device, told := testUpgradeHoldSidecar(client)
	if device.UpdateRequired() {
		t.Fatal("asks for an update before the word came")
	}

	joined := net.device("m third", world.member)
	net.admitDevice(world.first, joined, 0)
	world.revoke(world.second)
	revokedAt := net.n
	world.follow(client)
	world.checkHeld(client, []testConfigDevice{world.second}, true)
	if client.State().SidecarRow(joined.sidecarId) != nil {
		t.Fatal("a held log admits a device")
	}
	asks := func(what string, device *Sidecar, told chan bool) {
		t.Helper()
		select {
		case required := <-told:
			if !required || !device.UpdateRequired() {
				t.Fatalf("%s asks for no update", what)
			}
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("%s told nobody of the update", what)
		}
	}
	asks("the unknown word", device, told)

	// a new device, whose first page starts at the base it can't read, says so too
	later := &testConfigClientWorld{t: t, net: net, projection: newTestConfigProjection(net), heads: newTestConfigHeadReader(net),
		store: newTestConfigClientStore(), clock: newTestConfigClock(), gkm: &testConfigGkm{}}
	later.projection.retainedFrom = world.baseAt
	later.heads.holdPolicy(testConfigHeldPolicy, world.baseAt-1)
	started, startedTold := testUpgradeHoldSidecar(later.client(nil))
	asks("a new device", started, startedTold)

	// the hold stands, and the next removal comes with the next follow
	world.removeLeaver()
	leftAt := net.n
	world.follow(client)
	gone := []testConfigDevice{world.second, world.leaverDevice}
	world.checkHeld(client, gone, false)
	for _, want := range []struct {
		n          uint64
		signedType bridge.SignedType
	}{{n: revokedAt, signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE}, {n: leftAt, signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE}} {
		entry := <-entries
		if !entry.PastHold || !entry.Applied || entry.Pin.GetVersion() != want.n || len(entry.Effects) != 1 || entry.Effects[0].Type != want.signedType {
			t.Fatalf("the entry at %d was told as %+v", want.n, entry)
		}
	}
	if at, ok := client.Authority().EntryTime(leftAt); !ok || at.IsZero() {
		t.Fatal("the removal has no time")
	}
	world.gkm.stateLock.Lock()
	positions := slices.Clone(world.gkm.positions)
	world.gkm.stateLock.Unlock()
	if slices.Max(positions) != world.baseAt-1 || len(positions) < 3 || positions[len(positions)-2] != world.baseAt-1 {
		t.Fatalf("the key client heard of %v", positions)
	}
	if upgrades, headAlarms := world.upgradeEvents(); len(upgrades) != 1 || headAlarms != 0 {
		t.Fatalf("%d upgrade_required, %d head alarms", len(upgrades), headAlarms)
	}

	// a restart knows who went before it can read there. It may be an update that knows the word, which the kept log doesn't
	// name, so it asks for one only once it met the word itself (SidecarConfigFollower.UpgradeHold)
	client.Close()
	world.projection.withhold(world.baseAt)
	again := world.client(world.settings)
	world.checkHeld(again, gone, false)
	restarted, restartedTold := testUpgradeHoldSidecar(again)
	if !restarted.UpdateRequired() {
		t.Fatal("a restart asks for no update")
	}
	select {
	case required := <-restartedTold:
		if !required {
			t.Fatal("a restart told of the update before it could be asked for")
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("a restart told nobody of the update")
	}
	world.projection.withhold(0)
	world.follow(again)
	world.checkHeld(again, gone, false)
	asks("a restart", restarted, restartedTold)
	again.Close()

	// updated
	world.heads.holdPolicy("", 0)
	updated := world.client(world.settings)
	testConfigStatesEqual(t, world.caughtUp(updated), net.log.State())
	if fork := updated.Fork(); fork != nil {
		t.Fatalf("the updated release stops at %v", fork)
	}
	if current, _ := testUpgradeHoldSidecar(updated); current.UpdateRequired() {
		t.Fatal("the updated release asks for an update")
	}
	if held := world.store.document(t).Held; held != nil {
		t.Fatalf("the updated release keeps the hold: %+v", held)
	}
}

// api's retention point passed the removals: the next base, which no longer holds the removed, says who went. One admitted
// past the hold is no removal, and neither is one whom the base's fold does not reach.
func TestHeldLogLearnsRemovalsFromALaterBase(t *testing.T) {
	world, client := newTestConfigHeldWorld(t)
	net := world.net
	world.follow(client)
	world.checkHeld(client, nil, true)
	joined := net.device("m third", world.member)
	net.admitDevice(world.first, joined, 0)
	world.revoke(world.second)
	world.removeLeaver()
	net.fold(net.owner, net.n, 4)
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = net.n
	world.projection.stateLock.Unlock()
	world.follow(client)
	world.checkHeld(client, []testConfigDevice{world.second, world.leaverDevice}, false)
	if client.State().SidecarRow(joined.sidecarId) != nil {
		t.Fatal("a held log admits a device from a later base")
	}
}

// A feature this release lacks holds it the same way, and a second log past the hold ends the walk with an alarm and takes
// nothing back.
func TestHeldFeatureLearnsRemovalsUntilASecondLog(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	net := world.net
	net.log.authFeatures = AuthFeatureAgentRepos
	member, first := net.consentedMember("m")
	second := net.device("m second", member)
	net.admitDevice(first, second, 0)
	net.fold(net.owner, net.n, 2)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(3))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, 3)
	follow := func() {
		t.Helper()
		world.publish()
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		if err := client.CatchUp(ctx); !errors.Is(err, ErrConfigUpgradeRequired) {
			t.Fatalf("a follow of a held log: %v", err)
		}
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	follow()
	if row := client.State().SidecarRow(second.sidecarId); row.GetRevokedAt() == 0 {
		t.Fatal("a device removed past the hold still stands")
	}

	// the next entry api serves does not follow the one this reader read
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	forged := &bridge.AuthEntry{}
	if err := proto.Unmarshal(net.entries[net.n-1], forged); err != nil {
		t.Fatal(err)
	}
	forged.PrevChain = make([]byte, sha256.Size)
	net.entries[net.n-1] = testConfigMarshal(t, forged)
	follow()
	if row := client.State().SidecarRow(first.sidecarId); row.GetRevokedAt() != 0 {
		t.Fatal("an entry off the log removed a device")
	}
	if row := client.State().SidecarRow(second.sidecarId); row.GetRevokedAt() == 0 {
		t.Fatal("a second log took a removal back")
	}
	if _, headAlarms := world.upgradeEvents(); headAlarms != 1 {
		t.Fatalf("%d head alarms for a second log", headAlarms)
	}
}

// The readers that take one state for each position take the state again as somebody is removed past a hold.
func TestHeldRemovalReachesTheEngineAndTheKeys(t *testing.T) {
	world, client := newTestConfigHeldWorld(t)
	world.follow(client)
	engine := NewAclEngine(world.first.sidecarId, nil, nil, nil)
	follower, err := NewAclFollower(t.Context(), &AclFollowerArgs{Source: client, Engine: engine})
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	keys := &GkmGroupClient{args: &GkmGroupClientArgs{}, clock: RealClock{}, rebindWake: make(chan struct{}, 1), log: NewNoopLogger(),
		statePosition: NewMonitorValue(uint64(0))}
	before := client.State()
	keys.AuthAdvanced(before)
	if !engine.State().ConsentedFor(world.second.sidecarId, world.member) {
		t.Fatal("the device has no standing before it is removed")
	}
	world.revoke(world.second)
	world.follow(client)
	if engine.State().ConsentedFor(world.second.sidecarId, world.member) {
		t.Fatal("the engine still lets the removed device in")
	}
	if judged, err := engine.stateAt(client.Pin()); err != nil || !judged.ConsentedFor(world.second.sidecarId, world.member) {
		t.Fatalf("what the device signed at the position no longer counts: %v", err)
	}
	if authorityRemovedThrough(client.Authority()) == 0 {
		t.Fatal("a session with the removed device goes on")
	}
	keys.AuthAdvanced(client.State())
	if keys.state != GkmAuthView(client.State()) {
		t.Fatal("the key client kept the state with the removed device")
	}
	keys.AuthAdvanced(before)
	if keys.state != GkmAuthView(client.State()) {
		t.Fatal("the key client went back")
	}
}

// Which refusals are a newer release's word, through the compile that a base's head goes by, and which are a fault in any
// release.
func TestCompileAclTellsAnUnknownWord(t *testing.T) {
	for source, unknown := range map[string]bool{
		testConfigHeldPolicy:    true,
		`{"a-later-block": {}}`: true,
		`{"grants": [{"src": ["autogroup:later"], "dst": ["*"], "allow": ["dial"]}]}`:                           true,
		`{"grants": [{"src": ["later:x"], "dst": ["*"], "allow": ["dial"]}]}`:                                   true,
		`{"grants": [{"src": ["autogroup:member"], "dst": ["compute:later"], "allow": ["use"]}]}`:               true,
		`{"requests": [{"src": ["autogroup:member"], "dst": ["*"], "allow": ["dial"], "evidence": ["later"]}]}`: true,
		`{"compute": {"later": 1}}`:    true,
		`{"grants": [], "grants": []}`: false,
		`{"grants": [{"src": ["tag:NOT A TAG"], "dst": ["*"], "allow": ["dial"]}]}`: false,
		`{"grants": 7}`: false,
		`{`:             false,
	} {
		input := newAclCompileWorld("unknown word").input()
		input.Policy = []byte(source)
		input.AuthFeatures = AuthFeatureComputePolicy
		_, err := CompileAcl(input)
		if !errors.Is(err, ErrAclPolicyInvalid) || errors.Is(err, ErrAclPolicyUnknownWord) != unknown {
			t.Errorf("%s: %v, a later release's word: %t", source, err, !unknown)
		}
	}
}
