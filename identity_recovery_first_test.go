//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// The network's first recovery code on a computer that can't ask for its unlock (identity_recovery_first.go; owner
// decision 1475): it passes for the person's own call on the device that started the network, in the process that did, for
// five minutes, once and while the log holds none. Every other code asks as before.

package sidecar

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A revoke world's authority that names who started the network, and tells its entries' times.
type testStartedAuthority struct {
	*revokeTestAuthority
	starterId Id
}

func (self *testStartedAuthority) Starter() (Id, bool) {
	return self.starterId, self.starterId != (Id{})
}

func (self *testStartedAuthority) EntryTimeAtOnce(n uint64) (at time.Time, ok bool) {
	self.edit(func() { at, ok = self.entryTimes[n] })
	return at, ok
}

// A device whose process started its network just now, behind a daemon on a computer that can't ask.
type firstCodeWorld struct {
	*revokeTestWorld
	started *testDaemon
	client  *DaemonClient
	unlock  *testRecoveryUnlock
	log     *testStartedAuthority
}

func newFirstCodeWorld(t *testing.T) *firstCodeWorld {
	t.Helper()
	core, _, _ := newRecoveryBindWorld(t)
	world := &firstCodeWorld{revokeTestWorld: core, log: &testStartedAuthority{revokeTestAuthority: core.authority, starterId: core.selfId}}
	t.Cleanup(core.sidecar.InstallAuthority(world.log))
	world.started = startTestRecoveryDaemon(t, core.sidecar, nil)
	world.unlock = testRecoveryUnlockOf(t, world.started)
	world.answer(PersonUnlockNotInstalled)
	world.client = dialTestDaemon(t, world.started, DaemonModeControl)
	core.sidecar.noteStartedHere(core.sidecar.currentIdentity().NetworkId)
	return world
}

// The computer answers every asking with reason from now on.
func (self *firstCodeWorld) answer(reason PersonUnlockReason) {
	self.unlock.setAnswer(func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: reason} })
}

// Binds the code of first: whether it was signed, else the refusal's code.
func (self *firstCodeWorld) bind(t *testing.T, first byte) (bool, string) {
	t.Helper()
	keys := testRecoveryKeys(t, first)
	before := len(self.posted(t))
	reply, err := bindTestRecoveryCode(t, self.client, keys, true)
	if err != nil {
		t.Fatal(err)
	}
	signed := slices.Equal(reply.KeySha256, keys.KeySha256())
	if posts := len(self.posted(t)) - before; signed != (posts == 1) || !signed && posts != 0 {
		t.Fatalf("signed %t with %d statements", signed, posts)
	}
	return signed, reply.RefusalCode
}

func (self *firstCodeWorld) refused(t *testing.T, first byte, code string) {
	t.Helper()
	if signed, refusal := self.bind(t, first); signed || refusal != code {
		t.Errorf("signed %t, refused with %q, not %q", signed, refusal, code)
	}
}

// The refusal of a computer that has nothing to unlock with.
const testFirstCodeNoUnlock = DaemonRecoveryUnlockPrefix + string(PersonUnlockNotInstalled)

// Once, within five minutes of the network's start, on the device that started it.
func TestTheFirstCodeNeedsNoUnlockWhereNoneCanBeAskedFor(t *testing.T) {
	world := newFirstCodeWorld(t)
	world.clock.advance(firstRecoveryCodeWait - time.Second)
	if signed, refusal := world.bind(t, 0x31); !signed {
		t.Fatalf("the first code was refused: %q", refusal)
	}
	// the log needn't have it yet
	world.refused(t, 0x32, testFirstCodeNoUnlock)
}

// A log that holds a code has had its first.
func TestTheFirstCodeNeedsAnUnlockWhereTheLogHoldsAnother(t *testing.T) {
	world := newFirstCodeWorld(t)
	world.authority.edit(func() {
		world.authority.bindings[world.memberId] = &bridge.RecoveryBindingRow{KeySha256: testRecoveryKeys(t, 0x41).KeySha256(), At: 3}
	})
	world.refused(t, 0x33, testFirstCodeNoUnlock)
}

func TestTheFirstCodeNeedsAnUnlockAfterFiveMinutes(t *testing.T) {
	world := newFirstCodeWorld(t)
	world.clock.advance(firstRecoveryCodeWait)
	world.refused(t, 0x34, testFirstCodeNoUnlock)
}

func TestTheFirstCodeNeedsAnUnlockAfterARestart(t *testing.T) {
	world := newFirstCodeWorld(t)
	world.sidecar.firstCode.startedAt = time.Time{}
	world.refused(t, 0x35, testFirstCodeNoUnlock)
}

func TestTheFirstCodeNeedsAnUnlockOnASecondDevice(t *testing.T) {
	world := newFirstCodeWorld(t)
	world.log.starterId = world.otherId
	world.refused(t, 0x36, testFirstCodeNoUnlock)
}

func TestTheFirstCodeNeedsAnUnlockWhereTheComputerAsks(t *testing.T) {
	world := newFirstCodeWorld(t)
	// a prompt that fails is one of a computer that has it
	world.answer(PersonUnlockFailed)
	world.refused(t, 0x37, DaemonRecoveryUnlockPrefix+string(PersonUnlockFailed))
	world.answer(PersonUnlockDeclined)
	world.refused(t, 0x37, DaemonRecoveryUnlockPrefix+string(PersonUnlockDeclined))
	// and one that asked a person once can ask, whatever it says next
	world.answer(PersonUnlockNoAgent)
	world.refused(t, 0x37, DaemonRecoveryUnlockPrefix+string(PersonUnlockNoAgent))
}

func TestTheFirstCodeIsNotForAnAgent(t *testing.T) {
	world := newFirstCodeWorld(t)
	anchor := &DaemonRecoveryAnchorReply{}
	if err := world.client.Call(t.Context(), DaemonMethodRecoveryAnchor, &DaemonRecoveryScope{}, false, anchor); err != nil {
		t.Fatal(err)
	}
	runTestAgentHere(t, world.sidecar)
	_, err := bindTestRecoveryCodeAt(t, world.client, testRecoveryKeys(t, 0x38), anchor, true)
	requireTestAgentRefused(t, err)
	// nor where the dispatch let it through
	call := &DaemonCall{daemon: world.started.daemon, NetworkId: *world.sidecar.NetworkId(), Sidecar: world.sidecar, Confirmed: true,
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(os.Getpid())}}
	if _, ok := world.started.daemon.takeFirstRecoveryCode(t.Context(), call); ok {
		t.Error("an agent's call took the first code")
	}
	if posts := world.posted(t); len(posts) != 0 {
		t.Errorf("%d statements for an agent", len(posts))
	}
}

func TestTheFirstCodeIsNotForACallerThatNobodyCanName(t *testing.T) {
	world := newFirstCodeWorld(t)
	for name, hello := range map[string]*DaemonHello{
		"no process": {Mode: DaemonModeControl}, "a hook": {Mode: DaemonModeHook, PeerPid: int64(os.Getpid())},
		"an agent's session": {Mode: DaemonModeControl, PeerPid: int64(os.Getpid()), Agent: "lead"},
		"a container":        {Mode: DaemonModeControl, PeerPid: int64(os.Getpid()), fromContainer: true},
	} {
		call := &DaemonCall{daemon: world.started.daemon, NetworkId: *world.sidecar.NetworkId(), Sidecar: world.sidecar, Confirmed: true, Hello: hello}
		if _, ok := world.started.daemon.takeFirstRecoveryCode(t.Context(), call); ok {
			t.Errorf("%s took the first code", name)
		}
	}
}

func TestTheFirstCodeIsTakenAgainWhereNothingWasSigned(t *testing.T) {
	world := newFirstCodeWorld(t)
	world.deltaApi.answers = []string{"refused"}
	if _, err := bindTestRecoveryCode(t, world.client, testRecoveryKeys(t, 0x39), true); err == nil {
		t.Fatal("a refused post bound a code")
	}
	reply, err := bindTestRecoveryCode(t, world.client, testRecoveryKeys(t, 0x39), true)
	if err != nil || len(reply.KeySha256) == 0 {
		t.Errorf("the second try: %+v, %v", reply, err)
	}
}

func TestTheFirstCodeIsTakenInAnAppsTwoCalls(t *testing.T) {
	world := newFirstCodeWorld(t)
	keys := testRecoveryKeys(t, 0x3a)
	networkId, genesisSha256, err := world.sidecar.RecoveryAnchor()
	if err != nil {
		t.Fatal(err)
	}
	genesisSig, err := keys.SignGenesis(networkId, genesisSha256)
	if err != nil {
		t.Fatal(err)
	}
	begun, bound := &DaemonPresenceBeginReply{}, &DaemonRecoveryBindReply{}
	if err := world.client.Call(t.Context(), DaemonMethodRecoveryBindBegin, &DaemonRecoveryBindParams{SigningPublicKey: keys.SigningPublicKey(),
		XwingPublicKey: keys.XwingPublicKey(), GenesisSig: genesisSig}, true, begun); err != nil || begun.ActId == nil {
		t.Fatalf("the first call: %+v, %v", begun, err)
	}
	if err := world.client.Call(t.Context(), DaemonMethodRecoveryBindFinish, &DaemonPresenceFinishParams{ActId: *begun.ActId}, true, bound); err != nil ||
		!slices.Equal(bound.KeySha256, keys.KeySha256()) {
		t.Fatalf("the second call: %+v, %v", bound, err)
	}
}

// Only the process that anchored the network on its own device's draft started it. One that finds a network started, by
// itself before a restart or by another device, did not. A draft that an earlier process left is the next one's start.
func TestAStartIsOfTheProcessThatMadeIt(t *testing.T) {
	for _, test := range []struct {
		name       string
		own, draft bool
		restart    bool
		starts     bool
	}{
		{name: "its own draft", own: true, draft: true, starts: true},
		{name: "its own draft, from before a restart", own: true, draft: true, restart: true, starts: true},
		{name: "its own, started before", own: true},
		{name: "another device was first", draft: true},
	} {
		world := newNetworkStartWorld(t)
		running, owner := world.sidecar, testNetworkStarter()
		if test.restart {
			// no start was asked for, which takes a second sign-in: the generation stays the first
			running = world.restart(running, 1)
		}
		if test.own {
			owner.sidecarId = running.currentIdentity().SidecarId
		}
		source, err := running.firstUseStore(world.api.networkId)
		if err != nil {
			t.Fatal(test.name+":", err)
		}
		clearDraft := func() error { return nil }
		if !test.draft {
			clearDraft = nil
		}
		if err := world.follower(running).trustFirstUseGenesis(source, world.genesis(owner), clearDraft); err != nil {
			t.Fatal(test.name+":", err)
		}
		if started := !running.firstCode.startedAt.IsZero(); started != test.starts {
			t.Errorf("%s: started here: %t", test.name, started)
		}
	}
}

// When the code that counts was made: by its row, else by its entry, and kept once the log drops the entry.
func TestRecoveryCodeMade(t *testing.T) {
	world := newFirstCodeWorld(t)
	if _, ok := world.sidecar.RecoveryCodeMade(); ok {
		t.Error("a time without a code")
	}
	madeAt := time.UnixMilli(1_790_000_000_000)
	bind := func(first byte, at uint64, timeMs int64) {
		world.authority.edit(func() {
			world.authority.bindings[world.memberId] = &bridge.RecoveryBindingRow{KeySha256: testRecoveryKeys(t, first).KeySha256(), At: at, TimeMs: timeMs}
		})
	}
	// far past every entry the world has a time of
	const entry = 40_000
	bind(0x51, entry, 0)
	if _, ok := world.sidecar.RecoveryCodeMade(); ok {
		t.Error("a time for an entry that isn't here")
	}
	world.authority.edit(func() { world.authority.entryTimes[entry] = madeAt })
	if at, ok := world.sidecar.RecoveryCodeMade(); !ok || !at.Equal(madeAt) {
		t.Errorf("by its entry: %s, %t", at, ok)
	}
	world.authority.edit(func() { delete(world.authority.entryTimes, entry) })
	if at, ok := world.sidecar.RecoveryCodeMade(); !ok || !at.Equal(madeAt) {
		t.Errorf("kept: %s, %t", at, ok)
	}
	bind(0x52, entry+1, madeAt.Add(time.Hour).UnixMilli())
	if at, ok := world.sidecar.RecoveryCodeMade(); !ok || !at.Equal(madeAt.Add(time.Hour)) {
		t.Errorf("a newer code by its row: %s, %t", at, ok)
	}
}
