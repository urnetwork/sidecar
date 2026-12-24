// §7.9's precedence row at the follower: a device holds to a veto it holds, over a restart and past api's retention
// point, and goes on by itself once the log reversed the activation it refused.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A personal network whose owner has a desktop and a phone, and a recovery of theirs by somebody with their code.
type testConfigVetoWorld struct {
	*testConfigClientWorld
	key      testConfigRecoveryKey
	phone    testConfigDevice
	thief    testConfigDevice
	proposal []byte
	// the phone's veto of it, off the log
	veto []byte

	alarms  []*ConfigRecoveryAlarm
	ended   [][]byte
	entries []*SidecarAuthorityEntry
}

func newTestConfigVetoWorld(t *testing.T) *testConfigVetoWorld {
	world := &testConfigVetoWorld{testConfigClientWorld: newTestConfigClientWorld(t)}
	net := world.net
	world.key = testConfigRecovery(net.ownerMemberId, "owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(world.key))
	world.phone = net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, world.phone, 0)
	world.thief = net.device("recovered device", net.ownerMemberId)
	proposed := net.postByRecovery(world.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
		net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(world.thief, nil, false, 0, 0)))
	if !proposed.Accepted() {
		t.Fatal(proposed.Refusal)
	}
	world.proposal = bytes.Clone(proposed.StatementId[:])
	world.veto = net.sign(world.phone, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: net.header(), ProposalId: world.proposal})
	world.publish()
	return world
}

// The phone's client, its alarms and entries kept.
func (self *testConfigVetoWorld) phoneClient(fullTail bool) *ConfigClient {
	self.t.Helper()
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = fullTail
	client := self.clientWith(settings, func(args *ConfigClientArgs) {
		args.RecoveryAlarm = func(alarm *ConfigRecoveryAlarm) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.alarms = append(self.alarms, alarm)
		}
		args.RefusalEnded = func(proposalId []byte) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.ended = append(self.ended, proposalId)
		}
	})
	client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.entries = append(self.entries, entry)
	})
	return client
}

// The recovery takes effect: its window ran and nothing on the log refused it. Answers a.
func (self *testConfigVetoWorld) takesEffect() uint64 {
	self.t.Helper()
	self.net.wait(72 * testConfigHourMs)
	if verdict := self.net.activate(self.proposal); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
	self.publish()
	return self.net.n
}

// The owner's desktop revokes the recovered device.
func (self *testConfigVetoWorld) revoke(reason bridge.SidecarRevokeReason, sinceN uint64) {
	self.t.Helper()
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: self.net.header(), SidecarId: self.thief.sidecarId.Bytes(), Reason: reason, SinceN: sinceN,
	})
	self.publish()
}

// A follow ends with the refusal at a, the device standing before it.
func (self *testConfigVetoWorld) refuses(client *ConfigClient, before uint64) {
	self.t.Helper()
	testConfigRollbackFollow(self.t, client, ErrConfigFork)
	fork := client.Fork()
	if fork == nil || !bytes.Equal(fork.Refused, self.proposal) {
		self.t.Fatalf("the device stopped at %v", fork)
	}
	state := client.State()
	if state == nil {
		self.t.Fatal("the device stands on no state")
	}
	if state.Pin().GetVersion() != before || state.SidecarRow(self.thief.sidecarId) != nil {
		self.t.Fatalf("the device stands at %d of %d, the recovered device %v", state.Pin().GetVersion(), before, state.SidecarRow(self.thief.sidecarId))
	}
}

// A follow brings the device to the log's end, the recovered device revoked there and nothing held.
func (self *testConfigVetoWorld) goesOn(client *ConfigClient) {
	self.t.Helper()
	testConfigRollbackFollow(self.t, client, nil)
	state := client.State()
	if client.Fork() != nil || state == nil || state.Pin().GetVersion() != self.net.n {
		self.t.Fatalf("the device stands at %d of %d, fork %v", client.Pin().GetVersion(), self.net.n, client.Fork())
	}
	if row := state.SidecarRow(self.thief.sidecarId); row != nil && row.GetRevokedAt() == 0 {
		self.t.Error("the recovered device stands")
	}
	if vetoes := client.Vetoes(); len(vetoes) != 0 {
		self.t.Errorf("%d vetoes are still held", len(vetoes))
	}
	if self.store.has(configVetoFileName) {
		self.t.Error("the settled veto is still kept")
	}
}

// Whether the store holds a file of the name.
func (self *testConfigClientStore) has(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.files[name] != nil
}

const testConfigCompromise = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE

// The device refuses the activation of a proposal it holds a valid veto of and stands before it, whatever the log holds
// after: another device the recovered one admitted, that device revoked as lost, and revoked for compromise from an
// entry after it began to sign. Once it is revoked for compromise from its admission on, the device goes on by itself,
// and nothing that acts on its state saw one in which the recovered device stands.
func TestADeviceHoldsToItsVetoUntilTheLogReversesTheRecovery(t *testing.T) {
	for _, pageCount := range []int{1024, 1} {
		world := newTestConfigVetoWorld(t)
		client := world.phoneClient(true)
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err != nil {
			t.Fatal(err)
		}
		before := world.net.n
		a := world.takesEffect()
		world.projection.pageCount = pageCount
		world.refuses(client, before)
		if world.headAlarms(SidecarHeadAlarmFork) != 1 || len(world.forks) != 1 {
			t.Errorf("%d head alarms and %d forks reported", world.headAlarms(SidecarHeadAlarmFork), len(world.forks))
		}
		if len(world.alarms) != 1 || !world.alarms[0].Refused || world.alarms[0].Position != a || *world.alarms[0].SidecarId != world.thief.sidecarId {
			t.Fatalf("the person heard %+v", world.alarms)
		}
		if state := client.refusedState(); state == nil || state.SidecarRow(world.thief.sidecarId) == nil {
			t.Error("the state past the refused activation is not known")
		}
		// a device signs on, and what it signs stands until its admission is taken back from a on
		accomplice := world.net.device("accomplice", world.net.ownerMemberId)
		world.net.admitDevice(world.thief, accomplice, 0)
		world.publish()
		world.refuses(client, before)
		world.revoke(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)
		world.refuses(client, before)
		world.revoke(testConfigCompromise, world.net.n)
		world.refuses(client, before)
		if len(world.ended) != 0 || len(client.Vetoes()) != 1 {
			t.Fatalf("a revocation that leaves what it signed ended the refusal: %d, %d vetoes", len(world.ended), len(client.Vetoes()))
		}
		world.revoke(testConfigCompromise, a)
		world.goesOn(client)
		if client.refusedState() != nil {
			t.Error("the state past the refusal is still answered")
		}
		if len(world.alarms) != 1 || len(world.ended) != 1 || !bytes.Equal(world.ended[0], world.proposal) {
			t.Errorf("%d alarms, the refusal ended %d times", len(world.alarms), len(world.ended))
		}
		if slices.ContainsFunc(world.gkm.positions, func(n uint64) bool { return before < n && n < world.net.n }) {
			t.Errorf("the key client was told of a state between %d and %d: %v", before, world.net.n, world.gkm.positions)
		}
		reversed := 0
		for _, entry := range world.entries {
			for _, window := range entry.Windows {
				if window.State == SidecarRecoveryWindowActivated && window.Reversed {
					reversed += 1
				}
			}
		}
		if reversed != 1 {
			t.Errorf("the entry of the activation says %d times that it was reversed", reversed)
		}
	}
}

// The veto outlives the process: a device that restarts before the activation, at it, and once the log reversed it holds
// to it each time, one that keeps its whole tail and one that reads it from api again alike.
func TestAHeldVetoIsKeptOverARestart(t *testing.T) {
	for _, fullTail := range []bool{true, false} {
		world := newTestConfigVetoWorld(t)
		client := world.phoneClient(fullTail)
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err != nil {
			t.Fatal(err)
		}
		client.Close()
		before := world.net.n
		a := world.takesEffect()
		for range 2 {
			client = world.phoneClient(fullTail)
			world.refuses(client, before)
			if len(client.Vetoes()) != 1 {
				t.Fatalf("the restarted device holds %d vetoes", len(client.Vetoes()))
			}
			client.Close()
		}
		world.revoke(testConfigCompromise, a)
		client = world.phoneClient(fullTail)
		world.goesOn(client)
		client.Close()
		client = world.phoneClient(fullTail)
		world.goesOn(client)
	}
}

// A device whose kept log is gone, as a phone's that keeps little, starts from api's newest base: it stands before the
// activation in that base's tail, and where the base has folded it, on nothing, until the log reverses it.
func TestAHeldVetoRefusesAStartPastItsActivation(t *testing.T) {
	for _, logKept := range []bool{true, false} {
		world := newTestConfigVetoWorld(t)
		client := world.phoneClient(false)
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err != nil {
			t.Fatal(err)
		}
		before := world.net.n
		if !logKept {
			client.Close()
			world.store.Remove(configClientFileName)
		}
		a := world.takesEffect()
		// a base folds the activation, and api keeps nothing before it
		world.net.fold(world.net.owner, a, 2)
		world.publish()
		world.projection.retainedFrom = world.net.n
		if !logKept {
			client = world.phoneClient(false)
			testConfigRollbackFollow(t, client, ErrConfigFork)
			if fork := client.Fork(); fork == nil || !bytes.Equal(fork.Refused, world.proposal) || client.State() != nil {
				t.Fatalf("a start past the activation: fork %v, state %v", fork, client.State() != nil)
			}
		} else {
			world.refuses(client, before)
		}
		if alarm := world.alarms[len(world.alarms)-1]; alarm.Position != a || !alarm.Refused {
			t.Errorf("the person heard of position %d, refused %t; it took effect at %d", alarm.Position, alarm.Refused, a)
		}
		world.revoke(testConfigCompromise, a)
		if logKept {
			world.net.fold(world.net.owner, world.net.n, 3)
			world.publish()
			world.projection.retainedFrom = world.net.n
		}
		world.goesOn(client)
	}
}

// Nothing is refused that the log never let in: a window a veto on the log closed, one a rebind voided and one that
// expired each settle the held veto, though the device read none of it before a base folded it.
func TestAHeldVetoIsLetGoOfOnceItsWindowIsOver(t *testing.T) {
	for _, folded := range []bool{false, true} {
		for name, end := range map[string]func(world *testConfigVetoWorld){
			"vetoed": func(world *testConfigVetoWorld) {
				world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: world.proposal})
			},
			"voided": func(world *testConfigVetoWorld) {
				rebound := testConfigRecovery(world.net.ownerMemberId, "rebound")
				rebind := &protocol.RecoveryRebind{Header: world.net.header(), MemberId: rebound.memberId.Bytes(), PrevSha256: world.key.sha256(),
					SigningKeySha256: rebound.sha256(), Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE, SealedBody: []byte("sealed")}
				world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_REBIND, rebind)
			},
			"expired": func(world *testConfigVetoWorld) {
				world.net.wait(8 * 24 * testConfigHourMs)
				world.net.admitMember(world.net.owner, testConfigId("later"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
			},
		} {
			world := newTestConfigVetoWorld(t)
			client := world.phoneClient(true)
			world.caughtUp(client)
			// a peer sends it again with each HeadCheck
			for range 3 {
				if err := client.HoldVeto(context.Background(), world.veto); err != nil {
					t.Fatal(err)
				}
			}
			if vetoes := client.Vetoes(); len(vetoes) != 1 || !bytes.Equal(vetoes[0], world.veto) {
				t.Fatalf("%s: one veto is held %d times", name, len(vetoes))
			}
			end(world)
			if folded {
				world.net.fold(world.net.owner, world.net.n, 2)
			}
			world.publish()
			if folded {
				world.projection.retainedFrom = world.net.n
			}
			testConfigRollbackFollow(t, client, nil)
			if client.Fork() != nil || client.Pin().GetVersion() != world.net.n || len(client.Vetoes()) != 0 || world.store.has(configVetoFileName) {
				t.Errorf("%s, folded %t: at %d of %d, fork %v, %d vetoes held", name, folded, client.Pin().GetVersion(), world.net.n, client.Fork(), len(client.Vetoes()))
			}
		}
	}
}

// A veto the device signed too late closes the window where it still lands, and else lets the activation by, with no
// fork; it is gossiped to nobody, and one a peer signed in time counts before it.
func TestAVetoSignedTooLateLetsTheActivationBy(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldOwnVeto(world.veto, true); err != nil {
		t.Fatal(err)
	}
	if len(client.Vetoes()) != 0 {
		t.Error("a veto signed too late is gossiped")
	}
	world.takesEffect()
	testConfigRollbackFollow(t, client, nil)
	if row := client.State().SidecarRow(world.thief.sidecarId); client.Fork() != nil || row == nil || world.store.has(configVetoFileName) {
		t.Errorf("the device stands at %d of %d, fork %v", client.Pin().GetVersion(), world.net.n, client.Fork())
	}

	world = newTestConfigVetoWorld(t)
	client = world.phoneClient(true)
	world.caughtUp(client)
	peers := world.net.sign(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: world.proposal})
	if err := client.HoldOwnVeto(world.veto, true); err != nil {
		t.Fatal(err)
	}
	if err := client.HoldVeto(context.Background(), peers); err != nil {
		t.Fatal(err)
	}
	before := world.net.n
	world.takesEffect()
	world.refuses(client, before)
}

// A device that applied the activation and learns of a valid veto after tells its person, once a HeadCheck brings it,
// and refuses nothing; a veto nobody entitled signed raises nothing.
func TestAPeersVetoAfterTheActivationAlarms(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(true)
	forged := world.net.sign(world.thief, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: world.proposal})
	a := world.takesEffect()
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), forged); err == nil || errors.Is(err, ErrConfigVetoLate) || len(world.alarms) != 0 {
		t.Errorf("a veto by the recovered device: %v, %d alarms", err, len(world.alarms))
	}
	if err := client.HoldVeto(context.Background(), world.veto); !errors.Is(err, ErrConfigVetoLate) {
		t.Fatalf("a veto after the activation: %v", err)
	}
	if len(world.alarms) != 1 || world.alarms[0].Refused || world.alarms[0].Position != a || *world.alarms[0].SidecarId != world.thief.sidecarId {
		t.Errorf("the person heard %+v", world.alarms)
	}
	if client.Fork() != nil || len(client.Vetoes()) != 0 {
		t.Errorf("fork %v, %d vetoes held", client.Fork(), len(client.Vetoes()))
	}
}

// Two recoveries refused, one reversed: the device stands before the first until the second is reversed too, since the log
// between holds the second's device.
func TestADeviceGoesOnOnceEveryRecoveryItRefusedIsReversed(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	net := world.net
	accomplice := net.device("another recovered device", net.ownerMemberId)
	proposed := net.postByRecovery(world.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
		net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(accomplice, nil, false, 0, 0)))
	if !proposed.Accepted() {
		t.Fatal(proposed.Refusal)
	}
	second := bytes.Clone(proposed.StatementId[:])
	veto := net.sign(world.phone, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: net.header(), ProposalId: second})
	world.publish()
	client := world.phoneClient(true)
	world.caughtUp(client)
	for _, signed := range [][]byte{world.veto, veto} {
		if err := client.HoldVeto(context.Background(), signed); err != nil {
			t.Fatal(err)
		}
	}
	before := net.n
	a := world.takesEffect()
	if verdict := net.activate(second); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	secondAt := net.n
	world.revoke(testConfigCompromise, a)
	world.refuses(client, before)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: net.header(), SidecarId: accomplice.sidecarId.Bytes(), Reason: testConfigCompromise, SinceN: secondAt,
	})
	world.publish()
	world.goesOn(client)
}

// api shows the reversal and then another history without it: the device that began to go on stops at the first entry it
// was not shown, and nothing acted on what came between.
func TestADeviceGoesOnOnlyThroughTheReversalItSaw(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), world.veto); err != nil {
		t.Fatal(err)
	}
	before := world.net.n
	a := world.takesEffect()
	world.refuses(client, before)
	entries := slices.Clone(world.projection.entries)
	world.net.admitMember(world.net.owner, testConfigId("between"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.revoke(testConfigCompromise, a)
	// the read past the refusal sees the reversal; the log's own then only what came before it
	cut := &testConfigTurningProjection{testConfigProjection: world.projection, turnAt: world.projection.reads + 2, entries: entries}
	client.args.Projection = cut
	testConfigRollbackFollow(t, client, nil)
	if fork := client.Fork(); fork == nil || client.Pin().GetVersion() != a {
		t.Fatalf("at %d of %d the device answers fork %v", client.Pin().GetVersion(), world.net.n, fork)
	}
	if got := world.gkm.newest(); got != before {
		t.Errorf("the key client was told of %d, past %d", got, before)
	}
	cut.turnAt = 0
	// a restart there stands before the activation again, not on a state the reversal undoes
	client.Close()
	world.projection.entries = entries
	client = world.phoneClient(true)
	world.refuses(client, before)
	world.publish()
	world.goesOn(client)
}

// An api that serves entries from the turn'th read on, and its own log before and once turnAt is 0.
type testConfigTurningProjection struct {
	*testConfigProjection
	turnAt  int
	entries [][]byte
}

func (self *testConfigTurningProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	whole := self.testConfigProjection.entries
	if self.turnAt != 0 && self.turnAt <= self.testConfigProjection.reads+1 {
		self.testConfigProjection.entries = self.entries
		defer func() { self.testConfigProjection.entries = whole }()
	}
	return self.testConfigProjection.ReadConfigProjection(ctx, after)
}

// A follower whose device starts at a base past a recovery it vetoed has no log to stand on. It waits for the reversal
// and says so, rather than refuse for good, and stands once the log reversed it.
func TestAFollowerWaitsOutARefusedStart(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(false)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), world.veto); err != nil {
		t.Fatal(err)
	}
	client.Close()
	world.store.Remove(configClientFileName)
	a := world.takesEffect()
	world.net.fold(world.net.owner, a, 2)
	world.publish()
	world.projection.retainedFrom = world.net.n
	client = world.phoneClient(false)
	testConfigRollbackFollow(t, client, ErrConfigFork)

	ctx, cancel := context.WithCancel(t.Context())
	follower := &SidecarConfigFollower{ctx: ctx, cancel: cancel, log: NewNoopLogger(), state: NewMonitorValue(SidecarConfigFollowerCatchingUp)}
	cancel()
	if err := follower.awaitAnchoredHead(client, &SidecarAnchor{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a refused start: %v", err)
	}
	if status := follower.Status(); status.State != SidecarConfigFollowerCatchingUp || !strings.Contains(status.Reason, "a recovery vetoed here") {
		t.Errorf("the follower says %s: %s", status.State, status.Reason)
	}
	world.revoke(testConfigCompromise, a)
	world.goesOn(client)
	follower.ctx = t.Context()
	if err := follower.awaitAnchoredHead(client, &SidecarAnchor{}); err != nil {
		t.Fatalf("after the reversal: %v", err)
	}
}
