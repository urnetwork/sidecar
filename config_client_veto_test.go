// §7.9's precedence row at the follower: a device holds to a veto it holds, over a restart and past api's retention
// point, and goes on by itself once the log reversed the activation it refused.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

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

	// where the phone's client keeps its own vetoes again; nil for nowhere
	record ConfigVetoRecord
	// the phone's MaxHeldVetoCount, 0 for the default
	maxHeldVetoCount int
	// the stores a move of the log left something in before the phone's client starts
	leftStores []SidecarStore

	alarms  []*ConfigRecoveryAlarm
	ended   [][]byte
	entries []*SidecarAuthorityEntry
}

// A network whose owner bound a recovery key, and a phone to veto from.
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
	if self.maxHeldVetoCount != 0 {
		settings.MaxHeldVetoCount = self.maxHeldVetoCount
	}
	client := self.clientWith(settings, func(args *ConfigClientArgs) {
		args.RecoveryAlarm = func(alarm *ConfigRecoveryAlarm) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.alarms = append(self.alarms, alarm)
		}
		args.RefusalEnded = func(proposalIds [][]byte) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.ended = append(self.ended, proposalIds...)
		}
		args.OwnVetoes = self.record
		args.leftStores = self.leftStores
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
		// what a peer that went on shows is served, by the very chain this device read, and nothing else is
		tip := &bridge.AuthPin{Version: world.net.n, Chain: bytes.Clone(world.net.chain[:])}
		if !client.ReadPast(tip) || client.ReadPast(&bridge.AuthPin{Version: tip.Version, Chain: make([]byte, len(tip.Chain))}) ||
			client.ReadPast(&bridge.AuthPin{Version: tip.Version + 1, Chain: tip.Chain}) {
			t.Error("the device does not say how far it read past the refused activation")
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
		if client.refusedState() != nil || client.ReadPast(client.Pin()) {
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

// The same where a base folded the recovery before the peer brought its veto, as one that was away for days does: the
// base's rows name no proposal, and the peer that refuses the recovery is the only one who can tell.
func TestAPeersVetoAfterABaseFoldedTheActivationAlarms(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(true)
	world.caughtUp(client)
	forged := world.net.sign(world.thief, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: world.proposal})
	a := world.takesEffect()
	world.net.fold(world.net.owner, a, 2)
	world.publish()
	if state := world.caughtUp(client); state.proposals[[sha256.Size]byte(world.proposal)] != nil {
		t.Fatal("the base still names the recovery's proposal")
	}
	if err := client.HoldVeto(context.Background(), forged); err == nil || errors.Is(err, ErrConfigVetoLate) || len(world.alarms) != 0 {
		t.Errorf("a veto by the recovered device: %v, %d alarms", err, len(world.alarms))
	}
	if err := client.HoldVeto(context.Background(), world.veto); !errors.Is(err, ErrConfigVetoLate) {
		t.Fatalf("a veto after the activation's base: %v", err)
	}
	if len(world.alarms) != 1 || world.alarms[0].Refused || world.alarms[0].Position != a || *world.alarms[0].SidecarId != world.thief.sidecarId {
		t.Errorf("the person heard %+v", world.alarms)
	}
	if client.Fork() != nil || len(client.Vetoes()) != 0 {
		t.Errorf("fork %v, %d vetoes held", client.Fork(), len(client.Vetoes()))
	}
}

// A peer that has not read the reversal yet still brings its veto: the person of a device that applied both hears of no
// recovery that is over, before a base folds it and after.
func TestAPeersVetoOfAReversedRecoveryAlarmsNobody(t *testing.T) {
	for _, folded := range []bool{false, true} {
		world := newTestConfigVetoWorld(t)
		client := world.phoneClient(true)
		world.caughtUp(client)
		a := world.takesEffect()
		world.revoke(testConfigCompromise, a)
		if folded {
			world.net.fold(world.net.owner, world.net.n, 2)
			world.publish()
		}
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err == nil || errors.Is(err, ErrConfigVetoLate) || len(world.alarms) != 0 {
			t.Errorf("folded %t: %v, %d alarms", folded, err, len(world.alarms))
		}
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
	world.refuses(client, before)
	world.revoke(testConfigCompromise, a)
	// the person revoked the device they were told of first, and hears what else holds theirs
	world.refuses(client, before)
	if len(world.alarms) != 2 || *world.alarms[1].SidecarId != accomplice.sidecarId || world.alarms[1].Position != secondAt || !world.alarms[1].Refused {
		t.Fatalf("the person was told of %d recoveries", len(world.alarms))
	}
	if refusal := client.Refusal(); refusal == nil || !bytes.Equal(refusal.ProposalId, second) || refusal.Position != secondAt {
		t.Errorf("the status names %+v", refusal)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: net.header(), SidecarId: accomplice.sidecarId.Bytes(), Reason: testConfigCompromise, SinceN: secondAt,
	})
	world.publish()
	world.goesOn(client)
	if len(world.ended) != 2 {
		t.Errorf("%d of 2 recoveries are told as reversed", len(world.ended))
	}
}

// Whoever holds the recovery key signs body as a proposal, and the phone a veto of it; neither shows it on the log.
func (self *testConfigVetoWorld) proposes(signedType bridge.SignedType, body proto.Message) (proposalId []byte, veto []byte) {
	self.t.Helper()
	proposed := self.net.postByRecovery(self.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, self.net.longProposal(signedType, body))
	if !proposed.Accepted() {
		self.t.Fatal(proposed.Refusal)
	}
	proposalId = bytes.Clone(proposed.StatementId[:])
	veto = self.vetoes(self.phone, proposalId)
	self.publish()
	return proposalId, veto
}

// A veto of a proposal by one device, off the log.
func (self *testConfigVetoWorld) vetoes(signer testConfigDevice, proposalId []byte) []byte {
	return self.net.sign(signer, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: self.net.header(), ProposalId: proposalId})
}

// A tick that names two recoveries of one device activates neither, at every reader alike: the device that vetoed both
// goes on with the others, and refuses the one that takes effect after.
func TestATickThatActivatesNothingIsNoRefusal(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	net := world.net
	second, veto := world.proposes(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(world.thief, nil, false, 0, 0))
	client := world.phoneClient(true)
	world.caughtUp(client)
	for _, signed := range [][]byte{world.veto, veto} {
		if err := client.HoldVeto(context.Background(), signed); err != nil {
			t.Fatal(err)
		}
	}
	net.wait(72 * testConfigHourMs)
	if verdict := net.tick(&bridge.ApiTick{ActivatedProposalIds: [][]byte{world.proposal, second}}); verdict.Accepted() {
		t.Fatal("two admissions of one device took effect")
	}
	world.publish()
	testConfigRollbackFollow(t, client, nil)
	if client.Fork() != nil || client.Pin().GetVersion() != net.n || len(client.Vetoes()) != 2 {
		t.Fatalf("at %d of %d, fork %v, %d vetoes", client.Pin().GetVersion(), net.n, client.Fork(), len(client.Vetoes()))
	}
	before := net.n
	a := world.takesEffect()
	world.refuses(client, before)
	world.revoke(testConfigCompromise, a)
	testConfigRollbackFollow(t, client, nil)
	if client.Fork() != nil || client.Pin().GetVersion() != net.n {
		t.Fatalf("at %d of %d, fork %v", client.Pin().GetVersion(), net.n, client.Fork())
	}
}

// Whoever holds the recovery key proposes what no later entry can reverse, and api keeps the veto to itself: the device
// would refuse it for good, so it applies it and its person hears. What ends the vetoing device itself it refuses still.
func TestAnActivationNothingCouldReverseStopsNoDevice(t *testing.T) {
	for _, row := range []struct {
		name string
		body func(world *testConfigVetoWorld, tablet testConfigDevice) (bridge.SignedType, proto.Message)
		own  bool
		// it stops the phone, which nothing ends
		refused bool
	}{
		{name: "the AdminSet as it is", body: func(world *testConfigVetoWorld, tablet testConfigDevice) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: world.net.header(), Owners: [][]byte{world.net.ownerMemberId.Bytes()}}
		}},
		{name: "another device's end", own: true, body: func(world *testConfigVetoWorld, tablet testConfigDevice) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{Header: world.net.header(), SidecarId: tablet.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
		}},
		{name: "this device's end", own: true, refused: true, body: func(world *testConfigVetoWorld, tablet testConfigDevice) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{Header: world.net.header(), SidecarId: world.phone.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
		}},
	} {
		world := newTestConfigVetoWorld(t)
		net := world.net
		tablet := net.device("owner tablet", net.ownerMemberId)
		net.admitDevice(net.owner, tablet, 0)
		signedType, body := row.body(world, tablet)
		proposal, veto := world.proposes(signedType, body)
		client := world.phoneClient(true)
		world.caughtUp(client)
		hold := func() error { return client.HoldVeto(context.Background(), veto) }
		if row.own {
			hold = func() error { return client.HoldOwnVeto(veto, false) }
		}
		if err := hold(); err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		before := net.n
		net.wait(72 * testConfigHourMs)
		if verdict := net.activate(proposal); !verdict.Accepted() {
			t.Fatalf("%s: %v", row.name, verdict.Refusal)
		}
		a := net.n
		world.publish()
		if row.refused {
			testConfigRollbackFollow(t, client, ErrConfigFork)
			if client.State().Pin().GetVersion() != before || len(world.alarms) != 1 || !world.alarms[0].Refused {
				t.Errorf("%s: at %d, %d alarms", row.name, client.State().Pin().GetVersion(), len(world.alarms))
			}
			continue
		}
		testConfigRollbackFollow(t, client, nil)
		if client.Fork() != nil || client.Pin().GetVersion() != a || len(client.Vetoes()) != 0 {
			t.Fatalf("%s: at %d of %d, fork %v, %d vetoes", row.name, client.Pin().GetVersion(), a, client.Fork(), len(client.Vetoes()))
		}
		if len(world.alarms) != 1 || world.alarms[0].Refused || !bytes.Equal(world.alarms[0].ProposalId, proposal) || world.alarms[0].Position != a {
			t.Errorf("%s: the person heard %d alarms", row.name, len(world.alarms))
		}
	}
}

// A recovery that changes the AdminSet is refused until authority put back what stood when it took effect, not what
// stood when the veto was signed.
func TestAnAdminSetTakenByRecoveryIsRefusedUntilItIsPutBack(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	net := world.net
	memberId := testConfigId("accomplice")
	net.admitMember(net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	proposal, veto := world.proposes(bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(),
		Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{memberId.Bytes()}})
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), veto); err != nil {
		t.Fatal(err)
	}
	role := func(role bridge.MemberRole) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{Header: net.header(), MemberId: memberId.Bytes(), Role: role})
	}
	role(bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	before := net.n
	net.wait(72 * testConfigHourMs)
	if verdict := net.activate(proposal); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.publish()
	refuses := func() {
		t.Helper()
		testConfigRollbackFollow(t, client, ErrConfigFork)
		if fork := client.Fork(); fork == nil || !bytes.Equal(fork.Refused, proposal) || client.State().Pin().GetVersion() != before {
			t.Fatalf("at %d, fork %v", client.State().Pin().GetVersion(), fork)
		}
	}
	refuses()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}})
	world.publish()
	refuses()
	role(bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	world.publish()
	testConfigRollbackFollow(t, client, nil)
	if client.Fork() != nil || client.Pin().GetVersion() != net.n || len(client.Vetoes()) != 0 {
		t.Fatalf("at %d of %d, fork %v, %d vetoes", client.Pin().GetVersion(), net.n, client.Fork(), len(client.Vetoes()))
	}
}

// Peers' vetoes are bounded by who signed them: a stolen device that vetoes one recovery after another crowds out no
// other's, nor this device's own.
func TestOneDevicesVetoesCrowdOutNoOthers(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	net := world.net
	world.maxHeldVetoCount = 1
	accomplice := net.device("another recovered device", net.ownerMemberId)
	second, flooding := world.proposes(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(accomplice, nil, false, 0, 0))
	third, _ := world.proposes(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("a third recovered device", net.ownerMemberId), nil, false, 0, 0))
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), flooding); err != nil {
		t.Fatal(err)
	}
	if err := client.HoldVeto(context.Background(), world.vetoes(world.phone, third)); !errors.Is(err, ErrConfigVetoesFull) {
		t.Fatalf("one signer's veto past the bound: %v", err)
	}
	if err := client.HoldVeto(context.Background(), world.vetoes(net.owner, world.proposal)); err != nil {
		t.Fatalf("another signer's veto: %v", err)
	}
	if err := client.HoldOwnVeto(world.vetoes(world.phone, third), false); err != nil {
		t.Fatalf("the device's own veto: %v", err)
	}
	if vetoes := client.Vetoes(); len(vetoes) != 3 || !bytes.Equal(vetoes[1], flooding) {
		t.Fatalf("%d vetoes for the peers, the device's own not first", len(vetoes))
	}
	if own, peers := client.VetoOrigins(); len(own) != 1 || len(peers) != 2 || !bytes.Equal(peers[0], flooding) {
		t.Fatalf("%d vetoes of its own and %d of its peers', want 1 and 2", len(own), len(peers))
	}
	before := net.n
	world.takesEffect()
	world.refuses(client, before)
	if held := client.vetoes.held.of(second); held == nil {
		t.Error("the first veto is gone")
	}
}

// Where a device keeps its own vetoes beside its store.
type testConfigVetoRecord struct {
	stateLock sync.Mutex
	encoded   []byte
	// it does not read, as while the keychain is locked
	locked bool
}

// What was kept, or that the store is locked.
func (self *testConfigVetoRecord) ReadOwnVetoes() ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.locked {
		return nil, ErrSidecarStoreLocked
	}
	return bytes.Clone(self.encoded), nil
}

// Keeps encoded in place of what was there.
func (self *testConfigVetoRecord) WriteOwnVetoes(encoded []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.encoded = bytes.Clone(encoded)
	return nil
}

// A store that lost the file of vetoes, came back older than it, or holds one that does not decode changes nothing for a
// veto the device signed itself.
func TestADevicesOwnVetoOutlivesItsStoresFile(t *testing.T) {
	for name, lose := range map[string]func(world *testConfigVetoWorld, older map[string][]byte){
		"lost":     func(world *testConfigVetoWorld, older map[string][]byte) { world.store.Remove(configVetoFileName) },
		"put back": func(world *testConfigVetoWorld, older map[string][]byte) { world.store.files = older },
		"cut short": func(world *testConfigVetoWorld, older map[string][]byte) {
			world.store.files[configVetoFileName] = []byte("{")
		},
	} {
		world := newTestConfigVetoWorld(t)
		record := &testConfigVetoRecord{}
		world.record = record
		client := world.phoneClient(true)
		world.caughtUp(client)
		older := maps.Clone(world.store.files)
		if err := client.HoldOwnVeto(world.veto, false); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		client.Close()
		lose(world, older)
		before := world.net.n
		a := world.takesEffect()
		client = world.phoneClient(true)
		world.refuses(client, before)
		world.revoke(testConfigCompromise, a)
		world.goesOn(client)
		if len(record.encoded) != 0 {
			t.Errorf("%s: the settled veto is still recorded", name)
		}
	}
}

// Whether the vetoes kept in the store and in the record read.
func (self *testConfigVetoWorld) locksVetoes(record *testConfigVetoRecord, locked bool) {
	func() {
		self.store.stateLock.Lock()
		defer self.store.stateLock.Unlock()
		self.store.lockedName = ""
		if locked {
			self.store.lockedName = configVetoFileName
		}
	}()
	record.stateLock.Lock()
	defer record.stateLock.Unlock()
	record.locked = locked
}

// Vetoes that do not read as the device starts, as while its keychain is locked, are written over by none it holds
// since: once they read it holds them all, and so does its next start.
func TestVetoesThatDoNotReadAtAStartAreNotWrittenOver(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	record := &testConfigVetoRecord{}
	world.record = record
	net := world.net
	_, second := world.proposes(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("another recovered device", net.ownerMemberId), nil, false, 0, 0))
	_, third := world.proposes(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("a third recovered device", net.ownerMemberId), nil, false, 0, 0))
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), world.veto); err != nil {
		t.Fatal(err)
	}
	if err := client.HoldOwnVeto(second, false); err != nil {
		t.Fatal(err)
	}
	client.Close()

	world.locksVetoes(record, true)
	client = world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldOwnVeto(third, false); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a veto held where none reads: %v", err)
	}
	if held := client.Vetoes(); len(held) != 1 || !bytes.Equal(held[0], third) {
		t.Fatalf("%d vetoes are held while none reads", len(held))
	}
	world.locksVetoes(record, false)
	for _, step := range []string{"once they read", "after a restart"} {
		testConfigRollbackFollow(t, client, nil)
		held := client.Vetoes()
		for _, veto := range [][]byte{world.veto, second, third} {
			if !slices.ContainsFunc(held, func(other []byte) bool { return bytes.Equal(other, veto) }) {
				t.Errorf("%s: a veto is lost, %d are held", step, len(held))
			}
		}
		client.Close()
		client = world.phoneClient(true)
	}
	// the record alone holds the device's own
	client.Close()
	world.store.Remove(configVetoFileName)
	client = world.phoneClient(true)
	if held := client.Vetoes(); len(held) != 2 {
		t.Errorf("the record holds %d of the device's own two vetoes", len(held))
	}
}

// A recovery that took effect while the veto of it did not read is told to the person once it does, with no further move
// of the log.
func TestAVetoReadAfterItsActivationAlarms(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	record := &testConfigVetoRecord{}
	world.record = record
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldOwnVeto(world.veto, false); err != nil {
		t.Fatal(err)
	}
	client.Close()
	world.locksVetoes(record, true)
	client = world.phoneClient(true)
	a := world.takesEffect()
	testConfigRollbackFollow(t, client, nil)
	if client.Pin().GetVersion() != a || len(world.alarms) != 0 {
		t.Fatalf("at %d of %d, %d alarms", client.Pin().GetVersion(), a, len(world.alarms))
	}
	world.locksVetoes(record, false)
	testConfigRollbackFollow(t, client, nil)
	if len(world.alarms) != 1 || world.alarms[0].Refused || world.alarms[0].Position != a || *world.alarms[0].SidecarId != world.thief.sidecarId {
		t.Fatalf("the person heard %+v", world.alarms)
	}
	if client.Fork() != nil || len(client.Vetoes()) != 0 || world.store.has(configVetoFileName) || len(record.encoded) != 0 {
		t.Errorf("fork %v, %d vetoes held, kept %t, %d bytes recorded", client.Fork(), len(client.Vetoes()), world.store.has(configVetoFileName), len(record.encoded))
	}
	testConfigRollbackFollow(t, client, nil)
	if len(world.alarms) != 1 {
		t.Errorf("the person heard %d times", len(world.alarms))
	}
}

// The same where a base has folded the recovery before the veto reads: its rows name the recovered device alone, and the
// person hears of it all the same. Where the log reversed it by then they hear nothing.
func TestAVetoReadAfterABaseFoldedItsActivationAlarms(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		world := newTestConfigVetoWorld(t)
		record := &testConfigVetoRecord{}
		world.record = record
		client := world.phoneClient(true)
		world.caughtUp(client)
		if err := client.HoldOwnVeto(world.veto, false); err != nil {
			t.Fatal(err)
		}
		client.Close()
		world.locksVetoes(record, true)
		client = world.phoneClient(true)
		a := world.takesEffect()
		if reversed {
			world.revoke(testConfigCompromise, a)
		}
		world.net.fold(world.net.owner, world.net.n, 2)
		world.publish()
		testConfigRollbackFollow(t, client, nil)
		if state := client.State(); state.Pin().GetVersion() != world.net.n || state.proposals[[sha256.Size]byte(world.proposal)] != nil || len(world.alarms) != 0 {
			t.Fatalf("reversed %t: at %d of %d, %d alarms", reversed, state.Pin().GetVersion(), world.net.n, len(world.alarms))
		}
		world.locksVetoes(record, false)
		testConfigRollbackFollow(t, client, nil)
		if reversed {
			if len(world.alarms) != 0 {
				t.Errorf("the person heard of a recovery the log reversed: %+v", world.alarms[0])
			}
		} else if len(world.alarms) != 1 || world.alarms[0].Refused || world.alarms[0].Position != a || world.alarms[0].SidecarId == nil ||
			*world.alarms[0].SidecarId != world.thief.sidecarId || world.alarms[0].MemberId != world.net.ownerMemberId {
			t.Errorf("the person heard %+v", world.alarms)
		}
		if client.Fork() != nil || len(client.Vetoes()) != 0 || world.store.has(configVetoFileName) || len(record.encoded) != 0 {
			t.Errorf("reversed %t: fork %v, %d vetoes held", reversed, client.Fork(), len(client.Vetoes()))
		}
	}
}

// A store that was away while the device started brings the vetoes it holds along.
func TestAStoreThatComesBackBringsItsVetoes(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), world.veto); err != nil {
		t.Fatal(err)
	}
	client.Close()
	away := world.store
	world.store = newTestConfigClientStore()
	client = world.phoneClient(true)
	world.caughtUp(client)
	client.keepIn(away)
	testConfigRollbackFollow(t, client, nil)
	world.store = away
	before := world.net.n
	a := world.takesEffect()
	world.refuses(client, before)
	world.revoke(testConfigCompromise, a)
	world.goesOn(client)
}

// The log moves to another store while the vetoes in the one it leaves do not read. They stay there until the new store
// holds them, over a write there that fails too: a peer's veto is kept nowhere else on the device.
func TestAVetoUnreadInTheStoreTheLogLeavesIsNotLost(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	record := &testConfigVetoRecord{}
	world.record = record
	client := world.phoneClient(true)
	world.caughtUp(client)
	if err := client.HoldVeto(context.Background(), world.veto); err != nil {
		t.Fatal(err)
	}
	client.Close()
	world.locksVetoes(record, true)
	client = world.phoneClient(true)
	world.caughtUp(client)
	left, kept := world.store, newTestConfigClientStore()
	client.keepIn(kept)
	testConfigRollbackFollow(t, client, nil)
	if !left.has(configVetoFileName) || left.has(configClientFileName) || !kept.has(configClientFileName) {
		t.Fatalf("while the veto does not read: the veto left there %t, the log left there %t, the log moved %t",
			left.has(configVetoFileName), left.has(configClientFileName), kept.has(configClientFileName))
	}
	// the new store takes nothing for a while
	failCommits := func(count int) {
		kept.stateLock.Lock()
		defer kept.stateLock.Unlock()
		kept.failCommitCount = count
	}
	failCommits(1000)
	world.locksVetoes(record, false)
	testConfigRollbackFollow(t, client, nil)
	if len(client.Vetoes()) != 1 || !left.has(configVetoFileName) {
		t.Fatalf("read, and not kept yet: %d held, still there %t", len(client.Vetoes()), left.has(configVetoFileName))
	}
	failCommits(0)
	testConfigRollbackFollow(t, client, nil)
	if left.has(configVetoFileName) || !kept.has(configVetoFileName) {
		t.Fatalf("the veto is in the store it left %t, in the new one %t", left.has(configVetoFileName), kept.has(configVetoFileName))
	}
	client.Close()
	world.store = kept
	before := world.net.n
	a := world.takesEffect()
	client = world.phoneClient(true)
	world.refuses(client, before)
	world.revoke(testConfigCompromise, a)
	world.goesOn(client)
}

// A device whose log moved to another store while a peer's veto did not read in the one it left, and which stopped then,
// reads it there once it starts again, whether it reads at once by then or later: the new store's file does not name it.
func TestAVetoLeftByAMoveIsReadAfterARestart(t *testing.T) {
	for _, locked := range []bool{false, true} {
		world := newTestConfigVetoWorld(t)
		record := &testConfigVetoRecord{}
		world.record = record
		client := world.phoneClient(true)
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err != nil {
			t.Fatal(err)
		}
		client.Close()
		world.locksVetoes(record, true)
		client = world.phoneClient(true)
		world.caughtUp(client)
		left, kept := world.store, newTestConfigClientStore()
		client.keepIn(kept)
		testConfigRollbackFollow(t, client, nil)
		client.Close()
		if !left.has(configVetoFileName) || kept.has(configVetoFileName) || !kept.has(configClientFileName) {
			t.Fatalf("locked %t: at the stop the veto is where it was %t, in the new store %t, the log there %t",
				locked, left.has(configVetoFileName), kept.has(configVetoFileName), kept.has(configClientFileName))
		}
		if !locked {
			world.locksVetoes(record, false)
		}
		world.leftStores = []SidecarStore{left}
		world.store = kept
		client = world.phoneClient(true)
		world.caughtUp(client)
		testConfigRollbackFollow(t, client, nil)
		if locked {
			if !left.has(configVetoFileName) || len(client.Vetoes()) != 0 {
				t.Fatalf("while it does not read: the veto is left there %t, %d held", left.has(configVetoFileName), len(client.Vetoes()))
			}
			world.store = left
			world.locksVetoes(record, false)
			world.store = kept
			testConfigRollbackFollow(t, client, nil)
		}
		if len(client.Vetoes()) != 1 || left.has(configVetoFileName) || !kept.has(configVetoFileName) {
			t.Fatalf("locked %t: %d vetoes held, still in the store it left %t, in the new one %t",
				locked, len(client.Vetoes()), left.has(configVetoFileName), kept.has(configVetoFileName))
		}
		before := world.net.n
		a := world.takesEffect()
		world.refuses(client, before)
		world.revoke(testConfigCompromise, a)
		world.goesOn(client)
	}
}

// A log that moves again before what it left in a store went, to a third store, back to the first, or back to it before
// it ever was in the second: each store it left ends empty, and the one in use holds the log and the veto.
func TestALogThatMovesAgainLeavesNothingBehind(t *testing.T) {
	for _, row := range []struct {
		name string
		// the stores the log moves to from the first, 0, one after the other
		to []int
		// the device follows the log between two moves
		follow bool
	}{
		{name: "to a third", to: []int{1, 2}, follow: true},
		{name: "back", to: []int{1, 0}, follow: true},
		{name: "back at once", to: []int{1, 0}},
	} {
		world := newTestConfigVetoWorld(t)
		record := &testConfigVetoRecord{}
		world.record = record
		client := world.phoneClient(true)
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err != nil {
			t.Fatal(err)
		}
		client.Close()
		world.locksVetoes(record, true)
		client = world.phoneClient(true)
		world.caughtUp(client)
		stores := []*testConfigClientStore{world.store, newTestConfigClientStore(), newTestConfigClientStore()}
		for _, to := range row.to {
			client.keepIn(stores[to])
			if row.follow {
				testConfigRollbackFollow(t, client, nil)
			}
		}
		testConfigRollbackFollow(t, client, nil)
		world.locksVetoes(record, false)
		testConfigRollbackFollow(t, client, nil)
		for i, store := range stores {
			inUse := i == row.to[len(row.to)-1]
			if store.has(configClientFileName) != inUse || store.has(configVetoFileName) != inUse {
				t.Errorf("%s: store %d in use %t holds the log %t and the veto %t", row.name, i, inUse,
					store.has(configClientFileName), store.has(configVetoFileName))
			}
		}
		if len(client.Vetoes()) != 1 {
			t.Errorf("%s: %d vetoes held", row.name, len(client.Vetoes()))
		}
		client.Close()
	}
}

// An island's own log and the network store's go by one network id: a device takes no veto of the one for the other's,
// and leaves what the other keeps where it is.
func TestTheOtherLogsVetoesStayWhereTheyAre(t *testing.T) {
	for _, logKept := range []bool{true, false} {
		world := newTestConfigVetoWorld(t)
		client := world.phoneClient(true)
		world.caughtUp(client)
		if err := client.HoldVeto(context.Background(), world.veto); err != nil {
			t.Fatal(err)
		}
		client.Close()
		other := world.store
		if !logKept {
			other.Remove(configClientFileName)
		}
		// the same files, as another log's: the vetoes name it, and so does the copy of the log where one is kept
		func() {
			other.stateLock.Lock()
			defer other.stateLock.Unlock()
			document := &configVetoDocument{}
			if err := json.Unmarshal(other.files[configVetoFileName], document); err != nil || len(document.Vetoes) != 1 {
				t.Fatalf("the kept vetoes: %d, %v", len(document.Vetoes), err)
			}
			otherLog := sha256.Sum256([]byte("another log"))
			document.GenesisSha256 = otherLog[:]
			if logKept {
				// an older build's names no log
				document.GenesisSha256 = nil
				kept := &configClientDocument{}
				if err := json.Unmarshal(other.files[configClientFileName], kept); err != nil {
					t.Fatal(err)
				}
				kept.SignedGenesis = []byte("another log's Genesis")
				other.files[configClientFileName] = testConfigJson(t, kept)
			}
			other.files[configVetoFileName] = testConfigJson(t, document)
		}()
		world.leftStores, world.store = []SidecarStore{other}, newTestConfigClientStore()
		client = world.phoneClient(true)
		world.caughtUp(client)
		testConfigRollbackFollow(t, client, nil)
		if len(client.Vetoes()) != 0 || !other.has(configVetoFileName) || other.has(configClientFileName) != logKept {
			t.Errorf("the other log's copy %t: %d of its vetoes held here, still there %t", logKept, len(client.Vetoes()), other.has(configVetoFileName))
		}
	}
}

func testConfigJson(t testing.TB, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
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

// Serves the turned log from the turn'th read on, its own before.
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
