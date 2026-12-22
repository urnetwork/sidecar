//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// A held log's recovery windows (storage_log_recovery.go; §7.9's tick row): the holder's own service appends the tick
// that admits a device a recovery code vouched for, once its 72 hours ran on the log's clock, with nothing but the
// store's tasks behind it. Every wait is the end of a run of the store's queue.

package sidecar_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A held log with a member whose recovery code is bound.
type logRecoveryTest struct {
	world     *storageServiceTestWorld
	log       *sidecartest.ConfigLogSuiteWorld
	service   *sidecar.StorageService
	sequencer sidecartest.ConfigSequencerAdmission
	keys      *sidecar.RecoveryKeys
}

// Opens the store, starts its log and binds the code of the network's owner.
func newLogRecoveryTest(t *testing.T) *logRecoveryTest {
	t.Helper()
	world := newStorageServiceTestWorld()
	log := sidecartest.NewConfigLogSuiteWorldFor(t.Context(), nil, world.networkId, sidecar.NewId(), sidecar.NewId())
	world.clock = log.Clock()
	world.osClock = newStorageTestOsClock(world.clock)
	self := &logRecoveryTest{world: world, log: log}
	self.open(t)
	if err := log.Start(self.sequencer); err != nil {
		t.Fatal(err)
	}
	entropy := sha256.Sum256([]byte("a held log's recovery code"))
	code, err := sidecar.NewRecoveryCode(bytes.NewReader(entropy[:16]))
	if err != nil {
		t.Fatal(err)
	}
	if self.keys, err = code.Keys(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(self.keys.Erase)
	self.post(t, log.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: log.Header(), MemberId: log.OwnerMemberId().Bytes(), SigningKeySha256: self.keys.KeySha256(), SealedBody: []byte("fixture recovery binding"),
	}))
	return self
}

// Opens the store's service, as its device does at each start.
func (self *logRecoveryTest) open(t *testing.T) {
	t.Helper()
	self.service = self.world.open(t, &storageServiceTestEngines{})
	self.sequencer = sidecartest.ConfigSequencerAdmission{Core: self.service.ConfigSequencer()}
}

// Waits until the log holds entry n, which a run of the store's queue appends.
func (self *logRecoveryTest) awaitEntry(t *testing.T, n uint64) {
	t.Helper()
	tasks := self.service.Host().Tasks.(*sidecar.StorageTasks)
	for {
		_, changed := tasks.EndedRunCount()
		if n <= self.state(t).Pin().GetVersion() {
			return
		}
		select {
		case <-changed:
		case <-time.After(storageTestGuard):
			t.Fatalf("the log stays at %d, want %d", self.state(t).Pin().GetVersion(), n)
		}
	}
}

// Lands a signed statement at the log's tip.
func (self *logRecoveryTest) post(t *testing.T, signed []byte) uint64 {
	t.Helper()
	pin, err := self.sequencer.AppendStatement(t.Context(), self.world.networkId, signed)
	if err != nil {
		t.Fatal(err)
	}
	self.log.SetTip(pin)
	return pin.GetVersion()
}

// message's deterministic bytes.
func logRecoveryTestBytes(t *testing.T, message proto.Message) []byte {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The code's proposal of a new device of its member, at the log's tip: the device, the proposal's id and its entry.
func (self *logRecoveryTest) propose(t *testing.T, label string) (sidecarId sidecar.Id, proposalId []byte, n uint64) {
	t.Helper()
	seed := sha256.Sum256([]byte("a recovered device " + label))
	sidecarId = sidecar.NewId()
	week := self.log.Clock().Now().Add(7 * 24 * time.Hour).UnixMilli()
	header := self.log.Header()
	header.NotAfterMs = week
	admit := logRecoveryTestBytes(t, &protocol.SidecarAdmit{
		Header: header, NetworkId: self.world.networkId.Bytes(), SidecarId: sidecarId.Bytes(),
		IdentityPublicKey: sidecartest.IdentityPublicKeyOf(ed25519.NewKeyFromSeed(seed[:])), IdentityAlg: "mldsa65-ed25519",
		MemberId: self.log.OwnerMemberId().Bytes(),
	})
	header = self.log.Header()
	header.NotAfterMs = week
	kind := bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL
	body := logRecoveryTestBytes(t, &protocol.AuthorityProposal{
		Header: header, StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT), Statement: admit,
	})
	signed, err := self.keys.Sign(self.log.OwnerMemberId(), bridge.SignedPurposeAuthority, kind, body)
	if err != nil {
		t.Fatal(err)
	}
	digest := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, kind, body)
	return sidecarId, digest[:], self.post(t, logRecoveryTestBytes(t, signed))
}

// The log's state at its tip.
func (self *logRecoveryTest) state(t *testing.T) *sidecar.ConfigState {
	t.Helper()
	state, err := self.service.ConfigSequencer().State(t.Context(), self.world.networkId)
	if err != nil || state == nil {
		t.Fatalf("read the held log: %v", err)
	}
	return state
}

// The log's entry n.
func (self *logRecoveryTest) entry(t *testing.T, n uint64) *bridge.AuthEntry {
	t.Helper()
	read, err := self.service.ConfigSequencer().ReadEntries(t.Context(), self.world.networkId, n-1)
	if err != nil || len(read.Entries) == 0 {
		t.Fatalf("read entry %d: %v", n, err)
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(read.Entries[0], entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

// Three devices come back by the code. A device of the member's vetoes the first; the other two are admitted at the
// end of their own windows and not a millisecond sooner, in ticks a minute apart, though their windows end ten seconds
// apart.
func TestAHeldLogActivatesARecoveryWhenItsWindowEnds(t *testing.T) {
	test := newLogRecoveryTest(t)
	clock := test.log.Clock()
	vetoedId, vetoed, _ := test.propose(t, "vetoed")
	test.post(t, test.log.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: test.log.Header(), ProposalId: vetoed}))
	firstId, _, first := test.propose(t, "first")
	clock.Advance(10 * time.Second)
	secondId, _, second := test.propose(t, "second")

	const window = 72 * time.Hour
	firstEnd := time.UnixMilli(test.entry(t, first).GetTimeMs()).Add(window)
	secondEnd := time.UnixMilli(test.entry(t, second).GetTimeMs()).Add(window)
	clock.AdvanceTo(firstEnd.Add(-time.Millisecond))
	if tip := test.state(t).Pin().GetVersion(); tip != second {
		t.Fatalf("the log moved to %d before a window ended", tip)
	}
	clock.AdvanceTo(firstEnd)
	test.awaitEntry(t, second+1)
	tick := test.entry(t, second+1)
	if tick.GetKind() != bridge.AuthEntryKindTick || time.UnixMilli(tick.GetTimeMs()).Before(firstEnd) {
		t.Fatalf("the first recovery's entry: kind %d at %s, its window ends %s", tick.GetKind(), time.UnixMilli(tick.GetTimeMs()), firstEnd)
	}
	state := test.state(t)
	if state.SidecarRow(firstId) == nil || state.SidecarRow(secondId) != nil || state.SidecarRow(vetoedId) != nil {
		t.Fatal("the first window's end admitted another device than the first")
	}
	clock.AdvanceTo(secondEnd)
	clock.AdvanceTo(time.UnixMilli(tick.GetTimeMs()).Add(time.Minute))
	test.awaitEntry(t, second+2)
	next := test.entry(t, second+2)
	if next.GetKind() != bridge.AuthEntryKindTick || next.GetTimeMs()-tick.GetTimeMs() < time.Minute.Milliseconds() {
		t.Fatalf("the second recovery's entry: kind %d, %d ms after the first's", next.GetKind(), next.GetTimeMs()-tick.GetTimeMs())
	}
	state = test.state(t)
	if state.SidecarRow(secondId) == nil || state.SidecarRow(vetoedId) != nil || len(state.PendingProposals()) != 0 {
		t.Fatal("the second window's end did not admit the second device alone")
	}
}

// A phone's island is served only while its app is open, so a window that ended while it was closed is activated at the
// next open, and one still open keeps its own end.
func TestAHeldLogActivatesAtItsNextOpenARecoveryWhoseWindowEndedMeanwhile(t *testing.T) {
	test := newLogRecoveryTest(t)
	clock := test.log.Clock()
	endedId, _, _ := test.propose(t, "ended")
	clock.Advance(48 * time.Hour)
	laterId, _, later := test.propose(t, "later")
	laterEnd := time.UnixMilli(test.entry(t, later).GetTimeMs()).Add(72 * time.Hour)
	if err := test.service.Close(); err != nil {
		t.Fatal(err)
	}
	clock.Advance(30 * time.Hour)

	test.open(t)
	test.awaitEntry(t, later+1)
	state := test.state(t)
	if state.SidecarRow(endedId) == nil || state.SidecarRow(laterId) != nil {
		t.Fatal("the next open did not admit the device whose window ended, alone")
	}
	clock.AdvanceTo(laterEnd)
	test.awaitEntry(t, later+2)
	if state := test.state(t); state.SidecarRow(laterId) == nil || len(state.PendingProposals()) != 0 {
		t.Fatal("the reopened store did not keep the other window's end")
	}
}
