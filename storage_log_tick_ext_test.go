//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The activations a store's holder appends to its log (storage_log_tick.go; §7.9's tick row; owner decision 816).

package sidecar_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A held store's log whose owner has a recovery key.
type storageLogTickTestWorld struct {
	*storageServiceTestWorld
	t            *testing.T
	log          *sidecartest.ConfigLogSuiteWorld
	service      *sidecar.StorageService
	recoveryKeys *sidecar.RecoveryKeys
}

// The store's log started on the test's clocks, its owner's recovery key bound.
func newStorageLogTickTestWorld(t *testing.T) *storageLogTickTestWorld {
	t.Helper()
	self := &storageLogTickTestWorld{storageServiceTestWorld: newStorageServiceTestWorld(), t: t}
	self.log = sidecartest.NewConfigLogSuiteWorldFor(t.Context(), nil, self.networkId, sidecar.NewId(), sidecar.NewId())
	self.clock = self.log.Clock()
	self.osClock = newStorageTestOsClock(self.clock)
	self.openLog()
	if err := self.log.Start(sidecartest.ConfigSequencerAdmission{Core: self.service.ConfigSequencer()}); err != nil {
		t.Fatal(err)
	}
	code, err := sidecar.NewRecoveryCode(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	self.recoveryKeys, err = code.Keys()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(self.recoveryKeys.Erase)
	self.post(self.log.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: self.log.Header(), MemberId: self.log.OwnerMemberId().Bytes(), SigningKeySha256: self.recoveryKeys.KeySha256(),
		SealedBody: []byte("a test's recovery binding"),
	}))
	return self
}

// Opens the store and waits until it has armed its log's open proposals. A run's max time and the wait before its rerun
// are on the clock the test holds, so a clock moved hours on during that run cuts it off, and the rerun it is given a
// minute on never comes. A person's clock moves on by itself (TestAHoldersResumeThatWasCutOffRunsAgain).
func (self *storageLogTickTestWorld) openLog() {
	self.t.Helper()
	self.service = self.open(self.t, &storageServiceTestEngines{})
	self.awaitRuns("the opened store did not arm its log's proposals", func(tasks *sidecar.StorageTasks) bool {
		return !slices.Contains(tasks.Running(), sidecar.StorageLogTickResumeTaskName) &&
			!slices.ContainsFunc(tasks.PendingRequests(), func(request *sidecar.TaskRequest) bool {
				return request.Name == sidecar.StorageLogTickResumeTaskName
			})
	})
}

// How long a wait for the store's runs lasts at most, in real time: none of them waits for more than this machine.
const storageLogTickTestWait = 2 * time.Minute

// Waits, by the ends of the store's runs, until done.
func (self *storageLogTickTestWorld) awaitRuns(failure string, done func(tasks *sidecar.StorageTasks) bool) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), storageLogTickTestWait)
	defer cancel()
	tasks := self.service.Host().Tasks.(*sidecar.StorageTasks)
	for {
		_, changed := tasks.EndedRunCount()
		if done(tasks) {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			self.t.Fatalf("%s; running %v, waiting %v", failure, tasks.Running(), tasks.PendingRequests())
		}
	}
}

// Lands a signed statement in the held log.
func (self *storageLogTickTestWorld) post(signed []byte) {
	self.t.Helper()
	pin, err := self.service.ConfigSequencer().AppendStatement(self.t.Context(), self.networkId, signed)
	if err != nil {
		self.t.Fatal(err)
	}
	self.log.SetTip(pin)
}

// Proposes a new device of the owner's with the recovery key alone, as a person who lost every device does with the 12
// words.
func (self *storageLogTickTestWorld) propose() (proposalId [sha256.Size]byte, sidecarId sidecar.Id) {
	self.t.Helper()
	marshal := func(message proto.Message) []byte {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			self.t.Fatal(err)
		}
		return encoded
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		self.t.Fatal(err)
	}
	sidecarId = sidecar.NewId()
	header := func() *bridge.StatementHeader {
		header := self.log.Header()
		header.NotAfterMs = self.clock.Now().Add(7 * 24 * time.Hour).UnixMilli()
		return header
	}
	body := marshal(&protocol.AuthorityProposal{
		Header: header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT),
		Statement: marshal(&protocol.SidecarAdmit{
			Header: header(), NetworkId: self.networkId.Bytes(), SidecarId: sidecarId.Bytes(),
			IdentityPublicKey: sidecartest.IdentityPublicKeyOf(key), IdentityAlg: "mldsa65-ed25519", MemberId: self.log.OwnerMemberId().Bytes(),
		}),
	})
	kind := bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL
	signed, err := self.recoveryKeys.Sign(self.log.OwnerMemberId(), bridge.SignedPurposeAuthority, kind, body)
	if err != nil {
		self.t.Fatal(err)
	}
	self.post(marshal(signed))
	return bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, kind, body), sidecarId
}

// The held log's state at its tip.
func (self *storageLogTickTestWorld) state() *sidecar.ConfigState {
	self.t.Helper()
	state, err := self.service.ConfigSequencer().State(self.t.Context(), self.networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	return state
}

// Waits, by the ends of the store's runs, until the proposal closed.
func (self *storageLogTickTestWorld) awaitClosed(proposalId [sha256.Size]byte) (closed *sidecar.ConfigRecoveryWindow) {
	self.t.Helper()
	self.awaitRuns("no run activated the proposal", func(*sidecar.StorageTasks) bool {
		window, held := self.state().RecoveryWindow(proposalId[:])
		if !held {
			self.t.Fatal("the log lost the proposal")
		}
		closed = window
		return window.ClosedAt != 0
	})
	return closed
}

// A lone owner's proposal by the recovery key activates at the holder once its 72 h window ran, by the timer its
// landing armed or, for a holder that restarted or was away past the window's end, by the one its open arms.
func TestAHoldersLogActivatesARecoveryOnceItsWindowRan(t *testing.T) {
	for _, test := range []struct {
		name string
		// how far into the window the holder stops, and how long it stays away
		runs time.Duration
		away time.Duration
	}{
		{name: "the holder stays up", runs: 71 * time.Hour},
		{name: "the holder restarts in the window", runs: 40 * time.Hour, away: 31 * time.Hour},
		{name: "the holder returns past the window's end", runs: 2 * time.Hour, away: 80 * time.Hour},
	} {
		world := newStorageLogTickTestWorld(t)
		proposalId, sidecarId := world.propose()
		world.clock.Advance(test.runs)
		if window, held := world.state().RecoveryWindow(proposalId[:]); !held || window.ClosedAt != 0 {
			t.Fatalf("%s: the window closed %v into it: %+v", test.name, test.runs, window)
		}
		if test.away != 0 {
			if err := world.service.Close(); err != nil {
				t.Fatal(err)
			}
			world.clock.Advance(test.away)
			world.openLog()
		}
		if left := 72*time.Hour - test.runs - test.away; 0 < left {
			world.clock.Advance(left)
		}
		window := world.awaitClosed(proposalId)
		if window.Closed != sidecar.ConfigProposalActivated || window.SidecarId == nil || *window.SidecarId != sidecarId {
			t.Errorf("%s: the window closed as %+v", test.name, window)
		}
		if row := world.state().SidecarRow(sidecarId); row.GetAdmittedAt() != window.ClosedAt || row.GetLiveSince() != window.ClosedAt {
			t.Errorf("%s: the new device's row is %v, activated at %d", test.name, row, window.ClosedAt)
		}
	}
}

// A holder that opens past the window's end and whose resume is cut off by its max time, on a machine that hangs say,
// still activates the recovery: the queue runs the resume again after its backoff.
func TestAHoldersResumeThatWasCutOffRunsAgain(t *testing.T) {
	world := newStorageLogTickTestWorld(t)
	proposalId, sidecarId := world.propose()
	if err := world.service.Close(); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(80 * time.Hour)
	reached, release := make(chan struct{}), make(chan struct{})
	held := sync.Once{}
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "storage_tasks.run.before" && key == sidecar.StorageLogTickResumeTaskName {
			held.Do(func() {
				close(reached)
				<-release
			})
		}
	}})
	defer sidecar.SetTestHooks(nil)
	world.service = world.open(t, &storageServiceTestEngines{})
	<-reached
	world.clock.Advance(sidecar.DefaultStorageLogTickSettings().MaxTime)
	close(release)
	world.awaitRuns("the resume was not cut off", func(tasks *sidecar.StorageTasks) bool {
		return slices.ContainsFunc(tasks.PendingRequests(), func(request *sidecar.TaskRequest) bool {
			return request.Name == sidecar.StorageLogTickResumeTaskName
		})
	})
	if window, held := world.state().RecoveryWindow(proposalId[:]); !held || window.ClosedAt != 0 {
		t.Fatalf("the window closed with no resume: %+v", window)
	}
	world.clock.Advance(sidecar.DefaultStorageTasksSettings().RetryMinTimeout)
	if window := world.awaitClosed(proposalId); window.Closed != sidecar.ConfigProposalActivated || window.SidecarId == nil || *window.SidecarId != sidecarId {
		t.Errorf("the window closed as %+v", window)
	}
}

// Two proposals whose windows ran activate in one tick, and a veto within the window wins over the timer.
func TestAHoldersTickNamesEveryWindowThatRanAndNoVetoedOne(t *testing.T) {
	world := newStorageLogTickTestWorld(t)
	first, _ := world.propose()
	second, _ := world.propose()
	vetoed, vetoedSidecarId := world.propose()
	world.clock.Advance(71 * time.Hour)
	world.post(world.log.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.log.Header(), ProposalId: vetoed[:]}))
	world.clock.Advance(time.Hour)
	one, two := world.awaitClosed(first), world.awaitClosed(second)
	if one.Closed != sidecar.ConfigProposalActivated || two.Closed != sidecar.ConfigProposalActivated || one.ClosedAt != two.ClosedAt {
		t.Errorf("the two windows closed as %+v and %+v", one, two)
	}
	if window := world.awaitClosed(vetoed); window.Closed != sidecar.ConfigProposalVetoed {
		t.Errorf("the vetoed window closed as %+v", window)
	}
	if world.state().SidecarRow(vetoedSidecarId) != nil {
		t.Error("the vetoed device is in the network")
	}
}
