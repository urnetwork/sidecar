//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The ticks a store's holder appends to its own log (storage_log_tick.go): the ends of recovery windows, and the
// ephemeral admissions whose clients api shows gone. Synthetic values only.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A holder's log with its ticks, on the clock of the log's world.
type storageLogTickTest struct {
	alone     *storageRecoverAloneTest
	clock     *sidecartest.FakeClock
	sequencer *sidecar.ConfigSequencer
	tasks     *sidecar.StorageTasks
	ticks     *sidecar.StorageLogTicks

	stateLock sync.Mutex
	// api's side: the sidecars whose clients are gone, whom it was asked about, and whether it answers
	goneIds    []sidecar.Id
	askedIds   []sidecar.Id
	apiRefuses bool
	// fails the answer of each entry that lands, as a store whose gate does not judge by it yet
	answerFails bool
	// refuses each tick the log's own check took, and how many it refused
	ticksRefused     bool
	refusedTickCount int
}

func newStorageLogTickTest(t *testing.T) *storageLogTickTest {
	t.Helper()
	alone := newStorageRecoverAloneTest(t)
	test := &storageLogTickTest{alone: alone, clock: alone.store.world.Clock()}
	test.open(t)
	return test
}

// The holder's process opens the log, again when one did before: its queue starts empty.
func (self *storageLogTickTest) open(t *testing.T) {
	t.Helper()
	if self.tasks != nil {
		self.tasks.CloseAndWait()
	}
	cluster, err := self.alone.store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	self.tasks = sidecar.NewStorageTasks(t.Context(), self.clock, nil)
	t.Cleanup(self.tasks.CloseAndWait)
	hooks := &sidecar.ConfigSequencerHooks{
		Landed: func(ctx context.Context, networkId sidecar.Id, pin *bridge.AuthPin, state *sidecar.ConfigState, entry []byte) {
			self.ticks.Landed(ctx, networkId, pin, state, entry)
		},
		Answered: func(ctx context.Context, networkId sidecar.Id, pin *bridge.AuthPin, state *sidecar.ConfigState, base bool) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.answerFails {
				return errors.New("the store does not judge by the entry yet")
			}
			return nil
		},
		CheckTick: func(ctx context.Context, networkId sidecar.Id, state *sidecar.ConfigState, tick *bridge.ApiTick, timeMs int64) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.ticksRefused {
				self.refusedTickCount += 1
				return errors.New("a rule of the store's own")
			}
			return nil
		},
	}
	self.sequencer = sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{
		Clock: self.clock, Control: self.alone.store.backend,
	}, hooks)
	self.ticks = sidecar.NewStorageLogTicks(t.Context(), &sidecar.StorageLogTicksArgs{
		Sequencer: self.sequencer, NetworkId: self.alone.store.networkId, Tasks: self.tasks, Clock: self.clock,
		ClientsGone: self.clientsGone,
	})
	self.ticks.Start()
}

func (self *storageLogTickTest) clientsGone(ctx context.Context, sidecarId sidecar.Id) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askedIds = append(self.askedIds, sidecarId)
	if self.apiRefuses {
		return false, errors.New("api does not answer")
	}
	return slices.Contains(self.goneIds, sidecarId), nil
}

// Whom api was asked about since the last call.
func (self *storageLogTickTest) takeAsked() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	askedIds := self.askedIds
	self.askedIds = nil
	return askedIds
}

func (self *storageLogTickTest) setApi(refuses bool, goneIds ...sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.apiRefuses, self.goneIds = refuses, goneIds
}

func (self *storageLogTickTest) setTicksRefused(refused bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ticksRefused = refused
}

func (self *storageLogTickTest) mustHaveRefused(t *testing.T, name string, count int) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refusedTickCount != count {
		t.Fatalf("%s: %d ticks refused, not %d", name, self.refusedTickCount, count)
	}
}

// Moves the clock and waits until the queue has run what came due.
func (self *storageLogTickTest) advance(t *testing.T, timeout time.Duration) {
	t.Helper()
	self.clock.Advance(timeout)
	self.settle(t)
}

func (self *storageLogTickTest) settle(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for {
		_, changed := self.tasks.EndedRunCount()
		due := slices.ContainsFunc(self.tasks.PendingRequests(), func(request *sidecar.TaskRequest) bool {
			return !self.clock.Now().Before(request.RunAt)
		})
		if !due && len(self.tasks.Running()) == 0 {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("the queue did not settle: %v runs, %d wait", self.tasks.Running(), len(self.tasks.PendingRequests()))
		}
	}
}

// Lands a statement, whose header names the tip.
func (self *storageLogTickTest) post(t *testing.T, statement func() []byte) *bridge.AuthPin {
	t.Helper()
	tip, err := self.sequencer.Tip(t.Context(), self.alone.store.networkId)
	if err != nil {
		t.Fatal(err)
	}
	self.alone.tip = tip
	self.alone.store.world.SetTip(tip)
	pin, err := self.sequencer.AppendStatement(t.Context(), self.alone.store.networkId, statement())
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

func (self *storageLogTickTest) tipVersion(t *testing.T) uint64 {
	t.Helper()
	tip, err := self.sequencer.Tip(t.Context(), self.alone.store.networkId)
	if err != nil {
		t.Fatal(err)
	}
	return tip.GetVersion()
}

func (self *storageLogTickTest) admitted(t *testing.T, sidecarId sidecar.Id) bool {
	t.Helper()
	admitted, err := self.sequencer.Admitted(t.Context(), self.alone.store.networkId, sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	return admitted
}

// An ephemeral device of the owner's, admitted for a day.
func (self *storageLogTickTest) admitEphemeral(t *testing.T, name string) sidecar.Id {
	t.Helper()
	sidecarId := sidecar.NewId()
	world := self.alone.store.world
	self.post(t, func() []byte {
		return world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header: world.Header(), NetworkId: self.alone.store.networkId.Bytes(), SidecarId: sidecarId.Bytes(),
			IdentityPublicKey: bridge.TestSigningKey(name).PublicKey(), IdentityAlg: "mldsa65-ed25519",
			MemberId: world.OwnerMemberId().Bytes(), Ephemeral: true,
			NotAfter: self.clock.Now().Add(24 * time.Hour).UnixMilli(),
		})
	})
	if !self.admitted(t, sidecarId) {
		t.Fatal("the ephemeral device is not admitted")
	}
	return sidecarId
}

func TestStorageLogTickActivatesAtTheWindowsEnd(t *testing.T) {
	test := newStorageLogTickTest(t)
	window := sidecar.DefaultConfigRecoverySettings().Window
	pin := test.post(t, func() []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.advance(t, window-time.Millisecond)
	if test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion() {
		t.Fatal("the device was admitted before its window ran")
	}
	test.advance(t, time.Millisecond)
	if !test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion()+1 {
		t.Fatalf("the window ran and the device is not admitted, at %d", test.tipVersion(t))
	}
	test.advance(t, window)
	if version := test.tipVersion(t); version != pin.GetVersion()+1 {
		t.Fatalf("the log went on to %d with nothing to say", version)
	}
}

// The queue is in memory, so a holder that was closed when the window ended activates as it opens, and one whose app is
// in the background once it is in front.
func TestStorageLogTickActivatesAtTheNextOpening(t *testing.T) {
	test := newStorageLogTickTest(t)
	test.post(t, func() []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.tasks.SetInUse(false)
	test.clock.Advance(sidecar.DefaultConfigRecoverySettings().Window)
	if test.admitted(t, test.alone.sidecarId) {
		t.Fatal("a paused queue ran the activation")
	}
	test.open(t)
	test.settle(t)
	if !test.admitted(t, test.alone.sidecarId) {
		t.Fatal("the opening did not activate a window that had run")
	}
}

// A proposal nobody was there to activate in its life is over: the words have to propose again.
func TestStorageLogTickLeavesAnExpiredProposal(t *testing.T) {
	test := newStorageLogTickTest(t)
	pin := test.post(t, func() []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.tasks.SetInUse(false)
	test.clock.Advance(storageRecoverAloneTestLifetime + time.Millisecond)
	test.tasks.SetInUse(true)
	test.settle(t)
	if test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion() {
		t.Fatal("an expired proposal was activated")
	}
}

func TestStorageLogTickLeavesAVetoedProposal(t *testing.T) {
	test := newStorageLogTickTest(t)
	var proposalId []byte
	test.post(t, func() []byte {
		signed, id := test.alone.proposal(t)
		proposalId = id[:]
		return signed
	})
	world := test.alone.store.world
	pin := test.post(t, func() []byte {
		return world.SignAsOwner(bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.Header(), ProposalId: proposalId})
	})
	test.advance(t, sidecar.DefaultConfigRecoverySettings().Window)
	if test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion() {
		t.Fatal("a vetoed proposal was activated")
	}
}

// A log that waits for its restore takes no tick, and the holder looks again without failing.
func TestStorageLogTickWaitsForARestore(t *testing.T) {
	test := newStorageLogTickTest(t)
	pin := test.post(t, func() []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	if err := test.sequencer.RequireRestore(t.Context(), test.alone.store.networkId, pin); err != nil {
		t.Fatal(err)
	}
	test.advance(t, sidecar.DefaultConfigRecoverySettings().Window)
	if version := test.tipVersion(t); version != pin.GetVersion() {
		t.Fatalf("a log that waits for its restore went on to %d", version)
	}
	waits := slices.ContainsFunc(test.tasks.PendingRequests(), func(request *sidecar.TaskRequest) bool {
		return request.Name == sidecar.StorageLogActivationTaskName && test.clock.Now().Before(request.RunAt)
	})
	if !waits {
		t.Fatal("nothing looks at the proposal again")
	}
}

func TestStorageLogTickReapsWhatApiShowsGone(t *testing.T) {
	test := newStorageLogTickTest(t)
	settings := sidecar.DefaultStorageLogTickSettings()
	goneId, standingId := test.admitEphemeral(t, "tick worker gone"), test.admitEphemeral(t, "tick worker standing")
	version := test.tipVersion(t)

	// an api that does not answer ends nothing
	test.setApi(true, goneId)
	test.advance(t, settings.ReapInterval)
	if len(test.takeAsked()) == 0 || test.tipVersion(t) != version {
		t.Fatal("an api that did not answer was not asked, or ended an admission")
	}
	// nor does one that shows nobody gone
	test.setApi(false)
	test.advance(t, settings.ReapInterval)
	if test.tipVersion(t) != version {
		t.Fatal("an admission api shows standing was ended")
	}
	test.takeAsked()
	test.setApi(false, goneId, test.alone.store.world.OwnerSidecarId())
	test.advance(t, settings.ReapInterval)
	if test.admitted(t, goneId) || !test.admitted(t, standingId) || test.tipVersion(t) != version+1 {
		t.Fatalf("gone admitted: %t, standing admitted: %t, tip %d", test.admitted(t, goneId), test.admitted(t, standingId), test.tipVersion(t))
	}
	state, err := test.sequencer.State(t.Context(), test.alone.store.networkId)
	if err != nil {
		t.Fatal(err)
	}
	if reason := state.SidecarRow(goneId).GetRevokeReason(); reason != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED {
		t.Errorf("the ended admission's reason is %s", reason)
	}
	// only ephemeral admissions are asked about, and an ended one no more
	if askedIds := test.takeAsked(); slices.Contains(askedIds, test.alone.store.world.OwnerSidecarId()) {
		t.Error("api was asked about a person's own device")
	}
	test.advance(t, settings.ReapInterval)
	if askedIds := test.takeAsked(); !slices.Equal(askedIds, []sidecar.Id{standingId}) {
		t.Errorf("asked about %v after the reap, want %v", askedIds, standingId)
	}
	// with none left, nobody is asked
	test.setApi(false, standingId)
	test.advance(t, settings.ReapInterval)
	test.takeAsked()
	test.advance(t, 4*settings.ReapInterval)
	if askedIds := test.takeAsked(); len(askedIds) != 0 {
		t.Errorf("asked about %v with no ephemeral admission left", askedIds)
	}
}

// A tick that landed and whose answer failed is not appended again: the job runs again and finds nothing to say.
func TestStorageLogTickLandsOnceWhenItsAnswerFails(t *testing.T) {
	test := newStorageLogTickTest(t)
	settings := sidecar.DefaultStorageLogTickSettings()
	goneId := test.admitEphemeral(t, "tick worker answered late")
	pin := test.post(t, func() []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.stateLock.Lock()
	test.answerFails = true
	test.stateLock.Unlock()
	test.setApi(false, goneId)
	test.advance(t, settings.ReapInterval)
	if test.admitted(t, goneId) || test.tipVersion(t) != pin.GetVersion()+1 {
		t.Fatalf("the reap did not land, at %d", test.tipVersion(t))
	}
	test.advance(t, sidecar.DefaultConfigRecoverySettings().Window)
	test.advance(t, sidecar.DefaultStorageTasksSettings().RetryMaxTimeout)
	if !test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion()+2 {
		t.Fatalf("the log stands at %d after one reap and one activation from %d", test.tipVersion(t), pin.GetVersion())
	}
}

// Two ticks are a minute apart at the least: the second reap waits for the minute's end.
func TestStorageLogTickSpacesTicks(t *testing.T) {
	test := newStorageLogTickTest(t)
	settings := sidecar.DefaultStorageLogTickSettings()
	first, second := test.admitEphemeral(t, "tick worker one"), test.admitEphemeral(t, "tick worker two")
	test.setApi(false, first, second)
	tick := &bridge.ApiTick{ReapedSidecarIds: [][]byte{first.Bytes()}}
	test.clock.Advance(settings.ReapInterval - settings.TickInterval/2)
	test.settle(t)
	pin, err := test.sequencer.AppendTick(t.Context(), test.alone.store.networkId, tick)
	if err != nil {
		t.Fatal(err)
	}
	test.advance(t, settings.TickInterval/2)
	if test.tipVersion(t) != pin.GetVersion() || !test.admitted(t, second) {
		t.Fatal("a second tick landed within the minute")
	}
	test.advance(t, settings.TickInterval/2)
	if test.admitted(t, second) {
		t.Fatal("the second reap did not land after the minute")
	}
}

// A refusal that stays costs a phone one try an hour, not one a minute, and the tick lands once it is lifted.
func TestStorageLogTickThatStaysRefusedIsTriedHourly(t *testing.T) {
	test := newStorageLogTickTest(t)
	settings := sidecar.DefaultStorageLogTickSettings()
	pin := test.post(t, func() []byte {
		signed, _ := test.alone.proposal(t)
		return signed
	})
	test.setTicksRefused(true)
	test.advance(t, sidecar.DefaultConfigRecoverySettings().Window)
	count := 1
	test.mustHaveRefused(t, "the window's end", count)
	for range settings.RefusalRetryCount {
		test.advance(t, settings.TickInterval)
		count += 1
		test.mustHaveRefused(t, "a minute later", count)
	}
	for range 3 {
		test.advance(t, settings.ActivationRecheckInterval-time.Millisecond)
		test.mustHaveRefused(t, "inside the hour", count)
		test.advance(t, time.Millisecond)
		count += 1
		test.mustHaveRefused(t, "an hour later", count)
	}
	if test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion() {
		t.Fatal("a refused tick landed")
	}
	test.setTicksRefused(false)
	test.advance(t, settings.ActivationRecheckInterval)
	if !test.admitted(t, test.alone.sidecarId) || test.tipVersion(t) != pin.GetVersion()+1 {
		t.Fatal("the tick did not land once the log took it")
	}
}

// The service schedules the ticks itself: what its log holds as it opens, and each entry that lands through it.
func TestStorageLogTickRunsInTheService(t *testing.T) {
	alone := newStorageRecoverAloneTest(t)
	networkId := alone.store.networkId
	disk := sidecartest.NewFakeFs(nil, nil)
	clock := alone.store.world.Clock()
	engines := &storageServiceTestEngines{}
	open := func() *sidecar.StorageService {
		service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
			NetworkId: networkId, Fs: disk, Engines: engines.build, Clock: clock,
			OsClock: newStorageTestOsClock(clock), HolderId: alone.store.world.OwnerSidecarId,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { service.Close() })
		return service
	}
	service := open()
	if err := alone.store.world.Start(sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}); err != nil {
		t.Fatal(err)
	}
	pin, err := service.ConfigSequencer().Tip(t.Context(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	alone.store.world.SetTip(pin)
	pin, err = service.ConfigSequencer().AppendStatement(t.Context(), networkId, alone.bind())
	if err != nil {
		t.Fatal(err)
	}
	alone.tip = pin
	statement, _ := alone.proposal(t)
	if _, err := service.ConfigSequencer().AppendStatement(t.Context(), networkId, statement); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	clock.Advance(sidecar.DefaultConfigRecoverySettings().Window)
	service = open()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	tasks := engines.hosts[len(engines.hosts)-1].Tasks.(*sidecar.StorageTasks)
	for {
		_, changed := tasks.EndedRunCount()
		if admitted, err := service.ConfigSequencer().Admitted(ctx, networkId, alone.sidecarId); err != nil {
			t.Fatal(err)
		} else if admitted {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("the service did not activate the window that ran while it was closed")
		}
	}
}
