//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The runner of a move to our servers (storage_move_run.go) over a mover that stands in: whose yes starts what, that the
// second device waits for its own, when a page may say "unpaid", and that another device's move is shown without waiting
// for our servers. Times are a bubble's own.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testStorageMover struct {
	// what can't be kept when going on without a device, nil for nothing
	left *StorageMoveLeftError
	// what it waits for before it names that
	holders *StorageMoveHoldersError
	engine  *StorageMigrationEngine

	stateLock sync.Mutex
	// what a look finds, under a new id each time, as the engine makes one
	look    *StorageTeamLook
	lookErr error
	// this device's part of a move that was agreed to elsewhere
	next   *SidecarMigration
	others []StorageTeamDevice
	agreed []*StorageTeamLook
	// the acts, and whether each came with the person's check
	acts    []string
	checked int
	// goes on from a record, nil for nothing to do
	goOn func(ctx context.Context, migrationId Id) error
}

func (self *testStorageMover) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

// Notes an act, and asks the check of its ctx as a statement of it does.
func (self *testStorageMover) act(ctx context.Context, name string) {
	self.set(func() { self.acts = append(self.acts, name) })
	if hold, ok := ctx.Value(sidecarActHoldKey{}).(sidecarActHold); ok {
		hold([]byte("statement"), true)
	}
}

func (self *testStorageMover) actsTaken() (acts []string) {
	self.set(func() { acts = slices.Clone(self.acts) })
	return
}

func (self *testStorageMover) Look(ctx context.Context) (look *StorageTeamLook, err error) {
	self.set(func() {
		if self.look != nil {
			copied := *self.look
			copied.MigrationId = NewId()
			look = &copied
		}
		err = self.lookErr
	})
	return
}

func (self *testStorageMover) Agree(ctx context.Context, look *StorageTeamLook, origin SidecarActOrigin) (*SidecarMigration, error) {
	self.act(ctx, "agree")
	self.set(func() { self.agreed = append(self.agreed, look) })
	migration := testStorageMove(StorageMoveStageLog)
	migration.MigrationId = look.MigrationId
	return migration, self.engine.save(migration)
}

func (self *testStorageMover) GoOn(ctx context.Context, migrationId Id) error {
	var goOn func(ctx context.Context, migrationId Id) error
	self.set(func() { goOn = self.goOn })
	if goOn == nil {
		return nil
	}
	return goOn(ctx, migrationId)
}

func (self *testStorageMover) Next(ctx context.Context) (next *SidecarMigration, err error) {
	self.set(func() { next, self.next = self.next, nil })
	if next != nil {
		err = self.engine.save(next)
	}
	return
}

func (self *testStorageMover) ApproveSecondStorage(ctx context.Context, migrationId Id, names StorageSecondNames) error {
	self.act(ctx, "approve_second")
	return self.step(migrationId, StorageMoveStageWait)
}

func (self *testStorageMover) AnswerRemovedDevice(ctx context.Context, migrationId Id, remove bool) error {
	self.act(ctx, "answer_removed_device")
	return nil
}

func (self *testStorageMover) Cancel(ctx context.Context, migrationId Id) error {
	self.act(ctx, "cancel")
	return nil
}

func (self *testStorageMover) PauseSession(ctx context.Context, migrationId Id) error {
	self.act(ctx, "pause_session")
	return nil
}

func (self *testStorageMover) Others(ctx context.Context) (others []StorageTeamDevice, err error) {
	self.set(func() { others = self.others })
	return
}

func (self *testStorageMover) goOnWithout(ctx context.Context, migrationId Id, leave []Id) error {
	self.act(ctx, "go_on_without")
	if self.holders != nil {
		return self.holders
	}
	if self.left != nil && !new(storageWithoutRecord).takesIn(self.left, leave) {
		return self.left
	}
	return nil
}

// Moves the record on to stage, as the engine does.
func (self *testStorageMover) step(migrationId Id, stage StorageMoveStage) error {
	migration, err := self.engine.Get(migrationId)
	if err != nil {
		return err
	}
	migration.Stage = stage
	return self.engine.save(migration)
}

// The person's presence key, which counts how often it was asked.
func (self *testStorageMover) check(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
	self.set(func() { self.checked += 1 })
	return &bridge.WebAuthnEvidence{}, nil
}

// A move that runs at stage, with one repo.
func testStorageMove(stage StorageMoveStage) *SidecarMigration {
	return &SidecarMigration{
		MigrationId: NewId(), Reason: SidecarMigrationUpgrade, State: SidecarMigrationRunning, Stage: stage, Whole: true,
		Source: StorageStoreRef{Mode: StorageModeIsland}, Destination: &StorageStoreRef{Mode: StorageModeHosted},
		Repos: []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true, ByteCount: 100}}, ByteCount: 100, RoomByteCount: -1,
	}
}

// Our servers' half: what they answer, and what they were told.
type testStorageMoveServers struct {
	stateLock sync.Mutex
	answer    *StorageServedMoves
	err       error
	// a read waits for it, nil for none
	hold    chan struct{}
	asked   int
	reports []string
}

func (self *testStorageMoveServers) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

func (self *testStorageMoveServers) read(ctx context.Context) (*StorageServedMoves, error) {
	var hold chan struct{}
	self.set(func() {
		self.asked += 1
		hold = self.hold
	})
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.answer, self.err
}

func (self *testStorageMoveServers) report(ctx context.Context, report *StorageMoveReport) error {
	self.set(func() {
		if count := len(self.reports); count == 0 || self.reports[count-1] != report.State {
			self.reports = append(self.reports, report.State)
		}
	})
	return nil
}

func (self *testStorageMoveServers) askedCount() (asked int) {
	self.set(func() { asked = self.asked })
	return
}

// A device whose moves are run by a mover that stands in. Its runs end with ctx, and none begins while that is nil.
func newTestStorageMoves(t *testing.T, ctx context.Context) (*StorageMoves, *testStorageMover, *testStorageMoveServers) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	running := newTestStorageSidecar(t, instance, NewId())
	running.ctx = ctx
	engine := running.StorageMigrations()
	if engine == nil {
		t.Fatal("the migration engine did not open")
	}
	if _, err := engine.List(); err != nil {
		t.Fatal(err)
	}
	served := &testStorageMoveServers{answer: &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo}}
	mover := &testStorageMover{engine: engine}
	moves := running.StorageMoves()
	moves.mover, moves.goOnWithout = mover, mover.goOnWithout
	moves.served, moves.report = served.read, served.report
	moves.inFront = func() bool { return true }
	moves.metered = func() bool { return false }
	return moves, mover, served
}

func requireStorageMoveStage(t *testing.T, moves *StorageMoves, migrationId Id, state SidecarMigrationState, stage StorageMoveStage) {
	t.Helper()
	migration, err := moves.sidecar.StorageMigrations().Get(migrationId)
	if err != nil || migration.State != state || migration.Stage != stage {
		t.Fatalf("want %s at %s, got %+v, %v", state, stage, migration, err)
	}
}

// While our servers take no move, no page offers one, on the device that holds the storage as on another, and a later
// device isn't asked for its part.
func TestAClosedMoveIsOfferedNowhere(t *testing.T) {
	moves, mover, served := newTestStorageMoves(t, t.Context())
	asks := testStorageMove(StorageMoveStageAsk)
	mover.set(func() { mover.look, mover.next = &StorageTeamLook{}, asks })
	served.set(func() { served.answer = &StorageServedMoves{Log: StorageServedLogDevices} })
	hosted := false
	for _, open := range []bool{false, true} {
		limits := &QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted, StorageMoveOpen: open}
		moves.sidecar.setStorageLimits(limits)
		if look, err := moves.Look(t.Context()); err != nil || (look != nil) != open {
			t.Fatalf("open %t: the look %+v, %v", open, look, err)
		}
		if moves.Asks(asks.MigrationId) != open {
			t.Fatalf("open %t: this device was asked for its part: %t", open, !open)
		}
		state := &SidecarStorageState{}
		if state.readHosted(limits, true); state.CanMoveToHosted != open {
			t.Fatalf("open %t: the storage's page offers it: %t", open, state.CanMoveToHosted)
		}
		// Pro without a compute plan keeps its storage on its devices (DESIGN-UI ST13)
		if state.readHosted(limits, false); state.CanMoveToHosted {
			t.Fatalf("open %t: the storage's page offers the move to a plan that keeps no storage with our servers", open)
		}
	}
	// closed since the limits were read
	mover.set(func() { mover.lookErr = errStorageMoveClosed })
	if look, err := moves.Look(t.Context()); err != nil || look != nil {
		t.Fatalf("the look %+v, %v", look, err)
	}
}

// The storage's page offers the move once api says that the plan has storage with our servers (DESIGN-UI ST13). On Pro
// alone a Team's move could begin, and nothing is offered.
func TestThePlansStorageIsOfferedOnceApiSaysSo(t *testing.T) {
	moves, _, _ := newTestStorageMoves(t, t.Context())
	limits := ""
	moves.sidecar.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, requestBody []byte) (*http.Response, error) {
		return syntheticResponse(request, http.StatusOK, limits, nil), nil
	}})
	for _, offered := range []bool{false, true, false} {
		limits = fmt.Sprintf("{\"tier\":\"pro\",\"limits\":{},\"storage_hosted\":false,\"storage_move_open\":true,\"storage_offered\":%t}", offered)
		if err := moves.sidecar.refreshStorageLimits(t.Context(), moves.sidecar.sidecarApi); err != nil {
			t.Fatal(err)
		}
		if state := moves.sidecar.StorageStatus(); state.CanMoveToHosted != offered {
			t.Errorf("api says %t, and the storage's page offers the move: %t", offered, state.CanMoveToHosted)
		}
	}
}

// A person who comes back from the payment is offered the move at once, though this device's last answer is from before it.
// While it stays closed the page asks our servers once a minute at most.
func TestAPaidMoveIsOfferedAsThePageOpens(t *testing.T) {
	moves, mover, served := newTestStorageMoves(t, t.Context())
	mover.set(func() { mover.look = &StorageTeamLook{} })
	served.set(func() { served.answer = &StorageServedMoves{Log: StorageServedLogDevices} })
	limits := "{\"tier\":\"free\",\"limits\":{},\"storage_hosted\":false}"
	askedCount := 0
	moves.sidecar.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, requestBody []byte) (*http.Response, error) {
		askedCount += 1
		return syntheticResponse(request, http.StatusOK, limits, nil), nil
	}})
	if err := moves.sidecar.refreshStorageLimits(t.Context(), moves.sidecar.sidecarApi); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if look, err := moves.Look(t.Context()); err != nil || look != nil {
			t.Fatalf("before the payment: %+v, %v", look, err)
		}
	}
	if askedCount != 2 {
		t.Fatalf("the open page asked our servers %d times", askedCount-1)
	}
	limits = "{\"tier\":\"pro\",\"limits\":{},\"storage_hosted\":false,\"storage_move_open\":true}"
	moves.stateLock.Lock()
	moves.closedAskedAt = moves.closedAskedAt.Add(-storageMoveElsewhereQuietInterval)
	moves.stateLock.Unlock()
	if look, err := moves.Look(t.Context()); err != nil || look == nil {
		t.Fatalf("after the payment: %+v, %v", look, err)
	}
}

// The yes gives exactly the devices that the page named full access: an offer with another device is another offer, and the
// yes to the first one starts nothing. The same devices keep the id while the person reads.
func TestAYesIsToTheDevicesThatWereShown(t *testing.T) {
	moves, mover, _ := newTestStorageMoves(t, nil)
	tablet := StorageTeamDevice{ClientId: NewId(), Name: "sam-tablet", PairedMillis: 1_800_000_000_000}
	look := func(letIn ...StorageTeamDevice) *StorageTeamLook {
		t.Helper()
		mover.set(func() { mover.look = &StorageTeamLook{LetIn: letIn} })
		found, err := moves.Look(t.Context())
		if err != nil || found == nil {
			t.Fatalf("%+v, %v", found, err)
		}
		return found
	}
	alone := look()
	if again := look(); again.MigrationId != alone.MigrationId || moves.LetsIn(alone.MigrationId) || !moves.Holds(alone.MigrationId) {
		t.Fatalf("the same offer: %s then %s", alone.MigrationId, again.MigrationId)
	}
	withTablet := look(tablet)
	if withTablet.MigrationId == alone.MigrationId || !moves.LetsIn(withTablet.MigrationId) || moves.LetsIn(alone.MigrationId) || moves.Holds(alone.MigrationId) {
		t.Fatal("an offer that lets one more device in is the one before it")
	}
	pairedAnew := tablet
	pairedAnew.PairedMillis += 1
	if anew := look(pairedAnew); anew.MigrationId == withTablet.MigrationId {
		t.Fatal("the same name, paired anew, is the same device")
	}
	withTablet = look(tablet)
	for _, migrationId := range []Id{alone.MigrationId, NewId()} {
		if _, err := moves.Start(t.Context(), migrationId, SidecarActConfirmed, nil); !errors.Is(err, ErrStorageMigrationUnknown) {
			t.Fatalf("a yes to another offer: %v", err)
		}
	}
	if _, err := moves.Start(t.Context(), withTablet.MigrationId, SidecarActUnconfirmed, nil); err == nil || len(mover.actsTaken()) != 0 {
		t.Fatalf("without the person's confirmation: %v, acts %v", err, mover.actsTaken())
	}
	migration, err := moves.Start(t.Context(), withTablet.MigrationId, SidecarActConfirmed, mover.check)
	if err != nil || migration.MigrationId != withTablet.MigrationId || len(mover.agreed) != 1 || !slices.Equal(mover.agreed[0].LetIn, []StorageTeamDevice{tablet}) || mover.checked != 1 {
		t.Fatalf("%+v, %v, agreed %v, checked %d", migration, err, mover.agreed, mover.checked)
	}
	// a second yes is one to the same move
	if again, err := moves.Start(t.Context(), withTablet.MigrationId, SidecarActConfirmed, nil); err != nil || again.MigrationId != migration.MigrationId || len(mover.agreed) != 1 {
		t.Fatalf("%+v, %v", again, err)
	}
}

// What a plan or a join recorded by itself, and nobody said yes to, isn't the move that the page offers: the yes begins
// that one, and never answers with a record that nobody goes on with.
func TestAYesBeginsTheMoveBesideWhatWasOnlyProposed(t *testing.T) {
	moves, mover, _ := newTestStorageMoves(t, nil)
	thisId := NewId()
	here := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	for _, proposed := range []*SidecarMigration{
		{Reason: SidecarMigrationDowngrade, Whole: true, Source: hosted, Destinations: []StorageStoreRef{here}},
		{Reason: SidecarMigrationUpgrade, Source: StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId}, Destinations: []StorageStoreRef{hosted}},
	} {
		proposed.MigrationId, proposed.State = NewId(), SidecarMigrationPending
		if err := mover.engine.save(proposed); err != nil {
			t.Fatal(err)
		}
	}
	mover.set(func() { mover.look = &StorageTeamLook{} })
	look, err := moves.Look(t.Context())
	if err != nil || look == nil {
		t.Fatalf("%+v, %v", look, err)
	}
	if _, err := moves.Resume(look.MigrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationUnknown) {
		t.Fatalf("an offer goes on as a move: %v", err)
	}
	migration, err := moves.Start(t.Context(), look.MigrationId, SidecarActConfirmed, nil)
	if err != nil || migration.MigrationId != look.MigrationId || migration.State != SidecarMigrationRunning || len(mover.agreed) != 1 {
		t.Fatalf("%+v, %v, agreed %v", migration, err, mover.agreed)
	}
}

// The yes to the way home takes up the record that this device made by itself as the plan ended, whatever the grace was
// called then, and no other.
func TestTheWayHomeTakesUpWhatThisDeviceOnlyWroteDown(t *testing.T) {
	_, mover, _ := newTestStorageMoves(t, nil)
	thisId := NewId()
	genesis := sha256.Sum256([]byte("genesis"))
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis[:]}
	row := func(reason SidecarMigrationReason, state SidecarMigrationState, home *SidecarMigrationHome) *SidecarMigration {
		return &SidecarMigration{
			MigrationId: NewId(), Reason: reason, State: state, Whole: true, Home: home, Source: hosted,
			Destinations: []StorageStoreRef{{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: genesis[:]}},
		}
	}
	for _, other := range []*SidecarMigration{
		row(SidecarMigrationStoreMoved, SidecarMigrationPending, nil), row(SidecarMigrationDowngrade, SidecarMigrationRunning, nil),
		row(SidecarMigrationDowngrade, SidecarMigrationPending, &SidecarMigrationHome{Direction: StorageHomeFromServers}),
	} {
		if err := mover.engine.save(other); err != nil {
			t.Fatal(err)
		}
	}
	if found, err := storageHomeProposed(mover.engine, hosted); err != nil || found != nil {
		t.Fatalf("%+v, %v", found, err)
	}
	proposed := row(SidecarMigrationLapse, SidecarMigrationPending, nil)
	if err := mover.engine.save(proposed); err != nil {
		t.Fatal(err)
	}
	if found, err := storageHomeProposed(mover.engine, hosted); err != nil || found == nil || found.MigrationId != proposed.MigrationId {
		t.Fatalf("%+v, %v", found, err)
	}
	if found, err := storageHomeProposed(mover.engine, StorageStoreRef{Mode: StorageModeHosted}); err != nil || found != nil {
		t.Fatalf("another network's: %+v, %v", found, err)
	}
}

// Whether the files wait for the payment is our servers' to say: before their answer the page goes on saying that the
// settings move, and for a plan that is paid already it never says "unpaid". Once said, an answer that stays away
// doesn't take it back.
func TestAMoveIsUnpaidOnlyOnceOurServersSaidSo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, served := newTestStorageMoves(t, ctx)
		mover.set(func() {
			mover.look = &StorageTeamLook{}
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				migration, err := mover.engine.Get(migrationId)
				if err != nil {
					return err
				}
				if migration.Stage == StorageMoveStageLog {
					return mover.step(migrationId, StorageMoveStagePay)
				}
				migration.State, migration.Stage = SidecarMigrationDone, ""
				return mover.engine.save(migration)
			}
		})
		look, err := moves.Look(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		served.set(func() { served.err = ErrStorageMoveAway })
		if _, err := moves.Start(t.Context(), look.MigrationId, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		requireStorageMoveStage(t, moves, look.MigrationId, SidecarMigrationRunning, StorageMoveStagePay)
		if view := moves.View(look.MigrationId); view.Unpaid || view.LogStep(StorageMoveStagePay) != StorageMoveAccount || view.WaitsFor != StorageMoveWaitServer {
			t.Fatalf("before our servers answered: %+v", view)
		}
		served.set(func() {
			served.answer, served.err = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesUnpaid}, nil
		})
		time.Sleep(storageMoveRetryInterval + time.Second)
		synctest.Wait()
		unpaid := func() {
			t.Helper()
			if view := moves.View(look.MigrationId); view.LogStep(StorageMoveStagePay) != StorageMoveUnpaid || view.WaitsFor != StorageMoveWaitNone {
				t.Fatalf("not paid: %+v", view)
			}
		}
		unpaid()
		served.set(func() { served.err = ErrStorageMoveAway })
		time.Sleep(storageMoveSlowInterval + time.Second)
		synctest.Wait()
		unpaid()
		// paid: a page that opens has it asked at once
		served.set(func() {
			served.answer, served.err = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo}, nil
		})
		moves.goOn()
		synctest.Wait()
		requireStorageMoveStage(t, moves, look.MigrationId, SidecarMigrationDone, "")
		served.set(func() {
			if !slices.Equal(served.reports, []string{StorageMoveAccount, StorageMoveUnpaid, "done"}) {
				t.Errorf("our servers heard %v", served.reports)
			}
		})
	})
}

// The hosted store hears of a payment some seconds after our servers do and refuses the files until then. The move of a
// person who has paid never tells them that they haven't, and goes on within seconds of the store's news (HOME-7). A store
// that keeps to its refusal is believed after a minute, and once it is over a later payment has its own minute.
func TestAPaidMoveGoesOnOnceTheHostedStoreHeardOfIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, served := newTestStorageMoves(t, ctx)
		heard, tries := time.Time{}, 0
		migration := testStorageMove(StorageMoveStagePay)
		if err := mover.engine.save(migration); err != nil {
			t.Fatal(err)
		}
		mover.set(func() {
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				tries += 1
				if err := mover.step(migrationId, StorageMoveStageFiles); err != nil {
					return err
				}
				if heard.IsZero() || time.Now().Before(heard) {
					return storageUpgradeMissing(&EvsError{Status: http.StatusPaymentRequired, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT})
				}
				migration, err := mover.engine.Get(migrationId)
				if err != nil {
					return err
				}
				migration.State, migration.Stage = SidecarMigrationDone, ""
				return mover.engine.save(migration)
			}
		})
		waits := func(when string, want StorageMoveWait) {
			t.Helper()
			synctest.Wait()
			if view := moves.View(migration.MigrationId); view.WaitsFor != want {
				t.Fatalf("%s the move waits for %q, not %q, after %d tries", when, view.WaitsFor, want, tries)
			}
		}
		// the store refuses for longer than its news takes
		moves.goOn()
		waits("right after the payment", StorageMoveWaitNone)
		time.Sleep(storageMovePaidTimeout + storageMovePaidInterval)
		waits("a minute after the payment", StorageMoveWaitPayment)
		// our servers say so too, and then the person pays again
		served.set(func() {
			served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesUnpaid}
		})
		time.Sleep(storageMoveSlowInterval + time.Second)
		waits("while our servers say that it isn't paid", StorageMoveWaitPayment)
		served.set(func() { served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo} })
		heard = time.Now().Add(10 * time.Second)
		moves.goOn()
		waits("right after the next payment", StorageMoveWaitNone)
		time.Sleep(10*time.Second + storageMovePaidInterval)
		synctest.Wait()
		requireStorageMoveStage(t, moves, migration.MigrationId, SidecarMigrationDone, "")
	})
}

// The person's second device brings nothing in before their own yes on it: no step runs and our servers hear nothing of it.
// The yes is a confirmed one with their presence key where they have one, and a second yes does nothing more. One to other
// names than the record has is none: it signs nothing, and the move still asks.
func TestTheSecondDeviceWaitsForItsOwnYes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, served := newTestStorageMoves(t, ctx)
		ran := 0
		part := testStorageMove(StorageMoveStageAsk)
		names := StorageSecondNames{ReaderNames: []string{"backup agent"}, DepositingNames: []string{"scanner"}}
		part.ReaderNames, part.DepositingNames = names.ReaderNames, names.DepositingNames
		mover.set(func() {
			mover.next = part.clone()
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				mover.set(func() { ran += 1 })
				return nil
			}
		})
		version := moves.sidecar.StorageStatus().MoveVersion
		moves.goOn()
		time.Sleep(2 * storageMoveSlowInterval)
		synctest.Wait()
		requireStorageMoveStage(t, moves, part.MigrationId, SidecarMigrationRunning, StorageMoveStageAsk)
		served.set(func() {
			if ran != 0 || len(served.reports) != 0 {
				t.Errorf("before the yes: %d steps, told %v", ran, served.reports)
			}
		})
		if !moves.Asks(part.MigrationId) || moves.View(part.MigrationId).Active || moves.Open() || moves.sidecar.StorageStatus().MoveVersion == version {
			t.Error("the page isn't told that it asks")
		}
		if _, err := moves.ApproveSecond(t.Context(), part.MigrationId, names, SidecarActUnconfirmed, mover.check); err == nil || len(mover.actsTaken()) != 0 {
			t.Fatalf("without the person's confirmation: %v", err)
		}
		if _, err := moves.ApproveSecond(t.Context(), NewId(), names, SidecarActConfirmed, mover.check); !errors.Is(err, ErrStorageMigrationUnknown) {
			t.Fatalf("of another move: %v", err)
		}
		// the person read a page without a name that it has by now
		for _, read := range []StorageSecondNames{{}, {ReaderNames: names.ReaderNames}, {DepositingNames: names.DepositingNames}} {
			migration, err := moves.ApproveSecond(t.Context(), part.MigrationId, read, SidecarActConfirmed, mover.check)
			if err != nil || migration.Stage != StorageMoveStageAsk || !names.in(migration) || len(mover.actsTaken()) != 0 || mover.checked != 0 || moves.AsksWith(part.MigrationId, read) {
				t.Fatalf("a yes to %+v: %+v, %v", read, migration, err)
			}
		}
		if !moves.AsksWith(part.MigrationId, names) {
			t.Error("it doesn't ask with its own names")
		}
		for range 2 {
			migration, err := moves.ApproveSecond(t.Context(), part.MigrationId, names, SidecarActConfirmed, mover.check)
			if err != nil || migration.Stage != StorageMoveStageWait {
				t.Fatalf("%+v, %v", migration, err)
			}
		}
		synctest.Wait()
		if acts := mover.actsTaken(); !slices.Equal(acts, []string{"approve_second"}) || mover.checked != 1 || moves.Asks(part.MigrationId) {
			t.Errorf("acts %v, checked %d times", acts, mover.checked)
		}
		mover.set(func() {
			if ran == 0 || !moves.View(part.MigrationId).Active {
				t.Error("the move doesn't go on after the yes")
			}
		})
	})
}

// Another device's move is shown by the name that the network gives the device, as every other page does. Our servers can't
// read that one, and the account has none of its own for a computer that an auth key let in. A device that has not read the
// network's settings yet, as an app that has just been opened, says the name they last gave the store's holder.
func TestAnotherDevicesMoveHasTheNetworksNameForIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, _, served := newTestStorageMoves(t, ctx)
		nasId, phoneId, oldId := NewId(), NewId(), NewId()
		authority := &storageHolderNameTestAuthority{names: map[Id]string{nasId: "nas", phoneId: "Sam's phone"}}
		moves.sidecar.authorities.authority = authority
		now := time.Now().UnixMilli()
		move := func(sidecarId Id, name string) *StorageServedMove {
			return &StorageServedMove{
				StorageMoveReport: StorageMoveReport{MigrationId: NewId(), State: "moving"}, SidecarId: sidecarId, ClientId: NewId(),
				DeviceName: name, HeardAtMs: now,
			}
		}
		served.set(func() {
			served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo,
				Moves: []*StorageServedMove{move(nasId, ""), move(phoneId, "Pixel"), move(oldId, "old-laptop")}}
		})
		moves.Elsewhere()
		synctest.Wait()
		shows := func(when string, want ...string) {
			t.Helper()
			names := []string{}
			for _, device := range moves.Devices(t.Context(), nil) {
				names = append(names, device.Name)
			}
			if shown := moves.ElsewhereShown(); shown == nil || shown.DeviceName != want[0] || !slices.Equal(names, want) {
				t.Errorf("%s the move is shown as %+v, and the devices as %q, not %q", when, shown, names, want)
			}
		}
		shows("with the settings read", "nas", "Sam's phone", "old-laptop")
		moves.sidecar.storageHolderName(nasId)
		authority.names = nil
		shows("before they are read", "nas", "Pixel", "old-laptop")
		if served.answer.Moves[0].DeviceName != "" {
			t.Error("our servers' answer was changed")
		}

		// the page before a move names the device that has the storage the same way
		moves.mover = nil
		moves.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity, StorageMoveOpen: true})
		moves.sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &nasId, "", true })
		served.set(func() { served.answer = &StorageServedMoves{Log: StorageServedLogDevices, LogDeviceName: ""} })
		if look, err := moves.Look(t.Context()); err != nil || look == nil || look.Blocked != StorageMoveBlockedDevice || look.BlockedName != "nas" {
			t.Errorf("the storage is named to be at %+v, %v", look, err)
		}
	})
}

// Another device's move is shown as our servers said it last, at once and also while they don't answer. An older answer is
// asked for again beside it, and the pages are told of another one. This device's own move is none of them.
func TestAnotherDevicesMoveIsShownWithoutWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, served := newTestStorageMoves(t, ctx)
		now := time.Now().UnixMilli()
		phone := &StorageServedMove{StorageMoveReport: StorageMoveReport{MigrationId: NewId(), State: "moving", RepoCount: 2, ByteCount: 100}, ClientId: NewId(), DeviceName: "sam-phone", Phone: true, HeardAtMs: now}
		nas := &StorageServedMove{StorageMoveReport: StorageMoveReport{MigrationId: NewId(), State: "moving"}, ClientId: NewId(), DeviceName: "nas", HeardAtMs: now, Lost: true}
		hold := make(chan struct{})
		served.set(func() {
			served.hold = hold
			served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo, Moves: []*StorageServedMove{phone, nas}}
		})
		if shown := moves.ElsewhereShown(); shown != nil {
			t.Fatalf("before an answer: %+v", shown)
		}
		moves.Elsewhere()
		synctest.Wait()
		if asked := served.askedCount(); asked != 1 {
			t.Fatalf("asked %d times at once", asked)
		}
		version := moves.sidecar.StorageStatus().MoveVersion
		close(hold)
		synctest.Wait()
		if moves.sidecar.StorageStatus().MoveVersion == version {
			t.Error("no page was told of the answer")
		}
		if shown := moves.ElsewhereShown(); shown == nil || shown.ClientId != nas.ClientId {
			t.Fatalf("the part that needs the person isn't the one shown: %+v", shown)
		}
		other := StorageTeamDevice{ClientId: NewId(), Name: "old-laptop"}
		mover.set(func() { mover.others = []StorageTeamDevice{{ClientId: phone.ClientId, Name: phone.DeviceName}, other} })
		rows := moves.Devices(t.Context(), nil)
		if len(rows) != 3 || rows[0].State != StorageMoveDeviceMoving || rows[2].ClientId != other.ClientId || rows[2].State != StorageMoveDeviceWaiting || rows[2].WaitsFor != StorageMoveWaitDevice {
			t.Fatalf("the devices: %+v", rows)
		}
		// a fresh answer is taken for a while, an older one is asked for again, and stays when none comes
		if asked := served.askedCount(); asked != 1 {
			t.Fatalf("asked %d times for a fresh answer", asked)
		}
		served.set(func() { served.err = ErrStorageMoveAway })
		time.Sleep(storageMoveElsewhereInterval + time.Second)
		moves.Elsewhere()
		synctest.Wait()
		if known := moves.Elsewhere().Moves; served.askedCount() != 2 || len(known) != 2 {
			t.Fatalf("asked %d times, %d moves", served.askedCount(), len(known))
		}

		own := testStorageMove(StorageMoveStageFiles)
		own.MigrationId, own.State = phone.MigrationId, SidecarMigrationPaused
		if err := mover.engine.save(own); err != nil {
			t.Fatal(err)
		}
		served.set(func() { served.err = nil })
		time.Sleep(storageMoveElsewhereInterval + time.Second)
		moves.Elsewhere()
		synctest.Wait()
		if known := moves.Elsewhere().Moves; len(known) != 1 || known[0].ClientId != nas.ClientId || moves.ElsewhereShown() != nil {
			t.Fatalf("this device's own move is another's: %+v", known)
		}
	})
}

// A person who looked for moves just before one began on another device sees it as soon as this device hears that the log
// went to our servers: the answer that named none isn't kept for its minute, and an open page is told.
func TestAnotherDevicesMoveIsShownOnceTheLogWent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, _, served := newTestStorageMoves(t, ctx)
		moves.Elsewhere()
		synctest.Wait()
		nas := &StorageServedMove{StorageMoveReport: StorageMoveReport{MigrationId: NewId(), State: "moving"}, ClientId: NewId(), DeviceName: "nas", HeardAtMs: time.Now().UnixMilli()}
		served.set(func() {
			served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo, Moves: []*StorageServedMove{nas}}
		})
		time.Sleep(time.Second)
		moves.Elsewhere()
		synctest.Wait()
		if asked := served.askedCount(); asked != 1 {
			t.Fatalf("CONTROL FAILED: with nothing heard our servers were asked %d times", asked)
		}
		version := moves.sidecar.StorageStatus().MoveVersion
		moves.sidecar.hostedRepos().setLog(true)
		if moves.sidecar.StorageStatus().MoveVersion == version {
			t.Error("no page was told that the log went")
		}
		moves.Elsewhere()
		synctest.Wait()
		if known := moves.Elsewhere().Moves; served.askedCount() != 2 || len(known) != 1 || known[0].ClientId != nas.ClientId {
			t.Fatalf("once the log went our servers were asked %d times, and the list has %d moves", served.askedCount(), len(known))
		}
	})
}

// Answers for the hosted store that none of the repos it is asked for is there.
type testHostedEvsTransport struct{}

func (self testHostedEvsTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
}

// The device that moves the storage goes off right after our servers took the log and before anything else is there. They
// take questions of this device from then on, which they refused before, and with their first answer it asks for the move:
// the holder's silence would tell it only half a minute later.
func TestAnotherDevicesMoveIsShownOnceOurServersAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, _, served := newTestStorageMoves(t, ctx)
		repos, configId, refused := moves.sidecar.hostedRepos(), NewId(), true
		repos.args.View = func() *storageHostedView {
			return &storageHostedView{configRepoId: configId, repoIds: []Id{configId}, sources: []Id{NewId()}}
		}
		repos.args.Evs = func() (StorageEndpoint, error) {
			return StorageEndpoint{Url: "http://evs.test", Transport: testHostedEvsTransport{}, Token: func(ctx context.Context, resource string, scopes []string) (string, error) {
				if refused {
					return "", errors.New("a Community network's evs is its local store's")
				}
				return "token", nil
			}}, nil
		}
		ask := func() {
			repos.wakeForTest()
			synctest.Wait()
		}
		moves.Elsewhere()
		synctest.Wait()
		ask()
		nas := &StorageServedMove{StorageMoveReport: StorageMoveReport{MigrationId: NewId(), State: "moving"}, ClientId: NewId(), DeviceName: "nas", HeardAtMs: time.Now().UnixMilli()}
		served.set(func() {
			served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo, Moves: []*StorageServedMove{nas}}
		})
		version := moves.sidecar.StorageStatus().MoveVersion
		moves.Elsewhere()
		synctest.Wait()
		if asked := served.askedCount(); asked != 1 || moves.sidecar.StorageStatus().MoveVersion != version {
			t.Fatalf("CONTROL FAILED: with every question refused our servers were asked for moves %d times", asked)
		}

		refused = false
		time.Sleep(storageHostedReposRetryInterval)
		ask()
		if repos.hasLog() {
			t.Fatal("CONTROL FAILED: the settings are there")
		}
		if moves.sidecar.StorageStatus().MoveVersion == version {
			t.Error("no page was told that our servers answer")
		}
		moves.Elsewhere()
		synctest.Wait()
		if known := moves.Elsewhere().Moves; served.askedCount() != 2 || len(known) != 1 || known[0].ClientId != nas.ClientId {
			t.Fatalf("once our servers answered they were asked for moves %d times, and the list has %d", served.askedCount(), len(known))
		}

		// further answers say nothing new
		time.Sleep(storageHostedReposAskInterval)
		version = moves.sidecar.StorageStatus().MoveVersion
		repos.wakeFor(true)
		synctest.Wait()
		if moves.sidecar.StorageStatus().MoveVersion != version {
			t.Error("each further answer tells the pages once more")
		}
	})
}

// Our servers give no answer about other devices' moves, as they do for a moment while they take a log: the next look at the
// page asks again within seconds and not after the minute that an answer is kept.
func TestAnotherDevicesMoveIsAskedForAgainWithoutAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, _, served := newTestStorageMoves(t, ctx)
		served.set(func() { served.err = ErrStorageMoveAway })
		moves.Elsewhere()
		synctest.Wait()
		moves.Elsewhere()
		synctest.Wait()
		if asked := served.askedCount(); asked != 1 {
			t.Fatalf("CONTROL FAILED: two looks at one moment asked our servers %d times", asked)
		}
		served.set(func() { served.err = nil })
		time.Sleep(storageMoveElsewhereInterval)
		moves.Elsewhere()
		synctest.Wait()
		if asked := served.askedCount(); asked != 2 {
			t.Errorf("%s after no answer our servers were asked %d times in all, not twice", storageMoveElsewhereInterval, asked)
		}
	})
}

// The log goes to our servers while they are being asked about other devices' moves. Their answer is from before that and
// names none, so an open page is told once more as it comes: it looks again and shows the move. With nothing heard meanwhile an
// answer that says the same tells nobody.
func TestAnotherDevicesMoveIsShownWhereTheLogWentDuringAQuestion(t *testing.T) {
	for _, heard := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			moves, _, served := newTestStorageMoves(t, ctx)
			moves.Elsewhere()
			synctest.Wait()
			hold := make(chan struct{})
			served.set(func() { served.hold = hold })
			time.Sleep(storageMoveElsewhereQuietInterval)
			moves.Elsewhere()
			synctest.Wait()
			if asked := served.askedCount(); asked != 2 {
				t.Fatalf("CONTROL FAILED: our servers were asked %d times", asked)
			}
			if heard {
				moves.sidecar.hostedRepos().setLog(true)
				// the page looks as it is told, and the question under way is the only one
				moves.Elsewhere()
				time.Sleep(storageMoveElsewhereInterval)
			}
			synctest.Wait()
			version := moves.sidecar.StorageStatus().MoveVersion
			close(hold)
			synctest.Wait()
			if told := moves.sidecar.StorageStatus().MoveVersion != version; told != heard {
				t.Errorf("the log went %t while our servers were asked, and as they answer the open page is told to look again: %t", heard, told)
			}
			if !heard {
				return
			}
			nas := &StorageServedMove{StorageMoveReport: StorageMoveReport{MigrationId: NewId(), State: "moving"}, ClientId: NewId(), DeviceName: "nas", HeardAtMs: time.Now().UnixMilli()}
			served.set(func() {
				served.answer = &StorageServedMoves{Log: StorageServedLogHosted, Files: StorageServedFilesGo, Moves: []*StorageServedMove{nas}}
			})
			moves.Elsewhere()
			synctest.Wait()
			if known := moves.Elsewhere().Moves; served.askedCount() != 3 || len(known) != 1 {
				t.Errorf("as the page looks again our servers were asked %d times, and it shows %d moves", served.askedCount(), len(known))
			}
		})
	}
}

// Going on without a device is a confirmed act with the person's presence key, and our servers are asked again at once.
func TestGoingOnWithoutADeviceIsThePersonsAct(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, served := newTestStorageMoves(t, ctx)
		moves.Elsewhere()
		synctest.Wait()
		if err := moves.GoOnWithout(t.Context(), NewId(), SidecarActUnconfirmed, mover.check); err == nil || len(mover.actsTaken()) != 0 {
			t.Fatalf("without the person's confirmation: %v", err)
		}
		if err := moves.GoOnWithout(t.Context(), NewId(), SidecarActConfirmed, mover.check); err != nil || mover.checked != 1 {
			t.Fatalf("%v, checked %d times", err, mover.checked)
		}
		moves.Elsewhere()
		synctest.Wait()
		if asked := served.askedCount(); asked != 2 {
			t.Errorf("asked %d times", asked)
		}
	})
}

// A program without a mover, as ur.io's page, goes on without a device too. It starts no move.
func TestWithoutAMoverADeviceIsStillGoneOnWithout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, served := newTestStorageMoves(t, ctx)
		moves.mover = nil
		served.set(func() { served.answer = &StorageServedMoves{Log: StorageServedLogDevices, LogDeviceName: "NAS"} })
		look, err := moves.Look(t.Context())
		if err != nil || look == nil || look.Blocked != StorageMoveBlockedDevice || look.BlockedName != "NAS" {
			t.Fatalf("%+v, %v", look, err)
		}
		if _, err := moves.Start(t.Context(), look.MigrationId, SidecarActConfirmed, mover.check); err == nil {
			t.Error("a move started")
		}
		if err := moves.GoOnWithout(t.Context(), NewId(), SidecarActConfirmed, mover.check); err != nil || mover.checked != 1 {
			t.Errorf("%v, checked %d times", err, mover.checked)
		}
	})
}

// What a change-over closed on the second device opens again before anything else, also where the record went back to a stage
// that waits for the person.
func TestTheSecondDeviceOpensAgainBeforeItAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, _ := newTestStorageMoves(t, ctx)
		ran := 0
		part := testStorageMove(StorageMoveStageAsk)
		part.Second = &SidecarMigrationSecond{Closed: true}
		mover.set(func() {
			mover.next = part.clone()
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				mover.set(func() { ran += 1 })
				_, err := mover.engine.updateRecord(migrationId, func(migration *SidecarMigration) { migration.Second.Closed = false })
				return err
			}
		})
		moves.goOn()
		time.Sleep(2 * storageMoveSlowInterval)
		synctest.Wait()
		requireStorageMoveStage(t, moves, part.MigrationId, SidecarMigrationRunning, StorageMoveStageAsk)
		mover.set(func() {
			if ran != 1 {
				t.Errorf("%d steps ran before the yes", ran)
			}
		})
	})
	if (&SidecarMigrationSecond{Closed: true, Given: true}).closedHere() {
		t.Error("a store that was given over would open here again")
	}
}
