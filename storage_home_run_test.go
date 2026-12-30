//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The runner of the storage's moves that the person chooses (storage_home_run.go) over a mover that stands in: what a yes
// is one to, until when a move is taken back, and what it waits for before and after the change-over.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type testHomeMover struct {
	engine *StorageMigrationEngine

	stateLock sync.Mutex
	look      *StorageHomeLook
	lookErr   error
	// the places that were agreed to, and the moves taken back
	agreed    []Id
	cancelled []Id
	goOn      func(ctx context.Context, migrationId Id) error
}

func (self *testHomeMover) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

func (self *testHomeMover) Look(ctx context.Context, direction StorageHomeDirection) (look *StorageHomeLook, err error) {
	self.set(func() {
		if err = self.lookErr; self.look != nil {
			copied := *self.look
			copied.Direction, look = direction, &copied
		}
	})
	return
}

func (self *testHomeMover) Agree(ctx context.Context, look *StorageHomeLook, place *StorageHomePlace, origin SidecarActOrigin) (*SidecarMigration, error) {
	self.set(func() { self.agreed = append(self.agreed, place.ClientId) })
	migration := testStorageHome(look.Direction)
	migration.MigrationId = look.MigrationId
	return migration, self.engine.save(migration)
}

func (self *testHomeMover) GoOn(ctx context.Context, migrationId Id) (err error) {
	var goOn func(ctx context.Context, migrationId Id) error
	self.set(func() { goOn = self.goOn })
	if goOn == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return goOn(ctx, migrationId)
}

func (self *testHomeMover) Cancel(ctx context.Context, migrationId Id) error {
	self.set(func() { self.cancelled = append(self.cancelled, migrationId) })
	migration, err := self.engine.Get(migrationId)
	if err != nil {
		return err
	}
	migration.State = SidecarMigrationDone
	return self.engine.save(migration)
}

// Commits the move, as the change-over does.
func (self *testHomeMover) commit(migrationId Id) error {
	migration, err := self.engine.Get(migrationId)
	if err != nil {
		return err
	}
	migration.Home.Committed, migration.Home.Stage = true, StorageHomeStageArrive
	return self.engine.save(migration)
}

// A move in direction that fetches one repo.
func testStorageHome(direction StorageHomeDirection) *SidecarMigration {
	migration := testStorageMove("")
	migration.Reason, migration.Source, migration.Destination = SidecarMigrationDowngrade, migration.Destination.clone(), &StorageStoreRef{Mode: StorageModeNetwork}
	migration.Home = &SidecarMigrationHome{Direction: direction, Stage: StorageHomeStageFetch}
	return migration
}

func newTestStorageHomes(t *testing.T, ctx context.Context) (*StorageMoves, *testHomeMover, *testStorageMover) {
	t.Helper()
	moves, up, _ := newTestStorageMoves(t, ctx)
	mover := &testHomeMover{engine: up.engine}
	moves.homeMover = mover
	return moves, mover, up
}

// The yes is one to the offer that was shown and to a device that stood in it: another list of devices is another offer,
// a device that can't take the storage takes no yes, and neither does one the person didn't confirm. A second yes is one
// to the same move.
func TestAStorageHomeYesIsToThePlaceThatWasShown(t *testing.T) {
	moves, mover, _ := newTestStorageHomes(t, nil)
	desk, nas := &StorageHomePlace{ClientId: NewId(), Name: "desk"}, &StorageHomePlace{ClientId: NewId(), Name: "nas", Blocked: StorageHomeBlockedAway}
	look := func(places ...*StorageHomePlace) *StorageHomeLook {
		t.Helper()
		mover.set(func() { mover.look = &StorageHomeLook{Places: places} })
		found, err := moves.LookFor(t.Context(), StorageHomeToDevice)
		if err != nil || found == nil || !moves.HoldsHome(found.MigrationId) {
			t.Fatalf("%+v, %v", found, err)
		}
		return found
	}
	alone := look(desk)
	if again := look(desk); again.MigrationId != alone.MigrationId {
		t.Fatal("the same offer got another id")
	}
	both := look(desk, nas)
	if both.MigrationId == alone.MigrationId || moves.HoldsHome(alone.MigrationId) {
		t.Fatal("an offer of one more device is the one before it")
	}
	for name, yes := range map[string]struct {
		migrationId Id
		placeId     Id
		origin      SidecarActOrigin
	}{
		"to the offer before":       {migrationId: alone.MigrationId, placeId: desk.ClientId, origin: SidecarActConfirmed},
		"to a device that is away":  {migrationId: both.MigrationId, placeId: nas.ClientId, origin: SidecarActConfirmed},
		"to a device not shown":     {migrationId: both.MigrationId, placeId: NewId(), origin: SidecarActConfirmed},
		"to no device of the two":   {migrationId: both.MigrationId, origin: SidecarActConfirmed},
		"that nobody has confirmed": {migrationId: both.MigrationId, placeId: desk.ClientId, origin: SidecarActUnconfirmed},
	} {
		if _, err := moves.StartAt(t.Context(), yes.migrationId, StorageHomeYes{PlaceId: yes.placeId}, yes.origin, nil); err == nil || len(mover.agreed) != 0 {
			t.Fatalf("a yes %s: %v, agreed %v", name, err, mover.agreed)
		}
	}
	migration, err := moves.StartAt(t.Context(), both.MigrationId, StorageHomeYes{PlaceId: desk.ClientId}, SidecarActConfirmed, nil)
	if err != nil || migration.MigrationId != both.MigrationId || !slices.Equal(mover.agreed, []Id{desk.ClientId}) {
		t.Fatalf("%+v, %v, agreed %v", migration, err, mover.agreed)
	}
	// while it runs, a yes to a later offer goes on with it
	later := look(desk)
	if again, err := moves.StartAt(t.Context(), later.MigrationId, StorageHomeYes{PlaceId: desk.ClientId}, SidecarActConfirmed, nil); err != nil || again.MigrationId != migration.MigrationId || len(mover.agreed) != 1 {
		t.Fatalf("%+v, %v, agreed %v", again, err, mover.agreed)
	}
}

// An enclave that its cloud brings to no newer image has a last day, and the yes names it as it was shown: none, or the day
// before a newer rule, starts nothing, and an offer with another day is another offer.
func TestAStorageHomeYesNamesTheEnclavesLastDay(t *testing.T) {
	moves, mover, _ := newTestStorageHomes(t, nil)
	enclaveId, day := NewId(), time.Now().Add(80*24*time.Hour).UnixMilli()
	look := func(endsMs int64) *StorageHomeLook {
		t.Helper()
		mover.set(func() {
			mover.look = &StorageHomeLook{Places: []*StorageHomePlace{{ClientId: enclaveId, Name: "cloud", Enclave: true, EndsMs: endsMs}}}
		})
		found, err := moves.LookFor(t.Context(), StorageHomeToDevice)
		if err != nil || found == nil {
			t.Fatalf("%+v, %v", found, err)
		}
		return found
	}
	before := look(day + 1)
	shown := look(day)
	if shown.MigrationId == before.MigrationId {
		t.Fatal("an offer with another last day is the one before it")
	}
	for name, endsMs := range map[string]int64{"without the day": 0, "to another day": day + 1} {
		_, err := moves.StartAt(t.Context(), shown.MigrationId, StorageHomeYes{PlaceId: enclaveId, EndsMs: endsMs}, SidecarActConfirmed, nil)
		if !errors.Is(err, ErrStorageEnclaveEnds) || len(mover.agreed) != 0 {
			t.Fatalf("a yes %s: %v, agreed %v", name, err, mover.agreed)
		}
		if refusal := StorageActRefusal(err); refusal == nil || refusal.Code != StorageRefusalEnclaveEnds {
			t.Fatalf("a yes %s reads as %+v", name, refusal)
		}
	}
	if _, err := moves.StartAt(t.Context(), shown.MigrationId, StorageHomeYes{PlaceId: enclaveId, EndsMs: day}, SidecarActConfirmed, nil); err != nil || len(mover.agreed) != 1 {
		t.Fatalf("a yes to the day: %v, agreed %v", err, mover.agreed)
	}
}

// What couldn't be asked is an offer that says why, never an error and never an empty one.
func TestAStorageHomeOfferSaysWhatCouldNotBeAsked(t *testing.T) {
	moves, mover, _ := newTestStorageHomes(t, nil)
	mover.lookErr = fmt.Errorf("%w: test", ErrStorageMoveAway)
	look, err := moves.LookFor(t.Context(), StorageHomeFromServers)
	if err != nil || look == nil || look.Blocked != StorageMoveBlockedServer && look.Blocked != StorageMoveBlockedConnection {
		t.Fatalf("%+v, %v", look, err)
	}
	moves.homeMover = nil
	if look, err = moves.LookFor(t.Context(), StorageHomeFromServers); err != nil || look.Blocked != StorageMoveBlockedRefused {
		t.Fatalf("with no mover: %+v, %v", look, err)
	}
}

// A storage that went to our servers from here is done for its person, while the store here is cleaned up for days: neither
// what is left of it nor the storage itself is offered to move, and the person hears that something is still to be finished.
func TestAStorageThatIsOnlyCleanedUpIsNotOfferedToMoveOn(t *testing.T) {
	moves, mover, up := newTestStorageHomes(t, nil)
	mover.set(func() { mover.look = &StorageHomeLook{Places: []*StorageHomePlace{{ClientId: NewId(), Name: "desk"}}} })
	for _, c := range []struct {
		state   SidecarMigrationState
		blocked string
	}{
		{state: SidecarMigrationRunning, blocked: StorageMoveBlockedBusy},
		{state: SidecarMigrationDone},
	} {
		migration := testStorageMove(StorageMoveStageCleaning)
		migration.State = c.state
		if err := up.engine.save(migration); err != nil {
			t.Fatal(err)
		}
		for _, direction := range []StorageHomeDirection{StorageHomeFromServers, StorageHomeToDevice, StorageHomeToEnclave} {
			look, err := moves.LookFor(t.Context(), direction)
			if err != nil || look == nil || look.Blocked != c.blocked || (len(look.Places) == 0) != (c.blocked != "") {
				t.Errorf("a clean-up that is %s, the way %s: %+v, %v", c.state, direction, look, err)
			}
		}
		up.engine.forget(migration.MigrationId)
	}
}

// A move is taken back until the change-over: the run ends first, and where it committed as it ended the move goes on.
func TestAStorageHomeIsTakenBackUntilTheChangeOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		moves, mover, _ := newTestStorageHomes(t, ctx)
		start := func() Id {
			t.Helper()
			mover.set(func() {
				mover.look = &StorageHomeLook{Places: []*StorageHomePlace{{ClientId: NewId(), Name: "here", This: true}}}
			})
			look, err := moves.LookFor(t.Context(), StorageHomeFromServers)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := moves.StartAt(t.Context(), look.MigrationId, StorageHomeYes{}, SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			return look.MigrationId
		}
		first := start()
		if err := moves.Cancel(t.Context(), first, SidecarActUnconfirmed); err == nil || len(mover.cancelled) != 0 {
			t.Fatalf("not confirmed: %v, taken back %v", err, mover.cancelled)
		}
		if err := moves.Cancel(t.Context(), first, SidecarActConfirmed); err != nil || !slices.Equal(mover.cancelled, []Id{first}) {
			t.Fatalf("while it fetches: %v, taken back %v", err, mover.cancelled)
		}
		mover.set(func() {
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				<-ctx.Done()
				return errors.Join(mover.commit(migrationId), ctx.Err())
			}
		})
		second := start()
		if err := moves.Cancel(t.Context(), second, SidecarActConfirmed); !errors.Is(err, ErrStorageHomeCommitted) || len(mover.cancelled) != 1 {
			t.Fatalf("committed as it ended: %v, taken back %v", err, mover.cancelled)
		}
		synctest.Wait()
		if !moves.Open() || !moves.View(second).Active {
			t.Fatalf("a move that was committed doesn't go on: %+v", moves.View(second))
		}
	})
}

// A move up is taken back in one place alone: its log, which had gone home, waits for a plan and nothing has changed.
func TestAMoveUpIsTakenBackWhileItWaitsForAPlan(t *testing.T) {
	moves, _, up := newTestStorageHomes(t, nil)
	migration := testStorageMove(StorageMoveStageLog)
	migration.Upgrade = &SidecarMigrationToHosted{}
	if err := up.engine.save(migration); err != nil {
		t.Fatal(err)
	}
	if err := moves.Cancel(t.Context(), migration.MigrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) || len(up.actsTaken()) != 0 {
		t.Fatalf("under way: %v, acts %v", err, up.actsTaken())
	}
	migration.Upgrade.WaitsForPlan = true
	if err := up.engine.save(migration); err != nil {
		t.Fatal(err)
	}
	if err := moves.Cancel(t.Context(), migration.MigrationId, SidecarActConfirmed); err != nil || len(up.actsTaken()) != 1 {
		t.Fatalf("waiting for a plan: %v, acts %v", err, up.actsTaken())
	}
}

// On a connection that costs a move waits while it fetches, and never once its source has stopped. A store that doesn't
// answer is our servers or the other device, by the way it goes, and the move tries again by itself.
func TestAStorageHomeWaitsForWhatIsMissing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, c := range []struct {
			direction StorageHomeDirection
			committed bool
			metered   bool
			err       error
			wait      StorageMoveWait
		}{
			{direction: StorageHomeFromServers, metered: true, wait: StorageMoveWaitUnmetered},
			{direction: StorageHomeFromServers, committed: true, metered: true, err: ErrStorageStoreUnreachable, wait: StorageMoveWaitServer},
			{direction: StorageHomeFromServers, err: ErrStorageStoreUnreachable, wait: StorageMoveWaitServer},
			{direction: StorageHomeToDevice, err: ErrStorageStoreUnreachable, wait: StorageMoveWaitDevice},
			{direction: StorageHomeToDevice, err: errStorageHomeAgain, wait: StorageMoveWaitServer},
			// the store here still deletes a copy that it gave away earlier
			{direction: StorageHomeToDevice, err: errors.Join(errStorageHomeAgain, errStorageWholeStillFreeing), wait: StorageMoveWaitNone},
			// the store of the other device as its client answers for it: known to be away, silent until the call's time was
			// up, and there but refusing
			{direction: StorageHomeToDevice, err: errors.Join(errStorageHomeAgain, &EvsHolderOfflineError{Err: ErrStorageHolderOffline}), wait: StorageMoveWaitDevice},
			{direction: StorageHomeToDevice, committed: true, err: errors.Join(errStorageHomeAgain, &EvsHolderOfflineError{Err: context.DeadlineExceeded}), wait: StorageMoveWaitDevice},
			{direction: StorageHomeToDevice, err: errors.Join(errStorageHomeAgain, &EvsHolderOfflineError{Err: ErrSocketBusy}), wait: StorageMoveWaitServer},
		} {
			ctx, cancel := context.WithCancel(t.Context())
			moves, mover, _ := newTestStorageHomes(t, ctx)
			tries := 0
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				mover.set(func() { tries += 1 })
				return c.err
			}
			moves.metered = func() bool { return c.metered }
			migration := testStorageHome(c.direction)
			migration.Home.Committed = c.committed
			if err := mover.engine.save(migration); err != nil {
				t.Fatal(err)
			}
			moves.goOn()
			synctest.Wait()
			if view := moves.View(migration.MigrationId); view.WaitsFor != c.wait || (tries == 0) != (c.err == nil) {
				t.Errorf("%+v: %+v after %d tries", c, view, tries)
			}
			before := tries
			time.Sleep(storageMoveSlowInterval + time.Second)
			synctest.Wait()
			if c.err != nil && tries <= before {
				t.Errorf("%+v: not tried again", c)
			}
			cancel()
			synctest.Wait()
		}
	})
}

// A device that restarts, or a connection that was lost for a moment, holds a move up for about as long as it was away. One
// that stays away is asked every half minute, and as it answers the next look is made at once, and soon again where it isn't
// ready yet.
func TestAMoveGoesOnSoonAfterWhatItWaitedForIsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		away := errors.Join(errStorageHomeAgain, &EvsHolderOfflineError{Err: ErrStorageHolderOffline})
		connection := &url.Error{Op: "Get", URL: "https://api.example", Err: errors.New("no route")}
		for _, c := range []struct {
			name      string
			direction StorageHomeDirection
			err       error
			wait      StorageMoveWait
			// how long it is away, whether its answer is heard then, and for how long it takes nothing after that
			away  time.Duration
			heard bool
			busy  time.Duration
			most  time.Duration
		}{
			{name: "a device for a moment", direction: StorageHomeToDevice, err: away, wait: StorageMoveWaitDevice, away: 5 * time.Second, most: 5 * time.Second},
			{name: "the connection for a moment", direction: StorageHomeFromServers, err: connection, wait: StorageMoveWaitConnection, away: 5 * time.Second, most: 5 * time.Second},
			{name: "a device for an hour, heard", direction: StorageHomeToDevice, err: away, wait: StorageMoveWaitDevice, away: time.Hour + time.Second, heard: true},
			{name: "a device for an hour that isn't ready", direction: StorageHomeToDevice, err: away, wait: StorageMoveWaitDevice, away: time.Hour + time.Second, heard: true, busy: 2 * time.Second, most: 3 * time.Second},
		} {
			ctx, cancel := context.WithCancel(t.Context())
			moves, mover, _ := newTestStorageHomes(t, ctx)
			tries, wentOnAt, takesAt := 0, time.Time{}, time.Now().Add(c.away+c.busy)
			mover.goOn = func(ctx context.Context, migrationId Id) error {
				mover.set(func() { tries += 1 })
				if time.Now().Before(takesAt) {
					return c.err
				}
				mover.set(func() { wentOnAt = time.Now() })
				migration, err := mover.engine.Get(migrationId)
				if err != nil {
					return err
				}
				migration.State = SidecarMigrationDone
				return mover.engine.save(migration)
			}
			migration := testStorageHome(c.direction)
			if err := mover.engine.save(migration); err != nil {
				t.Fatal(err)
			}
			moves.goOn()
			synctest.Wait()
			if view := moves.View(migration.MigrationId); view.WaitsFor != c.wait {
				t.Fatalf("%s: %+v", c.name, view)
			}
			time.Sleep(c.away)
			synctest.Wait()
			if most := 10 + int(c.away/storageMoveRetryInterval); most < tries {
				t.Errorf("%s: %d tries while it was away, more than %d", c.name, tries, most)
			}
			if c.heard {
				moves.holderAnswers()
			}
			time.Sleep(c.busy + storageMoveRetryInterval)
			synctest.Wait()
			mover.set(func() {
				if late := wentOnAt.Sub(takesAt); wentOnAt.IsZero() || c.most < late {
					t.Errorf("%s: the move went on %s after it was back, not within %s", c.name, late, c.most)
				}
			})
			cancel()
			synctest.Wait()
		}
	})
}
