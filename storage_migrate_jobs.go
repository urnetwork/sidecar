//go:build !sidecar_http && !ios_extension

// The person's acts on this device's migrations, each run as a job that outlives its call (§5.8's storage.migrate;
// §18.5's Migrations(); §11.13.1's driver, resume and bar rows; D-CORE-22, D-SDK-33): one set of rules, which ur
// daemon's storage methods (daemon_storage_migrate.go) and an app's Storage().Migrations() in process both answer by.
//
//	List     every migration this device's records hold, and, where another device holds the store it uses, that
//	         holder's, each naming it; HolderError says why the holder's are missing
//	Migrate  {MigrationId, Destination} starts a pending migration into Destination, "" where it offers one store; a
//	         repeat call resumes one a pause, a kill or an error stopped, and approves a review the inventory asked for.
//	         {ClashId, Choice} answers one clash: a detected one by its id, one a repo's run raised by its repo's id
//	         with the migration named. An act that runs the migration starts it as a job and answers at once
//	whole    a move of a whole store is the one runner's, whatever begins it (storage_move_whole.go): these acts reach it
//	Pause    the run stops at its next barrier, or at once where none runs
//	Resume   the run goes on from its record, as a job
//	held     an act on a migration this device's records do not hold goes to the holder over evs/store
//	         (storage_migrate_remote.go), which runs it there
//
// Every act is the person's (SidecarActConfirmed), which the engine checks again. A refusal is an error StorageActRefusal
// reads. A job runs under the jobs' context, so the host's end stops it as a kill would, and the next call resumes it
// from its record. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// The hosted store as a migrate act's destination names it.
const StorageDestinationHosted = "hosted"

// The acts' refusals. None names an id or a path (I-13).
const (
	storageJobRefusedDone     = "the migration has ended"
	storageJobRefusedChoose   = "the migration offers more than one store: name its destination"
	storageJobRefusedReview   = "the migration waits for the person's review of what moves: ur storage migrate"
	storageJobRefusedClash    = "an answer this clash does not offer"
	storageJobRefusedReviewed = "no review of settings waits on this clash, or an item named is not in it: read the move again"
	storageJobRefusedElse     = "the settings are reviewed on the device that runs the move"
	storageJobRefusedRoom     = "the destination has no room for what moves: skip or delete some of it, or choose another store"
)

// Params no act takes: a caller's fault, never the person's refusal.
var ErrStorageMigrateParams = errors.New("storage: not a migrate act's params")

// A migrate act: a migration and its destination, or a clash and its answer.
type StorageMigrateParams struct {
	MigrationId *Id
	// A holder's sidecar_id, or StorageDestinationHosted; "" where the migration offers one store.
	Destination string
	// A detected clash's id, or the repo id of a clash a repo's run raised.
	ClashId *Id
	// keep-both, merge or skip for a detected clash; retry or skip for a raised one.
	Choice SidecarMigrationResolution
	// The answer to the review of the settings a clash merges, in place of a choice: the ids of the items to sign into
	// the destination's settings, none for none of them.
	Approve  bool
	Approved []string
}

// One migration as an act or the list answers it.
type StorageMigrationJobState struct {
	Migration *SidecarMigration
	// An act of this process's runs it.
	Running bool
	// How its last act here ended, "" for none or one that ended well.
	JobError string
	// The device whose records hold it, nil for this one.
	HolderId *Id
}

// What List answers.
type StorageMigrationJobList struct {
	Migrations []*StorageMigrationJobState
	// Why the migrations of the store's holder are missing, "" where they are not.
	HolderError string
}

// The jobs of one host's Sidecars. See the file header.
type StorageMigrationJobs struct {
	// The host's context: its end stops every job, as a kill would.
	jobCtx context.Context
	// Admits a job's work, which the host's close joins, answering false once the host closes; nil admits every one.
	beginJob func() (end func(), ok bool)
	// The driver of the store another device holds and this device uses, with that holder, nil where this device's
	// store is its own; tests replace it.
	holderDriver func(running *Sidecar) (*StorageMigrateDriver, Id, error)

	jobLock sync.Mutex
	jobs    map[Id]*storageMigrationJob
	// the jobs' goroutines, which WaitJobs joins
	jobGroup sync.WaitGroup
}

// One migration's act running as a job, and how the last one ended.
type storageMigrationJob struct {
	running  *Sidecar
	active   bool
	jobError string
}

// Jobs that end with ctx, each admitted by beginJob, nil for a host that joins them by WaitJobs.
func NewStorageMigrationJobs(ctx context.Context, beginJob func() (end func(), ok bool)) *StorageMigrationJobs {
	if ctx == nil {
		ctx = context.Background()
	}
	return &StorageMigrationJobs{
		jobCtx: ctx, beginJob: beginJob, holderDriver: storageHolderDriver, jobs: map[Id]*storageMigrationJob{},
	}
}

// Whether any job runs.
func (self *StorageMigrationJobs) JobsActive() bool {
	self.jobLock.Lock()
	defer self.jobLock.Unlock()
	for _, job := range self.jobs {
		if job.active {
			return true
		}
	}
	return false
}

// Waits for every job started so far to end.
func (self *StorageMigrationJobs) WaitJobs() {
	self.jobGroup.Wait()
}

// running's migration engine, ErrSidecarNoIdentity before enrollment or while its store is locked.
func storageJobEngine(running *Sidecar) (*StorageMigrationEngine, error) {
	if running == nil {
		return nil, ErrSidecarNoIdentity
	}
	engine := running.StorageMigrations()
	if engine == nil {
		return nil, ErrSidecarNoIdentity
	}
	return engine, nil
}

// The driver of the store this device uses where another device holds it (storage_migrate_remote.go), nil where this
// device holds its own store or none is in use yet.
func storageHolderDriver(running *Sidecar) (*StorageMigrateDriver, Id, error) {
	identity := running.currentIdentity()
	if identity == nil {
		return nil, Id{}, nil
	}
	inUse, initialized := running.storageJoinInUse()
	if store, followed := running.storeFollowed(); followed && initialized && storageRefHosted(inUse) {
		// its clients went over in the middle of the move, whose bar and questions stay the holder's to answer
		driver, err := running.followedStoreDriver(store)
		return driver, *store.HolderId, err
	}
	if !initialized || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId == identity.SidecarId {
		return nil, Id{}, nil
	}
	driver, err := running.StorageMigrateDriverFor(inUse)
	return driver, *inUse.HolderId, err
}

// migration as this process's jobs run it.
func (self *StorageMigrationJobs) state(running *Sidecar, migration *SidecarMigration) *StorageMigrationJobState {
	state := &StorageMigrationJobState{Migration: migration}
	self.jobLock.Lock()
	defer self.jobLock.Unlock()
	// a job of another Sidecar's, of a network left and joined again, is not this migration's
	if job := self.jobs[migration.MigrationId]; job != nil && job.running == running {
		state.Running, state.JobError = job.active, job.jobError
	}
	state.Running = state.Running || running.StorageMoves().View(migration.MigrationId).Active
	return state
}

// The state after an act of this device's own records, or its error.
func (self *StorageMigrationJobs) answer(running *Sidecar, migration *SidecarMigration, err error) (*StorageMigrationJobState, error) {
	if err != nil {
		return nil, err
	}
	return self.state(running, migration), nil
}

// The state after an act the holder answered, or its refusal as the local act's.
func storageHeldAnswer(holderId Id, migration *SidecarMigration, err error) (*StorageMigrationJobState, error) {
	if err != nil {
		return nil, err
	}
	if migration == nil {
		return nil, ErrStorageMigrateDriverAnswer
	}
	return &StorageMigrationJobState{Migration: migration, HolderId: &holderId}, nil
}

// See the file header's List row.
func (self *StorageMigrationJobs) List(ctx context.Context, running *Sidecar) (*StorageMigrationJobList, error) {
	engine, err := storageJobEngine(running)
	if err != nil {
		return nil, err
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	running.NameStorageMigrations(migrations)
	list := &StorageMigrationJobList{Migrations: []*StorageMigrationJobState{}}
	for _, migration := range migrations {
		list.Migrations = append(list.Migrations, self.state(running, migration))
	}
	// a device whose store another holds shows that holder's migrations too, driven from here (§11.13.1's bar row)
	var driver *StorageMigrateDriver
	var holderId Id
	if self.holderDriver != nil {
		driver, holderId, err = self.holderDriver(running)
	}
	if err == nil && driver != nil {
		var held []*SidecarMigration
		_, device := running.storageJoinSettings()
		heldCtx, cancel := context.WithTimeout(ctx, device.HolderListTimeout)
		held, err = driver.Migrations(WithHolderWait(heldCtx))
		cancel()
		held = running.noteHeldMigrations(held, err)
		if errors.Is(err, errStorageStoreMovedUp) {
			// the move's end, which followedStoreDone shows
			err = nil
		}
		running.NameStorageMigrations(held)
		for _, migration := range held {
			state, _ := storageHeldAnswer(holderId, migration, nil)
			list.Migrations = append(list.Migrations, state)
		}
	}
	// a move this device followed to its end stays listed, also where the end came while its holder was asked
	if done, holderId, over := running.followedStoreDone(); over && !slices.ContainsFunc(list.Migrations, func(state *StorageMigrationJobState) bool {
		return state.Migration.MigrationId == done.MigrationId
	}) {
		running.NameStorageMigrations([]*SidecarMigration{done})
		state, _ := storageHeldAnswer(holderId, done, nil)
		list.Migrations = append(list.Migrations, state)
	}
	if err != nil {
		list.HolderError = err.Error()
	}
	return list, nil
}

// The driver of the store's holder and its record find picks, for an act on a migration this device's records do not
// hold. A nil record, with no error, where this device's store is its own or the holder holds none find picks, so the
// caller answers as before.
func (self *StorageMigrationJobs) heldMigration(ctx context.Context, running *Sidecar, find func(*SidecarMigration) bool) (*StorageMigrateDriver, Id, *SidecarMigration, error) {
	if self.holderDriver == nil {
		return nil, Id{}, nil, nil
	}
	driver, holderId, err := self.holderDriver(running)
	if err != nil || driver == nil {
		return nil, Id{}, nil, err
	}
	migrations, err := driver.Migrations(ctx)
	if err != nil {
		return nil, Id{}, nil, err
	}
	for _, migration := range migrations {
		if find(migration) {
			return driver, holderId, migration, nil
		}
	}
	return nil, Id{}, nil, nil
}

// An act's refusal.
func storageJobRefused(code string, message string) error {
	return &StorageRefusalError{Code: code, Message: message}
}

// Migrate on a migration the holder's records hold, as the local act would take it by its state: a pending one started
// into its destination, a clashed one with every clash answered or a paused or killed one resumed, a review approved;
// each runs as a job on the holder, which answers its record at once.
func storageHeldMigrate(ctx context.Context, driver *StorageMigrateDriver, holderId Id, held *SidecarMigration, named string, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	if err := held.heldRefusal(); err != nil {
		return nil, err
	}
	migrationId := held.MigrationId
	switch held.State {
	case SidecarMigrationPending:
		destinationId, err := storageMigrateDestination(held, named)
		if err != nil {
			return nil, err
		}
		migration, err := driver.Start(ctx, migrationId, destinationId, origin)
		return storageHeldAnswer(holderId, migration, err)
	case SidecarMigrationClashed:
		if held.Destination == nil || held.openClash() {
			return nil, ErrStorageClashOpen
		}
	case SidecarMigrationPaused:
		if held.NeedsReview && !held.Reviewed {
			if 0 <= held.RoomByteCount && held.RoomByteCount < held.ByteCount {
				return nil, storageJobRefused(StorageRefusalNoRoom, storageJobRefusedRoom)
			}
			migration, err := driver.ApproveReview(ctx, migrationId, origin)
			return storageHeldAnswer(holderId, migration, err)
		}
	case SidecarMigrationRunning, SidecarMigrationFailed:
	default:
		return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedDone)
	}
	migration, err := driver.Resume(ctx, migrationId, origin)
	return storageHeldAnswer(holderId, migration, err)
}

// A clash answer for a migration the holder's records hold: a detected clash by its id, or by its repo's id in the
// migration named one a repo's run raised, or a repo left out while the review waits. Nil, with no error, where no migration of the holder's holds it.
func (self *StorageMigrationJobs) heldClash(ctx context.Context, running *Sidecar, migrationId *Id, clashId Id, choice SidecarMigrationResolution, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	raised := false
	driver, holderId, held, err := self.heldMigration(ctx, running, func(candidate *SidecarMigration) bool {
		if migrationId != nil && candidate.MigrationId != *migrationId {
			return false
		}
		if candidate.clash(clashId) != nil {
			return true
		}
		raised = migrationId != nil && (candidate.awaitsReview() && candidate.repo(clashId) != nil ||
			slices.ContainsFunc(candidate.Clashes, func(clash *SidecarMigrationClash) bool {
				return clash.ClashId == nil && clash.RepoId == clashId
			}))
		return raised
	})
	if err != nil || held == nil {
		return nil, err
	}
	var migration *SidecarMigration
	if raised {
		migration, err = driver.Resolve(ctx, held.MigrationId, clashId, choice, origin)
	} else {
		migration, err = driver.ResolveClash(ctx, held.MigrationId, clashId, choice, origin)
	}
	return storageHeldAnswer(holderId, migration, err)
}

// Runs act as taken's job, under the jobs' context, and answers the migration as act takes it (taken, a copy the
// caller set as the act sets it) at once. A repeat call while the job runs answers the record as it stands.
func (self *StorageMigrationJobs) run(running *Sidecar, engine *StorageMigrationEngine, taken *SidecarMigration, act func(ctx context.Context) (*SidecarMigration, error)) (*StorageMigrationJobState, error) {
	migrationId := taken.MigrationId
	end := func() {}
	if self.beginJob != nil {
		admitted, ok := self.beginJob()
		if !ok {
			return nil, ErrStorageStoreUnreachable
		}
		end = admitted
	}
	started := func() bool {
		self.jobLock.Lock()
		defer self.jobLock.Unlock()
		job := self.jobs[migrationId]
		if job != nil && job.running == running && job.active {
			return false
		}
		self.jobs[migrationId] = &storageMigrationJob{running: running, active: true}
		self.jobGroup.Add(1)
		return true
	}()
	if !started {
		end()
		current, err := engine.Get(migrationId)
		if err != nil {
			current = taken
		}
		return self.state(running, current), nil
	}
	go func() {
		defer self.jobGroup.Done()
		defer end()
		_, err := act(self.jobCtx)
		jobError := ""
		// a clash that stops the run, a pause and the host's end are where the record says it stands, not errors
		if err != nil && !errors.Is(err, ErrStorageClashOpen) && self.jobCtx.Err() == nil {
			jobError = err.Error()
		}
		if err == nil {
			storageJobFollowed(self.jobCtx, running)
		}
		self.jobLock.Lock()
		if job := self.jobs[migrationId]; job != nil && job.running == running {
			job.active, job.jobError = false, jobError
		}
		self.jobLock.Unlock()
		running.storageJobEnded()
	}()
	return self.state(running, taken), nil
}

// Has the device's own config client read what the move filed, which the mover read with a client of its own: a push into
// a repo that moved is refused while this device's state does not name the repo, and the job's end tells its person that
// the repo is there. A log that cannot be read now is followed on its schedule.
func storageJobFollowed(ctx context.Context, running *Sidecar) {
	follower := running.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return
	}
	if err := follower.Client().CatchUp(ctx); err != nil && ctx.Err() == nil {
		running.log.Infof("[storage]the log was not read at the move's end: %s", err)
	}
}

// See the file header's Migrate row.
func (self *StorageMigrationJobs) Migrate(ctx context.Context, running *Sidecar, params *StorageMigrateParams, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, err := storageJobEngine(running)
	if err != nil {
		return nil, err
	}
	if params == nil {
		return nil, ErrStorageMigrateParams
	}
	if params.Approve || len(params.Approved) != 0 {
		if !params.Approve || params.ClashId == nil || params.Choice != "" || params.Destination != "" {
			return nil, ErrStorageMigrateParams
		}
		return self.approveReview(ctx, running, engine, params.MigrationId, *params.ClashId, slices.Clone(params.Approved), origin)
	}
	if params.ClashId != nil {
		if params.Choice == "" || params.Destination != "" {
			return nil, ErrStorageMigrateParams
		}
		return self.answerClash(ctx, running, engine, params.MigrationId, *params.ClashId, params.Choice, origin)
	}
	if params.MigrationId == nil || params.Choice != "" {
		return nil, ErrStorageMigrateParams
	}
	migrationId := *params.MigrationId
	migration, err := engine.Get(migrationId)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		// one the holder of the store this device uses holds: driven there (storage_migrate_remote.go)
		driver, holderId, held, heldErr := self.heldMigration(ctx, running, func(candidate *SidecarMigration) bool {
			return candidate.MigrationId == migrationId
		})
		if heldErr != nil {
			return nil, heldErr
		}
		if held != nil {
			return storageHeldMigrate(ctx, driver, holderId, held, params.Destination, origin)
		}
	}
	if err != nil {
		return nil, err
	}
	if state := self.state(running, migration); state.Running {
		// a repeat call while its act runs
		return state, nil
	}
	if err := migration.wholeRefusal(); err != nil {
		// a direction with no run (storage_migrate_whole.go): refused at once, never answered as running
		return nil, err
	}
	if state, whole, err := self.moveWhole(running, engine, migration, params.Destination, origin); whole {
		return state, err
	}
	switch migration.State {
	case SidecarMigrationPending:
		destinationId, err := storageMigrateDestination(migration, params.Destination)
		if err != nil {
			return nil, err
		}
		taken := migration.clone()
		for _, candidate := range migration.Destinations {
			if storageMigrateHolder(candidate) == destinationId {
				chosen := candidate.clone()
				taken.Destination = &chosen
				break
			}
		}
		taken.State = SidecarMigrationRunning
		return self.run(running, engine, taken, func(ctx context.Context) (*SidecarMigration, error) {
			return engine.Start(ctx, migrationId, destinationId, origin)
		})
	case SidecarMigrationClashed:
		if migration.Destination == nil || migration.openClash() {
			return nil, ErrStorageClashOpen
		}
		return self.resumeJob(running, engine, migration, origin)
	case SidecarMigrationPaused:
		if migration.NeedsReview && !migration.Reviewed {
			// the person reviewed what moves in the wizard: its approval
			if 0 <= migration.RoomByteCount && migration.RoomByteCount < migration.ByteCount {
				return nil, storageJobRefused(StorageRefusalNoRoom, storageJobRefusedRoom)
			}
			taken := migration.clone()
			taken.Reviewed, taken.State = true, SidecarMigrationRunning
			return self.run(running, engine, taken, func(ctx context.Context) (*SidecarMigration, error) {
				return engine.ApproveReview(ctx, migrationId, origin)
			})
		}
		return self.resumeJob(running, engine, migration, origin)
	case SidecarMigrationRunning, SidecarMigrationFailed:
		// a kill left it running with no act here, or an error ended its run: the repeat call resumes it
		return self.resumeJob(running, engine, migration, origin)
	}
	return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedDone)
}

// The destination's holder for a pending migration: named (StorageDestinationHosted, or a holder's sidecar_id among
// its choices), or the one store it offers. A refusal where it offers several and none is named, ErrStorageMigrateParams
// for one it does not offer.
func storageMigrateDestination(migration *SidecarMigration, named string) (Id, error) {
	holders := []Id{}
	for _, candidate := range migration.Destinations {
		if holder := storageMigrateHolder(candidate); !slices.Contains(holders, holder) {
			holders = append(holders, holder)
		}
	}
	switch named {
	case "":
		if len(holders) != 1 {
			return Id{}, storageJobRefused(StorageRefusalRefused, storageJobRefusedChoose)
		}
		return holders[0], nil
	case StorageDestinationHosted:
		if !slices.Contains(holders, Id{}) {
			return Id{}, ErrStorageMigrateParams
		}
		return Id{}, nil
	}
	holderId, err := ParseId(named)
	if err != nil || holderId == (Id{}) || !slices.Contains(holders, holderId) {
		return Id{}, ErrStorageMigrateParams
	}
	return holderId, nil
}

// Resumes migration as a job.
func (self *StorageMigrationJobs) resumeJob(running *Sidecar, engine *StorageMigrationEngine, migration *SidecarMigration, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	taken := migration.clone()
	taken.State, taken.Error = SidecarMigrationRunning, ""
	migrationId := migration.MigrationId
	return self.run(running, engine, taken, func(ctx context.Context) (*SidecarMigration, error) {
		return engine.Resume(ctx, migrationId, origin)
	})
}

// Answers one clash: a detected one by its id, else one a repo's run raised by its repo's id in the migration named.
// An answer that leaves another clash open is recorded at once; the last runs the migration as a job.
func (self *StorageMigrationJobs) answerClash(ctx context.Context, running *Sidecar, engine *StorageMigrationEngine, migrationId *Id, clashId Id, choice SidecarMigrationResolution, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	var migration *SidecarMigration
	var clash *SidecarMigrationClash
	for _, candidate := range migrations {
		if migrationId != nil && candidate.MigrationId != *migrationId {
			continue
		}
		if found := candidate.clash(clashId); found != nil {
			migration, clash = candidate, found
			break
		}
		if migrationId == nil {
			continue
		}
		// a raised clash, named by its repo
		for _, raised := range candidate.Clashes {
			if raised.ClashId == nil && raised.RepoId == clashId {
				migration, clash = candidate, raised
			}
		}
		if clash == nil && candidate.awaitsReview() && candidate.repo(clashId) != nil {
			// a repo left out before the move starts, or taken in again: recorded, and nothing runs
			if self.state(running, candidate).Running {
				return nil, storageJobRefused(StorageRefusalRefused, ErrStorageMigrationRunning.Error())
			}
			picked, err := engine.Resolve(ctx, candidate.MigrationId, clashId, choice, origin)
			return self.answer(running, picked, err)
		}
	}
	if clash == nil {
		if state, err := self.heldClash(ctx, running, migrationId, clashId, choice, origin); state != nil || err != nil {
			return state, err
		}
		return nil, fmt.Errorf("%w: no migration holds the clash", ErrStorageClashChoice)
	}
	if self.state(running, migration).Running {
		return nil, storageJobRefused(StorageRefusalRefused, ErrStorageMigrationRunning.Error())
	}
	if migration.State != SidecarMigrationClashed {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	taken := migration.clone()
	takenClash := taken.clash(clashId)
	var act func(ctx context.Context) (*SidecarMigration, error)
	if clash.ClashId != nil {
		if !slices.Contains(clash.Choices, choice) || (clash.Choice != "" && clash.Choice != choice) {
			return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedClash)
		}
		takenClash.Choice = choice
		act = func(ctx context.Context) (*SidecarMigration, error) {
			return engine.ResolveClash(ctx, clashId, string(choice), origin)
		}
	} else {
		if !slices.Contains(clash.Answers(), choice) {
			return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedClash)
		}
		taken.Clashes = slices.DeleteFunc(taken.Clashes, func(raised *SidecarMigrationClash) bool {
			return raised.ClashId == nil && raised.RepoId == clashId
		})
		act = func(ctx context.Context) (*SidecarMigration, error) {
			return engine.Resolve(ctx, migration.MigrationId, clashId, choice, origin)
		}
	}
	if taken.openClash() {
		// another clash stands, so the answer is recorded and nothing runs
		answered, err := act(ctx)
		return self.answer(running, answered, err)
	}
	taken.State = SidecarMigrationRunning
	return self.run(running, engine, taken, act)
}

// The person's answer to the review of the settings a clash merges (§11.13.1; DESIGN-UI ST9): the items approved are
// recorded, then signed as the run goes on, once no other clash stands.
func (self *StorageMigrationJobs) approveReview(ctx context.Context, running *Sidecar, engine *StorageMigrationEngine, migrationId *Id, clashId Id, approved []string, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(migrations, func(candidate *SidecarMigration) bool {
		return (migrationId == nil || candidate.MigrationId == *migrationId) && candidate.clash(clashId) != nil
	})
	if index < 0 {
		// a move another device runs signs with that device's own seam, where its person reviews
		return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedElse)
	}
	migration := migrations[index]
	if self.state(running, migration).Running {
		return nil, storageJobRefused(StorageRefusalRefused, ErrStorageMigrationRunning.Error())
	}
	taken := migration.clone()
	clash := taken.clash(clashId)
	offered := func(id string) bool {
		return slices.ContainsFunc(clash.ReviewItems, func(item *StorageConfigReviewItem) bool { return item.Id == id })
	}
	if !clash.Review || slices.ContainsFunc(approved, func(id string) bool { return !offered(id) }) {
		return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedReviewed)
	}
	clash.Approved, clash.Reviewed, clash.Review = approved, true, false
	act := func(ctx context.Context) (*SidecarMigration, error) {
		return engine.ApproveConfigMerge(ctx, clashId, approved, origin)
	}
	if taken.openClash() {
		// another clash stands, so the answer is recorded and nothing runs
		answered, err := act(ctx)
		return self.answer(running, answered, err)
	}
	taken.State = SidecarMigrationRunning
	return self.run(running, engine, taken, act)
}

// See the file header's Pause row.
func (self *StorageMigrationJobs) Pause(ctx context.Context, running *Sidecar, migrationId Id, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, err := storageJobEngine(running)
	if err != nil {
		return nil, err
	}
	if moves := running.StorageMoves(); moves.Holds(migrationId) || moves.HoldsHome(migrationId) {
		migration, err := moves.Pause(migrationId, origin)
		return self.answer(running, migration, err)
	}
	migration, err := engine.Pause(migrationId, origin)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		driver, holderId, held, heldErr := self.heldMigration(ctx, running, func(candidate *SidecarMigration) bool {
			return candidate.MigrationId == migrationId
		})
		if heldErr != nil {
			return nil, heldErr
		}
		if held != nil {
			migration, err := driver.Pause(ctx, migrationId, origin)
			return storageHeldAnswer(holderId, migration, err)
		}
	}
	return self.answer(running, migration, err)
}

// See the file header's Resume row.
func (self *StorageMigrationJobs) Resume(ctx context.Context, running *Sidecar, migrationId Id, origin SidecarActOrigin) (*StorageMigrationJobState, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, err := storageJobEngine(running)
	if err != nil {
		return nil, err
	}
	reviewWaits := func(migration *SidecarMigration) bool {
		return migration.State == SidecarMigrationPaused && migration.NeedsReview && !migration.Reviewed
	}
	migration, err := engine.Get(migrationId)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		driver, holderId, held, heldErr := self.heldMigration(ctx, running, func(candidate *SidecarMigration) bool {
			return candidate.MigrationId == migrationId
		})
		if heldErr != nil {
			return nil, heldErr
		}
		if held != nil {
			if reviewWaits(held) {
				return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedReview)
			}
			migration, err := driver.Resume(ctx, migrationId, origin)
			return storageHeldAnswer(holderId, migration, err)
		}
	}
	if err != nil {
		return nil, err
	}
	if state := self.state(running, migration); state.Running {
		return state, nil
	}
	if state, whole, err := self.moveWhole(running, engine, migration, "", origin); whole && migration.State != SidecarMigrationPending {
		return state, err
	}
	switch {
	case reviewWaits(migration):
		return nil, storageJobRefused(StorageRefusalRefused, storageJobRefusedReview)
	case migration.State == SidecarMigrationClashed && (migration.Destination == nil || migration.openClash()):
		return nil, ErrStorageClashOpen
	case migration.State == SidecarMigrationPaused, migration.State == SidecarMigrationRunning, migration.State == SidecarMigrationClashed,
		migration.State == SidecarMigrationFailed:
		return self.resumeJob(running, engine, migration, origin)
	}
	return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
}
