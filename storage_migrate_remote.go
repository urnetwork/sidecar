//go:build !sidecar_http && !ios_extension

// The migration's driver and mover apart (STORAGE-814 T48; §11.13.1's driver and bar rows; question
// storage-plan-migration-driver, QD-1557): the wizard runs on an Owner's consented, not read_only device, the driver,
// and drives the source holder's daemon, the mover, which does the moving. The mover's Sidecar answers a route on the
// store it holds, POST /evs/v1/store/migrate (StorageRouteDriver), and the driver sends its acts there
// (StorageMigrateDriver):
//
//	who       a peer the store admits, standing, unpaired and unsuspended under the identity key its stream proved,
//	          an Owner's device, consented (§8.5) and not read_only, judged in the verified state of the store this
//	          device holds and uses (storageMigrateDriverStanding); the holder's own sidecar in process drives its
//	          engine directly and is refused here, as is every other caller, 403 with refusal "refused"
//	acts      {method} with its fields, each the engine's act as the person confirmed it on the driver's device:
//	          migrations lists every migration the mover's records hold, so a device whose store another holds shows
//	          that holder's bar; start {migration_id, destination_id} (nil for the hosted store), resume
//	          {migration_id}, approve {migration_id} (the inventory's review) and resolve {migration_id, repo_id,
//	          resolution} or {clash_id, resolution} run as jobs, answered at once with the record as it stands, the run
//	          going on under the store's lifetime and ending at its close as a kill would, the next call resuming it
//	          from the record; pause {migration_id} answers its record, that of a move paused already too, and where an
//	          act before it is about to run that move again it stops that run, or is refused as "state" until there is
//	          one; move {move} records a store move the driver asked of this holder (ProposeStoreMove's). An act that
//	          comes again is answered with the record as it stands
//	answers   200 {migrations} or {migration}, or {refusal} naming the engine's refusal: refused, unknown, state,
//	          running, incomplete, clash_open, clash_choice, not_held, destination, invalid; the driver's client turns
//	          each back into the engine's error, so a remote act fails as a local one does
//	disk      an iPhone's or iPad's answers give no room for a move into its own store, -1 as where it isn't known: that
//	          room follows from its disk's free space (storageDiskStaysHere)
//	moves     the mover moves only the repos it administers and names the rest with a device that can: each repo's
//	          admin and admin_device_id, from the inventory (storage_migrate_inventory.go)
//
// Incomplete: the driver's signed steps performed against the destination by the driver itself (each ref's EvsMoved
// signed as a repo admin there, LATE deliveries, re-admissions and grant refilings), which the mover's engine makes
// through its own merge provider today, so a move of repos the mover does not administer stops at their no_admin
// clash; a config merge's review approval over the route. The daemon's storage.* methods reach the holder through
// this driver (daemon_storage_migrate.go's held paragraph).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
)

// The route (the file header).
const StorageStoreMigrateRoute = "/evs/v1/store/migrate"

// The route's methods.
const (
	StorageMigrateDriverMigrations = "migrations"
	StorageMigrateDriverStart      = "start"
	StorageMigrateDriverResolve    = "resolve"
	StorageMigrateDriverPause      = "pause"
	StorageMigrateDriverResume     = "resume"
	StorageMigrateDriverApprove    = "approve"
	StorageMigrateDriverMove       = "move"
	// Of a move into an enclave (storage_push_enclave.go), each from a device with the enclave's cloud: its reopening may be
	// signed, it is deleted, and the person takes the move back.
	StorageMigrateDriverEnclaveRestart = "enclave_restart"
	StorageMigrateDriverEnclaveGone    = "enclave_gone"
	StorageMigrateDriverEnclaveLost    = "enclave_lost"
	StorageMigrateDriverEnclaveBack    = "enclave_back"
)

// The route's refusals, each one of the engine's errors (storageMigrateDriverRefusals).
const (
	StorageMigrateDriverRefused     = "refused"
	StorageMigrateDriverUnknown     = "unknown"
	StorageMigrateDriverState       = "state"
	StorageMigrateDriverRunning     = "running"
	StorageMigrateDriverIncomplete  = "incomplete"
	StorageMigrateDriverClashOpen   = "clash_open"
	StorageMigrateDriverClashChoice = "clash_choice"
	StorageMigrateDriverNotHeld     = "not_held"
	StorageMigrateDriverDestination = "destination"
	StorageMigrateDriverInvalid     = "invalid"
	StorageMigrateDriverOpens       = "enclave_opens"
)

// An answer the route did not give in its own form.
var ErrStorageMigrateDriverAnswer = errors.New("storage: the migration route's answer is not its own")

// Each refusal and the engine's error it stands for, in the order a refusal is chosen.
var storageMigrateDriverRefusals = []struct {
	code string
	err  error
}{
	{code: StorageMigrateDriverRefused, err: ErrStorageRefused},
	{code: StorageMigrateDriverUnknown, err: ErrStorageMigrationUnknown},
	{code: StorageMigrateDriverRunning, err: ErrStorageMigrationRunning},
	{code: StorageMigrateDriverClashOpen, err: ErrStorageClashOpen},
	{code: StorageMigrateDriverClashChoice, err: ErrStorageClashChoice},
	{code: StorageMigrateDriverIncomplete, err: ErrStorageMigrationIncomplete},
	{code: StorageMigrateDriverState, err: ErrStorageMigrationState},
	{code: StorageMigrateDriverNotHeld, err: ErrStorageMoveNotHeld},
	{code: StorageMigrateDriverDestination, err: ErrStorageMoveDestination},
	{code: StorageMigrateDriverInvalid, err: errInvalidSettings},
	{code: StorageMigrateDriverOpens, err: ErrStorageEnclaveOpens},
}

// One call of the route.
type StorageMigrateDriverRequest struct {
	Method string `json:"method"`
	// The one act of the person's that this call is, the same where the call comes again (takeAct); nil for a read.
	ActId       *Id `json:"act_id,omitempty"`
	MigrationId *Id `json:"migration_id,omitempty"`
	// start's destination: a holder's sidecar_id, nil for the hosted store.
	DestinationId *Id `json:"destination_id,omitempty"`
	// resolve's repo, for a clash a repo's run raised, or its clash, for a detected one.
	RepoId     *Id                        `json:"repo_id,omitempty"`
	ClashId    *Id                        `json:"clash_id,omitempty"`
	Resolution SidecarMigrationResolution `json:"resolution,omitempty"`
	Move       *StorageMoveParams         `json:"move,omitempty"`
	// enclave_restart's: what a yes is about to be signed for.
	Opening *StorageEnclaveOpening `json:"opening,omitempty"`
	// enclave_lost's: the starts whose sign-ins our servers have ended.
	EndedIds []Id `json:"ended_ids,omitempty"`
}

// The route's answer.
type StorageMigrateDriverAnswer struct {
	Migrations []*SidecarMigration `json:"migrations,omitempty"`
	Migration  *SidecarMigration   `json:"migration,omitempty"`
	Refusal    string              `json:"refusal,omitempty"`
}

// The route on one held store: its Sidecar, judged per call, and the jobs it started, which end with the store.
type storageMigrateDriverRoute struct {
	// what the route answers to: this Sidecar's judgment of a peer, and its engine
	admits func(peer *StoragePeer) bool
	engine func() *StorageMigrationEngine
	// the store of this device's that moved up, the only one a peer under the mark moved hears of; nil for none
	movedUp func() (StorageStoreRef, bool)
	move    func(ctx context.Context, params *StorageMoveParams, driverId Id, driverKey []byte) (*SidecarMigration, error)
	// an act of a move into an enclave
	push func(ctx context.Context, engine *StorageMigrationEngine, migrationId Id, call *StorageMigrateDriverRequest) (*SidecarMigration, error)
	// the largest request body
	requestMaxByteCount int64
	// storageDiskStaysHere, but in a test
	diskStaysHere bool

	ctx    context.Context
	cancel context.CancelFunc
	jobs   sync.WaitGroup

	actLock sync.Mutex
	// the acts taken, the newest last, and how many are kept
	actIds   []Id
	actCount int
	// the jobs under way of each migration
	jobCounts map[Id]int
}

// Whether the act of call was taken already. A call whose answer was lost comes again (askStoreAgain), perhaps after
// another act of the person's, which it must not undo: a pause made since, or the answer to a clash raised since.
func (self *storageMigrateDriverRoute) tookAct(call *StorageMigrateDriverRequest) bool {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	return call.ActId != nil && slices.Contains(self.actIds, *call.ActId)
}

// Takes the act of call, false where it was taken already.
func (self *storageMigrateDriverRoute) takeAct(call *StorageMigrateDriverRequest) bool {
	if call.ActId == nil {
		return true
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	if slices.Contains(self.actIds, *call.ActId) {
		return false
	}
	self.actIds = append(self.actIds, *call.ActId)
	self.actIds = slices.Delete(self.actIds, 0, max(0, len(self.actIds)-self.actCount))
	return true
}

// Mounts the route on service, the store this device holds. The answer ends the jobs the route started and waits for
// them; the storage component calls it before the store closes.
func (self *Sidecar) mountStoreMigrateDriver(service StorageListenService) (func(), error) {
	if service == nil {
		return func() {}, nil
	}
	route := newStorageMigrateDriverRoute(self)
	if err := service.Mount(StorageStoreMigrateRoute, StorageRouteDriver, route); err != nil {
		route.close()
		return nil, err
	}
	return route.close, nil
}

// The route over this Sidecar.
func newStorageMigrateDriverRoute(sidecar *Sidecar) *storageMigrateDriverRoute {
	ctx, cancel := context.WithCancel(context.Background())
	settings := storageMigrateDriverSettings(sidecar.storageMigrateSettings())
	return &storageMigrateDriverRoute{
		admits:              sidecar.storageMigrateDriverAdmits,
		engine:              sidecar.StorageMigrations,
		move:                sidecar.proposeStoreMove,
		push:                sidecar.takePushAct,
		movedUp:             sidecar.storeMovedUp,
		requestMaxByteCount: settings.DriverRequestMaxByteCount,
		actCount:            settings.DriverActCount,
		diskStaysHere:       storageDiskStaysHere,
		ctx:                 ctx,
		cancel:              cancel,
	}
}

// The route's limits, the defaults' where settings leave one unset.
func storageMigrateDriverSettings(settings *SidecarStorageMigrateSettings) *SidecarStorageMigrateSettings {
	defaults := DefaultSidecarStorageSettings().Migrate
	if settings == nil {
		return defaults
	}
	copied := *settings
	if copied.DriverRequestMaxByteCount <= 0 {
		copied.DriverRequestMaxByteCount = defaults.DriverRequestMaxByteCount
	}
	if copied.DriverAnswerMaxByteCount <= 0 {
		copied.DriverAnswerMaxByteCount = defaults.DriverAnswerMaxByteCount
	}
	if copied.DriverActCount <= 0 {
		copied.DriverActCount = defaults.DriverActCount
	}
	return &copied
}

// Ends the route's jobs, each stopping as a kill would, and waits for them, but for one that closes the store itself
// (leaveStorageMigrateDriverRoute).
func (self *storageMigrateDriverRoute) close() {
	self.cancel()
	self.jobs.Wait()
}

// Whether peer drives this device's migrations: a peer the store admitted, not this device in process, an Owner's
// consented, not read_only device in the verified state of the store this device holds and uses.
func (self *Sidecar) storageMigrateDriverAdmits(peer *StoragePeer) bool {
	identity := self.currentIdentity()
	if identity == nil || peer == nil || peer.InProcess || peer.Class != StoragePeerAdmitted ||
		peer.NetworkId != identity.NetworkId || peer.SidecarId == identity.SidecarId {
		return false
	}
	inUse, initialized := self.storageJoinInUse()
	if store, movedUp := self.storeMovedUp(); peer.moved && movedUp {
		// this device's own calls went on to the hosted store: it answers for the one that moved
		inUse = store
	}
	if !initialized || inUse.Mode == StorageModeHosted || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil || !storageJoinStateOf(state, inUse) {
		return false
	}
	return storageMigrateDriverStanding(state, peer.SidecarId, peer.IdentityPublicKey, self.clock.Now())
}

// POST /evs/v1/store/migrate: see the file header.
func (self *storageMigrateDriverRoute) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer, ok := StoragePeerOf(request.Context())
	if !ok || !self.admits(peer) {
		writeStorageMigrateDriverAnswer(w, http.StatusForbidden, &StorageMigrateDriverAnswer{Refusal: StorageMigrateDriverRefused})
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, self.requestMaxByteCount+1))
	if err != nil || self.requestMaxByteCount < int64(len(body)) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	call := &StorageMigrateDriverRequest{}
	if err := json.Unmarshal(body, call); err != nil {
		http.Error(w, "the body is not a migration call", http.StatusBadRequest)
		return
	}
	engine := self.engine()
	if engine == nil {
		http.Error(w, "no migration engine", http.StatusServiceUnavailable)
		return
	}
	answer, err := self.serve(request.Context(), engine, peer, call)
	if err != nil {
		refusal := storageMigrateDriverRefusalOf(err)
		if refusal == "" {
			http.Error(w, "the migration call failed", http.StatusInternalServerError)
			return
		}
		answer = &StorageMigrateDriverAnswer{Migration: answer.Migration, Refusal: refusal}
	}
	if self.diskStaysHere {
		answer.Migration = storageMigrateWithoutDisk(answer.Migration)
		for index, migration := range answer.Migrations {
			answer.Migrations[index] = storageMigrateWithoutDisk(migration)
		}
	}
	writeStorageMigrateDriverAnswer(w, http.StatusOK, answer)
}

// migration without the room of a held store it moves into, its own record unchanged. The hosted store's room is api's word.
func storageMigrateWithoutDisk(migration *SidecarMigration) *SidecarMigration {
	if migration == nil || migration.Destination == nil || migration.Destination.Mode == StorageModeHosted || migration.Destination.Mode == "" {
		return migration
	}
	shown := migration.clone()
	shown.RoomByteCount = -1
	return shown
}

// One call's act, its answer carrying the record where the act has one even when it refuses.
func (self *storageMigrateDriverRoute) serve(ctx context.Context, engine *StorageMigrationEngine, peer *StoragePeer, call *StorageMigrateDriverRequest) (*StorageMigrateDriverAnswer, error) {
	answer := &StorageMigrateDriverAnswer{}
	if peer.moved && (call.Method != StorageMigrateDriverMigrations || self.movedUp == nil) {
		return answer, ErrStorageRefused
	}
	if call.Method == StorageMigrateDriverMigrations {
		migrations, err := engine.List()
		if peer.moved {
			store, movedUp := self.movedUp()
			migrations = slices.DeleteFunc(migrations, func(migration *SidecarMigration) bool {
				return !movedUp || !migration.movesUp(store)
			})
		}
		answer.Migrations = migrations
		return answer, err
	}
	if call.Method == StorageMigrateDriverMove {
		migration, err := self.move(ctx, call.Move, peer.SidecarId, peer.IdentityPublicKey)
		answer.Migration = migration
		return answer, err
	}
	if call.MigrationId == nil {
		return answer, fmt.Errorf("%w: the call names no migration", errInvalidSettings)
	}
	migrationId := *call.MigrationId
	migration, err := engine.Get(migrationId)
	if err != nil {
		return answer, err
	}
	answer.Migration = migration
	if self.tookAct(call) {
		// taken as it first came, whatever stands since: a clash it resolved is gone, and a pause made since stays
		return answer, nil
	}
	switch call.Method {
	case StorageMigrateDriverPause:
		migration, err := engine.Pause(migrationId, SidecarActConfirmed)
		if errors.Is(err, ErrStorageMigrationState) && !self.jobUnderWay(migrationId) {
			// one that is paused stands as the person asked, perhaps by this very act, which a holder that restarted since
			// knows no more. A job that has yet to start its run would run it on, so the pause is refused then
			if standing, standingErr := engine.Get(migrationId); standingErr == nil && standing.State == SidecarMigrationPaused {
				migration, err = standing, nil
			}
		}
		if err == nil {
			// a refusal is told again
			self.takeAct(call)
		}
		if migration != nil {
			answer.Migration = migration
		}
		return answer, err
	case StorageMigrateDriverStart:
		if err := migration.heldRefusal(); err != nil {
			// refused at once, as Start would, so the driver hears why rather than a job's silence
			return answer, err
		}
		destinationId := Id{}
		if call.DestinationId != nil {
			destinationId = *call.DestinationId
		}
		self.job(call, func(ctx context.Context) {
			_, _ = engine.Start(ctx, migrationId, destinationId, SidecarActConfirmed)
		})
	case StorageMigrateDriverResume:
		self.job(call, func(ctx context.Context) {
			_, _ = engine.Resume(ctx, migrationId, SidecarActConfirmed)
		})
	case StorageMigrateDriverApprove:
		self.job(call, func(ctx context.Context) {
			_, _ = engine.ApproveReview(ctx, migrationId, SidecarActConfirmed)
		})
	case StorageMigrateDriverResolve:
		switch {
		case call.ClashId != nil && call.RepoId == nil:
			clashId := *call.ClashId
			if held := migration.clash(clashId); held == nil {
				return answer, ErrStorageClashChoice
			}
			self.job(call, func(ctx context.Context) {
				_, _ = engine.ResolveClash(ctx, clashId, string(call.Resolution), SidecarActConfirmed)
			})
		case call.RepoId != nil && call.ClashId == nil:
			repoId := *call.RepoId
			self.job(call, func(ctx context.Context) {
				_, _ = engine.Resolve(ctx, migrationId, repoId, call.Resolution, SidecarActConfirmed)
			})
		default:
			return answer, fmt.Errorf("%w: a resolution names a repo or a clash", errInvalidSettings)
		}
	case StorageMigrateDriverEnclaveRestart, StorageMigrateDriverEnclaveGone, StorageMigrateDriverEnclaveLost, StorageMigrateDriverEnclaveBack:
		// answered once it is recorded: the caller signs, deletes or names another holder by it. Again it ends the same
		answer.Migration, err = self.push(ctx, engine, migrationId, call)
		return answer, err
	default:
		return answer, fmt.Errorf("%w: no such method", errInvalidSettings)
	}
	return answer, nil
}

// Runs the act of call as a job under the route's lifetime, once however often call comes. Its outcome is the engine's
// record, which the next call answers.
func (self *storageMigrateDriverRoute) job(call *StorageMigrateDriverRequest, act func(ctx context.Context)) {
	if !self.takeAct(call) {
		return
	}
	self.countJob(call.MigrationId, 1)
	self.jobs.Add(1)
	leave := sync.OnceFunc(self.jobs.Done)
	go func() {
		defer leave()
		defer self.countJob(call.MigrationId, -1)
		act(context.WithValue(self.ctx, storageMigrateDriverJobKey{}, leave))
	}()
}

// Counts a job of migrationId's that begins, 1, or ended, -1. Nothing for a job of no migration.
func (self *storageMigrateDriverRoute) countJob(migrationId *Id, change int) {
	if migrationId == nil {
		return
	}
	self.actLock.Lock()
	defer self.actLock.Unlock()
	if self.jobCounts == nil {
		self.jobCounts = map[Id]int{}
	}
	self.jobCounts[*migrationId] += change
	if self.jobCounts[*migrationId] == 0 {
		delete(self.jobCounts, *migrationId)
	}
}

// Whether a job of the migration's is under way: its run has yet to start, goes on, or has just ended.
func (self *storageMigrateDriverRoute) jobUnderWay(migrationId Id) bool {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	return 0 < self.jobCounts[migrationId]
}

// Under this key a job's context holds the function that ends its route's wait for it.
type storageMigrateDriverJobKey struct{}

// Ends the wait of the route whose job ctx is, for a run that is done with the store the route stands on and is about to
// have it closed: the close would wait for the run, and the run for the close. Nothing for any other run.
func leaveStorageMigrateDriverRoute(ctx context.Context) {
	if leave, ok := ctx.Value(storageMigrateDriverJobKey{}).(func()); ok {
		leave()
	}
}

// The refusal err stands for, "" for none.
func storageMigrateDriverRefusalOf(err error) string {
	for _, refusal := range storageMigrateDriverRefusals {
		if errors.Is(err, refusal.err) {
			return refusal.code
		}
	}
	return ""
}

// Writes answer as the route's JSON under status.
func writeStorageMigrateDriverAnswer(w http.ResponseWriter, status int, answer *StorageMigrateDriverAnswer) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(answer)
}

// The driver's client of a mover's route: the wizard's acts on the device whose store another holds, sent to that
// holder over evs/store. Each act but the list is the person's (ErrStorageRefused otherwise), and each refusal comes
// back as the engine's error.
type StorageMigrateDriver struct {
	endpoint StorageEndpoint
	settings *SidecarStorageMigrateSettings
	// the list's driver at a holder whose store closed since its move ended (storage_follow.go), nil for none
	closed func() (*StorageMigrateDriver, error)
}

// The driver of the store ref names, through this device's handle of it.
func (self *Sidecar) StorageMigrateDriverFor(ref StorageStoreRef) (*StorageMigrateDriver, error) {
	handle := self.StoreHandle(ref)
	if err := handle.Err(); err != nil {
		return nil, err
	}
	return NewStorageMigrateDriver(handle.Evs(), self.storageMigrateSettings())
}

// A driver over a store's evs endpoint.
func NewStorageMigrateDriver(endpoint StorageEndpoint, settings *SidecarStorageMigrateSettings) (*StorageMigrateDriver, error) {
	if endpoint.Transport == nil || endpoint.Url == "" {
		return nil, fmt.Errorf("%w: a migration driver needs the store's endpoint", ErrStorageStoreUnreachable)
	}
	return &StorageMigrateDriver{endpoint: endpoint, settings: storageMigrateDriverSettings(settings)}, nil
}

// Every migration the mover's records hold.
func (self *StorageMigrateDriver) Migrations(ctx context.Context) ([]*SidecarMigration, error) {
	answer, err := self.call(ctx, &StorageMigrateDriverRequest{Method: StorageMigrateDriverMigrations})
	if err != nil && self.closed != nil && ctx.Err() == nil {
		closed, closedErr := self.closed()
		if closedErr == nil {
			var migrations []*SidecarMigration
			migrations, closedErr = closed.Migrations(ctx)
			if closedErr == nil && 0 < len(migrations) {
				return migrations, nil
			}
			if closedErr == nil || errors.Is(closedErr, ErrStorageRefused) {
				// a holder takes that mark once its move ended, also where it tells this device no more of it
				return nil, errStorageStoreMovedUp
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return answer.Migrations, nil
}

// Starts migrationId into destinationId (the zero id for the hosted store) on the mover, which runs it as a job: the
// record as it stands.
func (self *StorageMigrateDriver) Start(ctx context.Context, migrationId Id, destinationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	call := &StorageMigrateDriverRequest{Method: StorageMigrateDriverStart, MigrationId: &migrationId}
	if destinationId != (Id{}) {
		call.DestinationId = &destinationId
	}
	return self.act(ctx, call, origin)
}

// Resolves a clash a repo's run raised with retry or skip, the mover running the migration on as a job.
func (self *StorageMigrateDriver) Resolve(ctx context.Context, migrationId Id, repoId Id, resolution SidecarMigrationResolution, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.act(ctx, &StorageMigrateDriverRequest{
		Method: StorageMigrateDriverResolve, MigrationId: &migrationId, RepoId: &repoId, Resolution: resolution,
	}, origin)
}

// Answers a detected clash with one of its choices, the mover running the migration on as a job.
func (self *StorageMigrateDriver) ResolveClash(ctx context.Context, migrationId Id, clashId Id, resolution SidecarMigrationResolution, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.act(ctx, &StorageMigrateDriverRequest{
		Method: StorageMigrateDriverResolve, MigrationId: &migrationId, ClashId: &clashId, Resolution: resolution,
	}, origin)
}

// Asks the mover's run to stop at its next barrier.
func (self *StorageMigrateDriver) Pause(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.act(ctx, &StorageMigrateDriverRequest{Method: StorageMigrateDriverPause, MigrationId: &migrationId}, origin)
}

// Resumes a paused or killed run on the mover as a job.
func (self *StorageMigrateDriver) Resume(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.act(ctx, &StorageMigrateDriverRequest{Method: StorageMigrateDriverResume, MigrationId: &migrationId}, origin)
}

// Approves the inventory's review the mover asked for, the mover running the migration on as a job.
func (self *StorageMigrateDriver) ApproveReview(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.act(ctx, &StorageMigrateDriverRequest{Method: StorageMigrateDriverApprove, MigrationId: &migrationId}, origin)
}

// Asks the holder for a store move (ProposeStoreMove's), recorded pending on it.
func (self *StorageMigrateDriver) ProposeMove(ctx context.Context, params *StorageMoveParams, origin SidecarActOrigin) (*SidecarMigration, error) {
	return self.act(ctx, &StorageMigrateDriverRequest{Method: StorageMigrateDriverMove, Move: params}, origin)
}

// One act of the person's: refused here before anything is sent unless the person confirmed it.
func (self *StorageMigrateDriver) act(ctx context.Context, call *StorageMigrateDriverRequest, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	actId := NewId()
	call.ActId = &actId
	answer, err := self.call(ctx, call)
	if answer != nil {
		return answer.Migration, err
	}
	return nil, err
}

// One POST of call: the route's answer, its refusal as the engine's error beside it.
func (self *StorageMigrateDriver) call(ctx context.Context, call *StorageMigrateDriverRequest) (*StorageMigrateDriverAnswer, error) {
	body, err := json.Marshal(call)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.endpoint.Url+StorageStoreMigrateRoute, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if call.Method != StorageMigrateDriverMove {
		// the mover takes each act once however often it comes (takeAct), and a read changes nothing; a move is not told
		// from another
		askStoreAgain(request)
	}
	response, err := self.endpoint.Transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	answerBody, err := io.ReadAll(io.LimitReader(response.Body, self.settings.DriverAnswerMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if self.settings.DriverAnswerMaxByteCount < int64(len(answerBody)) {
		return nil, fmt.Errorf("%w: the answer is too large", ErrStorageMigrateDriverAnswer)
	}
	answer := &StorageMigrateDriverAnswer{}
	switch response.StatusCode {
	case http.StatusOK:
		if err := json.Unmarshal(answerBody, answer); err != nil {
			return nil, ErrStorageMigrateDriverAnswer
		}
	case http.StatusForbidden:
		// the store's own refusal of a peer it refuses every route reads as the route's
		return nil, ErrStorageRefused
	default:
		return nil, fmt.Errorf("%w: the route answered %d", ErrStorageMigrateDriverAnswer, response.StatusCode)
	}
	if answer.Refusal == "" {
		return answer, nil
	}
	for _, refusal := range storageMigrateDriverRefusals {
		if refusal.code == answer.Refusal {
			return answer, refusal.err
		}
	}
	return answer, fmt.Errorf("%w: refusal %q", ErrStorageMigrateDriverAnswer, answer.Refusal)
}
