//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's migration, export and import methods (§5.8's storage.*; D-CORE-22; STORAGE-814 T23; owner decision
// 816), what `ur storage migrate|export|import` sends and what a remote-mode app's Storage().Migrations(), Export and
// Import reach:
//
//	storage.migrations  plain: every migration this device's records hold, oldest id first, each with its reason,
//	                    state, the destinations it offers (choices), the device that drives it, its readmit list, its
//	                    inventory (repos, sizes, room, estimate), its clashes, each with only its choices and keep
//	                    both's name, and its progress (the repos finished and their bytes)
//	storage.export      plain: {dir}, an absolute directory. Starts the export of the store this device holds into
//	                    dir as a job and answers at once with the job. A repeat call while it runs answers its
//	                    progress; the first call after it ended answers how it ended, once; any later call starts a
//	                    new job, which resumes a killed export's directory (storage_export.go's resume)
//	storage.import      Confirm: {dir}. Checks the network's export in dir whole, writing nothing, and answers what
//	                    it holds
//	storage.migrate     Confirm: {migration, destination} starts a pending migration into destination (a holder's
//	                    sidecar_id, or hosted), which may be left out where the migration offers one store; a repeat
//	                    call resumes one a pause or a kill stopped, and approves a review the inventory asked for.
//	                    {clash, choice} answers one clash: a detected clash by its id with keep-both, merge or skip,
//	                    among its choices; a clash a repo's run raised by its repo's id, with the migration named, with
//	                    retry or skip. An act that runs the migration starts it as a job and answers at once
//	storage.pause       Confirm: {migration}, the run stopping at its next barrier
//	storage.resume      Confirm: {migration}, the run going on from its record, as a job
//
// Progress: a migration's steps raise storage events (§5.4's SidecarStorageState: the bar's count, bytes and newest
// state), and storage.migrations answers the repos finished; an export's progress is the repeat call's answer, since
// §5.4's state holds no export. The acts are the person's (D-CORE-13): the dispatch lets only a control call the
// person confirmed on /dev/tty or in an app's UI reach a Confirm method, and the engine checks the origin again. The
// refusals are answers, {refusal: {code, message}}, with section 3's STORAGE_ codes; a params error, a locked or
// unenrolled sidecar and a record that cannot be read are the rpc's.
//
// A job runs under the daemon's context, so the daemon's end stops it as a kill would, and the next call resumes it
// from its record or the export's directory. While one runs the daemon does not idle out (daemon_idle.go).
//
// Held: a device whose store another holds lists that holder's migrations beside its own, each naming the holder, and
// sends an act on one its own records do not hold to the holder over evs/store (§9.9; storage_migrate_remote.go), which
// answers the record or its refusal; storage.migrations names why the holder's are missing where it did not answer
// (holder_error). A whole move's start is refused at once, here or on the holder (storage_migrate_whole.go), but for the
// move to a Team's storage (daemon_storage_move.go).
//
// A person who has no other device left restores an export by daemon_storage_restore.go's methods.
//
// Incomplete: storage.import registers nothing as a migration source. The engine reads its sources as a store's evs
// clients, which an export is not (storage_import.go's incomplete), so the call answers the check and then
// STORAGE_REFUSED, and the bar does not rise for an import. A raised clash's retry or skip, a review's approval and a
// merge's config review are the engine's acts as built; a config merge's review approval (ApproveConfigMerge) has no
// daemon method here.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"weak"
)

// The methods.
const (
	DaemonMethodStorageMigrations = "storage.migrations"
	DaemonMethodStorageExport     = "storage.export"
	DaemonMethodStorageImport     = "storage.import"
	DaemonMethodStorageMigrate    = "storage.migrate"
	DaemonMethodStoragePause      = "storage.pause"
	DaemonMethodStorageResume     = "storage.resume"
)

// The hosted store as storage.migrate's destination names it.
const DaemonStorageDestinationHosted = "hosted"

// An export job's states.
const (
	DaemonStorageExportRunning = "running"
	DaemonStorageExportDone    = "done"
	DaemonStorageExportFailed  = "failed"
)

// The refusals' messages. None names an id or a path (I-13).
const (
	daemonStorageRefusedExportHosted   = "a hosted network's store is URnetwork's: exporting it is not built"
	daemonStorageRefusedExportHolder   = "only the device that holds the store exports it"
	daemonStorageRefusedExportElse     = "an export of this network is running into another folder"
	daemonStorageRefusedImportNotBuilt = "the export checked whole, but importing it as a migration source is not built yet"
	daemonStorageRefusedDone           = "the migration has ended"
	daemonStorageRefusedChoose         = "the migration offers more than one store: name its destination"
	daemonStorageRefusedReview         = "the migration waits for the person's review of what moves: ur storage migrate"
	daemonStorageRefusedClash          = "an answer this clash does not offer"
)

// storage.migrations's params.
type DaemonStorageMigrationsParams struct {
	Network string `json:"network,omitempty"`
}

// storage.export's and storage.import's params.
type DaemonStorageFolderParams struct {
	Network string `json:"network,omitempty"`
	// An absolute directory of this host's.
	Dir string `json:"dir"`
}

// storage.migrate's params: a migration and its destination, or a clash and its answer.
type DaemonStorageMigrateParams struct {
	Network   string `json:"network,omitempty"`
	Migration string `json:"migration,omitempty"`
	// A holder's sidecar_id, or hosted; "" where the migration offers one store.
	Destination string `json:"destination,omitempty"`
	// A detected clash's id, or the repo id of a clash a repo's run raised.
	Clash string `json:"clash,omitempty"`
	// keep-both, merge or skip for a detected clash; retry or skip for a raised one.
	Choice string `json:"choice,omitempty"`
}

// storage.pause's and storage.resume's params.
type DaemonStorageMigrationParams struct {
	Network   string `json:"network,omitempty"`
	Migration string `json:"migration"`
}

// A store as the methods name it.
type DaemonStorageStore struct {
	// hosted, island or network.
	Mode string `json:"mode"`
	// The holder's sidecar_id outside hosted.
	HolderId *Id `json:"holder_id,omitempty"`
	// The holder's config device name.
	Name string `json:"name,omitempty"`
}

// One repo of a migration's inventory.
type DaemonStorageMigrationRepo struct {
	RepoId      Id     `json:"repo_id"`
	Name        string `json:"name,omitempty"`
	Kind        string `json:"kind,omitempty"`
	ObjectCount int64  `json:"object_count"`
	ByteCount   int64  `json:"byte_count"`
	// A vault's history, counted apart.
	Vault bool `json:"vault,omitempty"`
	// Whether this device can move it, and a device that can where it cannot.
	Admin         bool   `json:"admin"`
	AdminDeviceId *Id    `json:"admin_device_id,omitempty"`
	Step          string `json:"step"`
	// Freed at the source, or left there by a skip.
	Finished    bool   `json:"finished,omitempty"`
	MismatchKey string `json:"mismatch_key,omitempty"`
	Error       string `json:"error,omitempty"`
	// Of a move to a Team's storage: nothing of it goes before it closes here, so changes to it wait for as long as all of
	// it takes. A page says so before the yes.
	WholeArrival bool `json:"whole_arrival,omitempty"`
}

// One clash of a migration, as the wizard asks it.
type DaemonStorageMigrationClash struct {
	// What storage.migrate's clash names: a detected clash's id, else the repo id of the clash its run raised.
	Clash string `json:"clash"`
	// Detection's clash (name, singleton, diverged), else one a repo's run raised (no_admin, mismatch, no_room).
	Detected   bool   `json:"detected,omitempty"`
	RepoId     Id     `json:"repo_id"`
	Reason     string `json:"reason"`
	WithRepoId *Id    `json:"with_repo_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Kind       string `json:"kind,omitempty"`
	// Only its answers: keep-both, merge, skip as its kind offers them; retry and skip for a raised one.
	Choices      []string `json:"choices"`
	KeepBothName string   `json:"keep_both_name,omitempty"`
	Choice       string   `json:"choice,omitempty"`
	// Its place in D-UI-5's order, from 1.
	Order int `json:"order,omitempty"`
	// A config merge's review (ST9): the items it offers and what the writer approved.
	Review      bool                       `json:"review,omitempty"`
	ReviewItems []*StorageConfigReviewItem `json:"review_items,omitempty"`
	Approved    []string                   `json:"approved,omitempty"`
	// It waits for an answer.
	Open  bool   `json:"open"`
	Error string `json:"error,omitempty"`
}

// One migration as storage.migrations answers it.
type DaemonStorageMigration struct {
	MigrationId Id                 `json:"migration_id"`
	Reason      string             `json:"reason"`
	State       string             `json:"state"`
	Source      DaemonStorageStore `json:"source"`
	// The destinations the person may choose from, and the one chosen.
	Choices     []DaemonStorageStore `json:"choices"`
	Destination *DaemonStorageStore  `json:"destination,omitempty"`
	// The device that drives it: this one, whose records hold it.
	Driver *Id `json:"driver,omitempty"`
	// The sidecars a merge lists for re-admission.
	Readmit []*StorageMigrateReadmit       `json:"readmit,omitempty"`
	Repos   []*DaemonStorageMigrationRepo  `json:"repos"`
	Clashes []*DaemonStorageMigrationClash `json:"clashes,omitempty"`
	// The inventory's totals, the destination's room (-1 unknown) and the estimate.
	ByteCount     int64 `json:"byte_count"`
	RoomByteCount int64 `json:"room_byte_count"`
	EstimateMs    int64 `json:"estimate_ms"`
	// The inventory asks the person's review before the copy, and whether they gave it.
	NeedsReview bool `json:"needs_review,omitempty"`
	Reviewed    bool `json:"reviewed,omitempty"`
	// Progress: the repos finished and their bytes.
	FinishedRepoCount int   `json:"finished_repo_count"`
	FinishedByteCount int64 `json:"finished_byte_count"`
	// This daemon runs an act of it now.
	Running bool   `json:"running,omitempty"`
	Error   string `json:"error,omitempty"`
	// How this daemon's last act of it that ran as a job ended, where it ended with an error the record does not hold.
	JobError string `json:"job_error,omitempty"`
	// The device whose records hold it, where that is the store's holder and not this device: its acts go there
	// (storage_migrate_remote.go).
	Holder *Id `json:"holder,omitempty"`

	// A move to a Team's storage alone (daemon_storage_move.go). Before its files: offer, account or unpaid, "" once they
	// move.
	LogStep string `json:"log_step,omitempty"`
	// What it waits for (StorageMoveWait), and the credit that is missing.
	WaitsFor    string `json:"waits_for,omitempty"`
	NeedNanoUsd int64  `json:"need_nano_usd,omitempty"`
	// The device that it asks about (waits_for removed_device), answered by storage.answer_removed_device, or the first
	// session that it waits for (session), which storage.pause_session ends, and how many there are.
	WaitsForName  string `json:"waits_for_name,omitempty"`
	WaitsForCount int    `json:"waits_for_count,omitempty"`
	// While it waits: the repo that is closed on this device, whose changes wait too, "" for none.
	ClosedName string `json:"closed_name,omitempty"`
	// The plan that the network has now, pro or team, "" for none that keeps files with our servers.
	Plan string `json:"plan,omitempty"`
	// Its stage as it stands (StorageMoveStage), and what stays on the device because it couldn't be read or compared.
	Stage         string `json:"stage,omitempty"`
	KeptByteCount int64  `json:"kept_byte_count,omitempty"`
	KeptCount     int64  `json:"kept_count,omitempty"`
	// What can't be restored from this device's trash after its change-over, what is connected again then, and what of
	// that can't deliver into the merged folders until it is.
	TrashNames      []string `json:"trash_names,omitempty"`
	ReconnectNames  []string `json:"reconnect_names,omitempty"`
	DepositingNames []string `json:"depositing_names,omitempty"`
	// Who can read this device's folders by the network's rules once they're there, and couldn't until now.
	ReaderNames []string `json:"reader_names,omitempty"`
	// What the plan keeps without credit, and what the rest of the files costs a month out of it, 0 for nothing or not
	// known.
	IncludedByteCount int64 `json:"included_byte_count,omitempty"`
	MonthNanoUsd      int64 `json:"month_nano_usd,omitempty"`
	// The repos that move, for a move whose repos another device alone can name.
	RepoCount int `json:"repo_count,omitempty"`
	// Of another device's: when our servers last heard from it in unix milliseconds, whether it is a phone, and whether
	// the person may go on without it (storage.go_on_without) and would miss changes of the network then.
	HeardAtMs   int64 `json:"heard_at,omitempty"`
	HolderPhone bool  `json:"holder_phone,omitempty"`
	Lost        bool  `json:"lost,omitempty"`
	LostChanges bool  `json:"lost_changes,omitempty"`
	// Each device that brings a storage in, this one first where it has a part.
	Devices []*StorageMoveDevice `json:"devices,omitempty"`
	// The app itself is the daemon, so the move goes on only while the app is open.
	InApp bool `json:"in_app,omitempty"`
}

// storage.migrations's reply.
type DaemonStorageMigrationsReply struct {
	Migrations []*DaemonStorageMigration `json:"migrations"`
	Refusal    *DaemonStorageRefusal     `json:"refusal,omitempty"`
	// Why the holder's migrations are missing, where another device holds this device's store and did not list them.
	HolderError string `json:"holder_error,omitempty"`
}

// storage.migrate's, storage.pause's and storage.resume's reply: the migration after the call, as its act left it or,
// for an act started as a job, as the act takes it.
type DaemonStorageMigrateReply struct {
	Migration *DaemonStorageMigration `json:"migration,omitempty"`
	Refusal   *DaemonStorageRefusal   `json:"refusal,omitempty"`
	// Beside storage.go_on_without's refusal: what can't be kept. The person's next yes names it (leave).
	Left []*DaemonStorageLeft `json:"left,omitempty"`
	// Beside the same method's refusal: the computers that have to be on first. No yes gives anything up until then.
	TurnOn []*DaemonStorageTurnOn `json:"turn_on,omitempty"`
}

// An export job as storage.export answers it.
type DaemonStorageExportJob struct {
	// The directory it writes into, as the call named it.
	Dir   string `json:"dir"`
	State string `json:"state"`
	// The export's id and its directory in Dir, once known.
	ExportId  *Id    `json:"export_id,omitempty"`
	Directory string `json:"directory,omitempty"`
	// What the snapshot has listed so far, and what this run wrote, the rest already in the folder.
	ObjectCount      int64 `json:"object_count"`
	ByteCount        int64 `json:"byte_count"`
	WrittenByteCount int64 `json:"written_byte_count"`
	KeptByteCount    int64 `json:"kept_byte_count,omitempty"`
	// A failed job's refusal, or its error's text.
	Refusal *DaemonStorageRefusal `json:"refusal,omitempty"`
	Error   string                `json:"error,omitempty"`
}

// storage.export's reply.
type DaemonStorageExportReply struct {
	Export  *DaemonStorageExportJob `json:"export,omitempty"`
	Refusal *DaemonStorageRefusal   `json:"refusal,omitempty"`
}

// What a checked export holds, as storage.import answers it.
type DaemonStorageImportCheck struct {
	// The export's directory in the folder.
	Directory   string `json:"directory"`
	NetworkId   Id     `json:"network_id"`
	ExportId    *Id    `json:"export_id,omitempty"`
	TimeMs      int64  `json:"time_ms"`
	RepoCount   int    `json:"repo_count"`
	ObjectCount uint64 `json:"object_count"`
}

// storage.import's reply: the check, and the refusal of what is not built (the file header). A refusal of the check
// itself carries no check.
type DaemonStorageImportReply struct {
	Import  *DaemonStorageImportCheck `json:"import,omitempty"`
	Refusal *DaemonStorageRefusal     `json:"refusal,omitempty"`
}

// The storage jobs a daemon runs: each network's export and restore, and each migration's act. Safe for concurrent use.
type daemonStorageJobs struct {
	// The daemon's context: its end stops every job, as a kill would.
	ctx context.Context
	// The daemon is an app's own.
	inApp bool
	// The export a job runs and the folder it writes to; tests replace them.
	export    func(ctx context.Context, running *Sidecar, folder StorageFolder, progress func(StorageExportProgress)) (*StorageExportResult, error)
	newFolder func(dir string) (StorageFolder, error)
	// The driver of the store another device holds and this device uses, with that holder, nil where this device's
	// store is its own (daemonStorageHolderDriver); tests replace it.
	holderDriver func(running *Sidecar) (*StorageMigrateDriver, Id, error)

	stateLock  sync.Mutex
	exports    map[Id]*daemonStorageExportJob
	migrations map[Id]*daemonStorageMigrationJob
	// the checks and restores of an export under way (daemon_storage_restore.go)
	restoreCount int
	// the jobs' goroutines, which wait joins
	group sync.WaitGroup
}

// One network's export job.
type daemonStorageExportJob struct {
	running *Sidecar
	wire    DaemonStorageExportJob
	// once ended, whether a call has been answered how it ended
	reported bool
}

// One migration's act running as a job, and how the last one ended.
type daemonStorageMigrationJob struct {
	running  *Sidecar
	active   bool
	jobError string
}

// Each daemon's jobs, kept beside it as the migration engine is beside its Sidecar (storage_migrate.go), so Daemon's
// own struct is unchanged.
var (
	daemonStorageJobsLock  sync.Mutex
	daemonStorageJobsByKey = map[weak.Pointer[Daemon]]*daemonStorageJobs{}
)

// daemon's jobs, made on first use.
func daemonStorageJobsOf(daemon *Daemon) *daemonStorageJobs {
	key := weak.Make(daemon)
	daemonStorageJobsLock.Lock()
	defer daemonStorageJobsLock.Unlock()
	if jobs, ok := daemonStorageJobsByKey[key]; ok {
		return jobs
	}
	ctx := daemon.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	jobs := &daemonStorageJobs{
		ctx:   ctx,
		inApp: daemon.settings != nil && daemon.settings.InApp,
		export: func(ctx context.Context, running *Sidecar, folder StorageFolder, progress func(StorageExportProgress)) (*StorageExportResult, error) {
			return running.StorageExport(ctx, folder, progress)
		},
		newFolder:    NewStorageDirFolder,
		holderDriver: daemonStorageHolderDriver,
		exports:      map[Id]*daemonStorageExportJob{},
		migrations:   map[Id]*daemonStorageMigrationJob{},
	}
	daemonStorageJobsByKey[key] = jobs
	runtime.AddCleanup(daemon, func(key weak.Pointer[Daemon]) {
		daemonStorageJobsLock.Lock()
		delete(daemonStorageJobsByKey, key)
		daemonStorageJobsLock.Unlock()
	}, key)
	return jobs
}

// Whether a storage job of this daemon's runs, which keeps it from idling out.
func (self *Daemon) storageJobsActive() bool {
	daemonStorageJobsLock.Lock()
	jobs := daemonStorageJobsByKey[weak.Make(self)]
	daemonStorageJobsLock.Unlock()
	return jobs != nil && jobs.active()
}

// Whether any job runs.
func (self *daemonStorageJobs) active() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.restoreCount {
		return true
	}
	for _, job := range self.exports {
		if job.wire.State == DaemonStorageExportRunning {
			return true
		}
	}
	for _, job := range self.migrations {
		if job.active {
			return true
		}
	}
	return false
}

// Waits for every job started so far to end.
func (self *daemonStorageJobs) wait() {
	self.group.Wait()
}

// The refusal for err from a storage act, nil for an error that is the rpc's.
func daemonStorageActRefusal(err error) *DaemonStorageRefusal {
	refusal := StorageActRefusal(err)
	if refusal == nil {
		return nil
	}
	return &DaemonStorageRefusal{Code: refusal.Code, Message: refusal.Message}
}

// A store as the methods name it.
func newDaemonStorageStore(ref StorageStoreRef) DaemonStorageStore {
	store := DaemonStorageStore{Mode: string(ref.Mode), Name: ref.Name}
	if ref.HolderId != nil {
		holderId := *ref.HolderId
		store.HolderId = &holderId
	}
	return store
}

// migration as storage.migrations answers it, driven by driverId, running whether this daemon runs an act of it.
func newDaemonStorageMigration(migration *SidecarMigration, driverId *Id, job *daemonStorageMigrationJob) *DaemonStorageMigration {
	wire := &DaemonStorageMigration{
		MigrationId:   migration.MigrationId,
		Reason:        string(migration.Reason),
		State:         string(migration.State),
		Source:        newDaemonStorageStore(migration.Source),
		Choices:       []DaemonStorageStore{},
		Readmit:       cloneStorageMigrateReadmit(migration.Readmit),
		Repos:         []*DaemonStorageMigrationRepo{},
		ByteCount:     migration.ByteCount,
		RoomByteCount: migration.RoomByteCount,
		EstimateMs:    migration.Estimate.Milliseconds(),
		NeedsReview:   migration.NeedsReview,
		Reviewed:      migration.Reviewed,
		Error:         migration.Error,
	}
	if driverId != nil {
		driver := *driverId
		wire.Driver = &driver
	}
	if job != nil {
		wire.Running, wire.JobError = job.active, job.jobError
	}
	for _, ref := range migration.Destinations {
		wire.Choices = append(wire.Choices, newDaemonStorageStore(ref))
	}
	if migration.Destination != nil {
		destination := newDaemonStorageStore(*migration.Destination)
		wire.Destination = &destination
	}
	for _, repo := range migration.Repos {
		wireRepo := &DaemonStorageMigrationRepo{
			RepoId: repo.RepoId, Name: repo.Name, ObjectCount: repo.ObjectCount, ByteCount: repo.ByteCount,
			Vault: repo.Vault, Admin: repo.Admin, AdminDeviceId: storageMigrateCloneId(repo.AdminDeviceId),
			Step: string(repo.Step), Finished: repo.Finished(), MismatchKey: repo.MismatchKey, Error: repo.Error,
			WholeArrival: repo.WholeArrival && !repo.Finished(),
		}
		if repo.Kind != 0 {
			wireRepo.Kind = repo.Kind.String()
		}
		if repo.Finished() {
			wire.FinishedRepoCount += 1
			wire.FinishedByteCount += repo.ByteCount
		}
		wire.Repos = append(wire.Repos, wireRepo)
	}
	if migration.Stage != "" {
		wire.LogStep, wire.RepoCount = migration.Stage.LogStep(), len(wire.Repos)
		wire.Stage, wire.KeptByteCount, wire.KeptCount = string(migration.Stage), migration.KeptByteCount, migration.KeptCount
		wire.TrashNames, wire.ReconnectNames, wire.DepositingNames = migration.TrashNames, migration.ReconnectNames, migration.DepositingNames
		wire.ReaderNames = migration.ReaderNames
		if migration.Stage == StorageMoveStageCleaning && migration.State == SidecarMigrationRunning {
			// everything has moved: what is left to clean here is nobody's concern
			wire.State = string(SidecarMigrationDone)
		}
	}
	for _, clash := range migration.Clashes {
		wireClash := &DaemonStorageMigrationClash{
			Clash: clash.RepoId.String(), Detected: clash.ClashId != nil, RepoId: clash.RepoId, Reason: clash.Reason,
			WithRepoId: storageMigrateCloneId(clash.WithRepoId), Name: clash.Name, Choices: []string{},
			KeepBothName: clash.KeepBothName, Choice: string(clash.Choice), Order: clash.Order, Review: clash.Review,
			ReviewItems: slices.Clone(clash.ReviewItems), Approved: slices.Clone(clash.Approved), Open: clash.Open(),
			Error: clash.Error,
		}
		if clash.ClashId != nil {
			wireClash.Clash = clash.ClashId.String()
			for _, choice := range clash.Choices {
				wireClash.Choices = append(wireClash.Choices, string(choice))
			}
		} else {
			wireClash.Choices = []string{string(SidecarMigrationRetry), string(SidecarMigrationSkip)}
		}
		if clash.Kind != 0 {
			wireClash.Kind = clash.Kind.String()
		}
		wire.Clashes = append(wire.Clashes, wireClash)
	}
	return wire
}

// The daemon's migration, export and import methods; the daemon's composition registers them with RegisterMethod
// beside DaemonStorageMethods. See the file header.
func DaemonStorageMigrateMethods(daemon *Daemon) []*DaemonMethod {
	jobs := daemonStorageJobsOf(daemon)
	return append(jobs.moveMethods(), []*DaemonMethod{
		{
			Name:    DaemonMethodStorageMigrations,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStorageMigrationsParams{}); err != nil {
					return nil, err
				}
				return jobs.listMigrations(ctx, call.Sidecar, call.NetworkId)
			},
		},
		{
			Name:    DaemonMethodStorageExport,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageFolderParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				dir, err := daemonStorageDir(params.Dir)
				if err != nil {
					return nil, err
				}
				return jobs.startExport(call.Sidecar, call.NetworkId, dir), nil
			},
		},
		{
			Name:    DaemonMethodStorageImport,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageFolderParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				dir, err := daemonStorageDir(params.Dir)
				if err != nil {
					return nil, err
				}
				return jobs.checkImport(ctx, call.Sidecar, dir, daemonStorageOrigin(call))
			},
		},
		{
			Name:    DaemonMethodStorageMigrate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageMigrateParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if reply, held, err := jobs.migrateMove(ctx, call, params); held || err != nil {
					return reply, err
				}
				return jobs.migrate(ctx, call.Sidecar, call.NetworkId, params, daemonStorageOrigin(call))
			},
		},
		{
			Name:    DaemonMethodStoragePause,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageMigrationParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return jobs.pause(ctx, call.Sidecar, call.NetworkId, params, daemonStorageOrigin(call))
			},
		},
		{
			Name:    DaemonMethodStorageResume,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageMigrationParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return jobs.resume(ctx, call.Sidecar, call.NetworkId, params, daemonStorageOrigin(call))
			},
		},
	}...)
}

// The act's origin: confirmed only for a control call the person confirmed, which Confirm alone lets through. The act
// checks it again.
func daemonStorageOrigin(call *DaemonCall) SidecarActOrigin {
	if call.Confirmed {
		return SidecarActConfirmed
	}
	return SidecarActUnconfirmed
}

// dir as a clean absolute directory; a params error for "" or a relative one, which the daemon would read against its
// own working directory rather than the caller's.
func daemonStorageDir(dir string) (string, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errDaemonStorageParams
	}
	return filepath.Clean(dir), nil
}

// running's migration engine, ErrSidecarNoIdentity before enrollment or while its store is locked.
func daemonStorageEngine(running *Sidecar) (*StorageMigrationEngine, error) {
	if running == nil {
		return nil, ErrSidecarNoIdentity
	}
	engine := running.StorageMigrations()
	if engine == nil {
		return nil, ErrSidecarNoIdentity
	}
	return engine, nil
}

// This device's sidecar_id, nil before enrollment.
func daemonStorageDriver(running *Sidecar) *Id {
	if identity := running.currentIdentity(); identity != nil {
		sidecarId := identity.SidecarId
		return &sidecarId
	}
	return nil
}

// The migration's job, nil for none or one of another Sidecar's (a network left and joined again).
func (self *daemonStorageJobs) migrationJob(running *Sidecar, migrationId Id) *daemonStorageMigrationJob {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.migrations[migrationId]
	if job == nil || job.running != running {
		return nil
	}
	copied := *job
	return &copied
}

// storage.migrations.
func (self *daemonStorageJobs) listMigrations(ctx context.Context, running *Sidecar, networkId Id) (*DaemonStorageMigrationsReply, error) {
	engine, err := daemonStorageEngine(running)
	if err != nil {
		return nil, err
	}
	migrations, err := engine.List()
	if err != nil {
		return nil, err
	}
	driverId := daemonStorageDriver(running)
	reply := &DaemonStorageMigrationsReply{Migrations: []*DaemonStorageMigration{}}
	for _, migration := range migrations {
		wire := newDaemonStorageMigration(migration, driverId, self.migrationJob(running, migration.MigrationId))
		if self.showMove(running, wire) {
			wire.Devices = running.StorageMoves().Devices(ctx, migration)
		}
		reply.Migrations = append(reply.Migrations, wire)
	}
	if elsewhere := daemonStorageMoveElsewhere(ctx, running); elsewhere != nil {
		reply.Migrations = append(reply.Migrations, elsewhere)
	}
	// a device whose store another holds shows that holder's migrations too, driven from here (§11.13.1's bar row)
	var driver *StorageMigrateDriver
	var holderId Id
	if self.holderDriver != nil {
		driver, holderId, err = self.holderDriver(running)
	}
	if err == nil && driver != nil {
		var held []*SidecarMigration
		held, err = driver.Migrations(ctx)
		for _, migration := range held {
			reply.Migrations = append(reply.Migrations, newDaemonStorageHeldMigration(migration, driverId, holderId))
		}
	}
	if err != nil {
		reply.HolderError = err.Error()
	}
	return reply, nil
}

// The driver of the store this device uses where another device holds it (storage_migrate_remote.go), nil where this
// device holds its own store or none is in use yet.
func daemonStorageHolderDriver(running *Sidecar) (*StorageMigrateDriver, Id, error) {
	identity := running.currentIdentity()
	if identity == nil {
		return nil, Id{}, nil
	}
	inUse, initialized := running.storageJoinInUse()
	if !initialized || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId == identity.SidecarId {
		return nil, Id{}, nil
	}
	driver, err := running.StorageMigrateDriverFor(inUse)
	return driver, *inUse.HolderId, err
}

// A migration the holder's records hold, as this device drives it.
func newDaemonStorageHeldMigration(migration *SidecarMigration, driverId *Id, holderId Id) *DaemonStorageMigration {
	wire := newDaemonStorageMigration(migration, driverId, nil)
	holder := holderId
	wire.Holder = &holder
	return wire
}

// The driver of the store's holder and its record find picks, for an act on a migration this device's records do not
// hold. A nil record, with no error, where this device's store is its own or the holder holds none find picks, so the
// caller answers as before.
func (self *daemonStorageJobs) heldMigration(ctx context.Context, running *Sidecar, find func(*SidecarMigration) bool) (*StorageMigrateDriver, Id, *SidecarMigration, error) {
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

// The reply to an act the holder answered: its record, or its refusal as the local act's.
func daemonStorageHeldReply(running *Sidecar, holderId Id, migration *SidecarMigration, err error) (*DaemonStorageMigrateReply, error) {
	if err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageMigrateReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	if migration == nil {
		return nil, ErrStorageMigrateDriverAnswer
	}
	return &DaemonStorageMigrateReply{Migration: newDaemonStorageHeldMigration(migration, daemonStorageDriver(running), holderId)}, nil
}

// storage.migrate of a migration the holder's records hold, as the local act would take it by its state: a pending one
// started into its destination, a clashed one with every clash answered or a paused or killed one resumed, a review
// approved; each runs as a job on the holder, which answers its record at once.
func daemonStorageHeldMigrate(ctx context.Context, running *Sidecar, driver *StorageMigrateDriver, holderId Id, held *SidecarMigration, named string, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	if held.Whole {
		return daemonStorageHeldReply(running, holderId, nil, errStorageMigrateWholeIncomplete)
	}
	migrationId := held.MigrationId
	switch held.State {
	case SidecarMigrationPending:
		destinationId, refusal, err := daemonStorageDestination(held, named)
		if err != nil || refusal != nil {
			return refusal, err
		}
		migration, err := driver.Start(ctx, migrationId, destinationId, origin)
		return daemonStorageHeldReply(running, holderId, migration, err)
	case SidecarMigrationClashed:
		if held.Destination == nil || held.openClash() {
			return daemonStorageMigrateRefused(StorageRefusalClashOpen, ErrStorageClashOpen.Error()), nil
		}
	case SidecarMigrationPaused:
		if held.NeedsReview && !held.Reviewed {
			if 0 <= held.RoomByteCount && held.RoomByteCount < held.ByteCount {
				return daemonStorageMigrateRefused(StorageRefusalNoRoom, "the destination has no room for what moves: skip or delete some of it, or choose another store"), nil
			}
			migration, err := driver.ApproveReview(ctx, migrationId, origin)
			return daemonStorageHeldReply(running, holderId, migration, err)
		}
	case SidecarMigrationRunning:
	default:
		return daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedDone), nil
	}
	migration, err := driver.Resume(ctx, migrationId, origin)
	return daemonStorageHeldReply(running, holderId, migration, err)
}

// A clash answer for a migration the holder's records hold: a detected clash by its id, or one a repo's run raised by
// its repo's id in the migration named. Nil, with no error, where no migration of the holder's holds it.
func (self *daemonStorageJobs) heldClash(ctx context.Context, running *Sidecar, migrationId *Id, clashId Id, choice SidecarMigrationResolution, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	raised := false
	driver, holderId, held, err := self.heldMigration(ctx, running, func(candidate *SidecarMigration) bool {
		if migrationId != nil && candidate.MigrationId != *migrationId {
			return false
		}
		if candidate.clash(clashId) != nil {
			return true
		}
		raised = migrationId != nil && slices.ContainsFunc(candidate.Clashes, func(clash *SidecarMigrationClash) bool {
			return clash.ClashId == nil && clash.RepoId == clashId
		})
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
	return daemonStorageHeldReply(running, holderId, migration, err)
}

// A migration's reply after a synchronous act, or the act's refusal.
func (self *daemonStorageJobs) migrateReply(running *Sidecar, migration *SidecarMigration, err error) (*DaemonStorageMigrateReply, error) {
	if err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageMigrateReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	return &DaemonStorageMigrateReply{
		Migration: newDaemonStorageMigration(migration, daemonStorageDriver(running), self.migrationJob(running, migration.MigrationId)),
	}, nil
}

// A refusal reply.
func daemonStorageMigrateRefused(code string, message string) *DaemonStorageMigrateReply {
	return &DaemonStorageMigrateReply{Refusal: &DaemonStorageRefusal{Code: code, Message: message}}
}

// Runs act as migrationId's job, under the daemon's context, and answers the migration as act takes it (taken, a copy
// the caller set as the act sets it) at once. A repeat call while the job runs answers the record as it stands.
func (self *daemonStorageJobs) runMigration(running *Sidecar, engine *StorageMigrationEngine, taken *SidecarMigration, act func(ctx context.Context) (*SidecarMigration, error)) *DaemonStorageMigrateReply {
	migrationId := taken.MigrationId
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		job := self.migrations[migrationId]
		if job != nil && job.running == running && job.active {
			return false
		}
		self.migrations[migrationId] = &daemonStorageMigrationJob{running: running, active: true}
		self.group.Add(1)
		return true
	}()
	if !started {
		current, err := engine.Get(migrationId)
		if err != nil {
			current = taken
		}
		reply, _ := self.migrateReply(running, current, nil)
		return reply
	}
	go func() {
		defer self.group.Done()
		_, err := act(self.ctx)
		jobError := ""
		// a clash that stops the run, a pause and the daemon's end are where the record says it stands, not errors
		if err != nil && !errors.Is(err, ErrStorageClashOpen) && self.ctx.Err() == nil {
			jobError = err.Error()
		}
		self.stateLock.Lock()
		if job := self.migrations[migrationId]; job != nil && job.running == running {
			job.active, job.jobError = false, jobError
		}
		self.stateLock.Unlock()
		running.StorageChanged()
	}()
	reply, _ := self.migrateReply(running, taken, nil)
	return reply
}

// storage.migrate: see the file header.
func (self *daemonStorageJobs) migrate(ctx context.Context, running *Sidecar, networkId Id, params *DaemonStorageMigrateParams, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, err := daemonStorageEngine(running)
	if err != nil {
		return nil, err
	}
	var migrationId *Id
	if params.Migration != "" {
		id, err := ParseId(params.Migration)
		if err != nil {
			return nil, errDaemonStorageParams
		}
		migrationId = &id
	}
	if params.Clash != "" {
		if params.Choice == "" || params.Destination != "" {
			return nil, errDaemonStorageParams
		}
		clashId, err := ParseId(params.Clash)
		if err != nil {
			return nil, errDaemonStorageParams
		}
		return self.answerClash(ctx, running, engine, migrationId, clashId, SidecarMigrationResolution(params.Choice), origin)
	}
	if migrationId == nil || params.Choice != "" {
		return nil, errDaemonStorageParams
	}
	migration, err := engine.Get(*migrationId)
	if errors.Is(err, ErrStorageMigrationUnknown) {
		// one the holder of the store this device uses holds: driven there (storage_migrate_remote.go)
		driver, holderId, held, heldErr := self.heldMigration(ctx, running, func(candidate *SidecarMigration) bool {
			return candidate.MigrationId == *migrationId
		})
		if heldErr != nil {
			return nil, heldErr
		}
		if held != nil {
			return daemonStorageHeldMigrate(ctx, running, driver, holderId, held, params.Destination, origin)
		}
	}
	if err != nil {
		return self.migrateReply(running, nil, err)
	}
	if job := self.migrationJob(running, *migrationId); job != nil && job.active {
		// a repeat call while its act runs
		return self.migrateReply(running, migration, nil)
	}
	if migration.Whole {
		// a whole move's run is not wired (storage_migrate_whole.go): refused at once, never answered as running
		return self.migrateReply(running, nil, errStorageMigrateWholeIncomplete)
	}
	switch migration.State {
	case SidecarMigrationPending:
		destinationId, refusal, err := daemonStorageDestination(migration, params.Destination)
		if err != nil || refusal != nil {
			return refusal, err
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
		return self.runMigration(running, engine, taken, func(ctx context.Context) (*SidecarMigration, error) {
			return engine.Start(ctx, *migrationId, destinationId, origin)
		}), nil
	case SidecarMigrationClashed:
		if migration.Destination == nil || migration.openClash() {
			return daemonStorageMigrateRefused(StorageRefusalClashOpen, ErrStorageClashOpen.Error()), nil
		}
		return self.resumeJob(running, engine, migration, origin), nil
	case SidecarMigrationPaused:
		if migration.NeedsReview && !migration.Reviewed {
			// the person reviewed what moves in the wizard: its approval
			if 0 <= migration.RoomByteCount && migration.RoomByteCount < migration.ByteCount {
				return daemonStorageMigrateRefused(StorageRefusalNoRoom, "the destination has no room for what moves: skip or delete some of it, or choose another store"), nil
			}
			taken := migration.clone()
			taken.Reviewed, taken.State = true, SidecarMigrationRunning
			return self.runMigration(running, engine, taken, func(ctx context.Context) (*SidecarMigration, error) {
				return engine.ApproveReview(ctx, *migrationId, origin)
			}), nil
		}
		return self.resumeJob(running, engine, migration, origin), nil
	case SidecarMigrationRunning:
		// a kill left it running with no act here: the repeat call resumes it
		return self.resumeJob(running, engine, migration, origin), nil
	}
	return daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedDone), nil
}

// The destination's holder for a pending migration: named (hosted, or a holder's sidecar_id among its choices), or
// the one store it offers. A refusal where it offers several and none is named, a params error for one it does not
// offer.
func daemonStorageDestination(migration *SidecarMigration, named string) (Id, *DaemonStorageMigrateReply, error) {
	holders := []Id{}
	for _, candidate := range migration.Destinations {
		if holder := storageMigrateHolder(candidate); !slices.Contains(holders, holder) {
			holders = append(holders, holder)
		}
	}
	switch named {
	case "":
		if len(holders) != 1 {
			return Id{}, daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedChoose), nil
		}
		return holders[0], nil, nil
	case DaemonStorageDestinationHosted:
		if !slices.Contains(holders, Id{}) {
			return Id{}, nil, errDaemonStorageParams
		}
		return Id{}, nil, nil
	}
	holderId, err := ParseId(named)
	if err != nil || holderId == (Id{}) || !slices.Contains(holders, holderId) {
		return Id{}, nil, errDaemonStorageParams
	}
	return holderId, nil, nil
}

// Resumes migration as a job.
func (self *daemonStorageJobs) resumeJob(running *Sidecar, engine *StorageMigrationEngine, migration *SidecarMigration, origin SidecarActOrigin) *DaemonStorageMigrateReply {
	taken := migration.clone()
	taken.State, taken.Error = SidecarMigrationRunning, ""
	migrationId := migration.MigrationId
	return self.runMigration(running, engine, taken, func(ctx context.Context) (*SidecarMigration, error) {
		return engine.Resume(ctx, migrationId, origin)
	})
}

// Answers one clash: a detected one by its id, else one a repo's run raised by its repo's id in the migration named.
// An answer that leaves another clash open is recorded at once; the last runs the migration as a job.
func (self *daemonStorageJobs) answerClash(ctx context.Context, running *Sidecar, engine *StorageMigrationEngine, migrationId *Id, clashId Id, choice SidecarMigrationResolution, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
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
	}
	if clash == nil {
		if reply, err := self.heldClash(ctx, running, migrationId, clashId, choice, origin); reply != nil || err != nil {
			return reply, err
		}
		return daemonStorageMigrateRefused(StorageRefusalRefused, ErrStorageClashChoice.Error()+": no migration holds the clash"), nil
	}
	if job := self.migrationJob(running, migration.MigrationId); job != nil && job.active {
		return daemonStorageMigrateRefused(StorageRefusalRefused, ErrStorageMigrationRunning.Error()), nil
	}
	if migration.State != SidecarMigrationClashed {
		return daemonStorageMigrateRefused(StorageRefusalRefused, fmt.Sprintf("%s: %s", ErrStorageMigrationState.Error(), migration.State)), nil
	}
	taken := migration.clone()
	takenClash := taken.clash(clashId)
	var act func(ctx context.Context) (*SidecarMigration, error)
	if clash.ClashId != nil {
		if !slices.Contains(clash.Choices, choice) || (clash.Choice != "" && clash.Choice != choice) {
			return daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedClash), nil
		}
		takenClash.Choice = choice
		act = func(ctx context.Context) (*SidecarMigration, error) {
			return engine.ResolveClash(ctx, clashId, string(choice), origin)
		}
	} else {
		if choice != SidecarMigrationRetry && choice != SidecarMigrationSkip {
			return daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedClash), nil
		}
		taken.Clashes = slices.DeleteFunc(taken.Clashes, func(raised *SidecarMigrationClash) bool {
			return raised.ClashId == nil && raised.RepoId == clashId
		})
		repoId := clashId
		act = func(ctx context.Context) (*SidecarMigration, error) {
			return engine.Resolve(ctx, migration.MigrationId, repoId, choice, origin)
		}
	}
	if taken.openClash() {
		// another clash stands, so the answer is recorded and nothing runs
		answered, err := act(ctx)
		return self.migrateReply(running, answered, err)
	}
	taken.State = SidecarMigrationRunning
	return self.runMigration(running, engine, taken, act), nil
}

// storage.pause: the run stops at its next barrier, or at once where none runs.
func (self *daemonStorageJobs) pause(ctx context.Context, running *Sidecar, networkId Id, params *DaemonStorageMigrationParams, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, err := daemonStorageEngine(running)
	if err != nil {
		return nil, err
	}
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, errDaemonStorageParams
	}
	if moves := running.StorageMoves(); moves.Holds(migrationId) {
		migration, err := moves.Pause(migrationId, origin)
		return self.moveReply(running, migration, err)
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
			return daemonStorageHeldReply(running, holderId, migration, err)
		}
	}
	return self.migrateReply(running, migration, err)
}

// storage.resume: the run goes on from its record, as a job.
func (self *daemonStorageJobs) resume(ctx context.Context, running *Sidecar, networkId Id, params *DaemonStorageMigrationParams, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	engine, err := daemonStorageEngine(running)
	if err != nil {
		return nil, err
	}
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, errDaemonStorageParams
	}
	if moves := running.StorageMoves(); moves.Holds(migrationId) {
		migration, err := moves.Resume(migrationId, origin)
		return self.moveReply(running, migration, err)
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
			if held.State == SidecarMigrationPaused && held.NeedsReview && !held.Reviewed {
				return daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedReview), nil
			}
			migration, err := driver.Resume(ctx, migrationId, origin)
			return daemonStorageHeldReply(running, holderId, migration, err)
		}
	}
	if err != nil {
		return self.migrateReply(running, nil, err)
	}
	if job := self.migrationJob(running, migrationId); job != nil && job.active {
		return self.migrateReply(running, migration, nil)
	}
	switch {
	case migration.State == SidecarMigrationPaused && migration.NeedsReview && !migration.Reviewed:
		return daemonStorageMigrateRefused(StorageRefusalRefused, daemonStorageRefusedReview), nil
	case migration.State == SidecarMigrationClashed && (migration.Destination == nil || migration.openClash()):
		return daemonStorageMigrateRefused(StorageRefusalClashOpen, ErrStorageClashOpen.Error()), nil
	case migration.State == SidecarMigrationPaused, migration.State == SidecarMigrationRunning, migration.State == SidecarMigrationClashed:
		return self.resumeJob(running, engine, migration, origin), nil
	}
	return daemonStorageMigrateRefused(StorageRefusalRefused, fmt.Sprintf("%s: %s", ErrStorageMigrationState.Error(), migration.State)), nil
}

// storage.export: see the file header.
func (self *daemonStorageJobs) startExport(running *Sidecar, networkId Id, dir string) *DaemonStorageExportReply {
	self.stateLock.Lock()
	job := self.exports[networkId]
	if job != nil && job.running != running {
		job = nil
	}
	switch {
	case job != nil && job.wire.State == DaemonStorageExportRunning:
		self.stateLock.Unlock()
		if job.wire.Dir != dir {
			return &DaemonStorageExportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: daemonStorageRefusedExportElse}}
		}
		return self.exportReply(networkId)
	case job != nil && !job.reported && job.wire.Dir == dir:
		job.reported = true
		self.stateLock.Unlock()
		return self.exportReply(networkId)
	}
	self.stateLock.Unlock()
	// only the holder writes the export: refused at once, before any job
	state := running.StorageStatus()
	switch {
	case state.Mode == string(StorageModeHosted):
		return &DaemonStorageExportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: daemonStorageRefusedExportHosted}}
	case !state.HolderThis:
		return &DaemonStorageExportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalNotDriver, Message: daemonStorageRefusedExportHolder}}
	}
	folder, err := self.newFolder(dir)
	if err != nil {
		return &DaemonStorageExportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalFolder, Message: err.Error()}}
	}
	self.stateLock.Lock()
	if held := self.exports[networkId]; held != nil && held.running == running && held.wire.State == DaemonStorageExportRunning {
		// another call started one meanwhile
		self.stateLock.Unlock()
		if held.wire.Dir != dir {
			return &DaemonStorageExportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: daemonStorageRefusedExportElse}}
		}
		return self.exportReply(networkId)
	}
	job = &daemonStorageExportJob{running: running, wire: DaemonStorageExportJob{Dir: dir, State: DaemonStorageExportRunning}}
	self.exports[networkId] = job
	self.group.Add(1)
	self.stateLock.Unlock()
	go func() {
		defer self.group.Done()
		result, err := self.export(self.ctx, running, folder, func(progress StorageExportProgress) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			exportId := progress.ExportId
			job.wire.ExportId = &exportId
			job.wire.ObjectCount, job.wire.ByteCount = progress.ObjectCount, progress.ByteCount
			job.wire.WrittenByteCount = progress.WrittenByteCount
		})
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err != nil {
			job.wire.State = DaemonStorageExportFailed
			if refusal := daemonStorageActRefusal(err); refusal != nil {
				job.wire.Refusal = refusal
			} else {
				job.wire.Error = err.Error()
			}
			return
		}
		job.wire.State = DaemonStorageExportDone
		exportId := result.ExportId
		job.wire.ExportId = &exportId
		job.wire.Directory = result.Directory
		job.wire.WrittenByteCount, job.wire.KeptByteCount = result.WrittenByteCount, result.KeptByteCount
	}()
	return self.exportReply(networkId)
}

// The network's export job as it stands.
func (self *daemonStorageJobs) exportReply(networkId Id) *DaemonStorageExportReply {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.exports[networkId]
	if job == nil {
		return &DaemonStorageExportReply{}
	}
	wire := job.wire
	if job.wire.ExportId != nil {
		exportId := *job.wire.ExportId
		wire.ExportId = &exportId
	}
	if job.wire.Refusal != nil {
		refusal := *job.wire.Refusal
		wire.Refusal = &refusal
	}
	if wire.State != DaemonStorageExportRunning {
		job.reported = true
	}
	return &DaemonStorageExportReply{Export: &wire}
}

// storage.import: the export in dir checked whole, writing nothing; then the refusal of what is not built.
func (self *daemonStorageJobs) checkImport(ctx context.Context, running *Sidecar, dir string, origin SidecarActOrigin) (*DaemonStorageImportReply, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	folder, err := self.newFolder(dir)
	if err != nil {
		return &DaemonStorageImportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalFolder, Message: err.Error()}}, nil
	}
	offer, err := running.StorageImport(ctx, folder, origin)
	if err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageImportReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	defer offer.Reader.Close()
	manifest := offer.Reader.Manifest()
	check := &DaemonStorageImportCheck{
		Directory:   offer.Reader.Directory(),
		NetworkId:   offer.Reader.NetworkId(),
		TimeMs:      manifest.GetTimeMs(),
		RepoCount:   len(manifest.GetRepos()),
		ObjectCount: manifest.GetObjectCount(),
	}
	if exportId, err := IdFromBytes(manifest.GetExportId()); err == nil {
		check.ExportId = &exportId
	}
	return &DaemonStorageImportReply{
		Import:  check,
		Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: daemonStorageRefusedImportNotBuilt},
	}, nil
}
