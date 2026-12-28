//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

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
//	storage.import      Confirm: {dir}. Checks the network's export in dir whole, writing nothing, then restores the
//	                    store of another log it holds beside this device's own, and answers what it holds and what
//	                    the store waits for; or {give_up}, which deletes that store again. It runs as long as the
//	                    export is large, until its caller goes (DaemonMethod's Long); a repeat call goes on from there
//	storage.migrate     Confirm: {migration, destination} starts a pending migration into destination (a holder's
//	                    sidecar_id, or hosted), which may be left out where the migration offers one store; a repeat
//	                    call resumes one a pause or a kill stopped, and approves a review the inventory asked for.
//	                    {clash, choice} answers one clash: a detected clash by its id with keep-both, merge or skip,
//	                    among its choices; a clash a repo's run raised by its repo's id, with the migration named, with
//	                    retry or skip, or take where a whole move offers it. An act that runs the migration starts it
//	                    as a job and answers at once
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
// Incomplete: an export of the very log this device's store has is checked, and answered STORAGE_REFUSED, since nothing
// brings it back over the store in use.

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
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
const DaemonStorageDestinationHosted = StorageDestinationHosted

// An export job's states.
const (
	DaemonStorageExportRunning = "running"
	DaemonStorageExportDone    = "done"
	DaemonStorageExportFailed  = "failed"
)

// The refusals' messages. None names an id or a path (I-13).
const (
	daemonStorageRefusedExportHosted = "your network's storage is on our servers, so there is no store to export. To save everything as files, take everything out: ur takeout <folder>"
	daemonStorageRefusedExportHolder = "another device holds this storage: export it there"
	daemonStorageRefusedExportElse   = "an export of this network is running into another folder"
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

// storage.import's params: the folder the export is in, or the giving up of the store an earlier import brought back.
type DaemonStorageImportParams struct {
	Network string `json:"network,omitempty"`
	// An absolute directory of this host's; "" with GiveUp.
	Dir    string `json:"dir,omitempty"`
	GiveUp bool   `json:"give_up,omitempty"`
}

// storage.migrate's params: a migration and its destination, or a clash and its answer.
type DaemonStorageMigrateParams struct {
	Network   string `json:"network,omitempty"`
	Migration string `json:"migration,omitempty"`
	// A holder's sidecar_id, or hosted; "" where the migration offers one store.
	Destination string `json:"destination,omitempty"`
	// The place's ends_ms as the person was shown it and confirmed it by itself, 0 for a place without one.
	EndsMs int64 `json:"ends_ms,omitempty"`
	// A detected clash's id, or the repo id of a clash a repo's run raised.
	Clash string `json:"clash,omitempty"`
	// keep-both, merge or skip for a detected clash; retry, skip or an offered take for a raised one.
	Choice string `json:"choice,omitempty"`
	// The answer to a clash's review of settings, in place of a choice: the ids of the review_items to sign, none for none.
	Approve  bool     `json:"approve,omitempty"`
	Approved []string `json:"approved,omitempty"`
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
	Admin         bool `json:"admin"`
	AdminDeviceId *Id  `json:"admin_device_id,omitempty"`
	// Another device of the person's made it, and the move's start makes this one an admin of it too, for good.
	JoinsAdmins bool   `json:"joins_admins,omitempty"`
	Step        string `json:"step"`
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
	// Detection's clash (name, singleton, diverged), else one a repo's run raised (no_admin, mismatch, no_room, refused).
	Detected   bool   `json:"detected,omitempty"`
	RepoId     Id     `json:"repo_id"`
	Reason     string `json:"reason"`
	WithRepoId *Id    `json:"with_repo_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Kind       string `json:"kind,omitempty"`
	// Only its answers: keep-both, merge, skip as its kind offers them; retry and skip for a raised one.
	Choices      []string `json:"choices"`
	KeepBothName string   `json:"keep_both_name,omitempty"`
	// keep-both gives that name to the destination's repo, and the one that moves keeps its own.
	KeepBothHeld bool   `json:"keep_both_held,omitempty"`
	Choice       string `json:"choice,omitempty"`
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
	// What a removal of the store indexer does, for the person before its start: what moves, what each other device
	// keeps and loses, and what stays readable (StoreRemovalNotice). None for any other migration.
	Notice []string `json:"notice,omitempty"`
	// The sidecars a merge lists for re-admission.
	Readmit []*StorageMigrateReadmit       `json:"readmit,omitempty"`
	Repos   []*DaemonStorageMigrationRepo  `json:"repos"`
	Clashes []*DaemonStorageMigrationClash `json:"clashes,omitempty"`
	// The inventory's totals, the destination's room (-1 unknown) and the time left, the inventory's estimate until a
	// repo's copy ended.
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

	// A move that the person chose, home from our servers or to another device (daemon_storage_home.go): which way it
	// goes, what is done now, and whether storage.cancel_move takes it back.
	Direction string `json:"direction,omitempty"`
	Phase     string `json:"phase,omitempty"`
	CanCancel bool   `json:"can_cancel,omitempty"`
	// Once the storage is on this device it goes on to our servers by itself (storage_home.go).
	ThenUp bool `json:"then_up,omitempty"`
	// Why a move into an enclave stopped (StorageEnclaveStopped).
	StoppedCode string `json:"stopped_code,omitempty"`
	// Whose folders a move leaves where they are, until a device of theirs has moved them (owner decision 1619).
	Stays []*StorageStaysMember `json:"stays,omitempty"`
	// When our servers delete what a move from them leaves, nil where no day is set.
	StaysDeleteTime *time.Time `json:"stays_delete_time,omitempty"`
	// An offered move up makes this device an admin of what the person's other devices made.
	JoinsAdmins bool `json:"joins_admins,omitempty"`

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
	// What going on without it does to its app: a DeviceSignOut* value (StorageMoves.LostSignOut).
	SignOut string `json:"sign_out,omitempty"`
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
	// Done: what the storage's disk didn't give any more, and isn't in the export.
	LeftOut []*StorageLeftOut `json:"left_out,omitempty"`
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
	// The export's directory in the folder, "" where the folder is the export's own directory.
	Directory   string `json:"directory"`
	NetworkId   Id     `json:"network_id"`
	ExportId    *Id    `json:"export_id,omitempty"`
	TimeMs      int64  `json:"time_ms"`
	RepoCount   int    `json:"repo_count"`
	ObjectCount uint64 `json:"object_count"`
	// what the storage's disk didn't give when the export was made, and isn't in it: how many objects, and what they are as far
	// as it names them
	LeftOutCount uint64            `json:"left_out_count,omitempty"`
	LeftOut      []*StorageLeftOut `json:"left_out,omitempty"`
}

// storage.import's reply: the check, or its refusal, as of what cannot be brought back here. A refusal of the check
// itself carries no check.
type DaemonStorageImportReply struct {
	Import *DaemonStorageImportCheck `json:"import,omitempty"`
	// What the store it brought back waits for (SidecarStorageState.Restored): the 12 words.
	Restored string                `json:"restored,omitempty"`
	Refusal  *DaemonStorageRefusal `json:"refusal,omitempty"`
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
	// The migrations' acts and their jobs, which an app host runs by the same rules (storage_migrate_jobs.go).
	*StorageMigrationJobs

	stateLock sync.Mutex
	exports   map[Id]*daemonStorageExportJob
	// the checks and restores of an export and the takeouts under way (hold)
	heldCount int
	// the goroutines of the exports and of what hold counts, which wait joins
	group sync.WaitGroup
}

// One network's export job.
type daemonStorageExportJob struct {
	running *Sidecar
	wire    DaemonStorageExportJob
	// once ended, whether a call has been answered how it ended
	reported bool
}

// Each daemon's jobs, kept beside it so Daemon's own struct is unchanged: a process has one daemon, for its life.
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
		newFolder:            NewStorageDirFolder,
		StorageMigrationJobs: NewStorageMigrationJobs(ctx, nil),
		exports:              map[Id]*daemonStorageExportJob{},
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
	if 0 < self.heldCount {
		return true
	}
	for _, job := range self.exports {
		if job.wire.State == DaemonStorageExportRunning {
			return true
		}
	}
	return self.JobsActive()
}

// Waits for every job started so far to end.
func (self *daemonStorageJobs) wait() {
	self.group.Wait()
	self.WaitJobs()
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

// A migration as storage.migrations answers it, driven by driverId.
func newDaemonStorageMigration(state *StorageMigrationJobState, driverId *Id) *DaemonStorageMigration {
	migration := state.Migration
	wire := &DaemonStorageMigration{
		MigrationId:   migration.MigrationId,
		Reason:        string(migration.Reason),
		State:         string(migration.State),
		Source:        newDaemonStorageStore(migration.Source),
		Choices:       []DaemonStorageStore{},
		Notice:        StoreRemovalNotice(migration),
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
	wire.Running, wire.JobError = state.Running, state.JobError
	if state.HolderId != nil {
		holderId := *state.HolderId
		wire.Holder = &holderId
	}
	for _, ref := range migration.Destinations {
		wire.Choices = append(wire.Choices, newDaemonStorageStore(ref))
	}
	if migration.Destination != nil {
		destination := newDaemonStorageStore(*migration.Destination)
		wire.Destination = &destination
	}
	for _, repo := range migration.MovingRepos() {
		wireRepo := &DaemonStorageMigrationRepo{
			RepoId: repo.RepoId, Name: repo.Name, ObjectCount: repo.ObjectCount, ByteCount: repo.ByteCount,
			Vault: repo.Vault, Admin: repo.Movable(), AdminDeviceId: storageMigrateCloneId(repo.AdminDeviceId), JoinsAdmins: repo.JoinsAdmins(),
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
			KeepBothName: clash.KeepBothName, KeepBothHeld: clash.KeepBothHeld, Choice: string(clash.Choice), Order: clash.Order, Review: clash.Review,
			ReviewItems: slices.Clone(clash.ReviewItems), Approved: slices.Clone(clash.Approved), Open: clash.Open(),
			Error: clash.Error,
		}
		if clash.ClashId != nil {
			wireClash.Clash = clash.ClashId.String()
		}
		for _, choice := range clash.Answers() {
			wireClash.Choices = append(wireClash.Choices, string(choice))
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
				return jobs.listMigrations(ctx, call.Sidecar)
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
			// every object is read before the first is restored, and a check cut short starts over at the next import
			Long: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageImportParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if params.GiveUp {
					return jobs.giveUpImport(ctx, call.Sidecar, daemonStorageOrigin(call))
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
				return jobs.migrate(ctx, call.Sidecar, params, daemonStorageOrigin(call))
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
				return jobs.migrationAct(ctx, call.Sidecar, params, jobs.Pause, (*StorageMoves).Pause, daemonStorageOrigin(call))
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
				return jobs.migrationAct(ctx, call.Sidecar, params, jobs.Resume, (*StorageMoves).Resume, daemonStorageOrigin(call))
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

// This device's sidecar_id, nil before enrollment.
func daemonStorageDriver(running *Sidecar) *Id {
	if identity := running.currentIdentity(); identity != nil {
		sidecarId := identity.SidecarId
		return &sidecarId
	}
	return nil
}

// storage.migrations.
func (self *daemonStorageJobs) listMigrations(ctx context.Context, running *Sidecar) (*DaemonStorageMigrationsReply, error) {
	list, err := self.List(ctx, running)
	if err != nil {
		return nil, err
	}
	driverId := daemonStorageDriver(running)
	reply := &DaemonStorageMigrationsReply{Migrations: []*DaemonStorageMigration{}, HolderError: list.HolderError}
	for _, state := range list.Migrations {
		wire := newDaemonStorageMigration(state, driverId)
		if state.HolderId == nil {
			self.showHome(running, state.Migration, wire)
			if self.showMove(running, wire) {
				wire.Devices = running.StorageMoves().Devices(ctx, state.Migration)
			}
		}
		reply.Migrations = append(reply.Migrations, wire)
	}
	if elsewhere := daemonStorageMoveElsewhere(ctx, running); elsewhere != nil {
		reply.Migrations = append(reply.Migrations, elsewhere)
	}
	return reply, nil
}

// An act's reply: the migration after it, its refusal, or the rpc's error.
func daemonStorageMigrateReply(running *Sidecar, state *StorageMigrationJobState, err error) (*DaemonStorageMigrateReply, error) {
	if errors.Is(err, ErrStorageMigrateParams) {
		return nil, errDaemonStorageParams
	}
	if err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageMigrateReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	return &DaemonStorageMigrateReply{Migration: newDaemonStorageMigration(state, daemonStorageDriver(running))}, nil
}

// storage.migrate: see the file header.
func (self *daemonStorageJobs) migrate(ctx context.Context, running *Sidecar, params *DaemonStorageMigrateParams, origin SidecarActOrigin) (*DaemonStorageMigrateReply, error) {
	act := &StorageMigrateParams{
		Destination: params.Destination, Choice: SidecarMigrationResolution(params.Choice), Approve: params.Approve, Approved: params.Approved,
	}
	for _, named := range []struct {
		text string
		id   **Id
	}{{text: params.Migration, id: &act.MigrationId}, {text: params.Clash, id: &act.ClashId}} {
		if named.text == "" {
			continue
		}
		id, err := ParseId(named.text)
		if err != nil {
			return nil, errDaemonStorageParams
		}
		*named.id = &id
	}
	state, err := self.Migrate(ctx, running, act, origin)
	return daemonStorageMigrateReply(running, state, err)
}

// storage.pause and storage.resume: moveAct on a move that StorageMoves drives here (to a Team's storage, home, or to
// another device), act on every other migration named.
func (self *daemonStorageJobs) migrationAct(
	ctx context.Context,
	running *Sidecar,
	params *DaemonStorageMigrationParams,
	act func(ctx context.Context, running *Sidecar, migrationId Id, origin SidecarActOrigin) (*StorageMigrationJobState, error),
	moveAct func(moves *StorageMoves, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error),
	origin SidecarActOrigin,
) (*DaemonStorageMigrateReply, error) {
	migrationId, err := ParseId(params.Migration)
	if err != nil {
		return nil, errDaemonStorageParams
	}
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	if moves := running.StorageMoves(); moves.HoldsHome(migrationId) {
		migration, err := moveAct(moves, migrationId, origin)
		return self.homeReply(running, migration, err)
	}
	if moves := running.StorageMoves(); moves.Holds(migrationId) {
		migration, err := moveAct(moves, migrationId, origin)
		return self.moveReply(running, migration, err)
	}
	state, err := act(ctx, running, migrationId, origin)
	return daemonStorageMigrateReply(running, state, err)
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
	// the network's store another device holds is read through its holder, which judges this device; a hosted store and
	// another device's island have no export here, refused at once, before any job
	state := running.StorageStatus()
	switch {
	case state.Mode == string(StorageModeHosted):
		return &DaemonStorageExportReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: daemonStorageRefusedExportHosted}}
	case !state.HolderThis && state.Mode != string(StorageModeNetwork):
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
		job.wire.LeftOut = result.LeftOut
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

// storage.import: the export in dir checked whole, writing nothing; then, on a device that keeps an island of its own or
// uses the network's store, the store of another log it holds restored beside that one (storage_restore.go). An export of
// the store in use goes to the page "Bring files back" (storage_bring_back.go), picked there.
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

		LeftOutCount: manifest.GetLeftOutCount(), LeftOut: storageLeftOutOf(manifest.GetLeftOutKeys()),
	}
	running.nameStorageLeftOut(check.LeftOut)
	if offer.Reader.IsItsFolder() {
		check.Directory = ""
	}
	if exportId, err := IdFromBytes(manifest.GetExportId()); err == nil {
		check.ExportId = &exportId
	}
	if !offer.AnotherLog {
		// what of it is missing here is chosen on its page, whose check reads the folder itself
		err := running.ActOnStorageBringBack(ctx, &StorageBringBackAct{Act: StorageBringBackActCheck, Folder: folder}, origin)
		if err != nil {
			if refusal := daemonStorageActRefusal(err); refusal != nil {
				return &DaemonStorageImportReply{Import: check, Refusal: refusal}, nil
			}
			return nil, err
		}
		return &DaemonStorageImportReply{Import: check}, nil
	}
	if err := running.StorageRestoreExport(ctx, offer, origin); err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageImportReply{Import: check, Refusal: refusal}, nil
		}
		return nil, err
	}
	return &DaemonStorageImportReply{Import: check, Restored: running.StorageStatus().Restored}, nil
}

// storage.import with give_up: the store an earlier import brought back is deleted, its export untouched.
func (self *daemonStorageJobs) giveUpImport(ctx context.Context, running *Sidecar, origin SidecarActOrigin) (*DaemonStorageImportReply, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	if err := running.StorageRestoreGiveUp(ctx, origin); err != nil {
		if refusal := daemonStorageActRefusal(err); refusal != nil {
			return &DaemonStorageImportReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	return &DaemonStorageImportReply{}, nil
}
