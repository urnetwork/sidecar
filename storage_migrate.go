// The migration engine (STORAGE-814 T19; §11.13.1's moves, driver, inventory, copy, verify, resume and bar rows;
// §11.12's Migration; D-EVS-77, D-EVS-80, R-EVS-30; owner decisions 816 and 817): a store's repos moved between an
// island and the hosted store, each way, by this device, which at M2 is both the driver and the mover.
//
//	inventory  each repo's objects and bytes from the source's list route, the destination's room, the admin check
//	           naming a device that can, a vault's history apart, and the time estimate (storage_migrate_inventory.go)
//	copy       the destination placed arriving under the migration, then rounds of the source's history into this
//	           device's mirror and from it through POST .../migrate (ERASEs first, history in version order, slots
//	           last), the cut-over to moving, and a final round, so a write taken mid-run moves before the free
//	           (storage_migrate_copy.go)
//	verify     the destination's objects against the source's list by SHA-256; a mismatch stops that repo naming the
//	           object, the source moved back to active and untouched; then activate, the source moved, and its
//	           objects freed by the source's shred (storage_migrate_verify.go)
//	resume     every step recorded in migrate/ before the next starts, every destination write create-once with equal
//	           bytes done, so a kill at any barrier runs again from the record (storage_migrate_record.go)
//	bar        Pending(): the repos of every migration not done, which the apps show as the storage bar
//	           (storage_migrate_pending.go)
//	clash      after the inventory and before any repo moves, each source repo that meets one of the destination's
//	           (its kind and display name, a singleton, or its id) is a clash, asked one at a time in D-UI-5's order
//	           with its kind's choices; each answer is recorded before its effect, and nothing moves until every
//	           clash is answered (storage_migrate_clash.go); merge by kind is the registry's
//	           (storage_migrate_merge.go)
//	same id    a repo the destination holds by id moves only the versions past the destination's head where its
//	           history extends it, nothing where it is a prefix, and is a clash where it diverged, whose merge writes
//	           its later versions as a write queue would (storage_migrate_replay.go; D-TEST-20)
//
// Only a person's confirmed act starts, resolves, pauses, resumes or approves a migration; an MCP tool's, a hook's or
// an unconfirmed control call is ErrStorageRefused. Nothing here holds an object whole: lists are paged, segments
// stream through the mirror (owner decision 814), and verification compares the services' hashes.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// An act no person confirmed: storage, migration, pairing and cloud acts are the person's (owner decision 816).
	ErrStorageRefused = errors.New("storage: a person's confirmed act alone does this")
	// No migration of that id.
	ErrStorageMigrationUnknown = errors.New("storage: no such migration")
	// The migration is not in a state the call takes.
	ErrStorageMigrationState = errors.New("storage: the migration is not in a state that takes this")
	// The migration's run is under way in this process.
	ErrStorageMigrationRunning = errors.New("storage: the migration is running")
	// A part this track does not build, failing closed.
	ErrStorageMigrationIncomplete = errors.New("storage: this migration step is not built")
	// A clash waits for the person's answer: §18's STORAGE_CLASH_OPEN, which Start answers until every clash is
	// answered.
	ErrStorageClashOpen = errors.New("storage: a clash waits for an answer")
	// An answer the clash does not offer (keep both of a singleton, merge of a kind with none), another answer than
	// the one recorded, or a clash no migration holds.
	ErrStorageClashChoice = errors.New("storage: not one of the clash's choices")
)

// Why a migration exists (§18's SidecarMigration.reason).
type SidecarMigrationReason string

const (
	SidecarMigrationDesignated    SidecarMigrationReason = "designated"
	SidecarMigrationUpgrade       SidecarMigrationReason = "upgrade"
	SidecarMigrationDowngrade     SidecarMigrationReason = "downgrade"
	SidecarMigrationLapse         SidecarMigrationReason = "lapse"
	SidecarMigrationStoreMoved    SidecarMigrationReason = "store_moved"
	SidecarMigrationStoreRemoved  SidecarMigrationReason = "store_removed"
	SidecarMigrationHolderStopped SidecarMigrationReason = "holder_stopped"
	SidecarMigrationHolderLost    SidecarMigrationReason = "holder_lost"
	SidecarMigrationImport        SidecarMigrationReason = "import"
)

// Whether reason is one §18 names.
func (self SidecarMigrationReason) Valid() bool {
	switch self {
	case SidecarMigrationDesignated, SidecarMigrationUpgrade, SidecarMigrationDowngrade, SidecarMigrationLapse,
		SidecarMigrationStoreMoved, SidecarMigrationStoreRemoved, SidecarMigrationHolderStopped, SidecarMigrationHolderLost,
		SidecarMigrationImport:
		return true
	}
	return false
}

// A migration's state (§18's SidecarMigration.state).
type SidecarMigrationState string

const (
	SidecarMigrationPending SidecarMigrationState = "pending"
	SidecarMigrationClashed SidecarMigrationState = "clash"
	SidecarMigrationRunning SidecarMigrationState = "running"
	SidecarMigrationPaused  SidecarMigrationState = "paused"
	SidecarMigrationDone    SidecarMigrationState = "done"
	SidecarMigrationFailed  SidecarMigrationState = "failed"
)

// One repo's step, recorded before the next starts.
type SidecarMigrationStep string

const (
	SidecarMigrationStepNone        SidecarMigrationStep = ""
	SidecarMigrationStepInventoried SidecarMigrationStep = "inventoried"
	SidecarMigrationStepPlaced      SidecarMigrationStep = "placed"
	SidecarMigrationStepCopied      SidecarMigrationStep = "copied"
	SidecarMigrationStepCut         SidecarMigrationStep = "cut"
	SidecarMigrationStepFinal       SidecarMigrationStep = "final"
	SidecarMigrationStepVerified    SidecarMigrationStep = "verified"
	SidecarMigrationStepActivated   SidecarMigrationStep = "activated"
	SidecarMigrationStepFreed       SidecarMigrationStep = "freed"
	// A repo the person chose to leave where it is (a clash's skip): never cut over, never freed.
	SidecarMigrationStepSkipped SidecarMigrationStep = "skipped"
	// Keep both's display name given the source's repo, before its place (storage_migrate_copy.go).
	SidecarMigrationStepRenamed SidecarMigrationStep = "renamed"
	// A merge's writes, or a same-id repo's later versions, in the destination's repo, before the source's free.
	SidecarMigrationStepMerged SidecarMigrationStep = "merged"
	// A config merge waiting for a config writer's review (ST9): only that repo waits.
	SidecarMigrationStepReview SidecarMigrationStep = "review"
	// A same-id repo's meeting judged again after its cut, which nothing past it takes, and its forks recorded
	// (storage_migrate_clash.go's refork).
	SidecarMigrationStepForked SidecarMigrationStep = "forked"
	// A refused clash answer whose source still needs to be restored to active.
	SidecarMigrationStepReopening SidecarMigrationStep = "reopening"
)

// The barriers a test stops a run at (§11.13.1's resume row): after the inventory, each copy, each verification,
// between a repo's last verification and its free, and mid-free.
type StorageMigrateBarrier string

const (
	StorageMigrateBarrierInventory StorageMigrateBarrier = "inventory"
	StorageMigrateBarrierCopy      StorageMigrateBarrier = "copy"
	StorageMigrateBarrierFinal     StorageMigrateBarrier = "final"
	StorageMigrateBarrierVerify    StorageMigrateBarrier = "verify"
	StorageMigrateBarrierActivate  StorageMigrateBarrier = "activate"
	StorageMigrateBarrierFree      StorageMigrateBarrier = "free"
	// After the clashes' detection is recorded, after an answer is recorded and before its effect (FS-133's kill
	// between a choice and its effect), and after a merge's writes, before the source's free.
	StorageMigrateBarrierDetect  StorageMigrateBarrier = "detect"
	StorageMigrateBarrierResolve StorageMigrateBarrier = "resolve"
	StorageMigrateBarrierMerge   StorageMigrateBarrier = "merge"
	// After restoring the source to active and before recording completion of the reopen.
	StorageMigrateBarrierReopen StorageMigrateBarrier = "reopen"
)

// One repo of a migration (§18's SidecarMigrationRepo).
type SidecarMigrationRepo struct {
	RepoId Id `json:"repo_id"`
	// Its display name and kind, as the Repos function knows them: what a clash is detected by. A repo with neither
	// is matched by its id alone.
	Name string            `json:"name,omitempty"`
	Kind protocol.RepoKind `json:"kind,omitempty"`
	// An owner-bound kind's owner, which a member's singletons are one each of (vault, agents, mailbox), and a group
	// inbox's reported address, which is checked against signed mailcfg history at detection.
	OwnerId *Id    `json:"owner_id,omitempty"`
	Address string `json:"address,omitempty"`
	// The canonical address of a signed group inbox, after verifying its mailcfg record in this store.
	GroupAddress string `json:"group_address,omitempty"`
	// The repo's clash, nil for none (§18).
	ClashId *Id `json:"clash_id,omitempty"`
	// How a repo the destination holds by id meets it (D-TEST-20), "" where the destination holds none, and each ref's
	// fork as detection found it, which the replay writes from.
	SameId StorageMigrateSameId  `json:"same_id,omitempty"`
	Forks  []*StorageMigrateFork `json:"forks,omitempty"`
	// The source's objects and bytes, from its list route.
	ObjectCount int64 `json:"object_count"`
	ByteCount   int64 `json:"byte_count"`
	// A vault's history counted apart (§11.13.1's inventory row): its objects under its erasure ref's slots.
	Vault bool `json:"vault,omitempty"`
	// A mail repo, which a downgrade's whole move takes first (storage_migrate_whole.go).
	Mail bool `json:"mail,omitempty"`
	// The admin check: whether this device can move the repo, and a device that can where it cannot.
	Admin         bool                 `json:"admin"`
	AdminDeviceId *Id                  `json:"admin_device_id,omitempty"`
	Step          SidecarMigrationStep `json:"step"`
	// The object a verification found missing or different, which stopped this repo with its source untouched.
	MismatchKey string `json:"mismatch_key,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Whether the repo is past its free or left where it is.
func (self *SidecarMigrationRepo) Finished() bool {
	return self.Step == SidecarMigrationStepFreed || self.Step == SidecarMigrationStepSkipped
}

// What stops a migration until the person resolves it (§18's SidecarMigrationClash): a detected clash, which carries
// its id, choices and answer, or one a repo's run raised (no_admin, mismatch, no_room), which carries neither and
// which Resolve answers by repo with retry or skip.
type SidecarMigrationClash struct {
	ClashId *Id    `json:"clash_id,omitempty"`
	RepoId  Id     `json:"repo_id"`
	Reason  string `json:"reason"`
	// The destination's repo it meets, the source's own id for a same-id clash.
	WithRepoId *Id    `json:"with_repo_id,omitempty"`
	Name       string `json:"name,omitempty"`
	// The wizard's merge kind. A signed group inbox's merge kind is mailbox.
	Kind protocol.RepoKind `json:"kind,omitempty"`
	// keep-both, merge, skip, as the kind offers them (storage_migrate_clash.go), and keep both's display name.
	Choices      []SidecarMigrationResolution `json:"choices,omitempty"`
	KeepBothName string                       `json:"keep_both_name,omitempty"`
	// "" until answered, recorded before its effect.
	Choice SidecarMigrationResolution `json:"choice,omitempty"`
	// Its place in D-UI-5's order, from 1: what the wizard's "2 of 5" counts.
	Order int `json:"order,omitempty"`
	// A config merge waiting for a config writer's review (ST9), the items it offers and what the writer approved.
	Review      bool                       `json:"review,omitempty"`
	ReviewItems []*StorageConfigReviewItem `json:"review_items,omitempty"`
	Approved    []string                   `json:"approved,omitempty"`
	Reviewed    bool                       `json:"reviewed,omitempty"`
	// Why an answer's effect reopened the clash: a merge that refused, its choice taken away.
	Error string `json:"error,omitempty"`
}

// Whether the clash waits for an answer: a raised one until Resolve takes it away, a detected one until answered, and
// a config merge until its review is approved.
func (self *SidecarMigrationClash) Open() bool {
	return self.ClashId == nil || self.Choice == "" || self.Review
}

// The clash reasons the engine raises.
const (
	SidecarMigrationClashNoAdmin  = "no_admin"
	SidecarMigrationClashMismatch = "mismatch"
	SidecarMigrationClashNoRoom   = "no_room"
	// Detection's (storage_migrate_clash.go): a repo of the destination's of the same kind and display name, a
	// singleton the destination holds its one of, and a repo the destination holds by id whose history diverged.
	SidecarMigrationClashName      = "name"
	SidecarMigrationClashSingleton = "singleton"
	SidecarMigrationClashDiverged  = "diverged"
)

// How a clash is resolved.
type SidecarMigrationResolution string

const (
	// Run the repo's move again from its start.
	SidecarMigrationRetry SidecarMigrationResolution = "retry"
	// Leave the repo in the source: never cut over, never freed.
	SidecarMigrationSkip SidecarMigrationResolution = "skip"
	// A detected clash's: move the repo whole beside the destination's under keep both's name, or write its content
	// into the destination's repo by kind (§11.12).
	SidecarMigrationKeepBoth SidecarMigrationResolution = "keep-both"
	SidecarMigrationMerge    SidecarMigrationResolution = "merge"
)

// One migration (§18's SidecarMigration).
type SidecarMigration struct {
	MigrationId Id                     `json:"migration_id"`
	Reason      SidecarMigrationReason `json:"reason"`
	State       SidecarMigrationState  `json:"state"`
	Source      StorageStoreRef        `json:"source"`
	// The stores the person may choose from, and the one chosen at Start.
	Destinations []StorageStoreRef        `json:"destinations"`
	Destination  *StorageStoreRef         `json:"destination,omitempty"`
	Repos        []*SidecarMigrationRepo  `json:"repos"`
	Clashes      []*SidecarMigrationClash `json:"clashes,omitempty"`
	// The inventory's totals, the destination's room (-1 unknown), and its estimate.
	ByteCount     int64         `json:"byte_count"`
	RoomByteCount int64         `json:"room_byte_count"`
	Estimate      time.Duration `json:"estimate"`
	// The inventory asks the person to review it before the copy (no room, a vault's history, a repo no admin here
	// can move), and whether they approved it.
	NeedsReview bool   `json:"needs_review,omitempty"`
	Reviewed    bool   `json:"reviewed,omitempty"`
	Error       string `json:"error,omitempty"`
	// The clashes are detected and recorded: nothing moves before.
	Detected bool `json:"detected,omitempty"`
	// An export's date where the source is one (an import's), which keep both's name gives: "(export 20 Nov)".
	SourceExportMillis int64 `json:"source_export_millis,omitempty"`
}

// A deep copy, which a caller may change without changing the engine's record.
func (self *SidecarMigration) clone() *SidecarMigration {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Destinations = slices.Clone(self.Destinations)
	if self.Destination != nil {
		destination := *self.Destination
		copied.Destination = &destination
	}
	copied.Repos = make([]*SidecarMigrationRepo, len(self.Repos))
	for i, repo := range self.Repos {
		copied.Repos[i] = repo.clone()
	}
	copied.Clashes = make([]*SidecarMigrationClash, len(self.Clashes))
	for i, clash := range self.Clashes {
		copied.Clashes[i] = clash.clone()
	}
	return &copied
}

// A deep copy of the repo's record.
func (self *SidecarMigrationRepo) clone() *SidecarMigrationRepo {
	copied := *self
	copied.OwnerId = storageMigrateCloneId(self.OwnerId)
	copied.ClashId = storageMigrateCloneId(self.ClashId)
	copied.Forks = make([]*StorageMigrateFork, len(self.Forks))
	for i, fork := range self.Forks {
		forkCopy := *fork
		copied.Forks[i] = &forkCopy
	}
	if self.Forks == nil {
		copied.Forks = nil
	}
	return &copied
}

// A deep copy of the clash's record.
func (self *SidecarMigrationClash) clone() *SidecarMigrationClash {
	copied := *self
	copied.ClashId = storageMigrateCloneId(self.ClashId)
	copied.WithRepoId = storageMigrateCloneId(self.WithRepoId)
	copied.Choices = slices.Clone(self.Choices)
	copied.Approved = slices.Clone(self.Approved)
	if self.ReviewItems != nil {
		copied.ReviewItems = make([]*StorageConfigReviewItem, len(self.ReviewItems))
		for i, item := range self.ReviewItems {
			itemCopy := *item
			copied.ReviewItems[i] = &itemCopy
		}
	}
	return &copied
}

// A copy of id, nil for nil.
func storageMigrateCloneId(id *Id) *Id {
	if id == nil {
		return nil
	}
	copied := *id
	return &copied
}

// The detected clash of repoId, nil for none.
func (self *SidecarMigration) clashOfRepo(repoId Id) *SidecarMigrationClash {
	for _, clash := range self.Clashes {
		if clash.ClashId != nil && clash.RepoId == repoId {
			return clash
		}
	}
	return nil
}

// The clash of clashId, nil for none.
func (self *SidecarMigration) clash(clashId Id) *SidecarMigrationClash {
	for _, clash := range self.Clashes {
		if clash.ClashId != nil && *clash.ClashId == clashId {
			return clash
		}
	}
	return nil
}

// Whether a clash waits for an answer.
func (self *SidecarMigration) openClash() bool {
	return slices.ContainsFunc(self.Clashes, (*SidecarMigrationClash).Open)
}

// The migration's record of repoId, nil for none.
func (self *SidecarMigration) repo(repoId Id) *SidecarMigrationRepo {
	for _, repo := range self.Repos {
		if repo.RepoId == repoId {
			return repo
		}
	}
	return nil
}

// An EvsClient for a store, as the mover reaches it: the source and the destination.
type StorageMigrationStoreFunction func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error)

// The destination's room in bytes, -1 when it cannot tell (§11.13.1's inventory row): hosted, its limit less the
// network's stored bytes from QuotaLimits (storage-plan-wizard-hosted-room); a held store, its cap and its disk.
type StorageMigrationRoomFunction func(ctx context.Context, ref StorageStoreRef) (int64, error)

// The repos a store holds, each with its display name, kind and owner as this device knows them, and, for the source,
// whether this device is their admin and, where it is not, a device that is: a proposal's repos from the source's
// answer, and the clashes from the destination's (storage_migrate_clash.go).
type StorageMigrationReposFunction func(ctx context.Context, ref StorageStoreRef) ([]*SidecarMigrationRepo, error)

// Keep both's rename (§11.12): the moved repo's display name in the destination, as the wizard shows it there.
type StorageMigrationRenameFunction func(ctx context.Context, migrationId Id, destination StorageStoreRef, repoId Id, name string) error

// Opens the read-only mailcfg for address through the given store's EVS client and verified config.
type StorageMigrationMailConfigFunction func(ctx context.Context, store StorageStoreRef, client *EvsClient, address string) (*MailConfig, error)

// The repo's gkm objects into the destination while its repo/ is arriving, byte for byte (gkmservice's POST
// /gkm/repos/<id>/migrate, forms first, then each group's marker, then the rest), before the destination's activate,
// which needs the newest GroupForm's gen/1.
type StorageMigrationGroupsFunction func(ctx context.Context, migrationId Id, source StorageStoreRef, destination StorageStoreRef, repoId Id) error

// What the engine is built on.
type StorageMigrationEngineArgs struct {
	// The mover's sealed store: migrate/ records and the mirrors the copy rounds read.
	Store  SidecarStore
	Client StorageMigrationStoreFunction
	Room   StorageMigrationRoomFunction
	Repos  StorageMigrationReposFunction
	// Nil fails each repo's move closed at its groups step with ErrStorageMigrationIncomplete: the source's gkm
	// objects have no listing route for a client yet (incomplete; storage-migrate-keys).
	Groups StorageMigrationGroupsFunction
	// A test's barrier (§11.13.1's resume row), nil in production: an error ends the run there as a kill would.
	Barrier  func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error
	Settings *SidecarStorageMigrateSettings
	Clock    func() time.Time
	// Keep both's rename. Nil offers no keep both: no route writes a repo's display name yet (repo/'s sealed_name
	// has no writer, and the wizard's names are this device's), so a Sidecar's own engine offers merge and skip
	// alone until one does (incomplete).
	Rename StorageMigrationRenameFunction
	// The merges by kind, nil for the process's (RegisterStorageMerge; storage_migrate_merge.go).
	Merges *StorageMergeRegistry
	// Supplies the mailcfg reader for authenticating a signed group inbox's address.
	MailConfig StorageMigrationMailConfigFunction
	// The config merge's reads and its config writer's signing (storage_migrate_merge_config.go), nil failing a
	// config merge closed before it reads anything.
	Config StorageConfigMergeSeam
	// A directory of this device's a merge may use for scratch, and the system git by its absolute path: a git
	// merge's exports (storage_migrate_merge_git.go). Either empty refuses a git merge before it writes.
	ScratchDir string
	GitPath    string
	// The merges' limits, nil for DefaultStorageMergeSettings (storage_migrate_merge.go's incomplete row).
	MergeSettings *StorageMergeSettings
}

// The migration engine. See the file header.
type StorageMigrationEngine struct {
	args          *StorageMigrationEngineArgs
	settings      *SidecarStorageMigrateSettings
	mergeSettings *StorageMergeSettings

	stateLock sync.Mutex
	loaded    bool
	byId      map[Id]*SidecarMigration
	// runs under way, and pauses asked of them
	running map[Id]bool
	pausing map[Id]bool
}

// A new engine over args, its records read at first use.
func NewStorageMigrationEngine(args *StorageMigrationEngineArgs) (*StorageMigrationEngine, error) {
	if args == nil || args.Store == nil || args.Client == nil {
		return nil, fmt.Errorf("%w: a migration engine needs a store and its clients", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarStorageSettings().Migrate
	}
	if args.Clock == nil {
		args.Clock = time.Now
	}
	mergeSettings := args.MergeSettings
	if mergeSettings == nil {
		mergeSettings = DefaultStorageMergeSettings()
	}
	return &StorageMigrationEngine{
		args: args, settings: settings, mergeSettings: mergeSettings,
		byId: map[Id]*SidecarMigration{}, running: map[Id]bool{}, pausing: map[Id]bool{},
	}, nil
}

// The engine on this Sidecar, built once: its records under the enrolled network's storage directory, the hosted
// store through the Sidecar's evs client's own args and an island through its store handle (sidecar_store_handle.go).
func (self *Sidecar) StorageMigrations() *StorageMigrationEngine {
	key := weak.Make(self)
	storageMigrationEnginesLock.Lock()
	defer storageMigrationEnginesLock.Unlock()
	if engine, ok := storageMigrationEngines[key]; ok {
		return engine
	}
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return nil
	}
	store, err := self.instance.Store(networkId).Directory("storage", "storage")
	if err != nil {
		return nil
	}
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store:      store,
		Client:     self.storageMigrationClient,
		MailConfig: self.storageMigrationMailConfig,
		Settings:   self.storageMigrateSettings(),
	})
	if err != nil {
		return nil
	}
	storageMigrationEngines[key] = engine
	runtime.AddCleanup(self, func(key weak.Pointer[Sidecar]) {
		storageMigrationEnginesLock.Lock()
		delete(storageMigrationEngines, key)
		storageMigrationEnginesLock.Unlock()
	}, key)
	return engine
}

// Each Sidecar's engine, kept beside it as its store tracker is (sidecar_store_handle.go), so Sidecar's own struct is
// unchanged.
var (
	storageMigrationEnginesLock sync.Mutex
	storageMigrationEngines     = map[weak.Pointer[Sidecar]]*StorageMigrationEngine{}
)

// An EvsClient for ref: this Sidecar's evs client's args with ref's handle's evs endpoint.
func (self *Sidecar) storageMigrationClient(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
	current := self.EvsClient()
	if current == nil {
		return nil, fmt.Errorf("%w: no evs client", ErrStorageStoreUnreachable)
	}
	handle := self.StoreHandle(ref)
	if err := handle.Err(); err != nil {
		return nil, err
	}
	endpoint := handle.Evs()
	args := *current.args
	args.EvsUrl = endpoint.Url
	args.Transport = endpoint.Transport
	args.ServiceToken = endpoint.Token
	args.ForgetServiceToken = endpoint.ForgetToken
	return NewEvsClient(&args)
}

// This Sidecar's migration settings, the defaults where its settings carry none.
func (self *Sidecar) storageMigrateSettings() *SidecarStorageMigrateSettings {
	if settings := self.settings.Storage; settings != nil && settings.Migrate != nil {
		return settings.Migrate
	}
	return DefaultSidecarStorageSettings().Migrate
}

// Only a person's confirmed act.
func storageMigrateConfirmed(origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrStorageRefused
	}
	return nil
}

// Every migration this device's records hold, oldest id first.
func (self *StorageMigrationEngine) List() ([]*SidecarMigration, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	migrations := []*SidecarMigration{}
	for _, migration := range self.byId {
		migrations = append(migrations, migration.clone())
	}
	slices.SortFunc(migrations, func(a *SidecarMigration, b *SidecarMigration) int { return a.MigrationId.Cmp(b.MigrationId) })
	return migrations, nil
}

// One migration, ErrStorageMigrationUnknown for none.
func (self *StorageMigrationEngine) Get(migrationId Id) (*SidecarMigration, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	migration, ok := self.byId[migrationId]
	if !ok {
		return nil, ErrStorageMigrationUnknown
	}
	return migration.clone(), nil
}

// What a pending migration is proposed with: the source, the stores the person may choose and why.
type StorageMigrationProposal struct {
	MigrationId  Id
	Reason       SidecarMigrationReason
	Source       StorageStoreRef
	Destinations []StorageStoreRef
	// The repos to move; nil asks the engine's Repos function.
	Repos []*SidecarMigrationRepo
	// An import's: when its export was made, which keep both's name gives (D-UI-5).
	SourceExportMillis int64
}

// Records a pending migration, which nothing moves until the person starts it. A proposal of an id already held
// answers the held migration, unchanged.
func (self *StorageMigrationEngine) Propose(ctx context.Context, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	if proposal == nil || proposal.MigrationId == (Id{}) || !proposal.Reason.Valid() || len(proposal.Destinations) == 0 {
		return nil, fmt.Errorf("%w: a migration needs an id, a reason and a destination", errInvalidSettings)
	}
	if err := self.load(); err != nil {
		return nil, err
	}
	if held, err := self.Get(proposal.MigrationId); err == nil {
		return held, nil
	}
	repos := proposal.Repos
	if repos == nil {
		if self.args.Repos == nil {
			return nil, fmt.Errorf("%w: no repos named and none to ask", errInvalidSettings)
		}
		var err error
		if repos, err = self.args.Repos(ctx, proposal.Source); err != nil {
			return nil, err
		}
	}
	migration := &SidecarMigration{
		MigrationId: proposal.MigrationId, Reason: proposal.Reason, State: SidecarMigrationPending,
		Source: proposal.Source.clone(), Destinations: slices.Clone(proposal.Destinations), RoomByteCount: -1,
		SourceExportMillis: proposal.SourceExportMillis,
	}
	for _, repo := range repos {
		copied := repo.clone()
		copied.Step = SidecarMigrationStepNone
		copied.ClashId, copied.SameId, copied.Forks = nil, "", nil
		copied.GroupAddress = ""
		migration.Repos = append(migration.Repos, copied)
	}
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return migration.clone(), nil
}

// Starts a pending migration into destinationId (the zero id for the hosted store, a holder's sidecar_id for its
// island): the inventory, and unless it asks for review, the clashes' detection and the run, which returns when the
// migration is done, paused, clashed or failed, or the context ends (a kill, which Resume continues from the record).
// A detected clash stops the run before anything moves, the migration in clash and the answer ErrStorageClashOpen
// with it; once every clash is answered (Resolve), the last answer runs it, and Start again does too (§18's Start).
func (self *StorageMigrationEngine) Start(ctx context.Context, migrationId Id, destinationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.State == SidecarMigrationClashed && migration.Destination != nil {
		if storageMigrateHolder(*migration.Destination) != destinationId {
			return nil, fmt.Errorf("%w: not the migration's destination", errInvalidSettings)
		}
		if migration.openClash() {
			return migration, ErrStorageClashOpen
		}
		migration.State = SidecarMigrationRunning
		if err := self.save(migration); err != nil {
			return nil, err
		}
		return self.run(ctx, migrationId)
	}
	if migration.State != SidecarMigrationPending || migration.Destination != nil {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	var destination *StorageStoreRef
	for _, candidate := range migration.Destinations {
		if storageMigrateHolder(candidate) == destinationId {
			chosen := candidate.clone()
			destination = &chosen
			break
		}
	}
	if destination == nil {
		return nil, fmt.Errorf("%w: not one of the migration's destinations", errInvalidSettings)
	}
	migration.Destination = destination
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.run(ctx, migrationId)
}

// A store's holder as Start names it: the zero id for the hosted store.
func storageMigrateHolder(ref StorageStoreRef) Id {
	if ref.HolderId == nil {
		return Id{}
	}
	return *ref.HolderId
}

// Resolves a clash on repoId. A detected clash takes resolution as its answer (keep-both, merge or skip, one of its
// choices), as ResolveClash does; a clash a repo's run raised takes retry, which runs the repo's move again from its
// start, or skip, which leaves it in the source. Once no clash stands the migration runs again.
func (self *StorageMigrationEngine) Resolve(ctx context.Context, migrationId Id, repoId Id, resolution SidecarMigrationResolution, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	// a clash the repo's run raised is answered as T19's, even where a detected clash of the repo stands answered
	raised := slices.ContainsFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool {
		return clash.ClashId == nil && clash.RepoId == repoId
	})
	if clash := migration.clashOfRepo(repoId); clash != nil && !raised {
		return self.answer(ctx, migration, clash, resolution)
	}
	if migration.State != SidecarMigrationClashed {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	repo := migration.repo(repoId)
	if repo == nil {
		return nil, ErrStorageMigrationUnknown
	}
	switch resolution {
	case SidecarMigrationRetry:
		repo.Step = SidecarMigrationStepNone
	case SidecarMigrationSkip:
		repo.Step = SidecarMigrationStepSkipped
	default:
		return nil, fmt.Errorf("%w: resolution %q", errInvalidSettings, resolution)
	}
	repo.MismatchKey, repo.Error = "", ""
	migration.Clashes = slices.DeleteFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool {
		return clash.ClashId == nil && clash.RepoId == repoId
	})
	if migration.openClash() {
		return migration, self.save(migration)
	}
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.run(ctx, migrationId)
}

// §18's Resolve(clashId, choice), as `ur storage migrate --resolve <clash> keep-both|merge|skip` and
// Migrations().Resolve call it: the answer to one detected clash, among its choices, else ErrStorageClashChoice
// (keep both of a singleton among them).
func (self *StorageMigrationEngine) ResolveClash(ctx context.Context, clashId Id, choice string, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migrations, err := self.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range migrations {
		if clash := migration.clash(clashId); clash != nil {
			return self.answer(ctx, migration, clash, SidecarMigrationResolution(choice))
		}
	}
	return nil, fmt.Errorf("%w: no migration holds the clash", ErrStorageClashChoice)
}

// One detected clash's answer: recorded before its effect, so a kill between the two keeps it (FS-133), and, once no
// clash stands, the run, whose repo steps make the effect. An answer already recorded is taken again as itself; another
// is refused, since its effect may have begun.
func (self *StorageMigrationEngine) answer(ctx context.Context, migration *SidecarMigration, clash *SidecarMigrationClash, choice SidecarMigrationResolution) (*SidecarMigration, error) {
	if migration.State != SidecarMigrationClashed {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	if self.isRunning(migration.MigrationId) {
		return nil, ErrStorageMigrationRunning
	}
	if !slices.Contains(clash.Choices, choice) {
		return nil, fmt.Errorf("%w: %q is not among %v", ErrStorageClashChoice, choice, clash.Choices)
	}
	if clash.Choice != "" && clash.Choice != choice {
		return nil, fmt.Errorf("%w: answered %q already", ErrStorageClashChoice, clash.Choice)
	}
	clash.Choice, clash.Error = choice, ""
	if repo := migration.repo(clash.RepoId); repo != nil {
		repo.Error = ""
	}
	if err := self.save(migration); err != nil {
		return nil, err
	}
	if hook := self.args.Barrier; hook != nil {
		if err := hook(StorageMigrateBarrierResolve, migration.MigrationId, clash.RepoId); err != nil {
			return nil, err
		}
	}
	if migration.openClash() {
		return migration.clone(), nil
	}
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.run(ctx, migration.MigrationId)
}

// Whether the migration's run is under way in this process.
func (self *StorageMigrationEngine) isRunning(migrationId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.running[migrationId]
}

// Asks a running migration to stop at its next barrier; a migration with no run in this process stops at once.
func (self *StorageMigrationEngine) Pause(migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.State != SidecarMigrationRunning {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	self.stateLock.Lock()
	running := self.running[migrationId]
	if running {
		self.pausing[migrationId] = true
	}
	self.stateLock.Unlock()
	if running {
		return migration, nil
	}
	migration.State = SidecarMigrationPaused
	return migration, self.save(migration)
}

// Runs a paused migration again, or one a kill left running, from its record.
func (self *StorageMigrationEngine) Resume(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	switch {
	case migration.State == SidecarMigrationClashed && migration.Destination != nil && !migration.openClash():
		// every answer recorded and a kill before the run took them (FS-133)
	case migration.State == SidecarMigrationClashed:
		return migration, ErrStorageClashOpen
	case migration.State != SidecarMigrationPaused && migration.State != SidecarMigrationRunning:
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.run(ctx, migrationId)
}

// The inventory a migration asks the person to review before its copy.
func (self *StorageMigrationEngine) Review(migrationId Id) (*SidecarMigration, error) {
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if !migration.NeedsReview {
		return nil, fmt.Errorf("%w: no review asked", ErrStorageMigrationState)
	}
	return migration, nil
}

// The person's approval of the review, after which the run goes on.
func (self *StorageMigrationEngine) ApproveReview(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if !migration.NeedsReview || migration.Reviewed || migration.State != SidecarMigrationPaused {
		return nil, fmt.Errorf("%w: no review waits", ErrStorageMigrationState)
	}
	if 0 <= migration.RoomByteCount && migration.RoomByteCount < migration.ByteCount {
		// no approval makes room: the person frees space or chooses another store
		return nil, fmt.Errorf("%w: the destination has no room", ErrStorageMigrationState)
	}
	migration.Reviewed = true
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.run(ctx, migrationId)
}

// The run, from the record: the inventory once, then each repo's steps in order. One run per migration per process.
func (self *StorageMigrationEngine) run(ctx context.Context, migrationId Id) (*SidecarMigration, error) {
	self.stateLock.Lock()
	if self.running[migrationId] {
		self.stateLock.Unlock()
		return nil, ErrStorageMigrationRunning
	}
	self.running[migrationId] = true
	delete(self.pausing, migrationId)
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		delete(self.running, migrationId)
		delete(self.pausing, migrationId)
		self.stateLock.Unlock()
	}()

	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	run, err := self.newRun(ctx, migration)
	if err != nil {
		return migration, err
	}
	err = run.drive(ctx)
	return run.migration.clone(), err
}

// Whether a pause was asked of the run.
func (self *StorageMigrationEngine) pauseAsked(migrationId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pausing[migrationId]
}

// One run of a migration.
type storageMigrationRun struct {
	engine      *StorageMigrationEngine
	migration   *SidecarMigration
	source      *EvsClient
	destination *EvsClient
}

// A run of migration over the clients of its source and chosen destination.
func (self *StorageMigrationEngine) newRun(ctx context.Context, migration *SidecarMigration) (*storageMigrationRun, error) {
	if migration.Destination == nil {
		return nil, fmt.Errorf("%w: no destination chosen", ErrStorageMigrationState)
	}
	source, err := self.args.Client(ctx, migration.Source)
	if err != nil {
		return nil, err
	}
	destination, err := self.args.Client(ctx, *migration.Destination)
	if err != nil {
		return nil, err
	}
	return &storageMigrationRun{engine: self, migration: migration, source: source, destination: destination}, nil
}

// A barrier: the test's hook, and a pause asked. errStorageMigratePaused ends the run paused.
var errStorageMigratePaused = errors.New("storage: the migration paused")

// Stops at barrier: the context's end, the test's hook, or a pause asked.
func (self *storageMigrationRun) barrier(ctx context.Context, barrier StorageMigrateBarrier, repoId Id) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if hook := self.engine.args.Barrier; hook != nil {
		if err := hook(barrier, self.migration.MigrationId, repoId); err != nil {
			return err
		}
	}
	if self.engine.pauseAsked(self.migration.MigrationId) {
		return errStorageMigratePaused
	}
	return nil
}

// Records the run's migration, before the next step starts.
func (self *storageMigrationRun) save() error {
	return self.engine.save(self.migration)
}

// The run's steps. A kill (the context's end, or a barrier's error) leaves the record as the last step left it; a
// pause records paused; a repo's mismatch records clash; anything else the services refuse fails the migration.
func (self *storageMigrationRun) drive(ctx context.Context) error {
	migration := self.migration
	err := self.steps(ctx)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errStorageMigrateClashOpen):
		return ErrStorageClashOpen
	case errors.Is(err, errStorageMigratePaused):
		migration.State = SidecarMigrationPaused
		return self.save()
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errStorageMigrateKill), errors.Is(err, errStorageMigrateRestorePending):
		return err
	}
	migration.State = SidecarMigrationFailed
	migration.Error = err.Error()
	if saveErr := self.save(); saveErr != nil {
		return saveErr
	}
	return err
}

// A barrier's error that stands for a kill: the record is left as it is.
var errStorageMigrateKill = errors.New("storage: killed at a barrier")

// A barrier hook's kill, which leaves the record untouched as a power loss would.
func StorageMigrateKill(barrier StorageMigrateBarrier) error {
	return fmt.Errorf("%w: %s", errStorageMigrateKill, barrier)
}

// The inventory, the review, the clashes' detection, and each repo's steps by its route (see drive).
func (self *storageMigrationRun) steps(ctx context.Context) error {
	migration := self.migration
	if !storageMigrationInventoried(migration) {
		if err := self.inventory(ctx); err != nil {
			return err
		}
		if err := self.save(); err != nil {
			return err
		}
		if err := self.barrier(ctx, StorageMigrateBarrierInventory, Id{}); err != nil {
			return err
		}
	}
	if migration.NeedsReview && !migration.Reviewed {
		migration.State = SidecarMigrationPaused
		return self.save()
	}
	if !migration.Detected {
		if err := self.detect(ctx); err != nil {
			return err
		}
		migration.Detected = true
		if err := self.save(); err != nil {
			return err
		}
		if err := self.barrier(ctx, StorageMigrateBarrierDetect, Id{}); err != nil {
			return err
		}
	}
	for _, repo := range migration.Repos {
		if repo.Step == SidecarMigrationStepReopening {
			if err := self.restoreReopenedSource(ctx, repo); err != nil {
				return err
			}
		}
	}
	// nothing moves while a detected clash waits (§18's Start)
	if slices.ContainsFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool { return clash.ClashId != nil && clash.Choice == "" }) {
		migration.State = SidecarMigrationClashed
		if err := self.save(); err != nil {
			return err
		}
		return errStorageMigrateClashOpen
	}
	for _, repo := range migration.Repos {
		if repo.Finished() {
			continue
		}
		if clash := migration.clashOfRepo(repo.RepoId); clash != nil && clash.Open() {
			// a config merge's review, or an answer a refused effect reopened: only that repo waits
			continue
		}
		if err := self.moveRepo(ctx, repo); err != nil {
			var clash *storageMigrateClashError
			if errors.As(err, &clash) {
				repo.Error = clash.Error()
				migration.Clashes = append(migration.Clashes, &SidecarMigrationClash{RepoId: repo.RepoId, Reason: clash.reason})
				continue
			}
			var reopened *storageMigrateReopenError
			if errors.As(err, &reopened) {
				continue
			}
			return err
		}
	}
	if migration.openClash() {
		migration.State = SidecarMigrationClashed
		return self.save()
	}
	migration.State = SidecarMigrationDone
	return self.save()
}

// Detection's open clashes, which end the run before anything moves.
var errStorageMigrateClashOpen = errors.New("storage: a detected clash waits")

// An answer's effect that reopened its clash (storage_migrate_clash.go's reopen): that repo waits for a new answer
// and the others go on.
type storageMigrateReopenError struct {
	err error
}

// The reopened clash's cause.
func (self *storageMigrateReopenError) Error() string {
	return "reopened: " + self.err.Error()
}

// The cause, which a caller tests with errors.Is.
func (self *storageMigrateReopenError) Unwrap() error {
	return self.err
}

// A repo's clash, which stops that repo and lets the others go on.
type storageMigrateClashError struct {
	reason string
	err    error
}

// The clash's reason and cause.
func (self *storageMigrateClashError) Error() string {
	return self.reason + ": " + self.err.Error()
}

// The cause, which a caller tests with errors.Is.
func (self *storageMigrateClashError) Unwrap() error {
	return self.err
}

// One repo's steps from its record's, by the route its clash's answer or its same-id meeting gives it.
func (self *storageMigrationRun) moveRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	route := self.routeOf(repo)
	if route == storageMigrateRouteSkip {
		// the answer's effect: left where it is, never cut over, never freed
		repo.Step = SidecarMigrationStepSkipped
		return self.save()
	}
	if !repo.Admin {
		return &storageMigrateClashError{reason: SidecarMigrationClashNoAdmin, err: errors.New("this device is no admin of the repo")}
	}
	for !repo.Finished() {
		// judged at each step: a same-id repo's refork may find the destination's history now holds the source's
		next, err := self.repoStep(ctx, repo, self.routeOf(repo))
		if errors.Is(err, errStorageMigrateReviewWait) {
			// a config merge's review: only this repo waits, until a config writer answers it
			repo.Step = next
			return self.save()
		}
		if err != nil {
			var clash *storageMigrateClashError
			var reopened *storageMigrateReopenError
			if errors.As(err, &clash) || errors.As(err, &reopened) || ctx.Err() != nil {
				return err
			}
			return fmt.Errorf("repo %s, toward %s: %w", repo.RepoId, next, err)
		}
		repo.Step = next
		if err := self.save(); err != nil {
			return err
		}
		if barrier := storageMigrateBarrierAfter(next); barrier != "" {
			if err := self.barrier(ctx, barrier, repo.RepoId); err != nil {
				return err
			}
		}
	}
	return nil
}

// The barrier after a step, "" for none.
func storageMigrateBarrierAfter(step SidecarMigrationStep) StorageMigrateBarrier {
	switch step {
	case SidecarMigrationStepCopied:
		return StorageMigrateBarrierCopy
	case SidecarMigrationStepFinal:
		return StorageMigrateBarrierFinal
	case SidecarMigrationStepVerified:
		return StorageMigrateBarrierVerify
	case SidecarMigrationStepActivated:
		return StorageMigrateBarrierActivate
	case SidecarMigrationStepMerged:
		return StorageMigrateBarrierMerge
	}
	return ""
}

// How a repo moves (storage_migrate_clash.go's routeOf).
type storageMigrateRoute int

const (
	// the move itself: place, copy, cut, final, activate, verify, free
	storageMigrateRouteMove storageMigrateRoute = iota
	// keep both: renamed, then the move
	storageMigrateRouteKeepBoth
	// merge: cut, merged by kind (a config merge reviewed first), freed
	storageMigrateRouteMerge
	// skip: left where it is
	storageMigrateRouteSkip
	// same id, a prefix of the destination's: cut, judged again, freed, nothing written, since the chains agree
	// through the source's head (storage_migrate_clash.go's same-id row)
	storageMigrateRoutePrefix
	// same id, extending the destination's: cut, judged again, its later versions written, freed
	storageMigrateRouteExtends
)

// Runs the step after repo's recorded one on its route and answers the step it reached.
func (self *storageMigrationRun) repoStep(ctx context.Context, repo *SidecarMigrationRepo, route storageMigrateRoute) (SidecarMigrationStep, error) {
	switch route {
	case storageMigrateRouteKeepBoth:
		switch repo.Step {
		case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
			return SidecarMigrationStepRenamed, self.rename(ctx, repo)
		case SidecarMigrationStepRenamed:
			return SidecarMigrationStepPlaced, self.place(ctx, repo)
		}
	case storageMigrateRouteMerge:
		switch repo.Step {
		case SidecarMigrationStepNone, SidecarMigrationStepInventoried, SidecarMigrationStepReview:
			// a config merge's review first, before the source is cut (storage_migrate_merge_config.go)
			if err := self.reviewed(ctx, repo); err != nil {
				return SidecarMigrationStepReview, err
			}
			return SidecarMigrationStepCut, self.cutOver(ctx, repo)
		case SidecarMigrationStepCut:
			return SidecarMigrationStepMerged, self.merge(ctx, repo, route)
		case SidecarMigrationStepMerged:
			return SidecarMigrationStepFreed, self.free(ctx, repo)
		}
		return repo.Step, fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
	case storageMigrateRoutePrefix, storageMigrateRouteExtends:
		switch repo.Step {
		case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
			return SidecarMigrationStepCut, self.cutOver(ctx, repo)
		case SidecarMigrationStepCut:
			// the meeting again, with the source taking nothing more, its forks recorded before a write
			return SidecarMigrationStepForked, self.refork(ctx, repo)
		case SidecarMigrationStepForked:
			return SidecarMigrationStepMerged, self.merge(ctx, repo, route)
		case SidecarMigrationStepMerged:
			return SidecarMigrationStepFreed, self.free(ctx, repo)
		}
		return repo.Step, fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
	}
	switch repo.Step {
	case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
		return SidecarMigrationStepPlaced, self.place(ctx, repo)
	case SidecarMigrationStepPlaced:
		return SidecarMigrationStepCopied, self.copyRounds(ctx, repo)
	case SidecarMigrationStepCopied:
		return SidecarMigrationStepCut, self.cutOver(ctx, repo)
	case SidecarMigrationStepCut:
		return SidecarMigrationStepFinal, self.copyRound(ctx, repo)
	case SidecarMigrationStepFinal:
		// activated before its verification: storage-migrate-routes' list route serves active, moving and moved repos
		// alone, never an arriving one (storage_migrate_verify.go's header)
		return SidecarMigrationStepActivated, self.activate(ctx, repo)
	case SidecarMigrationStepActivated:
		return SidecarMigrationStepVerified, self.verify(ctx, repo)
	case SidecarMigrationStepVerified:
		return SidecarMigrationStepFreed, self.free(ctx, repo)
	}
	return repo.Step, fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
}
