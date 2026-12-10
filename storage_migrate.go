//go:build !ios_extension && !sidecar_http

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
//
// Only a person's confirmed act starts, resolves, pauses, resumes or approves a migration; an MCP tool's, a hook's or
// an unconfirmed control call is ErrStorageRefused. Nothing here holds an object whole: lists are paged, segments
// stream through the mirror (owner decision 814), and verification compares the services' hashes.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"time"
	"weak"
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
	SidecarMigrationStepFreeing     SidecarMigrationStep = "freeing_source"
	SidecarMigrationStepDelivering  SidecarMigrationStep = "delivering_keys"
	SidecarMigrationStepFreed       SidecarMigrationStep = "freed"
	// A repo the person chose to leave where it is (a clash's skip): never cut over, never freed.
	SidecarMigrationStepSkipped SidecarMigrationStep = "skipped"
)

// The barriers a test stops a run at (§11.13.1's resume row): after the inventory, each copy, each verification,
// between a repo's last verification and its free, and mid-free.
type StorageMigrateBarrier string

const (
	StorageMigrateBarrierInventory      StorageMigrateBarrier = "inventory"
	StorageMigrateBarrierCopy           StorageMigrateBarrier = "copy"
	StorageMigrateBarrierFinal          StorageMigrateBarrier = "final"
	StorageMigrateBarrierVerify         StorageMigrateBarrier = "verify"
	StorageMigrateBarrierActivate       StorageMigrateBarrier = "activate"
	StorageMigrateBarrierFree           StorageMigrateBarrier = "free"
	StorageMigrateBarrierSourceReleased StorageMigrateBarrier = "source_released_before_checkpoint"
	StorageMigrateBarrierFreed          StorageMigrateBarrier = "freed_before_deliveries"
)

// One repo of a migration (§18's SidecarMigrationRepo).
type SidecarMigrationRepo struct {
	RepoId Id `json:"repo_id"`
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
	// A merge's signed ref boundaries are durable at the destination, so a resume can repeat activation.
	BoundaryFiled bool `json:"boundary_filed,omitempty"`
	// The source's verified ref inventory and carried GroupForm, recorded before publication.
	ActivationDigest []byte `json:"activation_digest,omitempty"`
	// The exact protected source cut that authorized verification and the later free.
	SourceCutId *Id `json:"source_cut_id,omitempty"`
	// The destination accepted the source repo's admissible grants before the group was formed.
	GrantsRefiled bool `json:"grants_refiled,omitempty"`
	// The object a verification found missing or different, which stopped this repo with its source untouched.
	MismatchKey string `json:"mismatch_key,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Whether a repo was freed and its key deliveries finished, or it was left at the source.
func (self *SidecarMigrationRepo) Finished() bool {
	return self.Step == SidecarMigrationStepFreed || self.Step == SidecarMigrationStepSkipped
}

// Whether this repo can make progress using only its already verified destination.
func (self *SidecarMigrationRepo) canDeliverWithoutSource() bool {
	return self.Step == SidecarMigrationStepFreeing || self.Step == SidecarMigrationStepDelivering
}

// What stops a migration until the person resolves it (§18's SidecarMigrationClash).
type SidecarMigrationClash struct {
	RepoId Id     `json:"repo_id"`
	Reason string `json:"reason"`
}

// The clash reasons the engine raises.
const (
	SidecarMigrationClashNoAdmin  = "no_admin"
	SidecarMigrationClashMismatch = "mismatch"
	SidecarMigrationClashNoRoom   = "no_room"
)

// How a clash is resolved.
type SidecarMigrationResolution string

const (
	// Run the repo's move again from its start.
	SidecarMigrationRetry SidecarMigrationResolution = "retry"
	// Leave the repo in the source: never cut over, never freed.
	SidecarMigrationSkip SidecarMigrationResolution = "skip"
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
	// The merge's re-admission list, derived while both verified policies were still available.
	Readmit            []*StorageMigrateReadmit `json:"readmit,omitempty"`
	AdmissionsPrepared bool                     `json:"admissions_prepared,omitempty"`
}

// A copy of the migration and its mutable records.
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
		repoCopy := *repo
		repoCopy.ActivationDigest = bytes.Clone(repo.ActivationDigest)
		if repo.SourceCutId != nil {
			cut := *repo.SourceCutId
			repoCopy.SourceCutId = &cut
		}
		copied.Repos[i] = &repoCopy
	}
	copied.Clashes = make([]*SidecarMigrationClash, len(self.Clashes))
	for i, clash := range self.Clashes {
		clashCopy := *clash
		copied.Clashes[i] = &clashCopy
	}
	copied.Readmit = cloneStorageMigrateReadmit(self.Readmit)
	return &copied
}

// The recorded repo, or nil when this migration does not include it.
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

// The repos a source store holds that this migration moves, with whether this device is their admin and, where it is
// not, a device that is.
type StorageMigrationReposFunction func(ctx context.Context, ref StorageStoreRef) ([]*SidecarMigrationRepo, error)

// The repo's gkm objects into the destination while its repo/ is arriving, byte for byte (gkmservice's POST
// /gkm/repos/<id>/migrate, forms first, then each group's marker, then the rest), before the destination's activate,
// which needs the newest GroupForm's gen/1.
type StorageMigrationGroupsFunction func(ctx context.Context, migrationId Id, source StorageStoreRef, destination StorageStoreRef, repoId Id) error

// The driver of a merge over the two stores' independently verified authorization states.
type StorageMigrationMergeAccess struct {
	Source      *EvsClient
	Destination *EvsClient
	Keys        StorageMigrateKeysApi
	// The source-only admissions to show when the wizard completes.
	Readmit func(ctx context.Context) ([]*StorageMigrateReadmit, error)
	// Refiles the repo's admissible source grants under the destination's log, idempotently under migrationId.
	RefileGrants func(ctx context.Context, migrationId Id, repoId Id) error
	// Releases the store clients if this access opened them for the migration.
	Close func()
}

// Opens a merge against the stores named by their trusted Genesis hashes. A delivery-only resume needs no source.
type StorageMigrationMergeAccessFunction func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationMergeAccess, error)

// What the engine is built on.
type StorageMigrationEngineArgs struct {
	// The mover's sealed store: migrate/ records and the mirrors the copy rounds read.
	Store  SidecarStore
	Client StorageMigrationStoreFunction
	Room   StorageMigrationRoomFunction
	Repos  StorageMigrationReposFunction
	// Nil fails each repo's move closed at its groups step with ErrStorageMigrationIncomplete, as a Sidecar's own
	// engine does (incomplete): gkm's migrate route takes each object as stored, but no route serves a client the
	// source's gkm objects as stored (a hosted store's), and the storage component does not hand the mover its own
	// island's backend.
	Groups      StorageMigrationGroupsFunction
	MergeAccess StorageMigrationMergeAccessFunction
	// A test's barrier (§11.13.1's resume row), nil in production: an error ends the run there as a kill would.
	Barrier  func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error
	Settings *SidecarStorageMigrateSettings
	Clock    func() time.Time
	// Called after each record is written, outside every lock, nil for none: a Sidecar's StorageChanged, so the bar's
	// fields (FillStorageStatus) raise a storage event as a migration moves.
	Changed func()
}

// The migration engine. See the file header.
type StorageMigrationEngine struct {
	args     *StorageMigrationEngineArgs
	settings *SidecarStorageMigrateSettings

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
	return &StorageMigrationEngine{args: args, settings: settings, byId: map[Id]*SidecarMigration{}, running: map[Id]bool{}, pausing: map[Id]bool{}}, nil
}

// The engine on this Sidecar, built once: its records under the enrolled network's storage directory, the hosted
// store through the Sidecar's evs client's own args and an island through its store handle (sidecar_store_handle.go),
// the destination's room and the proposed repos from what this device last read (storage_migrate_inventory.go), and
// the bar's fields among the storage status's sources ("migrate"), each step's record raising a storage event.
func (self *Sidecar) StorageMigrations() *StorageMigrationEngine {
	key := weak.Make(self)
	engine, built := func() (*StorageMigrationEngine, bool) {
		storageMigrationEnginesLock.Lock()
		defer storageMigrationEnginesLock.Unlock()
		if engine, ok := storageMigrationEngines[key]; ok {
			return engine, false
		}
		networkId := self.enrolledNetworkId()
		if networkId == nil {
			return nil, false
		}
		store, err := self.instance.Store(networkId).Directory("storage", "storage")
		if err != nil {
			return nil, false
		}
		// the engine reaches this Sidecar through key alone, so the map's entry never keeps it alive and the cleanup
		// below runs once it is gone
		held := func() (*Sidecar, error) {
			if sidecar := key.Value(); sidecar != nil {
				return sidecar, nil
			}
			return nil, ErrStorageStoreUnreachable
		}
		engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
			Store: store,
			Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
				sidecar, err := held()
				if err != nil {
					return nil, err
				}
				return sidecar.storageMigrationClient(ctx, ref)
			},
			Room: func(ctx context.Context, ref StorageStoreRef) (int64, error) {
				sidecar, err := held()
				if err != nil {
					return -1, nil
				}
				return sidecar.storageMigrationRoom(ref), nil
			},
			Repos: func(ctx context.Context, ref StorageStoreRef) ([]*SidecarMigrationRepo, error) {
				sidecar, err := held()
				if err != nil {
					return nil, err
				}
				return sidecar.storageMigrationRepos()
			},
			Settings: self.storageMigrateSettings(),
			Changed: func() {
				if sidecar := key.Value(); sidecar != nil {
					sidecar.StorageChanged()
				}
			},
		})
		if err != nil {
			return nil, false
		}
		storageMigrationEngines[key] = engine
		runtime.AddCleanup(self, func(key weak.Pointer[Sidecar]) {
			storageMigrationEnginesLock.Lock()
			delete(storageMigrationEngines, key)
			storageMigrationEnginesLock.Unlock()
		}, key)
		return engine, true
	}()
	if built {
		// the source lives as long as this Sidecar, which holds the engine, never the reverse
		self.RegisterStorageStatusSource("migrate", engine.FillStorageStatus)
		self.StorageChanged()
	}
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
	args.PeerAuthenticated = endpoint.PeerAuthenticated
	// This client is pinned to one side of the run. The driver handles the authorized store switch at cut-over.
	args.observeStoreMove = nil
	return NewEvsClient(&args)
}

// The configured migration settings, or the defaults.
func (self *Sidecar) storageMigrateSettings() *SidecarStorageMigrateSettings {
	if settings := self.settings.Storage; settings != nil && settings.Migrate != nil {
		return settings.Migrate
	}
	return DefaultSidecarStorageSettings().Migrate
}

// The destination's room in bytes, -1 where this device cannot tell, with no I/O (storage_migrate_inventory.go's
// header): hosted from api's last limits answer, this device's own held store from its service's last status.
func (self *Sidecar) storageMigrationRoom(ref StorageStoreRef) int64 {
	switch ref.Mode {
	case StorageModeHosted, "":
		limits, ok := self.StorageLimits()
		if !ok {
			return -1
		}
		return storageMigrateHostedRoom(limits)
	case StorageModeIsland, StorageModeNetwork:
		identity := self.currentIdentity()
		if identity == nil || ref.HolderId == nil || *ref.HolderId != identity.SidecarId {
			return -1
		}
		state := self.StorageStatus()
		if !state.HolderThis || !state.HolderReachable {
			// the store this device holds is not the one in use, or its service has not answered
			return -1
		}
		return storageMigrateHeldRoom(state.StoreBytes, state.CapBytes, state.DiskBytes, state.FreeBytes, self.storageSettings().ReserveByteCount)
	}
	return -1
}

// The repos a migration proposed with none named moves, from this device's verified config
// (storage_migrate_inventory.go's header); ErrSidecarActNoAuthority before it has read one.
func (self *Sidecar) storageMigrationRepos() ([]*SidecarMigrationRepo, error) {
	identity := self.currentIdentity()
	follower := self.ConfigFollower()
	if identity == nil || follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	state := follower.Client().State()
	if state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	configRepoId, _ := acl.ConfigRepoId()
	device := func(sidecarId Id) bool {
		return storageMigrateMemberDevice(state.SidecarRow(sidecarId))
	}
	return storageMigrateConfigRepos(acl.RepoIds(), configRepoId, acl.Repo, identity.SidecarId, device), nil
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
}

// Records a pending migration, which nothing moves until the person starts it. A proposal of an id already held
// answers the held migration, unchanged.
func (self *StorageMigrationEngine) Propose(ctx context.Context, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	if proposal == nil || proposal.MigrationId == (Id{}) || !proposal.Reason.Valid() || len(proposal.Destinations) == 0 {
		return nil, fmt.Errorf("%w: a migration needs an id, a reason and a destination", errInvalidSettings)
	}
	release, err := self.claimRun(proposal.MigrationId)
	if err != nil {
		if held, lookupErr := self.Get(proposal.MigrationId); lookupErr == nil {
			return held, nil
		}
		return nil, err
	}
	defer release()
	if held, err := self.Get(proposal.MigrationId); err == nil {
		return held, nil
	} else if !errors.Is(err, ErrStorageMigrationUnknown) {
		return nil, err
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
	}
	for _, repo := range repos {
		copied := *repo
		copied.Step = SidecarMigrationStepNone
		copied.SourceCutId, copied.ActivationDigest = nil, nil
		copied.BoundaryFiled = false
		migration.Repos = append(migration.Repos, &copied)
	}
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return migration.clone(), nil
}

// Starts a pending migration into destinationId (the zero id for the hosted store, a holder's sidecar_id for its
// island): the inventory, and unless it asks for review, the run, which returns when the migration is done, paused,
// clashed or failed, or the context ends (a kill, which Resume continues from the record).
func (self *StorageMigrationEngine) Start(ctx context.Context, migrationId Id, destinationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.State != SidecarMigrationPending || migration.Destination != nil {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	var destination *StorageStoreRef
	for _, candidate := range migration.Destinations {
		holder := Id{}
		if candidate.HolderId != nil {
			holder = *candidate.HolderId
		}
		if holder == destinationId {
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
	return self.runClaimed(ctx, migration)
}

// Resolves a clash on repoId: retry runs its move again from its start, skip leaves it in the source. Once no clash
// stands the migration runs again.
func (self *StorageMigrationEngine) Resolve(ctx context.Context, migrationId Id, repoId Id, resolution SidecarMigrationResolution, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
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
		repo.SourceCutId, repo.ActivationDigest = nil, nil
		repo.BoundaryFiled = false
	case SidecarMigrationSkip:
		repo.Step = SidecarMigrationStepSkipped
	default:
		return nil, fmt.Errorf("%w: resolution %q", errInvalidSettings, resolution)
	}
	repo.MismatchKey, repo.Error = "", ""
	migration.Clashes = slices.DeleteFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool { return clash.RepoId == repoId })
	if 0 < len(migration.Clashes) {
		return migration, self.save(migration)
	}
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.runClaimed(ctx, migration)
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
	} else {
		self.running[migrationId] = true
	}
	self.stateLock.Unlock()
	if running {
		return migration, nil
	}
	defer self.releaseRun(migrationId)
	migration, err = self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.State != SidecarMigrationRunning {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	migration.State = SidecarMigrationPaused
	return migration, self.save(migration)
}

// Runs a paused migration again, or one a kill left running, from its record.
func (self *StorageMigrationEngine) Resume(ctx context.Context, migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if migration.State != SidecarMigrationPaused && migration.State != SidecarMigrationRunning {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	migration.State = SidecarMigrationRunning
	migration.Error = ""
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.runClaimed(ctx, migration)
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
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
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
	return self.runClaimed(ctx, migration)
}

// Claims the run before reading and updating its checkpoint.
func (self *StorageMigrationEngine) claimRun(migrationId Id) (func(), error) {
	self.stateLock.Lock()
	if self.running[migrationId] {
		self.stateLock.Unlock()
		return nil, ErrStorageMigrationRunning
	}
	self.running[migrationId] = true
	delete(self.pausing, migrationId)
	self.stateLock.Unlock()
	return func() { self.releaseRun(migrationId) }, nil
}

// Releases this engine's claim and any request to pause its completed run.
func (self *StorageMigrationEngine) releaseRun(migrationId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.running, migrationId)
	delete(self.pausing, migrationId)
}

// Runs the claimed migration from its latest persisted step.
func (self *StorageMigrationEngine) runClaimed(ctx context.Context, migration *SidecarMigration) (*SidecarMigration, error) {
	run, err := self.newRun(ctx, migration)
	if err != nil {
		return migration, err
	}
	if run.mergeAccess != nil && run.mergeAccess.Close != nil {
		defer run.mergeAccess.Close()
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
	mergeAccess *StorageMigrationMergeAccess
	keys        *StorageMigrateKeys
}

// Opens the clients for the stores named by a saved migration.
func (self *StorageMigrationEngine) newRun(ctx context.Context, migration *SidecarMigration) (*storageMigrationRun, error) {
	if migration.Destination == nil {
		return nil, fmt.Errorf("%w: no destination chosen", ErrStorageMigrationState)
	}
	sourceGenesis, destinationGenesis := migration.Source.GenesisSha256, migration.Destination.GenesisSha256
	if 0 < len(sourceGenesis) || 0 < len(destinationGenesis) {
		if len(sourceGenesis) != sha256.Size || len(destinationGenesis) != sha256.Size {
			return nil, fmt.Errorf("%w: the migration needs the trusted Genesis of both stores", ErrStorageMigrationIncomplete)
		}
		if !bytes.Equal(sourceGenesis, destinationGenesis) {
			return self.newMergeRun(ctx, migration)
		}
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

// Opens both verified views before moving a repo, and the destination alone when only deliveries remain.
func (self *StorageMigrationEngine) newMergeRun(ctx context.Context, migration *SidecarMigration) (*storageMigrationRun, error) {
	if self.args.MergeAccess == nil {
		return nil, fmt.Errorf("%w: independently verified EVS and GKM clients for both stores", ErrStorageMigrationIncomplete)
	}
	sourceNeeded := !storageMigrationInventoried(migration) || slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
		return !repo.Finished() && !repo.canDeliverWithoutSource()
	})
	cleanupPending := slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
		return repo.Step == SidecarMigrationStepFreeing
	})
	openSource := sourceNeeded || cleanupPending
	destinationWork := slices.ContainsFunc(migration.Repos, (*SidecarMigrationRepo).canDeliverWithoutSource)
	access, err := self.args.MergeAccess(ctx, migration.Source.clone(), migration.Destination.clone(), openSource)
	if openSource && destinationWork && (err != nil || access == nil || access.Source == nil) && ctx.Err() == nil {
		if access != nil && access.Close != nil {
			access.Close()
		}
		openSource = false
		access, err = self.args.MergeAccess(ctx, migration.Source.clone(), migration.Destination.clone(), false)
	}
	if err != nil {
		return nil, err
	}
	if access == nil || access.Destination == nil || access.Keys == nil ||
		(openSource && (access.Source == nil || sourceNeeded && (access.Readmit == nil || access.RefileGrants == nil))) ||
		(access.Source != nil && access.Source.NetworkId() != access.Destination.NetworkId()) {
		if access != nil && access.Close != nil {
			access.Close()
		}
		return nil, fmt.Errorf("%w: the merge provider did not open both store policies", ErrStorageMigrationIncomplete)
	}
	if _, ok := access.Keys.(storageMigrateActivationKeys); !ok {
		if access.Close != nil {
			access.Close()
		}
		return nil, fmt.Errorf("%w: the merge provider cannot prove its destination GroupForm", ErrStorageMigrationIncomplete)
	}
	if _, ok := access.Keys.(storageMigrateCutoverKeys); !ok && openSource && sourceNeeded {
		if access.Close != nil {
			access.Close()
		}
		return nil, fmt.Errorf("%w: the merge provider cannot prove its source keys at cut-over", ErrStorageMigrationIncomplete)
	}
	run := &storageMigrationRun{
		engine: self, migration: migration, destination: access.Destination, mergeAccess: access,
	}
	if openSource {
		run.source = access.Source
	}
	run.keys, err = NewStorageMigrateKeys(self.args.Store, access.Keys, func(at StorageMigrateBarrier, migrationId Id, repoId Id) error {
		return run.barrier(ctx, at, repoId)
	})
	if err != nil {
		if access.Close != nil {
			access.Close()
		}
		return nil, err
	}
	return run, nil
}

// A barrier: the test's hook, and a pause asked. errStorageMigratePaused ends the run paused.
var errStorageMigratePaused = errors.New("storage: the migration paused")

// The destination is ready, but the source has yet to confirm the exact release.
var errStorageMigrateSourcePending = errors.New("storage: the source release remains unconfirmed")

// A repo can retry after an existing store connection fails or its service refuses nothing.
var errStorageMigrateRetryPending = errors.New("storage: migration work awaits a store response")

// Distinguishes transport and temporary service responses from authorization failures and invalid proofs.
func storageMigrateRetryableRepoError(err error) bool {
	if evs, ok := EvsErrorOf(err); ok {
		return evs.RefusesNothing() || evs.OutcomeUnknown &&
			(evs.Status == http.StatusServiceUnavailable || evs.Status == http.StatusBadGateway || evs.Status == http.StatusGatewayTimeout)
	}
	if gkm, ok := GkmErrorOf(err); ok {
		return gkm.RefusesNothing()
	}
	var transport storeTransportFailure
	_, holderOffline := EvsHolderOfflineOf(err)
	return errors.As(err, &transport) || holderOffline || errors.Is(err, ErrGkmNoAnswer)
}

// Fires a test barrier when the engine has one configured.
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
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errStorageMigratePaused):
		migration.State = SidecarMigrationPaused
		return self.save()
	case errors.Is(err, errStorageMigrateActivationChanged), errors.Is(err, errStorageMigrateSourcePending), errors.Is(err, errStorageMigrateRetryPending):
		migration.State = SidecarMigrationPaused
		migration.Error = err.Error()
		return errors.Join(err, self.save())
	case errors.Is(err, errStorageMigrateKill):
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

// Continues each repo from its saved step and records whether the migration finished.
func (self *storageMigrationRun) steps(ctx context.Context) error {
	migration := self.migration
	waitingForKeys := false
	var waitingForStore error
	advance := func(repo *SidecarMigrationRepo) error {
		err := self.moveRepo(ctx, repo)
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, ErrStorageMigrateKeysWaits):
			waitingForKeys = true
		case errors.Is(err, errStorageMigrateSourcePending), errors.Is(err, errStorageMigrateActivationChanged):
			waitingForStore = errors.Join(waitingForStore, err)
		case self.mergeAccess != nil && storageMigrateRetryableRepoError(err):
			waitingForStore = errors.Join(waitingForStore, errStorageMigrateRetryPending, err)
		default:
			var clash *storageMigrateClashError
			if !errors.As(err, &clash) {
				return err
			}
			repo.Error = clash.Error()
			migration.Clashes = append(migration.Clashes, &SidecarMigrationClash{RepoId: repo.RepoId, Reason: clash.reason})
		}
		return nil
	}
	if self.mergeAccess != nil {
		for _, repo := range migration.Repos {
			if repo.canDeliverWithoutSource() {
				if err := advance(repo); err != nil {
					return err
				}
			}
		}
		if self.source == nil && slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool {
			return !repo.Finished() && !repo.canDeliverWithoutSource()
		}) {
			return errors.Join(waitingForStore, errStorageMigrateRetryPending)
		}
	}
	if !storageMigrationInventoried(migration) {
		if err := self.inventory(ctx); err != nil {
			if self.mergeAccess != nil && storageMigrateRetryableRepoError(err) {
				return errors.Join(waitingForStore, errStorageMigrateRetryPending, err)
			}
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
	for _, repo := range migration.Repos {
		if repo.Finished() || self.mergeAccess != nil && repo.canDeliverWithoutSource() {
			continue
		}
		if err := advance(repo); err != nil {
			return err
		}
	}
	if 0 < len(migration.Clashes) {
		migration.State = SidecarMigrationClashed
		return self.save()
	}
	if waitingForStore != nil {
		return waitingForStore
	}
	if waitingForKeys {
		migration.State = SidecarMigrationPaused
	} else {
		migration.State = SidecarMigrationDone
	}
	return self.save()
}

// A repo's clash, which stops that repo and lets the others go on.
type storageMigrateClashError struct {
	reason string
	err    error
}

// The error that stopped work on this repo.
func (self *storageMigrateClashError) Error() string {
	return self.reason + ": " + self.err.Error()
}

// The cause for errors.Is and errors.As.
func (self *storageMigrateClashError) Unwrap() error {
	return self.err
}

// One repo's steps from its record's.
func (self *storageMigrationRun) moveRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	if !repo.Admin {
		return &storageMigrateClashError{reason: SidecarMigrationClashNoAdmin, err: errors.New("this device is no admin of the repo")}
	}
	for !repo.Finished() {
		next, err := self.repoStep(ctx, repo)
		if err != nil {
			var clash *storageMigrateClashError
			if errors.As(err, &clash) || ctx.Err() != nil {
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
	case SidecarMigrationStepDelivering:
		return StorageMigrateBarrierFreed
	}
	return ""
}

// Runs the step after repo's recorded one and answers the step it reached.
func (self *storageMigrationRun) repoStep(ctx context.Context, repo *SidecarMigrationRepo) (SidecarMigrationStep, error) {
	switch repo.Step {
	case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
		return SidecarMigrationStepPlaced, self.place(ctx, repo)
	case SidecarMigrationStepPlaced:
		return SidecarMigrationStepCopied, self.copyRounds(ctx, repo)
	case SidecarMigrationStepCopied:
		return SidecarMigrationStepCut, self.cutOver(ctx, repo)
	case SidecarMigrationStepCut:
		return SidecarMigrationStepFinal, self.copyRound(ctx, repo)
	case SidecarMigrationStepFinal, SidecarMigrationStepActivated:
		// An older record may have activated the destination before verifying its objects.
		return SidecarMigrationStepVerified, self.verify(ctx, repo)
	case SidecarMigrationStepVerified:
		// Activation is idempotent. An interruption here can resume from the verified record.
		if err := self.activate(ctx, repo); err != nil {
			return SidecarMigrationStepFreed, err
		}
		if err := self.barrier(ctx, StorageMigrateBarrierActivate, repo.RepoId); err != nil {
			return SidecarMigrationStepFreed, err
		}
		if self.keys != nil {
			return SidecarMigrationStepFreeing, nil
		}
		return SidecarMigrationStepFreed, self.free(ctx, repo)
	case SidecarMigrationStepFreeing:
		return self.finishMergeSource(ctx, repo)
	case SidecarMigrationStepDelivering:
		result, err := self.deliverMergeKeys(ctx, repo)
		if err != nil {
			return repo.Step, err
		}
		if result.Waiting != 0 {
			return repo.Step, ErrStorageMigrateKeysWaits
		}
		return SidecarMigrationStepFreed, nil
	}
	return repo.Step, fmt.Errorf("%w: step %q", ErrStorageMigrationState, repo.Step)
}
