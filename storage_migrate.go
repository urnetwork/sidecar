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
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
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
	// The step can't be made from this device or not to that store, failing closed.
	ErrStorageMigrationIncomplete = errors.New("storage: the move can't go on from here")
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
	StorageMigrateBarrierInventory      StorageMigrateBarrier = "inventory"
	StorageMigrateBarrierCopy           StorageMigrateBarrier = "copy"
	StorageMigrateBarrierFinal          StorageMigrateBarrier = "final"
	StorageMigrateBarrierVerify         StorageMigrateBarrier = "verify"
	StorageMigrateBarrierActivate       StorageMigrateBarrier = "activate"
	StorageMigrateBarrierFree           StorageMigrateBarrier = "free"
	StorageMigrateBarrierSourceReleased StorageMigrateBarrier = "source_released_before_checkpoint"
	StorageMigrateBarrierFreed          StorageMigrateBarrier = "freed_before_deliveries"
	// After the clashes' detection is recorded, after an answer is recorded and before its effect (FS-133's kill
	// between a choice and its effect), and after a merge's writes, before the source's free.
	StorageMigrateBarrierDetect  StorageMigrateBarrier = "detect"
	StorageMigrateBarrierResolve StorageMigrateBarrier = "resolve"
	StorageMigrateBarrierMerge   StorageMigrateBarrier = "merge"
	// After restoring the source to active and before recording completion of the reopen.
	StorageMigrateBarrierReopen StorageMigrateBarrier = "reopen"
	// After a whole move's destination took the log and before the record says so, and before the clients switch.
	StorageMigrateBarrierHandedOver StorageMigrateBarrier = "handed_over"
	StorageMigrateBarrierSwitch     StorageMigrateBarrier = "switch"
	// Before a store removal's last step (storage_migrate_keep.go).
	StorageMigrateBarrierKeep StorageMigrateBarrier = "keep"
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
	Admin         bool `json:"admin"`
	AdminDeviceId *Id  `json:"admin_device_id,omitempty"`
	// A whole move's repo this device cannot move, whose log would take it among the repo's admins by its own statement,
	// and one of those bound to its own member, which every device of theirs reads and writes already, as the proposal
	// named it to the person: a vault, say.
	Joins bool `json:"joins,omitempty"`
	Own   bool `json:"own,omitempty"`
	// The member whose own device moves it, since this one gets no right to it: it stays where it is until then
	// (storage_stays.go).
	Stays *Id                  `json:"stays,omitempty"`
	Step  SidecarMigrationStep `json:"step"`
	// Its copy began, in this run or an earlier one (storage_migrate_estimate.go).
	CopyBegan bool `json:"copy_began,omitempty"`
	// A whole move's repo that its log names and of which its source holds nothing (emptyAtSource).
	Unplaced bool `json:"unplaced,omitempty"`
	// A merge's signed ref boundaries are durable at the destination, so a resume can repeat activation.
	BoundaryFiled bool `json:"boundary_filed,omitempty"`
	// The person's answer that this device joins the repo's admins in the source's log, recorded before it is filed and
	// taken back where the log refuses it.
	Take bool `json:"take,omitempty"`
	// The source's verified ref inventory and carried GroupForm, recorded before publication.
	ActivationDigest []byte `json:"activation_digest,omitempty"`
	// The two that ActivationDigest binds, for the merge entry (ConfigHostedMergeRepo). They count with it alone.
	RefsSha256      []byte `json:"refs_sha256,omitempty"`
	GroupFormSha256 []byte `json:"group_form_sha256,omitempty"`
	// The exact protected source cut that authorized verification and the later free.
	SourceCutId *Id `json:"source_cut_id,omitempty"`
	// The destination accepted the source repo's admissible grants before the group was formed.
	GrantsRefiled bool `json:"grants_refiled,omitempty"`
	// When the repo's merge first began to write, in unix ms, kept for every later run of it (StorageMergeArgs).
	MergeBeganMillis int64 `json:"merge_began_millis,omitempty"`
	// The git refs the repo's merge has brought whole, each by storageMergeGitMark, noted as each one ends.
	BroughtGitRefs []string `json:"brought_git_refs,omitempty"`
	// A scoped listener handler or verified prefix reached the merged step. Older generic replays lack this marker.
	ListenerMergeApplied bool `json:"listener_merge_applied,omitempty"`
	// A move to the hosted store's own (storage_upgrade_repo.go, storage_second_anew.go): the id that the repo arrives under, nil for the
	// migration's, since one that was taken back never arrives under the same id again; and whether it arrives as a repo
	// that moved before.
	ArrivalId    *Id  `json:"arrival_id,omitempty"`
	WholeArrival bool `json:"whole_arrival,omitempty"`
	// The second device's: its hidden copy no longer matches this device's repo, by MismatchKey, and is taken back before
	// another one is made (storage_second_anew.go).
	GivenUp bool `json:"given_up,omitempty"`
	// Such a move has closed it on this device, nil while it hasn't.
	Closed *SidecarMigrationClosed `json:"closed,omitempty"`
	// The object a verification found missing or different, which stopped this repo with its source untouched.
	MismatchKey string `json:"mismatch_key,omitempty"`
	Error       string `json:"error,omitempty"`
	// Whom the person let read the repo in the destination who can't read it in the source (storage_bring_readers.go).
	ReaderIds []Id `json:"reader_ids,omitempty"`
	// Why a merge left the repo in its source with no question asked, a StorageStays* value (storage_bring_rest.go).
	Stayed string `json:"stayed,omitempty"`
}

// Whether this device moves the repo without a question: it is an admin of it, or joins the admins of its own member's.
func (self *SidecarMigrationRepo) Movable() bool {
	return self.Admin || self.Own
}

// Whether the start of the move makes this device an admin of the repo, which the person is shown before it.
func (self *SidecarMigrationRepo) JoinsAdmins() bool {
	return self.Own && !self.Admin && !self.Finished()
}

// Whether a repo was freed and its key deliveries finished, or it was left at the source.
func (self *SidecarMigrationRepo) Finished() bool {
	return self.Step == SidecarMigrationStepFreed || self.Step == SidecarMigrationStepSkipped
}

// Whether this repo can make progress using only its already verified destination.
func (self *SidecarMigrationRepo) canDeliverWithoutSource() bool {
	return self.Step == SidecarMigrationStepFreeing || self.Step == SidecarMigrationStepDelivering
}

// What stops a migration until the person resolves it (§18's SidecarMigrationClash): a detected clash, which carries
// its id, choices and answer, or one a repo's run raised (no_admin, mismatch, no_room, refused), which carries no id and
// no answer and which Resolve answers by repo with retry or skip, or with take where its choices offer it.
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
	// Keep both gives that name to the destination's repo and leaves the source's its own, where the destination is a
	// store an export brought back: its copy is the one named for the export's date.
	KeepBothHeld bool `json:"keep_both_held,omitempty"`
	// A raised clash of a repo the move leaves nowhere: a whole move's settings, without which the store that goes on
	// cannot be read. It offers no skip.
	Required bool `json:"required,omitempty"`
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
	// A readers clash's: who could read the repo in the destination and can't in the source, by device and by name.
	ReaderIds   []Id     `json:"reader_ids,omitempty"`
	ReaderNames []string `json:"reader_names,omitempty"`
}

// The answers the clash takes: a detected one's own choices, and a raised one's retry and skip, a required repo's retry
// alone, then what the run that raised it offers beside them.
func (self *SidecarMigrationClash) Answers() []SidecarMigrationResolution {
	if self.ClashId != nil {
		return slices.Clone(self.Choices)
	}
	answers := []SidecarMigrationResolution{SidecarMigrationRetry}
	if !self.Required {
		answers = append(answers, SidecarMigrationSkip)
	}
	return append(answers, self.Choices...)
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
	SidecarMigrationClashRefused  = "refused"
	// somebody could read the repo in the destination who can't in the source: retry is the person's yes to them
	SidecarMigrationClashReaders = "readers"
	// Detection's (storage_migrate_clash.go): a repo of the destination's of the same kind and display name, a
	// singleton the destination holds its one of, and a repo the destination holds by id whose history diverged.
	SidecarMigrationClashName      = "name"
	SidecarMigrationClashSingleton = "singleton"
	SidecarMigrationClashDiverged  = "diverged"
	// one of these, or a later part of a repo the destination holds by id, with git's history to bring, which isn't merged
	// here (storageMergeGitCheck): merge is no choice
	SidecarMigrationClashGit = "git"
)

// How a clash is resolved.
type SidecarMigrationResolution string

const (
	// Run the repo's move again from its start.
	SidecarMigrationRetry SidecarMigrationResolution = "retry"
	// Leave the repo in the source: never cut over, never freed.
	SidecarMigrationSkip SidecarMigrationResolution = "skip"
	// A whole move's no_admin alone: this device joins the repo's admins in the source's log, where that log lets it,
	// and moves the repo.
	SidecarMigrationTake SidecarMigrationResolution = "take"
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
	// The inventory's totals, the destination's room (-1 unknown), and the time left (storage_migrate_estimate.go).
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
	// Whether a merge's names were signed into the destination's config (storage_migrate_names.go).
	NamesCarried bool `json:"names_carried,omitempty"`
	// The clashes are detected and recorded: nothing moves before.
	Detected bool `json:"detected,omitempty"`
	// An export's date where the source is one (an import's), which keep both's name gives: "(export 20 Nov)".
	SourceExportMillis int64 `json:"source_export_millis,omitempty"`
	// The date of the export that brought the destination back, 0 for any other: keep both names its copy by it.
	DestinationExportMillis int64 `json:"destination_export_millis,omitempty"`
	// A whole move (storage_migrate_whole.go): the store with its log and config into a destination with no log of
	// its own, which continues the source's Genesis.
	Whole bool `json:"whole,omitempty"`
	// Where a move to a Team's storage is, "" for every other migration (storage_move_run.go).
	Stage StorageMoveStage `json:"stage,omitempty"`
	// A move of the storage that the person chose, home from our servers or to another device, nil for every other
	// migration (storage_home.go).
	Home *SidecarMigrationHome `json:"home,omitempty"`
	// Such a move's own (storage_upgrade.go), nil for every other migration.
	Upgrade *SidecarMigrationToHosted `json:"upgrade,omitempty"`
	// What stays on this device because it couldn't be read or compared.
	KeptByteCount int64 `json:"kept_byte_count,omitempty"`
	KeptCount     int64 `json:"kept_count,omitempty"`
	// The second device alone: what is in its trash and can't be restored once it has changed over, and the agents and
	// servers that it alone had let in, which are connected again afterwards.
	TrashNames     []string `json:"trash_names,omitempty"`
	ReconnectNames []string `json:"reconnect_names,omitempty"`
	// Those of ReconnectNames that only deliver into folders, which they can't do in the merged ones until then.
	DepositingNames []string `json:"depositing_names,omitempty"`
	// Who can read this device's folders by the network's rules and couldn't here. The person's yes names exactly them.
	ReaderNames []string `json:"reader_names,omitempty"`
	// Such a move's own (storage_upgrade_second.go), nil for every other migration.
	Second *SidecarMigrationSecond `json:"second,omitempty"`
	// A whole move's destination sequences the log: the source never appends to it again.
	LogHandedOver bool `json:"log_handed_over,omitempty"`
	// A store removal's (storage_migrate_keep.go): the position of the store indexer's designation it was proposed
	// under, and of the one its start named this device by, 0 before; another designation since gives it up.
	StoreProposedAt uint64 `json:"store_proposed_at,omitempty"`
	StoreNamedAt    uint64 `json:"store_named_at,omitempty"`
	// The log's position as it was proposed: a second designation from before it is no word given since.
	StoreProposedThrough uint64 `json:"store_proposed_through,omitempty"`
	// The nonce of the designation its start signed, kept before the post, nil before: a stop that left StoreNamedAt
	// unset leaves the removal's own word told from one a person gave since.
	StoreNamingNonce []byte `json:"store_naming_nonce,omitempty"`
	// Each other device a store removal leaves on an island of its own, for the person's review.
	Leaves []*SidecarMigrationLeave `json:"leaves,omitempty"`
}

// One device a store removal leaves with a store of its own.
type SidecarMigrationLeave struct {
	SidecarId Id `json:"sidecar_id"`
	// The device's name in the network's config, "" for none.
	Name string `json:"name,omitempty"`
}

// A deep copy, which a caller may change without changing the engine's record.
func (self *SidecarMigration) clone() *SidecarMigration {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Source = self.Source.clone()
	copied.Destinations = storageMigrateCloneStores(self.Destinations)
	if self.Destination != nil {
		destination := self.Destination.clone()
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
	copied.Readmit = cloneStorageMigrateReadmit(self.Readmit)
	copied.Upgrade = self.Upgrade.clone()
	copied.Home = self.Home.clone()
	copied.TrashNames, copied.ReconnectNames = slices.Clone(self.TrashNames), slices.Clone(self.ReconnectNames)
	copied.DepositingNames = slices.Clone(self.DepositingNames)
	copied.ReaderNames = slices.Clone(self.ReaderNames)
	copied.Second = self.Second.clone()
	copied.Leaves = cloneStorageMigrationLeaves(self.Leaves)
	copied.StoreNamingNonce = bytes.Clone(self.StoreNamingNonce)
	return &copied
}

// A copy of the destinations and the authenticated store references they carry.
func storageMigrateCloneStores(refs []StorageStoreRef) []StorageStoreRef {
	copied := slices.Clone(refs)
	for i, ref := range refs {
		copied[i] = ref.clone()
	}
	return copied
}

// A deep copy of the repo's record.
func (self *SidecarMigrationRepo) clone() *SidecarMigrationRepo {
	copied := *self
	copied.OwnerId = storageMigrateCloneId(self.OwnerId)
	copied.ClashId = storageMigrateCloneId(self.ClashId)
	copied.SourceCutId = storageMigrateCloneId(self.SourceCutId)
	copied.ArrivalId = storageMigrateCloneId(self.ArrivalId)
	copied.Stays = storageMigrateCloneId(self.Stays)
	copied.ActivationDigest = bytes.Clone(self.ActivationDigest)
	copied.ReaderIds = slices.Clone(self.ReaderIds)
	copied.RefsSha256, copied.GroupFormSha256 = bytes.Clone(self.RefsSha256), bytes.Clone(self.GroupFormSha256)
	if self.Closed != nil {
		closed := *self.Closed
		copied.Closed = &closed
	}
	copied.BroughtGitRefs = slices.Clone(self.BroughtGitRefs)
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
	copied.ReaderIds, copied.ReaderNames = slices.Clone(self.ReaderIds), slices.Clone(self.ReaderNames)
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

// Whether the inventory waits for the person's review, when they may leave repos out of the move.
func (self *SidecarMigration) awaitsReview() bool {
	return self.State == SidecarMigrationPaused && self.NeedsReview && !self.Reviewed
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
// An empty address requests the network mailcfg for discovery.
type StorageMigrationMailConfigFunction func(ctx context.Context, store StorageStoreRef, client *EvsClient, address string) (*MailConfig, error)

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
	// The destination's repos from its own verified log, which a clash is found by; nil asks the engine's Repos.
	Repos func(ctx context.Context) ([]*SidecarMigrationRepo, error)
	// The source's repos from its own verified log as it is now, which a merge lists again before it counts them; nil keeps
	// the list the merge was recorded with.
	SourceRepos func(ctx context.Context) ([]*SidecarMigrationRepo, error)
	// Judges who could read repoId in the destination's targetId who can't in the source: errStorageBringReaders for
	// somebody the person hasn't let. Nil where the two stores have one log.
	CheckReaders func(ctx context.Context, migrationId Id, repoId Id, targetId Id) error
	// Files the repo's RepoCreate in the destination's log before it is placed there, idempotently under migrationId.
	// Nil where the destination's log names the moved repos already.
	CreateRepo func(ctx context.Context, migrationId Id, repoId Id) error
	// Refiles the repo's admissible source grants under the destination's log, idempotently under migrationId.
	RefileGrants func(ctx context.Context, migrationId Id, repoId Id) error
	// Told of each repo once the destination serves it, before the merge says that it moved: this device's own clients of the
	// destination take the repo's group there. Nil where it has none.
	Moved func(ctx context.Context, repoId Id)
	// Brings this device's own keys of a repo the destination has to the destination's client, which a merge into that
	// repo reads and writes by. Nil where the client holds them already.
	TargetKeys func(ctx context.Context, repoId Id) error
	// The source device's name, for a kept repo's and a merge's suffixes where the migration was recorded without one.
	SourceLabel string
	// The display names the source's config gives its repos (config_repo_names.go); the destination's come with Repos.
	// Nil where no names are read, so no two repos meet by name.
	SourceNames func(ctx context.Context) (map[Id]string, error)
	// Names repos in the destination's config, one base for them all, as the act the person confirmed by starting the
	// merge. Nil where this device may not, which offers no keep both and leaves the source's names behind.
	Rename func(ctx context.Context, names map[Id]string) error
	// The two logs' config repos, and the seam their settings are read and signed through
	// (storage_migrate_config_across.go). Config is nil where this device may not sign the destination's settings, which
	// leaves the source's with it, unasked; ReadSettings then tells whether something stays.
	ConfigRepos  func(ctx context.Context) (source Id, destination Id, err error)
	Config       StorageConfigMergeSeam
	ReadSettings StorageConfigMergeSeam
	// The merge of a member's vault over these two stores (storage_migrate_merge_vault.go); nil offers none.
	MergeVault StorageMergeFunc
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
	// Opens a whole move's stores; nil refuses every whole move.
	WholeAccess StorageMigrationWholeAccessFunction
	// The first and last steps of a store removal (storage_migrate_keep.go); nil refuses every one.
	Removal *StorageMigrationRemoval
	// A test's barrier (§11.13.1's resume row), nil in production: an error ends the run there as a kill would.
	Barrier  func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error
	Settings *SidecarStorageMigrateSettings
	Clock    func() time.Time
	// Called after each record is written, outside every lock, nil for none: a Sidecar's StorageChanged, so the bar's
	// fields (FillStorageStatus) raise a storage event as a migration moves.
	Changed func()
	// Keeps this device's keychain open over a run while it gets on, until release (Sidecar.holdOpen). Each run is an act
	// of a person's (storageMigrateConfirmed); one that went on by itself may not hold. Nil keeps nothing.
	Hold func(ctx context.Context) (held context.Context, release func())
	// Keep both's rename for a move within one log, where two repos never meet by name: a Sidecar's own engine wires
	// none. A merge names repos through its access (StorageMigrationMergeAccess.Rename).
	Rename StorageMigrationRenameFunction
	// The merges by kind, nil for the process's (RegisterStorageMerge; storage_migrate_merge.go).
	Merges *StorageMergeRegistry
	// Supplies the mailcfg reader for authenticating a signed group inbox's address.
	MailConfig StorageMigrationMailConfigFunction
	// The config merge's reads and its config writer's signing (storage_migrate_merge_config.go), nil failing a
	// config merge closed before it reads anything.
	Config StorageConfigMergeSeam
	// A directory of this device's a merge may use for scratch, and the system git by its absolute path: a git
	// merge's exports (storage_migrate_merge_git.go). Either empty refuses a git merge before it writes. A Sidecar's own
	// engine has neither yet (incomplete).
	ScratchDir string
	GitPath    string
	// The merges' limits, nil for DefaultStorageMergeSettings (storage_migrate_merge.go's incomplete row).
	MergeSettings *StorageMergeSettings
	// What a short wait for a step under way is timed on; nil is real time.
	Waits Clock
}

// The migration engine. See the file header.
type StorageMigrationEngine struct {
	// A Sidecar's enrollment for this engine. Nil on a standalone engine.
	enrollment    *Id
	args          *StorageMigrationEngineArgs
	settings      *SidecarStorageMigrateSettings
	mergeSettings *StorageMergeSettings
	// Ordinary endpoint clients can share a config follower. A listeners run requires its own two store views.
	openListenerStores func(context.Context, StorageStoreRef, StorageStoreRef) (*storageMigrationListenerStores, error)
	// what the parts moving with a repo registered (storage_migrate_hook.go)
	hooks storageMigrationHooks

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
		args.Clock = RealClock{}.Now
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

// The core replaces this pointer on enrollment, including after a logout and rejoin of the same network.
// Keep it for comparison only. A prior enrollment's cached records belong to its old keychain.
func (self *Sidecar) migrationEnrollment() *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.networkId
}

// One engine per enrollment, with sealed records under the network's storage directory. The hosted store
// uses this Sidecar's evs client and the island uses its store handle. Reading the engine is quiet.
// The component announces the bar after startup and each saved step raises a storage event.
func (self *Sidecar) StorageMigrations() *StorageMigrationEngine {
	key := weak.Make(self)
	engine, first := func() (*StorageMigrationEngine, bool) {
		self.migrationEngine.lock.Lock()
		defer self.migrationEngine.lock.Unlock()
		networkId := self.migrationEnrollment()
		if networkId == nil || self.instance == nil {
			return nil, false
		}
		previous, _ := self.migrationEngine.value.(*StorageMigrationEngine)
		if previous != nil && previous.enrollment == networkId {
			return previous, false
		}
		store, err := self.instance.Store(networkId).Directory("storage", "storage")
		if err != nil {
			return nil, false
		}
		// a run that outlives this Sidecar holds the engine, which reaches the Sidecar through key alone
		held := func() (*Sidecar, error) {
			if sidecar := key.Value(); sidecar != nil && sidecar.migrationEnrollment() == networkId {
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
				// This device's inventory proposes candidates. A listeners run obtains its destination catalog
				// from the selected store's own verified follower before deciding how a repo meets it.
				sidecar, err := held()
				if err != nil {
					return nil, err
				}
				return sidecar.storageMigrationRepos()
			},
			MergeAccess: func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationMergeAccess, error) {
				sidecar, err := held()
				if err != nil {
					return nil, err
				}
				if sourceNeeded && storageMigrationReadySource != nil {
					storageMigrationReadySource(sidecar, source)
				}
				return sidecar.ScopedStorageMigrationAccess(sidecar.storageMigrationAuthority())(ctx, source, destination, sourceNeeded)
			},
			WholeAccess: func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationWholeAccess, error) {
				sidecar, err := held()
				if err != nil {
					return nil, err
				}
				if storageMigrationWholeAccess == nil {
					return nil, errStorageMigrateWholeIncomplete
				}
				return storageMigrationWholeAccess(ctx, sidecar, source, destination, sourceNeeded)
			},
			Removal: storageMigrationRemovalOf(held),
			MailConfig: func(ctx context.Context, ref StorageStoreRef, client *EvsClient, address string) (*MailConfig, error) {
				sidecar, err := held()
				if err != nil {
					return nil, err
				}
				return sidecar.storageMigrationMailConfig(ctx, ref, client, address)
			},
			Settings: self.storageMigrateSettings(),
			Hold: func(ctx context.Context) (context.Context, func()) {
				if sidecar, err := held(); err == nil {
					return sidecar.holdOpen(ctx)
				}
				return ctx, func() {}
			},
			Changed: func() {
				if sidecar, err := held(); err == nil {
					sidecar.StorageChanged()
				}
			},
		})
		if err != nil {
			return nil, false
		}
		engine.openListenerStores = func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef) (*storageMigrationListenerStores, error) {
			sidecar, err := held()
			if err != nil {
				return nil, err
			}
			return sidecar.openMigrationListenerStores(ctx, source, destination)
		}
		engine.enrollment = networkId
		if previous == nil {
			// Registration only appends the source. A concurrent opener must find it installed
			// as soon as it can see this engine. Later enrollments reuse the same source.
			self.RegisterStorageStatusSource("migrate", self.fillMigrationStatus)
		}
		self.migrationEngine.value = engine
		return engine, previous == nil
	}()
	if first {
		testHookBarrier("storage_migrate.publish.after", "")
	}
	if engine != nil {
		// Load outside both locks. On error the bar stays empty and the next open or
		// explicit record request retries the read and can report its error.
		_ = engine.load()
	}
	return engine
}

// Only restored records need an announcement after the component has set up its other sources.
func (self *StorageMigrationEngine) hasMigrationRecords() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.byId) != 0
}

// The current enrollment's in-memory bar. A lock or logout hides the old keychain's records.
func (self *Sidecar) fillMigrationStatus(state *SidecarStorageState) {
	self.migrationEngine.lock.Lock()
	engine, _ := self.migrationEngine.value.(*StorageMigrationEngine)
	self.migrationEngine.lock.Unlock()
	if engine == nil || engine.enrollment != self.migrationEnrollment() || self.instance.stateError() != nil {
		return
	}
	engine.fillLoadedMigrationStatus(state)
}

// An EvsClient for ref: this Sidecar's evs client's args with ref's handle's evs endpoint. It keeps none of its reads in
// memory (evs_read_shared.go), so nobody has to close it.
func (self *Sidecar) storageMigrationClient(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
	current := self.EvsClient()
	if current == nil {
		return nil, fmt.Errorf("%w: no evs client", ErrStorageStoreUnreachable)
	}
	handle := self.StoreHandle(self.storageRefNow(ref))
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
	args.observeStoreMove, args.observeStoreStop, args.repoRoute = nil, nil, nil
	settings := *args.Settings
	settings.ReadShareByteCount = 0
	args.Settings = &settings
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
		if ref.HolderId == nil {
			return -1
		}
		state := self.StorageStatus()
		if state.HolderId == nil || *state.HolderId != *ref.HolderId || !state.HolderReachable {
			// not the store in use, or its holder's service has not answered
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
	return storageMigrationReposFrom(state, identity.SidecarId, self.clock.Now())
}

// Lists a single verified policy's repos and this device's authority in that policy.
func storageMigrationReposFrom(state *ConfigState, sidecarId Id, now time.Time) ([]*SidecarMigrationRepo, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	configRepoId, _ := acl.ConfigRepoId()
	device := func(sidecarId Id) bool {
		return storageMigrateMemberDevice(state.SidecarRow(sidecarId))
	}
	repos := storageMigrateConfigRepos(acl.RepoIds(), configRepoId, acl.Repo, sidecarId, device)
	for _, repo := range repos {
		// Keep this hint through a restart between proposal and detection. Only the scoped views can confirm it.
		if acl.Repo(repo.RepoId).GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
			repo.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
			// A consented config writer administers the listener repo even when a different device created it.
			access := acl.EvsAccess(AclSidecarSubject(sidecarId), repo.RepoId, AclTokenAudienceEvs, now)
			repo.Admin = access.Rights.Has(AclEvsAdmin | AclEvsRead)
			if repo.Admin {
				repo.AdminDeviceId = nil
			}
		}
	}
	return repos, nil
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
	migrations := self.migrationSnapshot()
	for i, migration := range migrations {
		migrations[i] = migration.clone()
		self.recountRoom(migrations[i])
	}
	return migrations, nil
}

// The engine replaces whole records at save. Take references under the lock, then sort outside it.
// A caller returning a record outside the engine must clone it first.
func (self *StorageMigrationEngine) migrationSnapshot() []*SidecarMigration {
	self.stateLock.Lock()
	migrations := make([]*SidecarMigration, 0, len(self.byId))
	for _, migration := range self.byId {
		migrations = append(migrations, migration)
	}
	self.stateLock.Unlock()
	slices.SortFunc(migrations, func(a *SidecarMigration, b *SidecarMigration) int { return a.MigrationId.Cmp(b.MigrationId) })
	return migrations
}

// One migration, ErrStorageMigrationUnknown for none.
func (self *StorageMigrationEngine) Get(migrationId Id) (*SidecarMigration, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	held, ok := self.byId[migrationId]
	self.stateLock.Unlock()
	if !ok {
		return nil, ErrStorageMigrationUnknown
	}
	// the engine replaces whole records at save, so held never changes
	migration := held.clone()
	self.recountRoom(migration)
	return migration, nil
}

// Reads the destination's room again into the copy of a record whose review waits: the person may make room there, or
// leave repos out, before they approve it.
func (self *StorageMigrationEngine) recountRoom(migration *SidecarMigration) {
	if self.args.Room == nil || migration.Destination == nil || !migration.awaitsReview() {
		return
	}
	if roomByteCount, err := self.args.Room(context.Background(), *migration.Destination); err == nil {
		migration.RoomByteCount = roomByteCount
	}
}

// Whether the move leaves repo nowhere: a whole move takes the log away, and no store reads it without its settings.
func (self *SidecarMigration) requires(repo *SidecarMigrationRepo) bool {
	return self.Whole && repo.Kind == protocol.RepoKind_REPO_KIND_CONFIG
}

// Leaves a repo out of a move whose review waits (skip), or takes it in again (retry), and counts what moves.
func (self *SidecarMigration) pickRepo(repoId Id, resolution SidecarMigrationResolution) error {
	repo := self.repo(repoId)
	if repo == nil {
		return ErrStorageMigrationUnknown
	}
	if self.requires(repo) {
		return fmt.Errorf("%w: a whole move takes the network's settings", ErrStorageClashChoice)
	}
	switch {
	case resolution == SidecarMigrationSkip && repo.Step == SidecarMigrationStepInventoried:
		repo.Step = SidecarMigrationStepSkipped
		self.ByteCount -= repo.ByteCount
	case resolution == SidecarMigrationRetry && repo.Step == SidecarMigrationStepSkipped:
		repo.Step = SidecarMigrationStepInventoried
		self.ByteCount += repo.ByteCount
	case resolution != SidecarMigrationSkip && resolution != SidecarMigrationRetry:
		return fmt.Errorf("%w: %q before the move starts", ErrStorageClashChoice, resolution)
	}
	return nil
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
	// When the export that brought the destination back was made (storage_restore.go), 0 for any other destination.
	DestinationExportMillis int64
	// Counts each repo's objects and bytes in the source before the record is kept, so the bar shows what waits before
	// anyone starts the move (§11.13.1's bar row; 0 bytes: no bar). The run's inventory counts them again.
	Count bool
	// With Count, leaves out each vault the source lists no object of, so no statement either: an app makes its
	// member's vault by itself, and one nobody has put anything in is neither moved nor asked about. A proposal of
	// nothing else, or of nothing but the list of what each device listens on, whose devices write their own again in
	// the destination (listeners_merge.go), is not recorded. Only for a merge, since a whole move carries the store as
	// it is.
	LeaveEmptyVaults bool
	// A store removal's: the position of the store indexer's designation, the log's own, and the devices it leaves.
	StoreProposedAt      uint64
	StoreProposedThrough uint64
	Leaves               []*SidecarMigrationLeave
}

// Records a pending migration, which nothing moves until the person starts it. A proposal of an id already held
// answers the held migration, unchanged. Nil with no error where LeaveEmptyVaults leaves nothing to move.
func (self *StorageMigrationEngine) Propose(ctx context.Context, proposal *StorageMigrationProposal) (*SidecarMigration, error) {
	return self.propose(ctx, proposal, false)
}

// Records a pending migration, a whole move where whole says so (ProposeWhole).
func (self *StorageMigrationEngine) propose(ctx context.Context, proposal *StorageMigrationProposal, whole bool) (*SidecarMigration, error) {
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
	if whole {
		repos = storageMigrateWholeOrder(proposal.Reason, repos)
	}
	if proposal.Count {
		var err error
		if repos, err = self.countRepos(ctx, proposal.Source, repos, whole, proposal.LeaveEmptyVaults && !whole); err != nil {
			return nil, err
		}
		if proposal.LeaveEmptyVaults && !whole &&
			!slices.ContainsFunc(repos, func(repo *SidecarMigrationRepo) bool { return repo.Kind != protocol.RepoKind_REPO_KIND_LISTENERS }) {
			return nil, nil
		}
	}
	migration := &SidecarMigration{
		MigrationId: proposal.MigrationId, Reason: proposal.Reason, State: SidecarMigrationPending,
		Source: proposal.Source.clone(), Destinations: storageMigrateCloneStores(proposal.Destinations), RoomByteCount: -1,
		SourceExportMillis: proposal.SourceExportMillis, DestinationExportMillis: proposal.DestinationExportMillis, Whole: whole,
		StoreProposedAt: proposal.StoreProposedAt, StoreProposedThrough: proposal.StoreProposedThrough, Leaves: cloneStorageMigrationLeaves(proposal.Leaves),
	}
	for _, repo := range repos {
		copied := repo.clone()
		copied.Step = SidecarMigrationStepNone
		copied.SourceCutId, copied.ActivationDigest = nil, nil
		copied.BoundaryFiled, copied.GrantsRefiled = false, false
		copied.ListenerMergeApplied, copied.MergeBeganMillis, copied.BroughtGitRefs = false, 0, nil
		copied.ClashId, copied.SameId, copied.Forks = nil, "", nil
		copied.GroupAddress, copied.Error = "", ""
		migration.Repos = append(migration.Repos, copied)
		migration.ByteCount += copied.ByteCount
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
	release, err := self.claimRun(migrationId)
	if err != nil {
		return nil, err
	}
	defer release()
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	if err := migration.wholeRefusal(); err != nil {
		// refused before its destination or state is recorded, so the bar keeps it pending
		return migration, err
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
		return self.runClaimed(ctx, migration)
	}
	if err := self.begin(migration, destinationId, nil); err != nil {
		return nil, err
	}
	return self.runClaimed(ctx, migration)
}

// Records destinationId as the choice among a pending migration's destinations and the migration as running, under its
// claimed run. home changes what a whole move's record says of itself, nil for nothing.
func (self *StorageMigrationEngine) begin(migration *SidecarMigration, destinationId Id, home func(home *SidecarMigrationHome)) error {
	if migration.State != SidecarMigrationPending || migration.Destination != nil {
		return fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	var destination *StorageStoreRef
	for _, candidate := range migration.Destinations {
		if storageMigrateHolder(candidate) != destinationId {
			continue
		}
		if destination != nil && (storageMigrationEndpointMode(destination.Mode) != storageMigrationEndpointMode(candidate.Mode) ||
			!bytes.Equal(destination.GenesisSha256, candidate.GenesisSha256)) {
			return fmt.Errorf("%w: more than one store matches the destination holder", errInvalidSettings)
		}
		chosen := candidate.clone()
		destination = &chosen
	}
	if destination == nil {
		return fmt.Errorf("%w: not one of the migration's destinations", errInvalidSettings)
	}
	if migration.removesStore() {
		// the network's store stands whole at this device before it becomes this device's island
		destination.Mode = StorageModeNetwork
	}
	if !migration.removesStoreHere() {
		if err := storageMigrateCheckHolders(migration.Source, *destination); err != nil {
			return err
		}
	}
	migration.Destination = destination
	migration.beginHome()
	if home != nil && migration.Home != nil {
		home(migration.Home)
	}
	migration.State = SidecarMigrationRunning
	migration.Error = ""
	return self.save(migration)
}

// A store's holder as Start names it: the zero id for the hosted store.
func storageMigrateHolder(ref StorageStoreRef) Id {
	if ref.HolderId == nil {
		return Id{}
	}
	return *ref.HolderId
}

// A holder's island and its network store can be the same service. A mode change on one holder belongs to the
// current-store switch. Cutting and freeing a repo there would also free the destination's copy.
// Two stores of one holder under two Geneses are two, each its own service and directory: the one a new device founded,
// its island or the network's store since, and the one an export brought back to it (storage_restore.go) or that it had
// before it joined a store that left it since (storage_leave.go).
func storageMigrateCheckHolders(source StorageStoreRef, destination StorageStoreRef) error {
	beside := !storageRefHosted(source) && !storageRefHosted(destination) &&
		len(source.GenesisSha256) == sha256.Size && len(destination.GenesisSha256) == sha256.Size && !bytes.Equal(source.GenesisSha256, destination.GenesisSha256)
	if storageSameStore(source, destination) && !beside ||
		!storageRefHosted(source) && storageMigrateHolder(source) == (Id{}) ||
		!storageRefHosted(destination) && storageMigrateHolder(destination) == (Id{}) {
		return fmt.Errorf("%w: a migration requires two distinct store holders", ErrStorageMigrationIncomplete)
	}
	return nil
}

// Resolves a clash on repoId. A detected clash takes resolution as its answer (keep-both, merge or skip, one of its
// choices), as ResolveClash does; a clash a repo's run raised takes retry, which runs the repo's move again from its
// start, or skip, which leaves it in the source, or take, where it is offered. Once no clash stands the migration runs
// again. While the inventory waits for its review, skip leaves a repo that clashes with nothing out of the move, to fit
// the room or because the person picks what moves (DESIGN-UI ST7; D-UI-5), and retry takes it in again; nothing runs
// until the review is approved.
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
	// a clash the repo's run raised is answered as T19's, even where a detected clash of the repo stands answered
	raised := slices.IndexFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool {
		return clash.ClashId == nil && clash.RepoId == repoId
	})
	if clash := migration.clashOfRepo(repoId); clash != nil && raised < 0 {
		return self.answerClaimed(ctx, migration, clash, resolution)
	}
	if migration.awaitsReview() {
		if err := migration.pickRepo(repoId, resolution); err != nil {
			return nil, err
		}
		return migration, self.save(migration)
	}
	if migration.State != SidecarMigrationClashed {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	repo := migration.repo(repoId)
	if repo == nil {
		return nil, ErrStorageMigrationUnknown
	}
	if raised < 0 {
		// a repo no question stands on: an answer would undo what its move did
		return nil, fmt.Errorf("%w: no clash of the repo waits", ErrStorageClashChoice)
	}
	if !slices.Contains(migration.Clashes[raised].Answers(), resolution) || resolution == SidecarMigrationSkip && migration.requires(repo) {
		return nil, fmt.Errorf("%w: %q is not offered", ErrStorageClashChoice, resolution)
	}
	switch resolution {
	case SidecarMigrationRetry:
		if clash := migration.Clashes[raised]; clash.Reason == SidecarMigrationClashReaders {
			repo.ReaderIds = slices.Clone(clash.ReaderIds)
		}
		repo.Step = SidecarMigrationStepNone
		repo.SourceCutId, repo.ActivationDigest = nil, nil
		repo.BoundaryFiled = false
		repo.ListenerMergeApplied = false
	case SidecarMigrationSkip:
		repo.Step = SidecarMigrationStepSkipped
	case SidecarMigrationTake:
		repo.Step, repo.Take = SidecarMigrationStepNone, true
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
	return self.runClaimed(ctx, migration)
}

// §18's Resolve(clashId, choice), as `ur storage migrate --resolve <clash> keep-both|merge|skip` and
// Migrations().Resolve call it: the answer to one detected clash, among its choices, else ErrStorageClashChoice
// (keep both of a singleton among them).
func (self *StorageMigrationEngine) ResolveClash(ctx context.Context, clashId Id, choice string, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, clash, release, err := self.claimClash(clashId)
	if err != nil {
		return nil, err
	}
	defer release()
	return self.answerClaimed(ctx, migration, clash, SidecarMigrationResolution(choice))
}

// Finds the migration to claim, then reads the clash from the claimed current record.
func (self *StorageMigrationEngine) claimClash(clashId Id) (*SidecarMigration, *SidecarMigrationClash, func(), error) {
	migrations, err := self.List()
	if err != nil {
		return nil, nil, nil, err
	}
	for _, listed := range migrations {
		if listed.clash(clashId) == nil {
			continue
		}
		release, err := self.claimRun(listed.MigrationId)
		if err != nil {
			return nil, nil, nil, err
		}
		migration, err := self.Get(listed.MigrationId)
		if err != nil {
			release()
			return nil, nil, nil, err
		}
		if clash := migration.clash(clashId); clash != nil {
			return migration, clash, release, nil
		}
		release()
	}
	return nil, nil, nil, fmt.Errorf("%w: no migration holds the clash", ErrStorageClashChoice)
}

// Records one detected clash's answer before its effect (FS-133) with the migration claimed.
func (self *StorageMigrationEngine) answerClaimed(ctx context.Context, migration *SidecarMigration, clash *SidecarMigrationClash, choice SidecarMigrationResolution) (*SidecarMigration, error) {
	if migration.State != SidecarMigrationClashed {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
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
	return self.runClaimed(ctx, migration)
}

// Asks a running migration to stop at its next barrier; a migration with no run in this process stops at once. A run that
// took a paused one and has yet to record that it runs is asked too.
func (self *StorageMigrationEngine) Pause(migrationId Id, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, err := self.Get(migrationId)
	if err != nil {
		return nil, err
	}
	paused := migration.State == SidecarMigrationPaused
	if migration.State != SidecarMigrationRunning && !paused {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
	}
	self.stateLock.Lock()
	running := self.running[migrationId]
	switch {
	case running:
		self.pausing[migrationId] = true
	case !paused:
		self.running[migrationId] = true
	}
	self.stateLock.Unlock()
	if running {
		return migration, nil
	}
	if paused {
		return nil, fmt.Errorf("%w: %s", ErrStorageMigrationState, migration.State)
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

// Runs a paused migration again, one a kill left running, or one that failed, from its record: a step is recorded only
// once it is done, so what failed is tried again and nothing before it is.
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
	switch {
	case migration.State == SidecarMigrationClashed && migration.Destination != nil && !migration.openClash():
		// every answer recorded and a kill before the run took them (FS-133)
	case migration.State == SidecarMigrationClashed:
		return migration, ErrStorageClashOpen
	case migration.State == SidecarMigrationFailed && migration.openClash():
		// another repo of the run that failed waits for an answer, whose run goes on from here
		migration.State = SidecarMigrationClashed
		return migration, errors.Join(ErrStorageClashOpen, self.save(migration))
	case migration.State == SidecarMigrationFailed:
	case migration.State != SidecarMigrationPaused && migration.State != SidecarMigrationRunning:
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
	if self.args.Hold != nil {
		held, release := self.args.Hold(ctx)
		defer release()
		ctx = held
	}
	run, err := self.newRun(ctx, migration)
	if err != nil && migration.Whole && migration.Destination != nil && ctx.Err() == nil {
		return self.wholeUnopened(migration, err)
	}
	if err != nil {
		if ctx.Err() == nil && (storageMigrateWholeRetryable(err) || self.pauseAsked(migration.MigrationId)) {
			// a store whose holder is away as the run opens it stops the run as one that leaves in its middle does, and so
			// does a pause asked before the run came to a barrier
			migration.State, migration.Error = SidecarMigrationPaused, err.Error()
			return migration.clone(), errors.Join(err, self.save(migration))
		}
		return migration, err
	}
	if run.mergeAccess != nil && run.mergeAccess.Close != nil {
		defer run.mergeAccess.Close()
	}
	if run.whole != nil && run.whole.Close != nil {
		defer run.whole.Close()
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
	engine    *StorageMigrationEngine
	migration *SidecarMigration
	// The record, where migration is one repo's part of it under an id of its own, nil where migration is the record.
	recorded    *SidecarMigration
	source      *EvsClient
	destination *EvsClient
	mergeAccess *StorageMigrationMergeAccess
	whole       *StorageMigrationWholeAccess
	keys        *StorageMigrateKeys
	listeners   *storageMigrationListenerStores
	// What the last copy round newly took from the source, and how many versions the destination held after it, a round
	// that stopped half-way among them.
	tookByteCount       int64
	arrivedVersionCount uint64
	pace                storageMigratePace
}

// Opens the clients for the stores named by a saved migration.
func (self *StorageMigrationEngine) newRun(ctx context.Context, migration *SidecarMigration) (*storageMigrationRun, error) {
	if migration.Destination == nil {
		return nil, fmt.Errorf("%w: no destination chosen", ErrStorageMigrationState)
	}
	if !migration.removesStoreHere() {
		if err := storageMigrateCheckHolders(migration.Source, *migration.Destination); err != nil {
			return nil, err
		}
	}
	if migration.Whole {
		return self.newWholeRun(ctx, migration)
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
	run.keys.recordMaxByteCount = storageMigrateRecordMaxByteCount(self.settings)
	return run, nil
}

// A barrier: the test's hook, and a pause asked. errStorageMigratePaused ends the run paused.
var errStorageMigratePaused = errors.New("storage: the migration paused")

// The destination is ready, but the source has yet to confirm the exact release.
var errStorageMigrateSourcePending = errors.New("storage: the source release remains unconfirmed")

// A repo can retry after an existing store connection fails or its service refuses nothing.
var errStorageMigrateRetryPending = errors.New("storage: migration work awaits a store response")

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
	if self.recorded != nil {
		return self.engine.save(self.recorded)
	}
	return self.engine.save(self.migration)
}

// The run's steps. A kill (the context's end, or a barrier's error) leaves the record as the last step left it; a
// pause records paused; a repo's mismatch records clash; anything else the services refuse fails the migration.
func (self *storageMigrationRun) drive(ctx context.Context) error {
	migration := self.migration
	err := self.steps(ctx)
	if handled, err := self.homeEnded(ctx, err); handled {
		return err
	}
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errStorageMigrateClashOpen):
		return ErrStorageClashOpen
	case errors.Is(err, errStorageMigratePaused):
		migration.State = SidecarMigrationPaused
		return self.save()
	case errors.Is(err, ErrStorageMigrationHandoverRefused):
		return errors.Join(err, self.returnToPending(err))
	case errors.Is(err, errStorageMigrateActivationChanged), errors.Is(err, errStorageMigrateSourcePending), errors.Is(err, errStorageMigrateRetryPending):
		migration.State = SidecarMigrationPaused
		migration.Error = err.Error()
		return errors.Join(err, self.save())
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
	if self.whole != nil && self.source == nil {
		return self.switchStores(ctx)
	}
	if self.mergeAccess == nil && self.whole == nil {
		if err := self.selectListenerStores(ctx); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		if self.listeners != nil {
			defer self.listeners.close()
		}
	}
	// the repos that wait for a key, and what the merges among them say
	var waitingForKeys []*SidecarMigrationRepo
	var waitingForStore, waitingToMerge error
	advance := func(repo *SidecarMigrationRepo) error {
		err := self.moveRepo(ctx, repo)
		var reopened *storageMigrateReopenError
		var mergeKey *storageMigrateMergeKeyError
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.As(err, &reopened):
			// A reopened clash waits for a new choice while the other repos continue.
		case errors.Is(err, ErrStorageMigrateKeysWaits):
			waitingForKeys = append(waitingForKeys, repo)
		case errors.As(err, &mergeKey):
			waitingForKeys = append(waitingForKeys, repo)
			waitingToMerge = errors.Join(waitingToMerge, err)
		case errors.Is(err, errStorageMigrateSourcePending), errors.Is(err, errStorageMigrateActivationChanged):
			waitingForStore = errors.Join(waitingForStore, err)
		case self.mergeAccess != nil && StoreUnanswered(err), self.whole != nil && storageMigrateWholeRetryable(err),
			evsWriteOvertaken(err), evsReadOvertaken(err), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT):
			// the overtaken ones: a store's other writers overtook every try of a merge's write or read, which refused
			// nothing; the last: the destination still copies a path epoch, for which the next version waits (§11.13.1)
			waitingForStore = errors.Join(waitingForStore, errStorageMigrateRetryPending, err)
		default:
			var clash *storageMigrateClashError
			if !errors.As(err, &clash) {
				return err
			}
			repo.Error = clash.Error()
			raised := &SidecarMigrationClash{
				RepoId: repo.RepoId, Reason: clash.reason, Name: repo.Name, Kind: repo.Kind, Required: migration.requires(repo),
			}
			var readers *storageBringReadersError
			if errors.As(err, &readers) {
				raised.ReaderIds, raised.ReaderNames = readers.ids, readers.names
			}
			migration.Clashes = append(migration.Clashes, raised)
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
	if self.whole != nil {
		if err := self.takeWholeRepos(ctx); err != nil {
			return err
		}
	}
	if !storageMigrationInventoried(migration) {
		if err := self.inventory(ctx); err != nil {
			if (self.mergeAccess != nil || self.whole != nil) && StoreUnanswered(err) {
				return errors.Join(waitingForStore, errStorageMigrateRetryPending, err)
			}
			return err
		}
		if err := errors.Join(self.readSourceNames(ctx), self.offerConfig(ctx)); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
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
	if self.whole != nil {
		if err := self.homeFetch(ctx); err != nil {
			return err
		}
		// the destination holds no log of the network's, and so no repo to meet
		if err := self.handOverLog(ctx); err != nil {
			return err
		}
	}
	if !migration.Detected {
		if self.whole == nil {
			if err := self.detect(ctx); evsReadOvertaken(err) {
				// a store's other writers overtook every try of a read, which refused nothing: the resume detects again
				return errors.Join(errStorageMigrateRetryPending, err)
			} else if err != nil {
				return err
			}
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
	// Detection can expose an untyped logical transfer for the first time in this run.
	if self.mergeAccess == nil && self.whole == nil && self.listeners == nil && slices.ContainsFunc(migration.Repos, self.unclassifiedMerge) {
		if err := self.selectListenerStores(ctx); err != nil {
			return errors.Join(errStorageMigrateRetryPending, err)
		}
		defer self.listeners.close()
	}
	if self.listeners != nil && len(migration.Repos) > 1 {
		// Check the listener route and any unclassified transfer before an earlier repo moves in a mixed run.
		for _, repo := range migration.Repos {
			if repo.Finished() || self.routeOf(repo) == storageMigrateRouteSkip ||
				repo.Kind != protocol.RepoKind_REPO_KIND_LISTENERS && !self.unclassifiedMerge(repo) {
				continue
			}
			if err := self.checkListenerMerge(ctx, repo, self.routeOf(repo)); err != nil {
				return errors.Join(errStorageMigrateRetryPending, err)
			}
		}
	}
	if err := self.carryNames(ctx); err != nil {
		return err
	}
	for _, repo := range storageMigrateMoveOrder(migration.Repos) {
		if repo.Finished() || self.mergeAccess != nil && repo.canDeliverWithoutSource() {
			continue
		}
		if clash := migration.clashOfRepo(repo.RepoId); clash != nil && clash.Open() {
			// a config merge's review, or an answer a refused effect reopened: only that repo waits
			continue
		}
		if err := advance(repo); err != nil {
			return err
		}
	}
	if 0 < len(waitingForKeys) && waitingForStore == nil && !migration.openClash() {
		if err := self.retryKeys(ctx, func() (bool, error) {
			waiting := waitingForKeys
			waitingForKeys, waitingToMerge = nil, nil
			for _, repo := range waiting {
				if err := advance(repo); err != nil {
					return false, err
				}
			}
			return 0 < len(waitingForKeys) && waitingForStore == nil && !migration.openClash(), nil
		}); err != nil {
			return err
		}
	}
	if migration.openClash() {
		migration.State = SidecarMigrationClashed
		return self.save()
	}
	if err := errors.Join(waitingForStore, waitingToMerge); err != nil {
		return err
	}
	if clears, err := self.homeClears(ctx); err != nil {
		return err
	} else if clears {
		return self.steps(ctx)
	}
	if self.whole != nil {
		return self.switchStores(ctx)
	}
	if 0 < len(waitingForKeys) {
		migration.State = SidecarMigrationPaused
	} else {
		migration.State = SidecarMigrationDone
	}
	return self.save()
}

// Has deliver make the deliveries and the merges that wait for a key again, every KeysRetryInterval until none waits or
// KeysRetryTime passed, with the time that the tries take themselves, which is long where many repos wait: a device's own
// first use of a moved repo turns its key, and a device that its network's store just admitted is handed the keys of that
// store's repos a moment later. What waits for either asks nothing of the person.
func (self *storageMigrationRun) retryKeys(ctx context.Context, deliver func() (waits bool, err error)) error {
	settings, clock := self.engine.settings, self.engine.args.Clock
	began := clock()
	for waited := time.Duration(0); 0 < settings.KeysRetryInterval && max(waited, clock().Sub(began)) < settings.KeysRetryTime; waited += settings.KeysRetryInterval {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-RealClock{}.After(settings.KeysRetryInterval):
		}
		if self.engine.pauseAsked(self.migration.MigrationId) {
			return errStorageMigratePaused
		}
		if waits, err := deliver(); err != nil || !waits {
			return err
		}
	}
	return nil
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

// The error that stopped work on this repo.
func (self *storageMigrateClashError) Error() string {
	return self.reason + ": " + self.err.Error()
}

// The cause for errors.Is and errors.As.
func (self *storageMigrateClashError) Unwrap() error {
	return self.err
}

// One repo's steps from its record's, by the route its clash's answer or its same-id meeting gives it.
func (self *storageMigrationRun) moveRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	route := self.routeOf(repo)
	if route == storageMigrateRouteSkip {
		// the answer's effect: left where it is, never cut over, never freed
		repo.Step = SidecarMigrationStepSkipped
		self.migration.Estimate = self.timeLeft()
		return self.save()
	}
	if !repo.Admin {
		return &storageMigrateClashError{reason: SidecarMigrationClashNoAdmin, err: errors.New("this device is no admin of the repo")}
	}
	if self.mergeAccess != nil && !repo.Finished() && self.migration.agentsWait(repo) {
		return errStorageMigrateAgentsWait
	}
	var copyStarted time.Time
	for !repo.Finished() && !self.homeHolds(repo) {
		if repo.Step == SidecarMigrationStepPlaced {
			// the copy rounds are next (storage_migrate_hook.go)
			self.engine.runHooks(ctx, self.migration, repo, StorageMigrationHookCopying)
		}
		if self.copiesNext(repo) {
			began, err := self.beginCopy(repo)
			if err != nil {
				return err
			}
			copyStarted = began
		}
		if repo.Error == StorageRepoDamagedWords {
			repo.Error = ""
		}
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
			if errors.Is(err, ErrStorageDamaged) {
				// the repo's row says which one it is: the move's error has its id alone, since a log may show that
				repo.Error = StorageRepoDamagedWords
			}
			err = fmt.Errorf("repo %s, toward %s: %w", repo.RepoId, next, err)
			if roomErr := self.homeRoom(err); roomErr != nil {
				return roomErr
			}
			if storageMigrateRoomRefusal(err) {
				return self.waitForRoom(ctx, repo, err)
			}
			return err
		}
		repo.Step = next
		if next == SidecarMigrationStepFinal && !copyStarted.IsZero() {
			self.pace.copied(repo.ByteCount, self.engine.args.Clock().Sub(copyStarted))
		}
		self.migration.Estimate = self.timeLeft()
		if next == SidecarMigrationStepMerged && repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS {
			repo.ListenerMergeApplied = true
		}
		if err := self.save(); err != nil {
			return err
		}
		if point := storageMigrationHookPointAfter(next); point != "" {
			self.engine.runHooks(ctx, self.migration, repo, point)
		}
		if barrier := storageMigrateBarrierAfter(next); barrier != "" {
			if err := self.barrier(ctx, barrier, repo.RepoId); err != nil {
				return err
			}
		}
	}
	return nil
}

// Whether a store refused what a move writes for want of room: its cap, its disk's reserve or the plan's storage.
func storageMigrateRoomRefusal(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
}

// The destination ran out of room under a repo's copy: nothing of the repo was freed, so it waits as a clash, which a
// retry copies again once there is room and a skip leaves where it is, while the other repos go on. A merge's source
// the cut stopped takes writes again meanwhile; a whole move's went with its log.
func (self *storageMigrationRun) waitForRoom(ctx context.Context, repo *SidecarMigrationRepo, cause error) error {
	if self.whole == nil && storageMigrateSourceCut(repo.Step) {
		repo.Step = SidecarMigrationStepReopening
		if err := self.save(); err != nil {
			return err
		}
		if err := self.restoreReopenedSource(ctx, repo); err != nil {
			return err
		}
	}
	return &storageMigrateClashError{reason: SidecarMigrationClashNoRoom, err: cause}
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
	if self.whole != nil {
		return self.wholeStep(ctx, repo)
	}
	if self.mergeAccess != nil && repo.Kind == protocol.RepoKind_REPO_KIND_CONFIG {
		return self.configStep(ctx, repo, route)
	}
	switch route {
	case storageMigrateRouteMove, storageMigrateRouteKeepBoth:
		if self.mergeAccess == nil && repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS {
			return repo.Step, errors.Join(errStorageMigrateRetryPending, self.checkListenerMerge(ctx, repo, route))
		}
	case storageMigrateRouteMerge, storageMigrateRoutePrefix, storageMigrateRouteExtends:
		// A saved protected arrival cannot resume through the ordinary logical merge's cut or free, nor one into
		// another log without the stores that check its release.
		mergeKind := storageMigrateMergeKind(repo)
		across := self.mergeAccess != nil && self.mergeAccess.Repos != nil && route == storageMigrateRouteMerge && storageMigrateMergesAcross(mergeKind) &&
			(mergeKind != protocol.RepoKind_REPO_KIND_VAULT || self.mergeOf(mergeKind) != nil)
		if !across && (self.mergeAccess != nil || repo.SourceCutId != nil) || repo.GrantsRefiled || repo.BoundaryFiled || len(repo.ActivationDigest) != 0 {
			return repo.Step, fmt.Errorf("%w: merging into an existing repo needs a verified source release", ErrStorageMigrationIncomplete)
		}
		if err := self.checkListenerMerge(ctx, repo, route); err != nil {
			needsProof := repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS || repo.Kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED
			if needsProof && repo.Step == SidecarMigrationStepMerged {
				// Never retry the write on a saved merge. Hold its release until both views and the result verify.
				return repo.Step, errors.Join(errStorageMigrateSourcePending, err)
			}
			if needsProof && !errors.Is(err, ErrStorageMergeRefused) {
				return repo.Step, errors.Join(errStorageMigrateRetryPending, err)
			}
			if storageMigrateSourceCut(repo.Step) || errors.Is(err, ErrStorageMergeRefused) {
				return repo.Step, self.reopen(ctx, repo, SidecarMigrationMerge, err)
			}
			return repo.Step, err
		}
		if err := self.checkMergeReaders(ctx, repo, route); err != nil {
			return repo.Step, err
		}
	}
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
	case SidecarMigrationStepFinal, SidecarMigrationStepActivated:
		// An older record may have activated the destination before verifying its objects.
		return SidecarMigrationStepVerified, self.verify(ctx, repo)
	case SidecarMigrationStepVerified:
		// Activation is idempotent. An interruption here can resume from the verified record.
		if err := self.activate(ctx, repo); err != nil {
			return SidecarMigrationStepFreed, err
		}
		if self.mergeAccess != nil && self.mergeAccess.Moved != nil {
			self.mergeAccess.Moved(ctx, repo.RepoId)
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
