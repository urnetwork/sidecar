//go:build !ios_extension && !sidecar_http

// Merges by kind (§11.12's merge table, D-EVS-78, D-UI-6; FS-133): a clash's merge writes the source's content into
// the destination's repo through this device, which reads both stores.
//
//	registry  RegisterStorageMerge(kind, merge), one merge per RepoKind. A kind with none offers keep both and skip
//	          alone, and a singleton skip alone, so no clash offers a merge that is not built: never a false merge.
//	          This track registers general (file-mode refs file by file, git-mode refs' branches beside the
//	          destination's; storage_migrate_merge_files.go, storage_migrate_merge_git.go), config (ST9's review;
//	          storage_migrate_merge_config.go) and mailcfg (the union, the destination's record kept). Agents (the
//	          union, D-SKILL-13's suffix; agents_merge.go), mail (the union by message id; mail_merge.go), the vault
//	          and listeners register from their own tracks (M5, M7, M13a)
//	contract  every write a merge makes is create-only or held to the version it read (QD-721's IfVersion), so a rerun
//	          after a kill takes what the last run wrote as its own; a merge that cannot take the repo whole answers
//	          ErrStorageMergeRefused before it writes, and the engine reopens the clash without merge
//	          (storage_migrate_clash.go's reopen)
//	same id   a diverged repo of the same id merges by its kind's merge with Forks set: a general repo's replay
//	          writes the source's versions past each ref's fork as a write queue would (storage_migrate_replay.go),
//	          the union kinds take the union; a repo whose source extends the destination writes its later versions
//	          by the same replay, its first version check that fails a destination that moved meanwhile
//	          (ErrStorageMergeConflict), and a prefix writes nothing. Group inboxes and listeners always use their
//	          own merges for later versions, since a replay would sign other devices' records as this device
//	memory    a files merge and a replay read each version into a Blob (blob.go), never whole in memory past the
//	          budget, and list a directory at a time: §11.15's working set; a mailcfg record is read whole within
//	          RecordMaxByteCount, an agent's files within the skill's read bounds (agents_merge.go), and a config's
//	          policies within ConfigPolicyMaxByteCount
//
// Each merge runs after the source's cut-over, so nothing the source takes meanwhile is left behind.
//
// Incomplete: where two repos merge, the source's id is moved to the destination's store with no repo there, so a
// device's queued write for it fails at the holder's answer, as a write to a moved repo with no destination would.
// StorageMergeSettings rides the engine's args: SidecarStorageMigrateSettings (settings_storage.go, outside this
// track's files) does not carry it yet, so a host tunes it only through the engine. No child-process working-set
// probe (sidecartest/heapprobe) measures these paths yet.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The merge cannot take this repo whole: a ref or a file it has no way to carry, or a seam it needs not wired.
	ErrStorageMergeRefused = errors.New("storage: the merge cannot take this repo whole")
	// A same-id repo's destination moved since its clash was detected: a replay's version check refused.
	ErrStorageMergeConflict = errors.New("storage: the destination moved since the clash was detected")
)

// The merges' limits (QD-702).
type StorageMergeSettings struct {
	// 64 KiB: the most bytes of a mailcfg record a merge reads, past which it refuses.
	RecordMaxByteCount int64
	// 1,000: the most items a config review offers, each a device name, a tag or a rule, past which the merge
	// refuses: the review rides the migration's record (storage_migrate_record.go's 1 MiB bound).
	ConfigItemMaxCount int
	// 512 KiB: the most bytes of a config's policy source a config merge reads, past which it refuses: a merge holds
	// both policies with their standardized copies and the merged one, so a policy at the ACL parse's own 4 MiB
	// (AclPolicySettings.SourceMaxByteCount) would pass §11.15's working set.
	ConfigPolicyMaxByteCount int64
	// 4 KiB: the most bytes of a review item's label, the wizard's line, which shows a tag's owners and a rule whole;
	// settings with a longer one are not offered.
	ConfigLabelMaxByteCount int
	// 10,000: the most git refs a migration's record notes as brought, 35 bytes each, a small part of its bound. One past
	// them is compared with the destination's alone at a resume, which may bring again a ref deleted there since.
	BroughtGitRefMaxCount int
	// The mail merge's (mail_merge.go).
	Mail *MailMergeSettings
}

// The merges' defaults.
func DefaultStorageMergeSettings() *StorageMergeSettings {
	return &StorageMergeSettings{
		RecordMaxByteCount:       64 * 1024,
		ConfigItemMaxCount:       1000,
		ConfigPolicyMaxByteCount: 512 * 1024,
		ConfigLabelMaxByteCount:  4 * 1024,
		BroughtGitRefMaxCount:    10_000,
		Mail:                     DefaultMailMergeSettings(),
	}
}

// What a merge is given.
type StorageMergeArgs struct {
	MigrationId Id
	Kind        protocol.RepoKind
	// The canonical address verified in mailcfg when a general group inbox matches another.
	GroupAddress string
	// The source's repo and the destination's it merges into, each through this device's client of its store: one id
	// for a same-id repo, whose Forks name each ref's last common version; nil Forks for two repos.
	Source      *EvsRepo
	Destination *EvsRepo
	Forks       []*StorageMigrateFork
	// Where each repo of the migration ends in the destination: its own id where it moves or is kept beside, the
	// destination's repo it merges into, none where it is skipped. A record naming a repo (mailcfg's mailbox) follows.
	Targets map[Id]Id
	// The source's name in a suffix (storage_migrate_clash.go's label): the device's, "hosted" or "export 20 Nov".
	SourceLabel string
	// The mover's sealed store, which a merge's Blobs spill to.
	Store SidecarStore
	// The config merge's seam and the review items its config writer approved (storage_migrate_merge_config.go).
	Config   StorageConfigMergeSeam
	Approved []string
	// A git merge's scratch directory and the system git (storage_migrate_merge_git.go).
	ScratchDir string
	GitPath    string
	// A same-id replay's: whether a path both sides changed keeps both (a diverged repo's merge) or stops the replay
	// as ErrStorageMergeConflict (a repo that extended the destination at its detection).
	KeepBoth bool
	// Write nothing: read both sides, and answer in the result's Missing and Behind what the destination lacks. A
	// source may be freed only after a call that answered 0 for both.
	Compare bool
	// What this merge cannot carry is left out, counted in Behind and named, and the rest is carried. Without it such
	// a thing refuses the merge before it writes, for a caller that frees the source whatever the result says.
	LeaveBehind bool
	// When an earlier run of this merge began to write, in unix ms, 0 for its first run: a file that run wrote is not
	// written again, whatever the destination's people did with it since (storageMergeLanded).
	BeganMillis int64
	// Whether an earlier run of this merge brought the git ref of a mark whole, and what notes that this one did
	// (storageMergeGitMark); nil keeps none. A ref that was brought is not imported again, for the same reason.
	GitRefBrought func(mark string) bool
	NoteGitRef    func(mark string) error
	Settings      *StorageMergeSettings
}

// What a merge did, for the wizard's summary.
type StorageMergeResult struct {
	// Files and records written into the destination's repo, those written beside one of the destination's under
	// the source's suffix, the destination's own kept where both held one, and git refs imported.
	Written int
	Beside  int
	Kept    int
	Refs    int
	// Compare's: what of the source the destination lacks, or holds with other content where the source's should
	// stand. What an erasure or a removal on either side names is not missing.
	Missing int
	// What the merge cannot carry (StorageMergeArgs.LeaveBehind), and the names of the first
	// StorageMergeBehindNameMaxCount of them, for the person.
	Behind      int
	BehindNames []string
}

// The most names a result carries of what stays behind; Behind counts them all.
const StorageMergeBehindNameMaxCount = 100

// Counts one thing that stays behind, by the name the person knows it by.
func (self *StorageMergeResult) leaveBehind(name string) {
	self.Behind += 1
	if len(self.BehindNames) < StorageMergeBehindNameMaxCount {
		self.BehindNames = append(self.BehindNames, name)
	}
}

// Whether a read found nothing to carry: content that an erasure destroyed, or a path where nothing stands.
func storageMergeGone(err error) bool {
	return errors.Is(err, ErrEvsErased) || errors.Is(err, ErrEvsPathAbsent)
}

// Whether a read failed for content that is damaged, lost or withheld with no erasure naming it. It isn't gone: a merge
// that may leave things behind names it, so its store is not freed, and never counts it as carried.
func storageMergeUnreadable(err error) bool {
	return !storageMergeGone(err) &&
		(errors.Is(err, ErrEvsObjectMissing) || errors.Is(err, ErrEvsSealInvalid) || errors.Is(err, ErrEvsEntryRefused))
}

// A merge of one kind: see the file header's contract.
type StorageMergeFunc func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error)

// Merges by RepoKind. Safe for concurrent use.
type StorageMergeRegistry struct {
	stateLock sync.Mutex
	byKind    map[protocol.RepoKind]StorageMergeFunc
}

// An empty registry: a kind with no merge offers none.
func NewStorageMergeRegistry() *StorageMergeRegistry {
	return &StorageMergeRegistry{byKind: map[protocol.RepoKind]StorageMergeFunc{}}
}

// Registers kind's merge, replacing any; nil removes it. The unspecified kind takes none.
func (self *StorageMergeRegistry) Register(kind protocol.RepoKind, merge StorageMergeFunc) {
	if kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if merge == nil {
		delete(self.byKind, kind)
		return
	}
	self.byKind[kind] = merge
}

// kind's merge, nil for none.
func (self *StorageMergeRegistry) Lookup(kind protocol.RepoKind) StorageMergeFunc {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.byKind[kind]
}

// The kinds with a merge, in kind order.
func (self *StorageMergeRegistry) Kinds() []protocol.RepoKind {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kinds := []protocol.RepoKind{}
	for kind := range self.byKind {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

// A copy, which a caller extends without changing this one.
func (self *StorageMergeRegistry) Clone() *StorageMergeRegistry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := NewStorageMergeRegistry()
	for kind, merge := range self.byKind {
		copied.byKind[kind] = merge
	}
	return copied
}

// A git-mode ref's merge on the desktop legs (storage_migrate_merge_git.go), nil elsewhere, where a git ref refuses
// its merge before anything is written: ready says whether it can run at all, before a merge writes anything.
var (
	storageMergeGitReady func(args *StorageMergeArgs) error
	storageMergeGitRef   func(ctx context.Context, args *StorageMergeArgs, refName []byte, result *StorageMergeResult) error
)

// Beside ErrStorageMergeRefused, that git's history isn't merged on this device: another try ends the same.
var errStorageMergeNoGit = errors.New("storage: git's history isn't merged on this device")

// Whether a git-mode ref's merge can run for args: ErrStorageMergeRefused with errStorageMergeNoGit where this leg has none
// or a seam it needs is not wired.
func storageMergeGitCheck(args *StorageMergeArgs) error {
	if storageMergeGitReady == nil || storageMergeGitRef == nil {
		return fmt.Errorf("%w: %w: a git ref", ErrStorageMergeRefused, errStorageMergeNoGit)
	}
	return storageMergeGitReady(args)
}

// The process's merges, which an engine with none of its own uses.
var storageMerges = NewStorageMergeRegistry()

// Registers kind's merge in the process's registry (see the file header).
func RegisterStorageMerge(kind protocol.RepoKind, merge StorageMergeFunc) {
	storageMerges.Register(kind, merge)
}

// A copy of the process's merges, for an engine's own registry.
func StorageMerges() *StorageMergeRegistry {
	return storageMerges.Clone()
}

// The engine's merges.
func (self *StorageMigrationEngine) merges() *StorageMergeRegistry {
	if self.args.Merges != nil {
		return self.args.Merges
	}
	return storageMerges
}

// Where each repo of the migration ends in the destination (StorageMergeArgs.Targets).
func (self *storageMigrationRun) mergeTargets() map[Id]Id {
	targets := map[Id]Id{}
	for _, repo := range self.migration.Repos {
		switch self.routeOf(repo) {
		case storageMigrateRouteSkip:
		case storageMigrateRouteMerge:
			if clash := self.migration.clashOfRepo(repo.RepoId); clash != nil && clash.WithRepoId != nil {
				targets[repo.RepoId] = *clash.WithRepoId
			}
		default:
			if repo.Step != SidecarMigrationStepSkipped {
				targets[repo.RepoId] = repo.RepoId
			}
		}
	}
	return targets
}

// Only an explicit merge choice may target another repo.
func storageMigrateMergeTarget(repo *SidecarMigrationRepo, clash *SidecarMigrationClash) Id {
	if clash != nil && clash.WithRepoId != nil {
		return *clash.WithRepoId
	}
	return repo.RepoId
}

// Use the selected client's own verified ACL and live identity. Listener writes belong to each admitted writer,
// while the source lifecycle needs a consented config writer (§26.6).
func storageMigrateRequireListenerRights(client *EvsClient, repoId Id, required AclEvsRights) error {
	view, err := client.verifier.config()
	if err != nil {
		return err
	}
	holder, ok := view.(interface{ Acl() (*AclState, error) })
	if !ok || client.args.Identity == nil {
		return fmt.Errorf("%w: no verified listener authority", ErrStorageMigrationIncomplete)
	}
	acl, err := holder.Acl()
	if err != nil {
		return err
	}
	identity := client.args.Identity()
	if identity == nil || identity.NetworkId != client.NetworkId() || acl == nil || acl.Repo(repoId).GetKind() != protocol.RepoKind_REPO_KIND_LISTENERS {
		return ErrSidecarActNoAuthority
	}
	access := acl.EvsAccess(AclSidecarSubject(identity.SidecarId), repoId, AclTokenAudienceEvs, client.clock.Now())
	if !access.Rights.Has(required) {
		return fmt.Errorf("%w: %w on listeners repo %s", ErrSidecarActNoAuthority, errInsufficientRights, repoId)
	}
	return nil
}

// Check both selected stores before cutting the source and again on resume. A saved route from an older engine
// may predate classification of listeners, whose versionless files only their own publishers sign (§26.6).
func (self *storageMigrationRun) checkListenerMerge(ctx context.Context, repo *SidecarMigrationRepo, route storageMigrateRoute) error {
	// The same log must identify its standing singleton at both ends. A stale destination catalog
	// cannot turn a missing listener row into permission to place a new repo.
	if route == storageMigrateRouteMove || route == storageMigrateRouteKeepBoth {
		return fmt.Errorf("%w: no standing listener target on the selected destination", ErrStorageMigrationIncomplete)
	}
	unclassified := repo.Kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED
	if unclassified && (self.listeners == nil || self.source != self.listeners.source || self.destination != self.listeners.destination) {
		return fmt.Errorf("%w: an unclassified merge requires both selected stores", ErrStorageMigrationIncomplete)
	}
	if self.listeners != nil && (unclassified || repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS) {
		if err := self.listeners.verify(ctx); err != nil {
			return err
		}
	}
	source, err := storageMigrateRepoRow(self.migration.Source, self.source, repo)
	if err != nil {
		return err
	}
	var clash *SidecarMigrationClash
	if route == storageMigrateRouteMerge {
		clash = self.migration.clashOfRepo(repo.RepoId)
	}
	target := &SidecarMigrationRepo{RepoId: storageMigrateMergeTarget(repo, clash), Kind: repo.Kind}
	destination, err := storageMigrateRepoRow(*self.migration.Destination, self.destination, target)
	if err != nil {
		return err
	}
	if unclassified && (source.GetKind() == protocol.RepoKind_REPO_KIND_UNSPECIFIED || source.GetKind() != destination.GetKind() ||
		!bytes.Equal(source.GetRepoId(), repo.RepoId.Bytes()) || !bytes.Equal(destination.GetRepoId(), target.RepoId.Bytes()) ||
		!aclRepoRowStands(source) || !aclRepoRowStands(destination) ||
		route == storageMigrateRouteMerge && (clash == nil || clash.WithRepoId == nil || clash.Kind != source.GetKind())) {
		return fmt.Errorf("%w: an unclassified merge needs matching standing repo rows", ErrStorageMigrationIncomplete)
	}
	const listeners = protocol.RepoKind_REPO_KIND_LISTENERS
	if source.GetKind() != listeners && destination.GetKind() != listeners {
		return nil
	}
	if repo.Kind != listeners || repo.GroupAddress != "" || self.listeners == nil ||
		self.source != self.listeners.source || self.destination != self.listeners.destination ||
		self.source == self.destination || self.source.NetworkId() != self.destination.NetworkId() ||
		storageSameStore(self.migration.Source, *self.migration.Destination) {
		return fmt.Errorf("%w: the listeners merge no longer matches both stores", ErrStorageMigrationIncomplete)
	}
	if route == storageMigrateRouteMerge && (clash == nil || clash.WithRepoId == nil || clash.Kind != repo.Kind) {
		return fmt.Errorf("%w: the selected listeners clash has no matching target", ErrStorageMigrationIncomplete)
	}
	if err := storageMigrateRequireListenerRights(self.source, repo.RepoId, AclEvsRead|AclEvsAdmin); err != nil {
		return err
	}
	if repo.Step == SidecarMigrationStepMerged && !repo.ListenerMergeApplied {
		return fmt.Errorf("%w: the saved merge predates the listener handler", ErrStorageMigrationIncomplete)
	}
	if repo.Step == SidecarMigrationStepMerged || route == storageMigrateRoutePrefix {
		// A prefix writes nothing. A refork that changes the route to an extension rechecks write access.
		if err := storageMigrateRequireListenerRights(self.destination, target.RepoId, AclEvsRead); err != nil {
			return err
		}
	} else {
		if err := storageMigrateRequireListenerRights(self.destination, target.RepoId, AclEvsRead|AclEvsWrite); err != nil {
			return err
		}
		if self.engine.merges().Lookup(repo.Kind) == nil {
			return fmt.Errorf("%w: no listeners merge", ErrStorageMergeRefused)
		}
	}
	// A config row, a raw ref listing and a saved handler result cannot prove what the destination holds.
	if self.listeners.checkData == nil {
		return fmt.Errorf("%w: these stores cannot attest an existing listeners repo transfer", ErrStorageMigrationIncomplete)
	}
	return self.listeners.checkData(ctx, self.migration.MigrationId, repo.clone(), target.RepoId, route)
}

// What repo's merge is given: the destination's repo its clash meets, else its own id.
func (self *storageMigrationRun) mergeArgs(repo *SidecarMigrationRepo, clash *SidecarMigrationClash) *StorageMergeArgs {
	destinationId := storageMigrateMergeTarget(repo, clash)
	args := &StorageMergeArgs{
		MigrationId: self.migration.MigrationId, Kind: repo.Kind, GroupAddress: repo.GroupAddress,
		Source: self.source.Repo(repo.RepoId), Destination: self.destination.Repo(destinationId), Targets: self.mergeTargets(),
		SourceLabel: self.sourceLabel(), Store: self.engine.args.Store,
		Config: self.configSeam(), ScratchDir: self.engine.args.ScratchDir, GitPath: self.engine.args.GitPath,
		Settings: self.engine.mergeSettings,
	}
	if destinationId == repo.RepoId {
		args.Forks = repo.Forks
	}
	if clash != nil {
		args.Approved = slices.Clone(clash.Approved)
	}
	return args
}

// What a merge into a repo of another log needs first: this device's keys of that repo, and the sidecars its source
// alone admits, listed for the person.
func (self *storageMigrationRun) prepareMergeAcross(ctx context.Context, targetId Id) error {
	if self.mergeAccess == nil {
		return nil
	}
	if self.mergeAccess.TargetKeys != nil {
		if err := self.mergeAccess.TargetKeys(ctx, targetId); err != nil {
			return err
		}
	}
	return self.prepareReadmit(ctx)
}

// A merge into another log's repo whose key has not reached this device yet: the source stays cut, and the run asks again
// before it stops paused (retryKeys).
type storageMigrateMergeKeyError struct {
	err error
}

// What the merge waits for, and what the key client said.
func (self *storageMigrateMergeKeyError) Error() string {
	return "storage: this device waits for its key of the repo it merges into: " + self.err.Error()
}

// The cause, and that the source is not released.
func (self *storageMigrateMergeKeyError) Unwrap() []error {
	return []error{errStorageMigrateSourcePending, self.err}
}

// Whether a merge's error is a key on its way to this device. The key client says so in other words where a merge reads,
// and it reads first, than where it writes: CurrentRepoKey's ErrGkmUnavailable, with no generation held or none opened,
// EnsureWritable's ErrGkmKeyMissing, and ErrGkmAuthAhead of a delivery ahead of the log as read here. A gkm that gives no
// answer is no such wait: the run stops for its store.
func storageMigrateKeyWaits(err error) bool {
	return !StoreUnanswered(err) && (errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrGkmUnavailable) ||
		errors.Is(err, ErrGkmAuthAhead) || errors.Is(err, ErrEvsKeyMissing))
}

// The merge step: the clash's merge by kind, or a same-id repo's later versions (storage_migrate_replay.go), a
// prefix's none. A refusal reopens the clash without merge; a version check a same-id repo's replay meets reopens it
// as diverged.
func (self *storageMigrationRun) merge(ctx context.Context, repo *SidecarMigrationRepo, route storageMigrateRoute) error {
	if repo.GroupAddress == "" && storageMigrateIsGroupInbox(self.source, repo.RepoId) && route != storageMigrateRoutePrefix {
		return self.reopen(ctx, repo, SidecarMigrationMerge, fmt.Errorf("%w: the group inbox has no verified address", ErrStorageMergeRefused))
	}
	if route == storageMigrateRoutePrefix {
		return nil
	}
	var clash *SidecarMigrationClash
	if route == storageMigrateRouteMerge {
		clash = self.migration.clashOfRepo(repo.RepoId)
	}
	merge := storageMigrateReplay
	if route != storageMigrateRouteExtends || repo.GroupAddress != "" || repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS {
		merge = self.mergeOf(storageMigrateMergeKind(repo))
		if merge == nil {
			return self.reopen(ctx, repo, SidecarMigrationMerge, fmt.Errorf("%w: no merge of a %s repo", ErrStorageMergeRefused, repo.Kind))
		}
	}
	args := self.mergeArgs(repo, clash)
	args.KeepBoth = route == storageMigrateRouteMerge
	if args.GroupAddress != "" {
		if err := self.checkGroupMerge(ctx, args); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return self.reopen(ctx, repo, "", err)
		}
	}
	if repo.Kind != protocol.RepoKind_REPO_KIND_CONFIG {
		// a config is signed through its writer, never deposited into
		if err := self.prepareMergeAcross(ctx, args.Destination.RepoId()); err != nil {
			return err
		}
	}
	acrossAgents := self.mergeAccess != nil && repo.Kind == protocol.RepoKind_REPO_KIND_AGENTS
	if acrossAgents {
		if err := self.prepareAgentsAcross(ctx); err != nil {
			return err
		}
		args.LeaveBehind = true
	}
	args.BeganMillis = repo.MergeBeganMillis
	if repo.MergeBeganMillis == 0 {
		// before its first write, by the clock its pushes are signed with
		repo.MergeBeganMillis = self.destination.clock.Now().UnixMilli()
		if err := self.save(); err != nil {
			return err
		}
	}
	args.GitRefBrought = func(mark string) bool { return slices.Contains(repo.BroughtGitRefs, mark) }
	args.NoteGitRef = func(mark string) error { return self.noteBroughtGitRef(repo, mark) }
	result, err := merge(ctx, args)
	if err == nil && acrossAgents {
		err = storageMigrateAgentsBehind(result)
	}
	if err != nil {
		if self.mergeAccess != nil && storageMigrateKeyWaits(err) {
			return &storageMigrateMergeKeyError{err: err}
		}
		if errors.Is(err, errStorageConfigReviewChanged) {
			return self.reopen(ctx, repo, "", err)
		}
		if errors.Is(err, ErrEvsPathKind) {
			// a file below what the destination holds as a file, which no later try could write either
			err = fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
		}
		if errors.Is(err, ErrStorageMergeRefused) || errors.Is(err, ErrStorageMergeConflict) {
			return self.reopen(ctx, repo, SidecarMigrationMerge, err)
		}
		return err
	}
	return nil
}

// Notes in the migration's record that repo's merge brought the git ref of mark, before the merge goes on.
func (self *storageMigrationRun) noteBroughtGitRef(repo *SidecarMigrationRepo, mark string) error {
	noted := 0
	for _, other := range self.migration.Repos {
		noted += len(other.BroughtGitRefs)
	}
	if self.engine.mergeSettings.BroughtGitRefMaxCount <= noted || slices.Contains(repo.BroughtGitRefs, mark) {
		return nil
	}
	repo.BroughtGitRefs = append(repo.BroughtGitRefs, mark)
	return self.save()
}
