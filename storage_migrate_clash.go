//go:build !ios_extension && !sidecar_http

// A migration's clashes (§11.12's clash rows, D-EVS-78, D-UI-5, D-UI-6, D-TEST-20, FS-133; owner decision 816): after
// the inventory and before any repo moves, each source repo meets the destination's, and a meeting is a clash the
// person answers, one at a time, before anything moves (storage_migrate.go's answer).
//
//	match     by id first: a repo the destination holds by id is judged by its history (same id, below); else a
//	          singleton, which a network holds one of by kind (config, mailcfg, listeners) and a member one of (its
//	          vault, its agents repo, its mailbox; a group inbox one per address); else a repo of the same kind and
//	          display name. A signed general group inbox authenticates its address through that store's mailcfg.
//	          The destination's repos are the Repos function's answer for it. An engine with none
//	          matches by id alone, probing the destination (GET .../refs: NOT_FOUND or MOVED is no repo there, a
//	          moved tombstone arriving again by the place row), and a repo with a kind or a name fails it closed,
//	          ErrStorageMigrationIncomplete, since a clash it cannot see could be a second singleton
//	order     D-UI-5's: settings (config), addresses (mailcfg), mail and listeners, then the rest by size, the largest
//	          first, then by name and id; each clash's Order is its place from 1, the wizard's "2 of 5"
//	choices   a singleton: merge and skip; another repo of its kind and name: keep both, merge and skip; a diverged
//	          repo of the same id: merge and skip, since keep both needs a second id. Merge only where the kind has a
//	          registered merge (storage_migrate_merge.go), the config's only where the engine has a config writer's
//	          seam, so a kind with none offers keep both and skip, and a singleton skip alone: never a false merge.
//	          Keep both only where the engine has a rename and the source a name: "notes (Pixel)", "notes (hosted)"
//	          or "notes (export 20 Nov)". None is chosen ahead
//	same id   each ref's chains on both stores folded in step from C_0, a log page at a time
//	          (EvsSettings.MovedFoldPageCount, so no log is held whole), to the last version both agree at: past it
//	          the source alone on some ref and the destination on none, the source extends the destination and only
//	          its later versions move, no clash; the destination alone, the source is a prefix and nothing moves;
//	          both on any ref, diverged, a clash. A ref the destination lacks is the source's to write whole, and one
//	          the source lacks moves nothing. After the cut the meeting is judged again (refork) and recorded before
//	          anything is written, so the replay's forks are the ones a kill resumes from
//	reopen    an answer's effect that cannot be made, a merge that refuses or a keep both with no rename, reopens the
//	          clash without that choice, then restores the source to active where the cut had taken it; a same-id repo
//	          whose destination moved since its detection reopens as diverged, offering merge where its kind has one
//
// Incomplete: the chains compared are the stores' logs as served, each checked against its own head; neither log's
// statements are verified against its store's config here, which the destination's readers do (11.9), and the
// replay's own version checks hold every write. A reader that pinned the source's versions past the fork meets other
// statements at those numbers in the destination, which §6.4 allows, comparing pins within one store alone.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How a repo the destination holds by id meets it (D-TEST-20).
type StorageMigrateSameId string

const (
	// The destination holds no repo of the id.
	StorageMigrateSameIdNone StorageMigrateSameId = ""
	// The source's history contains the destination's head on every ref: only its later versions move.
	StorageMigrateSameIdExtends StorageMigrateSameId = "extends"
	// The destination's contains the source's on every ref: nothing moves.
	StorageMigrateSameIdPrefix StorageMigrateSameId = "prefix"
	// Both moved past their last common version on some ref: a clash, merge or skip.
	StorageMigrateSameIdDiverged StorageMigrateSameId = "diverged"
)

// One ref of a same-id repo as detection found it: the last version both stores' chains agree at, and each store's
// head version, 0 where the store lacks the ref.
type StorageMigrateFork struct {
	RefId              Id                  `json:"ref_id"`
	Kind               protocol.EvsRefKind `json:"kind"`
	Mode               protocol.EvsRefMode `json:"mode"`
	Version            uint64              `json:"version"`
	SourceVersion      uint64              `json:"source_version"`
	DestinationVersion uint64              `json:"destination_version"`
}

// A same-id repo whose later versions could not be written as they stood: its clash, which offers merge where the
// replay met a destination that moved (diverged) and skip alone where it refused.
const SidecarMigrationClashSameId = "same_id"

// A detected clash's id: the migration's and the repo's, so a detection run again after a kill names it alike.
func storageMigrateClashId(migrationId Id, repoId Id) Id {
	digest := sha256.New()
	digest.Write([]byte("ur storage migrate clash"))
	digest.Write(migrationId.Bytes())
	digest.Write(repoId.Bytes())
	return Id(digest.Sum(nil)[:16])
}

// D-UI-5's rank: settings, addresses, mail and listeners, then the rest.
func storageMigrateClashRank(repo *SidecarMigrationRepo) int {
	switch storageMigrateMergeKind(repo) {
	case protocol.RepoKind_REPO_KIND_CONFIG:
		return 0
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		return 1
	case protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_LISTENERS:
		return 2
	}
	return 3
}

// The repos in D-UI-5's order: by rank, then the largest first, then by name and id, so an order is the same on
// every run.
func storageMigrateClashOrder(repos []*SidecarMigrationRepo) []*SidecarMigrationRepo {
	ordered := slices.Clone(repos)
	slices.SortStableFunc(ordered, func(a *SidecarMigrationRepo, b *SidecarMigrationRepo) int {
		if order := cmp.Compare(storageMigrateClashRank(a), storageMigrateClashRank(b)); order != 0 {
			return order
		}
		if order := cmp.Compare(b.ByteCount, a.ByteCount); order != 0 {
			return order
		}
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return a.RepoId.Cmp(b.RepoId)
	})
	return ordered
}

// The singleton a repo is, by kind and, for a member's, its owner or a group inbox's address: false for a kind a
// network may hold many of. An owner-bound singleton whose owner the Repos function did not give fails closed.
func storageMigrateSingletonKey(repo *SidecarMigrationRepo) (string, bool, error) {
	if repo.GroupAddress != "" {
		return "group/" + repo.GroupAddress, true, nil
	}
	switch repo.Kind {
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_LISTENERS:
		return repo.Kind.String(), true, nil
	case protocol.RepoKind_REPO_KIND_MAILBOX:
		if repo.Address != "" {
			return repo.Kind.String() + "/address/" + strings.ToLower(repo.Address), true, nil
		}
		fallthrough
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_AGENTS:
		if repo.OwnerId == nil {
			return "", false, fmt.Errorf("%w: a %s repo's owner, by which it is a member's one", ErrStorageMigrationIncomplete, repo.Kind)
		}
		return repo.Kind.String() + "/" + repo.OwnerId.String(), true, nil
	}
	return "", false, nil
}

// The repo's registered merge. Group inboxes have general storage but use the mail merge.
func storageMigrateMergeKind(repo *SidecarMigrationRepo) protocol.RepoKind {
	if repo.GroupAddress != "" {
		return protocol.RepoKind_REPO_KIND_MAILBOX
	}
	return repo.Kind
}

// Reads a signed standing group marker from this store's verified config.
func storageMigrateIsGroupInbox(client *EvsClient, repoId Id) bool {
	row, err := client.Repo(repoId).repoRow()
	return err == nil && storageMigrateGroupInboxRow(row, repoId)
}

// The signed row must describe this particular standing group inbox.
func storageMigrateGroupInboxRow(row *protocol.AclRepo, repoId Id) bool {
	return bytes.Equal(row.GetRepoId(), repoId.Bytes()) && mailRepoStands(row) &&
		row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && row.GetInbox() == protocol.RepoInbox_REPO_INBOX_GROUP
}

// Authenticates the mailbox binding in the address's signed history before using it as a singleton key.
func (self *storageMigrationRun) classifyGroupInbox(ctx context.Context, ref StorageStoreRef, client *EvsClient, repo *SidecarMigrationRepo) error {
	repo.GroupAddress = ""
	row, err := client.Repo(repo.RepoId).repoRow()
	if err != nil && repo.Kind == protocol.RepoKind_REPO_KIND_GENERAL && repo.Address != "" {
		return fmt.Errorf("%w: group inbox metadata for %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	if !storageMigrateGroupInboxRow(row, repo.RepoId) {
		return nil
	}
	if repo.Address == "" || self.engine.args.MailConfig == nil {
		return fmt.Errorf("%w: group inbox %s needs a verified mailcfg address", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	config, err := self.engine.args.MailConfig(ctx, ref, client, repo.Address)
	if err != nil {
		return fmt.Errorf("%w: group inbox %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	if config == nil {
		return fmt.Errorf("%w: group inbox %s has no mailcfg", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	zone, _, err := config.zone()
	if err != nil {
		return fmt.Errorf("%w: group inbox %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	recipient, err := ParseMailRecipient(zone.Root, repo.Address)
	if err != nil || recipient.Kind != MailAddressKindName {
		return fmt.Errorf("%w: group inbox %s has no valid address", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	name, ok := config.recipientName(recipient)
	if !ok {
		return fmt.Errorf("%w: group inbox %s address is outside its mailcfg zone", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	replay, err := config.replay(ctx, name, nil)
	if err != nil {
		return fmt.Errorf("%w: group inbox %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	record := replay.record
	if record == nil || record.address.GetKind() != protocol.MailAddressKind_MAIL_ADDRESS_GROUP || record.mailboxRepoId != repo.RepoId {
		return fmt.Errorf("%w: mailcfg does not bind the address to group inbox %s", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	repo.GroupAddress = name.key
	return nil
}

// Rechecks a selected group's destination before the merge. Its source binding was verified when the person chose
// the repo and remains in the migration record, since moving mailcfg may already have removed the source directory.
func (self *storageMigrationRun) checkGroupMerge(ctx context.Context, args *StorageMergeArgs) error {
	if !storageMigrateIsGroupInbox(args.Source.Client(), args.Source.RepoId()) {
		return fmt.Errorf("%w: the signed source group inbox is unavailable", ErrStorageMergeRefused)
	}
	destination := &SidecarMigrationRepo{
		RepoId: args.Destination.RepoId(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Address: args.GroupAddress,
	}
	if err := self.classifyGroupInbox(ctx, *self.migration.Destination, args.Destination.Client(), destination); err != nil {
		return err
	}
	if destination.GroupAddress != args.GroupAddress {
		return fmt.Errorf("%w: the selected destination no longer has the verified group address", ErrStorageMergeRefused)
	}
	return nil
}

// Opens a mailcfg reader over the migration client's own verified ACL and EVS endpoint.
func (self *Sidecar) storageMigrationMailConfig(ctx context.Context, ref StorageStoreRef, client *EvsClient, address string) (*MailConfig, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state, err := client.verifier.config()
	if err != nil {
		return nil, err
	}
	config, ok := state.(*ConfigState)
	if !ok || config.NetworkId() != client.NetworkId() {
		return nil, ErrMailReposNoState
	}
	if len(ref.GenesisSha256) != 0 && !bytes.Equal(ref.GenesisSha256, config.genesisChain[:]) {
		return nil, fmt.Errorf("%w: mailcfg config is from a different store", ErrMailReposNoState)
	}
	acl, err := config.Acl()
	if err != nil {
		return nil, err
	}
	labels, err := self.NetworkLabels()
	if err != nil {
		return nil, err
	}
	var network NetworkLabelRow
	for _, row := range labels.Networks() {
		if row.NetworkId == client.NetworkId() && row.Root == self.settings.UserRoot {
			network = row
			break
		}
	}
	if network.Label == "" {
		return nil, ErrMailConfigNoZone
	}
	recipient, err := ParseMailRecipient(network.Root, address)
	if err != nil || recipient.Kind != MailAddressKindName || !recipient.Zone.OfNetwork(network) {
		return nil, ErrMailRecipientInvalid
	}
	var configRepoId Id
	var found bool
	if recipient.Zone.Scope == "" {
		configRepoId, _, found = mailRepoOfKind(acl, protocol.RepoKind_REPO_KIND_MAILCFG, mailRepoNetworkConfig)
	} else if mail, ok := self.mail.Load().(*MailClient); ok && mail.networkId == client.NetworkId() {
		binding, _, err := mail.bound()
		if err != nil {
			return nil, err
		}
		if scope, ok := mailScopeOf(binding.Scopes, acl, recipient.Zone.Scope); ok {
			configRepoId, found = mailScopeConfigRepo(acl, scope.MemberId)
		}
	}
	if !found {
		return nil, ErrMailNoConfig
	}
	engine := NewAclEngine(Id{}, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		return nil, err
	}
	repo := client.Repo(configRepoId)
	store := &mailConfigEvsStore{mailEvsStore: newMailEvsStore(repo, nil, nil)}
	return newMailConfig(store, &MailConfigArgs{
		Repo: repo, Network: func() NetworkLabelRow { return network }, Scope: recipient.Zone.Scope,
		Authority: &MailConfigAclAuthority{Engine: engine}, Clock: client.clock,
	}), nil
}

// A repo's kind and display name, by which another repo of the destination's meets it.
func storageMigrateNameKey(repo *SidecarMigrationRepo) string {
	return repo.Kind.String() + "\x00" + repo.Name
}

// The source's name a kept-both copy and a merge's suffixes carry (D-UI-5): the device's, "hosted", or an export's
// "export 20 Nov"; "" where the source has none to give.
func storageMigrateSourceLabel(migration *SidecarMigration) string {
	switch {
	case migration.Reason == SidecarMigrationImport:
		if migration.SourceExportMillis <= 0 {
			return ""
		}
		at := time.UnixMilli(migration.SourceExportMillis).UTC()
		return fmt.Sprintf("export %d %s", at.Day(), at.Format("Jan"))
	case migration.Source.Mode == StorageModeHosted:
		return "hosted"
	}
	return strings.TrimSpace(migration.Source.Name)
}

// Keep both's display name: the repo's, the source's name in parentheses after it (§11.12): "notes (Pixel)".
func StorageMigrateKeepBothName(name string, sourceLabel string) string {
	return name + " (" + sourceLabel + ")"
}

// What a migration's detection matches the source's repos against: the destination's, by id, singleton and name.
type storageMigrateHeld struct {
	byId       map[Id]*SidecarMigrationRepo
	singletons map[string]*SidecarMigrationRepo
	named      map[string]*SidecarMigrationRepo
}

// The destination's repos as detection matches them.
func newStorageMigrateHeld(repos []*SidecarMigrationRepo) (*storageMigrateHeld, error) {
	held := &storageMigrateHeld{byId: map[Id]*SidecarMigrationRepo{}, singletons: map[string]*SidecarMigrationRepo{}, named: map[string]*SidecarMigrationRepo{}}
	for _, repo := range repos {
		held.byId[repo.RepoId] = repo
		key, singleton, err := storageMigrateSingletonKey(repo)
		if err != nil {
			return nil, err
		}
		if singleton {
			if repo.GroupAddress != "" && held.singletons[key] != nil {
				return nil, fmt.Errorf("%w: more than one destination group inbox has the same address", ErrStorageMigrationIncomplete)
			}
			held.singletons[key] = repo
		} else if repo.Name != "" {
			held.named[storageMigrateNameKey(repo)] = repo
		}
	}
	return held, nil
}

// See the file header's match, order and choices rows: the migration's detected clashes, recorded with each repo's
// same-id meeting, replacing any earlier detection's and keeping the clashes a run raised.
func (self *storageMigrationRun) detect(ctx context.Context) error {
	migration := self.migration
	listed := self.engine.args.Repos != nil
	held, err := newStorageMigrateHeld(nil)
	if err != nil {
		return err
	}
	hasSourceGroup := false
	for _, repo := range migration.Repos {
		if repo.Finished() {
			continue
		}
		if err := self.classifyGroupInbox(ctx, migration.Source, self.source, repo); err != nil {
			return err
		}
		hasSourceGroup = hasSourceGroup || repo.GroupAddress != ""
	}
	if listed {
		repos, err := self.engine.args.Repos(ctx, *migration.Destination)
		if err != nil {
			return err
		}
		verified := make([]*SidecarMigrationRepo, 0, len(repos))
		for _, repo := range repos {
			if !hasSourceGroup && storageMigrateIsGroupInbox(self.destination, repo.RepoId) {
				// An unrelated inbox cannot collide with a general repo by its display name.
				if source := migration.repo(repo.RepoId); source != nil && !source.Finished() {
					return fmt.Errorf("%w: repo %s is a group inbox only in the destination", ErrStorageMigrationIncomplete, repo.RepoId)
				}
				continue
			}
			copied := repo.clone()
			if err := self.classifyGroupInbox(ctx, *migration.Destination, self.destination, copied); err != nil {
				return err
			}
			verified = append(verified, copied)
		}
		if held, err = newStorageMigrateHeld(verified); err != nil {
			return err
		}
	}
	label := storageMigrateSourceLabel(migration)
	clashes := []*SidecarMigrationClash{}
	for _, repo := range storageMigrateClashOrder(migration.Repos) {
		if repo.Finished() {
			continue
		}
		repo.ClashId, repo.SameId, repo.Forks = nil, StorageMigrateSameIdNone, nil
		sameId := false
		if listed {
			if match := held.byId[repo.RepoId]; match != nil {
				if match.GroupAddress != repo.GroupAddress {
					return fmt.Errorf("%w: group inbox %s does not have the same verified address in both stores", ErrStorageMigrationIncomplete, repo.RepoId)
				}
				sameId = true
			}
		} else {
			if repo.Kind != protocol.RepoKind_REPO_KIND_UNSPECIFIED || repo.Name != "" {
				return fmt.Errorf("%w: the destination's repos (no Repos function), which a clash is found by", ErrStorageMigrationIncomplete)
			}
			if sameId, err = self.destinationHolds(ctx, repo.RepoId); err != nil {
				return err
			}
		}
		mergeKind := storageMigrateMergeKind(repo)
		hasMerge := self.mergeOffered(mergeKind)
		clash := &SidecarMigrationClash{RepoId: repo.RepoId, Name: repo.Name, Kind: mergeKind}
		if sameId {
			relation, forks, err := storageMigrateSameIdOf(ctx, self.source, self.destination, repo.RepoId)
			if err != nil {
				return err
			}
			repo.SameId, repo.Forks = relation, forks
			if relation != StorageMigrateSameIdDiverged {
				continue
			}
			clash.Reason = SidecarMigrationClashDiverged
			clash.WithRepoId = storageMigrateCloneId(&repo.RepoId)
			// keep both needs a second id (D-TEST-20)
			clash.Choices = storageMigrateChoices(false, hasMerge)
		} else {
			key, singleton, err := storageMigrateSingletonKey(repo)
			if err != nil {
				return err
			}
			var with *SidecarMigrationRepo
			switch {
			case singleton && held.singletons[key] != nil:
				with = held.singletons[key]
				clash.Reason = SidecarMigrationClashSingleton
				// a network or a member holds one of these, so it cannot keep two (ST8)
				clash.Choices = storageMigrateChoices(false, hasMerge)
			case !singleton && repo.Name != "" && held.named[storageMigrateNameKey(repo)] != nil:
				with = held.named[storageMigrateNameKey(repo)]
				clash.Reason = SidecarMigrationClashName
				keepBoth := self.engine.args.Rename != nil && label != ""
				clash.Choices = storageMigrateChoices(keepBoth, hasMerge)
				if keepBoth {
					clash.KeepBothName = StorageMigrateKeepBothName(repo.Name, label)
				}
			default:
				continue
			}
			clash.WithRepoId = storageMigrateCloneId(&with.RepoId)
		}
		clashId := storageMigrateClashId(migration.MigrationId, repo.RepoId)
		clash.ClashId = &clashId
		repo.ClashId = storageMigrateCloneId(&clashId)
		clashes = append(clashes, clash)
	}
	for i, clash := range clashes {
		clash.Order = i + 1
	}
	migration.Clashes = append(slices.DeleteFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool { return clash.ClashId != nil }), clashes...)
	return nil
}

// Whether a clash of kind offers merge: a registered merge, and for the config a config writer's seam to sign through
// (storage_migrate_merge_config.go), so an engine with none never offers a merge it would refuse.
func (self *storageMigrationRun) mergeOffered(kind protocol.RepoKind) bool {
	if self.engine.merges().Lookup(kind) == nil {
		return false
	}
	return kind != protocol.RepoKind_REPO_KIND_CONFIG || self.engine.args.Config != nil
}

// A clash's choices in §18's order: keep-both, merge, skip.
func storageMigrateChoices(keepBoth bool, merge bool) []SidecarMigrationResolution {
	choices := []SidecarMigrationResolution{}
	if keepBoth {
		choices = append(choices, SidecarMigrationKeepBoth)
	}
	if merge {
		choices = append(choices, SidecarMigrationMerge)
	}
	return append(choices, SidecarMigrationSkip)
}

// Whether the destination holds repoId, for an engine with no Repos function: NOT_FOUND and MOVED are none (the
// moved tombstone a place makes arriving again, QD-1559); any other refusal fails the detection.
func (self *storageMigrationRun) destinationHolds(ctx context.Context, repoId Id) (bool, error) {
	_, err := self.destination.Repo(repoId).ListRefs(ctx, nil)
	switch {
	case err == nil:
		return true, nil
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		return false, nil
	}
	return false, err
}

// Both stores' heads of one ref, nil where a store lacks it.
type storageMigrateHeads struct {
	source      *protocol.EvsHeadSummary
	destination *protocol.EvsHeadSummary
}

// How repoId's histories on source and destination meet (the file header's same-id row), with each ref's fork.
func storageMigrateSameIdOf(ctx context.Context, source *EvsClient, destination *EvsClient, repoId Id) (StorageMigrateSameId, []*StorageMigrateFork, error) {
	sourceRefs, err := source.Repo(repoId).ListRefs(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	destinationRefs, err := destination.Repo(repoId).ListRefs(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	byRef := map[Id]*storageMigrateHeads{}
	refIds := []Id{}
	for side, listing := range []*EvsRefsListing{sourceRefs, destinationRefs} {
		for _, head := range listing.Refs {
			refId, err := IdFromBytes(head.GetRefId())
			if err != nil {
				return "", nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
			}
			if byRef[refId] == nil {
				byRef[refId] = &storageMigrateHeads{}
				refIds = append(refIds, refId)
			}
			if side == 0 {
				byRef[refId].source = head
			} else {
				byRef[refId].destination = head
			}
		}
	}
	slices.SortFunc(refIds, Id.Cmp)
	pageCount := source.verifier.movedFoldPageCount()
	forks := []*StorageMigrateFork{}
	extends, diverged := false, false
	for _, refId := range refIds {
		pair := byRef[refId]
		fork := &StorageMigrateFork{RefId: refId, SourceVersion: pair.source.GetVersion(), DestinationVersion: pair.destination.GetVersion()}
		if pair.source != nil {
			fork.Kind, fork.Mode = pair.source.GetRefKind(), pair.source.GetRefMode()
		} else {
			fork.Kind, fork.Mode = pair.destination.GetRefKind(), pair.destination.GetRefMode()
		}
		if pair.source != nil && pair.destination != nil {
			agreed, err := storageMigrateAgreed(ctx, source, destination, repoId, refId, pair, pageCount)
			if err != nil {
				return "", nil, err
			}
			fork.Version = agreed
		}
		switch {
		case fork.Version < fork.SourceVersion && fork.Version < fork.DestinationVersion:
			diverged = true
		case fork.Version < fork.SourceVersion:
			extends = true
		}
		forks = append(forks, fork)
	}
	switch {
	case diverged:
		return StorageMigrateSameIdDiverged, forks, nil
	case extends:
		// a ref where the destination alone moved on takes nothing, and diverges nowhere
		return StorageMigrateSameIdExtends, forks, nil
	}
	return StorageMigrateSameIdPrefix, forks, nil
}

// The last version through the shorter of a ref's two heads at which both stores' chains agree, each log folded a
// page at a time; where they agree through the shorter head, its log must reach that head's chain, or it is broken.
func storageMigrateAgreed(ctx context.Context, source *EvsClient, destination *EvsClient, repoId Id, refId Id, heads *storageMigrateHeads, pageCount uint64) (uint64, error) {
	through := min(heads.source.GetVersion(), heads.destination.GetVersion())
	if through == 0 {
		return 0, nil
	}
	sourceChain := EvsChainStart(repoId, refId)
	destinationChain := sourceChain
	for since := uint64(0); since < through; {
		pageThrough := min(through, since+max(1, pageCount))
		sourcePage, err := source.readLog(ctx, repoId, refId, since+1, pageThrough)
		if err != nil {
			return 0, err
		}
		destinationPage, err := destination.readLog(ctx, repoId, refId, since+1, pageThrough)
		if err != nil {
			return 0, err
		}
		want := int(pageThrough - since)
		if len(sourcePage) != want || len(destinationPage) != want {
			return 0, fmt.Errorf("%w: a log stops short of version %d", ErrEvsChainBroken, pageThrough)
		}
		for i := range want {
			version := since + uint64(i) + 1
			if sourcePage[i].GetVersion() != version || destinationPage[i].GetVersion() != version {
				return 0, fmt.Errorf("%w: a log skips version %d", ErrEvsChainBroken, version)
			}
			sourcePushId, sourceSha256, err := evsMovedLink(sourcePage[i].GetStatement())
			if err != nil {
				return 0, err
			}
			destinationPushId, destinationSha256, err := evsMovedLink(destinationPage[i].GetStatement())
			if err != nil {
				return 0, err
			}
			sourceChain = EvsChainNext(sourceChain, sourcePushId, sourceSha256)
			destinationChain = EvsChainNext(destinationChain, destinationPushId, destinationSha256)
			if sourceChain != destinationChain {
				return version - 1, nil
			}
		}
		since = pageThrough
	}
	shorter := heads.source
	if heads.destination.GetVersion() < heads.source.GetVersion() {
		shorter = heads.destination
	}
	if !bytes.Equal(shorter.GetChain(), sourceChain[:]) {
		return 0, fmt.Errorf("%w: the log does not reach its head's chain at version %d", ErrEvsChainBroken, through)
	}
	return through, nil
}

// The route a repo takes (storage_migrate.go's repoStep): its clash's answer, else its same-id meeting.
func (self *storageMigrationRun) routeOf(repo *SidecarMigrationRepo) storageMigrateRoute {
	if clash := self.migration.clashOfRepo(repo.RepoId); clash != nil {
		switch clash.Choice {
		case SidecarMigrationSkip:
			return storageMigrateRouteSkip
		case SidecarMigrationKeepBoth:
			return storageMigrateRouteKeepBoth
		case SidecarMigrationMerge:
			return storageMigrateRouteMerge
		}
	}
	switch repo.SameId {
	case StorageMigrateSameIdPrefix:
		return storageMigrateRoutePrefix
	case StorageMigrateSameIdExtends:
		return storageMigrateRouteExtends
	}
	return storageMigrateRouteMove
}

// A same-id repo's meeting judged again after its cut, the source taking no writes, and recorded before anything is
// written (the file header's same-id row): one that diverged meanwhile reopens as a clash.
func (self *storageMigrationRun) refork(ctx context.Context, repo *SidecarMigrationRepo) error {
	relation, forks, err := storageMigrateSameIdOf(ctx, self.source, self.destination, repo.RepoId)
	if err != nil {
		return err
	}
	repo.SameId, repo.Forks = relation, forks
	if relation == StorageMigrateSameIdDiverged {
		return self.reopen(ctx, repo, "", fmt.Errorf("%w: both stores moved past their last common version", ErrStorageMergeConflict))
	}
	return nil
}

// Whether a repo's recorded step leaves its source cut over: the steps between the cut and the merge's writes.
func storageMigrateSourceCut(step SidecarMigrationStep) bool {
	return step == SidecarMigrationStepCut || step == SidecarMigrationStepForked
}

// See the file header's reopen row: repo's clash reopened without choice, the source back to active where the cut
// took it; a same-id repo with no clash gets one, diverged where the destination moved since its detection.
func (self *storageMigrationRun) reopen(ctx context.Context, repo *SidecarMigrationRepo, choice SidecarMigrationResolution, cause error) error {
	restore := storageMigrateSourceCut(repo.Step)
	if restore {
		repo.Step = SidecarMigrationStepReopening
	} else {
		repo.Step = SidecarMigrationStepInventoried
	}
	repo.Error = cause.Error()
	migration := self.migration
	clash := migration.clashOfRepo(repo.RepoId)
	if clash == nil {
		clashId := storageMigrateClashId(migration.MigrationId, repo.RepoId)
		clash = &SidecarMigrationClash{
			ClashId: &clashId, RepoId: repo.RepoId, WithRepoId: storageMigrateCloneId(&repo.RepoId), Name: repo.Name,
			Kind:   storageMigrateMergeKind(repo),
			Reason: SidecarMigrationClashSameId, Choices: []SidecarMigrationResolution{SidecarMigrationSkip},
		}
		if errors.Is(cause, ErrStorageMergeConflict) {
			// the destination moved since detection: a diverged repo now, its merge the kind's
			// (storage_migrate_merge.go)
			repo.SameId = StorageMigrateSameIdDiverged
			clash.Reason = SidecarMigrationClashDiverged
			clash.Choices = storageMigrateChoices(false, self.mergeOffered(clash.Kind))
		}
		repo.ClashId = storageMigrateCloneId(&clashId)
		clash.Order = 1
		for _, other := range migration.Clashes {
			if other.ClashId != nil {
				clash.Order = max(clash.Order, other.Order+1)
			}
		}
		migration.Clashes = append(migration.Clashes, clash)
	} else {
		clash.Choices = slices.DeleteFunc(slices.Clone(clash.Choices), func(offered SidecarMigrationResolution) bool { return offered == choice })
		clash.Choice = ""
		clash.Review, clash.Reviewed, clash.ReviewItems, clash.Approved = false, false, nil, nil
	}
	clash.Error = cause.Error()
	if err := self.save(); err != nil {
		return err
	}
	if restore {
		if err := self.restoreReopenedSource(ctx, repo); err != nil {
			return err
		}
	}
	return &storageMigrateReopenError{err: cause}
}

// The refused answer is on disk, and resuming the run can finish restoring the source.
var errStorageMigrateRestorePending = errors.New("storage: reopening the clash is incomplete")

// Restores the source after a reopened clash. An abort retried under the same migration holds the source active.
func (self *storageMigrationRun) restoreReopenedSource(ctx context.Context, repo *SidecarMigrationRepo) error {
	if err := self.move(ctx, self.source, repo.RepoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED); err != nil {
		return fmt.Errorf("%w: %w", errStorageMigrateRestorePending, err)
	}
	if err := self.barrier(ctx, StorageMigrateBarrierReopen, repo.RepoId); err != nil {
		return err
	}
	repo.Step = SidecarMigrationStepInventoried
	if err := self.save(); err != nil {
		return fmt.Errorf("%w: %w", errStorageMigrateRestorePending, err)
	}
	return nil
}
