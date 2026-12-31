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
//	          seam, so a kind with none offers keep both and skip, and a singleton skip alone: never a false merge. Nor
//	          where it would bring git's history and storageMergeGitCheck refuses, as it does on every device in the
//	          first release (owner decision 1744): the clash's reason is then git, also of a same-id repo that only
//	          extends the destination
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
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		// a member's own beside the network's (acl_statement_repo.go's checkRepoCreate)
		if repo.OwnerId != nil {
			return repo.Kind.String() + "/" + repo.OwnerId.String(), true, nil
		}
		return repo.Kind.String(), true, nil
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_LISTENERS:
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

// Both EVS clients and the catalog used by a listener run come from the same pair of selected stores.
type storageMigrationListenerStores struct {
	source      *EvsClient
	destination *EvsClient
	refresh     func(context.Context) error
	repos       func(context.Context) ([]*SidecarMigrationRepo, error)
	close       func()
	// Bound to these two holders. Before mutation, verify the inventories and any fork the step will use.
	// At release, require fresh, authenticated evidence of the stopped source and the preserved destination.
	checkData func(ctx context.Context, migrationId Id, repo *SidecarMigrationRepo, targetId Id, route storageMigrateRoute) error
}

// Refuse two endpoint wrappers over the same follower, even when both catalogs report the expected repo id.
func (self *storageMigrationListenerStores) verify(ctx context.Context) error {
	if err := self.refresh(ctx); err != nil {
		return err
	}
	from, err := self.source.verifier.config()
	if err != nil {
		return err
	}
	to, err := self.destination.verifier.config()
	if err != nil {
		return err
	}
	if from == to || self.source == self.destination || self.source.NetworkId() != self.destination.NetworkId() {
		return fmt.Errorf("%w: listeners require independent verified views of the same network", ErrStorageMigrationIncomplete)
	}
	return nil
}

// The same log can be served by two holders. Follow each one separately, including when their Genesis matches.
func (self *Sidecar) openMigrationListenerStores(ctx context.Context, source StorageStoreRef, destination StorageStoreRef) (*storageMigrationListenerStores, error) {
	if err := storageMigrateCheckHolders(source, destination); err != nil {
		return nil, err
	}
	if len(source.GenesisSha256) != sha256.Size || !bytes.Equal(source.GenesisSha256, destination.GenesisSha256) ||
		[sha256.Size]byte(source.GenesisSha256) == ([sha256.Size]byte{}) {
		return nil, fmt.Errorf("%w: listeners require two distinct stores anchored to the same trusted Genesis", ErrStorageMigrationIncomplete)
	}
	from, err := self.OpenStorageMigrationStore(ctx, source)
	if err != nil {
		return nil, err
	}
	to, err := self.OpenStorageMigrationStore(ctx, destination)
	if err != nil {
		from.Close()
		return nil, err
	}
	return &storageMigrationListenerStores{
		source: from.Evs, destination: to.Evs,
		// The activation proof for a new group cannot attest an existing repo's per-writer merge.
		// Leave checkData unset until the stores can attest this transfer, including an unchanged prefix.
		refresh: func(ctx context.Context) error {
			if _, err := from.Refresh(ctx); err != nil {
				return err
			}
			_, err := to.Refresh(ctx)
			return err
		},
		repos: func(ctx context.Context) ([]*SidecarMigrationRepo, error) {
			state, err := to.Refresh(ctx)
			if err != nil {
				return nil, err
			}
			return storageMigrationReposFrom(state, to.driver.expected.SidecarId, to.Evs.clock.Now())
		},
		close: func() {
			to.Close()
			from.Close()
		},
	}, nil
}

// Older inventories omit the kind. A logical transfer must rule out listeners before using ordinary replay
// or releasing a source, even when the saved meeting was a prefix and no write was needed.
func (self *storageMigrationRun) unclassifiedMerge(repo *SidecarMigrationRepo) bool {
	if repo.Finished() || repo.Kind != protocol.RepoKind_REPO_KIND_UNSPECIFIED {
		return false
	}
	switch self.routeOf(repo) {
	case storageMigrateRouteMerge, storageMigrateRoutePrefix, storageMigrateRouteExtends:
		return true
	}
	return false
}

// The ordinary client's row is only a hint to open the selected stores. It cannot authorize a listener move.
func (self *storageMigrationRun) selectListenerStores(ctx context.Context) error {
	var candidates []*SidecarMigrationRepo
	for _, repo := range self.migration.Repos {
		if repo.Finished() {
			continue
		}
		if repo.Kind != protocol.RepoKind_REPO_KIND_LISTENERS && !self.unclassifiedMerge(repo) {
			row, _ := self.source.Repo(repo.RepoId).repoRow()
			if row.GetKind() != protocol.RepoKind_REPO_KIND_LISTENERS {
				continue
			}
		}
		if self.routeOf(repo) != storageMigrateRouteSkip {
			candidates = append(candidates, repo)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	if self.engine.openListenerStores == nil {
		return fmt.Errorf("%w: repo classification requires independently verified store clients and catalog", ErrStorageMigrationIncomplete)
	}
	views, err := self.engine.openListenerStores(ctx, self.migration.Source.clone(), self.migration.Destination.clone())
	if err != nil {
		return err
	}
	if err := views.verify(ctx); err != nil {
		views.close()
		return err
	}
	for _, repo := range candidates {
		row, err := storageMigrateRepoRow(self.migration.Source, views.source, repo)
		if err != nil {
			views.close()
			return err
		}
		if row.GetKind() != protocol.RepoKind_REPO_KIND_LISTENERS {
			if self.unclassifiedMerge(repo) {
				// checkListenerMerge verifies both standing rows against the saved target at each step.
				continue
			}
			views.close()
			return fmt.Errorf("%w: the selected source does not hold listeners repo %s", ErrStorageMigrationIncomplete, repo.RepoId)
		}
		if err := storageMigrateRequireListenerRights(views.source, repo.RepoId, AclEvsRead|AclEvsAdmin); err != nil {
			views.close()
			return err
		}
		repo.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
		repo.Admin, repo.AdminDeviceId = true, nil
	}
	self.listeners = views
	self.source, self.destination = views.source, views.destination
	return nil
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

// A catalog may omit the kind. Read one verified view for both singleton checks, binding listeners to a standing
// row for this exact repo in the selected store.
func storageMigrateRepoRow(ref StorageStoreRef, client *EvsClient, repo *SidecarMigrationRepo) (*protocol.AclRepo, error) {
	view, err := client.verifier.config()
	var row *protocol.AclRepo
	if err == nil {
		row = view.Repo(repo.RepoId)
		if row == nil {
			err = ErrEvsNoConfig
		}
	}
	if err != nil && repo.Kind == protocol.RepoKind_REPO_KIND_GENERAL && repo.Address != "" {
		return nil, fmt.Errorf("%w: group inbox metadata for %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	const listeners = protocol.RepoKind_REPO_KIND_LISTENERS
	if repo.Kind != listeners && row.GetKind() != listeners {
		return row, nil
	}
	if (repo.Kind != listeners && repo.Kind != protocol.RepoKind_REPO_KIND_UNSPECIFIED) || row.GetKind() != listeners ||
		!bytes.Equal(row.GetRepoId(), repo.RepoId.Bytes()) || !aclRepoRowStands(row) || row.GetInbox() != protocol.RepoInbox_REPO_INBOX_NONE {
		return nil, fmt.Errorf("%w: no matching standing listeners row for %s", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	state, ok := view.(*ConfigState)
	if ok && state.NetworkId() != client.NetworkId() ||
		len(ref.GenesisSha256) != 0 && (!ok || !bytes.Equal(ref.GenesisSha256, state.genesisChain[:])) {
		return nil, fmt.Errorf("%w: listeners repo %s belongs to another store", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	return row, nil
}

// Identifies listeners and authenticates a group inbox's mailbox binding before using either as a singleton key.
func (self *storageMigrationRun) classifyRepo(ctx context.Context, ref StorageStoreRef, client *EvsClient, repo *SidecarMigrationRepo) error {
	repo.GroupAddress = ""
	row, err := storageMigrateRepoRow(ref, client, repo)
	if err != nil {
		return err
	}
	if row.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		repo.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
		return nil
	}
	if self.mergeAccess != nil && storageMigrateSingletonRow(repo, row) {
		return nil
	}
	if !storageMigrateGroupInboxRow(row, repo.RepoId) {
		if self.mergeAccess != nil && repo.Name != "" && repo.Kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED && row != nil && aclRepoRowStands(row) {
			// a name meets another of its kind alone
			repo.Kind = row.GetKind()
		}
		return nil
	}
	repo.Name = ""
	if self.engine.args.MailConfig == nil {
		return fmt.Errorf("%w: group inbox %s needs a verified mailcfg address", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	config, err := self.engine.args.MailConfig(ctx, ref, client, repo.Address)
	if err != nil {
		return fmt.Errorf("%w: group inbox %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	if config == nil {
		return fmt.Errorf("%w: group inbox %s has no mailcfg", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	address, err := storageMigrateGroupAddress(ctx, config, repo.RepoId, repo.Address)
	if err != nil {
		return fmt.Errorf("%w: group inbox %s: %w", ErrStorageMigrationIncomplete, repo.RepoId, err)
	}
	if address == "" {
		return fmt.Errorf("%w: mailcfg does not bind an address to group inbox %s", ErrStorageMigrationIncomplete, repo.RepoId)
	}
	repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	repo.GroupAddress = address
	return nil
}

// Fills in what a standing row of a kind a network or a member holds one of says of repo, false for any other row: the
// two logs of a merge name different ones, which meet as a clash rather than leave the destination with two, of which
// its readers take the first alone.
func storageMigrateSingletonRow(repo *SidecarMigrationRepo, row *protocol.AclRepo) bool {
	switch row.GetKind() {
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_MAILBOX,
		protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_AGENTS:
	default:
		return false
	}
	if !aclRepoRowStands(row) {
		return false
	}
	repo.Kind, repo.OwnerId = row.GetKind(), nil
	if ownerId, err := IdFromBytes(row.GetOwnerMemberId()); err == nil && ownerId != (Id{}) {
		repo.OwnerId = &ownerId
	}
	return true
}

// A catalog address names a lookup. Without one, discover an unambiguous binding one mailcfg shard at a time.
func storageMigrateGroupAddress(ctx context.Context, config *MailConfig, repoId Id, hint string) (string, error) {
	zone, _, err := config.zone()
	if err != nil {
		return "", err
	}
	if hint != "" {
		recipient, err := ParseMailRecipient(zone.Root, hint)
		if err != nil || recipient.Kind != MailAddressKindName {
			return "", ErrMailRecipientInvalid
		}
		name, ok := config.recipientName(recipient)
		if !ok {
			return "", ErrMailRecipientInvalid
		}
		match, err := storageMigrateGroupAddressRecord(ctx, config, repoId, name)
		if err != nil || !match {
			return "", err
		}
		return name.key, nil
	}
	if err := config.store.Refresh(ctx); err != nil {
		return "", err
	}
	shards, err := config.store.List(ctx, mailAddressFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	address := ""
	for _, shard := range shards {
		directory := mailAddressFamily + "/" + shard
		names, err := config.store.List(ctx, directory)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return "", err
		}
		for _, child := range names {
			name, ok := mailConfigAddressName(zone, child)
			if !ok || name.path != directory+"/"+child {
				continue
			}
			match, err := storageMigrateGroupAddressRecord(ctx, config, repoId, name)
			if err != nil {
				return "", err
			}
			if match {
				if address != "" && address != name.key {
					return "", fmt.Errorf("%w: group inbox has multiple signed addresses", ErrStorageMigrationIncomplete)
				}
				address = name.key
			}
		}
	}
	return address, nil
}

// Replays each version under the normal mailcfg creator and update rules, including signed removals.
func storageMigrateGroupAddressRecord(ctx context.Context, config *MailConfig, repoId Id, name *mailConfigName) (bool, error) {
	replay, err := config.replay(ctx, name, nil)
	if err != nil {
		return false, err
	}
	record := replay.record
	return record != nil && record.address.GetKind() == protocol.MailAddressKind_MAIL_ADDRESS_GROUP && record.mailboxRepoId == repoId, nil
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
	if err := self.classifyRepo(ctx, *self.migration.Destination, args.Destination.Client(), destination); err != nil {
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
	scopeLabel := ""
	if address != "" {
		recipient, err := ParseMailRecipient(network.Root, address)
		if err != nil || recipient.Kind != MailAddressKindName || !recipient.Zone.OfNetwork(network) {
			return nil, ErrMailRecipientInvalid
		}
		scopeLabel = recipient.Zone.Scope
	}
	var configRepoId Id
	var found bool
	if scopeLabel == "" {
		configRepoId, _, found = mailRepoOfKind(acl, protocol.RepoKind_REPO_KIND_MAILCFG, mailRepoNetworkConfig)
	} else if mail, ok := self.mail.Load().(*MailClient); ok && mail.networkId == client.NetworkId() {
		binding, _, err := mail.bound()
		if err != nil {
			return nil, err
		}
		if scope, ok := mailScopeOf(binding.Scopes, acl, scopeLabel); ok {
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
	store := newMailConfigEvsStore(repo)
	return newMailConfig(store, &MailConfigArgs{
		Repo: repo, Network: func() NetworkLabelRow { return network }, Scope: scopeLabel,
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
		return storageMigrateExportLabel(migration.SourceExportMillis)
	case migration.Source.Mode == StorageModeHosted:
		return "hosted"
	}
	return strings.TrimSpace(migration.Source.Name)
}

// An export as a copy of its repos is named, by the day it was made: "export 20 Nov", "" for no export.
func storageMigrateExportLabel(exportMillis int64) string {
	if exportMillis <= 0 {
		return ""
	}
	at := time.UnixMilli(exportMillis).UTC()
	return fmt.Sprintf("export %d %s", at.Day(), at.Format("Jan"))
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

// Only repos that have not started can receive a new route. Older records may predate clash detection.
func (self *SidecarMigrationRepo) needsClashDetection() bool {
	return self.Step == SidecarMigrationStepNone || self.Step == SidecarMigrationStepInventoried
}

// See the file header's match, order and choices rows: the migration's detected clashes, recorded with each repo's
// same-id meeting, replacing any earlier detection's and keeping the clashes a run raised.
func (self *storageMigrationRun) detect(ctx context.Context) error {
	migration := self.migration
	if !slices.ContainsFunc(migration.Repos, (*SidecarMigrationRepo).needsClashDetection) {
		return nil
	}
	listed := self.listeners != nil || self.engine.args.Repos != nil || self.mergeAccess != nil && self.mergeAccess.Repos != nil
	held, err := newStorageMigrateHeld(nil)
	if err != nil {
		return err
	}
	hasSourceGroup := false
	for _, repo := range migration.Repos {
		if !repo.needsClashDetection() {
			continue
		}
		if err := self.classifyRepo(ctx, migration.Source, self.source, repo); err != nil {
			return err
		}
		if repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS && self.listeners == nil && self.mergeAccess == nil {
			return fmt.Errorf("%w: listeners require an independently verified source", ErrStorageMigrationIncomplete)
		}
		hasSourceGroup = hasSourceGroup || repo.GroupAddress != ""
	}
	if listed {
		var repos []*SidecarMigrationRepo
		if self.listeners != nil {
			repos, err = self.listeners.repos(ctx)
		} else if self.mergeAccess != nil && self.mergeAccess.Repos != nil {
			repos, err = self.mergeAccess.Repos(ctx)
		} else {
			repos, err = self.engine.args.Repos(ctx, *migration.Destination)
		}
		if err != nil {
			return err
		}
		verified := make([]*SidecarMigrationRepo, 0, len(repos))
		for _, repo := range repos {
			if !hasSourceGroup && storageMigrateIsGroupInbox(self.destination, repo.RepoId) {
				// An unrelated inbox cannot collide with a general repo by its display name.
				if source := migration.repo(repo.RepoId); source != nil && source.needsClashDetection() {
					return fmt.Errorf("%w: repo %s is a group inbox only in the destination", ErrStorageMigrationIncomplete, repo.RepoId)
				}
				continue
			}
			copied := repo.clone()
			if err := self.classifyRepo(ctx, *migration.Destination, self.destination, copied); err != nil {
				return err
			}
			verified = append(verified, copied)
		}
		if held, err = newStorageMigrateHeld(verified); err != nil {
			return err
		}
	}
	label := self.sourceLabel()
	clashes := []*SidecarMigrationClash{}
	for _, repo := range storageMigrateClashOrder(migration.Repos) {
		if !repo.needsClashDetection() {
			continue
		}
		repo.ClashId, repo.SameId, repo.Forks = nil, StorageMigrateSameIdNone, nil
		sameId := false
		if listed {
			if match := held.byId[repo.RepoId]; match != nil {
				if (match.Kind == protocol.RepoKind_REPO_KIND_LISTENERS) != (repo.Kind == protocol.RepoKind_REPO_KIND_LISTENERS) {
					return fmt.Errorf("%w: repo %s is a listeners repo in only one store", ErrStorageMigrationIncomplete, repo.RepoId)
				}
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
		if sameId && self.mergeAccess != nil {
			clash.Reason = SidecarMigrationClashSameId
			clash.WithRepoId = storageMigrateCloneId(&repo.RepoId)
			clash.Choices = storageMigrateChoices(false, false)
		} else if sameId {
			relation, forks, err := storageMigrateSameIdOf(ctx, self.source, self.destination, repo.RepoId)
			if err != nil {
				return err
			}
			repo.SameId, repo.Forks = relation, forks
			leavesGit := self.leavesGit(repo)
			switch {
			case leavesGit && (relation == StorageMigrateSameIdExtends || relation == StorageMigrateSameIdDiverged && hasMerge):
				clash.Reason, hasMerge = SidecarMigrationClashGit, false
			case relation == StorageMigrateSameIdDiverged:
				clash.Reason = SidecarMigrationClashDiverged
			case relation == StorageMigrateSameIdExtends && mergeKind == protocol.RepoKind_REPO_KIND_LISTENERS && !hasMerge:
				// Replaying another device's file as this device would violate its writer binding.
				clash.Reason = SidecarMigrationClashSameId
			default:
				continue
			}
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
				keepBoth := label != "" && (self.engine.args.Rename != nil || self.mergeAccess != nil && self.mergeAccess.Rename != nil)
				noGit := storageMergeGitCheck(self.mergeArgs(repo, nil)) != nil
				if hasMerge && (self.mergeAccess != nil || noGit && mergeKind == protocol.RepoKind_REPO_KIND_GENERAL) {
					if hasMerge, err = self.mergesFilesAlone(ctx, repo.RepoId); err != nil {
						if self.mergeAccess == nil {
							return err
						}
						return errors.Join(errStorageMigrateRetryPending, err)
					}
					if !hasMerge && noGit {
						clash.Reason = SidecarMigrationClashGit
					}
				}
				clash.Choices = storageMigrateChoices(keepBoth, hasMerge)
				if keepBoth {
					clash.KeepBothName = storageMigrateKeptName(repo.Name, label)
					if exported := storageMigrateExportLabel(migration.DestinationExportMillis); exported != "" && self.mergeAccess != nil {
						clash.KeepBothName, clash.KeepBothHeld = storageMigrateKeptName(with.Name, exported), true
					}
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
	migration.Clashes = append(slices.DeleteFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool {
		repo := migration.repo(clash.RepoId)
		return clash.ClashId != nil && repo != nil && repo.needsClashDetection()
	}), clashes...)
	return nil
}

// The merge of kind, nil for none: a vault's between two logs the one bound to the clients this migration opened, since
// a merge a host registered is bound to one log's; any other the engine's.
func (self *storageMigrationRun) mergeOf(kind protocol.RepoKind) StorageMergeFunc {
	if kind == protocol.RepoKind_REPO_KIND_VAULT && self.mergeAccess != nil {
		return self.mergeAccess.MergeVault
	}
	return self.engine.merges().Lookup(kind)
}

// Whether a clash of kind offers merge: a registered merge, for a store of another log that log's own repos, which the
// source is freed by (checkMerged), and for the config a config writer's seam to sign through
// (storage_migrate_merge_config.go), so an engine with none never offers a merge it would refuse.
func (self *storageMigrationRun) mergeOffered(kind protocol.RepoKind) bool {
	if self.mergeOf(kind) == nil {
		return false
	}
	if self.mergeAccess != nil && (self.mergeAccess.Repos == nil || !storageMigrateMergesAcross(kind)) {
		return false
	}
	return kind != protocol.RepoKind_REPO_KIND_CONFIG || self.configSeam() != nil
}

// The kinds whose merge writes everything it carries again, as this device, into a store of another log: what a reader
// there takes it by is that log's alone, so the source goes once the destination answers with it (checkMerged).
func storageMigrateMergesAcross(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_GENERAL,
		protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_AGENTS:
		return true
	}
	return false
}

// Whether every ref of a source's repo holds files, whose merge a store of another log takes from this device. A git
// ref's runs through the device's own mounts of the store it uses, which a migration's clients have none of, so a
// repo with one keeps both or stays.
func (self *storageMigrationRun) mergesFilesAlone(ctx context.Context, repoId Id) (bool, error) {
	listing, err := self.source.Repo(repoId).ListRefs(ctx, nil)
	if err != nil {
		return false, err
	}
	return !slices.ContainsFunc(listing.Refs, func(head *protocol.EvsHeadSummary) bool {
		return !head.GetDeleted() && head.GetVersion() != 0 && head.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE
	}), nil
}

// Whether a same-id repo's later versions, as repo.Forks has them, are of a git ref that this device merges none of.
func (self *storageMigrationRun) leavesGit(repo *SidecarMigrationRepo) bool {
	return slices.ContainsFunc(repo.Forks, func(fork *StorageMigrateFork) bool {
		return fork.Mode == protocol.EvsRefMode_EVS_REF_GIT && fork.Version < fork.SourceVersion
	}) && storageMergeGitCheck(self.mergeArgs(repo, nil)) != nil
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
	if relation == StorageMigrateSameIdDiverged && repo.SameId == StorageMigrateSameIdExtends && repo.MergeBeganMillis != 0 {
		// a run of this move that stopped for room wrote there itself: the replay goes on past what it wrote, and its
		// version checks still stop at a path that another changed
		relation = StorageMigrateSameIdExtends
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

// Adds clash behind the clashes detected so far, which are asked one at a time.
func (self *SidecarMigration) askLast(clash *SidecarMigrationClash) {
	clash.Order = 1
	for _, other := range self.Clashes {
		if other.ClashId != nil {
			clash.Order = max(clash.Order, other.Order+1)
		}
	}
	self.Clashes = append(self.Clashes, clash)
}

// The answer to cause, the destination's log refusing repo's creation, where that log by now names its own of what a
// network or a member holds one of, as any device that uses the store makes a listeners repo: the clash that detection
// would have found, asked as one of its own. Nil where the log names none, or it cannot be read now.
func (self *storageMigrationRun) meetSingleton(ctx context.Context, repo *SidecarMigrationRepo, cause error) error {
	migration := self.migration
	if self.mergeAccess == nil || self.mergeAccess.Repos == nil || migration.clashOfRepo(repo.RepoId) != nil {
		return nil
	}
	key, singleton, err := storageMigrateSingletonKey(repo)
	if err != nil || !singleton {
		return nil
	}
	held, err := self.mergeAccess.Repos(ctx)
	if err != nil {
		return nil
	}
	for _, candidate := range held {
		with := candidate.clone()
		if with.RepoId == repo.RepoId || self.classifyRepo(ctx, *migration.Destination, self.destination, with) != nil {
			continue
		}
		if withKey, singleton, err := storageMigrateSingletonKey(with); err != nil || !singleton || withKey != key {
			continue
		}
		clashId := storageMigrateClashId(migration.MigrationId, repo.RepoId)
		kind := storageMigrateMergeKind(repo)
		repo.ClashId, repo.Error = storageMigrateCloneId(&clashId), ""
		migration.askLast(&SidecarMigrationClash{
			ClashId: &clashId, RepoId: repo.RepoId, WithRepoId: storageMigrateCloneId(&with.RepoId), Name: repo.Name, Kind: kind,
			Reason: SidecarMigrationClashSingleton, Choices: storageMigrateChoices(false, self.mergeOffered(kind)),
		})
		if err := self.save(); err != nil {
			return err
		}
		return &storageMigrateReopenError{err: cause}
	}
	return nil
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
			hasMerge := self.mergeOffered(clash.Kind)
			if hasMerge && self.leavesGit(repo) {
				clash.Reason, hasMerge = SidecarMigrationClashGit, false
			}
			clash.Choices = storageMigrateChoices(false, hasMerge)
		}
		repo.ClashId = storageMigrateCloneId(&clashId)
		migration.askLast(clash)
	} else {
		clash.Choices = slices.DeleteFunc(slices.Clone(clash.Choices), func(offered SidecarMigrationResolution) bool { return offered == choice })
		clash.Choice = ""
		clash.Review, clash.Reviewed, clash.ReviewItems, clash.Approved = false, false, nil, nil
	}
	if errors.Is(cause, errStorageMergeNoGit) {
		// a git ref that the detection didn't see yet
		clash.Reason = SidecarMigrationClashGit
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
	repo.SourceCutId = nil
	if err := self.save(); err != nil {
		return fmt.Errorf("%w: %w", errStorageMigrateRestorePending, err)
	}
	return nil
}
