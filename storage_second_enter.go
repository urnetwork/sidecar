//go:build !sidecar_http && !ios_extension

// The entry of a second device's repos in the network's log, and their hidden copies (storage_upgrade_second.go):
//
//	removed   a device or a person that was removed here and still stands there would get the keys of what comes. So the
//	          person is asked first, and once more right before the merge entry
//	once      what both sides have once isn't entered. It's brought together after the change-over
//	entered   a RepoCreate under the repo's own id, an agent's with its label there. A repo that somebody was kept out of
//	          here stays closed to them. Then the grants of whom the network's log admits, and of nobody else
//	readers   whoever could read a folder by the network's rules and couldn't here is named, and the person says yes again
//	          before anything of it is copied
//	stays     a repo whose place the network's log has filled (the directory, an inbox of the network's), one of another
//	          member's own, one that this device doesn't administer, and the agents while the network has none of this
//	          member's yet
//
// Each step reads what stands before it writes, so it can be repeated after any cut.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many statements one act of the entry files.
const storageSecondStatementCount = 64

// A statement for the network's log, without its header.
type storageSecondStatement struct {
	signedType bridge.SignedType
	body       proto.Message
}

// Signs statements for the network's log, which this device doesn't follow yet, and posts them in order. network's state
// holds them afterwards, or this answers an error: what stands is read from the log alone.
func (self *storageTeamMover) fileAt(ctx context.Context, network *StorageMigrationStoreClients, statements ...storageSecondStatement) error {
	identity, api := self.sidecar.currentIdentity(), self.sidecar.computeApi()
	if identity == nil || api == nil {
		return ErrStorageMoveAway
	}
	for part := range slices.Chunk(statements, storageSecondStatementCount) {
		if _, err := network.Refresh(ctx); err != nil {
			return err
		}
		authority := network.Config.Authority()
		pin := authority.Pin()
		if pin == nil {
			return ErrSidecarActNoAuthority
		}
		act := &sidecarAct{
			sidecar: self.sidecar, authority: authority, origin: SidecarActConfirmed, identity: identity,
			at: &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())}, random: rand.Reader,
		}
		for _, statement := range part {
			if err := act.Add(statement.signedType, statement.body); err != nil {
				return err
			}
		}
		// signed and never kept as pending: a pending statement is posted to the log that this device follows
		if _, err := act.Hold(ctx, nil); err != nil {
			return err
		}
		for _, signed := range act.Signed() {
			if _, err := api.PostConfigDelta(ctx, signed); err != nil {
				return err
			}
		}
	}
	_, err := network.Refresh(ctx)
	return err
}

// What becomes of each repo that this device's store holds.
type storageSecondSplit struct {
	moving []*SidecarMigrationRepo
	pairs  []*SidecarMigrationPair
	stays  []*SidecarMigrationRepo
	// those that the network's log shows as deleted
	deletedThere []*SidecarMigrationRepo
}

// Whether the log shows the repo as deleted.
func storageSecondDeleted(repo *protocol.AclRepo) bool {
	return repo != nil && repo.GetDeletion() != nil && repo.GetDeletion().GetRestoredAt() == 0
}

// Sorts held, the repos of the store whose log is own, by what the network's log has.
func splitStorageSecond(own *ConfigState, hosted *ConfigState, ownId Id, held []*SidecarMigrationRepo) (*storageSecondSplit, error) {
	ownAcl, err := own.Acl()
	if err != nil {
		return nil, err
	}
	hostedAcl, err := hosted.Acl()
	if err != nil {
		return nil, err
	}
	memberId, isMember := configRowMember(hosted.SidecarRow(ownId))
	split := &storageSecondSplit{}
	for _, repo := range held {
		row := ownAcl.Repo(repo.RepoId)
		repo.Kind = row.GetKind()
		owned := !aclRepoRowOwnerBound(row) || isMember && bytes.Equal(row.GetOwnerMemberId(), memberId.Bytes())
		switch there := hostedAcl.Repo(repo.RepoId); {
		case storageSecondDeleted(there):
			split.deletedThere = append(split.deletedThere, repo)
			continue
		case !repo.Admin || !owned:
			split.stays = append(split.stays, repo)
			continue
		case there != nil:
			split.moving = append(split.moving, repo)
			continue
		}
		withId, found := hostedAcl.firstRepoOfKind(row.GetKind(), func(there *protocol.AclRepo) bool {
			if row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL {
				return row.GetInbox() == there.GetInbox()
			}
			return bytes.Equal(row.GetOwnerMemberId(), there.GetOwnerMemberId())
		})
		switch row.GetKind() {
		case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_MAILCFG,
			protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_AGENTS:
			if found {
				split.pairs = append(split.pairs, &SidecarMigrationPair{RepoId: repo.RepoId, WithRepoId: withId, Kind: row.GetKind(), ByteCount: repo.ByteCount})
				continue
			}
			if row.GetKind() == protocol.RepoKind_REPO_KIND_AGENTS {
				split.stays = append(split.stays, repo)
				continue
			}
		case protocol.RepoKind_REPO_KIND_AGENT:
			if _, found := hostedAcl.AgentsRepo(memberId); !found {
				split.stays = append(split.stays, repo)
				continue
			}
		case protocol.RepoKind_REPO_KIND_GENERAL:
			single := row.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN || row.GetInbox() == protocol.RepoInbox_REPO_INBOX_TEAM
			if single && found {
				split.stays = append(split.stays, repo)
				continue
			}
		case protocol.RepoKind_REPO_KIND_DIRECTORY:
			// one a network, made by our servers' word alone
			split.stays = append(split.stays, repo)
			continue
		case protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_SECRET:
		default:
			split.stays = append(split.stays, repo)
			continue
		}
		split.moving = append(split.moving, repo)
	}
	return split, nil
}

// Writes the split into the record. What the record knows of a repo already stays as it is.
func (self *storageSecondSplit) record(migration *SidecarMigration, byteRate int64) {
	repos, byteCount := []*SidecarMigrationRepo{}, int64(0)
	for _, repo := range self.moving {
		if known := migration.repo(repo.RepoId); known != nil {
			known.Kind, known.ObjectCount, known.ByteCount = repo.Kind, repo.ObjectCount, repo.ByteCount
			repo = known
		}
		repos = append(repos, repo)
		byteCount += repo.ByteCount
	}
	for _, known := range migration.Repos {
		if (known.Step != SidecarMigrationStepNone || known.ArrivalId != nil) && !slices.Contains(repos, known) {
			// it's gone here, and entered there (leaveDeleted)
			repos = append(repos, known)
		}
	}
	pairs := []*SidecarMigrationPair{}
	for _, pair := range self.pairs {
		if i := slices.IndexFunc(migration.Second.Pairs, func(known *SidecarMigrationPair) bool { return known.RepoId == pair.RepoId }); 0 <= i {
			// it's brought together with the one that it was begun with
			known := migration.Second.Pairs[i]
			known.ByteCount = pair.ByteCount
			pair = known
		}
		pairs = append(pairs, pair)
	}
	migration.Repos, migration.ByteCount = repos, byteCount
	migration.Second.Pairs, migration.Second.StayIds = pairs, nil
	migration.KeptCount, migration.KeptByteCount = 0, 0
	for _, repo := range self.stays {
		migration.Second.StayIds = append(migration.Second.StayIds, repo.RepoId)
		migration.KeptCount += 1
		migration.KeptByteCount += repo.ByteCount
	}
	if 0 < byteRate {
		migration.Estimate = time.Duration(float64(byteCount) / float64(byteRate) * float64(time.Second))
	}
}

// What a person has to settle here before anything moves, as an error that ends the move with the store here in use: repos
// that the network deleted, and more repos than one move brings. Nil for nothing.
func (self *storageSecondSplit) check() error {
	if err := storageSecondDeletedError(self.deletedThere); err != nil {
		return err
	}
	if over := len(self.moving) - ConfigHostedMergeRepoMaxCount; 0 < over {
		return fmt.Errorf("%w: it holds %d and a move takes %d. Nothing was moved. Delete %d that you don't need on this device, then start again",
			ErrStorageMergeTooMany, len(self.moving), ConfigHostedMergeRepoMaxCount, over)
	}
	return nil
}

// The repos that the network deleted and this device still uses, as an error that ends the move; nil for none.
func storageSecondDeletedError(repos []*SidecarMigrationRepo) error {
	if len(repos) == 0 {
		return nil
	}
	names := []string{}
	for _, repo := range repos {
		name := strings.TrimSpace(repo.Name)
		if name == "" {
			name = repo.RepoId.String()
		}
		names = append(names, name)
	}
	return fmt.Errorf("%w: %s", ErrStorageMergeDeletedThere, strings.Join(names, ", "))
}

// The first device that was removed at own, or whose person was, and still stands at hosted; false for none. One that was
// only unpaired isn't removed, and one that is only paired there gets no keys. keptIds are those the person let stay.
func storageSecondRemoved(own *ConfigState, hosted *ConfigState, keptIds []Id, timeMs int64) (Id, bool) {
	removed := func(row *bridge.SidecarRow) bool {
		return row != nil && (row.GetRevokedAt() != 0 || row.GetParkedAt() != 0) && !row.GetEphemeral() && !configRowPaired(row)
	}
	removedMemberIds := map[Id]bool{}
	for _, sidecarId := range own.SidecarIds() {
		row := own.SidecarRow(sidecarId)
		if memberId, untagged := configRowMember(row); untagged && removed(row) && own.Member(memberId) == nil {
			removedMemberIds[memberId] = true
		}
	}
	for _, sidecarId := range hosted.SidecarIds() {
		row, standing := hosted.standingSidecar(sidecarId, timeMs)
		if !standing || configRowPaired(row) || slices.Contains(keptIds, sidecarId) {
			continue
		}
		memberId, untagged := configRowMember(row)
		if removed(own.SidecarRow(sidecarId)) || untagged && removedMemberIds[memberId] {
			return sidecarId, true
		}
	}
	return Id{}, false
}

// Stops with a *StorageMoveRemovedDeviceError while a device that was removed here stands in the network's log and the
// person hasn't said that it stays.
func (self *storageSecondRun) checkRemoved(look *storageMergeLook) error {
	timeMs := max(look.hosted.timeMs, self.mover.sidecar.clock.Now().UnixMilli())
	sidecarId, found := storageSecondRemoved(look.own, look.hosted, self.migration.Second.KeptIds, timeMs)
	if !found {
		return nil
	}
	self.migration.Second.AskedDeviceId = &sidecarId
	if err := self.save(); err != nil {
		return err
	}
	_, head, _ := self.mover.sidecar.computeConfigHead()
	return &StorageMoveRemovedDeviceError{Name: storageMergeClientNames(look.own, head)(sidecarId)}
}

// Until it's this device's turn nothing happens. Then its repos are entered.
func (self *storageSecondRun) wait(ctx context.Context) error {
	look, err := self.look(ctx)
	if err != nil {
		return err
	}
	if !storageSecondDesignated(look) {
		if look.mark.home() == storageMergeHomeInUse && !storageSecondGiven(look) {
			return errStorageUpgradeEnded
		}
		// the entry was sent already, and the record is older than that
		return self.begin(StorageMoveStageSwitch)
	}
	if source, moving := look.hosted.HostedStorageSource(); !moving || source.SidecarId != look.ownId {
		return nil
	}
	if !look.hosted.ownersOwnDevice(look.ownId, max(look.hosted.timeMs, self.mover.sidecar.clock.Now().UnixMilli())) {
		// it could never give its store over
		return ErrStorageMergeNotOwner
	}
	if err := self.checkRemoved(look); err != nil {
		return err
	}
	return self.enter(ctx)
}

// Whether the hosted store's log says that this store was given over.
func storageSecondGiven(look *storageMergeLook) bool {
	_, given := look.hosted.HostedStoreMergeOf(look.sourceGenesisSha256)
	return given
}

// Opens both stores' clients, this device's own store as the one whose writes pass while nobody else's do. They outlive
// ctx, so that a change-over that is cut can still open the store here again. close ends them.
func (self *storageSecondRun) open(ctx context.Context) error {
	if self.move != nil {
		return nil
	}
	openCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	access, err := self.mover.sidecar.ScopedStorageMigrationAccess(StorageMigrationMergeAuthority{
		FreezeSource: func(ctx context.Context, _ StorageStoreRef, _ Id, _ Id) (func(), error) {
			return self.service.writes.close(ctx)
		},
		// the entry filed each repo's RepoCreate, after the person's yes to whoever reads it there: the hidden copy files none
		CreateRepo: func(context.Context, *StorageMigrationStoreClients, *StorageMigrationStoreClients, Id, Id) error {
			return nil
		},
		CheckReaders: self.mover.sidecar.storageBringCheckReaders,
		RefileGrants: self.mover.refileGrants,
		opened: func(source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients) {
			self.home, self.hosted = source, destination
		},
	})(openCtx, self.migration.Source.clone(), self.migration.Destination.clone(), true)
	if err != nil {
		cancel()
		if errors.Is(err, ErrGkmKeyMissing) {
			// one of the network's devices hands it over, once it is on
			return fmt.Errorf("%w: the network's settings can't be read yet: %w", ErrStorageMoveAway, err)
		}
		return err
	}
	closeAll := access.Close
	access.Close = func() {
		closeAll()
		cancel()
	}
	if !stop() {
		access.Close()
		return ctx.Err()
	}
	_, activates := access.Keys.(storageMigrateActivationKeys)
	_, cuts := access.Keys.(storageMigrateCutoverKeys)
	if !activates || !cuts || self.home == nil || self.hosted == nil {
		access.Close()
		return fmt.Errorf("%w: the merge cannot prove its keys", ErrStorageMigrationIncomplete)
	}
	move := &storageMigrationRun{
		engine: self.engine, migration: self.migration, source: access.Source, destination: access.Destination, mergeAccess: access,
	}
	if move.keys, err = NewStorageMigrateKeys(self.engine.args.Store, access.Keys, func(at StorageMigrateBarrier, _ Id, repoId Id) error {
		return move.barrier(ctx, at, repoId)
	}); err != nil {
		access.Close()
		return err
	}
	self.move = move
	return nil
}

// Lets go of both storages.
func (self *storageSecondRun) close() {
	if self.move != nil {
		self.move.mergeAccess.Close()
		self.move, self.home, self.hosted = nil, nil, nil
	}
}

// Both logs' newest states by the open clients.
func (self *storageSecondRun) states(ctx context.Context) (own *ConfigState, hosted *ConfigState, err error) {
	if own, err = self.home.Refresh(ctx); err != nil {
		return nil, nil, err
	}
	if hosted, err = self.hosted.Refresh(ctx); err != nil {
		return nil, nil, err
	}
	return own, hosted, nil
}

// What the store here holds now, sorted by what the network's log has now.
func (self *storageSecondRun) split(ctx context.Context) (split *storageSecondSplit, own *ConfigState, hosted *ConfigState, err error) {
	if own, hosted, err = self.states(ctx); err != nil {
		return nil, nil, nil, err
	}
	held, err := self.mover.inventory(ctx, &storageUpgradeSource{
		service: self.service, ref: self.migration.Source.clone(), state: own, identity: self.identity, api: self.api,
	}, self.mover.sidecar.clock.Now())
	if err != nil {
		return nil, nil, nil, err
	}
	split, err = splitStorageSecond(own, hosted, self.identity.SidecarId, held)
	return split, own, hosted, err
}

// Enters every repo that keeps its id, and goes on with the files. Nothing is copied before all of it stands.
func (self *storageSecondRun) enter(ctx context.Context) error {
	if err := self.open(ctx); err != nil {
		return err
	}
	split, own, hosted, err := self.split(ctx)
	if err != nil {
		return err
	}
	if err := split.check(); err != nil {
		return err
	}
	split.record(self.migration, self.mover.byteRate())
	if err := self.save(); err != nil {
		return err
	}
	ownAcl, err := own.Acl()
	if err != nil {
		return err
	}
	hostedAcl, err := hosted.Acl()
	if err != nil {
		return err
	}
	creates := []storageSecondStatement{}
	for _, repo := range split.moving {
		if hostedAcl.Repo(repo.RepoId) != nil {
			continue
		}
		row := ownAcl.Repo(repo.RepoId)
		create := &protocol.RepoCreate{RepoId: repo.RepoId.Bytes(), Kind: row.GetKind(), Inbox: row.GetInbox()}
		if row.GetKind() == protocol.RepoKind_REPO_KIND_AGENT {
			label, err := self.agentLabel(ctx, repo.RepoId)
			if errors.Is(err, ErrStorageMergeRefused) {
				// no card that can go along names it
				self.stay(repo)
				continue
			}
			if err != nil {
				return err
			}
			create.LabelMac = label
		}
		creates = append(creates, storageSecondStatement{signedType: bridge.SignedType_SIGNED_REPO_CREATE, body: create})
	}
	if err := self.mover.fileAt(ctx, self.hosted, creates...); err != nil {
		return err
	}
	if err := self.checkEntered(own); err != nil {
		return err
	}
	revokes, err := self.revokes(own)
	if err != nil {
		return err
	}
	if err := self.mover.fileAt(ctx, self.hosted, revokes...); err != nil {
		return err
	}
	asks, err := self.asksForReaders(own)
	if err != nil {
		return err
	}
	if asks {
		return self.begin(StorageMoveStageAsk)
	}
	return self.begin(StorageMoveStageFiles)
}

// Leaves a repo on this device that can't be entered.
func (self *storageSecondRun) stay(repo *SidecarMigrationRepo) {
	self.migration.Repos = slices.DeleteFunc(self.migration.Repos, func(known *SidecarMigrationRepo) bool { return known.RepoId == repo.RepoId })
	self.migration.Second.StayIds = append(self.migration.Second.StayIds, repo.RepoId)
	self.migration.ByteCount -= repo.ByteCount
	self.migration.KeptCount += 1
	self.migration.KeptByteCount += repo.ByteCount
}

// The label of an agent's repo in the network's log.
func (self *storageSecondRun) agentLabel(ctx context.Context, agentRepoId Id) ([]byte, error) {
	for _, pair := range self.migration.Second.Pairs {
		if pair.Kind == protocol.RepoKind_REPO_KIND_AGENTS {
			_, label, err := AgentsMergeLabel(ctx, self.mergeArgs(pair), agentRepoId)
			return label, err
		}
	}
	return nil, fmt.Errorf("%w: this member's agents have no repo in the network", ErrStorageMergeRefused)
}

// Whether the network's log holds each repo of the record as this device entered it. Another's repo under the same id
// takes nothing from here.
func (self *storageSecondRun) checkEntered(own *ConfigState) error {
	ownAcl, err := own.Acl()
	if err != nil {
		return err
	}
	hostedAcl, err := self.hosted.Config.State().Acl()
	if err != nil {
		return err
	}
	for _, repo := range self.migration.Repos {
		if repo.Finished() {
			continue
		}
		row, there := ownAcl.Repo(repo.RepoId), hostedAcl.Repo(repo.RepoId)
		admin := slices.ContainsFunc(there.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
			return AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), self.identity.SidecarId.Bytes())
		})
		if there == nil || !admin || there.GetKind() != row.GetKind() || there.GetInbox() != row.GetInbox() ||
			!bytes.Equal(there.GetOwnerMemberId(), row.GetOwnerMemberId()) {
			return fmt.Errorf("%w: the network's log doesn't hold repo %s as this device entered it", ErrStorageMigrationState, repo.RepoId)
		}
	}
	return nil
}

// The subjects whom a repo here is closed to whatever a rule says, as statements for the network's log.
func (self *storageSecondRun) revokes(own *ConfigState) ([]storageSecondStatement, error) {
	hosted := self.hosted.Config.State()
	ownAcl, err := own.Acl()
	if err != nil {
		return nil, err
	}
	hostedAcl, err := hosted.Acl()
	if err != nil {
		return nil, err
	}
	statements := []storageSecondStatement{}
	for _, repo := range self.migration.Repos {
		row, there := ownAcl.Repo(repo.RepoId), hostedAcl.Repo(repo.RepoId)
		if repo.Finished() || !aclRepoKindTakesGrants(row.GetKind()) || aclRepoRowOwnerBound(row) {
			continue
		}
		for _, revoke := range row.GetRevokes() {
			subjectId, err := IdFromBytes(revoke.GetSubject())
			if err != nil || !storageMigrateAdmits(hosted, subjectId) || storageSecondNames(there, subjectId) ||
				slices.ContainsFunc(row.GetGrants(), func(grant *protocol.AclRepoGrantRow) bool {
					return bytes.Equal(grant.GetSubject(), revoke.GetSubject()) && revoke.GetAt() < grant.GetAt()
				}) {
				continue
			}
			statements = append(statements, storageSecondStatement{
				signedType: bridge.SignedType_SIGNED_REPO_REVOKE,
				body:       &protocol.RepoRevoke{RepoId: repo.RepoId.Bytes(), Subject: revoke.GetSubject()},
			})
		}
	}
	return statements, nil
}

// Whether the repo's row there says something of the subject already, which then counts.
func storageSecondNames(there *protocol.AclRepo, subjectId Id) bool {
	return slices.ContainsFunc(there.GetGrants(), func(grant *protocol.AclRepoGrantRow) bool { return bytes.Equal(grant.GetSubject(), subjectId.Bytes()) }) ||
		slices.ContainsFunc(there.GetRevokes(), func(revoke *protocol.AclRepoRevokeRow) bool {
			return bytes.Equal(revoke.GetSubject(), subjectId.Bytes())
		})
}

// The grants of repoId that go over: each that counts at own now, for a subject that hosted admits and says nothing of
// yet. A repo with rules for some of its paths, or one whose versions are locked, takes none: the network's log would
// have the grant without what limits it.
func storageSecondGrants(own *ConfigState, hosted *ConfigState, repoId Id, timeMs int64) ([]storageSecondStatement, error) {
	ownAcl, err := own.Acl()
	if err != nil {
		return nil, err
	}
	hostedAcl, err := hosted.Acl()
	if err != nil {
		return nil, err
	}
	row, there := ownAcl.Repo(repoId), hostedAcl.Repo(repoId)
	if row == nil || there == nil {
		return nil, fmt.Errorf("%w: repo %s isn't in both logs", ErrStorageMigrationState, repoId)
	}
	statements := []storageSecondStatement{}
	if !aclRepoKindTakesGrants(row.GetKind()) || aclRepoRowOwnerBound(row) || 0 < len(row.GetPrefixRules()) ||
		row.GetLock() == protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED {
		return statements, nil
	}
	for _, grant := range row.GetGrants() {
		subjectId, err := IdFromBytes(grant.GetSubject())
		if err != nil || grant.GetExpires() != 0 && grant.GetExpires() <= timeMs {
			continue
		}
		subject, standing := own.standingSidecar(subjectId, timeMs)
		if (!standing || configRowPaired(subject)) && own.Member(subjectId) == nil {
			continue
		}
		revoked := slices.ContainsFunc(row.GetRevokes(), func(revoke *protocol.AclRepoRevokeRow) bool {
			return bytes.Equal(revoke.GetSubject(), grant.GetSubject()) && grant.GetAt() <= revoke.GetAt()
		})
		if revoked || !storageMigrateAdmits(hosted, subjectId) || storageSecondNames(there, subjectId) {
			continue
		}
		statements = append(statements, storageSecondStatement{
			signedType: bridge.SignedType_SIGNED_REPO_GRANT,
			body: &protocol.RepoGrant{
				RepoId: repoId.Bytes(), Subject: bytes.Clone(grant.GetSubject()), Role: grant.GetRole(), Expires: grant.GetExpires(),
			},
		})
	}
	return statements, nil
}

// StorageMigrationMergeAuthority.RefileGrants: before the hidden copy has any key.
func (self *storageTeamMover) refileGrants(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, _ Id, repoId Id) error {
	own, hosted := source.Config.State(), destination.Config.State()
	statements, err := storageSecondGrants(own, hosted, repoId, max(hosted.timeMs, self.sidecar.clock.Now().UnixMilli()))
	if err != nil || len(statements) == 0 {
		return err
	}
	return self.fileAt(ctx, destination, statements...)
}

// Whom the network's log lets read one of repoIds, and own doesn't: never a device of the person's own.
func storageSecondReaders(own *ConfigState, hosted *ConfigState, ownId Id, repoIds []Id, now time.Time) ([]Id, error) {
	ownAcl, err := own.Acl()
	if err != nil {
		return nil, err
	}
	hostedAcl, err := hosted.Acl()
	if err != nil {
		return nil, err
	}
	ownMemberId, _ := configRowMember(hosted.SidecarRow(ownId))
	reads := func(acl *AclState, sidecarId Id, repoId Id) bool {
		return acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead)
	}
	readerIds := []Id{}
	for _, sidecarId := range hosted.SidecarIds() {
		row, standing := hosted.standingSidecar(sidecarId, max(hosted.timeMs, now.UnixMilli()))
		if memberId, untagged := configRowMember(row); !standing || untagged && memberId == ownMemberId {
			continue
		}
		if slices.ContainsFunc(repoIds, func(repoId Id) bool { return reads(hostedAcl, sidecarId, repoId) && !reads(ownAcl, sidecarId, repoId) }) {
			readerIds = append(readerIds, sidecarId)
		}
	}
	return readerIds, nil
}

// Whether the person has to say yes to readers whom no yes named yet. The record names all of them then.
func (self *storageSecondRun) asksForReaders(own *ConfigState) (bool, error) {
	hosted, repoIds := self.hosted.Config.State(), []Id{}
	for _, repo := range self.migration.Repos {
		if !repo.Finished() {
			repoIds = append(repoIds, repo.RepoId)
		}
	}
	readerIds, err := storageSecondReaders(own, hosted, self.identity.SidecarId, repoIds, self.mover.sidecar.clock.Now())
	if err != nil {
		return false, err
	}
	second := self.migration.Second
	if !slices.ContainsFunc(readerIds, func(readerId Id) bool { return !slices.Contains(second.ReaderIds, readerId) }) {
		return false, nil
	}
	var head *ConfigHead
	if held := self.hosted.Config.localHead.Load(); held != nil {
		head = held.head
	}
	name := storageMergeClientNames(hosted, head)
	second.ReaderIds, self.migration.ReaderNames = readerIds, nil
	for _, readerId := range readerIds {
		self.migration.ReaderNames = append(self.migration.ReaderNames, name(readerId))
	}
	slices.Sort(self.migration.ReaderNames)
	return true, nil
}

// Makes the hidden copy of each repo while this device goes on using its own store.
func (self *storageSecondRun) copyFiles(ctx context.Context) error {
	look, err := self.look(ctx)
	if err != nil {
		return err
	}
	if !storageSecondDesignated(look) {
		// the stage before it says what the log's word means
		return self.begin(StorageMoveStageWait)
	}
	if err := self.open(ctx); err != nil {
		return err
	}
	for _, repo := range self.migration.Repos {
		if err := self.copyRepo(ctx, repo); err != nil {
			return err
		}
		if self.migration.Stage != StorageMoveStageFiles {
			return nil
		}
	}
	return self.begin(StorageMoveStageSwitch)
}

// Copies one repo until both storages have the same, or takes the copy back where it was given up.
func (self *storageSecondRun) copyRepo(ctx context.Context, repo *SidecarMigrationRepo) error {
	for {
		if repo.GivenUp {
			if err := self.takeCopyBack(ctx, repo); err != nil {
				return err
			}
		}
		next := repo.Step
		var err error
		switch repo.Step {
		case SidecarMigrationStepNone, SidecarMigrationStepInventoried:
			self.engine.runHooks(ctx, self.migration, repo, StorageMigrationHookCopying)
			next, err = SidecarMigrationStepPlaced, self.moveOf(repo).place(ctx, repo)
			if errors.Is(err, ErrGkmReformRefused) {
				// the keys here changed since the copy got its own, in a run before this one
				return self.copyAnew(repo, "gkm", err)
			}
		case SidecarMigrationStepPlaced:
			next, err = SidecarMigrationStepCopied, self.moveOf(repo).copyRounds(ctx, repo)
			if errors.Is(err, errEvsReplayOrderPassed) {
				return self.copyAnew(repo, "refs", err)
			}
		default:
			return nil
		}
		if err != nil {
			if gone, goneErr := self.deletedHere(ctx, repo.RepoId); goneErr == nil && gone {
				return self.leaveDeleted(ctx, repo)
			}
			return err
		}
		repo.Step = next
		if err := self.save(); err != nil {
			return err
		}
	}
}

// Whether the store's own log shows the repo as deleted.
func (self *storageSecondRun) deletedHere(ctx context.Context, repoId Id) (bool, error) {
	own, err := self.home.Refresh(ctx)
	if err != nil {
		return false, err
	}
	ownAcl, err := own.Acl()
	if err != nil {
		return false, err
	}
	return storageSecondDeleted(ownAcl.Repo(repoId)), nil
}

// Has the network's log delete a repo that was entered there and deleted here since. Its hidden copy goes with it after
// the usual days.
func (self *storageSecondRun) leaveDeleted(ctx context.Context, repo *SidecarMigrationRepo) error {
	hostedAcl, err := self.hosted.Config.State().Acl()
	if err != nil {
		return err
	}
	if there := hostedAcl.Repo(repo.RepoId); there != nil && !storageSecondDeleted(there) {
		deletionId := NewId()
		if err := self.mover.fileAt(ctx, self.hosted, storageSecondStatement{
			signedType: bridge.SignedType_SIGNED_REPO_DELETE,
			body:       &protocol.RepoDelete{RepoId: repo.RepoId.Bytes(), DeletionId: deletionId.Bytes()},
		}); err != nil {
			return err
		}
	}
	repo.Step = SidecarMigrationStepSkipped
	return self.save()
}
