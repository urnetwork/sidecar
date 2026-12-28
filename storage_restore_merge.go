//go:build !sidecar_http && !ios_extension

// An export read into the store in use (D-EVS-79, D-EVS-81; §11.13.1's export paragraphs; DESIGN-UI ST16; HOME-6). A
// device that uses the network's store, its own or another device's, has a log and repos to go on with, which other
// devices share, so the old store does not take that one's place: it is restored beside, and what it holds moves into
// the store in use with the wizard, a repo of a name the store has going by the export's date where both are kept.
//
//	import    storage_restore.go's, into store/<network_id>-<g8>/, with storage.state's row saying it merges. Refused
//	          while a move of this device's is not done, since one held store at a time is a move's source. The store in
//	          use may be another device's, this device's own or the hosted one
//	words     the member's 12 words, typed as at a recovery (RecoverWithCode), go to that store alone while it stands:
//	          they file this device's admission in its log, which waits out Recovery's window as any does. What the
//	          recovery keeps is the store's own, in its migration clients' namespace, so nothing this device does in
//	          the store it uses waits for it, and nothing in that store's log says the words were typed. Once that
//	          log admits this device, storage.state says the words are wanted again
//	          A device that log admits already, as one that used the store before, files nothing there and opens it with
//	          the keys its own keychain has
//	anchor    typed again once that log admits this device, they open the store: its migration clients take the config
//	          group's key from the member's recovery wrap and check the export's Genesis against the words'
//	          genesis_sig before any key is kept, then take each repo's key from its wrap. A device admitted before holds
//	          the same check, under the config group's key it has, before it reads a repo or files anything in that log:
//	          an export another made up can name this device and the words' hash, and never sign its Genesis. A
//	          failure stops this import for good and nothing else: no alarm of the network's is raised, since the log
//	          this device follows is not the one that failed
//	admin     this device makes itself an admin, in the export's log, of each repo that log lets it, as a move asks of
//	          its driver. A repo of another member's stays that member's, and the wizard says so. For a device that
//	          filed nothing with the words, the restore's wait for other devices' later entries ends here, before the
//	          first of these: until then the log takes no entry
//	move      the import recorded as a migration (SidecarMigrationImport) from the restored store into the one in use,
//	          which the person starts and answers as any. From then on the store is that move's source and gives no
//	          words a home. A kill at any step goes on at the next call, or at the next open once the move is recorded.
//	          An export that the page "Bring files back" picked stops before this row, for the person to choose what
//	          moves (storage_back_other.go)
//
// Giving it up before its move is recorded deletes the copy, its clients' state and its keys (StorageRestoreGiveUp). The
// export is never touched.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// Another move of this device's is not done, and a device holds one move's source at a time.
	ErrStorageRestoreMoving = errors.New("storage: this device still has a move to finish: finish it, then bring the export in")

	// The export's store came to this device before, and a move of its repos is recorded.
	ErrStorageRestoreHere = errors.New("storage: this device has that store already: its repos are in the list of moves")

	// The export holds no repo the member's words read.
	errStorageRestoreEmpty = errors.New("storage: the export holds nothing to bring in: give it up")
)

// What an opened import waits for, in the person's words.
const importedWaiting = "the export is open: its repos move into the store you use once you start it, with ur storage migrate"

// Gives a recovery the store an export brought back for the one in use.
func init() {
	recoveryImportedStore = (*Sidecar).recoverImported
}

// Whether an export's repos move into the store this device uses (storageImportsInto).
func (self *Sidecar) storageImportsIntoUse() bool {
	_, into := self.storageImportsInto()
	return into
}

// The store this device uses, and whether an export's repos move into it: the network's, at any device or hosted, or this
// device's own, as storage.state keeps it until this run's first read of it.
func (self *Sidecar) storageImportsInto() (StorageStoreRef, bool) {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || !component.holdsStores() || identity == nil {
		return StorageStoreRef{}, false
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return StorageStoreRef{}, false
	}
	inUse := self.storageKeptInUse(record)
	switch inUse.Mode {
	case StorageModeHosted:
		return inUse, inUse.HolderId == nil && self.storageModeKnown()
	case StorageModeIsland:
		return inUse, inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId
	}
	return inUse, inUse.Mode == StorageModeNetwork && inUse.HolderId != nil
}

// Where an opened import's repos move: the store in use, under the Genesis of its log here. The same read names it and
// judges it: right after a restart the config follower can read the store in use for the first time, and stand, between
// any two steps here, and a ref from before that names no holder, which is the hosted store.
// ErrStorageRestoreElsewhere where the store in use changed since the import, or its log is not read yet.
func (self *Sidecar) importDestination() (StorageStoreRef, error) {
	destination, into := self.storageImportsInto()
	config, err := self.verifiedConfigState()
	if err != nil {
		return StorageStoreRef{}, err
	}
	if !into || !storageJoinStateOf(config, destination) {
		return StorageStoreRef{}, ErrStorageRestoreElsewhere
	}
	destination.GenesisSha256 = bytes.Clone(config.genesisChain[:])
	return destination, nil
}

// Whether the store of genesisSha256 may come in beside this device's recorded moves, restored naming it once it has.
// ErrStorageRestoreHere where this device keeps it, or a move but restored's names it as its source, and
// ErrStorageRestoreMoving while any other is not done.
func (self *Sidecar) checkImportMoves(genesisSha256 []byte, restored *storageStateRestored) error {
	engine := self.StorageMigrations()
	if engine == nil {
		return errStorageNoEngines
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	if restored == nil && slices.ContainsFunc(record.StoresBeside, func(beside []byte) bool { return bytes.Equal(beside, genesisSha256) }) {
		return ErrStorageRestoreHere
	}
	migrations, err := engine.List()
	if err != nil {
		return err
	}
	migrations = slices.DeleteFunc(migrations, func(migration *SidecarMigration) bool {
		return storageImportOf(migration, restored) || storageImportGone(migration, record)
	})
	for _, migration := range migrations {
		if bytes.Equal(migration.Source.GenesisSha256, genesisSha256) {
			return ErrStorageRestoreHere
		}
	}
	if slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool { return migration.State != SidecarMigrationDone }) {
		return ErrStorageRestoreMoving
	}
	return nil
}

// Whether migration is the import of restored. One that is done is an earlier one of the same storage.
func storageImportOf(migration *SidecarMigration, restored *storageStateRestored) bool {
	return restored != nil && migration.Reason == SidecarMigrationImport && migration.State != SidecarMigrationDone &&
		bytes.Equal(migration.Source.GenesisSha256, restored.GenesisSha256)
}

// Whether migration is an import that is done and whose restored store was deleted since (storage_back_other.go).
func storageImportGone(migration *SidecarMigration, record *StorageStateRecord) bool {
	return migration.Reason == SidecarMigrationImport && migration.State == SidecarMigrationDone &&
		!slices.ContainsFunc(record.StoresBeside, func(beside []byte) bool { return bytes.Equal(beside, migration.Source.GenesisSha256) })
}

// Whether the import of restored is recorded as a move.
func (self *Sidecar) importProposed(restored *storageStateRestored) (bool, error) {
	engine := self.StorageMigrations()
	if engine == nil {
		return false, nil
	}
	migrations, err := engine.List()
	return slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool { return storageImportOf(migration, restored) }), err
}

// The imported store as its move names it: a store of this device's own under the export's Genesis, called by its date.
func storageImportedRef(sidecarId Id, restored *storageStateRestored) *StorageStoreRef {
	return &StorageStoreRef{
		Mode: StorageModeIsland, HolderId: &sidecarId, Name: storageMigrateExportLabel(restored.ExportTimeMs),
		GenesisSha256: bytes.Clone(restored.GenesisSha256),
	}
}

// storage.state once the import is recorded as a move: a store beside the others, at its own directory, that no words
// open any more.
func storageImportedBeside(record *StorageStateRecord) {
	restored := record.StoreRestored
	if restored == nil || !restored.Merge {
		return
	}
	if !slices.ContainsFunc(record.StoresBeside, func(beside []byte) bool { return bytes.Equal(beside, restored.GenesisSha256) }) {
		record.StoresBeside = append(record.StoresBeside, bytes.Clone(restored.GenesisSha256))
	}
	record.StoreRestored = nil
}

// storage.state once the imported store's log admits this device: its words open it from here on.
func (self *Sidecar) importAdmitted(restored *storageStateRestored) {
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.StoreRestored != nil && record.StoreRestored.RecoveryId == restored.RecoveryId {
			record.StoreRestored.Admitted = true
		}
	}); err != nil {
		self.log.Warningf("[storage]an imported store's admission was not kept: %s", err)
		return
	}
	self.StorageChanged()
}

// The words for a store whose log admits this device already, not by them: one it used before, whose keys its own
// keychain still has. They are held to the member's binding there and to its genesis_sig, file nothing and open nothing
// themselves.
func (self *Sidecar) openAdmittedImport(ctx context.Context, identity *SidecarIdentity, restored *storageStateRestored, keys *RecoveryKeys, store SidecarAuthority) (*SidecarRecovery, error) {
	memberId, err := self.recoveryMember(store, keys)
	if err != nil {
		return nil, err
	}
	recovery := &storageImportRecovery{sidecar: self, identity: identity, keys: keys, heldBy: &memberId}
	if err := self.openImported(ctx, identity, restored, recovery); err != nil {
		return nil, fmt.Errorf("the store the export brought back does not open with the keys this device has of it: %w", err)
	}
	return &SidecarRecovery{Phase: SidecarRecoveryAnchored, MemberId: memberId, Waiting: importedWaiting}, nil
}

// See recoveryImportedStore: the words row, then the rows after it.
func (self *Sidecar) recoverImported(ctx context.Context, identity *SidecarIdentity, keys *RecoveryKeys) (*SidecarRecovery, bool, error) {
	state, err := self.storageStateRecord()
	if err != nil || state.StoreRestored == nil || !state.StoreRestored.Merge || !state.StoreRestored.Restored {
		// a state that does not read names no import, and the words then go where they always do
		return nil, false, nil
	}
	restored := state.StoreRestored
	records := self.storageMigrationSecrets(identity.NetworkId, storageMigrationScopeDigest(*storageImportedRef(identity.SidecarId, restored)))
	record, err := loadSidecarRecoveryRecord(records)
	if err != nil {
		return nil, true, err
	}
	if record != nil && record.Phase != SidecarRecoveryPending {
		// a wrong code counts as a try
		if err := self.holdRecoveryCode(records, record, keys, nil); err != nil {
			return nil, true, err
		}
	}
	store := &storageJoinRecoveryStore{sidecar: self, entry: storageRestoredEntry(identity.SidecarId, restored)}
	if err := store.CatchUp(ctx); err != nil {
		return nil, true, fmt.Errorf("the store the export brought back: %w", err)
	}
	if record != nil && record.Phase == SidecarRecoveryStopped {
		return self.recoveryResult(record, store), true, ErrSidecarRecoveryStopped
	}
	if record == nil && self.admittedBy(store) {
		result, err := self.openAdmittedImport(ctx, identity, restored, keys, store)
		return result, true, err
	}
	if record == nil || record.Phase == SidecarRecoveryPending {
		result, err := self.recoverIntoStore(ctx, identity, records, keys, record, store)
		if err != nil || result.Phase == SidecarRecoveryPending {
			return result, true, err
		}
		if record, err = loadSidecarRecoveryRecord(records); err != nil {
			return result, true, err
		}
	}
	recovery := &storageImportRecovery{sidecar: self, identity: identity, keys: keys, records: records, record: record}
	err = self.openImported(ctx, identity, restored, recovery)
	result := self.recoveryResult(record, store)
	result.Repos = recovery.repos
	if errors.Is(err, ErrGkmWait) {
		result.Waiting = "admitted; waiting for the config group's key"
		return result, true, nil
	}
	if err == nil {
		result.Waiting = importedWaiting
	} else {
		// the app tells the person to try again and no more
		self.log.Infof("[storage]the words did not open the imported store: %s", err)
	}
	return result, true, err
}

// The anchor, admin and move rows.
func (self *Sidecar) openImported(ctx context.Context, identity *SidecarIdentity, restored *storageStateRestored, recovery *storageImportRecovery) error {
	if err := self.checkImportMoves(restored.GenesisSha256, restored); err != nil {
		return err
	}
	source := storageImportedRef(identity.SidecarId, restored)
	chooses, parts := self.storageBackTakes(restored), []*storageBackPart{}
	repos, err := func() ([]*SidecarMigrationRepo, error) {
		clients, err := self.openStorageMigrationStoreWith(ctx, *source, true, recovery)
		if err != nil {
			return nil, fmt.Errorf("the imported store's clients: %w", err)
		}
		defer clients.Close()
		repos, err := self.administerImported(ctx, clients, identity.SidecarId)
		if err != nil {
			return nil, fmt.Errorf("the imported store's repos: %w", err)
		}
		if chooses {
			parts, err = self.compareStorageBackOther(ctx, clients, repos)
		}
		return repos, err
	}()
	if err != nil {
		return err
	}
	if chooses {
		return self.chooseStorageBackOther(ctx, source, repos, parts)
	}
	_, err = self.proposeImported(ctx, identity, restored, repos)
	return err
}

// The move row: repos of restored recorded as an import's migration, once.
func (self *Sidecar) proposeImported(ctx context.Context, identity *SidecarIdentity, restored *storageStateRestored, repos []*SidecarMigrationRepo) (*SidecarMigration, error) {
	source := storageImportedRef(identity.SidecarId, restored)
	destination, err := self.importDestination()
	if err != nil {
		return nil, err
	}
	migration, err := storageMoveProposeOnce(ctx, self.StorageMigrations(), &StorageMigrationProposal{
		Reason: SidecarMigrationImport, Source: *source, Destinations: []StorageStoreRef{destination}, Repos: repos,
		SourceExportMillis: restored.ExportTimeMs, Count: true, LeaveEmptyVaults: true,
	}, false)
	if err != nil {
		return nil, fmt.Errorf("the imported store's move: %w", err)
	}
	if migration == nil {
		return nil, errStorageRestoreEmpty
	}
	testHookBarrier("storage_restore.proposed", migration.MigrationId.String())
	if component := self.storageComponent(); component != nil {
		// the store closes as a restored one and opens as the move's source
		component.syncRestored()
		component.syncSource()
	}
	self.StorageChanged()
	return migration, nil
}

// This device an admin, in the export's log, of each of its repos that log lets it administer, and the repos as the
// move's proposal lists them. clients opened with the words, so the store's Genesis is checked.
func (self *Sidecar) administerImported(ctx context.Context, clients *StorageMigrationStoreClients, sidecarId Id) ([]*SidecarMigrationRepo, error) {
	component := self.storageComponent()
	if component == nil {
		return nil, ErrStorageStoreUnreachable
	}
	// a statement of the words ended the wait already; a device the log admits has filed none
	if err := component.finishRestored(ctx); err != nil {
		return nil, fmt.Errorf("the restore's wait for later entries: %w", err)
	}
	list := func() ([]*SidecarMigrationRepo, error) {
		state, err := clients.Refresh(ctx)
		if err != nil {
			return nil, err
		}
		return storageMigrationReposFrom(state, sidecarId, self.clock.Now())
	}
	repos, err := list()
	if err != nil {
		return nil, err
	}
	filed := false
	for _, repo := range repos {
		if repo.Admin {
			continue
		}
		err := clients.file(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			RepoId: repo.RepoId.Bytes(), SidecarId: sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
		})
		if errors.Is(err, ErrConfigRefused) || errors.Is(err, errStorageMergePresence) {
			// another member's, or one of a kind that takes no admin
			continue
		}
		if err != nil {
			return nil, err
		}
		filed = true
	}
	if !filed {
		return repos, nil
	}
	return list()
}

// Deletes what the words of restored left on this device: its migration clients' state and keys, the recovery's record
// among them. The caller holds the recovery's flow.
func (self *Sidecar) forgetImported(restored *storageStateRestored) error {
	identity := self.currentIdentity()
	if identity == nil || self.instance == nil {
		return ErrSidecarNoIdentity
	}
	return self.forgetStorageClients(identity.NetworkId, storageMigrationScopeDigest(*storageImportedRef(identity.SidecarId, restored)))
}

// Deletes the state and the keys of the migration clients of scope, none of which are open.
func (self *Sidecar) forgetStorageClients(networkId Id, scope [sha256.Size]byte) error {
	secrets := self.storageMigrationSecrets(networkId, scope)
	names, err := secrets.List("")
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := secrets.Delete(name); err != nil {
			return err
		}
	}
	store, err := self.instance.Store(&networkId).Directory(storageMigrationClientsDirectoryName(scope), storageMigrationClientsClass)
	if err != nil {
		return err
	}
	entries, err := store.List("")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := store.Remove(entry.Name); err != nil {
			return err
		}
	}
	return nil
}

// How the migration clients of an imported store take its keys with the member's words, in openStorageMigrationClients'
// order: bind before the group client is made, anchor before the config log is followed, open once it is.
type storageImportRecovery struct {
	sidecar  *Sidecar
	identity *SidecarIdentity
	keys     *RecoveryKeys
	// the member whose words are held to a store this device has the keys of already, nil where the words take them. No
	// record is kept then, and no wrap is opened with them
	heldBy *Id
	// the store is a copy of the log this device follows, which its own keys open: nothing of it is anchored, and that it
	// ends earlier is no fork (storage_back_own.go)
	copied bool
	// the recovery's record and where it is kept
	records SidecarSecrets
	record  *sidecarRecoveryRecord
	// what the anchor and the pass after it run with
	args *GkmRecoverArgs
	// each repo as the pass left it
	repos []*GkmRecoveryRepo
}

// The group client of a store whose Genesis is not checked yet: it opens nothing before the anchor, and what it finds
// wrong is no alarm of the network this device follows.
func (self *storageImportRecovery) bind(args *GkmGroupClientArgs) {
	args.Alarm, args.ReportFork = nil, nil
	if self.heldBy == nil && !self.copied {
		args.AwaitingRecoveryAnchor = func() bool { return self.record.Phase != SidecarRecoveryAnchored }
	}
}

// The check of the store's Genesis against the member's words, over config's log and evs.
func (self *storageImportRecovery) anchorOf(memberId Id, config *ConfigClient, gkm *storageMigrationGkm, evsArgs *EvsClientArgs) *recoveryAnchor {
	authority := &codeRecoveryAuthority{ConfigAuthority: config.Authority()}
	return &recoveryAnchor{
		networkId: self.identity.NetworkId, memberId: memberId, keys: self.keys, authority: authority, view: authority,
		heads: &storageImportHeads{gkm: gkm, evsArgs: evsArgs},
	}
}

// The anchor row's check for a device that has the store's keys, once its log is followed with them.
func (self *storageImportRecovery) anchorHeld(ctx context.Context, config *ConfigClient, gkm *storageMigrationGkm, evsArgs *EvsClientArgs) error {
	key, err := gkm.CurrentRepoKey(ctx, gkm.configRepoId)
	if err != nil {
		return err
	}
	if err := self.anchorOf(*self.heldBy, config, gkm, evsArgs).runHeld(ctx, key); errors.Is(err, ErrGkmRecoveryAnchor) {
		return errors.Join(ErrSidecarRecoveryStopped, err)
	} else if err != nil {
		return err
	}
	return nil
}

// The anchor row's check, from the config log read without its key. Nothing where it passed before.
func (self *storageImportRecovery) anchor(ctx context.Context, config *ConfigClient, gkm *storageMigrationGkm, evsArgs *EvsClientArgs) error {
	if self.heldBy != nil || self.copied {
		// its keys open the log first (anchorHeld)
		return nil
	}
	if err := config.CatchUp(ctx); config.State() == nil && config.UnconfirmedPin() == nil {
		return errors.Join(ErrConfigHeadUnavailable, err)
	}
	binding := &GkmRecoveryBinding{MemberId: self.record.MemberId, KeySha256: self.keys.KeySha256()}
	var err error
	if binding.PrivateKey, err = self.keys.XwingPrivateKey(); err != nil {
		return err
	}
	anchor := self.anchorOf(self.record.MemberId, config, gkm, evsArgs)
	if self.args, err = anchor.gkmArgs(binding); err != nil {
		return err
	}
	if self.record.Phase == SidecarRecoveryAnchored {
		return nil
	}
	standing, err := anchor.run(ctx, gkm.GkmGroupClient, self.args, func() bool {
		return self.sidecar.admittedBy(&codeRecoveryAuthority{ConfigAuthority: config.Authority()})
	})
	switch {
	case err == nil && !standing:
		return ErrGkmWait
	case err == nil:
		self.record.Phase = SidecarRecoveryAnchored
		return persistSidecarRecoveryRecord(self.records, self.record)
	case errors.Is(err, ErrGkmRecoveryStopped):
		self.record.Phase = SidecarRecoveryStopped
		return errors.Join(ErrSidecarRecoveryStopped, err, persistSidecarRecoveryRecord(self.records, self.record))
	}
	return err
}

// The keys of every repo of the store this device reads, each from the member's recovery wrap, for the store's clients;
// for a device that has them, the anchor row's check.
func (self *storageImportRecovery) open(ctx context.Context, config *ConfigClient, gkm *storageMigrationGkm, evsArgs *EvsClientArgs) error {
	if self.copied {
		return nil
	}
	if self.heldBy != nil {
		return self.anchorHeld(ctx, config, gkm, evsArgs)
	}
	return self.openWraps(ctx, gkm)
}

// Takes each repo's key from the member's recovery wrap of it.
func (self *storageImportRecovery) openWraps(ctx context.Context, gkm *storageMigrationGkm) error {
	state, err := gkm.currentState()
	if err != nil {
		return err
	}
	config, ok := state.(*ConfigState)
	if !ok {
		return ErrConfigHeadUnavailable
	}
	acl, err := config.Acl()
	if err != nil {
		return err
	}
	now := self.sidecar.clock.Now()
	readable := slices.DeleteFunc(acl.RepoIds(), func(repoId Id) bool {
		return !acl.EvsAccess(AclSidecarSubject(self.identity.SidecarId), repoId, AclTokenAudienceGkm, now).Rights.Has(AclEvsRead)
	})
	gkm.args.ReaderRepoIds = func() []Id { return readable }
	self.repos, err = gkm.RunRecovery(ctx, self.args)
	return err
}

// The config heads of a store whose clients are being opened, read for the anchor.
type storageImportHeads struct {
	gkm     *storageMigrationGkm
	evsArgs *EvsClientArgs
}

// See SidecarRecoveryHeads: the store's own evs, with the ladder's keys and no state but the recovery's.
func (self *storageImportHeads) ReadRecoveryHead(ctx context.Context, key *EvsRepoKey, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, func(generation uint64) *EvsRepoKey, error) {
	return readGkmRecoveryHead(ctx, self.gkm.GkmGroupClient, func(source GkmClient, state GkmAuthView) (*EvsClientArgs, error) {
		args := *self.evsArgs
		args.Gkm, args.Config, args.ConfigFollow = source, func() GkmAuthView { return state }, nil
		return &args, nil
	}, key, configVersion, configHeadSha256)
}
