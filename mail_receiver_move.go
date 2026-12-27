//go:build !sidecar_http && !ios_extension

// The receiver's move on Community (§15.4's move, D-MAIL-17; owner decision 816; FS-137's one-receiver case; STORAGE-814
// T58): the receiver moves only with the mail repos' migration, which a store indexer's designation or a choice in
// mail settings starts through the wizard (storage_migrate.go). The receiver hears of it through the hooks it
// registers with the engine (RegisterStorageMigrationHook, storage_migrate_hook.go), on a mail repo's points:
//
//	copying    the new holder, this device holding the destination, posts its mail-host key during the copy rounds,
//	           ahead of its listen (the listen loop's pre-post), so the key may be live by the time the list shows no
//	           other device on smtp/25/mx
//	cut        the old receiver, this device holding the source, keeps the source's key in its record's moved-out list
//	           first, then unlistens smtp/25/mx and serves nothing more: mail meets a temporary failure only from here
//	           until the new holder serves, and the sender retries
//	activated  the new holder, its store now holding the mail repos, takes the destination off its moved-out list and is
//	           woken, so its next listen goes through the admission: it listens once the list shows no other device,
//	           and serves when its key is live
//	free       the engine frees the old copy only after the final round moved what the old receiver took meanwhile
//
// Hooks run only where the engine runs the migration, so the old receiver also takes a deposit that evs refused as
// MOVING or MOVED (mail_deposit.go's holder row) as its cut-over, and the composition's Store reads the engine's own
// records (mailMovedOutOf), so a cut-over whose hook a kill skipped still ends the listen at the next re-list.
//
// Retiring the old receiver's key at the cut-over is not built: POST /dns/key-record retires a key only by a post of a
// served key naming it (mail_receiver_keys.go's retire row), and the old receiver serves none after the cut, so its
// TLSA stays until its client is removed (DNS-M7-02) or it receives again; a DANE sender matches the new holder's own
// record whatever else the set holds. Nothing here logs a name, an address or a key (I-13).

package sidecar

import (
	"context"
	"slices"
)

// The steps at and past a repo's cut-over: its source takes no more writes.
var mailMovedSteps = []SidecarMigrationStep{
	SidecarMigrationStepCut,
	SidecarMigrationStepFinal,
	SidecarMigrationStepVerified,
	SidecarMigrationStepActivated,
	SidecarMigrationStepFreeing,
	SidecarMigrationStepDelivering,
	SidecarMigrationStepFreed,
	SidecarMigrationStepMerged,
	SidecarMigrationStepForked,
}

// Whether ref is a store sidecarId holds: an island or a network store whose holder it is.
func mailMoveHeldBy(ref StorageStoreRef, sidecarId Id) bool {
	return ref.Mode != StorageModeHosted && ref.HolderId != nil && *ref.HolderId == sidecarId
}

// Whether one of migrations has cut a mail repo over out of current: the mail repos have left it. A move that failed past
// its cut-over left them as it had them, until it is resumed.
func mailMovedOutOf(migrations []*SidecarMigration, current StorageStoreRef) bool {
	key := mailCommunityStoreKey(current)
	if key == "" {
		return false
	}
	for _, migration := range migrations {
		if migration == nil || mailCommunityStoreKey(migration.Source) != key {
			continue
		}
		for _, repo := range migration.Repos {
			if repo != nil && repo.Mail && slices.Contains(mailMovedSteps, repo.Step) {
				return true
			}
		}
	}
	return false
}

// The hook the receiver of sidecarId registers with the engine (see the file header).
func (self *MailReceiver) migrationHook(sidecarId Id) StorageMigrationHook {
	return func(ctx context.Context, event *StorageMigrationHookEvent) {
		if event == nil || event.Repo == nil || !event.Repo.Mail {
			return
		}
		switch event.Point {
		case StorageMigrationHookCopying:
			if mailMoveHeldBy(event.Destination, sidecarId) {
				self.askPrePost()
			}
		case StorageMigrationHookCut:
			if mailMoveHeldBy(event.Source, sidecarId) {
				self.moveOut(mailCommunityStoreKey(event.Source))
			}
		case StorageMigrationHookActivated:
			if mailMoveHeldBy(event.Destination, sidecarId) {
				self.moveIn(mailCommunityStoreKey(event.Destination))
			}
		}
	}
}

// Asks the listen loop to post this device's key ahead of its listen, and wakes it.
func (self *MailReceiver) askPrePost() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.prePost = true
	}()
	self.wakeCommunity()
}

// The pre-post (the file header's copying row): each held key that lacks a TLSA record posted and its time recorded,
// with nothing served, so the key goes live on its own clock (mail_receiver_keys.go). A failure is tried again at the
// next refused listen.
func (self *MailReceiver) prePostKeys(ctx context.Context) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	problem := ""
	fail := func(what string, err error) {
		if problem == "" {
			problem = what + ": " + err.Error()
		}
	}
	defer func() {
		if problem != "" {
			self.log.Infof("[mail]the receiver's key was not posted ahead of its listen: %s", problem)
		}
	}()
	if err := self.tlsa.load(); err != nil {
		fail("tlsa records", err)
		return
	}
	names, err := self.args.Names(ctx)
	if err != nil {
		fail("names", err)
		return
	}
	current, pending, err := self.args.Keys.TlsKeys()
	if err != nil || current == nil {
		if err == nil {
			err = ErrMailReceiverKeys
		}
		fail("keys", err)
		return
	}
	self.publishKeys(ctx, names, false, fail, current, pending)
}

// The mail repos left the store of key (the file header's cut row): kept in the record first, then the held listen
// from that store ends. A record that could not be written still ends the listen.
func (self *MailReceiver) moveOut(key string) {
	if key == "" {
		return
	}
	why := "community: the mail repos moved to another store"
	if err := self.keepCommunityRecord(func(record *mailReceiverCommunityFile) {
		if !slices.Contains(record.MovedOut, key) {
			record.MovedOut = append(record.MovedOut, key)
		}
	}); err != nil {
		why += " (not kept: " + err.Error() + ")"
	}
	listener := func() MailReceiverListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.communityStore == nil || self.communityStore.Key != key {
			return nil
		}
		return self.listener
	}()
	if listener != nil {
		self.endCommunityListen(listener, why)
		self.log.Infof("[mail]the receiver unlistened smtp/25/mx at its mail repos' cut-over")
	}
	self.wakeCommunity()
}

// The mail repos arrived in the store of key (the file header's activated row): off the moved-out list, the pre-post
// done, and the listen loop woken.
func (self *MailReceiver) moveIn(key string) {
	if key == "" {
		return
	}
	if err := self.keepCommunityRecord(func(record *mailReceiverCommunityFile) {
		record.MovedOut = slices.DeleteFunc(record.MovedOut, func(moved string) bool { return moved == key })
	}); err != nil {
		self.log.Warningf("[mail]the receiver's record did not take its mail repos' arrival: %v", err)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.prePost = false
	}()
	self.wakeCommunity()
}

// A deposit evs refused for its repo's move (MailDepositorArgs.Moved): the held listen's store no longer holds that
// mail repo, as a cut-over another device drove tells the old receiver.
func (self *MailReceiver) depositMoved(repoId Id, err error) {
	store := func() *MailCommunityStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.communityStore
	}()
	if store == nil {
		return
	}
	self.moveOut(store.Key)
}
