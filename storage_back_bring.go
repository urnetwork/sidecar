//go:build !sidecar_http && !ios_extension

// Bringing the chosen parts in (storage_bring_back.go), one after another, each so that a kill at any place goes on where it
// was:
//
//	repo      its id is drawn and kept before it is filed (made), and its name is given last. A repo that has its name is
//	          whole, and only files go into it from then on
//	files     create-only, each looked at again before it is written, so a run after a kill writes what the last had not
//	mail      by the merge of mailboxes, which leaves out what is there
//	readers   judged again right before the repo is filed: the rules may have changed since the person chose
//	waits     a holder that is away and a storage that is full are waited for, as long as it takes. Anything else is tried
//	          again a few times, and then the part stays out and the page says so, while the others go on

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// How often a part that fails for no reason that passes is tried.
	storageBackTryCount = 4
)

// Beside errStorageMergeNoGit, that the history is a git file of its own.
var errStorageBackGitFile = errors.New("storage: the takeout keeps the git file")

// Brings a takeout's bundle, on the legs that have the code for it (storage_back_git.go).
var storageBackBundle func(ctx context.Context, takeout *storageBackTakeout, args *StorageMergeArgs, bundle string) error

// The arguments of a merge into a repo that was just made.
func (self *Sidecar) storageBackMergeArgs(source *EvsRepo, destination *EvsRepo, label string) *StorageMergeArgs {
	args := &StorageMergeArgs{
		MigrationId: destination.RepoId(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Source: source, Destination: destination, SourceLabel: label,
		Store: destination.Client().args.Store, KeepBoth: true, Settings: DefaultStorageMergeSettings(),
	}
	if engine := self.StorageMigrations(); engine != nil {
		args.ScratchDir, args.GitPath = engine.args.ScratchDir, engine.args.GitPath
	}
	return args
}

// One run of the chosen parts.
type storageBackBringing struct {
	sidecar *Sidecar
	// what was picked, each opened once and nil for the other kind
	source  *storageBackSource
	takeout *storageBackTakeout
}

// Closes the picked export or takeout, where one is open.
func (self *storageBackBringing) close() {
	if self.source != nil {
		self.source.close()
	}
}

// Brings every chosen part that is no move, telling the page what it waits for. ctx's end is the only error of a part's that
// ends the run.
func (self *Sidecar) bringStorageBackParts(ctx context.Context, takeout *storageBackTakeout) error {
	bringing := &storageBackBringing{sidecar: self, takeout: takeout}
	defer bringing.close()
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	for _, part := range record.Parts {
		if !part.Chosen || part.Done || part.Stayed != "" || part.Way == storageBackWayMove || part.Way == storageBackWayNone {
			continue
		}
		stayed, err := self.tryStorageBack(ctx, func() error { return bringing.part(ctx, part.Key) })
		if err != nil {
			return err
		}
		testHookBarrier("storage_back.part", part.Key)
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			if part := record.part(part.Key); part != nil {
				part.Stayed, part.Done = stayed, stayed == ""
				if part.Done {
					part.DoneByteCount = part.ByteCount
				}
			}
			return nil
		}); err != nil {
			return err
		}
		self.StorageChanged()
	}
	return nil
}

// Runs try until it ends, waiting where that helps. Answers why what it does can't be done, "" where it was.
func (self *Sidecar) tryStorageBack(ctx context.Context, try func() error) (string, error) {
	back := self.storageBack()
	defer back.setWaits(self, StorageBringWaitsNone)
	wait := storageBringRetry
	for tries := 1; ; {
		err := self.storageBackItem(ctx, try)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err == nil {
			return "", nil
		}
		waits := storageBringWaitsFor(err)
		if errors.Is(err, errStorageBackAway) {
			waits = StorageBringWaitsHolder
		}
		if waits == StorageBringWaitsRetry {
			if stayed := storageBackStays(err); stayed != "" {
				self.log.Infof("[storage]a part of the picked files stays out: %s", err)
				return stayed, nil
			}
			if tries += 1; storageBackTryCount < tries {
				self.log.Warningf("[storage]a part of the picked files didn't come in: %s", err)
				return StorageStaysDiffers, nil
			}
		}
		self.log.Infof("[storage]bringing picked files back waits: %s", err)
		back.setWaits(self, waits)
		if err := self.sleepStorageBack(ctx, wait); err != nil {
			return "", err
		}
		wait = min(2*wait, storageBringRetryMax)
	}
}

// Why err keeps a part out for good, "" for one that may pass.
func storageBackStays(err error) string {
	switch {
	case errors.Is(err, errStorageBringReaders):
		return StorageStaysNewReaders
	case errors.Is(err, ErrConfigRefused), errors.Is(err, ErrServiceSettingsSigner), errors.Is(err, ErrDirectoryPrivateNeedsDirectory), errors.Is(err, ErrMailNoMailbox):
		return StorageStaysRules
	case errors.Is(err, errStorageBackGitFile):
		return StorageStaysGitFile
	case errors.Is(err, errStorageMergeNoGit):
		return StorageStaysGit
	case errors.Is(err, errStorageBackLeft), errors.Is(err, ErrStorageMergeRefused), errors.Is(err, ErrStorageExportInvalid):
		return StorageStaysDiffers
	}
	return ""
}

// Brings one part, as the record has it now.
func (self *storageBackBringing) part(ctx context.Context, key string) error {
	sidecar := self.sidecar
	record, err := sidecar.storageBackRecord()
	if err != nil {
		return err
	}
	part := record.part(key)
	if part == nil {
		return nil
	}
	if part.BeganMs == 0 {
		// before the first write, so that a later run knows its own files
		if err := sidecar.updateStorageBackRecord(func(record *storageBackRecord) error {
			part = record.part(key)
			part.BeganMs = max(1, sidecar.clock.Now().UnixMilli())
			return nil
		}); err != nil {
			return err
		}
	}
	if self.takeout == nil && self.source == nil {
		if self.source, err = sidecar.openStorageBackSource(ctx, record); err != nil {
			self.source = nil
			return err
		}
	}
	compare, err := sidecar.newStorageBackCompare(ctx, record, self.source)
	if err != nil {
		return err
	}
	state := storageBackFileMissing
	if part.Erased {
		state = storageBackFileErased
	}
	back := sidecar.storageBack()
	// a try counts from its beginning
	back.setDone(key, 0)
	told := func(byteCount int64) { back.addDone(key, byteCount) }
	switch part.Way {
	case storageBackWayFiles:
		var tree storageBackTree
		against := &storageBackAgainst{}
		from := compare.own
		fromId := Id{}
		if self.takeout != nil {
			tree = &storageBackFolderTree{takeout: self.takeout, folder: part.Folder}
			if against, _, err = compare.takeoutAgainst(part); err != nil {
				return err
			}
			if against.present == nil {
				from = nil
			} else {
				fromId = against.present.RepoId()
			}
		} else {
			fromId, from = *part.SourceId, self.source.state
			refs, err := storageBackRefs(ctx, self.source.repo(fromId))
			if err != nil {
				return err
			}
			tree = &storageBackRepoTree{repo: self.source.repo(fromId), refs: refs}
			if row := compare.own.Repo(fromId); row != nil && aclRepoRowStands(row) {
				against.present = compare.client.Repo(fromId)
			} else {
				against.erased = row != nil
			}
		}
		if against.made, err = sidecar.makeStorageBackRepo(ctx, compare, part, from, fromId, against.present == nil); err != nil {
			return err
		}
		return against.bring(ctx, tree, state, record.label(), compare.client.args.Store, told)
	case storageBackWayGit:
		err := self.git(ctx, compare, part)
		if self.takeout != nil && errors.Is(err, errStorageMergeNoGit) {
			err = errors.Join(errStorageBackGitFile, err)
		}
		return err
	case storageBackWayMail:
		mailbox, err := sidecar.openStorageBackMailbox(ctx)
		if err != nil {
			return err
		}
		if self.takeout != nil {
			messages, _, err := storageBackMessages(ctx, self.takeout.files, part.Folder, self.takeout.sizes)
			if err != nil {
				return err
			}
			return mailbox.bringMessages(ctx, self.takeout.files, messages, state, compare.client.args.Store, told)
		}
		source := newStorageBackMailSource(self.source.repo(*part.SourceId))
		if part.Erased {
			return mailbox.bringErased(ctx, source)
		}
		return mailbox.bring(ctx, source)
	case storageBackWayLogins:
		logins, err := storageBackLogins(self.takeout.files, part.Folder)
		if err != nil {
			return err
		}
		return sidecar.bringStorageBackLogins(ctx, logins)
	}
	return fmt.Errorf("%w: a part that doesn't come in", ErrStorageMergeRefused)
}

// The picked export, opened from this device's disk.
func (self *Sidecar) openStorageBackSource(ctx context.Context, record *storageBackRecord) (*storageBackSource, error) {
	if record.Own {
		if storagePagesLocal == nil {
			return nil, errStorageNoEngines
		}
		return storagePagesLocal.openExport(self, ctx, record)
	}
	identity := self.currentIdentity()
	restored, err := self.storageBackRestored(record)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		return nil, errStorageBackAway
	}
	var ref StorageStoreRef
	if restored != nil {
		ref = *storageImportedRef(identity.SidecarId, restored)
	} else if migration := self.storageBackMigration(record); migration != nil {
		// a move of some of it was stopped
		ref = migration.Source
	} else {
		return nil, ErrStorageRestoreAbsent
	}
	clients, err := self.openStorageMigrationStore(ctx, ref, true)
	if err != nil {
		return nil, err
	}
	source := &storageBackSource{evs: clients.Evs, close: clients.Close}
	if source.state, err = clients.Refresh(ctx); err == nil {
		source.names, err = clients.repoNames(ctx, source.state)
	}
	if err != nil {
		clients.Close()
		return nil, err
	}
	return source, nil
}

// The repo that part comes into, made where it isn't yet: see the file header.
func (self *Sidecar) makeStorageBackRepo(ctx context.Context, compare *storageBackCompare, part *storageBackPart, from *ConfigState, fromId Id, isGone bool) (*EvsRepo, error) {
	readerIds, err := compare.readers(from, fromId)
	if err != nil {
		return nil, err
	}
	if 0 < len(readerIds) {
		return nil, &storageBringReadersError{ids: readerIds}
	}
	if made := compare.made(part); made != nil {
		return made, nil
	}
	if !compare.canName {
		return nil, ErrServiceSettingsSigner
	}
	key := compare.record.madeKey(part)
	repoId, held := compare.record.Made[key]
	row := compare.own.Repo(repoId)
	if held && row != nil && !aclRepoRowStands(row) {
		// people deleted what came the last time, and the person chose it again
		held = false
	}
	if !held {
		repoId, row = NewEvsRepoId(), nil
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			record.setMade(key, repoId)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	testHookBarrier("storage_back.reserved", repoId.String())
	args := &EvsCreateRepoArgs{
		Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: part.Name, Confirmed: true, FileStatement: self.ConfirmedStatements(nil),
		Private: storageBackHasDirectory(compare.own),
	}
	if row != nil {
		args.ResumeRepoId = &repoId
	} else {
		args.proposedRepoId = &repoId
	}
	name := part.Name
	if chosen := compare.madeName(part, isGone); chosen != name {
		name, args.DisplayName = chosen, chosen
	}
	repo, err := compare.client.CreateRepo(ctx, args)
	if IsEvsRepoPlaced(err) && row == nil {
		// another creator has the id: the next try draws one
		return nil, errors.Join(err, self.updateStorageBackRecord(func(record *storageBackRecord) error {
			delete(record.Made, key)
			record.MadeOrder = slices.DeleteFunc(record.MadeOrder, func(held string) bool { return held == key })
			return nil
		}))
	}
	if err != nil {
		return nil, err
	}
	testHookBarrier("storage_back.created", repoId.String())
	if err := self.saveRepoNames(ctx, map[Id]string{repoId: name}); err != nil {
		return nil, err
	}
	if name != part.Name {
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			for _, held := range record.Parts {
				if record.madeKey(held) == key {
					held.As = name
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return repo, nil
}

// Whether the network has a directory, which would announce a new repo to everyone who reads it: the repo is then private.
func storageBackHasDirectory(own *ConfigState) bool {
	acl, err := own.Acl()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(acl.RepoIds(), func(repoId Id) bool {
		row := acl.Repo(repoId)
		return row.GetKind() == protocol.RepoKind_REPO_KIND_DIRECTORY && aclRepoRowStands(row)
	})
}

// Brings a git repo with its history, or a bundle.
func (self *storageBackBringing) git(ctx context.Context, compare *storageBackCompare, part *storageBackPart) error {
	sidecar := self.sidecar
	from, fromId, isGone := compare.own, Id{}, false
	if self.takeout != nil {
		against, _, err := compare.takeoutAgainst(part)
		if err != nil {
			return err
		}
		if isGone = against.present == nil; isGone {
			from = nil
		} else {
			fromId = against.present.RepoId()
		}
	} else {
		from, fromId = self.source.state, *part.SourceId
		row := compare.own.Repo(fromId)
		isGone = row == nil || !aclRepoRowStands(row)
	}
	if !sidecar.storageBackGit() {
		return fmt.Errorf("%w: %w", ErrStorageMergeRefused, errStorageMergeNoGit)
	}
	made, err := sidecar.makeStorageBackRepo(ctx, compare, part, from, fromId, isGone)
	if err != nil {
		return err
	}
	args := sidecar.storageBackMergeArgs(nil, made, compare.record.label())
	args.BeganMillis = part.BeganMs
	if self.takeout == nil {
		args.Source = self.source.repo(fromId)
		_, err := storageMergeGeneral(ctx, args)
		return err
	}
	if storageBackBundle == nil {
		return fmt.Errorf("%w: %w", ErrStorageMergeRefused, errStorageMergeNoGit)
	}
	return storageBackBundle(ctx, self.takeout, args, part.Folder)
}
