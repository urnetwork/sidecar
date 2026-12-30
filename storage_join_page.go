//go:build !sidecar_http && !ios_extension

// The page "Bring this device's files in" over this device's own Sidecar (storage_join_page_wire.go has its states):
// what the join (storage_join.go), its merge (storage_join_bring.go) and the person's word make of it. Its stage among the
// status's fields comes from memory alone; the page's read names more, by requests to nobody.
//
//	open    the page's first read is noted for the storage it showed, so that it opens by itself once and never again
//	yes     confirms the store by the number the page showed, or says yes to a merge whose stores know each other, and
//	        is written down before anything moves
//	no      nothing is joined or moved. Asking again takes the no back, and the number is compared anew

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The join, its merge and the person's word, read together from memory.
type storageJoinView struct {
	stage  StorageJoinPageStage
	record *storageBringRecord
	// the store the page is about, nil once its merge names it
	candidate *StorageJoinCandidate
	// this device's own storage's merge, the newest, nil before the join recorded it
	merge *SidecarMigration
	// the log of the network's storage, empty while it isn't known
	genesisSha256 []byte
	holderId      *Id
	holderKind    string
}

// This device's join now. nil where it has no identity or no storage of its own to speak of.
func (self *Sidecar) storageJoinViewNow() *storageJoinView {
	identity := self.currentIdentity()
	if identity == nil {
		return nil
	}
	record, err := self.storageBringRecord()
	if err != nil {
		return nil
	}
	view := &storageJoinView{record: record}
	if engine := self.StorageMigrations(); engine != nil {
		view.merge = self.storageJoinPageMerge(record, engine.migrationSnapshot(), identity.SidecarId)
	}
	if view.merge != nil {
		view.setHolder(view.merge.Destinations[0])
		switch {
		case view.merge.State == SidecarMigrationDone:
			view.stage = StorageJoinPageDone
		case record.takes(view.merge, identity.SidecarId), view.merge.State != SidecarMigrationPending:
			view.stage = StorageJoinPageBringing
		case bytes.Equal(record.No, view.genesisSha256):
			view.stage = StorageJoinPageDeclined
		default:
			view.stage = StorageJoinPageAsk
		}
		return view
	}
	// the storage's status asks for this view (fillStorageBringStatus), which reads nothing of a change of stores
	status := self.storeJoinStatusSwitching(nil)
	if status.Joined != nil {
		// this device uses its network's storage, and nothing of its own waits
		return view
	}
	view.candidate = storageJoinPageCandidate(status)
	if view.candidate == nil {
		if status.Offline && 0 < status.NetworkEntries {
			view.stage = StorageJoinPageAway
		}
		return view
	}
	view.setHolder(view.candidate.storeRef())
	switch {
	case view.candidate.Declined:
		view.stage = StorageJoinPageDeclined
	case view.candidate.Offline || view.candidate.unanswered || !view.candidate.Verified && status.Offline:
		view.stage = StorageJoinPageAway
	case !view.candidate.Verified:
		view.stage = StorageJoinPageLooking
	case !view.candidate.Confirmed:
		view.stage = StorageJoinPageCompare
	case !view.candidate.Admitted:
		view.stage = StorageJoinPageLetIn
	default:
		view.stage = StorageJoinPageLooking
	}
	return view
}

// The merge the page is about, of migrations, oldest first: the newest that hasn't ended, or whose end the person hasn't read,
// or that left a repo here which can still come. nil for none.
func (self *Sidecar) storageJoinPageMerge(record *storageBringRecord, migrations []*SidecarMigration, sidecarId Id) *SidecarMigration {
	inUse, _ := self.storageJoinInUse()
	var merge *SidecarMigration
	// a later merge out of the same storage took over what an earlier one left
	newer := map[string]bool{}
	for _, migration := range slices.Backward(migrations) {
		source := string(migration.Source.GenesisSha256)
		if !storageBringsIsland(migration, sidecarId) || newer[source] {
			continue
		}
		newer[source] = true
		ended := migration.State == SidecarMigrationDone && slices.Contains(record.Seen, migration.MigrationId)
		// a device that uses its own storage again has nothing in the network's to add to
		stays := bytes.Equal(inUse.GenesisSha256, migration.Destinations[0].GenesisSha256) && slices.ContainsFunc(migration.Repos, storageBringStayed)
		if merge == nil && (!ended || stays) {
			merge = migration
		}
	}
	return merge
}

// Notes which store holds the network's storage now, and whether that is a device or our servers.
func (self *storageJoinView) setHolder(ref StorageStoreRef) {
	self.genesisSha256 = bytes.Clone(ref.GenesisSha256)
	self.holderKind = StorageHolderHosted
	if !storageRefHosted(ref) {
		self.holderId, self.holderKind = storageMigrateCloneId(ref.HolderId), StorageHolderDevice
	}
}

// The store a page is about: one the person said yes to before one that waits for them, before one they said no to, and
// none that was refused. A restored export's is no storage of the network's.
func storageJoinPageCandidate(status *StorageJoinStatus) *StorageJoinCandidate {
	rank := func(candidate *StorageJoinCandidate) int {
		switch {
		case candidate.Declined:
			return 3
		case candidate.Confirmed && candidate.Verified:
			return 0
		case candidate.Verified:
			return 1
		}
		return 2
	}
	var chosen *StorageJoinCandidate
	for _, candidate := range status.Candidates {
		if candidate.restored || candidate.Refused != "" && !candidate.Offline && !candidate.Declined {
			continue
		}
		if chosen == nil || rank(candidate) < rank(chosen) {
			chosen = candidate
		}
	}
	return chosen
}

// The status's fields of the page, a StorageStatusSource.
func (self *Sidecar) fillStorageBringStatus(state *SidecarStorageState) {
	view := self.storageJoinViewNow()
	if view == nil || view.stage == StorageJoinPageNone {
		return
	}
	state.JoinStage = view.stage
	state.JoinHolder, state.JoinHolderKind = self.storageJoinHolderName(view), view.holderKind
	state.JoinOpens = (view.stage == StorageJoinPageCompare || view.stage == StorageJoinPageAsk) && !bytes.Equal(view.record.Opened, view.genesisSha256)
	state.JoinStays = view.someStays()
}

// The holder's name as this device knows it: the network's settings', else the one the merge was recorded with.
func (self *Sidecar) storageJoinHolderName(view *storageJoinView) string {
	if view.holderId == nil {
		return ""
	}
	if name := self.storageHolderConfigName(*view.holderId); name != "" {
		return name
	}
	if view.merge != nil {
		return view.merge.Destinations[0].Name
	}
	return ""
}

// Whether an ended merge didn't bring the repo: the source is freed by the proof that the network's storage has all of it, so
// any other step is one that stayed.
func storageBringStayed(repo *SidecarMigrationRepo) bool {
	// what each device listens on is written anew by the devices, and nobody misses it
	return repo.Step != SidecarMigrationStepFreed && repo.Kind != protocol.RepoKind_REPO_KIND_LISTENERS
}

// Whether something of this device's stayed as its merge ended: the page and the row of Account > Storage both say
// "everything" by this alone.
func (self *storageJoinView) someStays() bool {
	return self.stage == StorageJoinPageDone && 0 < len(self.record.stayed(self.merge))
}

// The join of this device's own storage to its network's, now.
func (self *Sidecar) StorageJoinPage(ctx context.Context) (*StorageJoinPage, error) {
	view := self.storageJoinViewNow()
	if view == nil {
		return nil, ErrSidecarNoIdentity
	}
	page := &StorageJoinPage{
		Stage: view.stage, HolderId: view.holderId, HolderName: self.storageJoinHolderName(view), HolderKind: view.holderKind,
		Parts: []*StorageBroughtPart{}, Names: []*StorageBroughtName{}, Readers: []*StorageBroughtReader{}, Stays: []*StorageStayed{},
	}
	if view.stage == StorageJoinPageNone {
		return page, nil
	}
	if (view.stage == StorageJoinPageCompare || view.stage == StorageJoinPageAsk) && !bytes.Equal(view.record.Opened, view.genesisSha256) {
		if err := self.updateStorageBringRecord(func(record *storageBringRecord) { record.Opened = bytes.Clone(view.genesisSha256) }); err != nil {
			self.log.Warningf("[storage]that the page was opened was not kept: %s", err)
		} else {
			self.StorageChanged()
		}
	}
	if view.candidate != nil && !view.candidate.Declined {
		page.Number = view.candidate.SafetyNumber
	}
	if view.merge == nil {
		if identity := self.currentIdentity(); identity != nil {
			if _, own := self.storageJoinOwnStore(); own != nil {
				repos, err := storageMigrationReposFrom(own, identity.SidecarId, self.clock.Now())
				if err != nil {
					return nil, err
				}
				for _, repo := range repos {
					// a merge's record names each kind only once its log is read
					repo.Kind = own.Repo(repo.RepoId).GetKind()
				}
				// the join leaves a vault that holds nothing behind (proposeIslandMerge), so nobody is told of it, nor waits for it
				repos = slices.DeleteFunc(repos, func(repo *SidecarMigrationRepo) bool {
					return repo.Vault && self.logoutVaultEmpty(repo.RepoId) && !self.recordWroteTo([]*SidecarMigrationRepo{repo})
				})
				// each part's bytes are counted as the merge is recorded; until then the storage's own count stands for all
				page.Parts, _ = storageBroughtParts(repos)
				page.ByteCount = self.StorageStatus().StoreBytes
			}
		}
		return page, nil
	}
	page.Parts, page.ByteCount = storageBroughtParts(view.merge.Repos)
	page.Names, page.Readers = storageBroughtNames(view.merge), storageBroughtReaders(view.merge)
	page.Stays, page.SomeStays = view.record.stayed(view.merge), view.someStays()
	page.Progress = self.storageBringProgress(view.merge)
	page.DoneAtMs = view.record.DoneMs[view.merge.MigrationId.String()]
	return page, nil
}

// What repos are, by kind in the order a person reads them, and their bytes together.
func storageBroughtParts(repos []*SidecarMigrationRepo) ([]*StorageBroughtPart, int64) {
	order := []string{
		StorageBroughtRepositories, StorageBroughtMail, StorageBroughtAddresses, StorageBroughtVault, StorageBroughtAgents, StorageBroughtSettings,
	}
	parts, byteCount := map[string]*StorageBroughtPart{}, int64(0)
	for _, repo := range repos {
		kind := storageBroughtKind(repo.Kind)
		if kind == "" || repo.Step == SidecarMigrationStepSkipped {
			continue
		}
		part := parts[kind]
		if part == nil {
			part = &StorageBroughtPart{Kind: kind}
			parts[kind] = part
		}
		part.Count += 1
		part.ByteCount += repo.ByteCount
		byteCount += repo.ByteCount
	}
	listed := []*StorageBroughtPart{}
	for _, kind := range order {
		if part := parts[kind]; part != nil {
			listed = append(listed, part)
		}
	}
	return listed, byteCount
}

// The names two things have, and what the one that was renamed is called.
func storageBroughtNames(migration *SidecarMigration) []*StorageBroughtName {
	names := []*StorageBroughtName{}
	for _, clash := range migration.Clashes {
		if clash.ClashId != nil && clash.Choice == SidecarMigrationKeepBoth && clash.KeepBothName != "" {
			names = append(names, &StorageBroughtName{Kind: storageBroughtKind(clash.Kind), Name: clash.Name, As: clash.KeepBothName})
		}
	}
	slices.SortFunc(names, func(a, b *StorageBroughtName) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.As, b.As))
	})
	return names
}

// The questions about readers that wait for the person.
func storageBroughtReaders(migration *SidecarMigration) []*StorageBroughtReader {
	readers := []*StorageBroughtReader{}
	for _, clash := range migration.Clashes {
		if clash.ClashId == nil && clash.Reason == SidecarMigrationClashReaders {
			readers = append(readers, &StorageBroughtReader{
				RepoId: clash.RepoId, Kind: cmp.Or(storageBroughtKind(clash.Kind), StorageBroughtSettings), Name: clash.Name, People: slices.Clone(clash.ReaderNames), PeopleCount: int64(len(clash.ReaderNames)),
				Mark: storageBringReadersMark(clash.ReaderIds),
			})
		}
	}
	slices.SortFunc(readers, func(a, b *StorageBroughtReader) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), a.RepoId.Cmp(b.RepoId))
	})
	return readers
}

// Names a repo's readers in any order.
func storageBringReadersMark(readerIds []Id) string {
	sorted := slices.Clone(readerIds)
	slices.SortFunc(sorted, Id.Cmp)
	hash := sha256.New()
	for _, readerId := range slices.Compact(sorted) {
		hash.Write(readerId.Bytes())
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}

// What migration left in this device's own storage, and why. While it runs, what was left out so far.
func (self *storageBringRecord) stayed(migration *SidecarMigration) []*StorageStayed {
	stays := []*StorageStayed{}
	for _, repo := range migration.Repos {
		if !storageBringStayed(repo) || migration.State != SidecarMigrationDone && repo.Step != SidecarMigrationStepSkipped {
			continue
		}
		stays = append(stays, &StorageStayed{
			RepoId: storageMigrateCloneId(&repo.RepoId), Kind: cmp.Or(storageBroughtKind(repo.Kind), StorageBroughtSettings), Name: repo.Name,
			Reason: cmp.Or(self.Stays[repo.RepoId.String()], repo.Stayed, StorageStaysLeftOut),
		})
	}
	slices.SortFunc(stays, func(a, b *StorageStayed) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name)) })
	for _, line := range self.Settings[migration.MigrationId.String()] {
		stays = append(stays, &StorageStayed{Kind: StorageBroughtSettings, Name: line, Reason: StorageStaysAccess})
	}
	return stays
}

// How far migration is: a repo counts once the storage there has all of it.
func (self *Sidecar) storageBringProgress(migration *SidecarMigration) StorageBringProgress {
	progress := StorageBringProgress{}
	for _, repo := range migration.Repos {
		if repo.Step == SidecarMigrationStepSkipped {
			continue
		}
		progress.Count += 1
		progress.ByteCount += repo.ByteCount
		switch repo.Step {
		case SidecarMigrationStepVerified, SidecarMigrationStepActivated, SidecarMigrationStepMerged, SidecarMigrationStepFreeing,
			SidecarMigrationStepDelivering, SidecarMigrationStepFreed:
			progress.DoneCount += 1
			progress.DoneByteCount += repo.ByteCount
		}
	}
	if migration.State != SidecarMigrationDone {
		bring := self.storageBring()
		bring.stateLock.Lock()
		progress.Waits = bring.waits
		bring.stateLock.Unlock()
	}
	return progress
}

// One act of the person's on that page.
func (self *Sidecar) ActOnStorageJoin(ctx context.Context, act *StorageJoinAct, origin SidecarActOrigin) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	if act == nil {
		return errInvalidSettings
	}
	view := self.storageJoinViewNow()
	if view == nil {
		return ErrSidecarNoIdentity
	}
	switch act.Act {
	case StorageJoinActAnswer:
		return self.answerStorageJoin(view, act.Answer, origin)
	case StorageJoinActAskAgain:
		if view.stage != StorageJoinPageDeclined {
			return ErrStorageJoinUnknown
		}
		if err := self.updateStorageBringRecord(func(record *storageBringRecord) { record.No = nil }); err != nil {
			return err
		}
		if view.candidate != nil {
			self.storageJoin().askAgain([sha256.Size]byte(view.genesisSha256))
			self.RefreshStoreJoin()
		}
	case StorageJoinActReaders:
		if view.merge == nil || act.RepoId == nil {
			return ErrStorageJoinUnknown
		}
		index := slices.IndexFunc(view.merge.Clashes, func(clash *SidecarMigrationClash) bool {
			return clash.ClashId == nil && clash.Reason == SidecarMigrationClashReaders && clash.RepoId == *act.RepoId
		})
		// somebody may have come to those the page showed: a yes is for the people it showed alone
		if index < 0 || act.Allow && act.ReadersMark != storageBringReadersMark(view.merge.Clashes[index].ReaderIds) {
			return ErrStorageJoinUnknown
		}
		answer := &storageBringReaderAnswer{Allow: act.Allow, ReaderIds: slices.Clone(view.merge.Clashes[index].ReaderIds)}
		if err := self.updateStorageBringRecord(func(record *storageBringRecord) { record.Readers[act.RepoId.String()] = answer }); err != nil {
			return err
		}
		self.startStorageBring()
	case StorageJoinActSeen:
		if view.stage != StorageJoinPageDone {
			return nil
		}
		if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
			if !slices.Contains(record.Seen, view.merge.MigrationId) {
				record.Seen = append(record.Seen, view.merge.MigrationId)
			}
		}); err != nil {
			return err
		}
	case StorageJoinActBring:
		if err := self.bringStayed(ctx, view, act.RepoId, origin); err != nil {
			return err
		}
	default:
		return errInvalidSettings
	}
	self.StorageChanged()
	return nil
}

// Has the ended merge try repoId again, or all that stayed where it is nil. What was said about their readers is forgotten
// before the merge has them, so that no run answers by it.
func (self *Sidecar) bringStayed(ctx context.Context, view *storageJoinView, repoId *Id, origin SidecarActOrigin) error {
	engine := self.StorageMigrations()
	if engine == nil || view.stage != StorageJoinPageDone {
		return ErrStorageJoinUnknown
	}
	repoIds := []Id{}
	for _, repo := range view.merge.Repos {
		if storageBringStayed(repo) && (repoId == nil || repo.RepoId == *repoId) {
			repoIds = append(repoIds, repo.RepoId)
		}
	}
	if len(repoIds) == 0 {
		return ErrStorageJoinUnknown
	}
	key := view.merge.MigrationId.String()
	if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
		for _, repoId := range repoIds {
			delete(record.Readers, repoId.String())
			delete(record.Tries, repoId.String())
			delete(record.Stays, repoId.String())
		}
		delete(record.DoneMs, key)
		record.Seen = slices.DeleteFunc(record.Seen, func(migrationId Id) bool { return migrationId == view.merge.MigrationId })
		record.Yes, record.No = bytes.Clone(view.genesisSha256), nil
	}); err != nil {
		return err
	}
	if _, err := engine.BringSkipped(ctx, view.merge.MigrationId, repoIds, origin); err != nil {
		// the merge stands as it ended, and so does what was said of it
		return errors.Join(err, self.updateStorageBringRecord(func(record *storageBringRecord) {
			for _, repoId := range repoIds {
				if reason, ok := view.record.Stays[repoId.String()]; ok {
					record.Stays[repoId.String()] = reason
				}
			}
			if doneMs, ok := view.record.DoneMs[key]; ok {
				record.DoneMs[key] = doneMs
			}
			record.Seen, record.Yes, record.No = slices.Clone(view.record.Seen), bytes.Clone(view.record.Yes), bytes.Clone(view.record.No)
		}))
	}
	self.startStorageBring()
	return nil
}

// The person's yes or no to the store the page showed, which must be the one it shows now.
func (self *Sidecar) answerStorageJoin(view *storageJoinView, answer *StorageJoinAnswer, origin SidecarActOrigin) error {
	if answer == nil || view.stage != StorageJoinPageCompare && view.stage != StorageJoinPageAsk ||
		(answer.HolderId == nil) != (view.holderId == nil) || answer.HolderId != nil && *answer.HolderId != *view.holderId {
		return ErrStorageJoinUnknown
	}
	if !answer.Yes {
		if view.stage == StorageJoinPageCompare {
			if err := self.DeclineStoreJoin(view.candidate.HolderId, origin); err != nil {
				return err
			}
		}
		if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
			record.No = bytes.Clone(view.genesisSha256)
			if bytes.Equal(record.Yes, view.genesisSha256) {
				record.Yes = nil
			}
		}); err != nil {
			return err
		}
		self.StorageChanged()
		return nil
	}
	if view.stage == StorageJoinPageCompare {
		if err := self.ConfirmStoreJoin(view.candidate.HolderId, answer.Number, origin); err != nil {
			if errors.Is(err, ErrStorageJoinMismatch) {
				self.StorageChanged()
			}
			return err
		}
	}
	if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
		record.Yes, record.No = bytes.Clone(view.genesisSha256), nil
	}); err != nil {
		return err
	}
	self.startStorageBring()
	self.StorageChanged()
	return nil
}

// Takes the person's no to a store back: its number is compared anew.
func (self *storageJoin) askAgain(genesisSha256 [sha256.Size]byte) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.declined, genesisSha256)
		for _, candidate := range self.candidates {
			if bytes.Equal(candidate.GenesisSha256, genesisSha256[:]) {
				candidate.Declined = false
			}
		}
	}()
	self.changed()
}
