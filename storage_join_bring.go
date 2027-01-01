//go:build !sidecar_http && !ios_extension

// Bringing what this device keeps into its network's storage without a further question (owner decision 1593, which
// replaces 1460 and 1473): the person's one yes starts the merge that the join recorded (proposeIslandMerge), or that an
// export brought back recorded (storage_restore_merge.go), and this answers what the merge asks, by one rule each:
//
//	same name   both stay, each under its own id and history, the one that came called by its device or its export's date
//	one of a    a person's vault, mailbox, mail addresses, agents and the network's settings are one each, so what came
//	kind        goes into the one that is there, by that kind's merge
//	settings    names of devices are taken. A rule or a tag of this device's says who may do what, so none is signed into
//	            the network's rules by the way: the page lists each, and the person adds what they want there
//	readers     asked of the person, a repo at a time (storage_bring_readers.go). An export's repo stays out without asking
//	can't       another person's, one this device may not administer, one the network's rules refuse, and one its kind's
//	            merge can't put together stay in this device's own storage, whole, and the page says which and why
//	room, away  wait and are tried again, for as long as it takes
//
// The yes is one record beside storage.state (storage.bring), naming the log it was given for, so it starts no other
// merge; a restart goes on from it. Nothing is freed at the source but by the engine's own proof (storage_migrate_verify.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	storageBringFileName     = "storage.bring"
	storageBringVersion      = 1
	storageBringMaxByteCount = 1 << 20

	// how soon a merge that waits is tried again, and the longest wait
	storageBringRetry    = 5 * time.Second
	storageBringRetryMax = 10 * time.Minute
	// how often a repo whose copy read back differently is copied anew without a rest
	storageBringMismatchMax = 3
)

// The person's answer about one repo's readers, for those devices and no other.
type storageBringReaderAnswer struct {
	Allow     bool `json:"allow,omitempty"`
	ReaderIds []Id `json:"reader_ids,omitempty"`
}

// The person's word on bringing this device's own files along, as storage.bring keeps it.
type storageBringRecord struct {
	Version int `json:"version"`
	// the log of the storage they said yes to, and the one they said no to; empty for none
	Yes []byte `json:"yes,omitempty"`
	No  []byte `json:"no,omitempty"`
	// the one whose page was opened, which doesn't open by itself again
	Opened []byte `json:"opened,omitempty"`
	// the imports they started, by migration
	Imports []Id `json:"imports,omitempty"`
	// what stays here, by repo, and why (StorageStays*)
	Stays map[string]string `json:"stays,omitempty"`
	// rules and tags of this device's that were not signed into the network's, by migration
	Settings map[string][]string                  `json:"settings,omitempty"`
	Readers  map[string]*storageBringReaderAnswer `json:"readers,omitempty"`
	Tries    map[string]int                       `json:"tries,omitempty"`
	// the merge whose end the person has read, and when each ended
	Seen   []Id             `json:"seen,omitempty"`
	DoneMs map[string]int64 `json:"done_ms,omitempty"`
}

// One Sidecar's driver of its merges.
type storageBring struct {
	sidecar weak.Pointer[Sidecar]
	wake    chan struct{}

	stateLock sync.Mutex
	installed bool
	started   bool
	networkId *Id
	record    *storageBringRecord
	// why the merge waits (StorageBringWaits*), and the wait before the next try
	waits string
	retry time.Duration
}

// This Sidecar's driver, made at first use.
func (self *Sidecar) storageBring() *storageBring {
	self.storageBringing.lock.Lock()
	defer self.storageBringing.lock.Unlock()
	bring, ok := self.storageBringing.value.(*storageBring)
	if !ok {
		bring = &storageBring{sidecar: weak.Make(self), wake: make(chan struct{}, 1)}
		self.storageBringing.value = bring
	}
	return bring
}

// As the storage component opens: the page's stage among the status's fields, and a merge a restart left goes on.
func (self *Sidecar) installStorageBring() {
	bring := self.storageBring()
	bring.stateLock.Lock()
	first := !bring.installed
	bring.installed = true
	bring.stateLock.Unlock()
	record, err := self.storageBringRecord()
	if err != nil {
		self.log.Warningf("[storage]what was said about bringing files along does not read: %s", err)
	}
	if first {
		self.RegisterStorageStatusSource("bring", self.fillStorageBringStatus)
	}
	if record != nil && (0 < len(record.Yes) || 0 < len(record.Imports)) {
		self.startStorageBring()
	}
}

// The record, from memory once read; an empty one before any answer.
func (self *Sidecar) storageBringRecord() (*storageBringRecord, error) {
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	bring := self.storageBring()
	bring.stateLock.Lock()
	defer bring.stateLock.Unlock()
	if bring.record != nil && bring.networkId != nil && *bring.networkId == networkId {
		return bring.record.clone(), nil
	}
	record := &storageBringRecord{Version: storageBringVersion}
	reader, err := store.Open(storageBringFileName)
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
	case err != nil:
		return nil, fmt.Errorf("%w: storage.bring: %w", ErrSidecarStoreFailed, err)
	default:
		content, err := io.ReadAll(io.LimitReader(reader, storageBringMaxByteCount+1))
		if err = errors.Join(err, reader.Close()); err != nil {
			return nil, fmt.Errorf("%w: storage.bring: %w", ErrSidecarStoreFailed, err)
		}
		if storageBringMaxByteCount < len(content) || json.Unmarshal(content, record) != nil || record.Version != storageBringVersion {
			return nil, fmt.Errorf("%w: storage.bring does not decode", ErrSidecarStoreFailed)
		}
	}
	bring.networkId, bring.record = &networkId, record
	return record.clone(), nil
}

// Changes the record, on disk before in memory. One that doesn't read is never written over.
func (self *Sidecar) updateStorageBringRecord(change func(record *storageBringRecord)) error {
	record, err := self.storageBringRecord()
	if err != nil {
		return err
	}
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return err
	}
	bring := self.storageBring()
	bring.stateLock.Lock()
	defer bring.stateLock.Unlock()
	if bring.record != nil && bring.networkId != nil && *bring.networkId == networkId {
		record = bring.record.clone()
	}
	change(record)
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(storageBringFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	bring.networkId, bring.record = &networkId, record
	return nil
}

// A deep copy, its maps never nil.
func (self *storageBringRecord) clone() *storageBringRecord {
	copied := *self
	copied.Yes, copied.No, copied.Opened = bytes.Clone(self.Yes), bytes.Clone(self.No), bytes.Clone(self.Opened)
	copied.Imports, copied.Seen = slices.Clone(self.Imports), slices.Clone(self.Seen)
	copied.Settings = map[string][]string{}
	for key, value := range self.Settings {
		copied.Settings[key] = slices.Clone(value)
	}
	copied.Stays, copied.Tries, copied.DoneMs = map[string]string{}, map[string]int{}, map[string]int64{}
	for key, value := range self.Stays {
		copied.Stays[key] = value
	}
	for key, value := range self.Tries {
		copied.Tries[key] = value
	}
	for key, value := range self.DoneMs {
		copied.DoneMs[key] = value
	}
	copied.Readers = map[string]*storageBringReaderAnswer{}
	for key, value := range self.Readers {
		copied.Readers[key] = &storageBringReaderAnswer{Allow: value.Allow, ReaderIds: slices.Clone(value.ReaderIds)}
	}
	return &copied
}

// Whether migration brings this device's own storage into another: the join's, not a store's whole move or an import, nor a
// later device's into our servers, which its own page asks about (storage_upgrade_second.go).
func storageBringsIsland(migration *SidecarMigration, sidecarId Id) bool {
	return !migration.Whole && migration.Second == nil && (migration.Reason == SidecarMigrationDesignated || migration.Reason == SidecarMigrationUpgrade) &&
		migration.Source.HolderId != nil && *migration.Source.HolderId == sidecarId && len(migration.Destinations) == 1 &&
		len(migration.Source.GenesisSha256) != 0 && !bytes.Equal(migration.Source.GenesisSha256, migration.Destinations[0].GenesisSha256)
}

// Whether the person's word starts and answers migration.
func (self *storageBringRecord) takes(migration *SidecarMigration, sidecarId Id) bool {
	if migration.Reason == SidecarMigrationImport {
		return slices.Contains(self.Imports, migration.MigrationId)
	}
	return storageBringsIsland(migration, sidecarId) && 0 < len(self.Yes) && bytes.Equal(self.Yes, migration.Destinations[0].GenesisSha256)
}

// Wakes the driver, and starts it for the Sidecar's life once. A Sidecar with no run context, a test's, runs passes itself.
func (self *Sidecar) startStorageBring() {
	bring := self.storageBring()
	bring.signal()
	if self.ctx == nil || self.ctx.Err() != nil {
		return
	}
	bring.stateLock.Lock()
	started := bring.started
	bring.started = true
	bring.stateLock.Unlock()
	if !started {
		go bring.run(self.ctx, clockOrReal(self.clock))
	}
}

// Wakes the merge's answering at once, ending any wait before a retry.
func (self *storageBring) signal() {
	self.stateLock.Lock()
	self.retry = 0
	self.stateLock.Unlock()
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// A pass, then its wait or a wake, until the context ends or the Sidecar is gone.
func (self *storageBring) run(ctx context.Context, clock Clock) {
	for {
		sidecar := self.sidecar.Value()
		if sidecar == nil || ctx.Err() != nil {
			return
		}
		release, err := sidecar.awaitWorkItem(ctx)
		if err != nil {
			return
		}
		wait := sidecar.storageBringPass(ctx)
		release()
		// the wait holds no reference that would keep the Sidecar alive
		sidecar = nil
		stop := clock.AfterFunc(wait, func() {
			select {
			case self.wake <- struct{}{}:
			default:
			}
		})
		select {
		case <-ctx.Done():
			stop()
			return
		case <-self.wake:
			stop()
		}
	}
}

// One pass over this device's merges, and the wait before the next.
func (self *Sidecar) storageBringPass(ctx context.Context) time.Duration {
	bring, identity, engine := self.storageBring(), self.currentIdentity(), self.StorageMigrations()
	record, err := self.storageBringRecord()
	if err != nil || identity == nil || engine == nil {
		return storageBringRetryMax
	}
	migrations, err := engine.List()
	if err != nil {
		return storageBringRetryMax
	}
	waits, taken := StorageBringWaitsNone, false
	for _, migration := range migrations {
		if !record.takes(migration, identity.SidecarId) {
			continue
		}
		if self.storageMergeBecomesSecond(migration) {
			// our servers' page asks about it once more, with whom it lets read (storage_second_joined.go)
			taken = true
			go self.StorageMoves().goOn()
			break
		}
		if migration.State != SidecarMigrationDone {
			taken = true
			var driveErr error
			if migration, waits, driveErr = self.driveStorageBring(ctx, engine, migration); driveErr != nil && ctx.Err() == nil {
				self.log.Infof("[storage]bringing this device's files along waits: %s", driveErr)
			}
		}
		if migration.State == SidecarMigrationDone {
			self.endStorageBring(migration)
			self.endStorageBackMove(migration)
			waits = StorageBringWaitsNone
			continue
		}
		// one store is a move's source at a time
		break
	}
	bring.stateLock.Lock()
	changed := bring.waits != waits
	bring.waits = waits
	bring.retry = min(max(storageBringRetry, 2*bring.retry), storageBringRetryMax)
	wait := bring.retry
	if !taken {
		// the join records the merge later, and its event wakes nobody here; a look costs no request
		wait = storageBringRetry
		if len(record.Yes) == 0 && len(record.Imports) == 0 {
			wait = storageBringRetryMax
		}
	}
	bring.stateLock.Unlock()
	if changed {
		self.StorageChanged()
	}
	return wait
}

// Notes when migration ended, once.
func (self *Sidecar) endStorageBring(migration *SidecarMigration) {
	key := migration.MigrationId.String()
	record, err := self.storageBringRecord()
	if err != nil || record.DoneMs[key] != 0 {
		return
	}
	if err := self.updateStorageBringRecord(func(record *storageBringRecord) {
		if record.DoneMs[key] == 0 {
			record.DoneMs[key] = self.clock.Now().UnixMilli()
		}
	}); err != nil {
		self.log.Warningf("[storage]the end of bringing files along was not kept: %s", err)
	}
	self.StorageChanged()
}

// Takes migration as far as it goes now: started, answered and resumed. Answers what it waits for, "" where it ended.
func (self *Sidecar) driveStorageBring(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) (*SidecarMigration, string, error) {
	// each turn answers a question or runs the merge, and every question is answered once: the bound is a guard alone
	for turn := 0; turn < 4+4*len(migration.Repos); turn += 1 {
		if err := ctx.Err(); err != nil {
			return migration, StorageBringWaitsNone, err
		}
		var next *SidecarMigration
		var err error
		switch {
		case migration.State == SidecarMigrationDone:
			return migration, StorageBringWaitsNone, nil
		case migration.State == SidecarMigrationPending:
			next, err = engine.Start(ctx, migration.MigrationId, storageMigrateHolder(migration.Destinations[0]), SidecarActConfirmed)
		case migration.awaitsReview():
			if 0 <= migration.RoomByteCount && migration.RoomByteCount < migration.ByteCount {
				return migration, StorageBringWaitsRoom, nil
			}
			next, err = engine.ApproveReview(ctx, migration.MigrationId, SidecarActConfirmed)
		case migration.State == SidecarMigrationClashed && migration.openClash():
			var waits string
			next, waits, err = self.answerStorageBring(ctx, engine, migration)
			if waits != "" {
				return migration, waits, err
			}
		default:
			next, err = engine.Resume(ctx, migration.MigrationId, SidecarActConfirmed)
		}
		if errors.Is(err, ErrStorageMigrationRunning) {
			// another act of the person's runs it
			return migration, StorageBringWaitsNone, nil
		}
		if err != nil && !errors.Is(err, ErrStorageClashOpen) {
			return migration, storageBringWaitsFor(err), err
		}
		if next == nil {
			if next, err = engine.Get(migration.MigrationId); err != nil {
				return migration, StorageBringWaitsRetry, err
			}
		}
		if next.State == SidecarMigrationPaused && !next.awaitsReview() {
			// it paused by itself: keys that are on their way
			return next, StorageBringWaitsRetry, nil
		}
		migration = next
	}
	return migration, StorageBringWaitsRetry, nil
}

// What a run that stopped at err waits for.
func storageBringWaitsFor(err error) string {
	switch {
	case StoreUnanswered(err), errors.Is(err, ErrStorageStoreUnreachable):
		return StorageBringWaitsHolder
	case storageMigrateRoomRefusal(err):
		return StorageBringWaitsRoom
	}
	return StorageBringWaitsRetry
}

// Answers one open clash by the file header's rules. A wait is answered where none can be answered now.
func (self *Sidecar) answerStorageBring(ctx context.Context, engine *StorageMigrationEngine, migration *SidecarMigration) (*SidecarMigration, string, error) {
	record, err := self.storageBringRecord()
	if err != nil {
		return migration, StorageBringWaitsRetry, err
	}
	stay := func(repoId Id, reason string) error {
		return self.updateStorageBringRecord(func(record *storageBringRecord) { record.Stays[repoId.String()] = reason })
	}
	waits := ""
	for _, clash := range migration.Clashes {
		if !clash.Open() {
			continue
		}
		key := clash.RepoId.String()
		if clash.ClashId != nil && clash.Review {
			approved, left := storageBringSettings(clash.ReviewItems)
			if err := self.updateStorageBringRecord(func(record *storageBringRecord) { record.Settings[migration.MigrationId.String()] = left }); err != nil {
				return migration, StorageBringWaitsRetry, err
			}
			next, err := engine.ApproveConfigMerge(ctx, *clash.ClashId, approved, SidecarActConfirmed)
			return next, "", err
		}
		if clash.ClashId != nil {
			choice := storageBringChoice(clash.Choices)
			if choice == SidecarMigrationSkip {
				reason := StorageStaysDiffers
				if clash.Kind == protocol.RepoKind_REPO_KIND_CONFIG && clash.Error == "" {
					// no merge was offered, since this device may not sign the network's settings
					reason = StorageStaysRules
				}
				if clash.Reason == SidecarMigrationClashGit {
					reason = StorageStaysGit
				}
				if err := stay(clash.RepoId, reason); err != nil {
					return migration, StorageBringWaitsRetry, err
				}
			}
			next, err := engine.ResolveClash(ctx, *clash.ClashId, string(choice), SidecarActConfirmed)
			return next, "", err
		}
		resolution, reason := SidecarMigrationRetry, ""
		switch clash.Reason {
		case SidecarMigrationClashReaders:
			answer := record.Readers[key]
			switch {
			case answer == nil && migration.Reason == SidecarMigrationImport:
				// an export's page asks nobody: what somebody else could read there stays out of it
				resolution, reason = SidecarMigrationSkip, StorageStaysReaders
			case answer == nil, answer.Allow && slices.ContainsFunc(clash.ReaderIds, func(readerId Id) bool { return !slices.Contains(answer.ReaderIds, readerId) }):
				waits = StorageBringWaitsReaders
				continue
			case !answer.Allow:
				resolution, reason = SidecarMigrationSkip, StorageStaysReaders
			}
		case SidecarMigrationClashNoRoom:
			if !self.storageBringRetryDue() {
				if waits == "" {
					waits = StorageBringWaitsRoom
				}
				continue
			}
		case SidecarMigrationClashMismatch:
			if storageBringMismatchMax <= record.Tries[key] && !self.storageBringRetryDue() {
				if waits == "" {
					waits = StorageBringWaitsRetry
				}
				continue
			}
			if err := self.updateStorageBringRecord(func(record *storageBringRecord) { record.Tries[key] += 1 }); err != nil {
				return migration, StorageBringWaitsRetry, err
			}
		case SidecarMigrationClashNoAdmin:
			resolution, reason = SidecarMigrationSkip, StorageStaysNotAdmin
		default:
			resolution, reason = SidecarMigrationSkip, StorageStaysRules
		}
		if reason != "" {
			if repo := migration.repo(clash.RepoId); reason != StorageStaysReaders && repo != nil && repo.OwnerId != nil && !repo.Movable() {
				reason = StorageStaysOtherMember
			}
			if err := stay(clash.RepoId, reason); err != nil {
				return migration, StorageBringWaitsRetry, err
			}
		}
		next, err := engine.Resolve(ctx, migration.MigrationId, clash.RepoId, resolution, SidecarActConfirmed)
		return next, "", err
	}
	if waits == "" {
		waits = StorageBringWaitsRetry
	}
	return migration, waits, nil
}

// Whether what waits for room, or keeps reading back differently, is tried now: once for each wait of the driver's, which
// ended in this pass. The try takes the wait, so a repo that fails again waits anew.
func (self *Sidecar) storageBringRetryDue() bool {
	bring := self.storageBring()
	bring.stateLock.Lock()
	defer bring.stateLock.Unlock()
	due := bring.waits == StorageBringWaitsRoom || bring.waits == StorageBringWaitsRetry
	if due {
		bring.waits = ""
	}
	return due
}

// The answer to a detected clash: both stay where they can, else put together, else left here.
func storageBringChoice(choices []SidecarMigrationResolution) SidecarMigrationResolution {
	for _, choice := range []SidecarMigrationResolution{SidecarMigrationKeepBoth, SidecarMigrationMerge} {
		if slices.Contains(choices, choice) {
			return choice
		}
	}
	return SidecarMigrationSkip
}

// The settings that are signed into the network's, names alone, and the lines of those that aren't.
func storageBringSettings(items []*StorageConfigReviewItem) (approved []string, left []string) {
	approved, left = []string{}, []string{}
	for _, item := range items {
		if item.Kind == StorageConfigItemName {
			approved = append(approved, item.Id)
		} else {
			left = append(left, item.Label)
		}
	}
	return approved, left
}

// The part of the page a repo's kind belongs to, "" for one no person reads of.
func storageBroughtKind(kind protocol.RepoKind) string {
	switch kind {
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_UNSPECIFIED:
		return StorageBroughtRepositories
	case protocol.RepoKind_REPO_KIND_MAILBOX:
		return StorageBroughtMail
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		return StorageBroughtAddresses
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_SECRET, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_TEAM_RECORD:
		return StorageBroughtVault
	case protocol.RepoKind_REPO_KIND_AGENT, protocol.RepoKind_REPO_KIND_AGENTS:
		return StorageBroughtAgents
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_DIRECTORY:
		return StorageBroughtSettings
	}
	return ""
}
