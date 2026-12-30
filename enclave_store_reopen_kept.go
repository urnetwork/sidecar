//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// This device's own copy of the stack record of the enclave that holds the network's storage (owner decision 1620), as
// storage.enclave beside storage.state. The record itself lies in the person's vault, which is in that very storage: closed,
// it could not even say which computer to start. The copy names a computer in the person's cloud and holds no key, token
// or invite, as the record doesn't.
//
//	kept     whenever a stack is read whose enclave holds the storage, before a storage moves into one
//	         (KeepEnclaveHolder), and by the storage's own pass on each of the person's devices, so that any of them can
//	         start it. It goes once the log names another holder
//	read     in the vault's place while the holder doesn't answer, and while a start that this device began is under way
//	written  so too: a start goes by it alone, and the vault gets the record once the storage is open. Where another device
//	         opened it meanwhile, the vault's stands and this one is dropped
//
// One device's copy, so of two that start the enclave at once neither sees the other. The later start is the one that the
// enclave's cloud boots, and the disk's own log lets one of them in.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"
)

const (
	enclaveHolderFileName     = "storage.enclave"
	enclaveHolderVersion      = 1
	enclaveHolderMaxByteCount = 1 << 20
	// How long the vault has to answer for the stack that holds it, before this device's copy is read.
	enclaveHolderVaultTimeout = 15 * time.Second
	// How often a pass looks through the vault for a holder that this device has no copy of.
	enclaveHolderLookInterval = 15 * time.Minute
)

// storage.enclave.
type enclaveHolderFile struct {
	Version int `json:"version"`
	// raised by each write, which a write names (CloudStackRead.kept)
	Count   uint64          `json:"count"`
	StackId Id              `json:"stack_id"`
	Stack   json.RawMessage `json:"stack"`
	// the record says more than the vault's: a start that this device began
	Ahead bool `json:"ahead,omitempty"`
}

// One Sidecar's copy, read once.
type enclaveHolderStacks struct {
	sidecar *Sidecar

	lock sync.Mutex
	// the network the copy was read for, nil before the first read
	networkId *Id
	file      *enclaveHolderFile
	record    *CloudStackRecord
	// the holder that the vault was last looked through for, and when
	soughtId Id
	soughtAt time.Time
	// the wizard that a move's restart runs on, and its stack, which a page opened meanwhile goes on with
	wizard  *CloudWizard
	stackId Id
}

// This Sidecar's copy, made at first use.
func (self *Sidecar) enclaveHolder() *enclaveHolderStacks {
	self.enclaveHolding.lock.Lock()
	defer self.enclaveHolding.lock.Unlock()
	holder, ok := self.enclaveHolding.value.(*enclaveHolderStacks)
	if !ok {
		holder = &enclaveHolderStacks{sidecar: self}
		self.enclaveHolding.value = holder
	}
	return holder
}

// The bounds that a kept record is read and written under.
func (self *enclaveHolderStacks) settings() *CloudSettings {
	if settings := self.sidecar.settings.Cloud; settings != nil {
		return settings
	}
	return DefaultCloudSettings()
}

// Reads the file where that isn't done, with the lock held.
func (self *enclaveHolderStacks) loadWithLock() (SidecarStore, error) {
	store, networkId, err := self.sidecar.storageStateStore()
	if err != nil {
		return nil, err
	}
	if self.networkId != nil && *self.networkId == networkId {
		return store, nil
	}
	reader, err := store.Open(enclaveHolderFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		self.networkId, self.file, self.record = &networkId, nil, nil
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: storage.enclave: %w", ErrSidecarStoreFailed, err)
	}
	content, err := io.ReadAll(io.LimitReader(reader, enclaveHolderMaxByteCount+1))
	if err = errors.Join(err, reader.Close()); err != nil {
		return nil, fmt.Errorf("%w: storage.enclave: %w", ErrSidecarStoreFailed, err)
	}
	file := &enclaveHolderFile{}
	if enclaveHolderMaxByteCount < len(content) || json.Unmarshal(content, file) != nil || file.Version != enclaveHolderVersion || file.Count == 0 {
		return nil, fmt.Errorf("%w: storage.enclave does not decode", ErrSidecarStoreFailed)
	}
	record, err := parseCloudStackRecord(file.Stack, file.StackId, self.settings())
	if err != nil {
		return nil, fmt.Errorf("%w: storage.enclave: %w", ErrSidecarStoreFailed, err)
	}
	self.networkId, self.file, self.record = &networkId, file, record
	return store, nil
}

// The kept record, a copy, and its file; nil for none.
func (self *enclaveHolderStacks) kept() (*CloudStackRecord, *enclaveHolderFile, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if _, err := self.loadWithLock(); err != nil || self.file == nil {
		return nil, nil, err
	}
	file := *self.file
	return cloneCloudStackRecord(self.record), &file, nil
}

// Writes record as the copy on top of the count that was read, 0 for whatever is there, and answers the new count; nil
// takes the copy away. CLOUD_CONFLICT where another write came between. Nothing is written for a record that is kept as it is.
func (self *enclaveHolderStacks) keep(record *CloudStackRecord, ahead bool, on uint64) (uint64, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.loadWithLock()
	if err != nil {
		return 0, err
	}
	count := uint64(0)
	if self.file != nil {
		count = self.file.Count
	}
	if on != 0 && on != count {
		return 0, cloudRefusal(CloudCodeConflict, "another start of the enclave was written first")
	}
	if record == nil {
		if self.file == nil {
			return 0, nil
		}
		if err := store.Remove(enclaveHolderFileName); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return 0, err
		}
		self.file, self.record = nil, nil
		return 0, nil
	}
	stack, err := marshalCloudStackRecord(record, self.settings())
	if err != nil {
		return 0, err
	}
	if self.file != nil && self.file.StackId == record.StackId && self.file.Ahead == ahead && slices.Equal(self.file.Stack, stack) {
		return count, nil
	}
	file := &enclaveHolderFile{Version: enclaveHolderVersion, Count: count + 1, StackId: record.StackId, Stack: stack, Ahead: ahead}
	content, err := json.Marshal(file)
	if err != nil {
		return 0, err
	}
	testHookBarrier("enclave.store.reopen.keep", record.StackId.String())
	writer, err := store.Create(enclaveHolderFileName)
	if err != nil {
		return 0, err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return 0, err
	}
	if err := writer.Commit(); err != nil {
		return 0, err
	}
	self.file, self.record = file, cloneCloudStackRecord(record)
	return file.Count, nil
}

// Whether state says that one of record's starts holds the network's storage.
func enclaveHolds(state *ConfigState, record *CloudStackRecord) bool {
	return record != nil && record.Kind == CloudKindIndexerEnclave && slices.ContainsFunc(record.sidecarIds(), state.keepsStore)
}

// Whether record is the kept one of a start that opened the storage, and this device hasn't read the log there: state, its
// own, still names the start before.
func (self *enclaveHolderStacks) openedUnread(state *ConfigState, record *CloudStackRecord) bool {
	return self.openedHere(record) && state.SidecarRow(*record.SidecarId) == nil
}

// Whether record is the kept one of a start of this device's that opened the storage, and that the vault may not have yet.
func (self *enclaveHolderStacks) openedHere(record *CloudStackRecord) bool {
	if record == nil || record.Kind != CloudKindIndexerEnclave || record.Prior != nil || record.SidecarId == nil {
		return false
	}
	kept, file, err := self.kept()
	return err == nil && file != nil && file.Ahead && file.StackId == record.StackId && kept.SidecarId != nil && *kept.SidecarId == *record.SidecarId
}

// The stack's record from the vault, or from this device's copy (the file's comment).
func (self *enclaveHolderStacks) read(ctx context.Context, vault *cloudVaultStackStore, stackId Id) (*CloudStackRead, error) {
	record, file, err := self.kept()
	if err != nil {
		self.sidecar.log.Warningf("[enclave]the copy of the storage's computer does not read: %s", err)
	}
	if file == nil || file.StackId != stackId {
		read, err := vault.readVault(ctx, stackId)
		if err == nil {
			self.note(read)
		}
		return read, err
	}
	place, err := vault.place()
	if err != nil {
		return nil, err
	}
	own := &CloudStackRead{StackId: stackId, Record: record, vaultId: place.vaultId, memberId: place.memberId, sidecarId: place.sidecarId, kept: file.Count}
	if _, silentFor := self.sidecar.silentNetworkStore(); silentFor != nil {
		return own, nil
	}
	vaultCtx, cancel := context.WithTimeout(ctx, enclaveHolderVaultTimeout)
	defer cancel()
	if !file.Ahead {
		read, err := vault.readVault(vaultCtx, stackId)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return own, nil
		}
		self.note(read)
		return read, nil
	}
	settled, err := self.settle(vaultCtx, vault, record, file)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		self.sidecar.log.Infof("[enclave]the vault has the storage's computer as it was before its last start: %s", err)
	}
	if settled == nil {
		return own, nil
	}
	return settled, nil
}

// Brings a start that this device began to the vault once the storage is open, and answers the vault's read then, nil while
// the start is under way. Where the vault has a later start, or the log a holder this record doesn't know, another device
// opened the storage, and the vault's record stands.
func (self *enclaveHolderStacks) settle(ctx context.Context, vault *cloudVaultStackStore, record *CloudStackRecord, file *enclaveHolderFile) (*CloudStackRead, error) {
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	holds := enclaveHolds(state, record)
	if holds && record.Prior != nil || self.openedUnread(state, record) {
		// it is under way, or it is open and this device hasn't read the log there
		return nil, nil
	}
	read, err := vault.readVault(ctx, file.StackId)
	if err != nil {
		return nil, err
	}
	later := read.Record != nil && record.incarnation() < read.Record.incarnation()
	if holds && !later && read.Claim == nil {
		if read, err = vault.Write(ctx, read, record); err != nil {
			return nil, err
		}
	}
	if !enclaveHolds(state, read.Record) {
		_, err = self.keep(nil, false, file.Count)
	} else {
		_, err = self.keep(read.Record, false, file.Count)
	}
	return read, err
}

// Keeps what the vault answered where its enclave holds the storage, and gives up the copy of a stack that no longer does.
func (self *enclaveHolderStacks) note(read *CloudStackRead) {
	_, file, err := self.kept()
	if err != nil {
		return
	}
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return
	}
	switch {
	case enclaveHolds(state, read.Record):
		_, err = self.keep(read.Record, false, 0)
	case file != nil && file.StackId == read.StackId && !file.Ahead:
		if _, named := state.StoreIndexer(); named || read.Record == nil {
			_, err = self.keep(nil, false, file.Count)
		}
	}
	if err != nil {
		self.sidecar.log.Warningf("[enclave]the storage's computer was not kept: %s", err)
	}
}

// Whether record is a start under way that reopens the storage. It goes by the copy from its first write on, since the vault
// closes with the computer that starts again.
func (self *enclaveHolderStacks) starts(record *CloudStackRecord) bool {
	return record != nil && record.Prior != nil && record.Kind == CloudKindIndexerEnclave && cloudBootstrapReopens(record.Bootstrap, DefaultEnclaveFormatSettings())
}

// A write on a read of the copy: the copy alone, for the vault to follow. A deleted stack's copy goes.
func (self *enclaveHolderStacks) write(read *CloudStackRead, record *CloudStackRecord) (*CloudStackRead, error) {
	if record != nil && record.StackId != read.StackId {
		return nil, fmt.Errorf("%w: another stack's record", ErrCloud)
	}
	count, err := self.keep(record, true, read.kept)
	if err != nil {
		return nil, err
	}
	written := *read
	written.Record, written.kept = nil, count
	if record != nil {
		written.Record = cloneCloudStackRecord(record)
	}
	return &written, nil
}

// Keeps stackId's record on this device before the network's storage moves into its enclave: from then on the vault can
// close with it.
func (self *CloudWizard) KeepEnclaveHolder(ctx context.Context, stackId Id) error {
	read, _, err := self.resources(ctx, stackId)
	if err != nil {
		return err
	}
	if read.Record.Kind != CloudKindIndexerEnclave || read.Record.SidecarId == nil || read.Record.Prior != nil {
		return cloudRefusal(CloudCodeInvalid, "only a finished enclave of the network's own takes the storage")
	}
	if self.args.Sidecar == nil {
		return cloudRefusal(CloudCodeNotOffered, "this device follows no network")
	}
	_, err = self.args.Sidecar.enclaveHolder().keep(read.Record, false, 0)
	return err
}

// Gives the storage's reopening its hooks: keeping this device's copy of the holder's record, and starting that computer again.
func init() {
	enclaveHolderPass = func(ctx context.Context, sidecar *Sidecar) { sidecar.enclaveHolder().pass(ctx) }
	KeepEnclaveHolder = func(ctx context.Context, sidecar *Sidecar, stackId Id) error {
		wizard, err := sidecar.enclaveStoreWizard()
		if err != nil {
			return err
		}
		return wizard.KeepEnclaveHolder(ctx, stackId)
	}
	ReopenEnclaveStore = func(ctx context.Context, sidecar *Sidecar, stackId Id) error {
		wizard, err := sidecar.enclaveStoreWizard()
		if err != nil {
			return err
		}
		sidecar.enclaveHolder().startOn(wizard, stackId)
		return wizard.restartForStore(ctx, stackId, func(run func(context.Context)) bool {
			go run(ctx)
			return true
		})
	}
	enclaveHolderStackOf = func(ctx context.Context, sidecar *Sidecar, tagId Id) (Id, bool, error) {
		record, err := sidecar.enclaveHolder().recordOf(ctx, tagId)
		if err != nil || record == nil {
			return Id{}, false, err
		}
		return record.StackId, true, nil
	}
}

// The wizard of this Sidecar's host, the one whose pages the person has open where there is one.
func (self *Sidecar) enclaveStoreWizard() (*CloudWizard, error) {
	enrollment := self.cloudRevokeEnrollment()
	if enrollment.identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	prepareEnrolledCloudRevokeHost(self, enrollment)
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	host, ok := self.revokePlans.cloudHost.(*cloudRevokeHost)
	if !ok || !enrollment.sameSelection(host.enrollment) {
		return nil, cloudRefusal(CloudCodeNotOffered, "this device sets up nothing in a cloud")
	}
	return host.wizard, nil
}

// Sets the wizard and the stack that the next pass works with.
func (self *enclaveHolderStacks) startOn(wizard *CloudWizard, stackId Id) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.wizard, self.stackId = wizard, stackId
}

// The wizard that restarts an enclave for the storage now, nil for none: what it verified lies in its memory alone, so
// a host that opens a page meanwhile gets this one.
func (self *enclaveHolderStacks) startsNow(sidecar *Sidecar, enrollment deviceCloudEnrollment) *CloudWizard {
	self.lock.Lock()
	wizard, stackId := self.wizard, self.stackId
	self.lock.Unlock()
	if wizard == nil || enrollment.identity == nil {
		return nil
	}
	if progress, _ := wizard.createProgress(stackId); !progress.running && wizard.enclaveRun(stackId) == nil {
		return nil
	}
	if installed, err := sidecar.enclaveStoreWizard(); err != nil || installed != wizard {
		return nil
	}
	return wizard
}

// The stack record of the enclave whose tag is tagId: the kept one, else the one that the person's vault has, nil for none.
func (self *enclaveHolderStacks) recordOf(ctx context.Context, tagId Id) (*CloudStackRecord, error) {
	names := func(record *CloudStackRecord) bool {
		return record != nil && record.Kind == CloudKindIndexerEnclave && record.EnclaveId != nil && EnclaveIdTagAtom(*record.EnclaveId) == tagId
	}
	if record, _, err := self.kept(); err == nil && names(record) {
		return record, nil
	}
	stacks, err := self.sidecar.cloudStacks()
	if err != nil {
		return nil, err
	}
	listing, ok := stacks.(cloudStackListing)
	if !ok {
		return nil, nil
	}
	ids, _, err := listing.listedStackIds(ctx, func(Id) bool { return false }, self.settings().StackListMaxCount)
	if err != nil {
		return nil, err
	}
	for _, stackId := range ids {
		read, err := stacks.Read(ctx, stackId)
		if err != nil {
			return nil, err
		}
		if names(read.Record) {
			return read.Record, nil
		}
	}
	return nil, nil
}

// Starts stackId's enclave for the one restart that a move of the storage into it waits for, by launch in the background.
// Nobody's yes is noted here: the opening waits for the person's. One that is under way, waits for them or has opened is
// left alone. One that the storage leaves starts in the ordinary way.
func (self *CloudWizard) restartForStore(ctx context.Context, stackId Id, launch func(run func(context.Context)) bool) error {
	read, _, err := self.resources(ctx, stackId)
	if err != nil {
		return err
	}
	record := read.Record
	progress, _ := self.createProgress(stackId)
	if holds, err := self.holdsStore(record); err != nil {
		return err
	} else if !holds {
		if !self.storeLeaves(ctx, record) {
			return enclaveStoreCloudError(enclaveStoreRefused(EnclaveStoreRefusedMoved, "the log names another holder"))
		}
		if progress.running || progress.pending != "" {
			return nil
		}
		_, err := self.create(ctx, &CloudCreateParams{StackId: &stackId, restart: true}, launch)
		return err
	}
	if err := self.checkOpensStore(); err != nil {
		return err
	}
	if opened, err := self.storeOpenedUnread(record); err != nil || opened || progress.running || self.storeStartGoesOn(record, progress) && progress.pending != "" {
		return err
	}
	params := &CloudCreateParams{StackId: &stackId}
	if !self.storeStartGoesOn(record, progress) {
		params.restart, params.update = !record.updating(), record.updating()
	}
	_, err = self.create(ctx, params, launch)
	return err
}

// Whether the network's storage goes with record's machine, which its log names as the holder. Not where a move into it
// waits and the old holder still has everything; whatever leaves that open says yes.
func (self *CloudWizard) storeGoesWith(ctx context.Context, record *CloudStackRecord) bool {
	if enclaveStoreMoveWaits == nil || self.args.Sidecar == nil || record.Kind != CloudKindIndexerEnclave || record.EnclaveId == nil {
		return true
	}
	waits, err := enclaveStoreMoveWaits(ctx, self.args.Sidecar, *record.EnclaveId)
	if err != nil {
		self.args.Sidecar.log.Infof("[enclave]whether the storage is still at its old holder is not known: %s", err)
	}
	return err != nil || !waits
}

// Whether a part of the storage is still on record's machine alone, though its log went to another holder. Where that isn't
// known it says yes.
func (self *CloudWizard) storeLeaves(ctx context.Context, record *CloudStackRecord) bool {
	if enclaveStoreLeaves == nil || self.args.Sidecar == nil || record.Kind != CloudKindIndexerEnclave || record.EnclaveId == nil {
		return false
	}
	leaves, err := enclaveStoreLeaves(ctx, self.args.Sidecar, *record.EnclaveId)
	if err != nil {
		self.args.Sidecar.log.Infof("[enclave]whether all of the storage left the enclave is not known: %s", err)
	}
	return err != nil || leaves
}

// Tells the storage's old holder that record's enclave can't go on with the storage, before the record goes, since nobody
// could say it later. isGone is the cloud's own answer that its machine and disk are gone. Without it there is the
// person's word alone, which counts once nothing can open that disk to anybody any more: a refusal keeps the record, and
// the word can be given again.
func (self *CloudWizard) storeGone(ctx context.Context, record *CloudStackRecord, isGone bool) error {
	if self.args.Sidecar == nil || record == nil || record.Kind != CloudKindIndexerEnclave || record.EnclaveId == nil {
		return nil
	}
	if isGone {
		if enclaveStoreGone == nil {
			return nil
		}
		return enclaveStoreGone(ctx, self.args.Sidecar, *record.EnclaveId)
	}
	if enclaveStoreLost == nil {
		return nil
	}
	if err := self.checkStoreLost(ctx, record); err != nil {
		return err
	}
	ctx, err := self.args.Sidecar.withCloudPresence(ctx, &cloudAct{word: HarnessSaveWordCloudDropped, record: record})
	if err != nil {
		return err
	}
	err = enclaveStoreLost(ctx, self.args.Sidecar, *record.EnclaveId)
	switch {
	case errors.Is(err, ErrStorageEnclaveOpens):
		return cloudStoreOpens(enclaveOpeningTime)
	case errors.Is(err, ErrSidecarActPresence):
		return err
	case err != nil:
		self.args.Sidecar.log.Infof("[enclave]a move into an enclave that is said to be gone was not ended: %s", err)
		return cloudRefusal(CloudCodeUnavailable, "the move of your storage to this computer can't be ended now: check that this device is online and the device that has your storage is on, then say again that the computer is gone")
	}
	return nil
}

// Refuses the person's word that record's machine is gone while a yes that was signed for it may open its disk.
func (self *CloudWizard) checkStoreLost(ctx context.Context, record *CloudStackRecord) error {
	if enclaveStoreOpensUntil == nil || self.args.Sidecar == nil || record == nil || record.Kind != CloudKindIndexerEnclave || record.EnclaveId == nil {
		return nil
	}
	until, err := enclaveStoreOpensUntil(ctx, self.args.Sidecar, *record.EnclaveId)
	if err != nil {
		self.args.Sidecar.log.Infof("[enclave]the move into an enclave that is said to be gone does not read: %s", err)
		return cloudRefusal(CloudCodeUnavailable, "the device that has your storage doesn't answer: turn it on, then say again that the computer is gone")
	}
	if until.IsZero() {
		return nil
	}
	if left := until.Sub(self.args.Now()); 0 < left {
		return cloudStoreOpens(left)
	}
	return nil
}

// The refusal while a computer that was unlocked may still open the storage, saying how long to wait.
func cloudStoreOpens(left time.Duration) error {
	wait := "a minute"
	if minutes := int(math.Ceil(left.Minutes())); 1 < minutes {
		wait = fmt.Sprintf("%d minutes", minutes)
	}
	return cloudRefusal(CloudCodeConflict, "this computer was unlocked for your storage and may still open it: say again that it's gone in "+wait)
}

// Finds and keeps the record of an enclave that holds the storage and that this device has no copy of, and brings a start
// of its own to the vault. It asks nothing where another device holds the storage, or while the holder is silent.
func (self *enclaveHolderStacks) pass(ctx context.Context) {
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return
	}
	indexer, named := state.StoreIndexer()
	if !named {
		return
	}
	if _, isEnclave := ConfigRowEnclaveAdmission(state.SidecarRow(indexer.SidecarId)); !isEnclave {
		if _, file, err := self.kept(); err == nil && file != nil && self.sidecar.storageStoreAnswers() {
			self.keep(nil, false, file.Count)
		}
		return
	}
	if !self.sidecar.storageStoreAnswers() {
		return
	}
	record, file, err := self.kept()
	if err != nil || file != nil && !file.Ahead && record.SidecarId != nil && *record.SidecarId == indexer.SidecarId {
		return
	}
	now := self.sidecar.clock.Now()
	self.lock.Lock()
	due := self.soughtId != indexer.SidecarId || !now.Before(self.soughtAt.Add(enclaveHolderLookInterval))
	if due {
		self.soughtId, self.soughtAt = indexer.SidecarId, now
	}
	self.lock.Unlock()
	if !due {
		return
	}
	stacks, err := self.sidecar.cloudStacks()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, enclaveHolderVaultTimeout)
	defer cancel()
	if file != nil {
		// a read settles it, or takes the vault's newer one
		if _, err := stacks.Read(ctx, file.StackId); err != nil {
			self.sidecar.log.Infof("[enclave]the storage's computer was not read: %s", err)
		}
		return
	}
	listing, ok := stacks.(cloudStackListing)
	if !ok {
		return
	}
	ids, _, err := listing.listedStackIds(ctx, func(Id) bool { return false }, self.settings().StackListMaxCount)
	if err != nil {
		self.sidecar.log.Infof("[enclave]the vault's computers were not listed: %s", err)
		return
	}
	for _, stackId := range ids {
		if ctx.Err() != nil {
			return
		}
		// the read keeps the one that holds the storage
		if read, err := stacks.Read(ctx, stackId); err == nil && enclaveHolds(state, read.Record) {
			return
		}
	}
}

// Whether the network's storage in use is another device's that answers now.
func (self *Sidecar) storageStoreAnswers() bool {
	inUse, initialized, provisional := self.storageJoinTracked()
	if !initialized || provisional || inUse.Mode != StorageModeNetwork || inUse.HolderId == nil {
		return false
	}
	_, silentFor := self.silentNetworkStore()
	return silentFor == nil
}
