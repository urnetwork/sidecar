//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The device's side of a reopening (enclave_store_reopen.go), in the wizard's own steps of a restart
// (cloud_enclave_restart.go). The enclave holds the network's storage, so the record the steps go by is this device's
// kept copy (enclave_store_reopen_kept.go), and what differs from another enclave's restart is this:
//
//	who      any device of the person's that is an Owner's, not only the one that made the enclave: that one may be gone,
//	         and nothing else opens the storage
//	invite   B says reopens_store. No kind 19 is asked for, since its card would lie in the storage that is closed: the
//	         person's own yes and the signed EnclaveStoreReopen stand in its place
//	create   nothing is revoked, since that would be an entry in the closed log
//	evidence as always. A computer that fails it is stopped and its disk kept, never deleted
//	admit    the log is read off the disk and gone on with from this device's own, the person unlocks, and the yes goes
//	         with its statements and settings in one call
//
// The person's yes: a computer asks for its unlock right before it signs, so the step waits as "unlock" until the person
// presses once more, now that everything else is done. On a phone and a page, which ask none, the yes that began the
// start is enough while that app runs, unless the network's log wants a presence key.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// CloudCreateResult.Pending: the enclave that holds the network's storage runs again and is checked, and its disk opens
// once the person unlocks.
const CloudPendingUnlock = "unlock"

const (
	// How long a person's yes that began a start counts for its opening, on a device that asks for no unlock.
	enclaveStoreYesLifetime = time.Hour
	// How long an opening waits for the enclave's disk: a cloud attaches one in minutes, and a check of a large disk after
	// an unclean stop takes longer.
	enclaveStoreDiskWaitTimeout  = 30 * time.Minute
	enclaveStoreDiskWaitInterval = 3 * time.Second
	// The most of a disk's log, and of one base's rows, that a device reads into its memory.
	enclaveStoreLogMaxByteCount = 64 << 20
	// How many of the person's other devices are asked how far they have read, how many at a time, and for how long.
	enclaveStoreReadDeviceMaxCount = 32
	enclaveStoreReadAskCount       = 4
	enclaveStoreReadTimeout        = 10 * time.Second
)

// The disk's log goes on past what this device can follow entry by entry from its own.
var errEnclaveStoreBehind = cloudRefusal(CloudCodeUnavailable, "this device hasn't read the network's log for too long to check the storage: do it on another of your devices")

// The yes that began a start: when it was given, and whether this device asks for an unlock before it signs.
type enclaveStoreYes struct {
	at   time.Time
	asks bool
}

// Notes the person's yes to a start of stackId's enclave.
func (self *CloudWizard) noteStoreYes(ctx context.Context, stackId Id) {
	ask, _ := ctx.Value(sidecarDeviceUnlockKey{}).(sidecarDeviceUnlock)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.storeYeses == nil {
		self.storeYeses = map[Id]enclaveStoreYes{}
	}
	self.storeYeses[stackId] = enclaveStoreYes{at: self.args.Now(), asks: ask != nil}
}

// Whether the yes that began stackId's start opens the storage too, with nobody asked again.
func (self *CloudWizard) storeYesStands(stackId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	yes, given := self.storeYeses[stackId]
	return given && !yes.asks && self.args.Now().Before(yes.at.Add(enclaveStoreYesLifetime))
}

// Forgets it, as an opening ends.
func (self *CloudWizard) dropStoreYes(stackId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.storeYeses, stackId)
}

// Whether one of record's starts holds the network's storage, as this device's log says.
func (self *CloudWizard) holdsStore(record *CloudStackRecord) (bool, error) {
	if record.Kind != CloudKindIndexerEnclave {
		return false, nil
	}
	for _, sidecarId := range record.sidecarIds() {
		if keeps, err := self.network.cloudKeepsStore(sidecarId); err != nil || keeps {
			return keeps, err
		}
	}
	return self.storeOpenedUnread(record)
}

// Whether record's last start opened the storage and this device's log doesn't say so by now.
func (self *CloudWizard) storeOpenedUnread(record *CloudStackRecord) (bool, error) {
	device := self.args.Sidecar
	if device == nil || !device.enclaveHolder().openedHere(record) {
		return false, nil
	}
	state, err := device.verifiedConfigState()
	if err != nil {
		return false, err
	}
	return state.SidecarRow(*record.SidecarId) == nil, nil
}

// Whether record's start under way is one that reopens the storage on its disk.
func (self *CloudWizard) reopensStore(record *CloudStackRecord) bool {
	return record.Prior != nil && record.Kind == CloudKindIndexerEnclave && self.args.Enclaves != nil &&
		cloudBootstrapReopens(record.Bootstrap, self.args.Enclaves.settings.Formats)
}

// Whether B says that its start reopens a store.
func cloudBootstrapReopens(bootstrapBytes []byte, formats *EnclaveFormatSettings) bool {
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, formats)
	return err == nil && bootstrap.GetReopensStore()
}

// Nil where this device may open the storage that an enclave of the person's holds.
func (self *CloudWizard) checkOpensStore() error {
	device := self.args.Sidecar
	if device == nil {
		return cloudRefusal(CloudCodeNotOffered, "this device follows no network")
	}
	state, err := device.verifiedConfigState()
	if err != nil {
		return err
	}
	if identity := device.currentIdentity(); identity == nil || !state.OwnersConsentedDevice(identity.SidecarId, device.clock.Now()) {
		return cloudRefusal(EnclaveStoreRefusedSigner, "only a device of the network's Owner opens the storage again")
	}
	return nil
}

// What one run of a wizard holds of an opening: the call that was signed, which goes again as it is.
type enclaveStoreOpening struct {
	body    []byte
	removes []*sidecarPendingRemove
}

// The admit step of a start that reopens the storage (the file's comment): "unlock" while the person is to unlock.
func (self *cloudCreateRun) reopenStore(ctx context.Context, record *CloudStackRecord) (string, error) {
	wizard := self.wizard
	device := wizard.args.Sidecar
	run, err := wizard.verifiedEnclaveRun(record)
	if err != nil {
		return "", err
	}
	if err := wizard.checkOpensStore(); err != nil {
		return "", err
	}
	if record.updating() {
		// the guest mounts the disk once it is on its own machine
		if err := self.takeDataDisk(ctx, record); err != nil {
			return "", err
		}
	}
	if run.opening == nil {
		stands := wizard.storeYesStands(record.StackId)
		if stands {
			err = self.signStore(ctx, record, run, false)
		} else {
			// read first, so that the person is asked for a disk that can open
			_, err = wizard.readStore(ctx, run)
		}
		if !stands && err == nil || errors.Is(err, ErrSidecarActPresence) {
			return CloudPendingUnlock, nil
		}
		if err != nil {
			return "", err
		}
	}
	call, err := wizard.enclaveCall(ctx, run.verified)
	if err != nil {
		return "", err
	}
	testHookBarrier("enclave.store.reopen.send", record.StackId.String())
	answer, err := wizard.enclaveStoreCall(call)(ctx, protocol.MessageType_ENCLAVE_STORE_OPEN, run.opening.body)
	if err != nil {
		return "", err
	}
	result := &protocol.EnclaveStoreOpenResult{}
	if proto.Unmarshal(answer, result) != nil || len(result.ProtoReflect().GetUnknown()) != 0 {
		return "", cloudRefusal(CloudCodeUnavailable, "the enclave's answer does not read")
	}
	if refusal := result.GetRefusal(); refusal != "" {
		// the next try reads the disk again and asks the person again
		device.dropPendingRemoves(run.opening.removes)
		run.opening = nil
		return "", enclaveStoreCloudError(&EnclaveStoreReopenError{Refusal: refusal})
	}
	testHookBarrier("enclave.store.reopen.answered", record.StackId.String())
	wizard.dropStoreYes(record.StackId)
	device.postRemovesAtApi(ctx, run.opening.removes)
	// this device goes over to the storage where it is now, as every other one does
	device.storageJoin().signal(false)
	return "", nil
}

// The log on the disk of run's enclave, as this device verified it.
func (self *CloudWizard) readStore(ctx context.Context, run *cloudEnclaveRun) (*ConfigState, error) {
	call, err := self.enclaveCall(ctx, run.verified)
	if err != nil {
		return nil, err
	}
	own, err := self.args.Sidecar.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	state, err := readEnclaveStoreLog(ctx, self.enclaveStoreCall(call), own, self.args.Sidecar.storageJoinLogSettings())
	return state, enclaveStoreCloudError(err)
}

// Signs run's opening at the person's yes, with the unlock and the presence key that ctx asks for. ErrSidecarActPresence
// where one of them wasn't given. attended is a yes that was given for this very step: ur.io's page, where a script can
// press too, has the key origin ask for the passkey then.
func (self *cloudCreateRun) signStore(ctx context.Context, record *CloudStackRecord, run *cloudEnclaveRun, attended bool) error {
	wizard := self.wizard
	if !wizard.storeSigning.TryLock() {
		return cloudRefusal(CloudCodeConflict, "the storage is being opened already")
	}
	defer wizard.storeSigning.Unlock()
	if run.opening != nil {
		return nil
	}
	state, err := wizard.readStore(ctx, run)
	if err != nil {
		return err
	}
	settings := &CloudEnclaveSettingsArgs{}
	if settings.EnclaveSettings, err = self.enclaveSettings(ctx, record, run.verified); err != nil {
		return err
	}
	device := wizard.args.Sidecar
	check, _ := ctx.Value(enclavePresenceKey{}).(SidecarPresenceCheck)
	presence := device.savePresence.Load()
	if attended && presence != nil && check == nil {
		saving, err := (&cloudAct{word: HarnessSaveWordCloudStarted, record: record}).saving(device.deviceNames())
		if err != nil {
			return err
		}
		check = (*presence)(ctx, &HarnessSaveStep{Save: saving.save, Facts: saving.facts})
	}
	opening, err := device.signEnclaveStoreOpen(ctx, &enclaveStoreSignArgs{
		provider: wizard.args.Enclaves, verified: run.verified, state: state, safetyNumber: record.SafetyNumber, settings: settings,
		check: check, keyed: attended && presence != nil,
	})
	if err != nil {
		return enclaveStoreCloudError(err)
	}
	run.opening = opening
	return nil
}

// The person's yes to have the storage on stackId's enclave opened, from any of their devices that is an Owner's. It
// starts the enclave again where it runs nothing, by launch in the background, and where a start waits for the person's
// unlock it asks for that and goes on. One that runs and serves is left as it is, unless its image ends soon and its cloud
// can bring it to a newer one.
func (self *CloudWizard) unlockStore(ctx context.Context, stackId Id, launch func(run func(context.Context)) bool) (*CloudCreateResult, error) {
	read, adapter, err := self.resources(ctx, stackId)
	if err != nil {
		return nil, err
	}
	record := read.Record
	holds, err := self.holdsStore(record)
	if err != nil {
		return nil, err
	}
	if !holds {
		return nil, enclaveStoreCloudError(enclaveStoreRefused(EnclaveStoreRefusedMoved, "the log names another holder"))
	}
	if err := self.checkOpensStore(); err != nil {
		return nil, err
	}
	progress, _ := self.createProgress(stackId)
	if progress.running {
		return &CloudCreateResult{Record: record, Running: true}, nil
	}
	if record.Prior == nil {
		runs, err := self.enclaveRunsNow(ctx, record, adapter)
		if err != nil {
			return nil, err
		}
		if _, moves := adapter.(CloudVmMover); runs && moves && self.storeEndsSoon(record) {
			self.noteStoreYes(ctx, stackId)
			result, err := self.create(ctx, &CloudCreateParams{StackId: &stackId, update: true}, launch)
			if err != nil {
				self.dropStoreYes(stackId)
			}
			return result, err
		}
		if runs {
			return &CloudCreateResult{Record: record}, nil
		}
	}
	if !self.storeStartGoesOn(record, progress) {
		// noted first, since the steps may be at the opening before this returns
		self.noteStoreYes(ctx, stackId)
		// a move to a newer image that was cut off is begun again as one, since the disk may be with either machine
		result, err := self.create(ctx, &CloudCreateParams{StackId: &stackId, restart: !record.updating(), update: record.updating()}, launch)
		if err != nil {
			self.dropStoreYes(stackId)
		}
		return result, err
	}
	if run := self.enclaveRun(stackId); run != nil && record.Step == CloudStepEvidence {
		if err := (&cloudCreateRun{wizard: self, adapter: adapter}).signStore(ctx, record, run, true); err != nil {
			return nil, err
		}
	} else if !self.network.cloudConfirms() {
		// a page's passkey was for the start alone, and is asked for again at the opening
		self.noteStoreYes(ctx, stackId)
	}
	return self.create(ctx, &CloudCreateParams{StackId: &stackId}, launch)
}

// Whether the person is told by now that record's enclave, which runs, has to go over to a newer image.
func (self *CloudWizard) storeEndsSoon(record *CloudStackRecord) bool {
	state, err := self.args.Sidecar.verifiedConfigState()
	return err == nil && self.storeEnd(state.SidecarRow(*record.SidecarId), record).soon(self.args.Now())
}

// Whether record's start under way can be gone on with after what progress says of its last run: one that waits, was cut
// off with its process, or met what passes or what the person's word ends (storage_holder_other.go). Its machine has
// proved itself, and our servers are asked again before anything is sent to it. Every other one is started anew, with the
// next number.
func (self *CloudWizard) storeStartGoesOn(record *CloudStackRecord, progress cloudCreateProgress) bool {
	if !self.reopensStore(record) {
		return false
	}
	if cloudStepIndex(CloudStepEvidence) <= cloudStepIndex(record.Step) {
		if _, err := self.verifiedEnclaveRun(record); err != nil && record.Step == CloudStepEvidence {
			return false
		}
	}
	switch cmp.Or(progress.code, progress.answered) {
	case "", CloudCodeUnavailable, CloudCodeSignIn, CloudCodeSignInEnded, CloudCodeAccessRemoved, CloudCodeOtherHolder, EnclaveStoreRefusedLate,
		EnclaveStoreRefusedSigner:
		return true
	}
	return false
}

// UnlockEnclaveStore's steps run for as long as ctx: an app that holds its own Sidecar. The daemon runs them itself.
func (self *CloudWizard) UnlockEnclaveStore(ctx context.Context, stackId Id) (*CloudCreateResult, error) {
	return self.labeled(self.unlockStore(ctx, stackId, func(run func(context.Context)) bool {
		go run(ctx)
		return true
	}))
}

// A reopening's refusal as the wizard's, by its own word; every other error as it is.
func enclaveStoreCloudError(err error) error {
	words := map[string]string{
		EnclaveStoreRefusedOlder:  "the disk holds an older state of the storage than your devices have read",
		EnclaveStoreRefusedOther:  "the computer or its disk isn't the one that held the storage",
		EnclaveStoreRefusedSigner: "only a device of the network's Owner opens the storage again",
		EnclaveStoreRefusedMoved:  "the storage is no longer on this computer",
		EnclaveStoreRefusedDone:   "the storage on this computer changed since: start it again",
		EnclaveStoreRefusedLate:   "the yes has ended: confirm it again",
	}
	refusal := EnclaveStoreRefusalOf(err)
	if told := StorageActRefusal(err); refusal == "" && told != nil {
		// what our servers say of the storage's place (storage_holder_tell.go)
		switch {
		case errors.Is(err, errStorageHolderUntold):
			return cloudRefusal(CloudCodeUnavailable, told.Message)
		case errors.Is(err, errStorageOtherHolder):
			return cloudRefusal(CloudCodeOtherHolder, told.Message)
		case errors.Is(err, errStorageHolderRefused):
			return cloudRefusal(EnclaveStoreRefusedMoved, told.Message)
		}
	}
	if refusal == "" {
		return err
	}
	word, known := words[refusal]
	if !known {
		return cloudRefusal(EnclaveStoreRefusedOther, "the computer refused to open the storage")
	}
	return cloudRefusal(refusal, word)
}

// call, sent again while the enclave says that its disk is not ready or doesn't answer, until enclaveStoreDiskWaitTimeout.
// A refusal of the call itself ends it, one with a refusal's word as that refusal.
func (self *CloudWizard) enclaveStoreCall(call CloudEnclaveCall) CloudEnclaveCall {
	return func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
		until := self.args.Now().Add(enclaveStoreDiskWaitTimeout)
		for {
			answer, err := call(ctx, messageType, body)
			if err == nil {
				return answer, nil
			}
			var refused *SubprotocolError
			if errors.As(err, &refused) && refused.Code == protocol.ErrorCode_ERR_FAILED_PRECONDITION && refused.Message != "" {
				return nil, &EnclaveStoreReopenError{Refusal: refused.Message, Err: err}
			}
			if cloudEnclaveSettingsRefused(err) || errors.As(err, &refused) && refused.Code == protocol.ErrorCode_ERR_PERMISSION_DENIED {
				return nil, &EnclaveStoreReopenError{Refusal: EnclaveStoreRefusedOther, Err: err}
			}
			if !self.args.Now().Before(until) {
				return nil, cloudRefusal(CloudCodeUnavailable, "the enclave's disk did not come up in time: go on to try again")
			}
			if waited := self.args.Wait(ctx, enclaveStoreDiskWaitInterval); waited != nil {
				return nil, waited
			}
		}
	}
}

// The state at the end of the log on the enclave's disk, gone on with from own, this device's: every entry up to own's
// position by the chain that own's digest ends, and each after it by the log's own rules. The enclave's word is taken for
// nothing. A log that ends before own, or goes another way, is EnclaveStoreRefusedOlder.
func readEnclaveStoreLog(ctx context.Context, call CloudEnclaveCall, own *ConfigState, settings *ConfigLogSettings) (*ConfigState, error) {
	look := func(ask *protocol.EnclaveStoreLook) (*protocol.EnclaveStoreLookResult, error) {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(ask)
		if err != nil {
			return nil, err
		}
		answer, err := call(ctx, protocol.MessageType_ENCLAVE_STORE_LOOK, body)
		if err != nil {
			return nil, err
		}
		result := &protocol.EnclaveStoreLookResult{}
		if proto.Unmarshal(answer, result) != nil {
			return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the look's answer does not read")
		}
		return result, nil
	}
	page, err := look(&protocol.EnclaveStoreLook{})
	if err != nil {
		return nil, err
	}
	genesis, networkId, ownPin := page.GetSignedGenesis(), own.NetworkId(), own.Pin()
	if point := own.RetentionPoint(); 1 < point {
		if page, err = look(&protocol.EnclaveStoreLook{After: point - 1}); err != nil {
			return nil, err
		}
	}
	entries, ownCount, byteCount := []*configSequencerEntry{}, 0, 0
	for {
		for _, body := range page.GetEntries() {
			entry, err := parseConfigSequencerEntry(networkId, body)
			if err != nil {
				return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "an entry of the log: %w", err)
			}
			if count := len(entries); 0 < count {
				last := entries[count-1].pin
				if entry.pin.GetVersion() != last.GetVersion()+1 || !bytes.Equal(entry.value.GetPrevChain(), last.GetChain()) {
					return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the log's entries are no chain")
				}
			}
			entries = append(entries, entry)
			if entry.pin.GetVersion() == ownPin.GetVersion() {
				if !bytes.Equal(entry.pin.GetChain(), ownPin.GetChain()) {
					return nil, enclaveStoreRefused(EnclaveStoreRefusedOlder, "the log goes another way than what this device read")
				}
				ownCount = len(entries)
			}
			if byteCount += len(body); enclaveStoreLogMaxByteCount < byteCount {
				return nil, errEnclaveStoreBehind
			}
		}
		if !page.GetMore() {
			break
		}
		if len(page.GetEntries()) == 0 {
			return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the log can't be read to its end")
		}
		if page, err = look(&protocol.EnclaveStoreLook{After: entries[len(entries)-1].pin.GetVersion()}); err != nil {
			return nil, err
		}
	}
	if len(entries) == 0 || entries[len(entries)-1].pin.GetVersion() < ownPin.GetVersion() {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOlder, "the log ends before what this device read")
	}
	if ownCount == 0 {
		return nil, errEnclaveStoreBehind
	}
	rows := map[[sha256.Size]byte][]byte{}
	for _, entry := range entries {
		if entry.header == nil {
			continue
		}
		digest := [sha256.Size]byte(entry.header.GetRowsSha256())
		if _, held := rows[digest]; held {
			continue
		}
		if rows[digest], err = readEnclaveStoreRows(look, digest, uint64(entry.header.GetRowsByteCount())); err != nil {
			return nil, err
		}
	}
	retained := &ConfigRetained{SignedGenesis: genesis, Rows: rows}
	for _, entry := range entries[:ownCount] {
		retained.Entries = append(retained.Entries, entry.bytes)
	}
	source := configAdoptRowsSource(rows)
	log, err := RestoreConfigLogRowsOnly(settings, retained, source, ownPin)
	if err != nil {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the log up to what this device read: %w", err)
	}
	for _, entry := range entries[ownCount:] {
		if err := applyConfigAdoption(log, entry, source); err != nil {
			return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the log past what this device read: %w", err)
		}
	}
	state := log.State()
	if state.genesisChain != own.genesisChain || !state.OnChain(ownPin) || state.Pin().GetVersion() != entries[len(entries)-1].pin.GetVersion() {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the log is another network's")
	}
	return state, nil
}

// The rows that digest names, byteCount bytes as their base says, piece by piece.
func readEnclaveStoreRows(look func(*protocol.EnclaveStoreLook) (*protocol.EnclaveStoreLookResult, error), digest [sha256.Size]byte, byteCount uint64) ([]byte, error) {
	if enclaveStoreLogMaxByteCount < byteCount {
		return nil, errEnclaveStoreBehind
	}
	rows := []byte{}
	for {
		piece, err := look(&protocol.EnclaveStoreLook{RowsSha256: digest[:], RowsFrom: uint64(len(rows))})
		if err != nil {
			return nil, err
		}
		rows = append(rows, piece.GetRows()...)
		if byteCount < uint64(len(rows)) || piece.GetMore() && len(piece.GetRows()) == 0 {
			return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "a base's rows are not the ones it names")
		}
		if !piece.GetMore() {
			break
		}
	}
	if sha256.Sum256(rows) != digest {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "a base's rows are not the ones it names")
	}
	return rows, nil
}

// What signEnclaveStoreOpen signs over.
type enclaveStoreSignArgs struct {
	provider *CloudEnclaveProvider
	verified *CloudEnclaveVerified
	// the disk's log as this device verified it to its end
	state        *ConfigState
	safetyNumber string
	check        SidecarPresenceCheck
	// asks for the person's key though the log doesn't
	keyed    bool
	settings *CloudEnclaveSettingsArgs
}

// Signs, at the person's unlock, everything that opens the disk to the verified incarnation, as one ENCLAVE_STORE_OPEN:
// the ends of other namings, the removal of the enclave's earlier starts, this one's admission and its naming with the
// services the one before had, and the EnclaveStoreReopen over them. Nothing is filed: these go into the closed log alone.
func (self *Sidecar) signEnclaveStoreOpen(ctx context.Context, args *enclaveStoreSignArgs) (*enclaveStoreOpening, error) {
	state, verified := args.state, args.verified
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if !state.OwnersConsentedDevice(identity.SidecarId, self.clock.Now()) || !state.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey) {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedSigner, "this device is no Owner's in the disk's log")
	}
	incarnation, err := newEnclaveStoreIncarnation(verified.Bootstrap, args.provider.settings.Formats, state.genesisChain[:], verified.SidecarId, verified.IdentityPublicKey, verified.EvidenceSha256)
	if err != nil {
		return nil, err
	}
	prior, holds := enclaveStorePrior(state, incarnation.enclaveId)
	if !holds {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedMoved, "the disk's log names another holder")
	}
	read, heads, err := self.enclaveStoreReads(ctx, state)
	if err != nil {
		return nil, err
	}

	// the admitter and the settings' anchor go by the disk's log, which is ahead of this device's
	admitterArgs := *args.provider.args.Admitter.args
	admitterArgs.State = func() (*ConfigState, error) { return state, nil }
	admitter := &EnclaveAdmitter{args: &admitterArgs, settings: args.provider.args.Admitter.settings}
	providerArgs := *args.provider.args
	providerArgs.Admitter = admitter
	provider := &CloudEnclaveProvider{args: &providerArgs, settings: args.provider.settings, clock: args.provider.clock}
	sealed, err := provider.SealSettings(verified, args.settings)
	if err != nil {
		return nil, err
	}

	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	act.at, act.keyed = state.Pin(), args.keyed
	if err := self.addEnclaveStoreStatements(ctx, act, admitter, args, incarnation, prior); err != nil {
		return nil, err
	}
	for _, statement := range act.statements {
		// the newer log's word on the person's key counts too
		act.keyed = act.keyed || state.PresenceRequired(&SidecarStatement{SignerId: identity.SidecarId, Type: statement.signedType, Body: statement.body})
	}
	held, err := act.Hold(self.letsInDevice(ctx, sidecarLetIn{deviceId: verified.SidecarId, number: args.safetyNumber}, nil), args.check)
	if err != nil {
		return nil, err
	}

	notAfterMs := self.statementTime().Add(enclaveStoreReopenLifetime).UnixMilli()
	if enclaveStoreAllowRestart != nil {
		// the statements open nothing without what is signed below, and the person has said yes by now
		if err := enclaveStoreAllowRestart(ctx, self, incarnation.enclaveId, &StorageEnclaveOpening{StartId: incarnation.sidecarId, NotAfterMs: notAfterMs}); err != nil {
			return nil, err
		}
	}
	open := &protocol.EnclaveStoreOpen{Statements: held.Signed(), SealedSettings: sealed}
	statementsSha256, settingsSha256 := enclaveStoreStatementsSha256(open.Statements), sha256.Sum256(sealed)
	reopen := incarnation.reopen()
	reopen.HolderSidecarId, reopen.Read, reopen.Tip, reopen.Heads = prior.Bytes(), read, state.Pin(), heads
	reopen.StatementsSha256, reopen.SettingsSha256 = statementsSha256[:], settingsSha256[:]
	reopen.NotAfterMs = notAfterMs
	marshal := proto.MarshalOptions{Deterministic: true}
	body, err := marshal.Marshal(reopen)
	if err != nil {
		return nil, err
	}
	signed, err := self.signIdentityStatement(enclaveStoreReopenPurpose, bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN, body, nil, true)
	if err != nil {
		return nil, err
	}
	if open.SignedReopen, err = marshal.Marshal(signed); err != nil {
		return nil, err
	}
	opening := &enclaveStoreOpening{}
	if opening.body, err = marshal.Marshal(open); err != nil {
		return nil, err
	}
	if enclaveStoreOpenMaxByteCount < len(opening.body) {
		return nil, fmt.Errorf("an opening of %d bytes", len(opening.body))
	}
	// the last step before the disk can open: from here on nobody else goes on with the storage
	if err := self.tellEnclaveStart(ctx, incarnation.enclaveId, incarnation.sidecarId, prior); err != nil {
		return nil, err
	}
	// the earlier starts' sign-ins at our servers end too; kept first, so a device that dies here still ends them
	if opening.removes, err = held.act.keepRemovesAtApi(held.signedStatements); err != nil {
		return nil, err
	}
	return opening, nil
}

// Adds the statements that make incarnation the holder in place of prior, in the order the log takes them, and leaves out
// what an opening that was cut off has done.
func (self *Sidecar) addEnclaveStoreStatements(ctx context.Context, act *sidecarAct, admitter *EnclaveAdmitter, args *enclaveStoreSignArgs, incarnation *enclaveStoreIncarnation, prior Id) error {
	state := args.state
	earlier := state.EnclaveIncarnations(EnclaveIdTagAtom(incarnation.enclaveId))
	ends, err := self.indexerStoreEnds(state, incarnation.sidecarId)
	if err != nil {
		return err
	}
	// a removal ends the naming of an earlier start
	ends = slices.DeleteFunc(ends, func(end *indexerStoreEnd) bool {
		subjectId, err := IdFromBytes(end.statement.GetSidecarId())
		return err == nil && slices.Contains(earlier, subjectId)
	})
	services := self.enclaveStoreServices(state, prior)
	var repoKey *EvsRepoKey
	if 0 < len(services) || slices.ContainsFunc(ends, func(end *indexerStoreEnd) bool { return 0 < len(end.services) }) {
		follower := self.ConfigFollower()
		if follower == nil {
			return errConfigIndexerNoKey
		}
		if repoKey, err = follower.CurrentConfigKey(ctx); err != nil {
			return fmt.Errorf("%w: %w", errConfigIndexerNoKey, err)
		}
	}
	name := func(statement *protocol.IndexerSet, services []protocol.IndexerService) error {
		return act.AddSealed(bridge.SignedType_SIGNED_INDEXER_SET, statement, func(header *bridge.StatementHeader, statement proto.Message) (err error) {
			if 0 < len(services) {
				statement.(*protocol.IndexerSet).SealedServices, err = SealConfigBody(repoKey, NewConfigSealContext(bridge.SignedType_SIGNED_INDEXER_SET, header), &protocol.IndexerServices{Services: services}, nil)
			}
			return err
		})
	}
	for _, end := range ends {
		if err := name(end.statement, end.services); err != nil {
			return err
		}
	}
	for _, sidecarId := range earlier {
		if sidecarId == incarnation.sidecarId {
			continue
		}
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			SidecarId: sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		}); err != nil {
			return err
		}
	}
	if !slices.Contains(earlier, incarnation.sidecarId) {
		place, err := admitter.place(args.verified.Bootstrap)
		if err != nil {
			return err
		}
		admit, err := admitter.admission(place, &EnclaveAdmitArgs{
			Bootstrap: args.verified.Bootstrap, SidecarId: args.verified.SidecarId, IdentityPublicKey: args.verified.IdentityPublicKey,
			ProfileExpiresMs: args.verified.ProfileExpiresMs, PersistentDisk: true,
		})
		if err != nil {
			return err
		}
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); err != nil {
			return err
		}
	}
	return name(&protocol.IndexerSet{SidecarId: incarnation.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}, services)
}

// The services that the start before had by its naming as the holder, without the mail, which goes to an enclave by its
// own naming alone. Ones that don't open here are left out, since the storage must not stay closed for them.
func (self *Sidecar) enclaveStoreServices(state *ConfigState, prior Id) []protocol.IndexerService {
	services := []protocol.IndexerService{}
	for _, key := range state.indexerKeys() {
		if key.sidecarId != prior || key.scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || !state.indexers[key].GetStore() {
			continue
		}
		opened, err := self.indexerServices(state, state.configIndexer(key, state.indexers[key]))
		if err != nil {
			self.log.Warningf("[enclave]the services beside the storage are left out: %s", err)
		}
		services = append(services, opened...)
	}
	return slices.DeleteFunc(services, func(service protocol.IndexerService) bool {
		return service == protocol.IndexerService_INDEXER_SERVICE_MAIL
	})
}

// The answer to a device that asks how far this one has read (enclave_store_reopen_read.go).
func init() {
	enclaveStoreOwnRead = (*Sidecar).ownEnclaveStoreRead
}

// How far this device has read the network's log and its repositories, the ones read last first.
func (self *Sidecar) ownEnclaveStoreRead() (*protocol.EnclaveStoreLookResult, error) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	result := &protocol.EnclaveStoreLookResult{Pin: state.Pin()}
	client := self.EvsClient()
	if client == nil || client.Pins() == nil {
		return result, nil
	}
	pins, err := client.Pins().Pins(nil)
	if err != nil {
		return nil, err
	}
	pins = slices.DeleteFunc(pins, func(pin *EvsPin) bool { return !enclaveStoreRepoCounts(state, pin.RepoId) })
	slices.SortFunc(pins, func(a *EvsPin, b *EvsPin) int {
		return cmp.Or(b.PinnedAt.Compare(a.PinnedAt), a.RepoId.Cmp(b.RepoId), a.RefId.Cmp(b.RefId))
	})
	for _, pin := range pins[:min(len(pins), enclaveStoreHeadMaxCount)] {
		result.Heads = append(result.Heads, &protocol.EnclaveStoreHead{RepoId: pin.RepoId.Bytes(), RefId: pin.RefId.Bytes(), Version: pin.Version, Chain: bytes.Clone(pin.Chain[:])})
	}
	return result, nil
}

// Whether state's network has repoId in its storage. A pin of any other repo, as one of an island's, says nothing of it.
func enclaveStoreRepoCounts(state *ConfigState, repoId Id) bool {
	row := state.Repo(repoId)
	return row != nil && storageCopyRepoRowStands(row)
}

// The furthest that this device and the person's others, those that answer within enclaveStoreReadTimeout, have read the
// log and each repo that state, the disk's log, counts. One that read past the disk's end, or another chain, is
// EnclaveStoreRefusedOlder.
func (self *Sidecar) enclaveStoreReads(ctx context.Context, state *ConfigState) (*bridge.AuthPin, []*protocol.EnclaveStoreHead, error) {
	own, err := self.ownEnclaveStoreRead()
	if err != nil {
		return nil, nil, err
	}
	reads := append([]*protocol.EnclaveStoreLookResult{own}, self.askEnclaveStoreReads(ctx, state)...)
	read := own.GetPin()
	for _, each := range reads {
		if !validConfigAdoptionPin(each.GetPin()) {
			continue
		}
		if !enclaveStoreReaches(state, each.GetPin()) {
			return nil, nil, enclaveStoreRefused(EnclaveStoreRefusedOlder, "a device of the person's read the log further than the disk has it")
		}
		if read.GetVersion() < each.GetPin().GetVersion() {
			read = each.GetPin()
		}
	}
	type refKey struct{ repoId, refId Id }
	furthest, order := map[refKey]*protocol.EnclaveStoreHead{}, []refKey{}
	most := 0
	for _, each := range reads {
		most = max(most, len(each.GetHeads()))
	}
	// each device's newest first, so that what is cut off at the end is what nobody read lately
	for index := range most {
		for _, each := range reads {
			if len(each.GetHeads()) <= index {
				continue
			}
			head := each.GetHeads()[index]
			repoId, repoErr := IdFromBytes(head.GetRepoId())
			refId, refErr := IdFromBytes(head.GetRefId())
			if repoErr != nil || refErr != nil || len(head.GetChain()) != sha256.Size || head.GetVersion() == 0 || !enclaveStoreRepoCounts(state, repoId) {
				continue
			}
			key := refKey{repoId: repoId, refId: refId}
			held, known := furthest[key]
			if !known {
				order = append(order, key)
			}
			if !known || held.GetVersion() < head.GetVersion() {
				furthest[key] = head
			}
		}
	}
	heads := make([]*protocol.EnclaveStoreHead, 0, min(len(order), enclaveStoreHeadMaxCount))
	for _, key := range order[:min(len(order), enclaveStoreHeadMaxCount)] {
		heads = append(heads, furthest[key])
	}
	return read, heads, nil
}

// What the Owners' other devices say that they have read, those that answer in time. One that is away, or that isn't an
// Owner's, is left out: this device's own read stands in any case.
func (self *Sidecar) askEnclaveStoreReads(ctx context.Context, state *ConfigState) []*protocol.EnclaveStoreLookResult {
	identity := self.currentIdentity()
	ids := []Id{}
	for sidecarId := range state.sidecars {
		if identity != nil && sidecarId != identity.SidecarId && state.OwnersConsentedDevice(sidecarId, self.clock.Now()) {
			ids = append(ids, sidecarId)
		}
	}
	// the newest devices first
	slices.SortFunc(ids, func(a Id, b Id) int {
		return cmp.Or(cmp.Compare(state.SidecarRow(b).GetAdmittedAt(), state.SidecarRow(a).GetAdmittedAt()), a.Cmp(b))
	})
	ids = ids[:min(len(ids), enclaveStoreReadDeviceMaxCount)]
	ctx, cancel := context.WithTimeout(ctx, enclaveStoreReadTimeout)
	defer cancel()
	results, turns, group := make([]*protocol.EnclaveStoreLookResult, len(ids)), make(chan struct{}, enclaveStoreReadAskCount), sync.WaitGroup{}
	for index, sidecarId := range ids {
		group.Add(1)
		go func() {
			defer group.Done()
			select {
			case turns <- struct{}{}:
				defer func() { <-turns }()
			case <-ctx.Done():
				return
			}
			result, err := self.askEnclaveStoreRead(ctx, sidecarId)
			if err != nil {
				self.log.Infof("[enclave]a device did not say how far it has read: %s", err)
				return
			}
			results[index] = result
		}()
	}
	group.Wait()
	return slices.DeleteFunc(results, func(result *protocol.EnclaveStoreLookResult) bool { return result == nil })
}
