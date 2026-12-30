//go:build !sidecar_http && !ios_extension

// A full copy takes the lost holder's place (§11.13.1's lost-holder paragraph; owner decision 1593): the network's storage
// goes on at the device that kept the copy, under the same log, once an Owner's person said yes to what that copy lacks.
//
//	yes      on an Owner's device. The holder has been silent for SilentTime and doesn't answer now either, no device of the
//	         network's reaches it or knows the storage elsewhere (storage_take_where.go); the copy is asked anew, and what it
//	         lacks is what the person was shown. The device signs the copy's device as the one that holds the network's store,
//	         with a presence key where the network asks for one
//	ready    the copy's device looks first, before anybody is signed out, and believes nothing: the asker is an Owner's own
//	         device by its own verified state, the holder is silent for it too and for whoever it reaches, the copy is the one
//	         that was asked about and opens, and its log, gone on with what both devices read of it since, reaches what was
//	         signed. It writes nothing, and a refusal changes nothing (decision 1654)
//	ended    our servers end the lost device's sign-in, another person's too, and write down in the same act which device goes
//	         on with the storage, once. Of two yeses for two copies one is first, though their devices reach neither each other
//	         nor a third: the other one is refused, hears which, and its copy stays a copy. So of the old holder and the new
//	         one never two serve the network's devices. An answer that got lost is asked for again, and where the holder
//	         answers meanwhile the yes ends. What the old one alone had stays on its disk (decision 1655)
//	given    the yes goes to the copy's device once more, which looks again and keeps it. From here on it can only wait
//	alone    no other copy takes the same log over, or did (storage_take_alone.go)
//	log      the copy's log goes on from what both devices read of it since the copy was taken, each entry under the log's own
//	         rules, and then takes the signature by the same rules as any holder. From here on the log names the new holder
//	switch   the copy becomes a store of its device's own, and that device's clients go over to it as at a join
//	others   each device that finds the holder silent and the same log at the device it names goes over too, where that log
//	         holds all that the device has read (storage_take_part.go). One that read more goes over to nothing by itself: a
//	         log without what it read would be an older one, and that is what a log is there to show
//	brought  every device sends what it holds past the copy (storage_take_part.go). The store's re-seed gate is on for it from
//	         before its first job runs, at every open: the copy's table of drops may lack a cancel that is still to come. For as
//	         long no nightly job judges anything by its date (StorageService.setTakeOver)
//	signed   what no device can bring is signed as lost by the device whose person said yes, a repository of which some device
//	         holds more never: that one tries on, and its person is told
//	removed  the network's log takes the lost device out once it goes on at the copy
//
// Every step is in storage.copies before it is acted on, and each runs again from there after a kill. Until the switch the
// copy stays what it was, and nothing here deletes any of the network's content.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// Where a taking over stands on the device whose copy it is (storageTake.Stage).
const (
	// checked and kept, the log not touched
	storageTakeAsked = "asked"
	// the log goes on and takes the signature
	storageTakeLog = "log"
	// the log names this device: its clients go over
	storageTakeSwitch = "switch"
	// the network's storage is in use here
	storageTakeOpen = "open"
	// it was not to be: why is in RefusalCode
	storageTakeRefused = "refused"
)

// Where it stands on the device whose person said yes (storageTakeDrive.Stage).
const (
	// the copy could go on, and our servers are to end the lost holder's sign-in for it
	storageDriveEnds = "ends"
	// the copy's device has the signature, or is still to get it
	storageDriveAsked = "asked"
	// this device uses the storage there, and the lost one is still to be removed
	storageDriveRemove = "remove"
	// removing it needs the person's key
	storageDriveWaits = "waits"
	// what no device brought is still to be signed as all there is
	storageDriveSign = "sign"
	storageDriveDone = "done"
)

const (
	// the statements one yes signs: the new holder's, and the end of each that named another
	storageTakeStatementMaxCount = 8
	// what a yes carries of the log and of the config repo's pushes: under one call's body
	storageTakeTailMaxByteCount = 128 << 10
	// how long a yes is offered to the copy's device: its signatures' own lifetime
	storageTakeAskLifetime = 7 * 24 * time.Hour
	// how long a page says that it is done
	storageTakeDoneTime = 24 * time.Hour
)

// The yes, as it goes to the copy's device, and as that one keeps it.
type storageTakeAsk struct {
	TakeOverId    Id     `json:"take_over_id"`
	HolderId      Id     `json:"holder_id"`
	GenesisSha256 []byte `json:"genesis_sha256"`
	// what the copy held as the person was shown it (storageCopyAnswer.ContentSha256)
	ContentSha256 []byte `json:"content_sha256"`
	// the Signed IndexerSets, in the order they go into the log
	Statements [][]byte `json:"statements"`
	// the log after what the copy's device had read of it, with its bases' rows, and the config repo's pushes after version
	// ConfigFrom
	Entries      [][]byte `json:"entries,omitempty"`
	Rows         [][]byte `json:"rows,omitempty"`
	ConfigFrom   uint64   `json:"config_from,omitempty"`
	ConfigPushes [][]byte `json:"config_pushes,omitempty"`
	// it is no copy's but that of the storage from before a move (storage_take_left.go)
	Left bool `json:"left,omitempty"`
	// our servers had ended the lost holder's sign-in before
	HolderEnded bool `json:"holder_ended,omitempty"`
}

// This device's copy takes the holder's place.
type storageTake struct {
	Ask     *storageTakeAsk `json:"ask"`
	AskerId Id              `json:"asker_id"`
	// the copy's directory, which is the store's from the switch on
	Directory []byte `json:"directory"`
	Stage     string `json:"stage"`
	AtMs      int64  `json:"at_ms"`
	// this device's own store goes on, which it gave away: who its log was stopped for. nil for a full copy
	Left *storageTakeLeft `json:"left,omitempty"`
	// the log's end as it names this device
	Head *storageStatePin `json:"head,omitempty"`
	// the directory is this device's own store
	Placed   bool  `json:"placed,omitempty"`
	OpenedMs int64 `json:"opened_ms,omitempty"`
	// the devices that brought their part, and the repos that some read further than they go here, 16 bytes each, until that
	// is signed
	BroughtIds   []Id   `json:"brought_ids,omitempty"`
	LowerRepoIds []byte `json:"lower_repo_ids,omitempty"`
	// the devices that hold more than they could bring yet
	Held []*storageTakeHeld `json:"held,omitempty"`
	// refused: why, for the device that asked
	RefusalCode    string `json:"refusal_code,omitempty"`
	RefusalMessage string `json:"refusal_message,omitempty"`
}

// What one device holds more of than it could bring yet: repos, 16 bytes each.
type storageTakeHeld struct {
	SidecarId Id     `json:"sidecar_id"`
	RepoIds   []byte `json:"repo_ids"`
}

// This device's person had CopyId's copy take HolderId's place.
type storageTakeDrive struct {
	CopyId Id              `json:"copy_id"`
	Ask    *storageTakeAsk `json:"ask"`
	Stage  string          `json:"stage"`
	AtMs   int64           `json:"at_ms"`
	DoneMs int64           `json:"done_ms,omitempty"`
	// ends: whose sign-ins our servers are to end, the one first by which they know the lost holder, and the signed removal of
	// each
	EndIds []Id     `json:"end_ids,omitempty"`
	Ends   [][]byte `json:"ends,omitempty"`
	// the repos still to be signed, 16 bytes each, nil until the copy's device named them
	SignRepoIds []byte `json:"sign_repo_ids,omitempty"`
	// sign: after SignTime the copy's device is asked now and then, for the devices that come back later
	NextMs int64 `json:"next_ms,omitempty"`
}

// Whether a request to take over names everything it must, with a bounded number of statements.
func (self *storageTakeAsk) valid() bool {
	return self != nil && self.TakeOverId != (Id{}) && self.HolderId != (Id{}) && len(self.GenesisSha256) == sha256.Size &&
		len(self.ContentSha256) == sha256.Size && 0 < len(self.Statements) && len(self.Statements) <= storageTakeStatementMaxCount
}

// Whether a saved takeover is well formed for the stage it is at.
func (self *storageTake) valid() bool {
	return self.Ask.valid() && self.Ask.Left == (self.Left != nil) && len(self.Directory) == sha256.Size && slices.Contains([]string{
		storageTakeAsked, storageTakeLog, storageTakeSwitch, storageTakeOpen, storageTakeRefused,
	}, self.Stage) && (self.Head != nil || self.Stage != storageTakeSwitch && self.Stage != storageTakeOpen)
}

// Whether a saved takeover that another device drives names what it must and a known stage.
func (self *storageTakeDrive) valid() bool {
	return self.Ask.valid() && slices.Contains([]string{
		storageDriveEnds, storageDriveAsked, storageDriveRemove, storageDriveWaits, storageDriveSign, storageDriveDone,
	}, self.Stage) && (self.Stage != storageDriveEnds || 0 < len(self.EndIds))
}

// Whether the person's yes is carried out, but for what a device that comes back late may have read further: that is signed
// without a word.
func (self *storageTakeDrive) through() bool {
	return self.Stage == storageDriveDone || self.Stage == storageDriveSign && self.NextMs != 0
}

// A copy to change. The ask is never changed once kept.
func (self *storageTake) clone() *storageTake {
	if self == nil {
		return nil
	}
	copied := *self
	copied.BroughtIds, copied.LowerRepoIds = slices.Clone(self.BroughtIds), bytes.Clone(self.LowerRepoIds)
	// one is never changed once kept
	copied.Held = slices.Clone(self.Held)
	return &copied
}

// A copy that shares nothing that can change with the original.
func (self *storageTakeDrive) clone() *storageTakeDrive {
	if self == nil {
		return nil
	}
	copied := *self
	copied.SignRepoIds, copied.EndIds, copied.Ends = bytes.Clone(self.SignRepoIds), slices.Clone(self.EndIds), slices.Clone(self.Ends)
	return &copied
}

// The refusals. None names a device or a repository, but for the one that says who was first (storageTakenByError).
var (
	errStorageTakenAlready = &StorageRefusalError{Code: StorageRefusalRefused, Message: "another device goes on with the network's storage, so this copy stays a copy"}
	errStorageTakeSilent   = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the device with that copy didn't answer, so nothing changed: check that it's online, and try again"}
	errStorageTakeWaits    = &StorageRefusalError{Code: StorageRefusalRefused, Message: "a device that may have the network's storage by now hasn't answered yet, so nothing changed: try again in a minute"}
	errStorageTakeSecond   = &StorageRefusalError{Code: StorageRefusalRefused, Message: "another full copy was about to take the storage over at the same moment. Nothing changed here: look at the copies again in a minute"}
	errStorageTakeOverRuns = &StorageRefusalError{Code: StorageRefusalRefused, Message: "a full copy is taking the storage over already"}
	errStorageHolderHere   = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the network's storage is on this device"}
	errStorageHolderStands = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the device that keeps the network's storage answers"}
	errStorageTakeChanged  = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the copy changed since it was shown: look at it again"}
	errStorageTakeUnknown  = &StorageRefusalError{Code: StorageRefusalRefused, Message: "what that copy lacks isn't known: open Sidecar on that device"}
	errStorageTakeShort    = &StorageRefusalError{Code: StorageRefusalRefused, Message: "that device hasn't read as much of the network's log as this one: use a copy on a device that has, or do this from another device"}
	errStorageTakeForked   = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the two devices read different logs of the network"}
	errStorageTakeDamaged  = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the copy's log doesn't read, so it can't take the storage over"}
	errStorageTakeUnsigned = &StorageRefusalError{Code: StorageRefusalRefused, Message: "the network's log doesn't take that device as the one that keeps the storage"}
)

// The person's yes on this device (StorageCopiesActTakeOver). mark is what they were shown of the copy.
func (self *Sidecar) takeOverStorage(ctx context.Context, state *ConfigState, inUse StorageStoreRef, copyId Id, mark string, check SidecarPresenceCheck) error {
	identity := self.currentIdentity()
	record, err := self.storageCopiesRecord()
	if err != nil {
		return err
	}
	// one whose copy has the storage by now is through, though what no device brought may still be to sign
	if drive := record.Drive; drive != nil && !drive.through() && (drive.Stage != storageDriveSign || drive.CopyId != *inUse.HolderId) {
		if drive.CopyId != copyId {
			return errStorageTakeOverRuns
		}
		if drive.Stage == storageDriveWaits {
			return self.removeLostHolder(ctx, check)
		}
		return nil
	}
	// a device that is over at the lost one only brought it things
	if record.Take != nil && record.Take.Stage != storageTakeRefused || record.Part != nil && record.Part.HolderId != *inUse.HolderId {
		return errStorageTakeOverRuns
	}
	if *inUse.HolderId == identity.SidecarId {
		return errStorageHolderHere
	}
	if !self.storageHolderGivenUp(ctx, record, state, *inUse.HolderId) {
		return errStorageHolderLocked
	}
	if err := self.checkStorageHolderLost(ctx, state, *inUse.HolderId, "this device"); err != nil {
		return err
	}
	if err := self.checkStorageElsewhere(ctx, state, inUse); err != nil {
		self.storageJoin().signal(false)
		return err
	}
	// our servers say again whether they have another device
	self.setStorageOtherHolder(nil)
	// what the copy is now, by its own device's word now
	answer := self.ownStorageCopyAnswer(record)
	if copyId != identity.SidecarId {
		if answer, err = self.askStorageCopy(ctx, copyId, &storageCopyAsk{Ask: storageCopyAskState}); err != nil {
			return errStorageTakeUnknown
		}
	}
	designated, _ := self.storageCopyDevices(state)
	missing, known := storageCopyMissing(state, answer)
	switch {
	case !answer.left() && !slices.Contains(designated, copyId):
		return errStorageCopyNone
	case !known || answer.leaves():
		return errStorageTakeUnknown
	case mark == "" || storageCopyMissingMark(answer, missing) != mark:
		_ = self.keepStorageCopyAnswers(map[Id]*storageCopyAnswer{copyId: answer})
		return errStorageTakeChanged
	}
	_, fromEnclave := ConfigRowEnclaveAdmission(state.SidecarRow(*inUse.HolderId))
	designation := &IndexerDesignation{
		SidecarId: copyId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, home: fromEnclave || answer.left(),
	}
	if follower := self.ConfigFollower(); follower != nil {
		designation.ConfigKey = follower.CurrentConfigKey
	}
	designation.hands = func(ctx context.Context, signed [][]byte) error {
		ask := &storageTakeAsk{
			TakeOverId: NewId(), HolderId: *inUse.HolderId, GenesisSha256: bytes.Clone(inUse.GenesisSha256),
			ContentSha256: bytes.Clone(answer.ContentSha256), Statements: signed, Left: answer.left(),
		}
		if copyId != identity.SidecarId {
			if err := self.fillStorageTakeTail(ask, identity.SidecarId, answer); err != nil {
				return err
			}
		}
		return self.beginStorageTake(ctx, state, copyId, ask, check)
	}
	return self.DesignateIndexerSidecar(ctx, designation, SidecarActConfirmed, check)
}

// With the signed yes, ask: copyId's device looks whether its copy could go on, our servers end the lost holder's sign-in for
// it, and the yes goes to it, in that order.
func (self *Sidecar) beginStorageTake(ctx context.Context, state *ConfigState, copyId Id, ask *storageTakeAsk, check SidecarPresenceCheck) error {
	answer, err := self.askStorageCopy(ctx, copyId, &storageCopyAsk{Ask: storageCopyAskTakeOver, TakeOver: ask})
	switch {
	case err != nil:
		self.log.Infof("[storage]the full copy's device did not say that it could take the storage over: %s", err)
		return cmp.Or(ctx.Err(), error(errStorageTakeSilent))
	case answer.refusal() != nil:
		return answer.refusal()
	case !answer.TakeOverReady || answer.TakeOverId == nil || *answer.TakeOverId != ask.TakeOverId:
		return errStorageTakeSilent
	}
	// before any log names the new holder: a lost one that comes back reaches no device then, whose write it would take
	endIds, ends, err := self.signStorageHolderEnd(ctx, state, ask.HolderId, check)
	if err != nil {
		return err
	}
	if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Drive = &storageTakeDrive{CopyId: copyId, Ask: ask, Stage: storageDriveEnds, AtMs: self.clock.Now().UnixMilli(), EndIds: endIds, Ends: ends}
		return nil
	}); err != nil {
		return err
	}
	if err := self.endStorageHolder(ctx); errors.Is(err, errStorageHolderEndWaits) {
		// it may have reached them, so the yes stands, and the keeper goes on with it
		self.storageCopies().signal()
		return nil
	} else if err != nil {
		return err
	}
	return self.askStorageTake(ctx, self.storageCopies().settings.TakeAnswerTime)
}

// Refuses while the holder of the store in use answers, or has not been silent long enough to be given up. One that was
// removed from the network needs no wait, and may not answer either. who is this device in the refusal's words.
//
// The holder is dialed in each case: this device can have asked it nothing since it went, or been off itself, and would take it for
// one that answers. The wait counts from the first dial that failed here, whatever the person's device knows, and is said as that.
func (self *Sidecar) checkStorageHolderLost(ctx context.Context, state *ConfigState, holderId Id, who string) error {
	settings := self.storageCopies().settings
	if inUse, _ := self.silentNetworkStore(); inUse.HolderId == nil || self.storageHolderAnswers(ctx, settings.HolderAskTime) {
		return errStorageHolderStands
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if row := state.SidecarRow(holderId); row == nil || row.GetRevokedAt() != 0 {
		return nil
	}
	missedFor := time.Duration(0)
	if _, silentFor := self.silentNetworkStore(); silentFor != nil {
		missedFor = *silentFor
	}
	if missedFor < settings.SilentTime {
		return storageHolderMissedBrieflyRefusal(who, settings.SilentTime-missedFor)
	}
	return nil
}

// The refusal while the holder doesn't answer, and who has missed it for too short a time to give it up: left is the rest of the wait.
func storageHolderMissedBrieflyRefusal(who string, left time.Duration) *StorageRefusalError {
	return &StorageRefusalError{Code: StorageRefusalRefused, Message: fmt.Sprintf(
		"the device that keeps the network's storage doesn't answer, but %s hasn't missed it for long enough yet, so nothing changed: try again in %s",
		who, DeviceClockDurationWords(((left + time.Minute - 1) / time.Minute * time.Minute).Milliseconds()),
	)}
}

// Puts into ask what this device read of the log past what the copy's device says it read, and the config repo's pushes that
// one lacks for it.
func (self *Sidecar) fillStorageTakeTail(ask *storageTakeAsk, sidecarId Id, answer *storageCopyAnswer) error {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return ErrSidecarActNoAuthority
	}
	client := follower.Client()
	state := client.State()
	if state.Pin().GetVersion() <= answer.LogVersion {
		return nil
	}
	upload, err := client.ReseedUpload(sidecarId, nil)
	if err != nil {
		return err
	}
	entries, configVersion, err := storageTakeEntries(state.NetworkId(), answer.LogVersion, upload.Entries)
	if err != nil || uint64(len(entries)) != state.Pin().GetVersion()-answer.LogVersion {
		// a phone keeps the log's digests and not its entries
		return errStorageTakeShort
	}
	ask.Entries = entries
	if configVersion != 0 {
		ask.Rows = storageTakeRows(state.NetworkId(), entries, upload.Rows)
	}
	if answer.ConfigVersion < configVersion {
		pushes, err := self.storageConfigPushes(state)
		if err != nil {
			return err
		}
		if uint64(len(pushes)) < configVersion {
			return errStorageTakeShort
		}
		ask.ConfigFrom, ask.ConfigPushes = answer.ConfigVersion, pushes[answer.ConfigVersion:configVersion]
	}
	byteCount := 0
	for _, list := range [][][]byte{ask.Entries, ask.Rows, ask.ConfigPushes} {
		for _, each := range list {
			byteCount += len(each)
		}
	}
	if storageTakeTailMaxByteCount < byteCount {
		return errStorageTakeShort
	}
	return nil
}

// The Signed pushes of the config repo that this device's mirror holds, from version 1.
func (self *Sidecar) storageConfigPushes(state *ConfigState) ([][]byte, error) {
	evs := self.EvsClient()
	if evs == nil {
		return nil, nil
	}
	repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, err
	}
	return evsMirrorPushes(evs, repoId)
}

// The entries right after position after that lists hold between them, in order and with no gap, and the config version of the
// newest base among them, 0 for none. Two lists that differ at one position are two logs.
func storageTakeEntries(networkId Id, after uint64, lists ...[][]byte) ([][]byte, uint64, error) {
	entries, configVersion := [][]byte{}, uint64(0)
	for _, list := range lists {
		for _, body := range list {
			entry, err := parseConfigSequencerEntry(networkId, body)
			if err != nil {
				return nil, 0, err
			}
			position := entry.pin.GetVersion()
			if position <= after {
				continue
			}
			index := position - after - 1
			switch count := uint64(len(entries)); {
			case index < count:
				if !bytes.Equal(entries[index], body) {
					return nil, 0, errStorageTakeForked
				}
				continue
			case count < index:
				return entries, configVersion, nil
			}
			entries = append(entries, body)
			if entry.header != nil {
				configVersion = entry.header.GetConfigVersion()
			}
		}
	}
	return entries, configVersion, nil
}

// The rows of rows that a base among entries names.
func storageTakeRows(networkId Id, entries [][]byte, rows [][]byte) [][]byte {
	named := map[[sha256.Size]byte]bool{}
	for _, body := range entries {
		if entry, err := parseConfigSequencerEntry(networkId, body); err == nil && entry.header != nil && len(entry.header.GetRowsSha256()) == sha256.Size {
			named[[sha256.Size]byte(entry.header.GetRowsSha256())] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(rows), func(each []byte) bool { return !named[sha256.Sum256(each)] })
}

// Hands the kept yes to the copy's device, and waits a while for its word: its refusal is the answer, and it ends the taking
// over. A device that says nothing is asked again by the keeper.
func (self *Sidecar) askStorageTake(ctx context.Context, waits time.Duration) error {
	settings, until := self.storageCopies().settings, self.clock.Now().Add(waits)
	for {
		record, err := self.storageCopiesRecord()
		if err != nil || record.Drive == nil || record.Drive.Stage != storageDriveAsked {
			return err
		}
		drive := record.Drive
		answer, err := self.askStorageCopy(ctx, drive.CopyId, &storageCopyAsk{Ask: storageCopyAskTakeOver, TakeOver: drive.Ask})
		switch {
		case err != nil:
			// away for now, or its answer was lost
			self.log.Infof("[storage]the full copy did not answer the taking over yet: %s", err)
		case answer.refusal() != nil:
			refusal := answer.refusal()
			return errors.Join(refusal, self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
				if record.Drive != nil && record.Drive.Ask.TakeOverId == drive.Ask.TakeOverId {
					record.Drive = nil
				}
				return nil
			}))
		case answer.TakeOverId != nil && *answer.TakeOverId == drive.Ask.TakeOverId && answer.TakeOverSwitched:
			self.storageJoin().signal(false)
			return nil
		}
		if !self.clock.Now().Before(until) {
			return nil
		}
		select {
		case <-ctx.Done():
			// the yes stands, and the keeper goes on with it
			return nil
		case <-self.clock.After(settings.TakeInterval):
		}
	}
}

// Another device's person, or this one's, says that this device's copy takes the holder's place. Checks it all against what this
// device knows by itself. Before the holder's sign-in ended that is all, and nil says that the copy could; after it, the yes is
// kept, and the keeper does the rest. The same yes once more is the same taking over.
func (self *Sidecar) takeStorageOver(ctx context.Context, askerId Id, ask *storageTakeAsk) error {
	copies, identity := self.storageCopies(), self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if !ask.valid() {
		return ErrStorageChoice
	}
	copies.takeLock.Lock()
	defer copies.takeLock.Unlock()
	record, err := self.storageCopiesRecord()
	if err != nil {
		return err
	}
	if take := record.Take; take != nil {
		if take.Ask.TakeOverId == ask.TakeOverId && take.AskerId == askerId {
			if take.Stage == storageTakeRefused {
				return &StorageRefusalError{Code: take.RefusalCode, Message: take.RefusalMessage}
			}
			return nil
		}
		if take.Stage != storageTakeRefused {
			return errStorageTakeOverRuns
		}
	}
	inUse, network := self.storageCopiesOf()
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	if !network || !storageJoinStateOf(state, inUse) || *inUse.HolderId != ask.HolderId || !bytes.Equal(inUse.GenesisSha256, ask.GenesisSha256) {
		return errStorageTakeChanged
	}
	if *inUse.HolderId == identity.SidecarId {
		return errStorageHolderHere
	}
	now := self.clock.Now()
	if !state.OwnersConsentedDevice(askerId, now) || !state.OwnersConsentedDevice(identity.SidecarId, now) {
		return errStorageCopiesOwner
	}
	designated, _ := self.storageCopyDevices(state)
	if !ask.Left && (record.Own == nil || record.Own.Leaving || !bytes.Equal(record.Own.GenesisSha256, ask.GenesisSha256) || !slices.Contains(designated, identity.SidecarId)) {
		return errStorageCopyNone
	}
	for _, statement := range ask.Statements {
		if !storageTakeStatementOf(statement, askerId) {
			return errStorageTakeUnsigned
		}
	}
	if !ask.HolderEnded {
		// were it to come back it would serve its store beside this one
		return self.checkStorageTakeReady(ctx, state, inUse, record, ask)
	}
	if self.storageHolderAnswers(ctx, copies.settings.HolderAskTime) {
		return errStorageHolderEnds
	}
	// no pass changes the copy from here on: what the person was shown is what takes over
	left, stop, err := self.checkStorageTakeContent(ctx, ask)
	if err != nil {
		return err
	}
	take := &storageTake{Ask: ask, AskerId: askerId, Stage: storageTakeAsked, AtMs: now.UnixMilli(), Left: left}
	if left != nil {
		// its directory is that of the store which is open here
		take.Directory = bytes.Clone(ask.GenesisSha256)
	}
	if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if take.Left == nil {
			if record.Own == nil {
				return errStorageCopyNone
			}
			take.Directory = bytes.Clone(record.Own.Directory)
		}
		record.Take = take
		return nil
	}); err != nil {
		return err
	}
	if stop != nil {
		stop()
	}
	copies.signal()
	self.StorageChanged()
	return nil
}

// Whether signedBytes is a Signed IndexerSet of signerId's, as far as its form says. The log judges the rest.
func storageTakeStatementOf(signedBytes []byte, signerId Id) bool {
	signed := &bridge.Signed{}
	return proto.Unmarshal(signedBytes, signed) == nil && bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_INDEXER_SET &&
		bytes.Equal(signed.GetSignerId(), signerId[:])
}

// One step of each taking over that runs here. busy: this device's own copy waits meanwhile.
func (self *Sidecar) storageTakeOverPass(ctx context.Context) (wait time.Duration, busy bool) {
	copies := self.storageCopies()
	settings := copies.settings
	wait = settings.LookInterval
	if self.currentIdentity() == nil {
		// the keychain isn't read yet at a start, or stays locked: who this device is decides each step, so all of it waits
		return wait, true
	}
	record, err := self.storageCopiesRecord()
	if err != nil {
		return wait, true
	}
	step := func(name string, step func() (time.Duration, error)) {
		next, err := step()
		if err != nil && ctx.Err() == nil {
			self.log.Infof("[storage]%s waits: %s", name, err)
			next = settings.RetryInterval
		}
		wait = min(wait, next)
	}
	if take := record.Take; take != nil && storagePagesLocal != nil {
		busy = take.Stage != storageTakeOpen && take.Stage != storageTakeRefused
		step("the full copy's taking over", func() (time.Duration, error) { return storagePagesLocal.stepTake(self, ctx, take) })
	}
	if drive := record.Drive; drive != nil {
		step("the taking over asked here", func() (time.Duration, error) { return self.stepStorageDrive(ctx, drive) })
	}
	if part := record.Part; part != nil {
		// this device's own copy waits for the first try, not for what couldn't be brought
		busy = part.TryCount == 0
		step("bringing what the storage lacks", func() (time.Duration, error) { return self.stepStoragePart(ctx, part) })
	}
	self.StorageChanged()
	return wait, busy
}

// The next step on the copy's own device.
func (self *Sidecar) stepStorageTake(ctx context.Context, take *storageTake) (time.Duration, error) {
	copies, identity := self.storageCopies(), self.currentIdentity()
	settings := copies.settings
	if identity == nil {
		// signed out since the pass began
		return settings.LookInterval, nil
	}
	if !copies.directoryLock.TryLock() {
		return settings.TakeInterval, nil
	}
	defer copies.directoryLock.Unlock()
	switch take.Stage {
	case storageTakeRefused:
		if storageTakeDoneTime <= self.clock.Now().Sub(time.UnixMilli(take.AtMs)) {
			return 0, self.changeStorageTake(take, func(record *storageCopiesRecord) { record.Take = nil })
		}
		return settings.LookInterval, nil
	case storageTakeAsked, storageTakeLog:
		err := error(nil)
		if take.Stage == storageTakeAsked {
			err = self.checkStorageTakeAlone(ctx, take, false)
		}
		if err == nil && take.Left != nil {
			err = self.extendStorageLeft(ctx, take)
		} else if err == nil {
			err = self.extendStorageCopy(ctx, take)
		}
		var refusal *StorageRefusalError
		if errors.As(err, &refusal) {
			self.log.Infof("[storage]the full copy did not take the storage over: %s", err)
			return 0, self.changeStorageTake(take, func(record *storageCopiesRecord) {
				record.Take.Stage, record.Take.RefusalCode, record.Take.RefusalMessage = storageTakeRefused, refusal.Code, refusal.Message
			})
		}
		return 0, err
	case storageTakeSwitch:
		if !take.Placed && take.Left != nil {
			return 0, self.placeStorageLeft(ctx, take)
		}
		if !take.Placed {
			return 0, self.placeStorageCopy(ctx, take)
		}
		if self.storageTakenOver(take) == nil {
			// the join pass does it
			self.storageJoin().signal(false)
			return settings.TakeInterval, nil
		}
		if take.Left != nil {
			// what it gave away is in use here again
			if err := self.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreLeft = false }); err != nil {
				return 0, err
			}
		}
		self.log.Infof("[storage]the network's storage goes on at this device")
		thisId, nowMs := identity.SidecarId, self.clock.Now().UnixMilli()
		return 0, self.changeStorageTake(take, func(record *storageCopiesRecord) {
			record.Take.Stage, record.Take.OpenedMs = storageTakeOpen, nowMs
			// this device read more than its copy had, as the others did
			record.Part = &storageTakePart{GenesisSha256: bytes.Clone(take.Ask.GenesisSha256), HolderId: thisId, AtMs: nowMs}
		})
	}
	return settings.LookInterval, self.keepStorageTakeOpen(ctx, identity.SidecarId, take)
}

// Changes the record while take is still the taking over it holds.
func (self *Sidecar) changeStorageTake(take *storageTake, change func(record *storageCopiesRecord)) error {
	return self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Take != nil && record.Take.Ask.TakeOverId == take.Ask.TakeOverId {
			change(record)
		}
		return nil
	})
}

// The copy's log goes on to its end as the two devices read it, and takes the signatures.
func (self *Sidecar) extendStorageCopy(ctx context.Context, take *storageTake) (extendErr error) {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	copied, err := self.openOwnStorageCopy(ctx, &storageCopyOwn{Directory: take.Directory})
	if err != nil {
		return err
	}
	defer func() { extendErr = errors.Join(extendErr, copied.Close()) }()
	if take.Stage == storageTakeAsked {
		if _, err := copied.release(ctx); err != nil {
			return storageCopyReleaseRefusal(ctx, err)
		}
		if err := self.changeStorageTake(take, func(record *storageCopiesRecord) { record.Take.Stage = storageTakeLog }); err != nil {
			return err
		}
	}
	cluster, err := copied.backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	sequencer, networkId := self.storageCopySequencer(cluster, copied.backend), identity.NetworkId
	refuse := func(refusal *StorageRefusalError) error {
		// the copy is what it was, for its next pass as for the next yes
		state, err := copied.state(ctx)
		if err == nil && state != nil {
			err = copied.cutLog(ctx, state)
		}
		return errors.Join(err, refusal)
	}
	if err := self.checkStorageTakeAlone(ctx, take, true); err != nil {
		var refusal *StorageRefusalError
		if errors.As(err, &refusal) {
			return refuse(refusal)
		}
		return err
	}
	run, err := self.checkedStorageTakeRun(ctx, sequencer, networkId, take)
	if err == nil && run != nil {
		err = sequencer.WriteRun(ctx, networkId, run)
	}
	if err != nil {
		if storageTakeLogRefused(err) {
			return refuse(errStorageTakeForked)
		}
		var refusal *StorageRefusalError
		if errors.As(err, &refusal) {
			return refuse(refusal)
		}
		return err
	}
	for _, statement := range take.Ask.Statements {
		if _, err := sequencer.AppendStatement(ctx, networkId, statement); err != nil {
			var refused *ConfigSequencerError
			if errors.As(err, &refused) && refused.Status < 500 {
				self.log.Infof("[storage]the copy's log did not take the signature: %s", err)
				return refuse(errStorageTakeUnsigned)
			}
			return err
		}
	}
	state, err := sequencer.State(ctx, networkId)
	if err != nil {
		return err
	}
	if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != identity.SidecarId || !storageJoinAdmits(state, identity, self.clock.Now()) {
		return refuse(errStorageTakeUnsigned)
	}
	return self.changeStorageTake(take, func(record *storageCopiesRecord) {
		record.Take.Stage, record.Take.Head = storageTakeSwitch, newStorageStatePin(state.Pin())
	})
}

// What this device and the asking one read after the end of sequencer's log, verified as going on from it; nil for nothing.
func (self *Sidecar) storageTakeRun(ctx context.Context, sequencer *ConfigSequencer, networkId Id, take *storageTake) (*ConfigAdoptedRun, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	entries, rows, pushes := [][]byte(nil), slices.Clone(take.Ask.Rows), [][]byte(nil)
	if follower := self.ConfigFollower(); follower != nil && follower.Client() != nil {
		client := follower.Client()
		upload, err := client.ReseedUpload(identity.SidecarId, nil)
		if err != nil {
			return nil, err
		}
		entries, rows = upload.Entries, append(rows, upload.Rows...)
		if pushes, err = self.storageConfigPushes(client.State()); err != nil {
			return nil, err
		}
	}
	if from := take.Ask.ConfigFrom; from <= uint64(len(pushes)) && len(pushes) < int(from)+len(take.Ask.ConfigPushes) {
		pushes = append(slices.Clone(pushes[:from]), take.Ask.ConfigPushes...)
	}
	var run *ConfigAdoptedRun
	if err := sequencer.WithNetwork(ctx, networkId, func(log *ConfigLog) error {
		if log == nil || log.State().Base() == nil {
			return errStorageTakeDamaged
		}
		configFrom := log.State().Base().GetConfigVersion()
		tail, configVersion, err := storageTakeEntries(networkId, log.Pin().GetVersion(), entries, take.Ask.Entries)
		if err != nil || len(tail) == 0 {
			return err
		}
		walked := [][]byte{}
		if configFrom < configVersion {
			if uint64(len(pushes)) < configVersion {
				return errStorageTakeShort
			}
			walked = pushes[configFrom:configVersion]
		}
		run, err = log.VerifyContinuation(tail, storageTakeRows(networkId, tail, rows), walked)
		return err
	}); err != nil {
		return nil, err
	}
	return run, nil
}

// Whether err says that the entries read elsewhere don't go on from the copy's log.
func storageTakeLogRefused(err error) bool {
	return errors.Is(err, ErrConfigAdoptDisagrees) || errors.Is(err, ErrConfigAdoptNoRun) || errors.Is(err, ErrConfigEntryMalformed) || errors.Is(err, ErrConfigRule)
}

// Whether state holds the position each of statements was signed at. A log short of one would take it for the sign of a loss, and
// stop.
func storageTakeReaches(state *ConfigState, networkId Id, statements [][]byte) bool {
	for _, signedBytes := range statements {
		signed, body := &bridge.Signed{}, &protocol.IndexerSet{}
		if proto.Unmarshal(signedBytes, signed) != nil || proto.Unmarshal(signed.GetBody(), body) != nil ||
			!bytes.Equal(body.GetHeader().GetNetworkId(), networkId.Bytes()) || body.GetHeader().GetAt() == nil || !state.OnChain(body.GetHeader().GetAt()) {
			return false
		}
	}
	return true
}

// The copy's directory becomes a store of this device's own, which storage.state finds by the log's Genesis. What made it a copy
// goes first: a store knows none of it.
func (self *Sidecar) placeStorageCopy(ctx context.Context, take *storageTake) error {
	record, err := self.storageCopiesRecord()
	if err != nil {
		return err
	}
	if record.Own != nil && bytes.Equal(record.Own.Directory, take.Directory) {
		copied, err := self.openOwnStorageCopy(ctx, record.Own)
		if err != nil {
			return err
		}
		// everything here came in raw, and it stays so, with no end, while the devices bring the rest (StorageService.setTakeOver)
		if err = copied.backend.MarkRaw(ctx, true); err == nil {
			err = copied.clear(ctx)
		}
		if err := errors.Join(err, copied.Close()); err != nil {
			return err
		}
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if !slices.ContainsFunc(record.StoresOwn, func(own storageStateOwnStore) bool { return bytes.Equal(own.Directory, take.Directory) }) {
			// first, before a store of the same log that this device held once and gave away
			record.StoresOwn = slices.Insert(record.StoresOwn, 0, storageStateOwnStore{
				Directory: bytes.Clone(take.Directory), GenesisSha256: bytes.Clone(take.Ask.GenesisSha256), Copied: true,
			})
		}
		record.StoreLeft = false
	}); err != nil {
		return err
	}
	if err := self.changeStorageTake(take, func(record *storageCopiesRecord) { record.Own, record.Take.Placed = nil, true }); err != nil {
		return err
	}
	self.storageCopies().setOwn(nil)
	self.storageJoin().signal(false)
	return nil
}

// Whether the store that component has open is the one that takes the holder's place. Under component's stateLock. A store that
// goes on where it is stays the one open here: its device had no other of the network's.
func (self *storageTake) at(component *storageComponent) bool {
	return self.Left != nil && component.network || bytes.Equal(component.directoryGenesis, self.Directory)
}

// The service that serves the network's storage from the copy, once this device's clients use it; nil before.
func (self *Sidecar) storageTakenOver(take *storageTake) *StorageService {
	inUse, network := self.storageCopiesOf()
	component, identity := self.storageComponent(), self.currentIdentity()
	if !network || component == nil || identity == nil || *inUse.HolderId != identity.SidecarId || !bytes.Equal(inUse.GenesisSha256, take.Ask.GenesisSha256) {
		return nil
	}
	if state, err := self.verifiedConfigState(); err != nil || !storageJoinStateOf(state, inUse) {
		return nil
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if !component.network || !take.at(component) {
		return nil
	}
	service, _ := component.service.(*StorageService)
	return service
}

// The taking over that gave the store at directory its place while the devices may still bring what the copy lacked, zero for
// none: the store opens with its re-seed gate on for it, before its jobs run. One of them would delete what a DROP in the
// copy lists, whose cancel is still to come. An error where storage.copies doesn't say.
func (self *Sidecar) storageTakeOverAt(record *StorageStateRecord, directory []byte) (Id, error) {
	copied := slices.ContainsFunc(record.StoresOwn, func(own storageStateOwnStore) bool { return own.Copied && bytes.Equal(own.Directory, directory) })
	if !copied && !record.StoreTakenAgain {
		return Id{}, nil
	}
	copies, err := self.storageCopiesRecord()
	if err != nil {
		return Id{}, err
	}
	take := copies.Take
	stands := take != nil && bytes.Equal(take.Directory, directory)
	if take != nil && take.Left != nil {
		stands = bytes.Equal(record.storeDirectoryGenesis(take.Ask.GenesisSha256), directory)
	}
	if !stands || take.Stage != storageTakeSwitch && take.Stage != storageTakeOpen || self.storageTakeTimedOut(take) {
		return Id{}, nil
	}
	return take.Ask.TakeOverId, nil
}

// Whether the devices had BringTime for what the copy lacked.
func (self *Sidecar) storageTakeTimedOut(take *storageTake) bool {
	return take.Stage == storageTakeOpen && self.storageCopies().settings.BringTime <= self.clock.Now().Sub(time.UnixMilli(take.OpenedMs))
}

// The store at the copy's directory while it is open here, whoever uses it; nil for none.
func (self *Sidecar) storageTakenDirectory(take *storageTake) *StorageService {
	component := self.storageComponent()
	if component == nil {
		return nil
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if !take.at(component) {
		return nil
	}
	service, _ := component.service.(*StorageService)
	return service
}

// While the devices bring what the copy lacks, the store takes it (§11.13's re-seed row). It ends once each has and what came
// short is signed, or after BringTime, or once the storage went on to another device than this one, thisId.
func (self *Sidecar) keepStorageTakeOpen(ctx context.Context, thisId Id, take *storageTake) error {
	state, err := self.verifiedConfigState()
	inUse, network := self.storageCopiesOf()
	gone := network && (*inUse.HolderId != thisId || !bytes.Equal(inUse.GenesisSha256, take.Ask.GenesisSha256))
	over := self.storageTakeTimedOut(take)
	if err == nil && self.storageTakenOver(take) != nil && len(self.storageTakeAwaited(state, take)) == 0 && len(take.LowerRepoIds) == 0 {
		over = true
	}
	service := self.storageTakenDirectory(take)
	if service != nil {
		takeOverId := take.Ask.TakeOverId
		if gone || over {
			takeOverId = Id{}
		}
		if err := service.setTakeOver(ctx, takeOverId); err != nil {
			return err
		}
	}
	if (gone || over && service != nil) && storageTakeDoneTime <= self.clock.Now().Sub(time.UnixMilli(take.OpenedMs)) {
		// the page said for a day that it is done, and the person's device read by then what no device brought
		return self.changeStorageTake(take, func(record *storageCopiesRecord) { record.Take = nil })
	}
	return nil
}

// The devices of the network's members that haven't brought their part.
func (self *Sidecar) storageTakeAwaited(state *ConfigState, take *storageTake) []Id {
	return slices.DeleteFunc(storageMemberDevices(state, self.clock.Now()), func(sidecarId Id) bool {
		return sidecarId == take.Ask.HolderId || slices.Contains(take.BroughtIds, sidecarId)
	})
}

// What this device says of a taking over by its copy.
func (self *Sidecar) takePartAnswer() *storageCopyAnswer {
	answer := &storageCopyAnswer{}
	if inUse, network := self.storageCopiesOf(); network {
		// where this device has the storage, for one that finds the holder silent (storage_take_where.go)
		answer.StoreHolderId, answer.GenesisSha256 = storageMigrateCloneId(inUse.HolderId), bytes.Clone(inUse.GenesisSha256)
		if state, err := self.verifiedConfigState(); err == nil && storageJoinStateOf(state, inUse) {
			answer.LogVersion = state.Pin().GetVersion()
		}
	}
	record, err := self.storageCopiesRecord()
	if err != nil {
		return answer
	}
	if part := record.Part; part != nil && !part.Over && bytes.Equal(part.GenesisSha256, answer.GenesisSha256) {
		holderId := part.HolderId
		answer.TakenById = &holderId
	}
	if record.Take == nil {
		return answer
	}
	take := record.Take
	if identity := self.currentIdentity(); take.Stage == storageTakeOpen && answer.StoreHolderId != nil && (identity == nil || *answer.StoreHolderId != identity.SidecarId) {
		// the storage went on to another device since
		return answer
	}
	if take.Stage == storageTakeRefused {
		answer.RefusalCode, answer.RefusalMessage = take.RefusalCode, take.RefusalMessage
		return answer
	}
	takeOverId := take.Ask.TakeOverId
	answer.TakeOverId, answer.TakeOverSwitched, answer.TakeOverOpen = &takeOverId, take.Stage == storageTakeSwitch || take.Stage == storageTakeOpen, take.Stage == storageTakeOpen
	answer.TakeOverAlone, answer.GenesisSha256 = take.Stage != storageTakeAsked, bytes.Clone(take.Ask.GenesisSha256)
	if state, err := self.verifiedConfigState(); err == nil && answer.TakeOverOpen {
		answer.AllBrought, answer.LowerRepoIds = len(self.storageTakeAwaited(state, take)) == 0, bytes.Clone(take.LowerRepoIds)
		members := storageMemberDevices(state, self.clock.Now())
		for _, held := range take.Held {
			if slices.Contains(members, held.SidecarId) {
				answer.HeldRepoIds = joinRepoIds(answer.HeldRepoIds, held.RepoIds)
			}
		}
	}
	return answer
}

// peerId brought its part of a taking over, or, with HeldRepoIds, what it could of it so far.
func (self *Sidecar) noteStorageBrought(peerId Id, ask *storageCopyAsk) error {
	return self.noteStorageTake(ask, func(take *storageTake) {
		take.Held = slices.DeleteFunc(take.Held, func(held *storageTakeHeld) bool { return held.SidecarId == peerId })
		if len(ask.HeldRepoIds) != 0 {
			take.Held = append(take.Held, &storageTakeHeld{SidecarId: peerId, RepoIds: joinRepoIds(nil, ask.HeldRepoIds)})
		} else if !slices.Contains(take.BroughtIds, peerId) {
			take.BroughtIds = append(take.BroughtIds, peerId)
		}
		take.LowerRepoIds = joinRepoIds(take.LowerRepoIds, ask.LowerRepoIds)
	})
}

// An Owner's device signed what came short of LowerRepoIds, or leaves it to another member who administers them.
func (self *Sidecar) noteStorageSigned(_ Id, ask *storageCopyAsk) error {
	return self.noteStorageTake(ask, func(take *storageTake) {
		left := []byte{}
		for chunk := range slices.Chunk(take.LowerRepoIds, len(Id{})) {
			if !storageRepoIdsHold(ask.LowerRepoIds, Id(chunk)) {
				left = append(left, chunk...)
			}
		}
		take.LowerRepoIds = left
	})
}

// Changes the taking over that ask names while its devices bring their part.
func (self *Sidecar) noteStorageTake(ask *storageCopyAsk, change func(take *storageTake)) error {
	err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Take != nil && record.Take.Ask.TakeOverId == *ask.TakeOverId && record.Take.Stage == storageTakeOpen {
			change(record.Take)
		}
		return nil
	})
	self.storageCopies().signal()
	return err
}

// Whether a list of repos, 16 bytes each, has repoId.
func storageRepoIdsHold(repoIds []byte, repoId Id) bool {
	for chunk := range slices.Chunk(repoIds, len(Id{})) {
		if bytes.Equal(chunk, repoId[:]) {
			return true
		}
	}
	return false
}

// The ids of both lists, 16 bytes each, sorted and each once.
func joinRepoIds(left []byte, right []byte) []byte {
	repoIds := []Id{}
	for _, list := range [][]byte{left, right} {
		for chunk := range slices.Chunk(list, len(Id{})) {
			if len(chunk) == len(Id{}) {
				repoIds = append(repoIds, Id(chunk))
			}
		}
	}
	slices.SortFunc(repoIds, Id.Cmp)
	joined := []byte{}
	for _, repoId := range slices.Compact(repoIds) {
		joined = append(joined, repoId[:]...)
	}
	return joined
}

// The next step on the device whose person said yes.
func (self *Sidecar) stepStorageDrive(ctx context.Context, drive *storageTakeDrive) (time.Duration, error) {
	settings := self.storageCopies().settings
	inUse, network := self.storageCopiesOf()
	there := network && *inUse.HolderId == drive.CopyId && bytes.Equal(inUse.GenesisSha256, drive.Ask.GenesisSha256)
	switch drive.Stage {
	case storageDriveEnds:
		return self.stepStorageDriveEnds(ctx, drive)
	case storageDriveAsked:
		if there {
			state, err := self.verifiedConfigState()
			if err != nil || !storageJoinStateOf(state, inUse) {
				return settings.TakeInterval, nil
			}
			if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != drive.CopyId {
				return settings.TakeInterval, nil
			}
			return 0, self.changeStorageDrive(drive, func(record *storageCopiesRecord) { record.Drive.Stage = storageDriveRemove })
		}
		if storageTakeAskLifetime <= self.clock.Now().Sub(time.UnixMilli(drive.AtMs)) {
			return 0, self.changeStorageDrive(drive, func(record *storageCopiesRecord) { record.Drive = nil })
		}
		err := self.askStorageTake(ctx, 0)
		self.storageJoin().signal(false)
		return settings.TakeInterval, err
	case storageDriveRemove:
		return settings.TakeInterval, self.removeLostHolder(ctx, nil)
	case storageDriveSign:
		return settings.LookInterval, self.signStorageLoss(ctx, drive)
	case storageDriveDone:
		if storageTakeDoneTime <= self.clock.Now().Sub(time.UnixMilli(drive.DoneMs)) {
			return 0, self.changeStorageDrive(drive, func(record *storageCopiesRecord) { record.Drive = nil })
		}
	}
	return settings.LookInterval, nil
}

// Changes the saved record only while it still drives the same takeover.
func (self *Sidecar) changeStorageDrive(drive *storageTakeDrive, change func(record *storageCopiesRecord)) error {
	return self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Drive != nil && record.Drive.Ask.TakeOverId == drive.Ask.TakeOverId {
			change(record)
		}
		return nil
	})
}

// Removes the lost device from the network, as the person said with their yes: it would serve its own store again, were it to
// come back. Where the network asks for a key, the person's next yes on the page brings it.
func (self *Sidecar) removeLostHolder(ctx context.Context, check SidecarPresenceCheck) error {
	record, err := self.storageCopiesRecord()
	if err != nil || record.Drive == nil {
		return err
	}
	drive := record.Drive
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	stage := storageDriveSign
	if lostHolderStands(state, drive.Ask.HolderId) {
		plan, err := self.PreviewDeviceRevoke(ctx, drive.Ask.HolderId, DeviceRevokeLost, time.Time{}, 0)
		if err == nil {
			_, err = self.RevokeDevicePlan(ctx, plan.PlanId, nil, SidecarActConfirmed, check)
		}
		var refused *DeviceRevokeError
		if errors.As(err, &refused) && refused.Code == DeviceRevokeCodeNotOwn {
			err = self.suspendLostHolder(ctx, drive.Ask.HolderId, check)
		}
		switch {
		case errors.As(err, &refused) && refused.Code == DeviceRevokeCodeCancelled || errors.Is(err, ErrSidecarActPresence):
			if check != nil {
				return err
			}
			stage = storageDriveWaits
		case err != nil && !errors.Is(err, ErrSidecarActPending):
			return err
		}
	}
	return self.changeStorageDrive(drive, func(record *storageCopiesRecord) { record.Drive.Stage = stage })
}

// Whether the lost holder has a place in the network still that taking over its storage ends.
func lostHolderStands(state *ConfigState, holderId Id) bool {
	row := state.SidecarRow(holderId)
	_, enclave := ConfigRowEnclaveAdmission(row)
	return row != nil && row.GetRevokedAt() == 0 && !enclave && !state.Suspended(holderId)
}

// What a taking over does to the app on the lost device, a DeviceSignOut* value: endStorageHolder (storage_take_ready.go) ends its sign-in, whoever's
// it is.
func (self *Sidecar) takenOverSignOut(ctx context.Context, state *ConfigState, holderId Id) string {
	if !lostHolderStands(state, holderId) {
		return DeviceSignOutNone
	}
	return self.lostDeviceSignOut(ctx, holderId)
}

// Another member's lost device: an Owner suspends it, and its member removes it.
func (self *Sidecar) suspendLostHolder(ctx context.Context, holderId Id, check SidecarPresenceCheck) error {
	suspendId := make([]byte, len(Id{}))
	if _, err := cryptorand.Read(suspendId); err != nil {
		return err
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: holderId.Bytes(), SuspendId: suspendId}); err != nil {
		return err
	}
	_, err = act.Run(ctx, check)
	return err
}

// Once every device brought its part, or a day passed, what still ends before what some device read is signed as all there is, for
// the repos this device administers. A reader that read further refuses such a repo until then. One of which a device holds more
// than it could bring yet is never signed: what it holds would be lost to everyone by it. The devices that come back later may
// have read further too, so this goes on for as long as they are awaited.
func (self *Sidecar) signStorageLoss(ctx context.Context, drive *storageTakeDrive) error {
	now, settings := self.clock.Now(), self.storageCopies().settings
	if now.UnixMilli() < drive.NextMs {
		return nil
	}
	answer, err := self.askStorageCopy(ctx, drive.CopyId, &storageCopyAsk{Ask: storageCopyAskPart})
	if err != nil {
		return err
	}
	if answer.TakeOverId == nil || *answer.TakeOverId != drive.Ask.TakeOverId {
		return self.endStorageDrive(drive)
	}
	late := settings.SignTime <= now.Sub(time.UnixMilli(drive.AtMs))
	if !answer.TakeOverOpen || !answer.AllBrought && !late {
		return nil
	}
	if late {
		if err := self.changeStorageDrive(drive, func(record *storageCopiesRecord) { record.Drive.NextMs = now.Add(settings.PassInterval).UnixMilli() }); err != nil {
			return err
		}
	}
	evs, state, identity := self.EvsClient(), (*ConfigState)(nil), self.currentIdentity()
	if evs == nil {
		return ErrStorageStoreUnreachable
	}
	if state, err = self.verifiedConfigState(); err != nil {
		return err
	}
	administered, err := reseedNetworkRepos(state, identity.SidecarId, evs, self.clock)
	if err != nil {
		return err
	}
	return self.signStorageRepos(ctx, drive, answer, NewStorageRecoverDeviceRepos(evs, nil), administered)
}

// Signs, with repos, what answer says came short and waits for no device, and tells the copy's device. The taking over ends here
// once nothing is left to sign and no device is awaited.
func (self *Sidecar) signStorageRepos(ctx context.Context, drive *storageTakeDrive, answer *storageCopyAnswer, repos StorageRecoverDeviceRepos, administered []Id) error {
	leftCount, waits := 0, false
	signed, failed := []byte{}, []error{}
	for chunk := range slices.Chunk(answer.LowerRepoIds, len(Id{})) {
		if len(chunk) != len(Id{}) {
			return fmt.Errorf("%w: a list of repos", ErrEvsReplyInvalid)
		}
		repoId := Id(chunk)
		if storageRepoIdsHold(answer.HeldRepoIds, repoId) {
			waits = true
			continue
		}
		if !slices.Contains(administered, repoId) {
			leftCount += 1
			signed = append(signed, chunk...)
			continue
		}
		result, err := repos.Reseed(ctx, repoId, &EvsReseedArgs{IncidentId: drive.Ask.TakeOverId.Bytes(), SignReseed: true})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			for _, ref := range result.Refs {
				err = errors.Join(err, ref.FileError)
			}
		}
		if err != nil {
			// one repo's stop keeps no other from being read again
			failed = append(failed, err)
			continue
		}
		signed = append(signed, chunk...)
	}
	if leftCount != 0 {
		self.log.Warningf("[storage]%d repos end before what a device read, and another member administers them", leftCount)
	}
	if len(signed) != 0 {
		// the store takes signatures only while it takes what the devices bring, so it waits for this
		ask := &storageCopyAsk{Ask: storageCopyAskSigned, TakeOverId: &drive.Ask.TakeOverId, LowerRepoIds: signed}
		if _, err := self.askStorageCopy(ctx, drive.CopyId, ask); err != nil {
			failed = append(failed, err)
		}
	}
	if len(failed) != 0 {
		return errors.Join(failed...)
	}
	if waits || !answer.AllBrought {
		return nil
	}
	return self.endStorageDrive(drive)
}

// Marks the driven takeover done, with the time. One that the page said is done long ago goes.
func (self *Sidecar) endStorageDrive(drive *storageTakeDrive) error {
	return self.changeStorageDrive(drive, func(record *storageCopiesRecord) {
		if record.Drive.NextMs != 0 {
			record.Drive = nil
			return
		}
		record.Drive.Stage, record.Drive.DoneMs = storageDriveDone, self.clock.Now().UnixMilli()
	})
}

// What the page says of a taking over that this device knows of.
func (self *storageCopiesRecord) fillTakeOver(page *StorageCopies, now time.Time, thisId Id) {
	set := func(takeOver string, copyId Id) {
		page.TakeOver, page.TakeOverId = takeOver, &copyId
	}
	switch take, drive := self.Take, self.Drive; {
	case drive != nil && drive.Stage == storageDriveWaits:
		set(StorageTakeOverWaits, drive.CopyId)
	case drive != nil && (drive.Stage == storageDriveEnds || drive.Stage == storageDriveAsked || drive.Stage == storageDriveRemove):
		set(StorageTakeOverRunning, drive.CopyId)
	case take != nil && take.Stage != storageTakeOpen && take.Stage != storageTakeRefused:
		set(StorageTakeOverRunning, thisId)
	case drive != nil && drive.NextMs == 0:
		set(StorageTakeOverDone, drive.CopyId)
	case take != nil && take.Stage == storageTakeOpen && now.Sub(time.UnixMilli(take.OpenedMs)) < storageTakeDoneTime:
		set(StorageTakeOverDone, thisId)
	case self.Part != nil && (self.Part.TryCount == 0 || now.Sub(time.UnixMilli(self.Part.AtMs)) < storageTakeDoneTime):
		set(StorageTakeOverDone, self.Part.HolderId)
	}
}
