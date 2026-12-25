//go:build !ios_extension && !sidecar_http && !js

// What this device still has to save of a device it removes, sealed until it is saved: the notes and settings where the
// person keeps them (identity_revoke_keep.go), and its word on what the device wrote (record_judged_word.go). It is kept
// before the removal is signed. So a crash, a restart or a write that fails loses neither the person's answer nor what
// they were shown, which is what is written, whatever the device wrote after.
//
//	kept     revoke-keep/<sidecar_id> in the network's sealed state: the files as shown, the state's position then, and
//	         when the removal's statement ends
//	bound    to that removal by the id of its statement, or of the proposal it was signed as: it counts once the log's
//	         entry that removed the device carries that id. One that was refused or never landed drops it, and so does
//	         any later removal of the device by this one. What an entry carried is noted as it lands, since the log
//	         may fold it away before a pass asks
//	other    where another removal took the device away, or this device can't tell which one did, nothing is written: an
//	         answer about one removal says nothing of another. A note of it stays for 30 days, and the page says that the
//	         notes and settings weren't kept (DeviceRevokesNotKept)
//	written  by the removal itself, then by the passes of the record's loop until it is, and then taken away
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const deviceRevokeAnswerDirectory = "revoke-keep"

const deviceRevokeAnswerVersion = 1

// How long the loop waits after a write that failed, doubled up to the second value.
const (
	deviceRevokeAnswerRetry    = 30 * time.Second
	deviceRevokeAnswerRetryMax = time.Hour
)

// How long the note stays that an answer was not carried out.
const deviceRevokeNotKeptAge = 30 * 24 * time.Hour

// The stored form.
type deviceRevokeAnswer struct {
	Version   int `json:"v"`
	SidecarId Id  `json:"sidecar_id"`
	// The state's position the removal was signed at: it lies above it.
	After uint64 `json:"after"`
	// The last time of the entry that carries the statement.
	UntilMillis int64 `json:"until_ms"`
	// The removal's statement, or the proposal it was signed as (§7.9's proposal_id): bridge.SignedBytesSha256 of it.
	StatementId []byte `json:"statement_id"`
	// This device read the vault to its end before it, so its word follows.
	Word   bool                    `json:"word,omitempty"`
	Memory *deviceRevokeAnswerFile `json:"memory,omitempty"`
	Config *deviceRevokeAnswerFile `json:"config,omitempty"`
	// Another removal landed: when this device noted it, all that is left of an answer about notes and settings.
	NotKeptMillis int64 `json:"not_kept_ms,omitempty"`
}

// One file as the person was shown it.
type deviceRevokeAnswerFile struct {
	Version    uint64 `json:"version"`
	TimeMillis int64  `json:"time_ms"`
	Data       []byte `json:"data"`
}

// Where the removal that an answer belongs to stands.
type deviceRevokeStanding int

const (
	// The removal may still land.
	deviceRevokeWaits deviceRevokeStanding = iota
	deviceRevokeLanded
	// It never came.
	deviceRevokeOver
	// Another removal took the device away, or this device can't tell which one did.
	deviceRevokeOther
)

// What authority says of the removal the answer belongs to. landed is what this device saw an entry carry, nil for one it
// didn't see land.
func (self *deviceRevokeAnswer) standing(authority SidecarAuthority, landed func(n uint64) []byte) deviceRevokeStanding {
	if authority == nil {
		return deviceRevokeWaits
	}
	admission := authority.Admission(self.SidecarId)
	if admission == nil || admission.Row == nil {
		return deviceRevokeWaits
	}
	revokedAt := admission.Row.GetRevokedAt()
	if revokedAt == 0 {
		proposals, ok := authority.(SidecarAuthorityProposals)
		pending := ok && proposals.PendingProposal(self.StatementId) != nil
		if _, _, isEnded := authority.ProposedSince(time.UnixMilli(self.UntilMillis + 1)); isEnded && !pending {
			return deviceRevokeOver
		}
		return deviceRevokeWaits
	}
	if revokedAt <= self.After {
		return deviceRevokeOther
	}
	if len(self.StatementId) != 0 && bytes.Equal(landed(revokedAt), self.StatementId) {
		return deviceRevokeLanded
	}
	if entries, ok := authority.(SidecarAuthorityEntries); ok && entries.EntryCarries(revokedAt, self.StatementId) {
		return deviceRevokeLanded
	}
	return deviceRevokeOther
}

// The stored form of a file to carry over, or nil for none.
func newDeviceRevokeAnswerFile(carry *memberFileCarry) *deviceRevokeAnswerFile {
	if carry == nil {
		return nil
	}
	return &deviceRevokeAnswerFile{Version: carry.read.Version, TimeMillis: carry.read.TimeMillis, Data: carry.read.data}
}

// Rebuilds from the stored file what there is to carry over.
func (self *deviceRevokeAnswer) carry(path string, file *deviceRevokeAnswerFile) (*memberFileCarry, error) {
	if file == nil {
		return nil, nil
	}
	object, err := parseHarnessJsonObject(file.Data, 0, len(file.Data))
	if err != nil {
		return nil, err
	}
	return &memberFileCarry{deviceId: self.SidecarId, path: path, read: &MemberHarnessConfigRead{
		Source: MemberHarnessConfigSourceFile, Version: file.Version, WriterSidecarId: self.SidecarId, TimeMillis: file.TimeMillis, data: file.Data, object: object,
	}}, nil
}

// The answers a device keeps, and what carries them out.
type deviceRevokeAnswers struct {
	store     func() (SidecarStore, error)
	authority func() SidecarAuthority
	landed    func(n uint64) []byte
	write     func(ctx context.Context, files *deviceRevokeFiles) *DeviceRevokeKept
	// whether this device's word on a removed one is given
	wordGiven func(deviceId Id) bool
	now       func() time.Time
}

// The kept answers, over this sidecar's local store, record and clock.
func (self *Sidecar) revokeAnswers() *deviceRevokeAnswers {
	return &deviceRevokeAnswers{
		store: func() (SidecarStore, error) {
			return self.LocalStore().Directory(deviceRevokeAnswerDirectory, "record")
		},
		authority: self.authority,
		landed:    self.landedRevoke,
		write:     self.keepRevokeFiles,
		wordGiven: func(deviceId Id) bool {
			record, err := self.Record()
			return err == nil && record.Accounting().wordGiven(deviceId)
		},
		now: self.clock.Now,
	}
}

// Seals answer, in place of the one of an earlier removal.
func (self *deviceRevokeAnswers) keep(answer *deviceRevokeAnswer) error {
	answer.Version = deviceRevokeAnswerVersion
	data, err := json.Marshal(answer)
	if err != nil {
		return err
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(answer.SidecarId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Removes the answer kept for a device.
func (self *deviceRevokeAnswers) drop(deviceId Id) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	return store.Remove(deviceId.String())
}

// The answer for deviceId, nil for none.
func (self *deviceRevokeAnswers) read(deviceId Id) (*deviceRevokeAnswer, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(deviceId.String())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	answer := &deviceRevokeAnswer{}
	if err := json.Unmarshal(data, answer); err != nil || answer.Version != deviceRevokeAnswerVersion || answer.SidecarId != deviceId {
		return nil, fmt.Errorf("%w: the answer to a removal", ErrSidecarStoreFailed)
	}
	return answer, nil
}

// The devices with an answer still to be carried out, and those with a note that theirs was not.
func (self *deviceRevokeAnswers) deviceIds() (saving []Id, notKept []Id, err error) {
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	entries, err := store.List("")
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range entries {
		deviceId, err := ParseId(entry.Name)
		if err != nil {
			continue
		}
		// one that doesn't read is still to be looked at
		if answer, err := self.read(deviceId); err == nil && answer != nil && answer.NotKeptMillis != 0 {
			notKept = append(notKept, deviceId)
		} else {
			saving = append(saving, deviceId)
		}
	}
	return saving, notKept, nil
}

// Carries out the answer for deviceId where its removal is in the state, drops one whose removal never came, and leaves
// a note in place of one that another removal overtook. kept is what came of the notes and settings, nil where the
// answer keeps none; isOpen says that something is left to do.
func (self *deviceRevokeAnswers) settle(ctx context.Context, deviceId Id) (kept *DeviceRevokeKept, isOpen bool, err error) {
	answer, err := self.read(deviceId)
	if err != nil || answer == nil {
		return nil, false, err
	}
	if answer.NotKeptMillis != 0 {
		if answer.NotKeptMillis+deviceRevokeNotKeptAge.Milliseconds() <= self.now().UnixMilli() {
			return nil, false, self.drop(deviceId)
		}
		return nil, false, nil
	}
	hasFiles := answer.Memory != nil || answer.Config != nil
	switch answer.standing(self.authority(), self.landed) {
	case deviceRevokeWaits:
		if hasFiles {
			kept = &DeviceRevokeKept{Memory: answer.Memory == nil, Config: answer.Config == nil, Saving: true}
		}
		return kept, true, nil
	case deviceRevokeOver:
		return nil, false, self.drop(deviceId)
	case deviceRevokeOther:
		if !hasFiles {
			return nil, false, self.drop(deviceId)
		}
		return &DeviceRevokeKept{Memory: answer.Memory == nil, Config: answer.Config == nil}, false,
			self.keep(&deviceRevokeAnswer{SidecarId: deviceId, NotKeptMillis: self.now().UnixMilli()})
	}
	if hasFiles {
		files := &deviceRevokeFiles{}
		if files.memory, err = answer.carry(harnessMemoryPath, answer.Memory); err != nil {
			return nil, false, err
		}
		if files.config, err = answer.carry(MemberHarnessConfigPath, answer.Config); err != nil {
			return nil, false, err
		}
		if kept = self.write(ctx, files); !kept.Memory || !kept.Config {
			kept.Saving = true
			return kept, true, nil
		}
	}
	if !answer.Word || self.wordGiven(deviceId) {
		return kept, false, self.drop(deviceId)
	}
	if hasFiles {
		answer.Memory, answer.Config = nil, nil
		err = self.keep(answer)
	}
	return kept, true, err
}

// Keeps answer beside preview's removal, which is signed next, with what the person was shown where isKept says that
// they keep it, or drops the one of an earlier removal where nothing is to be saved. A device that can't keep it removes
// the other all the same, and keeps nothing of its notes and settings.
func (self *Sidecar) keepRevokeAnswer(preview *deviceRevokeDerivation, isKept bool, answer *deviceRevokeAnswer) {
	answer.SidecarId = preview.plan.SidecarId
	if files := self.shownRevokeFiles(preview); isKept && files != nil && preview.plan.Reason != DeviceRevokeCompromise {
		answer.Memory, answer.Config = newDeviceRevokeAnswerFile(files.memory), newDeviceRevokeAnswerFile(files.config)
	}
	var err error
	if answer.Word || answer.Memory != nil || answer.Config != nil {
		err = self.revokeAnswers().keep(answer)
	} else {
		err = self.revokeAnswers().drop(answer.SidecarId)
	}
	if err != nil {
		self.log.Warningf("[identity]the answer about the removed device's notes and settings was not kept: %s", err)
	}
	self.noteRevokeAnswer(0)
}

// Drops the answer beside a removal that was not signed, or was refused.
func (self *Sidecar) dropRevokeAnswer(deviceId Id) {
	if err := self.revokeAnswers().drop(deviceId); err != nil {
		self.log.Warningf("[identity]the answer to a removal that failed was not dropped: %s", err)
	}
}

// Has the next pass look at the answers after wait at the earliest.
func (self *Sidecar) noteRevokeAnswer(wait time.Duration) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	self.revokePlans.keeping.wait = wait
	self.dueRevokeAnswersWithLock(self.clock.Now().Add(wait))
}

// The next pass is due at next, and the record's loop is woken for it: with nothing to send, nothing else may wake it.
func (self *Sidecar) dueRevokeAnswersWithLock(next time.Time) {
	keeping := &self.revokePlans.keeping
	keeping.isDone, keeping.next = false, next
	if keeping.stopWake != nil {
		keeping.stopWake()
		keeping.stopWake = nil
	}
	if keeping.isRunning {
		// its end wakes the loop
		return
	}
	stopClock := ClockAfterFuncAtAsync(self.clock, next, self.wakeRecord)
	keeping.stopWake = func() { stopClock() }
	if self.ctx != nil {
		stopClose := context.AfterFunc(self.ctx, func() { stopClock() })
		keeping.stopWake = func() {
			stopClock()
			stopClose()
		}
	}
}

// Has the next pass look at the answers now where entry removes a device, whoever's signature completed the removal, and
// notes what the entry carries. On the follower's goroutine.
func (self *Sidecar) noteRevokeEntry(entry *SidecarAuthorityEntry) {
	if !slices.ContainsFunc(entry.Effects, func(effect *SidecarAuthorityEffect) bool {
		return effect.Type == bridge.SignedType_SIGNED_SIDECAR_REVOKE
	}) {
		return
	}
	statementId := carriedStatementId(entry.Signed)
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	keeping := &self.revokePlans.keeping
	if keeping.isDone && !keeping.isRunning {
		// nothing is left to save
		return
	}
	if statementId != nil {
		if keeping.landed == nil {
			keeping.landed = map[uint64][]byte{}
		}
		keeping.landed[entry.Pin.GetVersion()] = statementId
	}
	if now := self.clock.Now(); keeping.isDone || now.Before(keeping.next) {
		self.dueRevokeAnswersWithLock(now)
	}
}

// Keeps the passes off deviceId's answer until the returned call: the removal being signed looks at it itself, and says
// what came of it.
func (self *Sidecar) holdRevokeAnswer(deviceId Id) func() {
	add := func(count int) {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		keeping := &self.revokePlans.keeping
		if keeping.signing == nil {
			keeping.signing = map[Id]int{}
		}
		if keeping.signing[deviceId] += count; keeping.signing[deviceId] == 0 {
			delete(keeping.signing, deviceId)
		}
	}
	add(1)
	return func() { add(-1) }
}

// Whether this device signs deviceId's removal now.
func (self *Sidecar) signsRevoke(deviceId Id) bool {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	return 0 < self.revokePlans.keeping.signing[deviceId]
}

// What the removal at entry n carried, where this device saw it land.
func (self *Sidecar) landedRevoke(n uint64) []byte {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	return self.revokePlans.keeping.landed[n]
}

// The id an entry's statement is known by: the proposal's for a cosign, else its own. Nil for an entry without one.
func carriedStatementId(signed *bridge.Signed) []byte {
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return nil
	}
	if signedType == bridge.SignedType_SIGNED_AUTHORITY_COSIGN {
		cosign := &protocol.AuthorityCosign{}
		if err := proto.Unmarshal(signed.GetBody(), cosign); err != nil {
			return nil
		}
		return cosign.GetProposalId()
	}
	id := bridge.SignedBytesSha256(purpose, signedType, signed.GetBody())
	return id[:]
}

// Has the loop of a record that is built look again. Without one the first pass is still to come.
func (self *Sidecar) wakeRecord() {
	record := func() *SidecarRecord {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		return self.records.record
	}()
	if record != nil {
		record.writer.signal()
	}
}

// One pass over the answers, beside the record's loop: at the start, after each removal, and again while one is not
// carried out yet.
func (self *Sidecar) stepRevokeAnswers(ctx context.Context) {
	due := func() bool {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		keeping := &self.revokePlans.keeping
		if keeping.isDone || keeping.isRunning || self.clock.Now().Before(keeping.next) {
			return false
		}
		// a removal signed while the pass runs is the next one's
		keeping.isRunning, keeping.isDone = true, true
		return true
	}()
	if !due {
		return
	}
	go func() {
		isOpen := self.settleRevokeAnswers(self.ctx)
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		keeping := &self.revokePlans.keeping
		keeping.isRunning = false
		switch {
		case !keeping.isDone:
			// a removal was signed or landed while the pass ran
			self.dueRevokeAnswersWithLock(keeping.next)
		case isOpen:
			keeping.wait = min(max(2*keeping.wait, deviceRevokeAnswerRetry), deviceRevokeAnswerRetryMax)
			self.dueRevokeAnswersWithLock(self.clock.Now().Add(keeping.wait))
		default:
			keeping.landed = nil
		}
	}()
}

// Whether an answer is left to carry out.
func (self *Sidecar) settleRevokeAnswers(ctx context.Context) bool {
	answers := self.revokeAnswers()
	saving, notKept, err := answers.deviceIds()
	if err != nil {
		return !errors.Is(err, ErrSidecarStoreAbsent)
	}
	isOpen := false
	for _, deviceId := range append(saving, notKept...) {
		if self.signsRevoke(deviceId) {
			isOpen = true
			continue
		}
		_, isLeft, err := func() (*DeviceRevokeKept, bool, error) {
			ctx, cancel := context.WithTimeout(ctx, self.vaultReadTimeout())
			defer cancel()
			return answers.settle(ctx, deviceId)
		}()
		if err != nil {
			self.log.Warningf("[identity]what was to be kept of removed device %s: %s", deviceId, err)
		}
		// one that failed is looked at again: the page says that it is being saved until then
		isOpen = isOpen || isLeft || err != nil
	}
	return isOpen
}

// The devices this one removed of which something is still being saved: notes or settings the person keeps, or its word
// on what they wrote. A page says so until it is empty.
func (self *Sidecar) DeviceRevokesSaving() ([]Id, error) {
	saving, _, err := self.revokeAnswers().deviceIds()
	return saving, err
}

// The devices whose notes and settings the person chose to keep and that were not kept, since another removal took the
// device away or this device can't tell which one did. A page says so and asks again (MemberSettingsReview for the
// settings).
func (self *Sidecar) DeviceRevokesNotKept() ([]Id, error) {
	_, notKept, err := self.revokeAnswers().deviceIds()
	return notKept, err
}
