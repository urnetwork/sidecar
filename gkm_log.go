// Which authorization log a repo's key records are of (§7.9's join row, §10.5's merge row).
//
// A device that joins another store follows that store's log and keeps its keychain, so its records of a repo can be of
// another log than the state a flow runs at. Beside them stands the log they are of, A_0. A flow that takes, rotates or
// hands on a repo's keys runs only at a state of that log. The records themselves stay as they are, and what they open
// stays readable, since a device reads by them what it kept.
//
//	written  before the first generation of the repo is kept, by the flow that keeps it (startRecordsLog). A name with
//	         no generation beside it is what a cut left, and the next first generation writes it again
//	unnamed  records older than this rule, and what a cut in takeForm leaves. Each flow judges them: the pin of the
//	         newest generation this device accepted, a carried one's by its form's (movedFloor), lies on the state's
//	         chain, and then their log is named. A pin before what the state retains tells nothing. They are then of the
//	         log the device enrolled in, the only one it followed before its first join
//	moved    a verified GroupForm that carries the ladder of the records' log takes them along (adoptReformInFlow), on
//	         the word of a device of that log alone (checkCarrier; owner decisions 1259 and 1263). The same device's
//	         next form of that move finds them in this log already (gkmVerifiedForm.goesOnIn)
//	refused  a repo of the state whose records are of another log isn't followed, and nothing this device does by itself
//	         ends that: it raises an alarm (alarmOtherLog)
//	coming   a merge names a repo in its new log before it forms the group there that carries the ladder. Every flow is
//	         refused meanwhile, and the alarm waits while gkm has no group of the repo, gives no answer, or serves a form
//	         that says it carries a ladder, which only a sync judges (refuseOtherLog). None of these is more than gkm's
//	         word, so the wait ends OtherLogWait after the first refusal under that log, whatever gkm says then: the next
//	         flow raises the alarm, or the follow-up does without one (followOtherLog). What is left of the wait at each
//	         refusal is kept beside the records with that refusal's time, so a restart begins no new one, and a clock that
//	         stands before that time ends it. It is this device's own clock, never the one that shows api's time, which an
//	         answer of api's may set back a second at any moment. Another log has a wait of its own
//	moving   but for a repo that a move of this device's own names and has not ended (GkmGroupClientArgs.OwnMove). Its
//	         RepoCreate stands in the new log before the form that brings its keys, for as long as the move waits, for
//	         room there, say. That is this device's own word, so it isn't followed either, and no wait begins and no
//	         alarm says so

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The repo's key records are of another log than the state. Nothing of the two compares, so it is no fork.
var errGkmOtherLog = fmt.Errorf("%w: the repo's key records are of another log", ErrGkmAuthOffChain)

// A verified state that tells which log it is of: A_0, the SHA-256 of its Signed Genesis. ConfigState does. The records
// of a state that doesn't are judged by their pins alone.
type GkmLogView interface {
	GenesisSha256() []byte
}

// The state's A_0, nil for a state that doesn't tell it.
func gkmStateLog(state GkmAuthView) []byte {
	if view, ok := state.(GkmLogView); ok {
		if log := view.GenesisSha256(); len(log) == sha256.Size {
			return log
		}
	}
	return nil
}

// The keychain name of the log a repo's records are of.
func gkmLogRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "log")
}

// The log the repo's records are of, nil where none is named yet.
func (self *GkmGroupClient) recordsLog(repoId Id) ([]byte, error) {
	return self.records.log(repoId)
}

// Names the log the repo's records are of.
func (self *GkmGroupClient) putRecordsLog(repoId Id, log []byte) error {
	defer lockGkmRepoRecords(repoId)()
	if err := self.records.checkForgottenIn(repoId, log); err != nil {
		return err
	}
	return self.args.Secrets.Put(gkmLogRecordName(repoId), append([]byte{gkmRecordVersion}, log...))
}

// Names state's log as the one of the repo's records, before a flow keeps the first generation of them; checkRecordsLog
// where this device holds one already. The name comes first, so no cut leaves a generation without it. The caller holds
// the group's flow.
func (self *gkmGroupManager) startRecordsLog(ctx context.Context, state GkmAuthView) error {
	client := self.client
	switch _, err := client.newestHeldGeneration(self.repoId); {
	case err == nil:
		return self.checkRecordsLog(ctx, state)
	case !errors.Is(err, ErrGkmKeyMissing):
		return err
	}
	log := gkmStateLog(state)
	if log == nil {
		return nil
	}
	named, err := client.recordsLog(self.repoId)
	if err != nil || bytes.Equal(named, log) {
		return err
	}
	return client.putRecordsLog(self.repoId, log)
}

// Nil where the repo's records are of state's log, or this device holds no generation of the repo; errGkmOtherLog, as
// refuseOtherLog has it, where they are of another. The caller holds the group's flow.
func (self *gkmGroupManager) checkRecordsLog(ctx context.Context, state GkmAuthView) error {
	standing, newest, err := self.judgeRecordsLog(state)
	switch {
	case err != nil:
		return err
	case standing == gkmRecordsOfOther:
		return self.refuseOtherLog(ctx, state, newest)
	case standing == gkmRecordsUnnamed:
		return self.client.putRecordsLog(self.repoId, gkmStateLog(state))
	}
	return nil
}

// What a repo's records are to a state's log.
type gkmRecordsStanding int

const (
	// Of that log, or none are held, or the state is behind what tells.
	gkmRecordsStand gkmRecordsStanding = iota
	// They name no log, and are of the state's.
	gkmRecordsUnnamed
	// Of another log.
	gkmRecordsOfOther
)

// What the repo's records are to state's log, by what this device keeps alone, with the newest generation it holds where
// they are of another. It names nothing.
func (self *gkmGroupManager) judgeRecordsLog(state GkmAuthView) (gkmRecordsStanding, *gkmHeldGeneration, error) {
	client := self.client
	log := gkmStateLog(state)
	if log == nil {
		return gkmRecordsStand, nil, nil
	}
	named, err := client.recordsLog(self.repoId)
	if err != nil || bytes.Equal(named, log) {
		return gkmRecordsStand, nil, err
	}
	newest, err := client.newestHeldGeneration(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return gkmRecordsStand, nil, nil
	}
	if err != nil {
		return gkmRecordsStand, nil, err
	}
	if named != nil {
		return gkmRecordsOfOther, newest, nil
	}
	floor, err := self.recordsFloor(newest)
	if err != nil {
		return gkmRecordsStand, nil, err
	}
	switch standing := gkmPinStanding(state, floor); {
	case errors.Is(standing, ErrGkmAuthOffChain):
		return gkmRecordsOfOther, newest, nil
	case errors.Is(standing, ErrGkmAuthAhead):
		// the state may lag its own log: each flow waits by the pin's position
		return gkmRecordsStand, nil, nil
	case standing != nil && client.args.EnrolledLog != nil:
		enrolled, err := client.args.EnrolledLog()
		if err != nil {
			return gkmRecordsStand, nil, fmt.Errorf("the log this sidecar enrolled in: %w", err)
		}
		if len(enrolled) != 0 && !bytes.Equal(enrolled, log) {
			return gkmRecordsOfOther, newest, nil
		}
	}
	return gkmRecordsUnnamed, nil, nil
}

// The authorization pin that tells the log of records that name none: the pinned generation's, or its form's for a
// carried one, and newest's own where none is pinned, as a first generation that failed its checks leaves it.
func (self *gkmGroupManager) recordsFloor(newest *gkmHeldGeneration) (*bridge.AuthPin, error) {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) || err == nil && pins.generation == 0 {
		return newest.generation.Rotate.GetAuth(), nil
	}
	if err != nil {
		return nil, err
	}
	floor, _, moved, err := self.movedFloor(pins, pins.generation)
	if err != nil || moved {
		return floor, err
	}
	held, err := client.heldGeneration(self.repoId, pins.generation)
	if errors.Is(err, ErrGkmKeyMissing) {
		held, err = newest, nil
	}
	if err != nil {
		return nil, err
	}
	return held.generation.Rotate.GetAuth(), nil
}

// errGkmOtherLog, with the alarm once the wait for the repo's keys has ended, or at once where gkm serves a group of the
// repo whose form carries no ladder: see the coming row. Whether a form that carries one may take the records along
// adoptReformInFlow judges. The caller holds the group's flow.
func (self *gkmGroupManager) refuseOtherLog(ctx context.Context, state GkmAuthView, newest *gkmHeldGeneration) error {
	if state.Repo(self.repoId) == nil || self.ownMoveBrings() {
		// a repo of the other log alone is nothing to follow here, and this device's own move needs nobody's word
		return errGkmOtherLog
	}
	if self.noteOtherLog(gkmStateLog(state)) {
		self.followOtherLog()
		if self.otherLogOnItsWay(ctx) {
			// gkm may have taken the rest of the wait to answer
			if _, waits := self.otherLogEnds(); waits {
				return errGkmOtherLog
			}
		}
	}
	return self.alarmOtherLog(state, newest)
}

// Whether a move of this device's own names the repo and has not ended: see the moving row.
func (self *gkmGroupManager) ownMoveBrings() bool {
	ownMove := self.client.args.OwnMove
	return ownMove != nil && ownMove(self.repoId)
}

// Whether gkm says nothing against the repo's keys being on their way: no answer, no group yet, or a form that says it
// carries a ladder. Its word, which only an ended wait goes past.
func (self *gkmGroupManager) otherLogOnItsWay(ctx context.Context) bool {
	form, err := self.client.serviceForm(ctx, self.repoId, Id{})
	if err != nil || form == nil {
		return true
	}
	body := &protocol.GroupForm{}
	return proto.Unmarshal(form.GetBody(), body) == nil && len(body.GetMoved()) != 0
}

// errGkmOtherLog, with an alarm the first time this process comes to one under state's log for a repo that state holds
// and no move of this device's own is about: this device goes on reading what it kept of the repo and follows it no
// further.
func (self *gkmGroupManager) alarmOtherLog(state GkmAuthView, newest *gkmHeldGeneration) error {
	log := string(gkmStateLog(state))
	first := state.Repo(self.repoId) != nil && !self.ownMoveBrings() && func() bool {
		self.otherLogLock.Lock()
		defer self.otherLogLock.Unlock()
		if self.otherLogAlarmed[log] {
			return false
		}
		if self.otherLogAlarmed == nil {
			self.otherLogAlarmed = map[string]bool{}
		}
		self.otherLogAlarmed[log] = true
		return true
	}()
	if first {
		self.client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: Id(newest.generation.Rotate.GetGroupId()),
			Generation: newest.generation.Rotate.GetGeneration(), SidecarId: self.client.args.SidecarId,
			Reason: GkmRefusalLog, Detail: "this device's keys of the repo are of another log",
		})
	}
	return errGkmOtherLog
}

// How long the refusal of a repo's records under one log may go without the alarm.
type gkmOtherLogWait struct {
	// A_0 of the log they were refused under
	log []byte
	// the latest refusal, and when the wait ends
	latest, ends time.Time
}

// What is left of the wait at now, nothing where it is over or the clock was set back since the latest refusal, which
// leaves unknown how much of it has passed. The least that either reading of the time says: only one that never goes back
// tells a set-back while this process runs, and only the computer's clock counts its sleep.
func (self *gkmOtherLogWait) left(now time.Time) time.Duration {
	if now.Before(self.latest) {
		return 0
	}
	return max(0, min(self.ends.Sub(now), self.ends.Round(0).Sub(now.Round(0))))
}

// The keychain name of the wait's record: the version, the log's A_0, the latest refusal's time and what was left then.
func gkmOtherLogWaitRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "log-wait")
}

const gkmOtherLogWaitByteCount = 1 + sha256.Size + 8 + 8

// Notes a refusal of the repo's records under log now, and answers whether the alarm still waits. A wait whose record
// can't be read or kept is over, so that the alarm never hangs on it.
func (self *gkmGroupManager) noteOtherLog(log []byte) bool {
	client := self.client
	now := client.deviceClock.Now()
	self.otherLogLock.Lock()
	defer self.otherLogLock.Unlock()
	if self.otherLogAlarmed[string(log)] {
		return false
	}
	if self.otherLogWait == nil || !bytes.Equal(self.otherLogWait.log, log) {
		left, err := self.keptOtherLogWait(log, now)
		if err != nil {
			left = 0
		}
		self.otherLogWait = &gkmOtherLogWait{log: bytes.Clone(log), latest: now, ends: now.Add(left)}
	}
	wait := self.otherLogWait
	left := wait.left(now)
	if 0 < left {
		record := append([]byte{gkmRecordVersion}, wait.log...)
		record = binary.BigEndian.AppendUint64(record, uint64(now.UnixMilli()))
		record = binary.BigEndian.AppendUint64(record, uint64(left.Milliseconds()))
		if err := self.putOtherLogWait(record); err != nil {
			left = 0
		}
	}
	wait.latest, wait.ends = now, now.Add(left)
	return 0 < left
}

// Keeps the wait's record, unless the repo was shredded.
func (self *gkmGroupManager) putOtherLogWait(record []byte) error {
	defer lockGkmRepoRecords(self.repoId)()
	if err := self.client.records.checkForgotten(self.repoId); err != nil {
		return err
	}
	return self.client.args.Secrets.Put(gkmOtherLogWaitRecordName(self.repoId), record)
}

// What the keychain says is left of the wait under log at now, the whole of it where it keeps none under log.
func (self *gkmGroupManager) keptOtherLogWait(log []byte, now time.Time) (time.Duration, error) {
	whole := self.client.settings.OtherLogWait
	record, err := self.client.getRecord(gkmOtherLogWaitRecordName(self.repoId))
	switch {
	case errors.Is(err, ErrGkmKeyMissing):
		return whole, nil
	case err != nil:
		return 0, err
	case len(record) != gkmOtherLogWaitByteCount || record[0] != gkmRecordVersion:
		return 0, fmt.Errorf("%w: the wait for a repo's keys", ErrGkmMalformed)
	case !bytes.Equal(record[1:1+sha256.Size], log):
		return whole, nil
	}
	times := record[1+sha256.Size:]
	latest := time.UnixMilli(int64(binary.BigEndian.Uint64(times)))
	left := time.Duration(min(binary.BigEndian.Uint64(times[8:]), uint64(max(0, whole.Milliseconds())))) * time.Millisecond
	kept := &gkmOtherLogWait{latest: latest, ends: latest.Add(left)}
	return kept.left(now), nil
}

// When the wait ends, and whether it still stands with the alarm to come.
func (self *gkmGroupManager) otherLogEnds() (ends time.Time, waits bool) {
	now := self.client.deviceClock.Now()
	self.otherLogLock.Lock()
	defer self.otherLogLock.Unlock()
	if self.otherLogWait == nil || self.otherLogAlarmed[string(self.otherLogWait.log)] {
		return time.Time{}, false
	}
	return self.otherLogWait.ends, 0 < self.otherLogWait.left(now)
}

// Drops the wait and its record: the records were taken along into state's log.
func (self *gkmGroupManager) dropOtherLogWait() error {
	self.otherLogLock.Lock()
	defer self.otherLogLock.Unlock()
	self.otherLogWait = nil
	return self.client.args.Secrets.Delete(gkmOtherLogWaitRecordName(self.repoId))
}

const (
	// The hint work kind of the wait's follow-up, one at a time a repo.
	gkmHintWorkOtherLog = "other-log"
	// The follow-up looks at gkm once in the last of this many parts of the wait.
	gkmOtherLogWaitPartCount = 10
)

// Ends the wait with no flow of anybody's: a sync shortly before its end takes keys that came and whose hint was lost, and
// at the end the alarm comes by what this device keeps, so a gkm that holds the sync up holds nothing back. A refusal under
// another log meanwhile has its own end, which it goes on to. None without hints attached, where the caller's syncs ask.
func (self *gkmGroupManager) followOtherLog() {
	client := self.client
	ctx := func() context.Context {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		return client.hintsCtx
	}()
	if ctx == nil {
		return
	}
	client.hintTask(ctx, gkmHintWorkOtherLog, self.repoId, func() {
		for {
			ends, waits := self.otherLogEnds()
			if !waits {
				return
			}
			if gkmWaitUntil(ctx, client.deviceClock, ends.Add(-client.settings.OtherLogWait/gkmOtherLogWaitPartCount)) != nil ||
				!client.runHintItem(ctx, func() { self.syncOtherLog(ctx, ends) }) ||
				gkmWaitUntil(ctx, client.deviceClock, ends) != nil ||
				!client.runHintItem(ctx, self.endOtherLog) {
				return
			}
		}
	})
}

// The follow-up's sync, cut at ends.
func (self *gkmGroupManager) syncOtherLog(ctx context.Context, ends time.Time) {
	if _, waits := self.otherLogEnds(); !waits {
		return
	}
	client := self.client
	syncCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := ClockAfterFuncAt(client.deviceClock, ends, cancel)
	defer stop()
	client.logFlowError("other log", client.SyncRepo(syncCtx, self.repoId))
}

// The alarm at the end of the wait, by this device's own records and state alone. It takes no flow lock, which a flow that
// waits for gkm may hold for as long as gkm likes. A wait it ends with no alarm, the state gone on to another log or not
// to be read, is judged again by the next flow, from the kept time.
func (self *gkmGroupManager) endOtherLog() {
	client := self.client
	log := func() []byte {
		now := client.deviceClock.Now()
		self.otherLogLock.Lock()
		defer self.otherLogLock.Unlock()
		if self.otherLogWait == nil || 0 < self.otherLogWait.left(now) {
			return nil
		}
		return self.otherLogWait.log
	}()
	if log == nil {
		return
	}
	state, err := client.keyState(self.repoId)
	if err == nil && bytes.Equal(gkmStateLog(state), log) {
		standing, newest, judgeErr := self.judgeRecordsLog(state)
		if err = judgeErr; err == nil && standing == gkmRecordsOfOther {
			self.alarmOtherLog(state, newest)
		}
	}
	client.logFlowError("the wait for another log's keys", err)
}

// Whether forms verified at state may take the repo's records along: one that carries another log's ladder only where
// the records are of that log, and any other only where they are of state's. carried holds the forms of the walk that
// carry one, the nearest to this device's group last. Records with no log named go with either, as their ladder still
// has to match the form's.
func (self *gkmGroupManager) checkFormLog(ctx context.Context, state GkmAuthView, carried []*gkmVerifiedForm) error {
	if len(carried) == 0 {
		return self.checkRecordsLog(ctx, state)
	}
	named, err := self.client.recordsLog(self.repoId)
	if err != nil || named == nil || bytes.Equal(named, carried[len(carried)-1].moved.SourceGenesis[:]) {
		return err
	}
	newest, err := self.client.newestHeldGeneration(self.repoId)
	if err != nil {
		return err
	}
	return self.alarmOtherLog(state, newest)
}

// Whether form's signer may take this device's keys to the log form is in, by the log they are of: the signer signed
// with the key it was admitted with there, and at the newest state this device verified of it the signer may form the
// repo's group, or is this device, which stands there. One removed there counts no more, whenever it signed. It answers
// that state.
// Where this device keeps no state of that log it takes only a form it signed itself (owner decision 1263), and
// answers a nil state. ErrGkmNotWriter or ErrGkmNoRepo for any other.
func (self *GkmGroupClient) checkCarrier(repoId Id, form *gkmVerifiedForm) (GkmAuthView, error) {
	var source GkmAuthView
	if self.args.SourceAuth != nil {
		source = self.args.SourceAuth(form.moved.SourceGenesis[:])
	}
	own := form.signerId == self.args.SidecarId
	if source == nil {
		if !own || len(self.args.IdentityPublicKey) == 0 {
			return nil, fmt.Errorf("%w: a carried ladder from a log this device keeps no state of", ErrGkmNotWriter)
		}
		return nil, form.signedBy(self.args.IdentityPublicKey)
	}
	if log := gkmStateLog(source); log != nil && !bytes.Equal(log, form.moved.SourceGenesis[:]) {
		return nil, fmt.Errorf("%w: a state of another log than the carried ladder's", ErrGkmAuthOffChain)
	}
	publicKey, err := GkmIdentityKeys(source)(form.signerId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGkmNotWriter, err)
	}
	if err := form.signedBy(publicKey); err != nil {
		return nil, err
	}
	return source, self.carrierAllowed(source, repoId, form.signerId)
}

// Whether the sidecar may take the repo's keys out of the log that source is a state of: as one that may form the repo's
// group there, or as this device, which stands there. ErrGkmNotWriter or ErrGkmNoRepo for any other.
func (self *GkmGroupClient) carrierAllowed(source GkmAuthView, repoId Id, carrierId Id) error {
	if carrierId == self.args.SidecarId && gkmRowStanding(source.SidecarRow(carrierId)) {
		return nil
	}
	return GkmFormSignerAllowed(source, repoId, carrierId)
}

// ErrGkmNotWriter unless publicKey verifies the form.
func (self *gkmVerifiedForm) signedBy(publicKey []byte) error {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.signedBytes, signed); err != nil {
		return fmt.Errorf("%w: a GroupForm", ErrGkmMalformed)
	}
	if err := bridge.VerifySigned(signed, gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, bridge.SignedKeyAlgSigning, publicKey); err != nil {
		return fmt.Errorf("%w: %w", ErrGkmNotWriter, err)
	}
	return nil
}

// checkCarrier for a form gkm serves for a group this device reads, before it is kept: a device that holds a generation
// the form's ladder reaches takes the form as it takes one that moves its pins, unless it kept that very form already. A
// device that holds none takes the ladder from the new log, and has nothing of the old one to give. A refusal is
// alarmed.
func (self *GkmGroupClient) checkServedCarrier(repoId Id, form *gkmVerifiedForm) error {
	if form.moved == nil {
		return nil
	}
	if kept, err := self.adoptedForm(repoId); err != nil || kept != nil && bytes.Equal(kept.signedBytes, form.signedBytes) {
		return err
	}
	names, err := self.args.Secrets.List(gkmRepoRecordName(repoId, "gen/"))
	if err != nil {
		return err
	}
	// 20-digit names sort as numbers
	if len(names) == 0 || gkmGenerationRecordName(repoId, form.generation) < names[0] {
		return nil
	}
	_, err = self.checkCarrier(repoId, form)
	if errors.Is(err, ErrGkmNotWriter) || errors.Is(err, ErrGkmNoRepo) {
		return self.refuseForm(repoId, form, gkmRefuse(GkmRefusalSigner, gkmCarrierRefusal))
	}
	return err
}

// The detail of an alarm for a carried form checkCarrier refuses.
const gkmCarrierRefusal = "a carried ladder whose signer this device can't hold to the log it comes from"
