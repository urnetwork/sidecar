// What keeps this device's record entries from evs, said where a person or an operator looks (RECORD.md section 5.3).
//
// A push that fails goes again by itself, and so does a drain of the spool, a read of this writer's own stream, the
// filing of an author's vault, the taking in of other devices' deposits, the notice of a request and the read of its
// answer. Each of them can go on failing, or the loop can stand at one step, and whoever waits for an entry, a person
// for the card of a request above all, sees nothing. So the writer notes here what fails and since
// when: once something has held entries for HoldNoticeAfter the log says it with its reason, again each
// HoldNoticeInterval while it lasts, and once more as it ends; `ur status` shows what holds them now.
//
// A reason is an error's words on one line, cut to HoldReasonByteCount, with every address's query left out, since a
// presigned address carries its signature there.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The step of an entry's way to evs that is held.
type RecordHoldStep string

const (
	// drafts wait unsealed in the spool
	RecordHoldSeal RecordHoldStep = "seal"
	// drafts wait for their author's vault, which this device files
	RecordHoldVault RecordHoldStep = "vault"
	// sealed entries wait for a push or a deposit that commits, or for this writer's own stream to be read first
	RecordHoldPush RecordHoldStep = "push"
	// other devices' deposits wait to be taken into this writer's own stream of the log
	RecordHoldIngest RecordHoldStep = "ingest"
	// requests wait for the notices that tell their approvers of them
	RecordHoldNotice RecordHoldStep = "notice"
	// requests wait for a read of the log that finds their answers
	RecordHoldAnswer RecordHoldStep = "answer"
	// the push loop stands at one step and comes to nothing else
	RecordHoldLoop RecordHoldStep = "loop"
)

// What a hold keeps back, in the words the log and `ur status` show.
func (self RecordHoldStep) words() string {
	switch self {
	case RecordHoldSeal:
		return "entries wait to be sealed"
	case RecordHoldVault:
		return "entries wait for their author's vault"
	case RecordHoldPush:
		return "entries wait to be sent"
	case RecordHoldIngest:
		return "deposits wait to be taken in"
	case RecordHoldNotice:
		return "requests wait for the notices of them"
	case RecordHoldAnswer:
		return "requests wait for a read of their answers"
	}
	return "entries wait for the push loop"
}

// One thing that keeps entries back now.
type RecordHold struct {
	Step RecordHoldStep `json:"step"`
	// The log whose entries wait, nil where the hold is not one log's.
	LogId *Id `json:"log_id,omitempty"`
	// Why, as the newest attempt failed: nothing secret.
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

// The hold on one line.
func (self *RecordHold) String() string {
	of := ""
	if self.LogId != nil {
		of = " in log " + self.LogId.String()
	}
	return fmt.Sprintf("%s%s since %s: %s", self.Step.words(), of, self.Since.UTC().Format(time.RFC3339), self.Reason)
}

// What tells one hold from another: the step that waits, and the log, the zero id where the hold is not one log's.
type recordHoldKey struct {
	step  RecordHoldStep
	logId Id
}

// One hold as kept, with when the log last said it, zero for not yet.
type recordHeld struct {
	hold     RecordHold
	saidTime time.Time
}

// The holds of one device's record. The Sidecar keeps them, so its status reads them without opening a record.
type recordHolds struct {
	stateLock sync.Mutex
	holds     map[recordHoldKey]*recordHeld
	// the loop's pass, when it began and the step it is at
	passStep  string
	passSince time.Time
	passSaid  bool
}

var recordHoldQuery = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(://[^\s"'?]*)\?[^\s"']*`)
})

// err as a hold's reason: see the file's header.
func recordHoldReason(err error, byteCount int) string {
	reason := strings.Join(strings.Fields(recordHoldQuery().ReplaceAllString(err.Error(), "$1")), " ")
	if len(reason) <= byteCount {
		return reason
	}
	cut := max(byteCount, 0)
	for 0 < cut && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut] + "..."
}

// Notes that step failed with err, logId its log or zero, and answers the line the log is to say now, empty for none.
func (self *recordHolds) note(step RecordHoldStep, logId Id, err error, now time.Time, settings *SidecarRecordSettings) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := recordHoldKey{step: step, logId: logId}
	held := self.holds[key]
	if held == nil {
		held = &recordHeld{hold: RecordHold{Step: step, Since: now}}
		if logId != (Id{}) {
			held.hold.LogId = &logId
		}
		if self.holds == nil {
			self.holds = map[recordHoldKey]*recordHeld{}
		}
		self.holds[key] = held
	}
	held.hold.Reason = recordHoldReason(err, settings.HoldReasonByteCount)
	if now.Sub(held.hold.Since) < settings.HoldNoticeAfter || !held.saidTime.IsZero() && now.Sub(held.saidTime) < settings.HoldNoticeInterval {
		return ""
	}
	held.saidTime = now
	return held.hold.String()
}

// Notes that step went, and answers the line the log is to say now: only the end of a hold it had said.
func (self *recordHolds) clear(step RecordHoldStep, logId Id, now time.Time) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := recordHoldKey{step: step, logId: logId}
	held := self.holds[key]
	delete(self.holds, key)
	if held == nil || held.saidTime.IsZero() {
		return ""
	}
	return fmt.Sprintf("what held entries for %s has ended: %s", now.Sub(held.hold.Since).Round(time.Second), held.hold.Reason)
}

// Drops step's holds of every log but logIds, which this device has nothing to do with any more.
func (self *recordHolds) keepLogs(step RecordHoldStep, logIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	maps.DeleteFunc(self.holds, func(key recordHoldKey, _ *recordHeld) bool {
		return key.step == step && !slices.Contains(logIds, key.logId)
	})
}

// Begins a pass of the push loop.
func (self *recordHolds) beginPass(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.passStep, self.passSince, self.passSaid = "starting", now, false
}

// Names the step the pass is at, in words.
func (self *recordHolds) atStep(step string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.passSince.IsZero() {
		self.passStep = step
	}
}

// Ends the pass, and answers the line the log is to say now: only the end of a pass it had said.
func (self *recordHolds) endPass(now time.Time) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	since, said, step := self.passSince, self.passSaid, self.passStep
	self.passSince, self.passSaid = time.Time{}, false
	if !said {
		return ""
	}
	return fmt.Sprintf("the push loop goes on after %s, last at %s", now.Sub(since).Round(time.Second), step)
}

// The pass as a hold where it began HoldNoticeAfter ago or longer. The caller holds stateLock.
func (self *recordHolds) passHoldWithLock(now time.Time, settings *SidecarRecordSettings) *RecordHold {
	if self.passSince.IsZero() || now.Sub(self.passSince) < settings.HoldNoticeAfter {
		return nil
	}
	return &RecordHold{Step: RecordHoldLoop, Reason: "it is still at " + self.passStep, Since: self.passSince}
}

// The line the log is to say of a pass that has not ended, once each pass.
func (self *recordHolds) passLine(now time.Time, settings *SidecarRecordSettings) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hold := self.passHoldWithLock(now, settings)
	if hold == nil || self.passSaid {
		return ""
	}
	self.passSaid = true
	return hold.String()
}

// What has held entries for HoldNoticeAfter or longer, the oldest first.
func (self *recordHolds) list(now time.Time, settings *SidecarRecordSettings) []RecordHold {
	if settings == nil || settings.HoldNoticeAfter <= 0 {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var holds []RecordHold
	for _, held := range self.holds {
		if settings.HoldNoticeAfter <= now.Sub(held.hold.Since) {
			hold := held.hold
			if hold.LogId != nil {
				logId := *hold.LogId
				hold.LogId = &logId
			}
			holds = append(holds, hold)
		}
	}
	if hold := self.passHoldWithLock(now, settings); hold != nil {
		holds = append(holds, *hold)
	}
	slices.SortFunc(holds, func(a RecordHold, b RecordHold) int {
		return cmp.Or(a.Since.Compare(b.Since), cmp.Compare(a.String(), b.String()))
	})
	return holds
}

// Notes err as what holds step now, and says it in the log once it is due. A writer that ends, and a locked store,
// which the device's own state tells of, hold nothing.
func (self *recordWriter) noteHold(ctx context.Context, step RecordHoldStep, logId Id, err error) {
	if err == nil || ctx.Err() != nil || errors.Is(err, ErrSidecarStoreLocked) || self.settings.HoldNoticeAfter <= 0 {
		return
	}
	if line := self.holds.note(step, logId, err, self.clock.Now(), self.settings); line != "" {
		self.log.Warningf("[record]%s", line)
	}
}

// Notes that step went.
func (self *recordWriter) clearHold(step RecordHoldStep, logId Id) {
	if line := self.holds.clear(step, logId, self.clock.Now()); line != "" {
		self.log.Infof("[record]%s", line)
	}
}

// Notes how a try of step ended.
func (self *recordWriter) noteStep(ctx context.Context, step RecordHoldStep, logId Id, err error) {
	if err == nil {
		self.clearHold(step, logId)
		return
	}
	self.noteHold(ctx, step, logId, err)
}

// Begins a pass of the loop, which the log names where it stands HoldNoticeAfter long, and answers what ends it.
func (self *recordWriter) beginPass() func() {
	if self.settings.HoldNoticeAfter <= 0 {
		return func() {}
	}
	now := self.clock.Now()
	self.holds.beginPass(now)
	stop := ClockAfterFuncAt(self.clock, now.Add(self.settings.HoldNoticeAfter), func() {
		if line := self.holds.passLine(self.clock.Now(), self.settings); line != "" {
			self.log.Warningf("[record]%s", line)
		}
	})
	return func() {
		stop()
		if line := self.holds.endPass(self.clock.Now()); line != "" {
			self.log.Infof("[record]%s", line)
		}
	}
}

// Names what the loop's pass does now.
func (self *recordWriter) atStep(step string) {
	self.holds.atStep(step)
}
