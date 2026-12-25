//go:build !ios_extension && !sidecar_http

// What a Go app did (DESIGN-COMPUTE.md §58.6, §58.7; WASM-7): each act outward leaves a mark on this device before its
// effect, and an entry in the record after it.
//
// The mark is the same guard against doing something twice that an agent's act has (harness_act_mark.go): an act that
// was begun and never settled may have been done, because the app closed or the answer was lost. It belongs to the Go
// app and not to one run or one file, so it outlives a crash, a restart and a rebuild. While one stands open, the next
// act of its kind is decided by a person, who is told of the open one (approval_earlier_act.go): the same act if there
// is one, else the newest of the kind. Its run is tainted first, so that a mail to members, which passes no gate
// otherwise, asks too. The person's yes settles the act that they were told of, and no other.
//
// A mark that can't be written stops the act. A mark holds the act's digest, never its text. The entry holds no content
// either: the call, what it was about, how it went, the Go app and its file.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How an act went.
const (
	GoAppActDone    = "done"
	GoAppActRefused = "refused"
	GoAppActWaiting = "waiting"
	GoAppActFailed  = "failed"
	// it may have been done
	GoAppActUncertain = "uncertain"
)

// The marks' directory and file class in the network's local store.
const (
	goAppLocalDirectory = "go-apps"
	goAppLocalClass     = "go-app"
)

// One act that was begun and isn't settled.
type goAppActMark struct {
	ActId  Id     `json:"act"`
	Kind   string `json:"kind"`
	Sha256 string `json:"sha256"`
	Millis int64  `json:"millis"`
	// the approval that it was begun under, nil for none
	ApprovalId *Id `json:"approval,omitempty"`
	// the open act that the person was told of when they let this one go: settled with it
	Settles *Id `json:"settles,omitempty"`
	// it ended, and its answer didn't say whether it was done
	Uncertain bool `json:"uncertain,omitempty"`
}

// What the person is told of it beside an act of this digest, nil for no mark.
func (self *goAppActMark) earlier(digest string) *ApprovalEarlierAct {
	if self == nil {
		return nil
	}
	earlier := &ApprovalEarlierAct{Began: time.UnixMilli(self.Millis), Same: self.Sha256 == digest,
		Evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT}
	if self.Uncertain {
		earlier.Evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	}
	if self.ApprovalId != nil {
		// the same act asked for again in its own run is a retry, which answers with what became of the first
		earlier.approvalId = *self.ApprovalId
	}
	return earlier
}

// The open acts of one Go app on this device. Safe for concurrent use.
type goAppActs struct {
	store SidecarStore
	clock Clock
	name  string

	stateLock sync.Mutex
	loaded    bool
	open      []*goAppActMark
	// those that were begun here and haven't ended yet, which nobody has to doubt: a program may have two on their way
	underWayIds map[Id]bool
}

// The name of a Go app's own files in the local store and the vault, from its key, which holds a path.
func goAppFileName(appKey string) string {
	return goAppDigest("go app", appKey)[:32]
}

// Opens one Go app's marks on this device; they are read at the first act.
func newGoAppActs(localStore SidecarStore, clock Clock, appKey string) (*goAppActs, error) {
	store, err := localStore.Directory(goAppLocalDirectory, goAppLocalClass)
	if err != nil {
		return nil, err
	}
	return &goAppActs{store: store, clock: clock, name: "acts-" + goAppFileName(appKey), underWayIds: map[Id]bool{}}, nil
}

// Reads what stands open, once. The caller holds the lock. A file that doesn't read stops every act: what may have been
// done isn't known then.
func (self *goAppActs) loadWithLock() error {
	if self.loaded {
		return nil
	}
	data, err := readGoAppLocalFile(self.store, self.name)
	if err != nil {
		return err
	}
	if data != nil {
		if err := json.Unmarshal(data, &self.open); err != nil {
			return errors.Join(ErrGoAppStoreInvalid, err)
		}
	}
	self.loaded = true
	return nil
}

// Writes the marks that stand open and takes them on once they are on the disk. The caller holds the lock.
func (self *goAppActs) saveWithLock(open []*goAppActMark) error {
	data, err := json.Marshal(open)
	if err != nil {
		return err
	}
	if err := writeGoAppLocalFile(self.store, self.name, data); err != nil {
		return err
	}
	self.open = open
	return nil
}

// The open act that one of this kind and digest may repeat, nil for none: the newest that is the same, else the newest
// of the kind, since a program that asks again may word it anew.
func (self *goAppActs) openFor(act *goAppActKind) (*goAppActMark, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	var found *goAppActMark
	for _, mark := range slices.Backward(self.open) {
		if mark.Kind != act.kind || self.underWayIds[mark.ActId] {
			continue
		}
		if mark.Sha256 == act.digest {
			return mark, nil
		}
		if found == nil {
			found = mark
		}
	}
	return found, nil
}

// Notes that an act begins next, durable when this returns. approvalId is the person's approval of it, nil for none yet,
// and told the open act that they were told of with it, nil for none.
func (self *goAppActs) begin(act *goAppActKind, approvalId *Id, told *goAppActMark) (Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return Id{}, err
	}
	mark := &goAppActMark{ActId: NewId(), Kind: act.kind, Sha256: act.digest, Millis: self.clock.Now().UnixMilli(), ApprovalId: approvalId}
	if told != nil {
		mark.Settles = &told.ActId
	}
	if err := self.saveWithLock(append(slices.Clone(self.open), mark)); err != nil {
		return Id{}, err
	}
	self.underWayIds[mark.ActId] = true
	return mark.ActId, nil
}

// The act ended without an answer that says whether it was done.
func (self *goAppActs) doubt(actId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.underWayIds, actId)
	open := slices.Clone(self.open)
	for i, mark := range open {
		if mark.ActId == actId {
			// the old one may be in a caller's hands
			doubted := *mark
			doubted.Uncertain = true
			open[i] = &doubted
		}
	}
	return self.saveWithLock(open)
}

// The act's end is known. told is the open act that a person decided on with this one, nil for none: it is settled too,
// and so is each that they were told of before, when they let that one go.
func (self *goAppActs) settle(actId Id, told *goAppActMark) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.underWayIds, actId)
	settledIds := map[Id]bool{actId: true}
	for next := told; next != nil; {
		settledIds[next.ActId] = true
		settles := next.Settles
		next = nil
		for _, mark := range self.open {
			if settles != nil && mark.ActId == *settles && !settledIds[mark.ActId] {
				next = mark
			}
		}
	}
	return self.saveWithLock(slices.DeleteFunc(slices.Clone(self.open), func(mark *goAppActMark) bool { return settledIds[mark.ActId] }))
}

// One of this device's own files, nil where there is none.
func readGoAppLocalFile(store SidecarStore, name string) ([]byte, error) {
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Replaces one of this device's own files whole.
func writeGoAppLocalFile(store SidecarStore, name string, data []byte) error {
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// What an act that a person is asked about names, for its mark: its kind and its digest.
type goAppActKind struct {
	kind   string
	digest string
}

// The act before this one that may have been done without anybody knowing, nil for none. The run is tainted from then on,
// so that the next one goes to the person alone.
func (self *goAppRun) doubts(ctx context.Context, act *goAppActKind) (*goAppActMark, error) {
	open, err := self.acts.openFor(act)
	if err == nil && open != nil {
		err = self.taint(ctx, RunTaintActUnknown)
	}
	if err != nil {
		return nil, newGoAppError(GoAppCodeFailed, "the app couldn't look up what this Go app did before", err)
	}
	return open, nil
}

// Does one act outward: attempt passes the gate and has the effect, and is made again once the person decided on what it
// waits for. It hands the gate what may already have been done, nil for nothing. marked is nil for an act that asking
// twice does once.
func (self *goAppRun) outward(ctx context.Context, request *goAppRequest, need *goAppNeed, marked *goAppActKind, attempt func(earlier *ApprovalEarlierAct) error) error {
	if marked == nil {
		err := self.approved(ctx, need, func(*Id) error { return attempt(nil) })
		self.recordAct(request.name(), need.name, goAppOutcomeOf(err), "")
		return err
	}
	// the open act that this one may repeat, which stays until the person decided, though another act settles it meanwhile
	var open *goAppActMark
	err := self.approved(ctx, need, func(approvalId *Id) error {
		// what the person was told of when they decided: nothing at the first attempt, which is before that
		told := open
		if open == nil {
			var err error
			if open, err = self.doubts(ctx, marked); err != nil {
				return err
			}
		}
		actId, err := self.acts.begin(marked, approvalId, told)
		if err != nil {
			return newGoAppError(GoAppCodeFailed, "the app couldn't note the act, so it wasn't done", err)
		}
		err = attempt(open.earlier(marked.digest))
		if !goAppActIsKnown(err) {
			// a mark that keeps no word of this still stands, and says that the act began
			_ = self.acts.doubt(actId)
			return newGoAppError(GoAppCodeUncertain, "it isn't certain whether this was done", err)
		}
		settled := open
		if err != nil {
			settled = nil
		}
		if settleErr := self.acts.settle(actId, settled); settleErr != nil && err == nil {
			// it was done. The mark stands, so the next one asks
			self.log.note("the app couldn't note that " + request.name() + " was done")
		}
		return err
	})
	self.recordAct(request.name(), need.name, goAppOutcomeOf(err), "")
	return err
}

// Whether an attempt's end says what became of it: it was done, or it was refused before anything happened. Every other
// error may have come after the effect.
func goAppActIsKnown(err error) bool {
	pending := &ApprovalPendingError{}
	failed := &GoAppError{}
	switch {
	case err == nil, errors.As(err, &pending):
		return true
	case errors.As(err, &failed):
		return failed.Code != GoAppCodeUncertain && failed.Code != GoAppCodeFailed
	case errors.Is(err, ErrMailSendUncertain), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return false
	}
	return errors.Is(err, ErrApprovalDenied) || errors.Is(err, ErrApprovalExpired) || errors.Is(err, ErrApprovalCancelled) ||
		errors.Is(err, ErrApprovalRefused) || errors.Is(err, ErrSidecarGateDenied) || errors.Is(err, ErrMailSendInvalid) ||
		errors.Is(err, ErrMailSendFromRefused)
}

// An act's error as the record and a page name it.
func goAppOutcomeOf(err error) string {
	failed := &GoAppError{}
	switch {
	case err == nil:
		return GoAppActDone
	case errors.As(err, &failed) && failed.Code == GoAppCodeUncertain:
		return GoAppActUncertain
	case errors.As(err, &failed) && failed.Code == GoAppCodeRefused, errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrSidecarGateDenied):
		return GoAppActRefused
	}
	return GoAppActFailed
}

// One act as a page shows it.
type GoAppAct struct {
	Key      string `json:"key"`
	AtMillis int64  `json:"at_millis"`
	Area     string `json:"area"`
	Call     string `json:"call"`
	Thing    string `json:"thing"`
	Outcome  string `json:"outcome"`
}

// The most acts that a page shows beside the record.
const goAppActShownCount = 20

// Writes an act into the record and the page's few. A record that takes nothing now keeps it in its spool; one that
// fails says so in the app's log, since the act was done either way.
func (self *goAppRun) recordAct(call string, thing string, outcome string, note string) {
	now := self.clock.Now().UnixMilli()
	area, _, _ := strings.Cut(call, ".")
	self.log.act(&GoAppAct{Key: NewId().String(), AtMillis: now, Area: area, Call: call, Thing: thing, Outcome: outcome})
	input, err := json.Marshal(&struct {
		App     string `json:"app"`
		Sha256  string `json:"sha256"`
		Thing   string `json:"thing,omitempty"`
		Outcome string `json:"outcome"`
		Note    string `json:"note,omitempty"`
	}{App: self.name, Sha256: self.sha256, Thing: thing, Outcome: outcome, Note: note})
	if err != nil {
		return
	}
	runId, agentId := self.harness.Id(), self.harness.AgentId()
	draft := &RecordDraft{Kind: RecordKindToolCall, Source: RecordSourceObserved, RunId: &runId, Body: &protocol.ToolCallBody{
		ToolName: GoAppRunHarnessName + "/" + call, ToolClass: 5, Input: input, StartedMillis: now, EndedMillis: now,
	}}
	if self.agent != nil {
		draft.AgentId = &agentId
	}
	if err := self.network.record(draft); err != nil {
		self.log.note("the record didn't take " + call)
	}
}
