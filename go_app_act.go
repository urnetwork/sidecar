//go:build !ios_extension && !sidecar_http

// What a Go app did (DESIGN-COMPUTE.md §58.6, §58.7; WASM-7): each act outward leaves a mark on this device before its
// effect, and an entry in the record after it.
//
// The mark is the same guard against doing something twice that an agent's act has (harness_act_mark.go): an act that
// was begun and never settled may have been done, because the app closed or the answer was lost. It belongs to the Go
// app and not to one run or one file, so it outlives a crash, a restart and a rebuild. While one stands open, the next
// act of its kind is decided by a person: its run is tainted first, so no standing grant and no approved recipient
// lets it go. The person's yes to that next act settles the ones before it.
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
}

// The open acts of one Go app on this device. Safe for concurrent use.
type goAppActs struct {
	store SidecarStore
	clock Clock
	name  string

	stateLock sync.Mutex
	loaded    bool
	open      []*goAppActMark
}

// The name of a Go app's own files in the local store and the vault, from its key, which holds a path.
func goAppFileName(appKey string) string {
	return goAppDigest("go app", appKey)[:32]
}

func newGoAppActs(localStore SidecarStore, clock Clock, appKey string) (*goAppActs, error) {
	store, err := localStore.Directory(goAppLocalDirectory, goAppLocalClass)
	if err != nil {
		return nil, err
	}
	return &goAppActs{store: store, clock: clock, name: "acts-" + goAppFileName(appKey)}, nil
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

// Whether an act of that kind may have been done and nobody knows.
func (self *goAppActs) isOpen(kind string) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, err
	}
	return slices.ContainsFunc(self.open, func(mark *goAppActMark) bool { return mark.Kind == kind }), nil
}

// Notes that an act begins next, durable when this returns.
func (self *goAppActs) begin(kind string, digest string) (Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return Id{}, err
	}
	mark := &goAppActMark{ActId: NewId(), Kind: kind, Sha256: digest, Millis: self.clock.Now().UnixMilli()}
	return mark.ActId, self.saveWithLock(append(slices.Clone(self.open), mark))
}

// The act's end is known. With whole, a person decided on it having been asked because others stood open, so those are
// settled with it.
func (self *goAppActs) settle(actId Id, whole bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kind := ""
	for _, mark := range self.open {
		if mark.ActId == actId {
			kind = mark.Kind
		}
	}
	return self.saveWithLock(slices.DeleteFunc(slices.Clone(self.open), func(mark *goAppActMark) bool {
		return mark.ActId == actId || whole && mark.Kind == kind
	}))
}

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

// Whether an act of the kind may have been done without anybody knowing. The run is tainted from then on, so that the next
// one goes to the person alone.
func (self *goAppRun) doubts(ctx context.Context, kind string) (bool, error) {
	open, err := self.acts.isOpen(kind)
	if err == nil && open {
		err = self.taint(ctx, RunTaintActUnknown)
	}
	if err != nil {
		return false, newGoAppError(GoAppCodeFailed, "the app couldn't look up what this Go app did before", err)
	}
	return open, nil
}

// Does one act outward: attempt passes the gate and has the effect, and is made again once the person decided on what it
// waits for. marked is nil for an act that asking twice does once.
func (self *goAppRun) outward(ctx context.Context, request *goAppRequest, need *goAppNeed, marked *goAppActKind, attempt func() error) error {
	if marked == nil {
		err := self.approved(ctx, need, attempt)
		self.recordAct(request.name(), need.name, goAppOutcomeOf(err), "")
		return err
	}
	open, err := self.doubts(ctx, marked.kind)
	if err != nil {
		return err
	}
	err = self.approved(ctx, need, func() error {
		actId, err := self.acts.begin(marked.kind, marked.digest)
		if err != nil {
			return newGoAppError(GoAppCodeFailed, "the app couldn't note the act, so it wasn't done", err)
		}
		err = attempt()
		if goAppActIsKnown(err) {
			if settleErr := self.acts.settle(actId, open && err == nil); settleErr != nil && err == nil {
				// it was done. The mark stands, so the next one asks
				self.log.note("the app couldn't note that " + request.name() + " was done")
			}
			return err
		}
		return newGoAppError(GoAppCodeUncertain, "it isn't certain whether this was done", err)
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
