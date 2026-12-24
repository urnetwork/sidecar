//go:build !ios_extension && !sidecar_http

// One run of a Go app (DESIGN-COMPUTE.md §58.5 to §58.7; CO-196, CO-197): the program acts as itself, a third kind of
// caller beside a person and an agent.
//
//	run        it has a run of its own in the run store, under the harness name go-app, with its own taint and marks:
//	           what the gate, the log and a write's provenance name. A run that an agent started is that agent's run
//	           itself, so what taints one taints the other
//	confirms   nothing. Its context says that a program acts (withSidecarProgramCaller), which no act of the person's
//	           signs under (identity_act.go) and no method of the daemon's takes; and the gate gets no evidence from it
//	needs      a call names the exact thing it wants. The person's permission for this file covers it, or one question
//	           stands, however many calls wait for it, or it is refused. "Don't allow" holds until the run ends
//	agent      in an agent's run a call needs the tool of the same act in that agent's own set, and nothing else: the
//	           person's permissions for the file count in the person's own runs alone
//	taint      from the moment it serves anybody outside the network, before the name opens, and by reading what is
//	           marked untrusted. It never clears within a run
//	acts       each outward act leaves a mark before its effect (go_app_act.go) and an entry in the record after it
//	end        its main returns, it fails, or its context ends: its listeners, connections and open calls end with it

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// The harness name of a Go app's own run.
const GoAppRunHarnessName = "go-app"

// Why a Go app's run is tainted beside what any run is.
const (
	// it serves people outside the network, whose requests choose what it does
	RunTaintServesOutside RunTaintReason = "serves_outside"
	// it began an outward act before and nobody knows how that ended, so a person decides on the next one
	RunTaintActUnknown RunTaintReason = "act_unknown"
)

// How a run stands.
const (
	GoAppStateNotBuilt = "not_built"
	GoAppStateNotRun   = "not_run"
	GoAppStateRunning  = "running"
	GoAppStateWaiting  = "waiting"
	GoAppStateStopped  = "stopped"
	GoAppStateFinished = "finished"
	GoAppStateFailed   = "failed"
)

// The limits of Go apps on one device.
type GoAppSettings struct {
	// the most of a file that one read or write moves
	EvsFileByteCount int
	// the most of one piece of a stream
	StreamByteCount int
	// the most of a Go app's file, and of its files in memory; and its memory
	FileByteCount   int
	MemoryByteCount int64
	// the source that a build reads
	SourceByteCount int
	SourceFileCount int
	// a run's open listeners and connections together
	StreamMaxCount int
	// a run's calls that are out
	CallMaxCount int
	// what an app's log keeps on the device, the newest
	LogByteCount int
	// the vault's file of one Go app or one file's permissions
	StoreByteCount int
	// a run that said nothing and had no visitor for this long is asked about
	IdleTimeout time.Duration
	// how long the person's device waits for another one to run a file
	PlaceTimeout time.Duration
	// how long a run gets to end once it is told to
	StopTimeout time.Duration
	// how long after a change this device writes how its runs are into the vault, and how often it looks there without
	// having heard of a change
	StatusInterval time.Duration
	FollowInterval time.Duration
	// how often a device that waits for another one looks
	PlaceInterval time.Duration
}

func DefaultGoAppSettings() *GoAppSettings {
	return &GoAppSettings{
		EvsFileByteCount: 16 * 1024 * 1024,
		StreamByteCount:  64 * 1024,
		FileByteCount:    256 * 1024 * 1024,
		MemoryByteCount:  512 * 1024 * 1024,
		SourceByteCount:  64 * 1024 * 1024,
		SourceFileCount:  4096,
		StreamMaxCount:   256,
		CallMaxCount:     4096,
		LogByteCount:     4 * 1024 * 1024,
		StoreByteCount:   1024 * 1024,
		IdleTimeout:      time.Hour,
		PlaceTimeout:     2 * time.Minute,
		StopTimeout:      5 * time.Second,
		StatusInterval:   2 * time.Second,
		FollowInterval:   time.Minute,
		PlaceInterval:    2 * time.Second,
	}
}

// The agent whose run a Go app runs in, and what that agent may use.
type goAppAgent struct {
	name  string
	tools []string
}

// The agent's own tool for each call that needs something. An agent without it has no such act, and neither does its Go
// app. An agent publishes by ur in its shell, so without a shell it can't.
var goAppAgentTools = map[string]string{
	"evs.read": HarnessToolEvsRead, "evs.list": HarnessToolEvsList, "evs.write": HarnessToolEvsWrite, "evs.remove": HarnessToolEvsDelete,
	"mail.send": "mail_send", "tls.listen": harnessToolBash,
}

// What a run waits for the person with.
type goAppQuestion struct {
	need *goAppNeed
	// the calls behind it want to write, so reading alone won't do for all of them
	write    bool
	askedAt  time.Time
	approval *Id
	// closed once the person answered
	answered chan struct{}
}

// One Go app that runs. Safe for concurrent use.
type goAppRun struct {
	network  goAppNetwork
	store    goAppStore
	settings *GoAppSettings
	clock    Clock

	appKey string
	name   string
	// where a plain path starts: the source's repo and folder
	repoId Id
	folder string
	sha256 string
	// this device, and its name
	deviceId   Id
	deviceName string

	harness *HarnessRun
	// nil for the person's own run
	agent *goAppAgent
	acts  *goAppActs
	log   *goAppLog
	// tells whoever watches that the run isn't as it was
	changed func()

	ctx    context.Context
	cancel context.CancelCauseFunc
	// the calls that are being answered
	calls sync.WaitGroup

	stateLock    sync.Mutex
	grants       *GoAppGrants
	deniedKeys   map[string]bool
	keyQuestions map[string]*goAppQuestion
	// the approvals that stand open, by what they are about
	keyApprovals  map[string]Id
	idCancels     map[uint32]context.CancelFunc
	idStreams     map[uint64]*goAppStream
	lastStreamId  uint64
	callCount     int
	lastActive    time.Time
	ownQueuedIds  map[Id]bool
	readMinute    int64
	readFolders   map[string]bool
	publishDenied bool
	// the engine interprets it, and that took long
	slow bool
}

var (
	errGoAppRefused   = newGoAppError(GoAppCodeRefused, "the person didn't allow this", nil)
	errGoAppReadOnly  = newGoAppError(GoAppCodeRefused, "the person allowed reading this and nothing more", nil)
	errGoAppEnded     = newGoAppError(GoAppCodeClosed, "the Go app ended", nil)
	errGoAppAgentTool = newGoAppError(GoAppCodeRefused, "the agent that started this Go app can't do this itself", nil)
	errGoAppTooMuch   = newGoAppError(GoAppCodeOverLimit, "too many calls are open", nil)
)

// Takes a call from the engine and answers it once, from a goroutine of its own. Returns at once.
func (self *goAppRun) call(module string, name string, message []byte, answer func(code int32, response []byte)) {
	request, err := newGoAppRequest(module, name, message)
	if err != nil {
		answer(goAppAnswerOf(nil, nil, err))
		return
	}
	ctx, cancel := context.WithCancel(withSidecarProgramCaller(self.ctx))
	admitted := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.settings.CallMaxCount <= self.callCount || self.ctx.Err() != nil {
			return false
		}
		self.callCount += 1
		self.idCancels[request.id] = cancel
		self.calls.Add(1)
		return true
	}()
	if !admitted {
		cancel()
		if self.ctx.Err() != nil {
			answer(goAppAnswerOf(nil, nil, errGoAppEnded))
		} else {
			answer(goAppAnswerOf(nil, nil, errGoAppTooMuch))
		}
		return
	}
	go func() {
		defer self.calls.Done()
		defer cancel()
		head, content, err := request.row.handle(ctx, self, request)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.callCount -= 1
			delete(self.idCancels, request.id)
		}()
		answer(goAppAnswerOf(head, content, err))
	}()
}

// ur.app info: what the program may know of itself without asking.
func goAppInfoCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	if err := request.read(&struct{}{}); err != nil {
		return nil, nil, err
	}
	return &struct {
		Name          string `json:"name"`
		Sha256        string `json:"sha256"`
		Device        string `json:"device"`
		CanListen     bool   `json:"canListen"`
		BridgeVersion int    `json:"bridgeVersion"`
	}{Name: run.name, Sha256: run.sha256, Device: run.deviceName, CanListen: run.network.canListen(), BridgeVersion: GoAppBridgeVersion}, nil, nil
}

// ur.app cancel: nobody in the program waits for that call any more. What it already did stays done.
func goAppCancelCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &struct {
		Canceled uint32 `json:"canceled"`
	}{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	run.stateLock.Lock()
	defer run.stateLock.Unlock()
	if cancel := run.idCancels[args.Canceled]; cancel != nil {
		cancel()
	}
	return nil, nil, nil
}

// Whether the call may run, waiting for the person where nobody has said yet. A publish's permission comes with it.
func (self *goAppRun) need(ctx context.Context, request *goAppRequest, need *goAppNeed) (*GoAppPermission, error) {
	if self.agent != nil {
		if tool := goAppAgentTools[request.name()]; tool == "" || !slices.Contains(self.agent.tools, tool) {
			return nil, errGoAppAgentTool
		}
		return nil, nil
	}
	key := need.key()
	for {
		permission, question, err := func() (*GoAppPermission, *goAppQuestion, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			switch cover, by := self.grants.covers(need, self.clock.Now()); cover {
			case goAppCoverWhole:
				return by, nil, nil
			case goAppCoverReadOnly:
				return nil, nil, errGoAppReadOnly
			}
			if self.deniedKeys[key] {
				return nil, nil, errGoAppRefused
			}
			question := self.keyQuestions[key]
			if question == nil {
				question = &goAppQuestion{need: need, askedAt: self.clock.Now(), answered: make(chan struct{})}
				self.keyQuestions[key] = question
			}
			question.write = question.write || need.write
			return nil, question, nil
		}()
		if err != nil || question == nil {
			return permission, err
		}
		self.changed()
		select {
		case <-question.answered:
		case <-ctx.Done():
			// the question stays: another call may ask the same, and the person may still answer it
			return nil, newGoAppError(GoAppCodeClosed, "the call was given up", context.Cause(ctx))
		}
	}
}

// The person's answer to a question, already stored where it lasts.
func (self *goAppRun) answer(key string, grants *GoAppGrants, denied bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if grants != nil {
		self.grants = grants.clone()
	}
	if denied {
		self.deniedKeys[key] = true
	}
	for other, question := range self.keyQuestions {
		// a folder that was allowed answers the questions for what lies in it
		cover, _ := self.grants.covers(question.need, self.clock.Now())
		if question.approval == nil && (other == key || cover != goAppCoverNone) {
			delete(self.keyQuestions, other)
			close(question.answered)
		}
	}
}

// Does what the gate has to pass, as often as the person's decision asks for: act answers *ApprovalPendingError while
// the approval stands open, and is called again with it once it moved. The run waits for the person meanwhile, and a
// publish's question stays with the approval's id in it.
func (self *goAppRun) approved(ctx context.Context, need *goAppNeed, act func(approvalId *Id) error) error {
	approvals, err := self.network.approvals()
	if err != nil {
		approvals = nil
	}
	changed := make(chan struct{}, 1)
	if approvals != nil {
		defer approvals.AddUpdateCallback(func(approvalId Id) {
			select {
			case changed <- struct{}{}:
			default:
			}
		})()
	}
	defer self.showApproval(need, nil)
	var decidedId *Id
	for {
		err := act(decidedId)
		pending := &ApprovalPendingError{}
		if !errors.As(err, &pending) {
			return err
		}
		if approvals == nil {
			return newGoAppError(GoAppCodeRefused, "this device can't ask for approvals", err)
		}
		approvalId := pending.ApprovalId
		decidedId = &approvalId
		self.showApproval(need, &approvalId)
		before, err := approvals.Status(approvalId)
		if err != nil {
			return err
		}
		for {
			switch before.State {
			case ApprovalStatusDenied, ApprovalStatusCancelled:
				return errGoAppRefused
			case ApprovalStatusExpired:
				return newGoAppError(GoAppCodeRefused, "nobody approved this in time", nil)
			}
			if before.State != ApprovalStatusPending {
				break
			}
			select {
			case <-changed:
			case <-ctx.Done():
				return newGoAppError(GoAppCodeClosed, "the call was given up", context.Cause(ctx))
			}
			if before, err = approvals.Status(approvalId); err != nil {
				return err
			}
		}
	}
}

// Shows that the run waits for an approval, nil once it doesn't. A publish keeps its question with the approval's id.
func (self *goAppRun) showApproval(need *goAppNeed, approvalId *Id) {
	key := need.key()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		question := self.keyQuestions[key]
		if approvalId == nil {
			delete(self.keyApprovals, key)
			if question != nil && question.approval != nil {
				delete(self.keyQuestions, key)
			}
			return
		}
		self.keyApprovals[key] = *approvalId
		if need.area == goAppAreaTls {
			self.keyQuestions[key] = &goAppQuestion{need: need, askedAt: self.clock.Now(), approval: approvalId, answered: make(chan struct{})}
		}
	}()
	self.changed()
}

// What a question asks.
const (
	// the first use of a thing
	GoAppAskUse = "use"
	// a name at the TLS edge
	GoAppAskPublish = "publish"
)

// What a Go app waits for, as a page shows it. Thing and Host are the program's own words.
type GoAppQuestion struct {
	Key string `json:"key"`
	// of all of it, for the answer
	Digest     string `json:"digest"`
	Kind       string `json:"kind"`
	DeviceId   Id     `json:"device_id"`
	DeviceName string `json:"device_name"`
	Area       string `json:"area"`
	Thing      string `json:"thing"`
	// the same as a permission names it
	Target string `json:"target"`
	// of a use: what it can be answered with
	Accesses []string `json:"accesses,omitempty"`
	// of a publish: the whole host, who may open it, the first being chosen, for how long, and that it ends with the app
	Host           string   `json:"host,omitempty"`
	Audiences      []string `json:"audiences,omitempty"`
	DurationMillis int64    `json:"duration_millis,omitempty"`
	LongestMillis  int64    `json:"longest_millis,omitempty"`
	EndsWithApp    bool     `json:"ends_with_app,omitempty"`
	// the person chose, and this device's approval request stands until it is decided
	ApprovalId *Id `json:"approval_id,omitempty"`
}

// The run's questions, the oldest first.
func (self *goAppRun) questions() []*GoAppQuestion {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := []string{}
	for key := range self.keyQuestions {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a string, b string) int {
		if order := self.keyQuestions[a].askedAt.Compare(self.keyQuestions[b].askedAt); order != 0 {
			return order
		}
		return strings.Compare(a, b)
	})
	questions := []*GoAppQuestion{}
	for _, key := range keys {
		questions = append(questions, self.questionWithLock(key, self.keyQuestions[key]))
	}
	return questions
}

// What a question shows. The caller holds the state lock.
func (self *goAppRun) questionWithLock(key string, question *goAppQuestion) *GoAppQuestion {
	need := question.need
	shown := &GoAppQuestion{
		Key: key, Kind: GoAppAskUse, DeviceId: self.deviceId, DeviceName: self.deviceName, Area: need.area, Thing: need.name, Target: need.thing,
		EndsWithApp: self.network.endsWithApp(), ApprovalId: question.approval,
	}
	switch need.area {
	case goAppAreaEvs:
		shown.Accesses = []string{GoAppAccessReadWrite, GoAppAccessRead, GoAppAccessDeny}
	case goAppAreaTls:
		shown.Kind = GoAppAskPublish
		shown.Host, shown.Audiences, shown.LongestMillis = need.host, need.audiences, need.longest.Milliseconds()
		// a day unless the person takes another time, or less where the program wants less
		shown.DurationMillis = min((24 * time.Hour).Milliseconds(), shown.LongestMillis)
		if wanted := need.duration.Milliseconds(); 0 < wanted {
			shown.DurationMillis = min(shown.DurationMillis, wanted)
		}
	default:
		shown.Accesses = []string{GoAppAccessAllow, GoAppAccessDeny}
	}
	shown.Digest = goAppDigest(self.appKey, self.sha256, shown)
	return shown
}

// The digest of what is shown: an action that names it is refused once any of it is otherwise.
func goAppDigest(parts ...any) string {
	encoded, err := json.Marshal(parts)
	if err != nil {
		// nothing shown matches it
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// Notes that something happened that keeps the run from being asked about: a visitor, or a line it said.
func (self *goAppRun) active() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastActive = self.clock.Now()
}

func (self *goAppRun) isIdle() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settings.IdleTimeout <= self.clock.Now().Sub(self.lastActive)
}

// Ends what the run opened, once its program is over or as it is told to end, and waits for its calls.
func (self *goAppRun) close() {
	self.cancel(errGoAppEnded)
	streams := func() []*goAppStream {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		streams := []*goAppStream{}
		for _, stream := range self.idStreams {
			streams = append(streams, stream)
		}
		return streams
	}()
	for _, stream := range streams {
		self.closeStream(stream)
	}
	self.calls.Wait()
}

// Taints the run before what taints it happens, so a failure to write that down stops it.
func (self *goAppRun) taint(ctx context.Context, reason RunTaintReason) error {
	if err := self.harness.Taint(ctx, reason); err != nil {
		return newGoAppError(GoAppCodeFailed, "the app couldn't note that this run is held closer", fmt.Errorf("%s: %w", reason, err))
	}
	return nil
}
