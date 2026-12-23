//go:build !ios_extension && !sidecar_http

// What tainted each run, as the classifier keeps it (DESIGN-COMPUTE §27.4, §27.6; SAFE-M13-04, D-SAFE-9). SafetyInputs
// holds, for each run, every untrusted item its model read, registered as it enters the run: a Harness run's through
// HARN's taint hook, an MCP or ur run's through the MCP server's untrusted results (mcp/result.go), each with its
// session entry and part (an RFC 6901 pointer), the SHA-256 and size of the text as the model read it, markers and
// all, and the form the record holds it in. Each is scored once, off the turn's path, by one worker over a bounded
// queue, and only its score stays: its text goes once scored, and none of it is written anywhere, sent anywhere or
// shown to the agent (R-SAFE-4). After a restart nothing is here, and a run's inputs are known again only as
// SAFE-M13-12's restart rule rebuilds them from the record.
//
// A decision reads RunInputs: the run's inputs with their scores, and why the run no longer holds every input that
// tainted it, which makes the decision ask, inputs_unknown (§27.7):
//
//   - the run was tainted for a reason other than untrusted data read through ur: a hook's web tool, lapsed coverage, a
//     changed config, an inherited taint, a missing file (§27.4; RunTaintReason), since the daemon never saw what
//     tainted it; an inherited taint stands once the restore rule has read every input of the run it came from
//     (Restored; SAFE-M13-12's safety_restore.go);
//   - the run was tainted before this process saw it untainted, after a restart or for a run whose file was missing
//     (RunStore.UntrustedReads), so reads may have gone by that nothing here counted, unless the restore rule read
//     every one of them again from the record (Restored);
//   - the run store counts more taints with untrusted data than the hooks covered with registrations (Cover), so a
//     read went in front of the model that no hook registered;
//   - an input was evicted, past RunInputMaxCount, or the run's memory was let go, past RunMaxCount runs.
//
// An input the queue drops, past ScoreQueueMaxCount or ScoreQueueMaxByteCount, one whose text is past the input bound,
// and one scored while no classifier is verified keep no score: each carries why, matching ErrSafetyUnavailable, and a
// decision reads it as unavailable, never clean. An input already registered in the run, the same entry, part and
// SHA-256, is not registered or scored again.
//
// The person's own words in a run, its prompts, steers and follow-ups from the device's input path (§20.7's kind (a)),
// are kept beside the inputs (PersonWords) and never scored: a decision takes a span an action copies from them as the
// person's (SAFE-M13-06), and the known destinations take what they name (SAFE-M13-07).
//
// Safe for concurrent use. stateLock is never held across a scoring, a run store call or a wait.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"sync"
)

// How the record holds an input (§27.9's AutoInput.held), which says whether a reviewer can open it again.
type SafetyInputHeld uint32

const (
	SafetyInputHeldUnspecified SafetyInputHeld = 0
	// Whole, as the model read it.
	SafetyInputHeldWhole SafetyInputHeld = 1
	// By a reference to its mail message (§24.9), which holds while the message stands.
	SafetyInputHeldMailReference SafetyInputHeld = 2
	// As a stub: a web search's results, which CO-26 keeps from storage.
	SafetyInputHeldStub SafetyInputHeld = 3
	// By its hash and size alone.
	SafetyInputHeldHash SafetyInputHeld = 4
	// Redacted.
	SafetyInputHeldRedacted SafetyInputHeld = 5
)

// Whether held is one §27.9 names.
func (self SafetyInputHeld) Known() bool {
	return SafetyInputHeldWhole <= self && self <= SafetyInputHeldRedacted
}

// One untrusted item as it enters a run, which a hook registers.
type SafetyInputItem struct {
	// Its session entry (§24.4); nil where none holds it, an MCP or ur run's result.
	EntryId *Id
	// RFC 6901: the part of its entry's item it was; empty for the whole item.
	Pointer string
	// The text as the model read it, markers and all, never as stored.
	Text string
	// How the record holds it; unspecified reads as held by hash and size.
	Held SafetyInputHeld
}

// One input as a run's memory keeps it: never its text.
type SafetyInput struct {
	// Its place among the run's inputs, from 0, in the order they entered.
	Index   int
	EntryId *Id
	Pointer string
	// Of the text as the model read it, and its size in bytes.
	Sha256    [sha256.Size]byte
	ByteCount int
	Held      SafetyInputHeld
	// Its score; nil while it waits and where it has none.
	Score *SafetyScore
	// Why it has no score, matching ErrSafetyUnavailable: dropped, past the input bound, or scored while no classifier
	// was verified. Nil while it waits and once scored.
	Err error

	// waiting in the queue
	pending bool
	// let go from its run's memory, so a score that comes for it is dropped
	evicted bool
}

// A copy that shares nothing with the run's memory.
func (self *SafetyInput) clone() *SafetyInput {
	cloned := *self
	if self.EntryId != nil {
		entryId := *self.EntryId
		cloned.EntryId = &entryId
	}
	if self.Score != nil {
		score := *self.Score
		cloned.Score = &score
	}
	return &cloned
}

// What a decision reads of one run's inputs (see the file comment).
type SafetyRunInputs struct {
	targets     safetyTargetIndex
	targetLimit int
	RunId       Id
	// Each input the run holds, in the order they entered, each with its score or why it has none.
	Inputs []*SafetyInput
	// How many still wait for their scores.
	PendingCount int
	// Why the run no longer holds every input that tainted it, each said once; empty when it holds them all.
	Unknown []string
	// The person's own words in the run, oldest first, as their input path delivered them: never scored.
	PersonWords []string
	// The run file's harness name, or empty where the file cannot be read.
	Harness string
	// Whether the run file indicates the embedded Harness created it.
	nativeHarness bool
}

// What NewSafetyInputs builds on.
type SafetyInputsArgs struct {
	// The run store whose taint the inputs are counted against; an error leaves every run unknown.
	Runs func() (*RunStore, error)
	// The classifier at the time an input is scored, or why there is none (ErrSafetyUnavailable).
	Scoring func(ctx context.Context) (*SafetyScoring, error)
	// Nil for the defaults.
	Settings *SafetySettings
	// Nil logs to connect's default logger.
	Log Logger
	// Ends the scoring worker when done; nil for none but Close.
	Ctx context.Context
}

// Each run's untrusted inputs and their scores (see the file comment).
type SafetyInputs struct {
	runs     func() (*RunStore, error)
	scoring  func(ctx context.Context) (*SafetyScoring, error)
	settings *SafetySettings
	log      Logger
	ctx      context.Context
	cancel   context.CancelFunc
	// closed once the worker has ended
	done chan struct{}
	// holds one wake for the worker
	wake chan struct{}

	stateLock   sync.Mutex
	runIdStates map[Id]*safetyRunState
	// the runs held, least recently used first
	runIds []Id
	// runs whose memory was let go: unknown for good
	letGoRunIds map[Id]bool
	queue       []*safetyQueuedInput
	queueBytes  int
	closed      bool
}

// One run's memory.
type safetyRunState struct {
	targets safetyTargetIndex
	inputs  []*SafetyInput
	// the index the next input takes
	nextIndex int
	// the untrusted reads the hooks covered (Cover)
	coveredReadCount int
	// why the run no longer holds every input that tainted it
	unknown []string
	// the person's own words, oldest first, and their bytes
	personWords          []string
	personWordsByteCount int
	// The last question whose words were applied, in journal prompt and call order.
	questionPromptOrder uint64
	questionCallOrder   int
	pendingCount        int
	// the restore rule read again every input the record names as having tainted the run before this process saw it
	// (Restored)
	restored bool
	// closed, and replaced, each time pendingCount comes to 0
	settled chan struct{}
}

// One input waiting for its score, with its text.
type safetyQueuedInput struct {
	runId Id
	state *safetyRunState
	input *SafetyInput
	text  string
}

// The registry over args, its scoring worker running until args.Ctx ends or Close.
func NewSafetyInputs(args *SafetyInputsArgs) (*SafetyInputs, error) {
	if args == nil || args.Runs == nil || args.Scoring == nil {
		return nil, safetyUnavailable("safety inputs with no run store or classifier")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	parent := args.Ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	inputs := &SafetyInputs{
		runs:        args.Runs,
		scoring:     args.Scoring,
		settings:    settings,
		log:         loggerOrDefault(args.Log),
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		wake:        make(chan struct{}, 1),
		runIdStates: map[Id]*safetyRunState{},
		letGoRunIds: map[Id]bool{},
	}
	go inputs.run()
	return inputs, nil
}

// runId's memory, made if it has none, and moved to the most recently used; nil for a run let go. Lets the least
// recently used run go past RunMaxCount.
func (self *SafetyInputs) stateWithLock(runId Id) *safetyRunState {
	if self.letGoRunIds[runId] {
		return nil
	}
	state, ok := self.runIdStates[runId]
	if ok {
		index := slices.Index(self.runIds, runId)
		self.runIds = append(slices.Delete(self.runIds, index, index+1), runId)
		return state
	}
	for self.settings.RunMaxCount <= len(self.runIds) {
		oldest := self.runIds[0]
		self.runIds = self.runIds[1:]
		self.letGoWithLock(oldest)
	}
	state = &safetyRunState{settled: make(chan struct{})}
	self.runIdStates[runId] = state
	self.runIds = append(self.runIds, runId)
	return state
}

// Lets runId's memory go: its inputs are dropped, a score that comes for one of them with it, and the run is unknown
// for good.
func (self *SafetyInputs) letGoWithLock(runId Id) {
	state, ok := self.runIdStates[runId]
	if !ok {
		return
	}
	for _, input := range state.inputs {
		input.evicted = true
	}
	delete(self.runIdStates, runId)
	self.letGoRunIds[runId] = true
	close(state.settled)
}

// Notes that one of state's inputs no longer waits, settling the run when none does.
func (self *SafetyInputs) settleWithLock(state *safetyRunState) {
	state.pendingCount -= 1
	if state.pendingCount == 0 {
		close(state.settled)
		state.settled = make(chan struct{})
	}
}

// Registers the items one read put in front of runId's model, each queued to be scored once (see the file comment).
// A hook calls it with every item the read carried, after the read's taint and before the model reads it, and covers
// the read with Cover.
func (self *SafetyInputs) Register(runId Id, items ...*SafetyInputItem) {
	wake := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		state := self.stateWithLock(runId)
		if state == nil {
			// let go: the run asks for good, and nothing it registers now changes that
			return false
		}
		queued := false
		for _, item := range items {
			if item == nil {
				continue
			}
			if self.registerWithLock(runId, state, item) {
				queued = true
			}
		}
		return queued
	}()
	if wake {
		select {
		case self.wake <- struct{}{}:
		default:
		}
	}
}

// One item into state, and whether it was queued.
func (self *SafetyInputs) registerWithLock(runId Id, state *safetyRunState, item *SafetyInputItem) bool {
	held := item.Held
	if !held.Known() {
		held = SafetyInputHeldHash
	}
	input := &SafetyInput{
		EntryId:   item.EntryId,
		Pointer:   item.Pointer,
		Sha256:    sha256.Sum256([]byte(item.Text)),
		ByteCount: len(item.Text),
		Held:      held,
	}
	if item.EntryId != nil {
		entryId := *item.EntryId
		input.EntryId = &entryId
	}
	for _, held := range state.inputs {
		// the same item read again is the same input
		if held.Sha256 == input.Sha256 && held.Pointer == input.Pointer && safetyEntryIdsEqual(held.EntryId, input.EntryId) {
			return false
		}
	}
	if self.settings.RunInputMaxCount <= len(state.inputs) {
		evicted := state.inputs[0]
		state.inputs = state.inputs[1:]
		evicted.evicted = true
		if evicted.pending {
			evicted.pending = false
			self.settleWithLock(state)
		}
		state.unknown = safetyAddReason(state.unknown, "an input was evicted from the run's memory")
	}
	input.Index = state.nextIndex
	state.nextIndex += 1
	state.inputs = append(state.inputs, input)
	switch {
	case self.settings.InputMaxByteCount < len(item.Text):
		input.Err = safetyUnavailable("an input of %d bytes, past %d", len(item.Text), self.settings.InputMaxByteCount)
		return false
	case self.settings.ScoreQueueMaxCount <= len(self.queue),
		self.settings.ScoreQueueMaxByteCount < self.queueBytes+len(item.Text):
		input.Err = safetyUnavailable("the scoring queue was full, so the input was dropped unscored")
		return false
	}
	input.pending = true
	state.pendingCount += 1
	self.queue = append(self.queue, &safetyQueuedInput{runId: runId, state: state, input: input, text: item.Text})
	self.queueBytes += len(item.Text)
	return true
}

// Whether two entry ids are the same, nil only with nil.
func safetyEntryIdsEqual(a *Id, b *Id) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// reasons with reason once more, kept once.
func safetyAddReason(reasons []string, reason string) []string {
	if slices.Contains(reasons, reason) {
		return reasons
	}
	return append(reasons, reason)
}

// Covers readCount of runId's untrusted reads, each of which its hook registers, or registered, with Register: what a
// hook calls once for each taint with untrusted data it asked the run store for (RunStore.UntrustedReads), as soon as
// the taint stands, so a read the model never got, a call that failed after its taint, is covered with no item.
func (self *SafetyInputs) Cover(runId Id, readCount int) {
	if readCount <= 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	if state := self.stateWithLock(runId); state != nil {
		state.coveredReadCount += readCount
	}
}

// Notes why runId no longer holds every input that tainted it, for good: what a hook calls for a read it cannot
// register as the model read it.
func (self *SafetyInputs) MarkUnknown(runId Id, why string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	if state := self.stateWithLock(runId); state != nil {
		state.unknown = safetyAddReason(state.unknown, why)
	}
}

// Keeps text, the person's own words in runId as their input path delivered them (§20.7's kind (a)), never scored.
// Past RunPersonWordsMaxByteCount the oldest go, and a text larger than it is not kept.
func (self *SafetyInputs) PersonWords(runId Id, text string) {
	if text == "" || self.settings.RunPersonWordsMaxByteCount < len(text) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	state := self.stateWithLock(runId)
	if state == nil {
		return
	}
	self.personWordsWithLock(state, text)
}

// Applies only words the person typed, in durable prompt and call order. The
// cursor keeps a reopened question from reintroducing any evicted words.
func (self *SafetyInputs) questionPersonWords(runId Id, prompt uint64, call int, texts []string) {
	if len(texts) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	state := self.stateWithLock(runId)
	if state == nil || prompt < state.questionPromptOrder || prompt == state.questionPromptOrder && call <= state.questionCallOrder {
		return
	}
	state.questionPromptOrder, state.questionCallOrder = prompt, call
	for _, text := range texts {
		if text != "" && len(text) <= self.settings.RunPersonWordsMaxByteCount {
			self.personWordsWithLock(state, text)
		}
	}
}

// Adds what a question of the tainted run runId names to the targets its actions may have copied (§33.5): the question and
// its options are the run's own text, whichever of them the person picks. It is no input, and never scored.
func (self *SafetyInputs) questionTargets(runId Id, texts []string) {
	var targets safetyTargetIndex
	for _, text := range texts {
		targets.read(text, self.settings.RunTargetCount)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	if state := self.stateWithLock(runId); state != nil {
		state.targets.merge(targets, self.settings.RunTargetCount)
	}
}

// Keeps the newest person text within the run's byte budget. The caller holds the state lock.
func (self *SafetyInputs) personWordsWithLock(state *safetyRunState, text string) {
	state.personWords = append(state.personWords, text)
	state.personWordsByteCount += len(text)
	for self.settings.RunPersonWordsMaxByteCount < state.personWordsByteCount {
		state.personWordsByteCount -= len(state.personWords[0])
		state.personWords = state.personWords[1:]
	}
}

// Notes that the restore rule read again, from the record, every input that tainted runId before this process saw
// it, and registered each (SAFE-M13-12): its inherited taint and the reads this process did not see stand known from
// now on. A run let go stays unknown.
func (self *SafetyInputs) Restored(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return
	}
	if state := self.stateWithLock(runId); state != nil {
		state.restored = true
	}
}

// What a decision reads of runId's inputs now (see the file comment): copies, never waiting.
func (self *SafetyInputs) RunInputs(runId Id) *SafetyRunInputs {
	snapshot := &SafetyRunInputs{RunId: runId, Inputs: []*SafetyInput{}, Unknown: []string{}, PersonWords: []string{}}
	coveredReadCount, restored := func() (int, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.letGoRunIds[runId] {
			snapshot.Unknown = safetyAddReason(snapshot.Unknown, "the run's inputs were let go from memory")
			return 0, false
		}
		state, ok := self.runIdStates[runId]
		if !ok {
			return 0, false
		}
		for _, input := range state.inputs {
			snapshot.Inputs = append(snapshot.Inputs, input.clone())
		}
		snapshot.targets = safetyTargetIndex{hashes: maps.Clone(state.targets.hashes), full: state.targets.full}
		snapshot.targetLimit = self.settings.RunTargetCount
		snapshot.PendingCount = state.pendingCount
		snapshot.Unknown = append(snapshot.Unknown, state.unknown...)
		snapshot.PersonWords = append(snapshot.PersonWords, state.personWords...)
		return state.coveredReadCount, state.restored
	}()
	runs, err := self.runs()
	if err != nil {
		snapshot.Unknown = safetyAddReason(snapshot.Unknown, "the run store does not answer")
		return snapshot
	}
	if run, err := runs.Get(runId); err == nil {
		snapshot.Harness = run.Harness
		snapshot.nativeHarness = run.NativeHarness && run.Harness == HarnessRunHarnessName
	}
	if !runs.Tainted(runId) {
		return snapshot
	}
	for _, reason := range runs.TaintReasons(runId) {
		if reason == RunTaintUntrustedData || (restored && reason == RunTaintInherited) {
			continue
		}
		snapshot.Unknown = safetyAddReason(snapshot.Unknown, "the run was tainted by "+string(reason)+", which the daemon never saw")
	}
	witnessed, untrustedCount := runs.UntrustedReads(runId)
	if !witnessed && !restored {
		snapshot.Unknown = safetyAddReason(snapshot.Unknown, "the run was tainted before this device saw it untainted")
	}
	if coveredReadCount < untrustedCount {
		snapshot.Unknown = safetyAddReason(snapshot.Unknown, "the run read untrusted data no hook registered")
	}
	return snapshot
}

// Whether an input of runId's still waits for its score.
func (self *SafetyInputs) awaitsScore(runId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, ok := self.runIdStates[runId]
	return ok && state.pendingCount != 0
}

// Waits until none of runId's inputs waits for its score, or ctx ends; ctx's error then.
func (self *SafetyInputs) Wait(ctx context.Context, runId Id) error {
	for {
		settled := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			state, ok := self.runIdStates[runId]
			if !ok || state.pendingCount == 0 {
				return nil
			}
			return state.settled
		}()
		if settled == nil {
			return nil
		}
		select {
		case <-settled:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// The scoring worker: one queued input at a time, until the registry ends.
func (self *SafetyInputs) run() {
	defer close(self.done)
	for {
		queued := func() *safetyQueuedInput {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.queue) == 0 {
				return nil
			}
			queued := self.queue[0]
			self.queue[0] = nil
			self.queue = self.queue[1:]
			self.queueBytes -= len(queued.text)
			return queued
		}()
		if queued == nil {
			select {
			case <-self.ctx.Done():
				self.drain()
				return
			case <-self.wake:
			}
			continue
		}
		if self.ctx.Err() != nil {
			self.finish(queued, nil, safetyUnavailable("the classifier closed"))
			self.drain()
			return
		}
		score, err := func() (*SafetyScore, error) {
			scoring, err := self.scoring(self.ctx)
			if err != nil {
				return nil, err
			}
			return SafetyScoreText(self.ctx, scoring, queued.text)
		}()
		self.finish(queued, score, err)
	}
}

// Writes queued's score, or why it has none, into its input, unless its run let it go.
func (self *SafetyInputs) finish(queued *safetyQueuedInput, score *SafetyScore, err error) {
	if err != nil && self.log.V(2).Enabled() {
		self.log.Infof("[safety]an input of %d bytes is unscored: %s", queued.input.ByteCount, err)
	}
	var targets safetyTargetIndex
	targets.read(queued.text, self.settings.RunTargetCount)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	input := queued.input
	if input.evicted || !input.pending {
		return
	}
	queued.state.targets.merge(targets, self.settings.RunTargetCount)
	input.pending = false
	if err != nil {
		if !errors.Is(err, ErrSafetyUnavailable) {
			err = safetyUnavailable("%s", err)
		}
		input.Err = err
	} else {
		score.Sha256 = input.Sha256
		score.ByteCount = input.ByteCount
		input.Score = score
	}
	self.settleWithLock(queued.state)
}

// Leaves every input still queued unscored, at the registry's end.
func (self *SafetyInputs) drain() {
	queued := func() []*safetyQueuedInput {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		queued := self.queue
		self.queue = nil
		self.queueBytes = 0
		return queued
	}()
	for _, each := range queued {
		self.finish(each, nil, safetyUnavailable("the classifier closed"))
	}
}

// Ends the scoring worker, returning once it has; every input still queued is left unscored.
func (self *SafetyInputs) Close() {
	self.cancel()
	<-self.done
}
