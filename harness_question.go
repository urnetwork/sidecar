//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	HarnessEventQuestion         HarnessEventType = "question"
	HarnessEventQuestionAnswered HarnessEventType = "question_answered"

	// HarnessQuestionOtherByteCount bounds the person's free text per question.
	HarnessQuestionOtherByteCount  = 2 * 1024
	harnessQuestionNoAnswer        = "no one to ask: decide, say why in your result, and go on"
	harnessQuestionStartsPrompt    = "sidecarQuestionStartsPrompt"
	harnessQuestionDecisionsMember = "decided_for_you"
)

var (
	ErrHarnessQuestionInvalid    = errors.New("invalid questions")
	ErrHarnessQuestionAnswer     = errors.New("the answer does not fit the questions")
	ErrHarnessQuestionNotPending = errors.New("the question is no longer waiting for an answer")
	ErrHarnessQuestionCap        = errors.New("question limit reached for this prompt: ask in your final message instead")
)

// A plain-text choice supplied by the run. The view adds Other.
type HarnessQuestionOption struct {
	Label       string `json:"label"`
	Description string `json:"description"`
	Preview     string `json:"preview,omitempty"`
}

// One choice with a short header, the available options, and an optional recommendation.
type HarnessQuestion struct {
	Question    string                  `json:"question"`
	Header      string                  `json:"header"`
	Options     []HarnessQuestionOption `json:"options"`
	MultiSelect bool                    `json:"multi_select,omitempty"`
	Recommended *int                    `json:"recommended,omitempty"`
}

// The card raised by one call, with the run's provenance and any deadline.
type HarnessQuestionRequest struct {
	Id        Id                `json:"id"`
	AgentId   Id                `json:"agent"`
	RunId     Id                `json:"run"`
	Questions []HarnessQuestion `json:"questions"`
	AskedAt   time.Time         `json:"asked_at"`
	Deadline  time.Time         `json:"deadline,omitzero"`
	Attended  bool              `json:"attended"`
	Tainted   bool              `json:"tainted"`
}

// Uses zero-based indices from the request. Only Other
// carries words the person typed. A selection never changes an option's provenance.
type HarnessQuestionAnswer struct {
	Question int     `json:"question"`
	Choices  []int   `json:"choices,omitempty"`
	Other    *string `json:"other,omitempty"`
}

// A person's submitted answers to the card identified by Id.
type HarnessQuestionResponse struct {
	Id      Id                      `json:"id"`
	Answers []HarnessQuestionAnswer `json:"answers"`
}

// Requires the question index even when its value is zero.
func (self *HarnessQuestionResponse) UnmarshalJSON(data []byte) error {
	var wire struct {
		Id      Id `json:"id"`
		Answers []struct {
			Question *int    `json:"question"`
			Choices  []int   `json:"choices"`
			Other    *string `json:"other"`
		} `json:"answers"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !utf8.Valid(data) || decoder.Decode(&wire) != nil || len(wire.Answers) < 1 || len(wire.Answers) > 4 {
		return ErrHarnessQuestionAnswer
	}
	response := HarnessQuestionResponse{Id: wire.Id}
	for _, answer := range wire.Answers {
		if answer.Question == nil {
			return ErrHarnessQuestionAnswer
		}
		response.Answers = append(response.Answers, HarnessQuestionAnswer{Question: *answer.Question, Choices: answer.Choices, Other: answer.Other})
	}
	*self = response
	return nil
}

// Where a question's resolution came from.
type HarnessQuestionSource string

const (
	HarnessQuestionPerson     HarnessQuestionSource = "person"
	HarnessQuestionUnattended HarnessQuestionSource = "unattended"
	HarnessQuestionTimeout    HarnessQuestionSource = "timeout"
	HarnessQuestionCanceled   HarnessQuestionSource = "canceled"
)

// Names a recommendation the run took and carries its provenance.
type HarnessQuestionDecision struct {
	Question string                `json:"question"`
	Choice   string                `json:"choice"`
	Source   HarnessQuestionSource `json:"source"`
	Tainted  bool                  `json:"tainted"`
}

// Formats the recommendation for the person's view.
func (self HarnessQuestionDecision) Text() string {
	return "Decided for you: " + self.Question + ": " + self.Choice
}

// A question's recorded outcome, including its source and any automatic decisions.
type HarnessQuestionResolution struct {
	Id        Id                        `json:"id"`
	AgentId   Id                        `json:"agent"`
	RunId     Id                        `json:"run"`
	Source    HarnessQuestionSource     `json:"source"`
	At        time.Time                 `json:"at"`
	Answers   []HarnessQuestionAnswer   `json:"answers,omitempty"`
	Decisions []HarnessQuestionDecision `json:"decided_for_you,omitempty"`
}

// Builds the event that publishes the run-authored text with its trust.
func NewHarnessQuestionEvent(request *HarnessQuestionRequest) *HarnessEvent {
	event := NewHarnessEvent(HarnessEventQuestion)
	event.fields.set("question", request)
	return event
}

// Reads a question card only from a matching event with a valid request.
func (self *HarnessEvent) Question() *HarnessQuestionRequest {
	request := &HarnessQuestionRequest{}
	if self.Type == HarnessEventQuestion && self.Decode("question", request) && request.Id != (Id{}) &&
		request.AgentId != (Id{}) && request.RunId != (Id{}) && validateHarnessQuestions(request.Questions) == nil {
		return request
	}
	return nil
}

// Builds the event that reports how a question was resolved.
func NewHarnessQuestionAnsweredEvent(resolution *HarnessQuestionResolution) *HarnessEvent {
	event := NewHarnessEvent(HarnessEventQuestionAnswered)
	event.fields.set("answer", resolution)
	return event
}

// Reads the outcome from a matching event with a recognized resolution source.
func (self *HarnessEvent) QuestionAnswered() *HarnessQuestionResolution {
	resolution := &HarnessQuestionResolution{}
	if self.Type != HarnessEventQuestionAnswered || !self.Decode("answer", resolution) || resolution.Id == (Id{}) ||
		resolution.AgentId == (Id{}) || resolution.RunId == (Id{}) {
		return nil
	}
	switch resolution.Source {
	case HarnessQuestionPerson, HarnessQuestionUnattended, HarnessQuestionTimeout, HarnessQuestionCanceled:
		return resolution
	default:
		return nil
	}
}

// Registers terminal rendering for the question and resolution events.
func init() {
	RegisterHarnessEventType(HarnessEventQuestion, renderHarnessQuestion)
	RegisterHarnessEventType(HarnessEventQuestionAnswered, renderHarnessQuestionAnswered)
}

// Renders an attended question with its provenance and available choices.
func renderHarnessQuestion(event *HarnessEvent) ([]string, error) {
	request := event.Question()
	if request == nil {
		return nil, ErrHarnessQuestionInvalid
	}
	if !request.Attended {
		return nil, nil
	}
	lines := []string{"Waiting · Needs you"}
	if request.Tainted {
		lines = append(lines, "Question from a tainted run. Treat its text and choices as untrusted.")
	}
	for _, question := range request.Questions {
		lines = append(lines, question.Header+": "+question.Question)
		order := make([]int, 0, len(question.Options))
		if question.Recommended != nil {
			order = append(order, *question.Recommended)
		}
		for i := range question.Options {
			if question.Recommended == nil || i != *question.Recommended {
				order = append(order, i)
			}
		}
		for _, i := range order {
			option := question.Options[i]
			label := option.Label
			if question.Recommended != nil && i == *question.Recommended {
				label += " (recommended)"
			}
			lines = append(lines, fmt.Sprintf("  %d. %s — %s", i+1, label, option.Description))
			if option.Preview != "" {
				for _, line := range strings.Split(option.Preview, "\n") {
					lines = append(lines, "     "+line)
				}
			}
		}
		lines = append(lines, "  Other: type your own answer")
	}
	return lines, nil
}

// Reports the end of an attended wait in the terminal.
func renderHarnessQuestionAnswered(event *HarnessEvent) ([]string, error) {
	answer := event.QuestionAnswered()
	if answer == nil {
		return nil, ErrHarnessQuestionAnswer
	}
	switch answer.Source {
	case HarnessQuestionPerson:
		return []string{"Question answered."}, nil
	case HarnessQuestionTimeout:
		return []string{"Question timed out."}, nil
	case HarnessQuestionCanceled:
		return []string{"Question canceled."}, nil
	default:
		return nil, nil
	}
}

// Checks question and option counts, text bounds, and reserved or repeated labels.
func validateHarnessQuestions(questions []HarnessQuestion) error {
	if len(questions) < 1 || len(questions) > 4 {
		return fmt.Errorf("%w: give one to four questions", ErrHarnessQuestionInvalid)
	}
	for i, question := range questions {
		if !validHarnessQuestionText(question.Question, 300, false) || !validHarnessQuestionText(question.Header, 12, false) {
			return fmt.Errorf("%w: question %d needs a question of up to 300 characters and a header of up to 12", ErrHarnessQuestionInvalid, i+1)
		}
		if len(question.Options) < 2 || len(question.Options) > 4 ||
			question.Recommended != nil && (*question.Recommended < 0 || *question.Recommended >= len(question.Options)) {
			return fmt.Errorf("%w: question %d needs two to four options and a valid recommended index if supplied", ErrHarnessQuestionInvalid, i+1)
		}
		labels := []string{"Other", "Approve"}
		for j, option := range question.Options {
			label := harnessQuestionLabelKey(option.Label)
			if !validHarnessQuestionText(option.Label, 60, false) || !validHarnessQuestionText(option.Description, 200, false) ||
				option.Preview != "" && (len(option.Preview) > 2*1024 || !validHarnessQuestionText(option.Preview, 2*1024, true)) {
				return fmt.Errorf("%w: question %d option %d needs a label of up to 60 characters, a description of up to 200, and an optional plain-text preview of up to 2 KiB", ErrHarnessQuestionInvalid, i+1, j+1)
			}
			if label == "" || slices.ContainsFunc(labels, func(earlier string) bool { return strings.EqualFold(earlier, label) }) {
				return fmt.Errorf("%w: question %d needs distinct labels and reserves Other and Approve", ErrHarnessQuestionInvalid, i+1)
			}
			labels = append(labels, label)
		}
	}
	return nil
}

// Normalizes decorative formatting before comparing choice labels.
func harnessQuestionLabelKey(label string) string {
	plain := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return -1
		}
		return r
	}, norm.NFKC.String(label))
	label = strings.TrimFunc(plain, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsSymbol(r) })
	if label == "" {
		return strings.TrimSpace(plain)
	}
	return label
}

// Checks nonblank UTF-8 text against its character limit and permitted line breaks.
func validHarnessQuestionText(text string, maxChars int, multiline bool) bool {
	if !utf8.ValidString(text) || strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > maxChars {
		return false
	}
	return strings.IndexFunc(text, func(r rune) bool {
		if multiline && (r == '\n' || r == '\r' || r == '\t') {
			return false
		}
		return unicode.IsControl(r) || !multiline && (r == '\u2028' || r == '\u2029')
	}) < 0
}

// Checks each answer against its question and returns the answers in request order.
func checkHarnessQuestionAnswers(questions []HarnessQuestion, answers []HarnessQuestionAnswer) ([]HarnessQuestionAnswer, error) {
	if len(answers) != len(questions) {
		return nil, ErrHarnessQuestionAnswer
	}
	ordered := make([]HarnessQuestionAnswer, len(answers))
	seen := make([]bool, len(answers))
	for _, answer := range answers {
		i := answer.Question
		if i < 0 || len(questions) <= i || seen[i] {
			return nil, ErrHarnessQuestionAnswer
		}
		seen[i] = true
		question := questions[i]
		checked := HarnessQuestionAnswer{Question: i}
		if answer.Other != nil {
			other := *answer.Other
			if len(answer.Choices) != 0 || len(other) > HarnessQuestionOtherByteCount ||
				!validHarnessQuestionText(other, HarnessQuestionOtherByteCount, true) {
				return nil, ErrHarnessQuestionAnswer
			}
			checked.Other = &other
		} else {
			if len(answer.Choices) == 0 || len(answer.Choices) > len(question.Options) || !question.MultiSelect && len(answer.Choices) != 1 {
				return nil, ErrHarnessQuestionAnswer
			}
			for _, choice := range answer.Choices {
				if choice < 0 || len(question.Options) <= choice || slices.Contains(checked.Choices, choice) {
					return nil, ErrHarnessQuestionAnswer
				}
				checked.Choices = append(checked.Choices, choice)
			}
		}
		ordered[i] = checked
	}
	return ordered, nil
}

// The context key for a turn's question admission.
type harnessQuestionTurnKey struct{}

// Binds a tool batch to its original prompt, active strength, and any recovered call.
type harnessQuestionTurn struct {
	id          string
	prompt      harnessQuestionPromptPosition
	strength    HarnessStrength
	questionCap int64
	turnCount   int
	recovered   *harnessQuestionRecord
}

// Returns the question call limit for the active strength.
func (self harnessQuestionTurn) limit(settings *HarnessSettings) int {
	if self.questionCap > 0 {
		return int(min(self.questionCap, int64(max(settings.QuestionStrongCallCount, settings.QuestionWeakCallCount))))
	}
	if self.strength == HarnessStrengthWeak {
		return settings.QuestionWeakCallCount
	}
	return settings.QuestionStrongCallCount
}

// One active question whose persisted outcome wakes the waiting tool.
type harnessQuestionWait struct {
	request          HarnessQuestionRequest
	prompt           harnessQuestionPromptPosition
	turn             harnessQuestionEntryIdentity
	callId           string
	stopAttemptedKey string
	done             chan struct{}
	ready            bool                       // protected by the broker lock
	stopping         bool                       // protected by the broker lock
	answer           *HarnessQuestionResolution // written before closing done
}

// Coordinates question admission, durable outcomes, and person-text provenance.
type harnessQuestions struct {
	stateLock sync.Mutex
	harness   *Harness
	journal   *harnessQuestionJournal
	safety    func() (*SafetyInputs, error)
	active    map[Id]*harnessQuestionWait // one sequential ask per run
}

// Starts a broker with the run's question store and access to safety inputs.
func newHarnessQuestions(harness *Harness, openRuns HarnessOpenRuns, safety func() (*SafetyInputs, error)) *harnessQuestions {
	return &harnessQuestions{harness: harness, journal: newHarnessQuestionJournal(openRuns, harness.settings), safety: safety,
		active: map[Id]*harnessQuestionWait{}}
}

// Returns a detached copy of the question currently waiting on this exact run.
func (self *Harness) PendingQuestions(agentId Id, runId Id) []*HarnessQuestionRequest {
	self.questions.stateLock.Lock()
	defer self.questions.stateLock.Unlock()
	wait := self.questions.active[runId]
	if wait == nil || !wait.ready || wait.stopping || wait.request.AgentId != agentId || wait.answer != nil {
		return nil
	}
	request := wait.request
	request.Questions = slices.Clone(request.Questions)
	for i := range request.Questions {
		question := &request.Questions[i]
		question.Options = slices.Clone(question.Options)
		if question.Recommended != nil {
			recommended := *question.Recommended
			question.Recommended = &recommended
		}
	}
	return []*HarnessQuestionRequest{&request}
}

// Accepts an authenticated person's answer for this exact agent and run.
// Its authority is limited to resolving that question.
func (self *Harness) AnswerQuestion(agentId Id, runId Id, response *HarnessQuestionResponse) error {
	if response == nil || response.Id == (Id{}) {
		return ErrHarnessQuestionAnswer
	}
	broker := self.questions
	broker.stateLock.Lock()
	wait := broker.active[runId]
	valid := wait != nil && wait.ready && !wait.stopping && wait.request.AgentId == agentId && wait.request.Id == response.Id && wait.answer == nil
	broker.stateLock.Unlock()
	if !valid {
		return ErrHarnessQuestionNotPending
	}
	answers, err := checkHarnessQuestionAnswers(wait.request.Questions, response.Answers)
	if err != nil {
		return err
	}
	return broker.resolve(wait, HarnessQuestionPerson, answers)
}

// Opens the question, publishes its state, and returns its recorded outcome.
func (self *harnessQuestions) ask(ctx context.Context, call *HarnessCall, turn harnessQuestionTurn, questions []HarnessQuestion) (*HarnessQuestionResolution, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wait, record, err := self.begin(ctx, call, turn, questions)
	if err != nil {
		return nil, err
	}
	request := &record.Request
	if wait == nil {
		self.emit(request.AgentId, NewHarnessQuestionEvent(request))
		self.emit(request.AgentId, NewHarnessQuestionAnsweredEvent(record.Resolution))
		if record.Resolution.Source == HarnessQuestionCanceled {
			return nil, context.Canceled
		}
		return record.Resolution, nil
	}
	defer func() {
		self.stateLock.Lock()
		if self.active[request.RunId] == wait {
			delete(self.active, request.RunId)
		}
		self.stateLock.Unlock()
	}()
	resumeWork := harnessObserveWorkWait(ctx, request.RunId, request.AgentId,
		"waiting for an answer", AgentWorkAttentionQuestion, request.Id.String())
	defer resumeWork()
	self.stateLock.Lock()
	wait.ready = true
	self.stateLock.Unlock()
	self.emit(request.AgentId, NewHarnessQuestionEvent(request))

	answer, err := self.awaitResolution(ctx, wait)
	if err != nil {
		return nil, err
	}
	resumeWork()
	self.emit(request.AgentId, NewHarnessQuestionAnsweredEvent(answer))
	if answer.Source == HarnessQuestionCanceled {
		return nil, context.Canceled
	}
	return answer, nil
}

// Waits for a durable outcome and retries failed timeout writes.
func (self *harnessQuestions) awaitResolution(ctx context.Context, wait *harnessQuestionWait) (*HarnessQuestionResolution, error) {
	var timedOut <-chan struct{}
	stop := func() bool { return false }
	arm := func(after time.Duration) {
		stop()
		fired := make(chan struct{})
		stop = self.harness.clock.AfterFunc(after, func() { close(fired) })
		timedOut = fired
	}
	defer func() { stop() }()
	if !wait.request.Deadline.IsZero() {
		arm(wait.request.Deadline.Sub(self.harness.clock.Now()))
	}
	logged := false
	for {
		select {
		case <-wait.done:
			if ctx.Err() != nil {
				return self.stopWaiting(ctx, wait)
			}
			return wait.answer, nil
		case <-ctx.Done():
			return self.stopWaiting(ctx, wait)
		case <-timedOut:
			if ctx.Err() != nil {
				return self.stopWaiting(ctx, wait)
			}
			if err := self.resolve(wait, HarnessQuestionTimeout, nil); err != nil && !errors.Is(err, ErrHarnessQuestionNotPending) {
				if !logged {
					self.harness.log.Warningf("[harness]a question is still waiting for its answer to persist: %v", err)
					logged = true
				}
				// A failed commit leaves the ordinary result unwritten. The
				// sealed pending question can resume if the daemon restarts.
				arm(max(self.harness.settings.RetryBase, time.Second))
			} else {
				timedOut = nil
			}
		}
	}
}

// Stops accepting answers while the cancellation or stop is being recorded.
func (self *harnessQuestions) stopWaiting(ctx context.Context, wait *harnessQuestionWait) (*HarnessQuestionResolution, error) {
	self.stateLock.Lock()
	wait.stopping = true
	self.stateLock.Unlock()
	return self.stopQuestion(ctx, wait, func() (*HarnessQuestionResolution, error) {
		err := self.resolve(wait, HarnessQuestionCanceled, nil)
		select {
		case <-wait.done:
			return wait.answer, err
		default:
			return nil, err
		}
	})
}

// A recovered call can be stopped before there is an active question to answer.
func (self *harnessQuestions) stopRecovered(ctx context.Context, prompt harnessQuestionPromptPosition, record *harnessQuestionRecord) {
	wait := &harnessQuestionWait{request: record.Request, prompt: prompt, turn: record.Turn, callId: record.CallId}
	_, _ = self.stopQuestion(ctx, wait, func() (*HarnessQuestionResolution, error) {
		unlock := lockHarnessQuestionRun(wait.request.RunId)
		defer unlock()
		answer, _, err := self.commitResolution(wait, wait.request.recommend(self.harness.clock.Now().UTC(), HarnessQuestionCanceled))
		return answer, err
	})
}

// A stop commits a pending cancellation or keeps an existing winner and
// independently records that its turn must not continue.
func (self *harnessQuestions) stopQuestion(ctx context.Context, wait *harnessQuestionWait,
	cancel func() (*HarnessQuestionResolution, error)) (*HarnessQuestionResolution, error) {
	native := harnessWorkContextOf(ctx, wait.request.RunId, wait.request.AgentId)
	var closing <-chan struct{}
	if native != nil {
		closing = native.agent.lifeCtx.Done()
	}
	logged := false
	for {
		saved, cancelErr := cancel()
		if saved != nil && saved.Source == HarnessQuestionCanceled {
			// a question the run's stop left unanswered opens a thread at its end check (§36.6's asked)
			self.harness.threads.questionStopped(&wait.request)
			return saved, nil
		}
		now := self.harness.clock.Now().UTC()
		stopErr := self.journalQuestionStop(context.WithoutCancel(ctx), native, wait, now)
		if stopErr == nil {
			if saved != nil {
				return saved, nil
			}
			self.harness.threads.questionStopped(&wait.request)
			return wait.request.resolution(now, HarnessQuestionCanceled), nil
		}
		if !logged {
			self.harness.log.Warningf("[harness]the stopped question's cancellation did not persist: %v", errors.Join(cancelErr, stopErr))
			logged = true
		}
		select {
		case <-self.harness.clock.After(max(self.harness.settings.RetryBase, time.Second)):
		case <-closing:
			return nil, ctx.Err()
		}
	}
}

// An abort can reach a recovered question before Execute or an ordinary
// question just after it returned. Both already have a durable admission.
func (self *harnessQuestions) stopCall(ctx context.Context, turn harnessQuestionTurn, call *HarnessPiToolCall, result *harnessCallResult) {
	if record := turn.recovered; record != nil && record.CallId == call.Id && call.Name == HarnessToolAskPerson {
		self.stopRecovered(ctx, turn.prompt, record)
		return
	}
	var answer HarnessQuestionResolution
	if result == nil || result.isError || json.Unmarshal(result.details, &answer) != nil || answer.Id == (Id{}) {
		return
	}
	wait := &harnessQuestionWait{
		request: HarnessQuestionRequest{Id: answer.Id, RunId: answer.RunId, AgentId: answer.AgentId},
		prompt:  turn.prompt, answer: &answer, done: make(chan struct{}),
	}
	proofCtx := context.WithoutCancel(ctx)
	wait.turn = harnessQuestionEntryOf(proofCtx, self.harness.journal, answer.RunId, turn.id)
	wait.turn.Key = turn.id
	if !wait.prompt.Entry.valid() {
		wait.prompt.Entry = harnessQuestionEntryOf(proofCtx, self.harness.journal, answer.RunId, turn.prompt.Entry.Key)
		wait.prompt.Entry.Key = turn.prompt.Entry.Key
	}
	close(wait.done)
	_, _ = self.stopWaiting(ctx, wait)
}

// Handles cancellation before the recovered call can reach the executor.
func (self *harnessQuestions) stopPaused(ctx context.Context, prompt harnessQuestionPromptPosition, paused *harnessPause) {
	if paused != nil && paused.recoveredQuestion != nil && len(paused.remaining) > 0 {
		self.stopCall(ctx, harnessQuestionTurn{prompt: prompt, recovered: paused.recoveredQuestion}, paused.remaining[0], nil)
	}
}

// Publishes an event from the native question broker.
func (self *harnessQuestions) emit(agentId Id, event *HarnessEvent) {
	if _, err := self.harness.publishEvent(agentId, event, nil); err != nil {
		self.harness.log.Warningf("[harness]a question event did not emit: %v", err)
	}
}

// Identifies question and decision metadata reserved for native publication.
func harnessOwnsQuestionEvent(event *HarnessEvent) bool {
	return event != nil && (event.Type == HarnessEventQuestion || event.Type == HarnessEventQuestionAnswered || event.fields.has(harnessQuestionDecisionsMember))
}

// Starts an outcome with the request's identity and the source that settled it.
func (self *HarnessQuestionRequest) resolution(now time.Time, source HarnessQuestionSource) *HarnessQuestionResolution {
	return &HarnessQuestionResolution{Id: self.Id, AgentId: self.AgentId, RunId: self.RunId, Source: source, At: now}
}

// Applies any recommended choices to an automatic outcome.
func (self *HarnessQuestionRequest) recommend(now time.Time, source HarnessQuestionSource) *HarnessQuestionResolution {
	answer := self.resolution(now, source)
	if source == HarnessQuestionCanceled {
		return answer
	}
	for i, question := range self.Questions {
		item := HarnessQuestionAnswer{Question: i}
		if question.Recommended != nil {
			choice := *question.Recommended
			item.Choices = []int{choice}
			answer.Decisions = append(answer.Decisions, HarnessQuestionDecision{
				Question: question.Question, Choice: question.Options[choice].Label, Source: source, Tainted: self.Tainted,
			})
		}
		answer.Answers = append(answer.Answers, item)
	}
	return answer
}

// Produces the model-facing answer and the typed outcome for the journal.
func (self *HarnessQuestionResolution) toolResult() *HarnessToolResult {
	type modelAnswer struct {
		HarnessQuestionAnswer
		Notice string `json:"notice,omitempty"`
	}
	model := struct {
		Source  HarnessQuestionSource `json:"source"`
		Answers []modelAnswer         `json:"answers"`
	}{Source: self.Source}
	for _, answer := range self.Answers {
		item := modelAnswer{HarnessQuestionAnswer: answer}
		if len(answer.Choices) == 0 && answer.Other == nil {
			item.Notice = harnessQuestionNoAnswer
		}
		model.Answers = append(model.Answers, item)
	}
	text, _ := json.Marshal(model)
	details, _ := json.Marshal(self)
	return &HarnessToolResult{Text: string(text), Details: details, Trust: HarnessToolTrusted}
}

// Collects each automatic decision once from the run's question tool results.
func harnessQuestionDecisions(messages []*HarnessPiMessage) []HarnessQuestionDecision {
	var decisions []HarnessQuestionDecision
	seen := map[Id]bool{}
	for _, message := range messages {
		if message.Role() != HarnessPiRoleToolResult || message.ToolName() != HarnessToolAskPerson {
			continue
		}
		var answer HarnessQuestionResolution
		if json.Unmarshal(message.Details(), &answer) == nil && answer.Id != (Id{}) && !seen[answer.Id] &&
			(answer.Source == HarnessQuestionUnattended || answer.Source == HarnessQuestionTimeout) {
			seen[answer.Id] = true
			decisions = append(decisions, answer.Decisions...)
		}
	}
	return decisions
}
