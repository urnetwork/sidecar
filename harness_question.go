//go:build !ios_extension && !sidecar_http

// Question cards are scoped to an agent and run. Only a durable resolution can close a card.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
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
	HarnessQuestionOtherByteCount = 2 * 1024
	// What a card shows whole beside one option.
	harnessQuestionPreviewByteCount = 2 * 1024
	// The room a card has for a question's title.
	harnessQuestionHeaderCharCount = 12
	// What it shows of an option: its label, and the line below that.
	harnessQuestionLabelCharCount       = 60
	harnessQuestionDescriptionCharCount = 200
	// What a question that nobody answered comes back with, whatever it asked. A model took its own recommendation, given
	// back to it, for its person's yes, and deleted a folder of theirs.
	harnessQuestionNoAnswer = "Nobody is there to answer. Nothing was decided, and none of your options was chosen. Don't ask this again. " +
		"Do all the rest that your person asked now. " +
		"If you asked for a fact, it is still unknown: look for it in files you haven't read, and write no guess into their files. " +
		"What they didn't ask for and can't be undone, or deletes, overwrites, sends, publishes, pays, shares or gives rights, stays undone: " +
		"name the open question in your last message."
	// How every refused question begins, so that no model takes one for asked.
	harnessQuestionNotAsked     = "Not asked, so your person has no question from you"
	harnessQuestionStartsPrompt = "sidecarQuestionStartsPrompt"
	// agent_end's member naming the questions that nobody answered.
	harnessQuestionUnansweredMember = "unanswered"
)

var (
	ErrHarnessQuestionInvalid    = errors.New("invalid questions")
	ErrHarnessQuestionAnswer     = errors.New("the answer does not fit the questions")
	ErrHarnessQuestionNotPending = errors.New("the question is no longer waiting for an answer")
	ErrHarnessQuestionCap        = errors.New(harnessQuestionNotAsked)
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

// The indexes of the choices as a card lists them: the recommended one first, then the others as the agent gave them
// (DESIGN-UI T32, CN6). An answer names a choice by its index, wherever the card lists it.
func (self *HarnessQuestion) ListedOptions() []int {
	order := make([]int, 0, len(self.Options))
	if self.Recommended != nil {
		order = append(order, *self.Recommended)
	}
	for i := range self.Options {
		if self.Recommended == nil || i != *self.Recommended {
			order = append(order, i)
		}
	}
	return order
}

// A choice's label as a card shows it, the recommended one marked.
func (self *HarnessQuestion) ListedLabel(index int) string {
	label := self.Options[index].Label
	if self.Recommended != nil && index == *self.Recommended {
		label += " (recommended)"
	}
	return label
}

// The card raised by one call, with the run's provenance and any deadline.
type HarnessQuestionRequest struct {
	Id        Id                `json:"id"`
	AgentId   Id                `json:"agent"`
	RunId     Id                `json:"run"`
	Questions []HarnessQuestion `json:"questions"`
	AskedAt   time.Time         `json:"asked_at"`
	Deadline  time.Time         `json:"deadline,omitzero"`
	// True when the model can work on independent steps while this card is pending.
	Working  bool `json:"working,omitempty"`
	Attended bool `json:"attended"`
	Tainted  bool `json:"tainted"`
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
	HarnessQuestionWithdrawn  HarnessQuestionSource = "withdrawn"
)

// Names a question that nobody answered and carries its provenance. Nothing was decided, so there is no choice: only a
// record of an earlier release, which took the run's own recommendation, holds one.
type HarnessQuestionDecision struct {
	Question string                `json:"question"`
	Choice   string                `json:"choice,omitempty"`
	Source   HarnessQuestionSource `json:"source"`
	Tainted  bool                  `json:"tainted"`
}

// Formats the open question for the person's view.
func (self HarnessQuestionDecision) Text() string {
	return "Nobody answered, so nothing was decided: " + self.Question
}

// A question's recorded outcome, including its source and what nobody answered.
type HarnessQuestionResolution struct {
	Id         Id                        `json:"id"`
	AgentId    Id                        `json:"agent"`
	RunId      Id                        `json:"run"`
	Source     HarnessQuestionSource     `json:"source"`
	At         time.Time                 `json:"at"`
	Answers    []HarnessQuestionAnswer   `json:"answers,omitempty"`
	Why        string                    `json:"why,omitempty"`
	Unanswered []HarnessQuestionDecision `json:"unanswered,omitempty"`
	// In a record of an earlier release alone (recommend).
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
	case HarnessQuestionPerson, HarnessQuestionUnattended, HarnessQuestionTimeout, HarnessQuestionCanceled, HarnessQuestionWithdrawn:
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
		for _, i := range question.ListedOptions() {
			option := question.Options[i]
			lines = append(lines, fmt.Sprintf("  %d. %s — %s", i+1, question.ListedLabel(i), option.Description))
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
	case HarnessQuestionWithdrawn:
		return []string{"Withdrawn: " + answer.Why}, nil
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
		if issue := harnessQuestionTextIssue("question", question.Question, 300, false) +
			harnessQuestionTextIssue("header", question.Header, harnessQuestionHeaderCharCount, false); issue != "" {
			return fmt.Errorf("%w: question %d%s", ErrHarnessQuestionInvalid, i+1, issue)
		}
		if len(question.Options) < 2 || len(question.Options) > 4 ||
			question.Recommended != nil && (*question.Recommended < 0 || *question.Recommended >= len(question.Options)) {
			return fmt.Errorf("%w: question %d needs two to four options and a valid recommended index if supplied", ErrHarnessQuestionInvalid, i+1)
		}
		labels := []string{"Other", "Approve"}
		for j, option := range question.Options {
			label := harnessQuestionLabelKey(option.Label)
			issue := harnessQuestionTextIssue("label", option.Label, harnessQuestionLabelCharCount, false) +
				harnessQuestionTextIssue("description", option.Description, harnessQuestionDescriptionCharCount, false)
			switch {
			case option.Preview == "":
			case harnessQuestionPreviewByteCount < len(option.Preview):
				issue += fmt.Sprintf(`: "preview" has %d bytes, and at most %d fit`, len(option.Preview), harnessQuestionPreviewByteCount)
			default:
				issue += harnessQuestionTextIssue("preview", option.Preview, harnessQuestionPreviewByteCount, true)
			}
			if issue != "" {
				return fmt.Errorf("%w: question %d option %d%s", ErrHarnessQuestionInvalid, i+1, j+1, issue)
			}
			switch at := slices.IndexFunc(labels, func(earlier string) bool { return strings.EqualFold(earlier, label) }); {
			case label == "":
				return fmt.Errorf("%w: question %d option %d has a label with no letter in it", ErrHarnessQuestionInvalid, i+1, j+1)
			case at == 0:
				return fmt.Errorf("%w: question %d option %d: leave out Other, since your person can always write an answer of their own", ErrHarnessQuestionInvalid, i+1, j+1)
			case at == 1:
				return fmt.Errorf("%w: question %d option %d: no label is Approve, which is an approval's. Say what is chosen", ErrHarnessQuestionInvalid, i+1, j+1)
			case 1 < at:
				return fmt.Errorf("%w: question %d options %d and %d have the same label", ErrHarnessQuestionInvalid, i+1, at-1, j+1)
			}
			labels = append(labels, label)
		}
	}
	return nil
}

// A title as a card has room for it: its first whole words that fit, or the start of a first word that is longer. The
// question beside it says everything, so a long title is no reason to refuse the call.
func harnessQuestionHeader(header string) string {
	return harnessWholeWords(header, harnessQuestionHeaderCharCount)
}

// The first whole words of text that fit in count characters, or the start of a first word that is longer.
func harnessWholeWords(text string, count int) string {
	fits := ""
	for _, word := range strings.Fields(text) {
		longer := strings.TrimSpace(fits + " " + word)
		if count < utf8.RuneCountInString(longer) {
			if fits == "" {
				return harnessCut(word, count)
			}
			break
		}
		fits = longer
	}
	return fits
}

// An option whose label is longer than a card has room for: the label's first words, with the whole of it at the start of
// the line below, so that the person reads all of it before they choose. False where that has no room for it either.
func harnessQuestionLongLabel(label string, description string) (string, string, bool) {
	label = strings.TrimSpace(label)
	below := label
	if description = strings.TrimSpace(description); description != "" {
		if !strings.ContainsAny(label[len(label)-1:], ".:;!?") {
			below += "."
		}
		below += " " + description
	}
	if !validHarnessQuestionText(below, harnessQuestionDescriptionCharCount, false) {
		return "", "", false
	}
	return strings.TrimSuffix(harnessWholeWords(label, harnessQuestionLabelCharCount-1), "…") + "…", below, true
}

// text cut to count characters, a cut shown by its last one.
func harnessCut(text string, count int) string {
	if utf8.RuneCountInString(text) <= count {
		return text
	}
	return string([]rune(text)[:max(count-1, 0)]) + "…"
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

// Why the member's text can't stand on a card, as the end of a sentence that names the question, or empty. What the person
// reads is never cut, so it says by how much the text is too long.
func harnessQuestionTextIssue(member, text string, maxChars int, multiline bool) string {
	name := ": " + strconv.Quote(member)
	switch count := utf8.RuneCountInString(text); {
	case validHarnessQuestionText(text, maxChars, multiline):
		return ""
	case strings.TrimSpace(text) == "":
		return name + " needs text"
	case maxChars < count:
		return name + " has " + strconv.Itoa(count) + " characters, and at most " + strconv.Itoa(maxChars) + " fit"
	case multiline:
		return name + " holds a character that isn't plain text"
	}
	return name + " holds a line break or a character that isn't plain text"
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
	// How long a question or permission prompt of a driven harness's own waits (K-124), zero for ask_person. The person
	// is asked wherever they are, the harness's turn waits, and at the limit nothing is decided for them.
	waits time.Duration
	// The program's own Program.QuestionTimeout, zero where it names none.
	programTimeout time.Duration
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

// Why a prompt with these questions asks no more, nil where it may. Those that nobody was there for are no part of the
// limit once somebody is, who never saw them. While nobody is, every one of them is.
func (self harnessQuestionTurn) limited(settings *HarnessSettings, records []harnessQuestionRecord, attended bool) error {
	unattended := 0
	for i := range records {
		if !records[i].Request.Attended {
			unattended += 1
		}
	}
	asked := len(records)
	if attended {
		asked -= unattended
	}
	if asked < self.limit(settings) {
		return nil
	}
	already := " already"
	if !attended && unattended == asked {
		already = ", and nobody was there"
	}
	return refusalSaying(ErrHarnessQuestionCap, fmt.Sprintf("%s: this run has asked %d%s. Go on with the rest, and say what is open in your last message.", harnessQuestionNotAsked, asked, already))
}

// How long the question waits for the person, zero for no limit: as its program says, else as this device does.
func (self harnessQuestionTurn) timeout(settings *HarnessSettings) time.Duration {
	if 0 < self.waits {
		return self.waits
	}
	if 0 < self.programTimeout {
		return self.programTimeout
	}
	return settings.QuestionTimeout
}

// One active question whose persisted outcome wakes the waiting tool.
type harnessQuestionWait struct {
	request          HarnessQuestionRequest
	prompt           harnessQuestionPromptPosition
	turn             harnessQuestionEntryIdentity
	callId           string
	stopAttemptedKey string
	done             chan struct{}
	working          bool                       // active delivery mode, protected by the broker lock
	ready            bool                       // protected by the broker lock
	stopping         bool                       // protected by the broker lock
	filed            bool                       // its run ended while it waited, so threads name it; protected by the broker lock
	driven           bool                       // a driven harness's own prompt, which only its own turn can take an answer to
	answer           *HarnessQuestionResolution // written before closing done
}

// Coordinates question admission, durable outcomes, and person-text provenance.
type harnessQuestions struct {
	stateLock sync.Mutex
	harness   *Harness
	journal   *harnessQuestionJournal
	safety    func() (*SafetyInputs, error)
	active    map[Id]*harnessQuestionWait // by question id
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
	var pending []*HarnessQuestionRequest
	for _, wait := range self.questions.active {
		if wait.request.RunId != runId || !wait.ready || wait.stopping || wait.request.AgentId != agentId || wait.answer != nil {
			continue
		}
		request := wait.request
		request.Working = wait.working
		request.Questions = slices.Clone(request.Questions)
		for i := range request.Questions {
			question := &request.Questions[i]
			question.Options = slices.Clone(question.Options)
			if question.Recommended != nil {
				recommended := *question.Recommended
				question.Recommended = &recommended
			}
		}
		pending = append(pending, &request)
	}
	slices.SortFunc(pending, func(a, b *HarnessQuestionRequest) int {
		if order := a.AskedAt.Compare(b.AskedAt); order != 0 {
			return order
		}
		return bytes.Compare(a.Id[:], b.Id[:])
	})
	return pending
}

// Accepts an authenticated person's answer for this exact agent and run.
// Its authority is limited to resolving that question.
func (self *Harness) AnswerQuestion(agentId Id, runId Id, response *HarnessQuestionResponse) error {
	if response == nil || response.Id == (Id{}) {
		return ErrHarnessQuestionAnswer
	}
	broker := self.questions
	broker.stateLock.Lock()
	wait := broker.active[response.Id]
	valid := wait != nil && wait.request.RunId == runId && wait.ready && !wait.stopping && wait.request.AgentId == agentId && wait.request.Id == response.Id && wait.answer == nil
	broker.stateLock.Unlock()
	if !valid {
		return ErrHarnessQuestionNotPending
	}
	answers, err := checkHarnessQuestionAnswers(wait.request.Questions, response.Answers)
	if err != nil {
		return err
	}
	return broker.resolve(wait, HarnessQuestionPerson, answers, "")
}

// Opens the question, publishes its state, and returns its recorded outcome.
func (self *harnessQuestions) ask(ctx context.Context, call *HarnessCall, turn harnessQuestionTurn, questions []HarnessQuestion) (*HarnessToolResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wait, record, err := self.begin(ctx, call, turn, questions)
	if err != nil {
		return nil, err
	}
	request := &record.Request
	noteHarnessQuestionTargets(self.safetyInputs(), request)
	if wait == nil {
		self.emit(request.AgentId, NewHarnessQuestionEvent(request))
		self.emit(request.AgentId, NewHarnessQuestionAnsweredEvent(record.Resolution))
		if record.Resolution.Source == HarnessQuestionCanceled {
			return nil, context.Canceled
		}
		return record.Resolution.toolResult(), nil
	}
	asynchronous := call.agent != nil && self.harness.settings.AskAndContinue && call.agent.controls.AskAndContinue.enabled(true) && turn.recovered == nil
	if !asynchronous {
		resumeWork := harnessObserveWorkWait(ctx, request.RunId, request.AgentId,
			"waiting for an answer", AgentWorkAttentionQuestion, request.Id.String())
		defer resumeWork()
	}
	// Report the actual delivery path, including any measured override. A
	// recovered blocking call must not inherit a previous session's mode.
	request.Working = asynchronous
	self.stateLock.Lock()
	wait.working = asynchronous
	wait.ready = true
	self.stateLock.Unlock()
	self.emit(request.AgentId, NewHarnessQuestionEvent(request))
	if asynchronous {
		self.watchAnswer(call.agent, wait)
		return request.asked(), nil
	}
	answer, err := self.awaitResolution(ctx, wait, HarnessWaitHoldsAgent)
	if err != nil {
		return nil, err
	}
	return answer.toolResult(), nil
}

// Puts a driven harness's own prompt to the person, and holds its turn until there is an outcome (K-124).
func (self *harnessQuestions) askPrompt(ctx context.Context, call *HarnessCall, turn harnessQuestionTurn, questions []HarnessQuestion) (*HarnessQuestionResolution, error) {
	if err := validateHarnessQuestions(questions); err != nil {
		return nil, err
	}
	wait, record, err := self.begin(ctx, call, turn, questions)
	if err != nil {
		return nil, err
	}
	request := &record.Request
	noteHarnessQuestionTargets(self.safetyInputs(), request)
	if wait == nil {
		// only a prompt already resolved has no wait, and a harness never asks the same one twice
		return nil, ErrHarnessQuestionNotPending
	}
	resumeWork := harnessObserveWorkWait(ctx, request.RunId, request.AgentId,
		"waiting for an answer", AgentWorkAttentionQuestion, request.Id.String())
	defer resumeWork()
	self.stateLock.Lock()
	wait.ready = true
	self.stateLock.Unlock()
	self.emit(request.AgentId, NewHarnessQuestionEvent(request))
	return self.awaitResolution(ctx, wait, HarnessWaitHoldsAgent)
}

// A receipt identifies the question even if the agent ends its turn before the answer arrives.
func (self *HarnessQuestionRequest) asked() *HarnessToolResult {
	receipt := struct {
		Asked  Id     `json:"asked"`
		Notice string `json:"notice"`
	}{Asked: self.Id, Notice: "Go on with what the answer won't change; the answer comes as a message."}
	text, _ := json.Marshal(receipt)
	return &HarnessToolResult{Text: string(text), Details: text, Trust: HarnessToolTrusted}
}

// Only the agent that asked may close a question. A withdrawal never refunds its prompt allowance.
func (self *harnessQuestions) withdraw(call *HarnessCall, id Id, why string) (*HarnessToolResult, error) {
	self.stateLock.Lock()
	wait := self.active[id]
	valid := wait != nil && wait.ready && wait.request.RunId == call.Run().Id() && wait.request.AgentId == call.AgentId()
	self.stateLock.Unlock()
	if !valid {
		return nil, ErrHarnessQuestionNotPending
	}
	if err := self.resolve(wait, HarnessQuestionWithdrawn, nil, why); err != nil {
		return nil, err
	}
	details, _ := json.Marshal(wait.answer)
	return &HarnessToolResult{Text: "Withdrawn: " + why, Details: details, Trust: HarnessToolTrusted}, nil
}

// Keep attention independent of the issuing tool, whose work ends at its receipt.
// Another active operation still takes precedence over the waiting label.
func (self *harnessQuestions) watchAnswer(agent *harnessAgent, wait *harnessQuestionWait) {
	ctx := agent.workContext(agent.lifeCtx)
	resume := harnessObserveWorkWait(ctx, wait.request.RunId, wait.request.AgentId,
		"waiting for an answer", AgentWorkAttentionQuestion, wait.request.Id.String())
	agent.goWaking(func() {
		// the question outlives its run and the run's limit, still answerable (§35.9, §36.6)
		answer, err := self.awaitResolution(context.WithValue(ctx, harnessParkedDeadlineKey{}, true), wait, HarnessWaitHoldsCall)
		resume()
		if err == nil {
			self.deliverAnswer(ctx, agent, wait, answer)
			self.closeThread(ctx, wait, answer)
		}
	})
}

// Delivers the person's choices as a steer or resumes an idle run. A withdrawal already answered its own call.
func (self *harnessQuestions) deliverAnswer(ctx context.Context, agent *harnessAgent, wait *harnessQuestionWait, answer *HarnessQuestionResolution) {
	if answer.Source == HarnessQuestionWithdrawn {
		return
	}
	text := answer.deliveredText(wait.request.Questions)
	if err := agent.deliverLater(ctx, text, answer.Source == HarnessQuestionPerson, answer.Unanswered...); err != nil && ctx.Err() == nil {
		self.harness.log.Warningf("[harness]could not deliver the question's answer: %v", err)
	}
}

// What the agent reads of an answer, or of none that came in time. The person may have written more than one line, and none of
// them reads as ours.
func (self *HarnessQuestionResolution) deliveredText(questions []HarnessQuestion) string {
	var lines []string
	for _, selection := range self.Answers {
		question := questions[selection.Question]
		var labels []string
		if selection.Other != nil {
			labels = append(labels, *selection.Other)
		}
		for _, i := range selection.Choices {
			labels = append(labels, question.Options[i].Label)
		}
		lines = append(lines, question.Question+": "+strings.Join(labels, ", "))
	}
	if self.Source == HarnessQuestionTimeout {
		lines = nil
		for _, question := range questions {
			lines = append(lines, question.Question)
		}
		return "[sidecar] No answer came in time to: " + harnessQuoteOwnLines(strings.Join(lines, "\n")) + "\n" + harnessQuestionNoAnswer
	}
	return "[sidecar] The person answered: " + harnessQuoteOwnLines(strings.Join(lines, "\n"))
}

// Keeps the original deadline until a durable winner is known. A failed timeout commit leaves the question open. Where
// the wait holds the agent, the run's own limit ends it too: nobody answered, so the question stays as an open thread.
func (self *harnessQuestions) awaitResolution(ctx context.Context, wait *harnessQuestionWait, holds HarnessWaitHolds) (*HarnessQuestionResolution, error) {
	request := wait.request
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.active, request.Id)
	}()
	w := &HarnessWait{Row: "K-95", Cause: HarnessWaitPerson, On: "your answer to " + request.Questions[0].Question, Holds: holds,
		Deadline: request.Deadline, RunId: request.RunId, AgentId: request.AgentId, CallId: wait.callId}
	if wait.driven {
		w.Row = "K-124"
	}
	source := HarnessQuestionTimeout
	for {
		err := self.harness.Wait(ctx, w, wait.done, func() error { return self.resolve(wait, source, nil, "") })
		if ctx.Err() != nil {
			return self.stopWaiting(ctx, wait)
		}
		if errors.Is(err, ErrHarnessWaitDeadline) {
			// only the run's limit answers so; past it, a retry waits on its own timer alone
			ctx, source = context.WithValue(ctx, harnessParkedDeadlineKey{}, true), HarnessQuestionCanceled
			err = self.resolve(wait, source, nil, "")
		}
		if err != nil && !errors.Is(err, ErrHarnessQuestionNotPending) {
			if errors.Is(err, ErrHarnessWaitInvalid) {
				return nil, err
			}
			self.harness.log.Warningf("[harness]a question is still waiting for its answer to persist: %v", err)
			w.Deadline = self.harness.clock.Now().Add(max(self.harness.settings.RetryBase, time.Second))
			continue
		}
		answer := wait.answer
		self.emit(request.AgentId, NewHarnessQuestionAnsweredEvent(answer))
		if answer.Source == HarnessQuestionCanceled {
			if source == HarnessQuestionCanceled {
				self.leaveOpen(wait)
				return nil, ErrHarnessWaitDeadline
			}
			return nil, context.Canceled
		}
		return answer, nil
	}
}

// Opens a thread for a question its run left unanswered. A driven harness's prompt ends with its turn, so an answer
// given later would reach nothing.
func (self *harnessQuestions) leaveOpen(wait *harnessQuestionWait) {
	if !wait.driven {
		self.harness.threads.questionStopped(&wait.request)
	}
}

// Stops accepting answers while the cancellation or stop is being recorded.
func (self *harnessQuestions) stopWaiting(ctx context.Context, wait *harnessQuestionWait) (*HarnessQuestionResolution, error) {
	self.stateLock.Lock()
	wait.stopping = true
	self.stateLock.Unlock()
	return self.stopQuestion(ctx, wait, func() (*HarnessQuestionResolution, error) {
		err := self.resolve(wait, HarnessQuestionCanceled, nil, "")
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
		answer, _, err := self.commitResolution(wait, wait.request.resolution(self.harness.clock.Now().UTC(), HarnessQuestionCanceled))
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
			self.leaveOpen(wait)
			return saved, nil
		}
		now := self.harness.clock.Now().UTC()
		stopErr := self.journalQuestionStop(context.WithoutCancel(ctx), native, wait, now)
		if stopErr == nil {
			if saved != nil {
				return saved, nil
			}
			self.leaveOpen(wait)
			return wait.request.resolution(now, HarnessQuestionCanceled), nil
		}
		if !logged {
			self.harness.log.Warningf("[harness]the stopped question's cancellation did not persist: %v", errors.Join(cancelErr, stopErr))
			logged = true
		}
		retry := &HarnessWait{Row: "K-26", Cause: HarnessWaitStore, Holds: HarnessWaitHoldsCall,
			On: "a durable cancellation of the question", RunId: wait.request.RunId, AgentId: wait.request.AgentId,
			CallId: wait.callId, Deadline: self.harness.clock.Now().Add(max(self.harness.settings.RetryBase, time.Second))}
		err := self.harness.Wait(context.WithoutCancel(ctx), retry, closing, nil)
		if !errors.Is(err, ErrHarnessWaitDeadline) {
			return nil, errors.Join(ctx.Err(), err)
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
	self.harness.threads.notifyReview()
	if _, err := self.harness.publishEvent(agentId, event, nil); err != nil {
		self.harness.log.Warningf("[harness]a question event did not emit: %v", err)
	}
}

// Identifies question metadata reserved for native publication.
func harnessOwnsQuestionEvent(event *HarnessEvent) bool {
	return event != nil && (event.Type == HarnessEventQuestion || event.Type == HarnessEventQuestionAnswered || event.fields.has(harnessQuestionUnansweredMember))
}

// Starts an outcome with the request's identity and the source that settled it.
func (self *HarnessQuestionRequest) resolution(now time.Time, source HarnessQuestionSource) *HarnessQuestionResolution {
	return &HarnessQuestionResolution{Id: self.Id, AgentId: self.AgentId, RunId: self.RunId, Source: source, At: now}
}

// The outcome of a question that nobody answered: no choice, whatever the run recommended.
func (self *HarnessQuestionRequest) unanswered(now time.Time, source HarnessQuestionSource) *HarnessQuestionResolution {
	answer := self.resolution(now, source)
	for _, question := range self.Questions {
		answer.Unanswered = append(answer.Unanswered, HarnessQuestionDecision{Question: question.Question, Source: source, Tainted: self.Tainted})
	}
	return answer
}

// The outcome that an earlier release recorded where nobody answered, with each recommendation as the choice. It is made
// only to know such a record.
func (self *HarnessQuestionRequest) recommend(now time.Time, source HarnessQuestionSource) *HarnessQuestionResolution {
	answer := self.resolution(now, source)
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

// Whether text is the answer that the model was given: this release's, or an earlier one's, which a record may hold.
func (self *HarnessQuestionResolution) answered(text string) bool {
	return text == self.toolResult().Text || text == self.earlierText()
}

// Produces the model-facing answer and the typed outcome for the journal. Where nobody answered, it says so and holds no
// choice, one that an earlier release recorded among them.
func (self *HarnessQuestionResolution) toolResult() *HarnessToolResult {
	details, _ := json.Marshal(self)
	model := struct {
		Source  HarnessQuestionSource   `json:"source"`
		Answers []HarnessQuestionAnswer `json:"answers"`
		Notice  string                  `json:"notice,omitempty"`
	}{Source: self.Source, Answers: self.Answers}
	if self.Source == HarnessQuestionUnattended || self.Source == HarnessQuestionTimeout {
		model.Answers, model.Notice = []HarnessQuestionAnswer{}, harnessQuestionNoAnswer
	}
	text, _ := json.Marshal(model)
	return &HarnessToolResult{Text: string(text), Details: details, Trust: HarnessToolTrusted}
}

// The answer as an earlier release gave it to the model, with the recommendation as the choice.
func (self *HarnessQuestionResolution) earlierText() string {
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
			item.Notice = "no one to ask: decide, say why in your result, and go on"
		}
		model.Answers = append(model.Answers, item)
	}
	text, _ := json.Marshal(model)
	return string(text)
}

// Collects each question that nobody answered once, from its own result or from the later message that said so.
func harnessQuestionsUnanswered(messages []*HarnessPiMessage) []HarnessQuestionDecision {
	var unanswered []HarnessQuestionDecision
	seen := map[Id]bool{}
	for _, message := range messages {
		unanswered = append(unanswered, message.decisions...)
		if message.Role() != HarnessPiRoleToolResult || message.ToolName() != HarnessToolAskPerson {
			continue
		}
		var answer HarnessQuestionResolution
		if json.Unmarshal(message.Details(), &answer) == nil && answer.Id != (Id{}) && !seen[answer.Id] &&
			(answer.Source == HarnessQuestionUnattended || answer.Source == HarnessQuestionTimeout) {
			seen[answer.Id] = true
			unanswered = append(unanswered, answer.Unanswered...)
		}
	}
	return unanswered
}

// Publish saved questions only after the run, its journal and its workspace
// are ready. Restoring a receipt never executes its turn a second time.
func (self *harnessQuestions) reopenReceipts(agent *harnessAgent) {
	pending := agent.reopenedQuestions
	agent.reopenedQuestions = nil
	if len(pending) == 0 {
		return
	}
	tool, _, available := agent.toolSet.tool(HarnessToolAskPerson)
	if _, native := tool.(*harnessAskPersonTool); !available || !native {
		return
	}
	for _, wait := range pending {
		self.stateLock.Lock()
		if self.active[wait.request.Id] != nil {
			self.stateLock.Unlock()
			continue
		}
		wait.working = true
		wait.ready = true
		// an earlier process may have filed it
		wait.filed = true
		self.active[wait.request.Id] = wait
		request := wait.request
		request.Working = true
		self.stateLock.Unlock()
		self.emit(agent.id, NewHarnessQuestionEvent(&request))
		self.watchAnswer(agent, wait)
	}
}
