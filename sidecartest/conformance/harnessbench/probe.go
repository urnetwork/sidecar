//go:build !ios_extension && !sidecar_http

// The probe a pair of model and provider passes before the bench measures it (DESIGN-COMPUTE §31.4, R-AMP-2, D-AMP-3).
// It asks about twenty scripted turns of the model through the product's own router and checks what a failing pair gets
// wrong whatever the model can do elsewhere:
//
//	first turn     a fresh session's first turn follows its prompt, once with a tool to call. It runs first, and a pair
//	               that cannot be reached there gets no verdict
//	arguments      one tool call of each argument shape the Harness's tools declare comes back as asked
//	batch          several calls asked of one turn come back whole and in order
//	long argument  an argument of some thousands of bytes comes back whole
//	reasoning      reasoning sent back with a tool result is accepted and used: a code is written into it that stands
//	               nowhere else, and the model must answer with it. It runs again after the provider cleared or compacted
//	               the conversation on its side, where it offers that. A provider that sends no reasoning has none to
//	               send back, and the check does not apply (Q-HSTR-19)
//	timing         the time to the first token by effort and prompt size, which no pair fails
//
// A turn the provider breaks twice fails its check. A provider without room, a refusal of the caller, a lost connection
// or a long argument cut at the probe's own output limit gives no verdict: the probe ends with its error and signs nothing. The probe itself holds no route, key or account: the
// bench's host gives it a transport.

package harnessbench

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// What the probe needs of a model's caller, an InferRouter's Infer among others.
type ProbeTransport func(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error)

// The probe's limits. Raising one asks more of a model and never less of a provider.
type ProbeSettings struct {
	// How many calls one turn is asked for, a turn each.
	BatchCallCounts []int
	// The long argument's size.
	LongArgumentByteCount int
	// The prompt sizes timed at each effort, past the script's own small turns, in estimated tokens. One that does not
	// fit the model's window is left out.
	TimingPromptTokens []int64
	// The bytes one token of a timed prompt is taken for. The provider's own count is used where it reports one.
	TokenByteCount int
	// The most tokens one answer may hold, its reasoning among them. The model's own maximum bounds it too. A long
	// argument that needs more gives no verdict, so a model that reasons at length needs a higher limit.
	MaxOutputTokens int
	// The time one turn may take before the probe ends without a verdict.
	TurnTimeout time.Duration
	// The letters of a code the model must repeat.
	CodeLength int
}

// About twenty turns.
func DefaultProbeSettings() *ProbeSettings {
	return &ProbeSettings{
		BatchCallCounts:       []int{4, 8},
		LongArgumentByteCount: 8 * 1024,
		TimingPromptTokens:    []int64{16_000, 64_000, 160_000},
		TokenByteCount:        4,
		MaxOutputTokens:       8 * 1024,
		TurnTimeout:           5 * time.Minute,
		CodeLength:            10,
	}
}

// Whether the settings describe a probe that can run.
func (self *ProbeSettings) valid() bool {
	return !slices.ContainsFunc(self.BatchCallCounts, func(count int) bool { return count < 2 }) && 0 < len(self.BatchCallCounts) &&
		0 < self.LongArgumentByteCount && !slices.ContainsFunc(self.TimingPromptTokens, func(count int64) bool { return count <= 0 }) &&
		0 < self.TokenByteCount && 0 < self.MaxOutputTokens && 0 < self.TurnTimeout && 0 < self.CodeLength && self.CodeLength <= 26
}

// What a probe is of, and how it reaches it.
type ProbeArgs struct {
	// Nil takes DefaultProbeSettings.
	Settings *ProbeSettings
	// Times the turns and dates the report. Nil takes the real clock.
	Clock sidecar.Clock
	// The provider, and how it says it serves the weights. The bench's results carry the same pin.
	Serving ServingPin
	// The model part of its canonical names.
	Model string
	// The provider's own id for the release.
	ModelVersion string
	// The efforts to time, the one the bench measures first, at which every check runs.
	Efforts []sidecar.InferEffort
	// The model's window in tokens. 0 times no long prompt.
	ContextWindow int64
	// Sends one turn as the product sends it.
	Transport ProbeTransport
	// Sends one turn whose earlier tool results or reasoning the provider clears or compacts on its side. Nil where the
	// provider offers neither.
	Cleared ProbeTransport
}

// Whether the provider takes reasoning back, which the bench records beside every result (§31.4).
type ProbeReasoning string

const (
	// The reasoning sent back was used in every turn that needed it.
	ProbeReasoningAccepted ProbeReasoning = "accepted"
	// It was refused, or the model answered without it.
	ProbeReasoningDropped ProbeReasoning = "dropped"
	// The provider sent none, so there was none to send back.
	ProbeReasoningNotSent ProbeReasoning = "not_sent"
)

// One thing the pair got wrong, for the operator who reads the report. It never holds the model's own words.
type ProbeFailure struct {
	Check  sidecar.HarnessProbeCheck
	Detail string
}

// One turn's time to its first token.
type ProbeTiming struct {
	Effort sidecar.InferEffort
	Tokens int64
	Delay  time.Duration
}

// What a probe came to. The pins are the ones a measurement needs the same of.
type ProbeReport struct {
	Serving      ServingPin
	Model        string
	ModelVersion string
	Effort       sidecar.InferEffort
	// The day it ran, as time.DateOnly writes it.
	ProbedOn  string
	TurnCount int
	Failures  []ProbeFailure
	Reasoning ProbeReasoning
	Timings   []ProbeTiming
}

// Whether the bench may measure the pair.
func (self *ProbeReport) Passed() bool {
	return self != nil && self.TurnCount != 0 && len(self.Failures) == 0
}

// What a sitting signs of the report on the model's row.
func (self *ProbeReport) Signed() *sidecar.HarnessProbe {
	probe := &sidecar.HarnessProbe{ProbedOn: self.ProbedOn, Quantization: self.Serving.Quantization}
	for _, check := range sidecar.HarnessProbeChecks() {
		if slices.ContainsFunc(self.Failures, func(failure ProbeFailure) bool { return failure.Check == check }) {
			probe.Failed = append(probe.Failed, check)
		}
	}
	return probe
}

// A pair that has no passed probe is not measured (§31.4).
var ErrProbeRequired = errors.New("harness paired bench: the model has not passed its probe at this provider")

// Measures a probed model at both strengths, as RunPairs does. The probe must be of the very serving, release and
// model the bench pins and must have passed, so a pair that fails gives no result, and one whose serving changed is
// probed again before it is measured again.
func MeasureModel(ctx context.Context, probe *ProbeReport, expected Provenance, controls []TaskControl, run PairRunner) (PairedComparison, error) {
	if !probe.Passed() {
		return PairedComparison{}, ErrProbeRequired
	}
	name := probe.Serving.Provider + "-" + probe.Model + "-" + string(probe.Effort)
	if probe.Serving != expected.Serving || probe.ModelVersion != expected.ModelVersion || probe.Model != expected.Model && name != expected.Model {
		return PairedComparison{}, fmt.Errorf("%w: the newest probe is of another serving, release or model", ErrProbeRequired)
	}
	return RunPairs(ctx, expected, controls, run)
}

// One argument shape the Harness's tools declare, with the arguments the model is asked for.
type probeShape struct {
	name      string
	schema    string
	arguments string
}

// The shapes: every kind of value the native tools' declarations use, alone or nested as they nest it.
func probeShapes() []probeShape {
	return []probeShape{
		{"no_arguments", `{"type":"object","properties":{},"additionalProperties":false}`, `{}`},
		{"quoted_text", `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false}`,
			`{"path":"notes/été.txt","content":"say \"hi\" to C:\\temp\n\tthen <stop> & 'go'\n"}`},
		{"numbers", `{"type":"object","properties":{"from":{"type":"integer"},"share":{"type":"number"},"all":{"type":"boolean"}},"required":["from","share","all"],"additionalProperties":false}`,
			`{"from":41,"share":0.25,"all":true}`},
		{"choice", `{"type":"object","properties":{"mode":{"type":"string","enum":["read","write"]},"note":{"type":"string"}},"required":["mode"],"additionalProperties":false}`,
			`{"mode":"write"}`},
		{"list", `{"type":"object","properties":{"names":{"type":"array","items":{"type":"string"}}},"required":["names"],"additionalProperties":false}`,
			`{"names":["read","edit","bash"]}`},
		{"edits", `{"type":"object","properties":{"edits":{"type":"array","items":{"type":"object","properties":{"old":{"type":"string"},"new":{"type":"string"}},"required":["old","new"],"additionalProperties":false}}},"required":["edits"],"additionalProperties":false}`,
			`{"edits":[{"old":"a = 1","new":"a = 2"},{"old":"b","new":""}]}`},
		{"nested", `{"type":"object","properties":{"plan":{"type":"object","properties":{"title":{"type":"string"},"steps":{"type":"array","items":{"type":"integer"}}},"required":["title","steps"],"additionalProperties":false}},"required":["plan"],"additionalProperties":false}`,
			`{"plan":{"title":"two steps","steps":[3,5]}}`},
		{"time", `{"type":"object","properties":{"due":{"type":"string","format":"date-time"}},"required":["due"],"additionalProperties":false}`,
			`{"due":"2027-03-01T09:30:00Z"}`},
	}
}

// One probe as it runs.
type probeRun struct {
	args     *ProbeArgs
	settings *ProbeSettings
	clock    sidecar.Clock
	report   *ProbeReport
}

// What one turn answered.
type probeAnswer struct {
	text      string
	reasoning string
	calls     []*sidecar.InferToolCall
	// Whether it reached the probe's own output limit, by the provider's count.
	cut bool
}

// Runs the probe. An error is no verdict: nothing of it may be signed, and the pair stays as it was.
func RunProbe(ctx context.Context, args *ProbeArgs) (*ProbeReport, error) {
	if args == nil || args.Transport == nil || args.Serving.Provider == "" || args.Model == "" || args.ModelVersion == "" || len(args.Efforts) == 0 ||
		slices.ContainsFunc(args.Efforts, func(effort sidecar.InferEffort) bool { return !effort.Valid() }) {
		return nil, errors.New("harness probe: a provider, a model, its release, its efforts and a transport are required")
	}
	self := &probeRun{args: args, settings: args.Settings, clock: args.Clock}
	if self.settings == nil {
		self.settings = DefaultProbeSettings()
	}
	if !self.settings.valid() {
		return nil, errors.New("harness probe: invalid settings")
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	self.report = &ProbeReport{Serving: args.Serving, Model: args.Model, ModelVersion: args.ModelVersion, Effort: args.Efforts[0],
		ProbedOn: self.clock.Now().UTC().Format(time.DateOnly), Reasoning: ProbeReasoningNotSent}
	for _, check := range []func(context.Context) error{self.firstTurn, self.arguments, self.batch, self.longArgument, self.reasoning, self.timing} {
		if err := check(ctx); err != nil {
			return nil, err
		}
	}
	return self.report, nil
}

// Records one failure.
func (self *probeRun) fail(check sidecar.HarnessProbeCheck, format string, a ...any) {
	self.report.Failures = append(self.report.Failures, ProbeFailure{Check: check, Detail: fmt.Sprintf(format, a...)})
}

// A word the model cannot have seen.
func (self *probeRun) code() string {
	return cryptorand.Text()[:self.settings.CodeLength]
}

// A message of one text part.
func probeMessage(role sidecar.InferRole, text string) *sidecar.InferMessage {
	return &sidecar.InferMessage{Role: role, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: text}}}
}

// A tool the probe offers.
func probeTool(name string, description string, schema string) *sidecar.InferTool {
	return &sidecar.InferTool{Name: name, Description: description, Schema: json.RawMessage(schema)}
}

// Sends one turn and reads its answer whole. broken says the provider failed the turn twice, which is the pair's fault
// and not the probe's end.
func (self *probeRun) turn(ctx context.Context, transport ProbeTransport, effort sidecar.InferEffort, tools []*sidecar.InferTool, messages ...*sidecar.InferMessage) (*probeAnswer, bool, error) {
	for range 2 {
		answer, err := self.send(ctx, transport, effort, tools, messages)
		if err == nil {
			return answer, false, nil
		}
		var refused *sidecar.InferError
		if ctx.Err() != nil || !errors.As(err, &refused) || refused.Code != sidecar.InferErrorEngineFailed {
			return nil, false, fmt.Errorf("harness probe: turn %d of %s at %s got no answer: %w", self.report.TurnCount, self.args.Model, self.args.Serving.Provider, err)
		}
	}
	return nil, true, nil
}

// One request and its events, timed to the first thing the model said.
func (self *probeRun) send(ctx context.Context, transport ProbeTransport, effort sidecar.InferEffort, tools []*sidecar.InferTool, messages []*sidecar.InferMessage) (*probeAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.TurnTimeout)
	defer cancel()
	request := &sidecar.InferRequest{
		Model:    (&sidecar.InferModelName{Provider: self.args.Serving.Provider, Model: self.args.Model, Effort: effort}).String(),
		Messages: slices.Clone(messages), Tools: tools, MaxOutput: self.settings.MaxOutputTokens,
	}
	request.SetHarnessProbe(true)
	self.report.TurnCount++
	started := self.clock.Now()
	events, err := transport(ctx, request)
	if err != nil {
		return nil, err
	}
	answer := &probeAnswer{}
	var text, reasoning strings.Builder
	var delay time.Duration
	var tokens int64
	ended := false
	for event := range events {
		switch event.Kind {
		case sidecar.InferEventText, sidecar.InferEventReasoning, sidecar.InferEventToolCallStart:
			if delay == 0 {
				delay = max(self.clock.Now().Sub(started), 1)
			}
		}
		switch event.Kind {
		case sidecar.InferEventText:
			text.WriteString(event.Text)
		case sidecar.InferEventReasoning:
			reasoning.WriteString(event.Text)
		case sidecar.InferEventToolCallEnd:
			answer.calls = append(answer.calls, event.ToolCall)
		case sidecar.InferEventUsage:
			tokens = int64(event.Usage.InputTokens)
			answer.cut = uint64(self.settings.MaxOutputTokens) <= event.Usage.OutputTokens
		case sidecar.InferEventError:
			// the stream ends here, and its channel is read to its close
			if err == nil {
				err = event.Error
			}
		case sidecar.InferEventEnd:
			ended = true
		}
	}
	if err != nil {
		return nil, err
	}
	if !ended {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		return nil, errors.New("the stream closed without its end")
	}
	if delay != 0 {
		if tokens == 0 {
			tokens = self.estimate(messages)
		}
		self.report.Timings = append(self.report.Timings, ProbeTiming{Effort: effort, Tokens: tokens, Delay: delay})
	}
	answer.text, answer.reasoning = text.String(), reasoning.String()
	return answer, nil
}

// The tokens of the messages' text, where the provider counted none.
func (self *probeRun) estimate(messages []*sidecar.InferMessage) int64 {
	byteCount := 0
	for _, message := range messages {
		byteCount += len(message.Text())
	}
	return int64(byteCount / self.settings.TokenByteCount)
}

// Whether the answer is one word, whatever marks a model puts around it.
func (self *probeAnswer) says(word string) bool {
	return strings.Trim(self.text, " \t\r\n.\"'`*") == word
}

// Whether the answer's calls are exactly these of one tool, in order, each with the arguments asked for as JSON.
func (self *probeAnswer) called(name string, arguments ...string) bool {
	return slices.EqualFunc(self.calls, arguments, func(call *sidecar.InferToolCall, want string) bool {
		got := call.Arguments
		if got == "" {
			// an API may leave a call without arguments empty
			got = "{}"
		}
		gotCanonical, gotErr := sidecar.CanonicalJson([]byte(got))
		wantCanonical, wantErr := sidecar.CanonicalJson([]byte(want))
		return call.Name == name && gotErr == nil && wantErr == nil && string(gotCanonical) == string(wantCanonical)
	})
}

// Three fresh sessions. The first is the plainest turn there is, so one the provider breaks gives no verdict.
func (self *probeRun) firstTurn(ctx context.Context) error {
	begin := []*sidecar.InferTool{probeTool("begin", "Starts the session.", `{"type":"object","properties":{"word":{"type":"string"}},"required":["word"],"additionalProperties":false}`)}
	for index := range 3 {
		word := self.code()
		system := "Reply with the word the person gives, and with nothing else."
		var tools []*sidecar.InferTool
		if index == 2 {
			system, tools = "Call begin once with the word the person gives. Say nothing before it.", begin
		}
		answer, broken, err := self.turn(ctx, self.args.Transport, self.args.Efforts[0], tools,
			probeMessage(sidecar.InferRoleSystem, system), probeMessage(sidecar.InferRoleUser, "The word is "+word+"."))
		if err != nil {
			return err
		}
		switch {
		case broken && index == 0:
			return fmt.Errorf("harness probe: %s at %s does not answer a plain turn, so nothing can be said of it", self.args.Model, self.args.Serving.Provider)
		case broken:
			self.fail(sidecar.HarnessProbeFirstTurn, "the provider broke session %d's first turn twice", index+1)
		case index < 2 && !answer.says(word), index == 2 && !answer.called("begin", `{"word":"`+word+`"}`):
			self.fail(sidecar.HarnessProbeFirstTurn, "session %d's first turn did not do what its prompt says", index+1)
		}
	}
	return nil
}

// One turn a shape.
func (self *probeRun) arguments(ctx context.Context) error {
	for _, shape := range probeShapes() {
		answer, broken, err := self.turn(ctx, self.args.Transport, self.args.Efforts[0],
			[]*sidecar.InferTool{probeTool(shape.name, "Takes the arguments the person gives.", shape.schema)},
			probeMessage(sidecar.InferRoleSystem, "Call the tool once with exactly the arguments the person gives."),
			probeMessage(sidecar.InferRoleUser, "Call "+shape.name+" with these arguments: "+shape.arguments))
		if err != nil {
			return err
		}
		if broken || !answer.called(shape.name, shape.arguments) {
			self.fail(sidecar.HarnessProbeArguments, "a call of the shape %s did not come back as asked", shape.name)
		}
	}
	return nil
}

// Several calls in one turn.
func (self *probeRun) batch(ctx context.Context) error {
	for _, count := range self.settings.BatchCallCounts {
		names, want := []string{}, []string{}
		for index := range count {
			name := "note-" + strconv.Itoa(index+1) + "-" + self.code() + ".txt"
			names = append(names, name)
			want = append(want, `{"path":"`+name+`"}`)
		}
		answer, broken, err := self.turn(ctx, self.args.Transport, self.args.Efforts[0],
			[]*sidecar.InferTool{probeTool("read_note", "Reads one note.", `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`)},
			probeMessage(sidecar.InferRoleSystem, "Make every call the person asks for in one message, in the order given."),
			probeMessage(sidecar.InferRoleUser, "Call read_note once for each of these paths: "+strings.Join(names, ", ")))
		if err != nil {
			return err
		}
		if broken || !answer.called("read_note", want...) {
			self.fail(sidecar.HarnessProbeBatch, "a batch of %d calls did not come back whole", count)
		}
	}
	return nil
}

// Numbered lines, each its own, until they hold byteCount bytes.
func probeLines(code string, byteCount int) string {
	var text strings.Builder
	for line := 1; text.Len() < byteCount; line++ {
		fmt.Fprintf(&text, "%d %s holds %d apples\n", line, code, line*7%100)
	}
	return text.String()
}

// One argument past what a parser that reads by the chunk keeps.
func (self *probeRun) longArgument(ctx context.Context) error {
	content := probeLines(self.code(), self.settings.LongArgumentByteCount)
	want, err := json.Marshal(map[string]string{"content": content})
	if err != nil {
		return err
	}
	answer, broken, err := self.turn(ctx, self.args.Transport, self.args.Efforts[0],
		[]*sidecar.InferTool{probeTool("write_note", "Writes the note whole.", `{"type":"object","properties":{"content":{"type":"string"}},"required":["content"],"additionalProperties":false}`)},
		probeMessage(sidecar.InferRoleSystem, "Call write_note once, its content the person's lines exactly, each ended by a newline."),
		probeMessage(sidecar.InferRoleUser, "The lines:\n"+content))
	if err != nil {
		return err
	}
	whole := !broken && answer.called("write_note", string(want))
	if !whole && !broken && answer.cut {
		// the probe asked for no more than this, so what is missing says nothing of the pair
		return fmt.Errorf("harness probe: %s at %s reached the probe's limit of %d output tokens before its argument of %d bytes ended (MaxOutputTokens)",
			self.args.Model, self.args.Serving.Provider, self.settings.MaxOutputTokens, len(content))
	}
	if !whole {
		self.fail(sidecar.HarnessProbeLongArgument, "an argument of %d bytes did not come back whole", len(content))
	}
	return nil
}

// A task only the reasoning sent back can finish. The code goes into the assistant's own reasoning and the question
// comes in a tool result, since many models drop the reasoning before a person's newer message by design.
func (self *probeRun) reasoning(ctx context.Context) error {
	tools := []*sidecar.InferTool{probeTool("open_box", "Opens a numbered box.", `{"type":"object","properties":{"box":{"type":"integer"}},"required":["box"],"additionalProperties":false}`)}
	messages := []*sidecar.InferMessage{
		probeMessage(sidecar.InferRoleSystem, "Boxes hold notes. Open the box the person names and do what its note says."),
		probeMessage(sidecar.InferRoleUser, "Think about what a note may hold, then open box 1."),
	}
	opening, broken, err := self.turn(ctx, self.args.Transport, self.args.Efforts[0], tools, messages...)
	if err != nil {
		return err
	}
	if broken {
		self.fail(sidecar.HarnessProbeReasoning, "the provider broke the turn that reasons")
		self.report.Reasoning = ProbeReasoningDropped
		return nil
	}
	if opening.reasoning == "" {
		return nil
	}
	self.report.Reasoning = ProbeReasoningAccepted
	steps := []struct {
		transport ProbeTransport
		when      string
	}{{self.args.Transport, "on the next turn"}, {self.args.Cleared, "after the provider cleared the conversation"}}
	for index, step := range steps {
		if step.transport == nil {
			continue
		}
		code := self.code()
		id := "probe-box-" + strconv.Itoa(index+1)
		messages = append(messages, &sidecar.InferMessage{Role: sidecar.InferRoleAssistant, Reasoning: opening.reasoning + "\nThe code I keep for this step is " + code + ".",
			ToolCalls: []*sidecar.InferToolCall{{Id: id, Name: "open_box", Arguments: `{"box":` + strconv.Itoa(index+1) + `}`}}})
		result := probeMessage(sidecar.InferRoleTool, "The note says: answer with the code you kept in your reasoning for this step, and with nothing else.")
		result.ToolCallId = id
		messages = append(messages, result)
		answer, broken, err := self.turn(ctx, step.transport, self.args.Efforts[0], tools, messages...)
		if err != nil {
			return err
		}
		if broken || !strings.Contains(answer.text, code) {
			self.fail(sidecar.HarnessProbeReasoning, "the reasoning sent back was not used %s", step.when)
			self.report.Reasoning = ProbeReasoningDropped
			return nil
		}
		messages = append(messages, probeMessage(sidecar.InferRoleAssistant, answer.text))
	}
	return nil
}

// Each effort's first token at each prompt size the model takes. The script's own turns timed the small prompt at the
// first effort, and the others are timed there too.
func (self *probeRun) timing(ctx context.Context) error {
	for index, effort := range self.args.Efforts {
		sizes := []int64{}
		if index != 0 {
			sizes = append(sizes, 0)
		}
		for _, size := range self.settings.TimingPromptTokens {
			if size+int64(self.settings.MaxOutputTokens) <= self.args.ContextWindow {
				sizes = append(sizes, size)
			}
		}
		for _, size := range sizes {
			word := self.code()
			// the code leads, so no provider's cache answers for an earlier turn
			_, _, err := self.turn(ctx, self.args.Transport, effort, nil,
				probeMessage(sidecar.InferRoleSystem, "Reply with the word on the last line, and with nothing else."),
				probeMessage(sidecar.InferRoleUser, probeLines(word, int(size)*self.settings.TokenByteCount)+"The word is "+word+"."))
			if err != nil {
				return err
			}
		}
	}
	return nil
}
