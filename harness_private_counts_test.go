//go:build !ios_extension && !sidecar_http && !js

// What a run met of its person's secrets, as its Coverage and its card count it (DESIGN-COMPUTE §37.22).
package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Three values of a run, one of ur's own and two the person decides, and one of them met by another run too: each run
// counts what it met, by kind, as the list stands when it is read, and neither the entry nor the card's words say more.
func TestRunPrivateCountsItsValues(t *testing.T) {
	list := newTestRedactionList(t, nil, 71)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	urKey := testScrubToken("urn_", testScrubUpper, 52, 72)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 73)
	slack := testScrubToken("xoxb-1234567890-1234567890", "abcdefghijklmnopqrstuvwxyz0123456789", 24, 74)
	runId, otherId := NewId(), NewId()
	redactor.RedactAt(&RedactWhere{RunId: &runId}, []byte("deploy with "+urKey+" and "+pat+"\nthen notify with "+slack+" and "+pat))
	redactor.RedactAt(&RedactWhere{RunId: &otherId}, []byte("again "+slack))
	run := &RunFile{RunId: runId, Private: &RunPrivateTally{Fills: 2, FillsKeptBack: 1, InputsAsked: 3, InputsAnswered: 1, InputsDeclined: 1}}
	check := func(run *RunFile, want string) *protocol.Coverage {
		t.Helper()
		coverage := &protocol.Coverage{RunId: run.RunId.Bytes(), Private: newRunPrivateCounts(run, list).Coverage()}
		if err := RecordBodyValidate(RecordKindCoverage, coverage); err != nil {
			t.Fatal(err)
		}
		if held, err := json.Marshal(runPrivateCountsOf(coverage.GetPrivate())); err != nil || string(held) != want {
			t.Fatalf("the coverage counts %s, %v, want %s", held, err, want)
		}
		return coverage
	}
	check(run, `{"values":[{"kind":"github-pat","found":1,"asked":1},{"kind":"slack-bot-token","found":1,"asked":1},{"kind":"urn-api-key","found":1,"redacted":1}],`+
		`"own_redacted":1,"fills":2,"fills_kept_back":1,"inputs_asked":3,"inputs_answered":1,"inputs_declined":1,"values_in_logs":0}`)
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	decisions := []*RedactionDecision{}
	for _, entry := range view.Entries {
		switch entry.Rule {
		case "github-pat":
			decisions = append(decisions, &RedactionDecision{EntryId: entry.Id, Answer: RedactionAnswerRedact})
		case "slack-bot-token":
			decisions = append(decisions, &RedactionDecision{EntryId: entry.Id, Answer: RedactionAnswerKeep})
		}
	}
	told := []Id{}
	defer list.onAnswered(func(runIds []Id) { told = append(told, runIds...) })()
	if _, err := list.Decide(decisions); err != nil {
		t.Fatal(err)
	}
	if len(told) != 2 || !slices.Contains(told, runId) || !slices.Contains(told, otherId) {
		t.Fatalf("the decisions were told of %v", told)
	}
	coverage := check(run, `{"values":[{"kind":"github-pat","found":1,"asked":1,"redacted":1},{"kind":"slack-bot-token","found":1,"asked":1,"kept":1},`+
		`{"kind":"urn-api-key","found":1,"redacted":1}],"own_redacted":1,"fills":2,"fills_kept_back":1,"inputs_asked":3,"inputs_answered":1,`+
		`"inputs_declined":1,"values_in_logs":0}`)
	check(&RunFile{RunId: otherId}, `{"values":[{"kind":"slack-bot-token","found":1,"asked":1,"kept":1}],"values_in_logs":0}`)

	lines := strings.Join(runPrivateCountsOf(coverage.GetPrivate()).Lines(), "\n")
	const words = "Secrets · 3 found · 2 asked about · 2 redacted, 1 of them ur's own · 1 kept · github-pat 1, slack-bot-token 1, urn-api-key 1\n" +
		"Redacted values used · 2 sent to their own service · 1 kept back\nPrivate inputs · 3 asked · 1 answered · 1 declined"
	if lines != words {
		t.Fatalf("the card says %q", lines)
	}
	body, err := proto.Marshal(coverage)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range view.Entries {
		for _, private := range []string{urKey, pat, slack, entry.Id, entry.Id[:8]} {
			if strings.Contains(string(body), private) || strings.Contains(lines, private) {
				t.Fatal("the counts hold a value or its hash")
			}
		}
	}
	// a Team's entry and a reader's query or export leave them out
	team, err := RecordProjectForTeam(RecordKindCoverage, coverage, false)
	if err != nil || team.(*protocol.Coverage).GetPrivate() != nil || coverage.GetPrivate() == nil {
		t.Fatalf("T's entry holds %v, %v", team, err)
	}
	if fields := recordExportBodyFields(RecordKindCoverage, body); fields == nil || fields["private"] != nil {
		t.Fatalf("a query answers %v", fields)
	}
	if newRunPrivateCounts(&RunFile{RunId: NewId()}, list) != nil || newRunPrivateCounts(nil, list).Coverage() != nil || runPrivateCountsOf(nil).Lines() != nil {
		t.Fatal("a run that met nothing has counts")
	}
}

// An entry whose counts no run can have is refused.
func TestRunPrivateCountsValid(t *testing.T) {
	for name, counts := range map[string]*protocol.PrivateCounts{
		"a kind twice":               {Values: []*protocol.PrivateValueCount{{Kind: "jwt", Found: 1}, {Kind: "jwt", Found: 1}}},
		"kinds out of order":         {Values: []*protocol.PrivateValueCount{{Kind: "jwt", Found: 1}, {Kind: "github-pat", Found: 1}}},
		"no kind":                    {Values: []*protocol.PrivateValueCount{{Found: 1}}},
		"words for a kind":           {Values: []*protocol.PrivateValueCount{{Kind: "the bank's PIN", Found: 1}}},
		"none found":                 {Values: []*protocol.PrivateValueCount{{Kind: "jwt"}}},
		"more asked than found":      {Values: []*protocol.PrivateValueCount{{Kind: "jwt", Found: 1, Asked: 2}}},
		"more decided than found":    {Values: []*protocol.PrivateValueCount{{Kind: "jwt", Found: 1, Redacted: 1, Kept: 1}}},
		"more of ur's than redacted": {OwnRedacted: 1},
		"more answered than asked":   {InputsAsked: 1, InputsAnswered: 2},
		"more ended than asked":      {InputsAsked: 1, InputsAnswered: 1, InputsDeclined: 1},
	} {
		if err := RecordBodyValidate(RecordKindCoverage, &protocol.Coverage{RunId: testNetworkId.Bytes(), Private: counts}); err == nil {
			t.Errorf("%s passes", name)
		}
	}
}

// A call that waits is asked once however often it is shown, and a call that asked no one is not counted; the tally
// outlasts the store that held it.
func TestRunPrivateTallyOutlastsARestart(t *testing.T) {
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, NativeHarness: true}); err != nil {
		t.Fatal(err)
	}
	count := func(change func(tally *RunPrivateTally)) {
		t.Helper()
		if err := runs.CountPrivate(t.Context(), runId, change); err != nil {
			t.Fatal(err)
		}
	}
	count(func(tally *RunPrivateTally) { tally.ask("first", 2) })
	count(func(tally *RunPrivateTally) { tally.ask("second", 1) })
	reopened, err := NewRunStore(instance.Store(&testNetworkId), defaultSidecarMcpSettings(), clock)
	if err != nil {
		t.Fatal(err)
	}
	runs = reopened
	count(func(tally *RunPrivateTally) { tally.ask("first", 2) })
	count(func(tally *RunPrivateTally) { tally.settle("first", true) })
	count(func(tally *RunPrivateTally) { tally.settle("second", false) })
	count(func(tally *RunPrivateTally) { tally.settle("reused", true) })
	run, err := runs.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	if held := run.Private; held.InputsAsked != 3 || held.InputsAnswered != 2 || held.InputsDeclined != 1 || len(held.Waiting) != 0 {
		t.Fatalf("the tally is %+v", held)
	}
	if err := runs.CountPrivate(t.Context(), NewId(), func(*RunPrivateTally) {}); !errors.Is(err, ErrRunUnknown) {
		t.Fatalf("a run with no file was counted: %v", err)
	}
}

// A call its caller held open ended with the process it waited in, whose dialog nobody can answer any more: it counts as
// declined from the next start on, once. One that parks is shown again and still waits.
func TestRunPrivateTallyEndsALostCall(t *testing.T) {
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId}); err != nil {
		t.Fatal(err)
	}
	require := func(step string, want RunPrivateTally, waiting int) {
		t.Helper()
		run, err := runs.counted(runId)
		if err != nil {
			t.Fatal(err)
		}
		if held := run.Private; held.InputsAsked != want.InputsAsked || held.InputsAnswered != want.InputsAnswered ||
			held.InputsDeclined != want.InputsDeclined || len(held.Waiting) != waiting {
			t.Fatalf("%s: the tally is %+v, want %+v with %d waiting", step, held, want, waiting)
		}
	}
	count := func(change func(tally *RunPrivateTally)) {
		t.Helper()
		if err := runs.CountPrivate(t.Context(), runId, change); err != nil {
			t.Fatal(err)
		}
	}
	count(func(tally *RunPrivateTally) { tally.hold("held", 2) })
	count(func(tally *RunPrivateTally) { tally.ask("parked", 1) })
	require("both wait", RunPrivateTally{InputsAsked: 3}, 2)
	reopened, err := NewRunStore(instance.Store(&testNetworkId), defaultSidecarMcpSettings(), clock)
	if err != nil {
		t.Fatal(err)
	}
	runs = reopened
	require("after a restart", RunPrivateTally{InputsAsked: 3, InputsDeclined: 2}, 1)
	require("read again", RunPrivateTally{InputsAsked: 3, InputsDeclined: 2}, 1)
	count(func(tally *RunPrivateTally) { tally.hold("next", 1) })
	count(func(tally *RunPrivateTally) { tally.settle("next", true) })
	count(func(tally *RunPrivateTally) { tally.settle("held", true) })
	require("after the next call", RunPrivateTally{InputsAsked: 4, InputsAnswered: 1, InputsDeclined: 2}, 1)
}

// A caller that holds its call open, as an attached harness does, has no events: its broker counts each dialog it showed
// and how it ended, and a field that a value kept for the run filled is not asked again.
func TestHumanInputCountsAHeldCall(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId}); err != nil {
		t.Fatal(err)
	}
	host := &testHumanHost{text: "fictional value", use: HumanInputUseRun}
	input := newTestHuman(t, host)
	defer input.EndRun(runId)
	input.settings.Count = func(ctx context.Context, runId Id, count func(tally *RunPrivateTally)) {
		if err := runs.CountPrivate(ctx, runId, count); err != nil {
			t.Error(err)
		}
	}
	request := HumanInputRequest{RunId: runId, Tool: "service_call", Destination: HumanDestination{Origin: "https://demo.example:443"}}
	pair := []HumanInputField{{Kind: "text", Label: "Account"}, {Kind: "password", Label: "Password"}}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	for i, step := range []struct {
		ctx      context.Context
		fields   []HumanInputField
		declined bool
		want     RunPrivateTally
	}{
		{ctx: t.Context(), fields: pair, want: RunPrivateTally{InputsAsked: 2, InputsAnswered: 2}},
		{ctx: t.Context(), fields: pair, want: RunPrivateTally{InputsAsked: 2, InputsAnswered: 2}},
		{ctx: t.Context(), fields: []HumanInputField{{Kind: "text", Label: "Town"}}, declined: true, want: RunPrivateTally{InputsAsked: 3, InputsAnswered: 2, InputsDeclined: 1}},
		{ctx: ctx, fields: []HumanInputField{{Kind: "text", Label: "Street"}}, declined: true, want: RunPrivateTally{InputsAsked: 3, InputsAnswered: 2, InputsDeclined: 1}},
	} {
		host.declined = step.declined
		if i == 3 {
			leave()
		}
		values, err := input.resolve(step.ctx, request, step.fields)
		if (err != nil) != step.declined {
			t.Fatalf("step %d: %v", i, err)
		}
		if values != nil {
			values.close()
		}
		run, err := runs.Get(runId)
		if err != nil {
			t.Fatal(err)
		}
		if held := *run.Private; held.InputsAsked != step.want.InputsAsked || held.InputsAnswered != step.want.InputsAnswered ||
			held.InputsDeclined != step.want.InputsDeclined || len(held.Waiting) != 0 {
			t.Fatalf("step %d counts %+v, want %+v", i, held, step.want)
		}
	}
}

// What the person answers once the agent has settled, a parked call's stand-ins and the redactor's question alike, is
// in the run's newest coverage and on its card with no other prompt.
func TestHarnessCoverageCountsPrivateInputsOfAnIdleRun(t *testing.T) {
	list := newTestRedactionList(t, nil, 75)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.recorder.args.List = func() *RedactionList { return list }
	world.recorder.args.Redactor = func() (*Redactor, error) { return redactor, nil }
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.liveCheck = check
	world.router.script(harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "counted"})
	log := harnessCollect(t, agent)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 76)
	harnessPromptIdle(t, agent, "push with "+pat)
	log.until(t, HarnessEventAgentSettled)
	newest := func() *protocol.Coverage {
		coverages, _ := world.record.ofKind(RecordKindCoverage)
		return harnessRecordBody(t, coverages[len(coverages)-1], &protocol.Coverage{})
	}
	counts := func(want *protocol.PrivateCounts) {
		t.Helper()
		if held := newest().GetPrivate(); !proto.Equal(held, want) {
			t.Fatalf("the coverage counts %v, want %v", held, want)
		}
	}
	asked := &protocol.PrivateValueCount{Kind: "github-pat", Found: 1, Asked: 1}
	counts(&protocol.PrivateCounts{Values: []*protocol.PrivateValueCount{asked}})
	request := &HumanInputRequest{RunId: agent.Run().Id(), Tool: "service_call", Destination: HumanDestination{Origin: "https://bank.example:443"},
		Fields: []HumanInputField{{Kind: "password", Label: "Bank PIN"}, {Kind: "code", Label: "Bank code"}}}
	native := agent.(*harnessAgent)
	for _, step := range []struct {
		state HarnessHumanInputState
		call  string
		want  *protocol.PrivateCounts
	}{
		{state: HarnessHumanInputWaiting, call: "first", want: &protocol.PrivateCounts{InputsAsked: 2}},
		{state: HarnessHumanInputWaiting, call: "second", want: &protocol.PrivateCounts{InputsAsked: 4}},
		{state: HarnessHumanInputAnswered, call: "first", want: &protocol.PrivateCounts{InputsAsked: 4, InputsAnswered: 2}},
		{state: HarnessHumanInputDeclined, call: "second", want: &protocol.PrivateCounts{InputsAsked: 4, InputsAnswered: 2, InputsDeclined: 2}},
	} {
		native.emitHumanInput(newHarnessHumanInput(step.state, step.call, request, world.clock.Now()))
		step.want.Values = []*protocol.PrivateValueCount{asked}
		counts(step.want)
	}
	view, err := list.List()
	if err != nil || len(view.Asks) != 1 {
		t.Fatalf("the run's question: %+v, %v", view, err)
	}
	if _, err := list.Drop(view.Asks[0].Id); err != nil {
		t.Fatal(err)
	}
	// the coverage takes its place in the run's queue to the record, which holds up no answer of the person
	recorded := func() {
		t.Helper()
		if err := world.recorder.wait(t.Context(), agent.Run().Id()); err != nil {
			t.Fatal(err)
		}
	}
	recorded()
	want := &protocol.PrivateCounts{InputsAsked: 4, InputsAnswered: 2, InputsDeclined: 2,
		Values: []*protocol.PrivateValueCount{{Kind: "github-pat", Found: 1, Asked: 1, Kept: 1}}}
	counts(want)
	if text := newest().String(); strings.Contains(text, "Bank") || strings.Contains(text, "bank.example") || strings.Contains(text, pat) {
		t.Fatalf("the coverage says more than counts: %s", text)
	}
	card, err := world.harness.RunCard(t.Context(), agent.Id(), agent.Run().Id())
	if err != nil || !proto.Equal(card.Private.Coverage(), want) || !strings.Contains(strings.Join(card.Lines(), "\n"), "Private inputs · 4 asked · 2 answered · 2 declined") {
		t.Fatalf("the run's card: %+v, %v", card, err)
	}
	// the harness that closed writes nothing more
	coverages, _ := world.record.ofKind(RecordKindCoverage)
	world.harness.Close()
	if _, err := list.Redact([]byte(pat)); err != nil {
		t.Fatal(err)
	}
	recorded()
	if later, _ := world.record.ofKind(RecordKindCoverage); len(later) != len(coverages) {
		t.Fatalf("a closed harness wrote %d coverage entries", len(later)-len(coverages))
	}
}

// The last look at a call that was given a private value: a tool that left it in its result, its details or its error,
// as written or encoded, is counted and answers without it. One that took it out, and one that was given none, are not.
func TestHarnessCallCountsAPrivateValueInItsResult(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	const value = "synthetic-cobalt-771"
	echoes := newTestRedactionList(t, nil, 77)
	if _, err := echoes.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	values := &humanValues{echoes: echoes}
	encoded := base64.StdEncoding.EncodeToString([]byte("pin=" + value))
	counted := uint64(0)
	for _, item := range []struct {
		name    string
		given   bool
		text    string
		details string
		err     error
		found   bool
	}{
		{name: "none given", text: "the note says " + value},
		{name: "taken out", given: true, text: string(values.mask([]byte("welcome " + value))), details: `{"id":"7"}`},
		{name: "as written", given: true, text: "welcome " + value, found: true},
		{name: "encoded", given: true, text: "welcome " + encoded, found: true},
		{name: "in the details", given: true, text: "welcome", details: `{"echo":"` + value + `"}`, found: true},
		{name: "in the error", given: true, err: errors.New("refused " + value), found: true},
		{name: "another error", given: true, err: errors.New("refused")},
	} {
		tool := &harnessTestTool{name: "probe", execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			if item.given {
				call.givenPrivate(values)
			}
			if item.err != nil {
				return nil, item.err
			}
			return &HarnessToolResult{Text: item.text, Details: []byte(item.details), Trust: HarnessToolTrusted}, nil
		}}
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileLocal, ToolCallId: NewId().String(), ToolName: "probe"})
		ran, err := harnessRunToolCall(t.Context(), call, harnessTestSpec(tool, true, HarnessProfileLocal), tool, nil, nil)
		if (err != nil) != (item.err != nil) {
			t.Fatalf("%s: %v", item.name, err)
		}
		answered := ""
		if err != nil {
			answered = err.Error()
		} else {
			answered = ran.result.Text + string(ran.result.Details)
		}
		if item.given && (strings.Contains(answered, value) || strings.Contains(answered, encoded)) {
			t.Errorf("%s: the value is in the answer", item.name)
		}
		if item.found {
			counted += 1
		} else if item.err != nil && answered != item.err.Error() || item.err == nil && answered != item.text+item.details {
			t.Errorf("%s: the answer changed to %q", item.name, answered)
		}
		file, err := runs.Get(run.Id())
		if err != nil {
			t.Fatal(err)
		}
		if held := newRunPrivateCounts(file, nil); (held == nil) != (counted == 0) || held != nil && held.ValuesInLogs != counted {
			t.Errorf("%s: %+v counted, want %d in a log", item.name, held, counted)
		}
	}
}
