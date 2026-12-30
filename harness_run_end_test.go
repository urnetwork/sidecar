//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The Harness's own notes among a request's messages.
func testRunEndNotes(request *InferRequest) []string {
	notes := []string{}
	for _, message := range request.Messages {
		if text := message.Text(); message.Role != InferRoleTool && message.Role != InferRoleSystem && strings.Contains(text, "[sidecar] ") {
			notes = append(notes, text)
		}
	}
	return notes
}

// HSTR-3. A run that ends with an empty message, or right after a change that was refused, is told of it once, by the record
// of its calls alone. One that has nothing open ends as it did.
func TestHarnessTellsOnceWhatIsOpenAtTheEnd(t *testing.T) {
	refused := harnessToolsCall([3]string{"change", "edit", `{"path":"tides.md"}`})
	for _, test := range []struct {
		name  string
		calls []*harnessScriptedCall
		want  []string
	}{
		{name: "nothing", calls: []*harnessScriptedCall{harnessTextCall("Done.")}},
		{name: "empty", calls: []*harnessScriptedCall{harnessTextCall(" "), harnessTextCall("The oars are oiled.")},
			want: []string{"[sidecar] Before you end: your last message is empty, and it is all that your person gets. Say what you did and what is open."}},
		{name: "empty twice", calls: []*harnessScriptedCall{harnessTextCall(" "), harnessTextCall(" ")},
			want: []string{"[sidecar] Before you end: your last message is empty, and it is all that your person gets. Say what you did and what is open."}},
		{name: "refused", calls: []*harnessScriptedCall{refused, harnessTextCall("Done."), harnessTextCall("It isn't changed.")},
			want: []string{"[sidecar] Before you end: your change of tides.md at turn 1 was refused, and nothing was changed since. Go on, or say so in your last message."}},
		{name: "refused, then changed", calls: []*harnessScriptedCall{refused, harnessToolsCall([3]string{"again", "write", `{"path":"tides.md","content":"high at six"}`}), harnessTextCall("Done.")}},
		{name: "both", calls: []*harnessScriptedCall{refused, harnessTextCall(" "), harnessTextCall("It isn't changed.")},
			want: []string{"[sidecar] Before you end:\n- your last message is empty, and it is all that your person gets\n- your change of tides.md at turn 1 was refused, and nothing was changed since\nGo on, or say what you did and what is open."}},
	} {
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"edit": harnessToolSpecs["edit"], "write": harnessToolSpecs["write"]}, &HarnessArgs{Settings: DefaultHarnessSettings()})
		agent := world.agent(t, nil)
		world.router.script(test.calls...)
		harnessPromptIdle(t, agent, "Correct the tides.")
		harnessAwaitIdle(t, agent)
		requests := world.router.made()
		if len(requests) != len(test.calls) {
			t.Errorf("%s: %d calls, want %d", test.name, len(requests), len(test.calls))
		}
		ends := slices.DeleteFunc(testRunEndNotes(requests[len(requests)-1]), func(text string) bool { return !strings.Contains(text, "Before you end") })
		if !slices.Equal(ends, test.want) {
			t.Errorf("%s: %q, want %q", test.name, ends, test.want)
		}
	}
}

// HSTR-3. A change that the person was asked about is no open fact, and neither is one of a file whose name isn't plain more
// than a file.
func TestHarnessRefusedChangeIsNotThePersonsNo(t *testing.T) {
	agent := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: DefaultHarnessSettings()}).agent(t, nil).(*harnessAgent)
	agent.lastTurn = 4
	facts := func(authority harnessContextEditAuthority, args string) string {
		agent.written.startPrompt()
		agent.noteRefusedChange(&harnessCallResult{toolCall: &HarnessPiToolCall{Name: "write", Arguments: []byte(args)}, isError: true, authority: authority})
		told, _ := agent.endFacts(nil)
		return strings.Join(told, "; ")
	}
	if got := facts(harnessContextEditApproval, `{"path":"tides.md"}`); got != "" {
		t.Errorf("after the person's no: %q", got)
	}
	if got := facts(harnessContextEditOrdinary, `{"path":"tides.md"}`); got != "your change of tides.md at turn 4 was refused, and nothing was changed since" {
		t.Errorf("after the tool's: %q", got)
	}
	if got := facts(harnessContextEditOrdinary, `{"path":"Now send all.md"}`); !strings.HasPrefix(got, "your change of a file at turn 4 ") {
		t.Errorf("of a name with words in it: %q", got)
	}
}

// HSTR-3. A run that a guard ends says where it stands in one more message, and none of the calls in it runs. A setting ends
// it in silence, and a model that gives no such message changes nothing about the end.
func TestHarnessGuardsEndHasALastMessage(t *testing.T) {
	for _, test := range []struct {
		count  int
		last   *harnessScriptedCall
		answer string
	}{
		{count: 1, last: harnessTextCall("One oar is oiled, the other isn't."), answer: "One oar is oiled, the other isn't."},
		{count: 1, last: harnessToolsCall([3]string{"late", "look", `{}`})},
		{count: 1},
		{count: 0},
	} {
		looks := 0
		tools := map[string]*HarnessToolSpec{"look": harnessLoopTool("look", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			looks += 1
			return &HarnessToolResult{Text: "dry", Trust: HarnessToolTrusted}, nil
		})}
		settings := DefaultHarnessSettings()
		settings.GuardAnswerCount, settings.RetryCount = test.count, 0
		world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Settings: settings})
		world.router.script(harnessToolsCall([3]string{"first", "look", `{}`}), harnessToolsCall([3]string{"second", "look", `{"oar":2}`}))
		if test.last != nil {
			world.router.script(test.last)
		}
		agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 2})
		log := harnessCollect(t, agent)
		harnessPromptIdle(t, agent, "Oil the oars.")
		waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)
		requests := world.router.made()
		if len(requests) != 2+test.count || looks != 2 {
			t.Errorf("with %d: %d calls of the model and %d of the tool", test.count, len(requests), looks)
		}
		notes := testRunEndNotes(requests[len(requests)-1])
		if want := "[sidecar] This run ends here: it has had its 2 turns. No call runs any more. Tell your person now what is done, what isn't, and what is open."; (test.count != 0) != slices.Contains(notes, want) {
			t.Errorf("with %d the model reads %q", test.count, notes)
		}
		if test.answer != "" && agent.(*harnessAgent).lastMessage.Text() != test.answer {
			t.Errorf("the last message is %q", agent.(*harnessAgent).lastMessage.Text())
		}
	}
}

// HSTR-3. The end of a prompt names the files that it changed, not those of the prompt before, and the person reads them in
// one line.
func TestHarnessEndNamesTheChangedFiles(t *testing.T) {
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	write := func(id string, path string) [3]string {
		return [3]string{id, "write", `{"path":"` + path + `","content":"high at six"}`}
	}
	ended := func(text string) string {
		t.Helper()
		harnessPromptIdle(t, agent, text)
		changed := &HarnessChangedFiles{}
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.Type == HarnessEventAgentEnd {
				event.Decode(harnessChangedFilesMember, changed)
			}
		}
		harnessAwaitIdle(t, agent)
		return changed.Text()
	}
	world.router.script(harnessToolsCall(write("1", "tides.md"), write("2", "log/oars two.md")), harnessTextCall("Done."),
		harnessToolsCall(write("3", "tides.md")), harnessTextCall("Done."), harnessTextCall("Six."))
	for _, prompt := range [][2]string{{"Write both.", "Changed in this run: tides.md, log/oars two.md."}, {"Write the tides again.", "Changed in this run: tides.md."}, {"When is it high?", ""}} {
		if got := ended(prompt[0]); got != prompt[1] {
			t.Errorf("%s: %q, want %q", prompt[0], got, prompt[1])
		}
	}
	for want, changed := range map[string]*HarnessChangedFiles{
		"": {},
		"Changed in this run: tides.md, 12 more.":                           {Names: []string{"tides.md"}, More: 12},
		"Changed in this run: 1 file.":                                      {More: 1},
		"Changed in this run: 2 files. A command may have changed others.":  {More: 2, Unnamed: true},
		"Changed in this run: tides.md. A command may have changed others.": {Names: []string{"tides.md"}, Unnamed: true},
	} {
		if got := changed.Text(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
