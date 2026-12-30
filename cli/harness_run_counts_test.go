package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The words of a run's counts: one and many, nothing for a count of nothing, and nothing at all where nothing was said.
func TestUrHarnessCountsText(t *testing.T) {
	for _, one := range []struct{ counts, want, onPage string }{
		{counts: `null`}, {counts: `{"v":1,"files":{}}`}, {counts: `{"v":1}`}, {counts: `{"v":2,"tool_calls":3}`},
		{counts: `{"v":1,"files":{"read":12,"written":3,"open":1},"tool_calls":41,"approvals_waiting":1,"approvals_given":2,"approvals_refused":1}`,
			want:   "12 files read · 3 written · 1 open now · 41 tool calls · 1 approval waiting",
			onPage: "12 files read · 3 written · 1 open now · 41 tool calls · 1 approval waiting · 2 approvals given · 1 approval refused"},
		{counts: `{"v":1,"files":{"read":1},"tool_calls":1,"approvals_waiting":2}`, want: "1 file read · 1 tool call · 2 approvals waiting", onPage: "1 file read · 1 tool call · 2 approvals waiting"},
		// the first count of files says that it counts files
		{counts: `{"v":1,"files":{"written":1,"open":2}}`, want: "1 file written · 2 open now", onPage: "1 file written · 2 open now"},
		{counts: `{"v":1,"files":{"written":4}}`, want: "4 files written", onPage: "4 files written"},
		{counts: `{"v":1,"files":{"open":2},"tool_calls":3}`, want: "2 files open now · 3 tool calls", onPage: "2 files open now · 3 tool calls"},
	} {
		var counts *sidecar.AgentWorkCounts
		if err := json.Unmarshal([]byte(one.counts), &counts); err != nil {
			t.Fatal(err)
		}
		if text, onPage := urHarnessCountsText(counts, false), urHarnessCountsText(counts, true); text != one.want || onPage != one.onPage {
			t.Errorf("%s reads %q and %q on its page, want %q and %q", one.counts, text, onPage, one.want, one.onPage)
		}
	}
}

// A run without a plan says what it did once a prompt settled, not at each call, and never "No goal". With a plan the
// bar stands alone, and a run whose device says nothing of its counts is shown with nothing in their place.
func TestUrHarnessShowsTheCountsOfARunWithoutAPlan(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	seq := uint64(0)
	say := func(event sidecar.HarnessEventType, activity string, counts string, isClosed bool) {
		reply := &sidecar.HarnessEventsReply{Closed: isClosed}
		if event != "" {
			seq += 1
			reply.Events = []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"type":%q,"agent":%q,"seq":%d}`, event, fake.agent.Agent, seq))}
		}
		if reply.Next = seq; activity != "" {
			reply.Activity = &sidecar.AgentWorkActivity{Busy: sidecar.AgentState(activity), RunningCount: 2}
		}
		if counts != "" {
			reply.RunActivity = &sidecar.HarnessRunActivity{Activity: &sidecar.AgentWorkActivity{Busy: sidecar.AgentStateWorking}}
			if err := json.Unmarshal([]byte(counts), &reply.RunActivity.Activity.Counts); err != nil {
				t.Fatal(err)
			}
		}
		fake.replies <- reply
	}
	stdout, _, wait := testUrHarnessWorkCommand(t, fake)
	say(sidecar.HarnessEventAgentStart, string(sidecar.AgentStateWorking), `{"v":1,"files":{"read":1},"tool_calls":1}`, false)
	first := "Work · Working · 2 running · 1 file read · 1 tool call\n"
	stdout.awaitContains(t, first)
	say(sidecar.HarnessEventTurnStart, string(sidecar.AgentStateWorking), `{"v":1,"files":{"read":2},"tool_calls":2}`, false)
	say(sidecar.HarnessEventAgentSettled, string(sidecar.AgentStateWorking), `{"v":1,"files":{"read":3},"tool_calls":3}`, false)
	settled := "Work · 3 files read · 3 tool calls\n"
	stdout.awaitContains(t, settled)
	say(sidecar.HarnessEventAgentSettled, string(sidecar.AgentStateWorking), `{"v":1,"files":{"read":3},"tool_calls":3}`, true)
	wait()
	output := stdout.String()
	for _, line := range []string{first, settled} {
		if strings.Count(output, line) != 1 {
			t.Errorf("%q stands %d times in %q", line, strings.Count(output, line), output)
		}
	}
	if strings.Contains(output, "2 files read") || strings.Contains(output, "No goal") {
		t.Errorf("the run is shown as %q", output)
	}

	none := &sidecar.ProgramStatusProgress{Kind: sidecar.AgentWorkProgressNone}
	counts := &sidecar.AgentWorkCounts{V: sidecar.AgentWorkCountsVersion, ToolCalls: 4, ApprovalsGiven: 1}
	for _, one := range []struct {
		counts *sidecar.AgentWorkCounts
		isPage bool
		want   string
	}{{want: "[//////////]"}, {counts: counts, want: "[//////////] 4 tool calls"}, {counts: counts, isPage: true, want: "[//////////] 4 tool calls · 1 approval given"}} {
		if text := urProgramProgressText(none, 0, one.counts, one.isPage); text != one.want {
			t.Errorf("a program without a plan is shown as %q, want %q", text, one.want)
		}
	}
	rows, _, _ := urHarnessConsoleFrame{sessionName: "Session one", contextShare: "4%", counts: "1 file read"}.footer(200)
	if len(rows) == 0 || !strings.HasPrefix(rows[0], "Session one 4% · 1 file read [Session]") {
		t.Errorf("the console's foot is %q", rows)
	}
}
