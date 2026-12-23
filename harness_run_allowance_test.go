//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The allowances a run's agents share (harness_run_allowance.go; DESIGN-THIRD-PASS §53.7, MANY-14): the most agents at
// work at once grow them, they count at the root's run, and what holds a tainted run stays as it is.

package sidecar

import (
	"errors"
	"strconv"
	"testing"
)

// The figures of §53.7: today's for up to eight agents, an eighth more for each one past them, 1,500 fetches and 1,250
// searches at 200.
func TestRunAllowanceGrowsPastEightAgents(t *testing.T) {
	fetches, searches := DefaultFetchSettings().RunFetchMaxCount, DefaultWebSearchSettings().RunSearchMaxCount
	calls, reads := DefaultOauthSettings().RunCallMaxCount, DefaultCalendarSettings().MailRunReadMaxCount
	for _, test := range []struct {
		agentCount int
		want       [4]int
	}{
		{agentCount: 0, want: [4]int{60, 50, 300, 200}},
		{agentCount: 1, want: [4]int{60, 50, 300, 200}},
		{agentCount: 8, want: [4]int{60, 50, 300, 200}},
		{agentCount: 9, want: [4]int{67, 56, 337, 225}},
		{agentCount: 16, want: [4]int{120, 100, 600, 400}},
		{agentCount: 200, want: [4]int{1500, 1250, 7500, 5000}},
	} {
		allowance := RunAllowance{RunId: NewId(), AgentCount: test.agentCount, BaseAgentCount: DefaultHarnessSettings().RunAllowanceAgentCount}
		got := [4]int{allowance.MaxCount(fetches), allowance.MaxCount(searches), allowance.MaxCount(calls), allowance.MaxCount(reads)}
		if got != test.want {
			t.Errorf("%d agents at work: %v, not %v", test.agentCount, got, test.want)
		}
	}
	if own := (RunAllowance{RunId: NewId(), AgentCount: 200}).MaxCount(60); own != 60 {
		t.Errorf("an allowance that never grows is %d", own)
	}
}

// A run's agents count at their root's run, at the most that were at work at once, which their leaving never lowers. An
// agent of another run counts nowhere in it.
func TestRunAllowanceCountsAgentsAtWork(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 16
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Settings: settings})
	root := value.(*harnessAgent)
	agents := []*harnessAgent{root}
	for i := range 11 {
		child := world.agent(t, &HarnessAgentSpec{Name: "child-" + strconv.Itoa(i)}).(*harnessAgent)
		// a child's child counts at the root too
		child.parent = agents[len(agents)/2]
		agents = append(agents, child)
	}
	other := world.agent(t, &HarnessAgentSpec{Name: "other"}).(*harnessAgent)
	want := func(agent *harnessAgent, runId Id, agentCount int) {
		t.Helper()
		if allowance := agent.run.Allowance(); allowance != (RunAllowance{RunId: runId, AgentCount: agentCount, BaseAgentCount: 8}) {
			t.Errorf("the allowance is %+v, not run %s's at %d agents", allowance, runId, agentCount)
		}
	}
	want(root, root.run.Id(), 0)
	for _, agent := range append(agents[:9:9], other) {
		if err := agent.takeWorkSlot(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	want(agents[11], root.run.Id(), 9)
	want(other, other.run.Id(), 1)
	// two leave and one comes: eight at work, nine at the highest
	agents[0].releaseWorkSlot()
	agents[1].releaseWorkSlot()
	agents[1].releaseWorkSlot()
	if err := agents[9].takeWorkSlot(t.Context()); err != nil {
		t.Fatal(err)
	}
	want(root, root.run.Id(), 9)
	for _, agent := range agents[10:] {
		if err := agent.takeWorkSlot(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	want(root, root.run.Id(), 10)
	for _, agent := range append(agents, other) {
		agent.releaseWorkSlot()
	}
	want(agents[5], root.run.Id(), 10)
	func() {
		world.harness.stateLock.Lock()
		defer world.harness.stateLock.Unlock()
		if root.atWorkCount != 0 || other.atWorkCount != 0 {
			t.Errorf("%d and %d counted at work once all have left", root.atWorkCount, other.atWorkCount)
		}
	}()
	// a run no open agent has is its own, at the settings
	if allowance := (&HarnessRun{runId: other.run.Id(), agentId: NewId(), harness: world.harness}).Allowance(); allowance != (RunAllowance{RunId: other.run.Id()}) {
		t.Errorf("a run with no agent: %+v", allowance)
	}
}

// MANY-14: a tainted run with 200 agents at work is refused its 51st service read, as a run with one agent is. The
// calls its agents share have grown, and each is refused the first past them.
func TestRunAllowanceTaintedReadsNeverGrow(t *testing.T) {
	settings := DefaultOauthSettings()
	for _, agentCount := range []int{1, 200} {
		clock := newHarnessTestClock()
		rates := newServiceRates(settings, clock)
		allowance := RunAllowance{RunId: NewId(), AgentCount: agentCount, BaseAgentCount: 8}
		take := func(tainted bool) error {
			// a window apart, so no agent's rate is met
			clock.Advance(settings.AgentCallWindow)
			_, err := rates.take(NewId(), allowance, tainted, true)
			return err
		}
		for i := range settings.TaintedRunReadMaxCount {
			if err := take(true); err != nil {
				t.Fatalf("%d agents, tainted read %d: %v", agentCount, i+1, err)
			}
		}
		limited := (*ServiceToolError)(nil)
		if err := take(true); !errors.As(err, &limited) || limited.Code != ServiceCodeRateLimited {
			t.Fatalf("%d agents, tainted read %d: %v", agentCount, settings.TaintedRunReadMaxCount+1, err)
		}
		for i := range allowance.MaxCount(settings.RunCallMaxCount) - settings.TaintedRunReadMaxCount {
			if err := take(false); err != nil {
				t.Fatalf("%d agents, call %d: %v", agentCount, i+1, err)
			}
		}
		if err := take(false); !errors.As(err, &limited) || limited.Code != ServiceCodeRateLimited {
			t.Errorf("%d agents, past the run's calls: %v", agentCount, err)
		}
	}
}

// Fetches and searches count at the run they share, whichever of its agents' runs makes them, up to its allowance.
func TestRunAllowanceSharedByFetchesAndSearches(t *testing.T) {
	fetch := newTestWebFetchLimitsWorld(t, 1, func(settings *FetchSettings) { settings.RunFetchMaxCount = 8 })
	search := newTestWebSearchToolWorld(t)
	search.tool.settings.RunSearchMaxCount = 8
	allowance := RunAllowance{RunId: NewId(), AgentCount: 10, BaseAgentCount: 8}
	for name, take := range map[string]func(allowance RunAllowance) error{
		"fetch": func(allowance RunAllowance) error {
			_, err := fetch.tool.countFetch(webFetchCaller{runId: NewId(), agentId: NewId(), allowance: allowance}, true)
			return err
		},
		"search": func(allowance RunAllowance) error {
			_, err := search.tool.take(allowance.of(NewId()), NewId(), true)
			return err
		},
	} {
		for i := range 10 {
			if err := take(allowance); err != nil {
				t.Fatalf("%s %d of 10: %v", name, i+1, err)
			}
		}
		if take(allowance) == nil {
			t.Errorf("an eleventh %s went", name)
		}
		if err := take(RunAllowance{}); err != nil {
			t.Errorf("a run of its own has a %s of its own: %v", name, err)
		}
	}
}
