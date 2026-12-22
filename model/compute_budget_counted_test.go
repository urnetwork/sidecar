package model

// The budgets a rebuild counts by, and what several subjects' budgets of one name count together, which an agents'
// enclave's own budget reads of its other incarnations (DESIGN-COMPUTE §9.4).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// The lines' subjects, budgets and periods.
func testBudgetLineNames(lines []*ComputeBudgetLine) []string {
	names := []string{}
	for _, line := range lines {
		names = append(names, operator.Id(line.SubjectId).String()+":"+line.Budget+":"+string(line.Period))
	}
	return names
}

// An operation that names no member was a tagged sidecar's. One that names one may be a device's or an agents'
// enclave's, so it counts under every name either class's hold asks for, each once.
func TestComputeDefaultCountedLinesCoverBothClasses(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	sidecarId, agentId, memberId := operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId())
	for _, agent := range []*operator.Id{nil, &agentId} {
		caller := &ComputeBudgetCaller{SidecarId: sidecarId, AgentId: agent}
		tagged := *caller
		tagged.Tagged = true
		taggedLines, err := ComputeDefaultBudgetLines(settings, &tagged)
		if err != nil {
			t.Fatal(err)
		}
		untaggedLines, err := ComputeDefaultBudgetLines(settings, caller)
		if err != nil {
			t.Fatal(err)
		}
		counted, err := ComputeDefaultCountedLines(settings, caller, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := testBudgetLineNames(counted), testBudgetLineNames(taggedLines); !slices.Equal(got, want) {
			t.Errorf("with no member: %v, want %v", got, want)
		}
		counted, err = ComputeDefaultCountedLines(settings, caller, &memberId)
		if err != nil {
			t.Fatal(err)
		}
		names := testBudgetLineNames(counted)
		for _, name := range append(testBudgetLineNames(taggedLines), testBudgetLineNames(untaggedLines)...) {
			if !slices.Contains(names, name) {
				t.Errorf("with a member %v lacks %s", names, name)
			}
		}
		slices.Sort(names)
		if len(slices.Compact(slices.Clone(names))) != len(names) {
			t.Errorf("a line counts twice: %v", names)
		}
	}
	if _, err := ComputeDefaultCountedLines(settings, &ComputeBudgetCaller{SidecarId: sidecarId, PolicyNamesBudgets: true}, &memberId); !errors.Is(err, ErrComputeBudgetsUnread) {
		t.Errorf("a policy's budgets: %v", err)
	}
}

// The read sums each subject's reservations and charges by day and month from its own counters, each subject once, and
// says nothing of a projection that is absent or marked, whose counters a rebuild has yet to write.
func TestComputeProjectionBudgetCountedReadsOnlyAStandingProjection(t *testing.T) {
	env := newTestProjectionEnv()
	settings := DefaultComputeLedgerSettings()
	networkId, first, second := operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId())
	at := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	read := func() (*ComputeBudgetCounted, bool, error) {
		return ComputeProjectionBudgetCounted(env, context.Background(), settings, networkId, []operator.Id{first, second, first}, ComputeBudgetTagged, at)
	}
	env.redis.counted = []string{"7", "", "1", "20", "300", "4000", "5", "", "", "60000"}
	counted, found, err := read()
	if err != nil || !found || counted.DayNanoUsd != 26 || counted.MonthNanoUsd != 64300 {
		t.Fatalf("counted %+v %t %v", counted, found, err)
	}
	call := env.redis.calls[0]
	projectionKey := ComputeProjectionKey(networkId)
	if want := []string{projectionKey, computeBudgetKeyOf(projectionKey, first), computeBudgetKeyOf(projectionKey, second)}; !slices.Equal(call.keys, want) {
		t.Errorf("keys %v, want %v", call.keys, want)
	}
	if want := []string{ComputeBudgetTagged, "d:20261231", "m:202612"}; !slices.Equal(call.args, want) {
		t.Errorf("args %v, want %v", call.args, want)
	}
	for _, state := range [][]string{{"", ""}, {"7", "1"}} {
		env.redis.counted = append(slices.Clone(state), "1", "1", "1", "1", "1", "1", "1", "1")
		if counted, found, err := read(); err != nil || found || counted != nil {
			t.Errorf("a projection in state %q answers %+v %t %v", state, counted, found, err)
		}
	}
	for _, reply := range [][]string{{"7", "", "1"}, {"7", "", "x", "1", "1", "1", "1", "1", "1", "1"}} {
		env.redis.counted = reply
		if _, _, err := read(); !errors.Is(err, ErrComputeProjectionReply) {
			t.Errorf("the reply %q: %v", reply, err)
		}
	}
	if _, _, err := ComputeProjectionBudgetCounted(env, context.Background(), settings, networkId, []operator.Id{first}, "a name", at); !errors.Is(err, ErrComputeProjectionArgs) {
		t.Errorf("a name no budget has: %v", err)
	}
}
