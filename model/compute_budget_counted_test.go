package model

// The budgets a rebuild counts by, and the subjects that count against a line's cap beside its own, as an agents'
// enclave's other incarnations do (DESIGN-COMPUTE §9.4).

import (
	"context"
	"encoding/hex"
	"slices"
	"testing"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// The lines' subjects, budgets and periods.
func testBudgetLineNames(lines []*ComputeBudgetLine) []string {
	names := []string{}
	for _, line := range lines {
		names = append(names, operator.Id(line.SubjectId).String()+":"+line.Budget+":"+line.Period.String())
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
}

// A hold declares the counters of every subject beside a line's own and names them after its cap, each once and never
// the line's own, on every path that checks budgets; a line with none keeps its plain cap, and nobody but its own
// subject is confirmed or charged.
func TestComputeProjectionHoldReadsTheSubjectsBesideALine(t *testing.T) {
	env := newTestProjectionEnv()
	settings := DefaultComputeLedgerSettings()
	networkId, own, first, second := operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId())
	lines := []*ComputeBudgetLine{
		{SubjectId: own, Budget: ComputeBudgetTagged, Period: ComputeBudgetPeriodDay, CapNanoUsd: 5, Beside: &ComputeBudgetBeside{SubjectIds: []operator.Id{first, own, second, first}}},
		{SubjectId: networkId, Budget: ComputeBudgetNetwork, Period: ComputeBudgetPeriodMonth, CapNanoUsd: 7},
	}
	projectionKey := ComputeProjectionKey(networkId)
	wantKeys := []string{projectionKey, computeUnconfirmedKey(networkId)}
	for _, subjectId := range []operator.Id{own, first, second, networkId} {
		wantKeys = append(wantKeys, computeBudgetKeyOf(projectionKey, subjectId))
	}
	hexId := func(id operator.Id) string { return hex.EncodeToString(id[:]) }
	wantLines := []string{"2", hexId(own), ComputeBudgetTagged, "d", "5|" + hexId(first) + "," + hexId(second), hexId(networkId), ComputeBudgetNetwork, "m", "7"}
	for _, path := range []struct {
		path ComputeHoldPath
		kind ComputeChargeKind
	}{
		{path: ComputeHoldPathTee, kind: ComputeChargeKindInference},
		{path: ComputeHoldPathDirect, kind: ComputeChargeKindInference},
		{path: ComputeHoldPathSearch, kind: ComputeChargeKindWebSearch},
	} {
		// the table answers no direct or search hold, whose call it keeps all the same
		_, _ = ComputeProjectionHold(env, context.Background(), settings, &ComputeHoldRequest{NetworkId: networkId, OpKey: operator.Id(sidecar.NewId()),
			Kind: path.kind, Path: path.path, HoldNanoUsd: 1, ReserveNanoUsd: 1, Lines: lines})
		call := env.redis.calls[len(env.redis.calls)-1]
		if !slices.Equal(call.keys, wantKeys) {
			t.Errorf("path %d: keys %v, want %v", path.path, call.keys, wantKeys)
		}
		if got := call.args[len(call.args)-len(wantLines):]; !slices.Equal(got, wantLines) {
			t.Errorf("path %d: lines %v, want %v", path.path, got, wantLines)
		}
	}
	if len(env.redis.calls) != 3 {
		t.Fatalf("%d calls", len(env.redis.calls))
	}
}
