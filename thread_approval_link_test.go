//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Older readers reject an unknown field by byte comparison. A foreign
// step or an intervening same-repository step invalidates the link.
func TestThreadFinishOrderedApproval(t *testing.T) {
	first := testingThreadFinishStep()
	second := testingThreadFinishStep()
	second.Thread, second.Version, second.Run = threadReviewId(NewId()), threadReviewId(NewId()), threadReviewId(NewId())
	second.Branch = "follow"
	plan := &ThreadFinishPlan{Items: []ThreadFinishStep{first, second}}
	legacy, err := NewThreadFinishAction(plan)
	if err != nil || bytes.Contains(legacy.Action.DeviceAction.Body, []byte("\"after\"")) {
		t.Fatal("changed old format", err)
	}
	second.After = first.Thread
	plan.Items[1] = second
	approved, err := NewThreadFinishAction(plan)
	if err != nil || bytes.Equal(approved.Bytes, legacy.Bytes) {
		t.Fatal("missing predecessor", err)
	}
	if !strings.Contains(strings.Join(approved.Action.DeviceAction.Lines, "\n"), "verified merge of feature into main") ||
		!strings.Contains(strings.Join(approved.Action.DeviceAction.Lines, "\n"), "refs/heads/main") {
		t.Fatal("hidden target")
	}
	if _, err := readThreadFinishAction(approved.Action.DeviceAction); err != nil {
		t.Fatal(err)
	}
	unsupported := approved.Action.DeviceAction
	unsupported.Body = legacy.Action.DeviceAction.Body
	if _, err := readThreadFinishAction(unsupported); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Fatal("substituted plan")
	}
	refuse := func(change *ThreadFinishPlan) {
		t.Helper()
		if _, err := NewThreadFinishAction(change); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatal("accepted invalid link", err)
		}
	}
	refuse(&ThreadFinishPlan{Items: []ThreadFinishStep{second}})
	refuse(&ThreadFinishPlan{Items: []ThreadFinishStep{first, second}, Always: true})
	between := first
	between.Thread, between.Version, between.Run = threadReviewId(NewId()), threadReviewId(NewId()), threadReviewId(NewId())
	between.Branch = "other"
	refuse(&ThreadFinishPlan{Items: []ThreadFinishStep{first, between, second}})
	for _, edit := range []func(*ThreadFinishStep){
		func(x *ThreadFinishStep) { x.Thread = first.Thread },
		func(x *ThreadFinishStep) { x.Version = first.Version },
		func(x *ThreadFinishStep) { x.After = threadReviewId(NewId()) },
		func(x *ThreadFinishStep) { x.Session = "different" },
		func(x *ThreadFinishStep) { x.Target = "other" },
		func(x *ThreadFinishStep) { x.Base = strings.Repeat("7", 40) },
		func(x *ThreadFinishStep) { x.Run = first.Run },
		func(x *ThreadFinishStep) { x.Destination = "other.example/elsewhere" },
		func(x *ThreadFinishStep) { x.Remote = "other" },
		func(x *ThreadFinishStep) { x.Repository = "other" },
		func(x *ThreadFinishStep) { x.Branch = first.Branch },
		func(x *ThreadFinishStep) { x.Practice = ThreadFinishPull },
		func(x *ThreadFinishStep) { x.Update = false },
	} {
		bad := second
		edit(&bad)
		refuse(&ThreadFinishPlan{Items: []ThreadFinishStep{first, bad}})
	}
	// two branches of one run, which the person's device merges with no session
	alone, next := first, second
	alone.Session, next.Session, next.Run = "", "", alone.Run
	if _, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{alone, next}}); err != nil {
		t.Fatal("no link without a session", err)
	}
	next.Where = "the agents' container of another"
	refuse(&ThreadFinishPlan{Items: []ThreadFinishStep{alone, next}})
	grant := testStandingApproval()
	grant.Scope.FinishThreads = []ProgramStandingFinish{{Repository: second.Repository, Branch: second.Branch,
		Target: second.Target, Remote: second.Remote, Destination: second.Destination, Practice: second.Practice}}
	if grant.IncludesThreadFinish(second) {
		t.Fatal("scheduled scope supplied a personal predecessor")
	}
}
