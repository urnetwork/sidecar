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
	checkThreadFinishOrderedEvs(t, alone, next)
	grant := testStandingApproval()
	grant.Scope.FinishThreads = []ProgramStandingFinish{{Repository: second.Repository, Branch: second.Branch,
		Target: second.Target, Remote: second.Remote, Destination: second.Destination, Practice: second.Practice}}
	if grant.IncludesThreadFinish(second) {
		t.Fatal("scheduled scope supplied a personal predecessor")
	}
}

// What goes to one repository in EVS is one sequence, whoever of the person's holds it: two enclaves, a saved run whose
// address names the network by its label, and a branch with its own uncommitted files after its commits. A branch that is
// taken up again any other way, or another repository, breaks the link.
func checkThreadFinishOrderedEvs(t *testing.T, first ThreadFinishStep, next ThreadFinishStep) {
	t.Helper()
	repoId, networkId := NewId(), NewId()
	first.Repository, first.Destination, first.Where = "/workspace", "ur://"+networkId.String()+"/id:"+repoId.String(), "the agents' container of build1"
	first.Commit, first.Content = nil, ""
	next.Repository, next.Destination, next.Where = first.Repository, first.Destination, first.Where
	files := next
	files.Branch, files.Tip = first.Branch, first.Tip
	for name, test := range map[string]struct {
		step   ThreadFinishStep
		edit   func(*ThreadFinishStep)
		linked bool
	}{
		"another branch":             {step: next, linked: true},
		"another enclave's":          {step: next, linked: true, edit: func(x *ThreadFinishStep) { x.Where = "the agents' container of build2" }},
		"another enclave's namesake": {step: files, linked: true, edit: func(x *ThreadFinishStep) { x.Where, x.Commit, x.Content = "the agents' container of build2", nil, "" }},
		"a saved run's": {step: next, linked: true, edit: func(x *ThreadFinishStep) {
			x.Repository = "ur://acme/id:" + threadReviewId(repoId)
			x.Destination = x.Repository
		}},
		"its own files":                {step: files, linked: true},
		"its own commits again":        {step: files, edit: func(x *ThreadFinishStep) { x.Commit, x.Content = nil, "" }},
		"files of another tip":         {step: files, edit: func(x *ThreadFinishStep) { x.Tip = strings.Repeat("9", 40) }},
		"another repository":           {step: next, edit: func(x *ThreadFinishStep) { x.Destination = "ur://acme/id:" + NewId().String() }},
		"another target":               {step: next, edit: func(x *ThreadFinishStep) { x.Target = "other" }},
		"another reviewed base":        {step: next, edit: func(x *ThreadFinishStep) { x.Base = strings.Repeat("7", 40) }},
		"a session's":                  {step: next, edit: func(x *ThreadFinishStep) { x.Session = "attached-1" }},
		"a repository outside of EVS":  {step: next, edit: func(x *ThreadFinishStep) { x.Destination = "https://git.example/app" }},
		"an update that is not listed": {step: next, edit: func(x *ThreadFinishStep) { x.Update = false }},
	} {
		if test.edit != nil {
			test.edit(&test.step)
		}
		if _, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{first, test.step}}); (err == nil) != test.linked {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the files first, then the commits they were made on
	files.After, first.After = "", files.Thread
	if _, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{files, first}}); err == nil {
		t.Error("commits were linked after the files made on them")
	}
}
