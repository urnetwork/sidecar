//go:build !ios_extension && !sidecar_http && !js

// Exercise the approver's actual version-5 renderer. No test invokes a git command.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Fixed ids let the approval text be checked byte for byte.
func testingThreadFinishStep() ThreadFinishStep {
	return ThreadFinishStep{
		Thread: strings.Repeat("1", 32), Version: strings.Repeat("2", 32), Run: strings.Repeat("3", 32),
		Repository: "app", Branch: "feature", Tip: strings.Repeat("a", 40),
		Target: "main", Base: strings.Repeat("b", 40), Remote: "origin", Destination: "git.example/app", Practice: ThreadFinishMerge,
		Commit: []string{"src/new file.go"}, Content: strings.Repeat("d", 64), Session: "attached-1", Update: true, Conflict: true, Where: "Claude Code on dana-laptop", Checks: []string{"go test ./..."},
	}
}

// §16.3 and THR-11. One approval covers the exact ordered preview. There is no automatic verdict.
func TestThreadFinishApproval(t *testing.T) {
	plan := &ThreadFinishPlan{Items: []ThreadFinishStep{testingThreadFinishStep()}}
	stored, err := NewThreadFinishAction(plan)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Action.GetVersion() != 5 || stored.Action.GetKind() != 32 || len(stored.Bytes) == 0 ||
		approvalAutoKind(SidecarActionThreadsFinish) || slices.Contains(aclComputeApprovalKindsAll, SidecarActionThreadsFinish) {
		t.Fatal("wrong kind, version or automatic authority")
	}
	request := testDeviceActionRequest(t, stored)
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request})
	if !render.Whole() || render.Compute == nil {
		t.Fatalf("withheld approval: %+v", render)
	}
	testApprovalComputeRenderGolden(t, "v5_32_threads_finish", render.Text())
	for _, name := range []string{"body", "title", "target", "tool", "line", "command", "extra"} {
		device, err := plan.deviceAction()
		if err != nil {
			t.Fatal(err)
		}
		switch name {
		case "body":
			device.Body = append(device.Body, ' ')
		case "title":
			device.Title = "Only run checks"
		case "target":
			device.Target = "another repository"
		case "tool":
			device.Tool = ProgramShareTool
		case "line":
			device.Lines[0] = "Other repository"
		case "command":
			device.Lines[len(device.Lines)-1] = "git push elsewhere"
		case "extra":
			device.Body = bytes.Replace(device.Body, []byte("{"), []byte(`{"bypass":true,`), 1)
		}
		digest := sha256.Sum256(device.Body)
		device.BodySha256 = digest[:]
		forged := testDeviceActionStored(t, &protocol.CanonicalAction{Version: 5, Kind: 32, DeviceAction: device})
		if show := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, forged)}); show.Whole() {
			t.Errorf("%s substitution was approvable", name)
		}
	}
	plan.Always = true
	grant, err := NewThreadFinishAction(plan)
	if err != nil || bytes.Equal(stored.Bytes, grant.Bytes) || !strings.Contains(grant.Action.DeviceAction.Lines[0], "until revoked") {
		t.Fatalf("standing coverage not bound: %v", err)
	}
	step := testingThreadFinishStep()
	step.Thread = strings.Repeat("4", 32)
	step.Repository = "web"
	plan.Items = append(plan.Items, step)
	if _, err := NewThreadFinishAction(plan); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Fatal("standing grant spanning repositories")
	}
	plan.Always = false
	ordered, err := NewThreadFinishAction(plan)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(plan.Items)
	reversed, err := NewThreadFinishAction(plan)
	if err != nil || bytes.Equal(ordered.Bytes, reversed.Bytes) {
		t.Fatal("order is not bound")
	}
}

// An attached host is never authorized from shell text, a path expression or an option.
func TestThreadFinishRefusesUnsafePreview(t *testing.T) {
	for _, change := range []func(*ThreadFinishStep){
		func(step *ThreadFinishStep) { step.Tip = "main" },
		func(step *ThreadFinishStep) { step.Branch = "--help" },
		func(step *ThreadFinishStep) { step.Target = "../../main" },
		func(step *ThreadFinishStep) { step.Remote = "https://unrelated.invalid" },
		func(step *ThreadFinishStep) { step.Where = "one\ntwo" },
		func(step *ThreadFinishStep) { step.Commit = []string{":(glob)*"} },
		func(step *ThreadFinishStep) { step.Checks = nil },
		func(step *ThreadFinishStep) { step.Practice = "force" },
	} {
		step := testingThreadFinishStep()
		change(&step)
		if _, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{step}}); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatal("invalid step accepted")
		}
	}
}

// QD-2072. Legacy omission remains byte-identical. An exact branch grant widens an existing
// approval and can be removed without leaving an implicit permission.
func TestThreadProgramScopeRequiresExplicitExactReview(t *testing.T) {
	before := testStandingApproval()
	body, err := before.Body(nil)
	if err != nil || bytes.Contains(body, []byte("finish_threads")) {
		t.Fatalf("changed legacy body %v", err)
	}
	step := testingThreadFinishStep()
	if before.IncludesThreadFinish(step) {
		t.Fatal("implicit Finish")
	}
	grant := ProgramStandingFinish{Repository: step.Repository, Branch: step.Branch, Target: step.Target, Remote: step.Remote, Destination: step.Destination, Practice: step.Practice}
	with := before.normalized()
	with.Scope.FinishThreads = []ProgramStandingFinish{grant}
	wire, err := with.Body(nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := ParseProgramStandingBody(wire, nil)
	if err != nil || !current.IncludesThreadFinish(step) || !slices.Contains(current.Lines(), grant.line()) {
		t.Fatalf("reviewed grant %v", err)
	}
	if len(ProgramStandingWidens(before, current)) != 1 || len(ProgramStandingWidens(current, before)) != 0 {
		t.Fatal("widening escaped review")
	}
	for _, mutate := range []func(*ThreadFinishStep){
		func(s *ThreadFinishStep) { s.Repository = "other" },
		func(s *ThreadFinishStep) { s.Branch = "sibling" },
		func(s *ThreadFinishStep) { s.Target = "next" },
		func(s *ThreadFinishStep) { s.Destination = "other.example/app" },
		func(s *ThreadFinishStep) { s.Remote = "backup" },
		func(s *ThreadFinishStep) { s.Practice = ThreadFinishPull },
	} {
		changed := step
		mutate(&changed)
		if current.IncludesThreadFinish(changed) {
			t.Fatalf("broad scope %+v", changed)
		}
	}
	for _, change := range []func(*ProgramStandingFinish){
		func(s *ProgramStandingFinish) { s.Repository = "*" },
		func(s *ProgramStandingFinish) { s.Branch = "work/*" },
		func(s *ProgramStandingFinish) { s.Target = s.Branch },
		func(s *ProgramStandingFinish) { s.Remote = "-other" },
		func(s *ProgramStandingFinish) { s.Destination = "https://token@other.example/app" },
		func(s *ProgramStandingFinish) { s.Practice = "drop" },
	} {
		wrong := with.normalized()
		change(&wrong.Scope.FinishThreads[0])
		if _, err := wrong.Body(nil); err == nil {
			t.Fatalf("bad grant %+v", wrong.Scope.FinishThreads)
		}
	}
	duplicate := with.normalized()
	duplicate.Scope.FinishThreads = append(duplicate.Scope.FinishThreads, grant)
	if _, err := duplicate.Body(nil); err == nil {
		t.Fatal("duplicate source")
	}
	for _, raw := range [][]byte{
		bytes.Replace(wire, []byte(`"finish_threads"`), []byte(`"future_permission"`), 1),
		bytes.Replace(body, []byte(`"scope":{`), []byte(`"scope":{"finish_threads":[],`), 1),
	} {
		if _, err := ParseProgramStandingBody(raw, nil); err == nil {
			t.Fatal("accepted a noncanonical or unknown grant")
		}
	}
}
