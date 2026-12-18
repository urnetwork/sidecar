//go:build !ios_extension && !sidecar_http && !js

// A private EVS branch, a synthetic signed host policy and the person's
// distinct grants exercise the joint tap without a network transport.
package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Count effects separately to check recovery after a missing response.
type testProgramPullHost struct {
	view       programPullView
	permit     *programPullPermit
	pushes     int
	sends      int
	readyCount int
	postPush   func(*testProgramPullHost)
	passing    bool
	ciHead     string
}

// A snapshot of the actor, repository, connection and effect history.
func (self *testProgramPullHost) Read(ctx context.Context, proposal programPullProposal) (*programPullView, error) {
	view := self.view
	return &view, nil
}

// No permit is returned until the person has explicitly confirmed both sides.
func (self *testProgramPullHost) Permit(ctx context.Context, id Id) (*programPullPermit, error) {
	return self.permit, nil
}

// Compare-and-swap only the branch head shown on the card.
func (self *testProgramPullHost) Push(ctx context.Context, proposal programPullProposal, permit programPullPermit) error {
	if proposal.OldHead != self.view.Head || self.view.Pushed {
		return errProgramPullParked
	}
	self.pushes++
	self.view.Head = proposal.NewHead
	self.view.Pushed = true
	if self.postPush != nil {
		self.postPush(self)
	}
	return nil
}

// Record one actual request under its exact approval.
func (self *testProgramPullHost) Send(ctx context.Context, call ServiceCall, permit programPullPermit) error {
	if !self.view.Pushed || self.view.Sent || call != self.view.Draft {
		return errProgramPullParked
	}
	self.sends++
	if self.view.OpenPull == "" {
		self.view.OpenPull = "pull1"
	}
	self.view.Sent = true
	return nil
}

// CI results can arrive late for another head.
func (self *testProgramPullHost) PassingCi(ctx context.Context, proposal programPullProposal) (string, bool, error) {
	return self.ciHead, self.passing, nil
}

// The fixture's independent ready grant also compares the current head.
func (self *testProgramPullHost) Ready(ctx context.Context, proposal programPullProposal, head string) error {
	if !self.view.ReadyGranted || head != self.view.Head {
		return errProgramPullParked
	}
	self.readyCount++
	return nil
}

// The branch and exact draft request have the same base and target.
func testProgramPull() (programPullProposal, *testProgramPullHost) {
	proposal := programPullProposal{Request: NewId(), Program: NewId(), Run: NewId(), Connection: NewId(), Repository: "acme/api", Target: "main", Base: "base",
		Branch: "ur/guardrails/20261214", NewHead: "candidate", Commits: []string{"candidate"}, Files: []string{"api/user.go"}, Title: "Guardrails", Body: "Fix one finding"}
	call := ServiceCall{RepoId: proposal.Connection, Label: "work", Service: "git", Account: "person", Method: "POST", Host: "git.example", Path: "/acme/api/pulls",
		Body: `{"title":"Guardrails","body":"Fix one finding","head":"ur/guardrails/20261214","base":"main","draft":true}`, HasBody: true, Class: ServiceRuleSend, Feature: "pulls", Ruled: true}
	view := programPullView{Prefix: "ur/guardrails/", Target: "main", Base: proposal.Base, Program: proposal.Program, BranchGranted: true, PolicyAllowsGit: true, FastForward: true, Draft: call}
	return proposal, &testProgramPullHost{view: view}
}

// A service permit alone cannot push. A single joint tap opens one draft.
// Its update needs new evidence. Ready has an independent same-head gate.
func TestProgramTemplatePullReview(t *testing.T) {
	proposal, host := testProgramPull()
	ctx := t.Context()
	review, err := proposal.review(ctx, host, testServiceSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	proposal.Files[0] = "later edit"
	host.permit = &programPullPermit{Request: proposal.Request, Action: review.proposal.Action, EffectKey: ApprovalEffectKey(proposal.Request, review.proposal.Action)}
	if review.deliver(ctx, host) == nil || host.pushes != 0 {
		t.Fatal("service permit pushed a branch")
	}
	host.permit.Joint = review.digest
	for range 2 {
		if err := review.deliver(ctx, host); err != nil {
			t.Fatal(err)
		}
	}
	if host.pushes != 1 || host.sends != 1 || host.readyCount != 0 {
		t.Fatalf("unexpected effects %+v", host)
	}
	if review.ready(ctx, host) == nil {
		t.Fatal("marked a red draft ready")
	}
	host.passing = true
	host.ciHead = "stale"
	if review.ready(ctx, host) == nil {
		t.Fatal("stale CI")
	}
	host.ciHead = proposal.NewHead
	if review.ready(ctx, host) == nil {
		t.Fatal("missing ready permission")
	}
	host.view.ReadyGranted = true
	if err := review.ready(ctx, host); err != nil || host.readyCount != 1 {
		t.Fatal("green authorized draft held", err)
	}
}

// Loss of either authority before send must retain the branch without
// publishing. An uncertain push waits for authenticated read-back.
func TestProgramTemplatePullReplay(t *testing.T) {
	for _, change := range []func(*testProgramPullHost){
		func(host *testProgramPullHost) { host.view.Protected = true },
		func(host *testProgramPullHost) { host.view.PolicyAllowsGit = false },
		func(host *testProgramPullHost) { host.view.Uncertain = true },
		func(host *testProgramPullHost) { host.view.Draft.Body = "{}" },
		func(host *testProgramPullHost) { host.view.Draft.Class = ServiceRuleWrite },
		func(host *testProgramPullHost) { host.permit = nil },
		func(host *testProgramPullHost) { host.permit.EffectKey[0]++ },
		func(host *testProgramPullHost) { host.view.OpenPull = "other" },
		func(host *testProgramPullHost) { host.view.Head = "other" },
		func(host *testProgramPullHost) { host.view.Base = "advanced" },
	} {
		proposal, host := testProgramPull()
		review, err := proposal.review(t.Context(), host, testServiceSecrets{})
		if err != nil {
			t.Fatal(err)
		}
		host.permit = &programPullPermit{Request: proposal.Request, Action: review.proposal.Action, Joint: review.digest, EffectKey: ApprovalEffectKey(proposal.Request, review.proposal.Action)}
		host.postPush = change
		if err := review.deliver(t.Context(), host); !errors.Is(err, errProgramPullParked) || host.pushes != 1 || host.sends != 0 {
			t.Fatalf("authority changed %v %+v", err, host)
		}
	}
}

// Neither an unknown host nor another program's branch gets a card.
func TestProgramTemplatePullScope(t *testing.T) {
	for _, change := range []func(*programPullProposal, *programPullView){
		func(proposal *programPullProposal, view *programPullView) { proposal.Branch = "main" },
		func(proposal *programPullProposal, view *programPullView) { proposal.Branch = "ur/other/fix" },
		func(proposal *programPullProposal, view *programPullView) { proposal.Branch = "ur/guardrails/../main" },
		func(proposal *programPullProposal, view *programPullView) { view.Program = NewId() },
		func(proposal *programPullProposal, view *programPullView) { view.FastForward = false },
		func(proposal *programPullProposal, view *programPullView) { view.PolicyAllowsGit = false },
		func(proposal *programPullProposal, view *programPullView) { view.Draft.Ruled = false },
		func(proposal *programPullProposal, view *programPullView) { view.Draft.OwnDefinition = true },
	} {
		proposal, host := testProgramPull()
		change(&proposal, &host.view)
		if review, err := proposal.review(t.Context(), host, testServiceSecrets{}); review != nil || err == nil {
			t.Fatalf("unsafe review %+v", review)
		}
	}
}
