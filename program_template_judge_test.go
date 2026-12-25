//go:build !ios_extension && !sidecar_http && !js

// The independent review of a template's run (DESIGN-COMPUTE §49.6 to §49.8): when it judges, what it sees, and what a
// fail leaves to the person.
package sidecar

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A reviewer's verdict on the run's change. One that fails names the criterion and the line.
func templateTestVerdict(pass bool) *HarnessReview {
	review := &HarnessReview{Model: "example/judge@high", Verdict: HarnessReviewVerdict{Pass: pass, Severity: "none", Criteria: []string{"Is the error handled?"}, Reasons: []HarnessReviewReason{}}}
	if !pass {
		review.Verdict.Severity = "major"
		review.Verdict.Reasons = []HarnessReviewReason{{Criterion: "Is the error handled?", Finding: "It is dropped", Evidence: "api/user.go:1"}}
	}
	return review
}

// A run's work whose enclave has a reviewer.
type templateTestJudgedWork struct {
	*templateTestRunWork
	verdicts []*HarnessReview
	judged   []*ProgramTemplateReviewWork
}

// The next verdict, or no reviewer once they are spent.
func (self *templateTestJudgedWork) ReviewWork(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error) {
	self.judged = append(self.judged, work)
	if len(self.verdicts) == 0 {
		return nil, ErrHarnessReviewUnavailable
	}
	verdict := self.verdicts[0]
	self.verdicts = self.verdicts[1:]
	return verdict, ctx.Err()
}

// Runs a repair whose change a reviewer judges, with verdicts as its answers in order.
func runTemplateTestJudged(t *testing.T, mode, choice string, verdicts ...*HarnessReview) (*templateRunResult, *templateTestJudgedWork, error) {
	t.Helper()
	run, tools := testTemplateRepair(mode)
	run.approval.Agents = []*ProgramStandingAgent{{Name: "fixer", Model: "example", Reviewer: ProgramStandingReviewer{Choice: choice}}}
	work := &templateTestJudgedWork{templateTestRunWork: tools, verdicts: verdicts}
	run.work = work
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	return result, work, err
}

// The reviewer judges only work every check passed, once, on the whole change. Failing it, the reasons go to one more
// attempt, and a second fail leaves the finished work for its person.
func TestTemplateReviewJudgesFinishedWork(t *testing.T) {
	pass, fail := templateTestVerdict(true), templateTestVerdict(false)
	for name, one := range map[string]struct {
		mode, choice string
		verdicts     []*HarnessReview
		attempts     int
		judged       []int
		failed       bool
		words        string
	}{
		"passed":                  {mode: "clean", choice: "auto", verdicts: []*HarnessReview{pass}, attempts: 1, judged: []int{1}, words: "Guardrails: 1 fixed, 0 left; checks pass"},
		"after the checks":        {mode: "retry", choice: "auto", verdicts: []*HarnessReview{pass}, attempts: 2, judged: []int{2}, words: "Guardrails: 1 fixed, 0 left; checks pass"},
		"passed again":            {mode: "clean", choice: "named", verdicts: []*HarnessReview{fail, pass}, attempts: 2, judged: []int{1, 2}, words: "Guardrails: 1 fixed, 0 left; checks pass"},
		"failed twice":            {mode: "clean", choice: "auto", verdicts: []*HarnessReview{fail, fail}, attempts: 2, judged: []int{1, 2}, failed: true, words: "Guardrails: didn't pass its independent review: 1 fixed, 0 left; checks pass"},
		"failed after two checks": {mode: "retry", choice: "auto", verdicts: []*HarnessReview{fail, fail}, attempts: 3, judged: []int{2, 3}, failed: true, words: "Guardrails: didn't pass its independent review: 1 fixed, 0 left; checks pass"},
		"turned off":              {mode: "clean", choice: "none", attempts: 1, words: "Guardrails: 1 fixed, 0 left; checks pass"},
	} {
		func() {
			defer nameTestCase(t, name)()
			result, work, err := runTemplateTestJudged(t, one.mode, one.choice, one.verdicts...)
			if err != nil || result.attempts != one.attempts || len(work.requests) != one.attempts || result.tree["api/user.go"] != "fixed" || result.review.failed() != one.failed {
				t.Fatalf("the run came to %+v after %d attempts: %v", result, len(work.requests), err)
			}
			attempts := []int{}
			for i, judged := range work.judged {
				attempts = append(attempts, judged.Attempt)
				if judged.Base["api/user.go"] != "old" || judged.Tree["api/user.go"] != "fixed" || judged.Preview == "" || judged.Last != (i == 1) || len(judged.Checks) == 0 ||
					slices.ContainsFunc(judged.Checks, func(check ProgramTemplateRunCheck) bool { return check.State != "passed" }) {
					t.Errorf("the reviewer was shown %+v", judged)
				}
			}
			if !slices.Equal(attempts, one.judged) {
				t.Fatalf("it judged the attempts %v, want %v", attempts, one.judged)
			}
			if 1 < len(one.judged) {
				retry := work.requests[len(work.requests)-1]
				if retry.Reviewer != fail.Model || retry.Failure != fail.reasons() || !strings.Contains(templateAttemptPrompt(&retry), HarnessUntrustedText("reviewer "+fail.Model, fail.reasons())) {
					t.Fatalf("the next attempt was given %+v", retry)
				}
			}
			outcome := templateRunOutcome("Guardrails", result, err)
			if outcome.Words != one.words || (outcome.State == ProgramTemplateRunHeld) != one.failed || !one.failed && outcome.State != ProgramTemplateRunPassed {
				t.Fatalf("its result is %s, %q", outcome.State, outcome.Words)
			}
		}()
	}
}

// Work that no check passed is no reviewer's, and a review its approval names and nobody can give ends the run with
// nothing to deliver.
func TestTemplateReviewIsNeverSkipped(t *testing.T) {
	result, work, err := runTemplateTestJudged(t, "broken-fix", "auto", templateTestVerdict(true))
	if err == nil || result.tree != nil || len(work.judged) != 0 {
		t.Fatalf("failing work was judged %d times: %v", len(work.judged), err)
	}
	result, _, err = runTemplateTestJudged(t, "clean", "auto")
	if !errors.Is(err, ErrHarnessReviewUnavailable) || result.tree != nil {
		t.Fatalf("without a verdict the run came to %+v: %v", result, err)
	}
	unread := templateTestVerdict(true)
	unread.Verdict.Severity = "major"
	if result, _, err = runTemplateTestJudged(t, "clean", "auto", unread); !errors.Is(err, ErrHarnessReviewUnavailable) || result.tree != nil {
		t.Fatalf("a verdict no reviewer gives came to %+v: %v", result, err)
	}
	run, _ := testTemplateRepair("clean")
	run.approval.Agents = []*ProgramStandingAgent{{Name: "fixer", Model: "example", Reviewer: ProgramStandingReviewer{Choice: "auto"}}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if result, err := run.run(ctx); !errors.Is(err, ErrHarnessReviewUnavailable) || result.tree != nil {
		t.Fatalf("an enclave with no reviewer came to %+v: %v", result, err)
	}
}

// The reviewer reads the whole change against the default branch, what the checks counted and what would go out, and
// nothing else of the run.
func TestTemplateReviewInput(t *testing.T) {
	work := &ProgramTemplateReviewWork{Answer: "The error is handled.", Preview: "Open one draft pull request in acme/api",
		Base:   map[string]string{"api/user.go": "old\n", "api/gone.go": "gone\n", "same.go": "same\n", "logo.png": "\xff\xfe"},
		Tree:   map[string]string{"api/user.go": "fixed\n", "api/new.go": "new\n", "same.go": "same\n", "logo.png": "\xff\xfd"},
		Checks: []ProgramTemplateRunCheck{{Name: "errcheck", State: "findings", Left: 2}, {Name: "suite", State: "passed"}}}
	input := harnessReviewInput{}
	input.Task.Request = "Fix them"
	work.input(&input)
	if input.Task.Request != "Fix them" || input.Result.Answer != work.Answer || !slices.Equal(input.Result.Files, []harnessReviewFile{{Name: "api/new.go", Content: "new\n"}, {Name: "api/user.go", Content: "fixed\n"}}) {
		t.Fatalf("the result is %+v", input.Result)
	}
	for _, line := range []string{"--- a/api/gone.go\n+++ /dev/null\n", "-gone\n", "--- /dev/null\n+++ b/api/new.go\n", "+new\n", "-old\n+fixed\n"} {
		if !strings.Contains(input.Evidence.Diff, line) {
			t.Errorf("the diff lacks %q:\n%s", line, input.Evidence.Diff)
		}
	}
	if strings.Contains(input.Evidence.Diff, "same.go") || input.Evidence.Cut != "Not shown: logo.png, which is no text" || !slices.Equal(input.Evidence.Previews, []string{work.Preview}) ||
		!slices.Equal(input.Evidence.Checks, []harnessReviewEvidence{{Command: "errcheck", Output: "findings, 2 left"}, {Command: "suite", Output: "passed"}}) {
		t.Fatalf("the evidence is %+v", input.Evidence)
	}
}

// The run's own agent has its reviewer: no prompt of the run's asks it, its two checks are held from the run's budget
// until they are used or not needed, and a hold is not money spent.
func TestTemplateReviewIsTheAgentsOwn(t *testing.T) {
	const failed = `{"pass":false,"severity":"major","criteria":["Handled?"],"reasons":[{"criterion":"Handled?","finding":"dropped","evidence":"api/user.go:1"}]}`
	const passed = `{"pass":true,"severity":"none","criteria":["Handled?"],"reasons":[]}`
	ctx, run, work, world := newTemplateAgentTest(t,
		harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("The returned error is handled."),
		harnessRunBudgetTextCall(failed, harnessRunBudgetTestCharge), harnessTextCall("It is handled now."), harnessRunBudgetTextCall(passed, harnessRunBudgetTestCharge))
	deadline, _ := ctx.Deadline()
	request := ProgramTemplateFixRequest{Goal: "Fix findings", Instructions: "Fix findings", Failure: "errcheck api/user.go", Attempt: 1, Turns: 4, Deadline: deadline}
	if err := work.agent.open(ctx, &request); err != nil {
		t.Fatal(err)
	}
	agent := work.agent.agent
	// the test's reviewer is its own, so no appointment names its price
	agent.reviewStart.standing = nil
	selection, err := agent.harness.modelEntry(ctx, agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	ledger := world.runBudgets
	budget, err := agent.reserveReview(selection)
	if err != nil || ledger.holds() != 2 {
		t.Fatalf("%d checks are held: %v", ledger.holds(), err)
	}
	asked := []*InferRequest{}
	agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: budget,
		dispatch: func(ctx context.Context, request *InferRequest, _ *InferCatalogResolution, receive func(*InferEvent)) error {
			asked = append(asked, request)
			events, err := world.router.Infer(ctx, request)
			if err != nil {
				return err
			}
			for event := range events {
				receive(event)
			}
			return nil
		}}
	agent.reviewer.task.Task.Request = "Fix findings"
	if left, _, ok := work.agent.spent(); !ok || left != run.approval.RunBudget.Amount {
		t.Fatalf("a hold reads as money spent: %d left of %d", left, run.approval.RunBudget.Amount)
	}
	judged := &templateAgentJudgedWork{templateAgentTestWork: work}
	run.work = judged
	// the runner's own reading of the approval, whose card the agent's test world has off
	approved := *run.approval
	approved.Agents = []*ProgramStandingAgent{{Name: "fixer", Model: harnessTestModel, Reviewer: ProgramStandingReviewer{Choice: "auto"}}}
	run.approval = &approved
	judged.held = func() int { return ledger.holds() }
	result, err := run.run(ctx)
	if err != nil || result.attempts != 2 || result.review.failed() || result.review == nil || result.tree["api/user.go"] != "fixed" {
		t.Fatalf("the run came to %+v: %v", result, err)
	}
	if len(asked) != 2 || !slices.Equal(judged.holds, []int{2, 1}) || ledger.holds() != 0 {
		t.Fatalf("%d checks were asked with %v held before each and %d after", len(asked), judged.holds, ledger.holds())
	}
	first := asked[0].Messages[1].Text()
	if !strings.Contains(first, `+fixed`) || !strings.Contains(first, "The returned error is handled.") || strings.Contains(first, "call-1") || strings.Contains(first, "Situation") {
		t.Fatalf("the reviewer read %s", first)
	}
	if cost := agent.reviewer.budget.cost; cost != 2*harnessRunBudgetTestCharge || work.agent.reviewHeld() != 0 {
		t.Fatalf("the reviewer cost %d and still holds %d", cost, work.agent.reviewHeld())
	}
	cards := 0
	func() {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		for _, node := range world.journal.runNodes[work.agent.origin.root] {
			if node.Entry.Type() == HarnessPiEntryCustom && node.Entry.object.str("customType") == string(HarnessEventReview) {
				cards++
			}
		}
	}()
	if cards != 2 {
		t.Fatalf("the run's journal has %d verdicts", cards)
	}
}

// The agent's run with the review asked of the agent itself.
type templateAgentJudgedWork struct {
	*templateAgentTestWork
	held  func() int
	holds []int
}

// Asks the agent, noting how the run was held as it did.
func (self *templateAgentJudgedWork) ReviewWork(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error) {
	self.holds = append(self.holds, self.held())
	return self.agent.review(ctx, work)
}

// A branch that failed its review asks its person that first, in every run until it is sent, and once sent over it no
// later run asks again.
func TestTemplateDeliveryStandsOnItsReview(t *testing.T) {
	world := newTemplateTestDelivery(t)
	fail := templateTestVerdict(false)
	world.review = fail
	world.host.answer = errTemplateUnanswered
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if !errors.Is(err, ErrProgramSchedulePausedTimeout) || !first.unpassed().failed() || world.host.asked[0].review == nil || first.thread().Why != "Didn't pass its independent review" {
		t.Fatalf("the failed work is %+v: %v", first, err)
	}
	// a week with nothing to add, and no review of its own
	world.review, world.host.answer = nil, nil
	world.advance(t, map[string]string{"web/page.ts": "newer\n"})
	second, err := world.deliver(t, nil)
	if err != nil || world.host.asked[1].review == nil || !second.SentAnyway || second.unpassed() != nil || !strings.HasSuffix(second.words(), "; you sent it over its review") {
		t.Fatalf("the next week's is %+v: %v", second, err)
	}
	world.advance(t, map[string]string{"web/page.ts": "newer still\n"})
	third, err := world.deliver(t, nil)
	if err != nil || world.host.asked[2].review != nil || !third.SentAnyway {
		t.Fatalf("it asked again about %+v: %v", third, err)
	}
	// new work that passed is judged with all of the branch
	world.review = templateTestVerdict(true)
	fourth, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1"))
	if err != nil || world.host.asked[3].review != nil || fourth.SentAnyway || fourth.Review.failed() || fourth.Review == nil {
		t.Fatalf("the passing work is %+v: %v", fourth, err)
	}
	// and a pass says nothing of work nobody judged
	world.review = nil
	if fifth, err := world.deliver(t, map[string]string{"web/page.ts": "fixed\n"}, templateTestFinding("web/page.ts:1")); err != nil || fifth.Review != nil {
		t.Fatalf("the unjudged work is %+v: %v", fifth, err)
	}
}

// A long verdict gives way in the record and stays one a person can be asked with.
func TestTemplateReviewStaysInALongRecord(t *testing.T) {
	review := templateTestVerdict(false)
	for range 9 {
		review.Verdict.Reasons = append(review.Verdict.Reasons, HarnessReviewReason{Criterion: "Handled?", Finding: strings.Repeat("f", 500), Evidence: strings.Repeat("e", 9000)})
	}
	review.Verdict.Reasons[0].Evidence = strings.Repeat("é", 9000)
	result := &ProgramTemplateRunResult{Words: "Guardrails: didn't pass its independent review", State: ProgramTemplateRunHeld, Delivery: &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryKept,
		Repository: "acme/api", Branch: "ur/guardrails/20261214", Head: "ab", Base: "cd", Review: review}}
	settings := DefaultProgramSettings()
	raw, err := result.encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	read := programTemplateRunResult(raw, settings)
	if read == nil || !read.Delivery.unpassed().valid() || len(read.Delivery.Review.Verdict.Reasons) != 1 || len(review.Verdict.Reasons) != 10 {
		t.Fatalf("the record holds %s", raw)
	}
	if _, err := NewDeliveryReviewAction(&DeliveryReviewApproval{RunId: NewId(), CallId: NewId(), CreatedMillis: 1, ExpiresMillis: 2, ActionSha256: ProgramSha256{1}, Preview: "p", Result: "r", Review: *read.Delivery.Review}); err != nil {
		t.Fatalf("no person can be asked with it: %v", err)
	}
}

// "Send anyway" is a person's own one-use answer to the exact push that failed its review. A no, a standing rule's or an
// agent's yes, and silence until the pause limit send nothing.
func TestTemplateSendAnywayIsThePersons(t *testing.T) {
	fail := templateTestVerdict(false)
	for name, one := range map[string]struct {
		answer func(world *testApprovalWorld, request *StoredApprovalRequest) []byte
		pause  time.Duration
		want   error
	}{
		"yes": {answer: (*testApprovalWorld).approve, pause: time.Hour},
		"no": {pause: time.Hour, want: errTemplateDeclined, answer: func(world *testApprovalWorld, request *StoredApprovalRequest) []byte {
			return world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
		}},
		"nobody": {pause: 50 * time.Millisecond, want: errTemplateUnanswered},
	} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestApprovalWorld(t)
			world.lookups[SidecarActionDeliveryReview] = harnessReviewLookup
			host := &templatePullHost{args: templatePullHostArgs{owner: ProgramTemplateOwner{MemberId: world.spend.member, DeviceId: world.spend.laptop}, run: world.runId}}
			held := world.mailAction("dana@example.org")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			asked := make(chan *StoredApprovalRequest, 1)
			go func() {
				defer close(asked)
				for {
					if filed := world.inbox.filedRequests(SidecarActionDeliveryReview, &world.runId, nil); len(filed) != 0 {
						asked <- filed[0]
						if one.answer != nil {
							if _, err := world.inbox.Receive(ctx, one.answer(world, filed[0])); err != nil {
								t.Error(err)
							}
						}
						return
					}
					select {
					case <-ctx.Done():
						return
					default:
						runtime.Gosched()
					}
				}
			}()
			args := &templateDeliverArgs{line: "Open pull request: Guardrails, 1 fix in acme/api", review: fail,
				proposal: programPullProposal{Title: "Guardrails: 1 fix", Branch: "ur/guardrails/20261214", Target: "main", Files: []string{"api/user.go"}}}
			err := host.overReview(ctx, world.gate, args, held, time.Now().Add(one.pause), world.gate.Authorize)
			if !errors.Is(err, one.want) || one.want == nil && err != nil {
				t.Fatalf("it ended with %v, want %v", err, one.want)
			}
			request := <-asked
			if request == nil {
				t.Fatal("nobody was asked")
			}
			review, err := parseDeliveryReviewAction(request.Action.Action.GetDeviceAction())
			if err != nil || request.Request.GetUses() != 1 || !request.Request.GetTainted() || review.RunId != world.runId || review.Review.Model != fail.Model ||
				review.ActionSha256 != held.PayloadSha256() || review.Result != "Guardrails: 1 fix" ||
				review.Preview != "Open pull request: Guardrails, 1 fix in acme/api. Push ur/guardrails/20261214, against main: api/user.go" {
				t.Fatalf("the person was asked %+v: %v", review, err)
			}
			if _, effects := world.effect.counts(); effects != 0 {
				t.Fatal("the answer to the review sent the work itself")
			}
		}()
	}
}

// A sweep's evidence and a fixed crash's are the runner's own, and stand for the enclave's on that exact pair alone.
func TestTemplateOwnEvidenceFinishesThePair(t *testing.T) {
	base, candidate := map[string]string{"api/user.go": "old"}, map[string]string{"api/user.go": "fixed"}
	work := &programTemplateRun{programTemplateGuest: programTemplateGuest{settings: DefaultProgramSettings()}, guard: &templateGuard{base: base}, candidate: maps.Clone(candidate)}
	work.guest = &testTemplateGuest{templateTestRunWork: &templateTestRunWork{}}
	work.recheck = func(ctx context.Context, _ Id) error { return ctx.Err() }
	if err := work.ownEvidence(t.Context(), base, candidate); !errors.Is(err, ErrProgramStandingNotCovered) || work.finished {
		t.Fatalf("a pair with no witness: %v", err)
	}
	work.witnessed = true
	if err := work.ownEvidence(t.Context(), base, map[string]string{"api/user.go": "other"}); !errors.Is(err, ErrProgramStandingNotCovered) || work.finished {
		t.Fatalf("another tree: %v", err)
	}
	if err := work.ownEvidence(t.Context(), base, candidate); err != nil || !work.finished {
		t.Fatalf("the finished pair: %v", err)
	}
}
