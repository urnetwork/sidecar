//go:build !ios_extension && !sidecar_http

// The independent review of a template's run (DESIGN-COMPUTE §41.12, §49.5 to §49.8): once, on the finished work, after
// every check passed on it and before its branch may leave.
//
//	judged   the whole change its pull request would have against the default branch, from the runner's own two trees,
//	         with what the checks counted and the pull request's line; of the agent only its last words
//	fails    the reasons go to one more attempt, among the run's three. Failing again, the work stays on its kept
//	         branch, and the person's "Send anyway" (kind 31) comes before the tap for the push
//	stands   with the branch until it is sent, so no later run sends as reviewed what failed
//	pays     two checks at most in a run, held from its budget from the agent's first prompt to the run's end (§49.12)
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// What a run's reviewer is shown of its finished work. The Harness writes all of it but the answer.
type ProgramTemplateReviewWork struct {
	// The default branch's tree and the finished one, which every check passed.
	Base map[string]string
	Tree map[string]string
	// Which of the run's attempts it is.
	Attempt int
	// The fixer's last words.
	Answer string
	// What the checks counted on the finished tree.
	Checks []ProgramTemplateRunCheck
	// The one outward action that would follow.
	Preview string
	// What the run asked of its agent, for a run that needed none.
	Request ProgramTemplateFixRequest
	// Whether no attempt follows a fail, so nothing more is held for a second verdict.
	Last bool
}

// An enclave that can have a run's finished work judged by the reviewer its approval names. Without it, only a template
// whose person turned the review off delivers (§49.10).
type ProgramTemplateWorkReviewer interface {
	// The reviewer's one verdict. The work isn't the enclave's to change, and an error is no verdict.
	ReviewWork(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error)
}

var (
	_ ProgramTemplateWorkReviewer = (*programTemplateRun)(nil)
	_ ProgramTemplateWorkReviewer = (*programTemplateNativeRun)(nil)
)

// What a run says of work that failed its review.
const templateReviewFailed = "didn't pass its independent review"

// Work that takes the runner's own evidence for the enclave's: every deletion of a sweep and every crash a fix ended
// were observed by the runner itself (§41.17, §41.18).
type templateOwnEvidence interface {
	ownEvidence(ctx context.Context, base, candidate map[string]string) error
}

var _ templateOwnEvidence = (*programTemplateRun)(nil)

// Whether a review says that the work must not go out as it is.
func (self *HarnessReview) failed() bool {
	return self != nil && !self.Verdict.Pass
}

// Whether a record's verdict is one a reviewer gave.
func (self *HarnessReview) valid() bool {
	if self == nil {
		return true
	}
	raw, err := json.Marshal(self.Verdict)
	if err != nil || strings.TrimSpace(self.Model) == "" {
		return false
	}
	_, err = ParseHarnessReviewVerdict(raw, DefaultDeliveryReviewSettings())
	return err == nil
}

// A copy that shares no list.
func (self *HarnessReview) clone() *HarnessReview {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Verdict.Reasons, copied.Verdict.Criteria = slices.Clone(self.Verdict.Reasons), slices.Clone(self.Verdict.Criteria)
	return &copied
}

// The verdict as a full record keeps it: its first criterion and its first reason, the evidence cut to limit
// characters. The rest stands in the run's own journal.
func (self *HarnessReview) cut(limit int) bool {
	verdict := &self.Verdict
	if len(verdict.Criteria) <= 1 && len(verdict.Reasons) <= 1 && (len(verdict.Reasons) == 0 || utf8.RuneCountInString(verdict.Reasons[0].Evidence) <= limit) {
		return false
	}
	verdict.Criteria, verdict.Reasons = verdict.Criteria[:min(len(verdict.Criteria), 1)], verdict.Reasons[:min(len(verdict.Reasons), 1)]
	if len(verdict.Reasons) == 1 && limit < utf8.RuneCountInString(verdict.Reasons[0].Evidence) {
		verdict.Reasons[0].Evidence = string([]rune(verdict.Reasons[0].Evidence)[:max(limit, 1)])
	}
	return true
}

// Whether the run's approval has the review on for its agent.
func (self *templateRun) reviews() bool {
	return self.approval != nil && slices.ContainsFunc(self.approval.Agents, func(agent *ProgramStandingAgent) bool { return agent.Reviewer.Choice != "none" })
}

// The verdict on work every check passed, nil where its person turned the review off. main is the default branch's tree.
func (self *templateRun) judged(ctx context.Context, tree map[string]string, checks []ProgramTemplateRunCheck, answer string, request ProgramTemplateFixRequest, last bool) (*HarnessReview, error) {
	if !self.reviews() {
		return nil, nil
	}
	reviewer, ok := self.work.(ProgramTemplateWorkReviewer)
	if !ok {
		return nil, ErrHarnessReviewUnavailable
	}
	preview := "Keep the change on a branch of its own in " + self.template.Selection.Repository
	if self.preview != nil {
		preview = self.preview()
	}
	base := self.main
	if base == nil {
		base = self.guard.base
	}
	verdict, err := reviewer.ReviewWork(ctx, &ProgramTemplateReviewWork{Base: maps.Clone(base), Tree: maps.Clone(tree), Attempt: max(request.Attempt, 1), Answer: answer,
		Checks: slices.Clone(checks), Preview: preview, Request: request, Last: last})
	if err != nil {
		return nil, err
	}
	if verdict == nil || !verdict.valid() {
		return nil, ErrHarnessReviewUnavailable
	}
	return verdict.clone(), nil
}

// What the next attempt reads of a failed review.
func (self *HarnessReview) reasons() string {
	raw, err := json.Marshal(self.Verdict.Reasons)
	if err != nil {
		return ""
	}
	return string(raw)
}

// See ProgramTemplateWorkReviewer. Only the pair the run's checks and its guard passed is judged, and what the enclave
// answers is held to a verdict's own form by the runner.
func (self *programTemplateRun) ReviewWork(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error) {
	reviewer, ok := self.private.(ProgramTemplateWorkReviewer)
	if !ok {
		return nil, ErrHarnessReviewUnavailable
	}
	if work == nil || !self.finished || self.guard == nil {
		return nil, ErrProgramStandingNotCovered
	}
	if err := self.pair(ctx, self.guard.base, work.Tree); err != nil {
		return nil, err
	}
	verdict, err := reviewer.ReviewWork(ctx, work)
	if err != nil {
		return nil, err
	}
	return verdict, self.current(ctx, Id{})
}

// See ProgramTemplateWorkReviewer. A run that needed no agent opens it for the review alone: the reviewer is appointed to
// the run's one agent, whose budget pays it.
func (self *programTemplateNativeRun) ReviewWork(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error) {
	if self.tree == nil || self.sandbox == nil || self.closed || work == nil {
		return nil, ErrProgramStandingNotCovered
	}
	if self.agent == nil {
		if err := self.openAgent(ctx, &work.Request); err != nil {
			return nil, err
		}
	}
	verdict, err := self.agent.review(ctx, work)
	self.measure()
	return verdict, err
}

// The appointed reviewer's verdict, in one of the Harness's work slots as any call of the run.
func (self *programTemplateAgent) review(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error) {
	if self == nil || work == nil {
		return nil, ErrProgramStandingNotCovered
	}
	if origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun); origin != self.origin {
		return nil, ErrProgramStandingNotCovered
	}
	if self.agent == nil {
		if err := self.open(ctx, &work.Request); err != nil {
			return nil, err
		}
	}
	agent := self.agent
	if err := agent.takeWorkSlotObserved(ctx); err != nil {
		return nil, err
	}
	defer agent.releaseWorkSlot()
	if err := agent.beginDeliveryReview(ctx, templateAttemptPrompt(&work.Request)); err != nil {
		return nil, err
	}
	reviewer := agent.reviewer
	if reviewer == nil {
		return nil, ErrHarnessReviewUnavailable
	}
	input := reviewer.task
	work.input(&input)
	verdict, err := reviewer.check(ctx, input, work.Attempt)
	if err != nil {
		return nil, err
	}
	if err := reviewer.record(ctx, verdict); err != nil {
		return nil, err
	}
	if verdict.Verdict.Pass || work.Last {
		// the second check's hold is the run's again
		agent.closeDeliveryReview()
	}
	return verdict, nil
}

// What the run's budget holds for checks its reviewer hasn't made: kept from the agent, and not spent. Zero while the
// agent works, whose own goroutine has the review then.
func (self *programTemplateAgent) reviewHeld() uint64 {
	agent := self.agent
	if agent.Running() || agent.reviewer == nil || agent.reviewer.budget == nil {
		return 0
	}
	held := uint64(0)
	for _, hold := range []*harnessRunBudgetHold{agent.reviewer.budget.initial, agent.reviewer.budget.revised} {
		if hold != nil {
			held += hold.worstCase
		}
	}
	return held
}

// The change against the default branch, each changed file whole, the checks' counts and the preview (§49.5).
func (self *ProgramTemplateReviewWork) input(input *harnessReviewInput) {
	settings := DefaultGitSettings()
	const mode = 0o100644
	paths := maps.Clone(self.Base)
	if paths == nil {
		paths = map[string]string{}
	}
	maps.Copy(paths, self.Tree)
	var pairs []*GitDiffFile
	omitted := []string{}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		before, was := self.Base[name]
		after, is := self.Tree[name]
		if was && is && before == after {
			continue
		}
		if !utf8.ValidString(before) || !utf8.ValidString(after) {
			omitted = append(omitted, name+", which is no text")
			continue
		}
		pair := &GitDiffFile{Status: GitDiffModified, OldPath: name, NewPath: name, OldMode: mode, NewMode: mode,
			oldContent: []byte(before), newContent: []byte(after), context: settings.Diff.ContextLineCount}
		switch {
		case !was:
			pair.Status, pair.OldPath, pair.OldMode = GitDiffAdded, "", 0
		case !is:
			pair.Status, pair.NewPath, pair.NewMode, pair.newContent = GitDiffDeleted, "", 0, nil
		}
		pair.Hunks, pair.Binary = gitDiffFileHunks(pair, settings)
		pairs = append(pairs, pair)
		if is {
			input.Result.Files = append(input.Result.Files, harnessReviewFile{Name: name, Content: after})
		}
	}
	if len(pairs) != 0 {
		input.Evidence.Diff = strings.Join(GitDiffPatch(nil, pairs, settings), "\n") + "\n"
	}
	if len(omitted) != 0 {
		input.Evidence.Cut = "Not shown: " + strings.Join(omitted, "; ")
	}
	input.Result.Answer = self.Answer
	for _, check := range self.Checks {
		output := check.State
		if check.Left != 0 {
			output = fmt.Sprintf("%s, %d left", output, check.Left)
		}
		input.Evidence.Checks = append(input.Evidence.Checks, harnessReviewEvidence{Command: check.Name, Output: output})
	}
	input.Evidence.Previews = []string{cmp.Or(strings.TrimSpace(self.Preview), "Keep the change on a branch of its own")}
}
