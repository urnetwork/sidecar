//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import "context"

// Watches the checks of finished work and may hold one: seen runs as each begins and ends, on that check's goroutine.
// Called before the harness's first prompt.
func (self *Harness) ObserveOutcomeChecksForTest(seen func(ctx context.Context, name string, ended bool)) {
	self.outcomeCheck = seen
}

// Hears each mentor finding once it is queued, so a test knows the agent's next model request must carry it. Called
// before the harness's first prompt.
func (self *Harness) ObserveMentorFindingsForTest(arrived func(agentId Id, advice string)) {
	self.mentorFinding = arrived
}

// Watches the calls and may hold one: began runs once a call's foreground limit runs and before its tool does, on that
// call's goroutine. Called before the harness's first prompt.
func (self *Harness) ObserveCallsForTest(began func(ctx context.Context, tool string)) {
	self.callBegan = began
}

// Answers the member's review switch for a harness that has no member, as the benchmark's hosts do: a launched agent's
// delivery is then not reviewed, as when the member turned reviews off. Called before the harness's first prompt.
func (self *Harness) SetReviewsOffForTest() {
	self.reviewSettings = func(context.Context) (*harnessReviewSettings, error) {
		return &harnessReviewSettings{defaultChoice: harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: false}}}, nil
	}
}
