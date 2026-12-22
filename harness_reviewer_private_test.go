//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Unconfirmed views retain their cursor and receive no private detail,
// including a pending dialog replayed for a newly attached session.
func TestHarnessReviewPrivateEvents(t *testing.T) {
	const hidden = "private finding"
	request := &HarnessUiRequest{Id: harnessReviewPromptPrefix + NewId().String(), Method: HarnessUiSelect, Title: hidden, Options: []string{"Stop", "Send anyway"}}
	value := "Send anyway"
	if !privateHarnessReviewRequest(request) || privateHarnessReviewRequest(&HarnessUiRequest{Id: NewId().String(), Title: hidden}) {
		t.Fatal("misclassified a pending dialog")
	}
	for _, event := range []*HarnessEvent{
		harnessReviewCard(&HarnessReview{Model: hidden}),
		NewHarnessUiRequestEvent(request),
		NewHarnessUiResponseEvent(&HarnessUiResponse{Id: request.Id, Value: &value}),
		NewHarnessApprovalPendingEvent(&HarnessApprovalPending{ApprovalId: NewId(), Kind: deliveryReviewTool, Text: hidden}),
	} {
		event.Seq = 5
		public := event.WithholdWork()
		if public == event || public.Type != event.Type || public.Seq != event.Seq || len(public.FieldNames()) != 1 || string(public.Field("withheld")) != "true" || len(event.FieldNames()) < 2 {
			t.Fatalf("unsafe view of %s", event.Type)
		}
	}
	if harnessParkedCause("K-139") != HarnessWaitPerson || harnessParkedCause("K-29") != HarnessWaitApproval {
		t.Fatal("incorrect wait for the review decision")
	}
}

// Scripted one-worker worlds carry an explicit member decision. A
// launched agent cannot use its own switch to change that decision.
func harnessTestSingleWorkerSettings(context.Context) (*harnessReviewSettings, error) {
	return &harnessReviewSettings{defaultChoice: harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: false}}}, nil
}

// Launch arguments cannot opt a child out of automatic review. Only
// the current member can decide that the worker may run alone.
func TestHarnessReviewChildPrefersMember(t *testing.T) {
	parent := NewId()
	host := &Harness{}
	child := &harnessAgent{harness: host, spec: &HarnessAgentSpec{Parent: &parent, Reviewer: &HarnessReviewer{Model: "auto", On: false}}}
	ctx := t.Context()
	mandatory := func() {
		t.Helper()
		choice, err := child.reviewChoice(ctx)
		if err != nil || choice == nil || !choice.Reviewer.On || choice.Reviewer.Model != "auto" {
			t.Fatalf("an untrusted child disabled the default: %+v %v", choice, err)
		}
		if err := child.beginDeliveryReview(ctx, "launch"); !errors.Is(err, ErrHarnessReviewUnavailable) {
			t.Fatalf("started without a reviewer: %v", err)
		}
	}
	mandatory()
	host.reviewSettings = func(context.Context) (*harnessReviewSettings, error) {
		return harnessReviewersFromConfig(&MemberHarnessConfigRead{})
	}
	mandatory()
	host.reviewSettings = harnessTestSingleWorkerSettings
	child.spec.Reviewer = &HarnessReviewer{Model: "auto", On: true}
	if choice, err := child.reviewChoice(ctx); err != nil || choice != nil {
		t.Fatalf("an untrusted child changed the member's preference: %+v %v", choice, err)
	}
	host.reviewSettings = func(context.Context) (*harnessReviewSettings, error) { return nil, ErrHarnessConfigUnreadable }
	if err := child.beginDeliveryReview(ctx, "launch"); !errors.Is(err, ErrHarnessConfigUnreadable) {
		t.Fatalf("ignored an unreadable switch: %v", err)
	}
}
