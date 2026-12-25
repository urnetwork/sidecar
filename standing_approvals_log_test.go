//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A template in the Team's record, which every admin reads: the one who said yes takes it back, and another admin is told
// so, since the computer that asked takes no cancel of theirs (CheckApprovalCancel).
//
// Synthetic values only.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStandingApprovalsTemplateOfAnotherAdmin(t *testing.T) {
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionMail), Scope: true, Alias: "me", Recipients: []string{"a@example.com", "b@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId, approverId, otherId := NewId(), NewId(), NewId()
	fact := &standingApprovalFact{
		kind: StandingApprovalTemplate, key: approvalId.String(), decidedOn: NewId(), decidedMs: aclTestNow.UnixMilli(), usedIndexes: map[uint32]bool{},
		request: &StoredApprovalRequest{Action: action, Request: &protocol.ApprovalRequest{
			ApprovalId: approvalId.Bytes(), CanonicalAction: action.Bytes, RequesterSidecarId: NewId().Bytes(),
		}},
		decision: &StoredApprovalDecision{Decision: &protocol.ApprovalDecision{
			ApprovalId: approvalId.Bytes(), Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), ApproverMemberId: approverId.Bytes(),
			Uses: 2, NotAfterMillis: aclTestNow.UnixMilli() + 60*1000,
		}},
	}
	cancelled := []Id{}
	memberId := otherId
	approvals := &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(), clock: &recordTestClock{at: aclTestNow},
		facts:    func(ctx context.Context) ([]*standingApprovalFact, error) { return []*standingApprovalFact{fact}, nil },
		standing: func() (Id, error) { return memberId, nil },
		names:    func() map[Id]string { return nil },
		cancel: func(ctx context.Context, approvalId Id) error {
			cancelled = append(cancelled, approvalId)
			return nil
		},
	}
	approvals.sources = []*standingApprovalSource{{kinds: []StandingApprovalKind{StandingApprovalTemplate}, read: approvals.templates}}
	row := func() *StandingApproval {
		t.Helper()
		reading, err := approvals.Read(t.Context())
		if err != nil || len(reading.Unread) != 0 || len(reading.Approvals) != 1 || !reading.CanTakeBack {
			t.Fatalf("the list: %+v, %v", reading, err)
		}
		return reading.Approvals[0]
	}

	listed := row()
	if !listed.ApproverEnds || listed.UsesLeft != 2 {
		t.Fatalf("another admin's row: %+v", listed)
	}
	if _, err := approvals.TakeBack(t.Context(), listed.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalElsewhere) || len(cancelled) != 0 {
		t.Fatalf("another admin took it back: %v, cancelled %v", err, cancelled)
	}

	// while the network's policy can't be read, nobody knows whether a cancel ended it
	fact.unjudged = true
	if reading, err := approvals.Read(t.Context()); err != nil || !slices.Equal(reading.Unread, []StandingApprovalKind{StandingApprovalTemplate}) || len(reading.Ended) != 0 {
		t.Fatalf("the list with a cancel that can't be judged: %+v, %v", reading, err)
	}
	if _, err := approvals.TakeBack(t.Context(), listed.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalUnread) {
		t.Fatalf("taken back unread: %v", err)
	}
	fact.unjudged = false

	memberId = approverId
	if listed := row(); listed.ApproverEnds {
		t.Fatalf("the approver's own row: %+v", listed)
	}
	if _, err := approvals.TakeBack(t.Context(), listed.Id, SidecarActConfirmed, nil); err != nil || !slices.Equal(cancelled, []Id{approvalId}) {
		t.Fatalf("the approver takes it back: %v, cancelled %v", err, cancelled)
	}
}
