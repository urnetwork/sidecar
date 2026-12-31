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
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	plain := standingApprovalId(StandingApprovalTemplate, ToolIdDigits(approvalId.String()))
	for _, id := range []string{listed.Id, plain} {
		if _, err := approvals.TakeBack(t.Context(), id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalElsewhere) || len(cancelled) != 0 {
			t.Fatalf("another admin took %s back: %v, cancelled %v", id, err, cancelled)
		}
	}
	// the start of an id and another kind name none
	for _, id := range []string{plain[:len(plain)-24], standingApprovalId(StandingApprovalExpose, approvalId.String())} {
		if _, err := approvals.TakeBack(t.Context(), id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalGone) {
			t.Errorf("%s: %v", id, err)
		}
	}

	// while the network's policy can't be read, nobody knows whether its yes counts
	fact.unjudged = true
	if reading, err := approvals.Read(t.Context()); err != nil || !slices.Equal(reading.Unread, []StandingApprovalKind{StandingApprovalTemplate}) || len(reading.Ended) != 0 {
		t.Fatalf("the list with a yes that can't be judged: %+v, %v", reading, err)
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

// Another member's device files a yes of its own for a template, for one use. It passes the computer's check, but that
// member wasn't asked: the yes that counts is the one of the person who was, in whichever order a device reads the two.
func TestStandingApprovalsTemplateKeepsTheYesOfWhoWasAsked(t *testing.T) {
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionMail), Scope: true, Alias: "me", Recipients: []string{"a@example.com", "b@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId, askedId, otherId, requesterId := NewId(), NewId(), NewId(), NewId()
	stored := &protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), CanonicalAction: action.Bytes, RequesterSidecarId: requesterId.Bytes(), Approvers: [][]byte{askedId.Bytes()},
	}
	request := &StoredApprovalRequest{Bytes: testConfigMarshal(t, stored), Request: stored, Action: action}
	requestSha256 := request.Sha256()
	states := &testMailApprovedState{signer: newTestMailOutboxSigner(NewId())}
	yes := func(memberId Id, uses uint32) *RecordReadEntry {
		t.Helper()
		body := testSpendDecisionBody(action, approvalId, memberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, requesterId, states.Pin(), 1)
		body.RequestSha256, body.Uses = requestSha256[:], uses
		signed, err := states.signer.sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, testConfigMarshal(t, body))
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: states.signer.sidecarId.Bytes(), TimeMillis: aclTestNow.UnixMilli()}},
			Body:   testConfigMarshal(t, signed),
		}
	}
	asked, other := yes(askedId, 2), yes(otherId, 1)
	for _, read := range []struct {
		name     string
		entries  []*RecordReadEntry
		memberId Id
		uses     uint32
	}{
		{name: "the other's first", entries: []*RecordReadEntry{other, asked}, memberId: askedId, uses: 2},
		{name: "the asked person's first", entries: []*RecordReadEntry{asked, other}, memberId: askedId, uses: 2},
		{name: "the other's alone", entries: []*RecordReadEntry{other}, memberId: otherId, uses: 1},
	} {
		t.Log(read.name)
		fact := &standingApprovalFact{kind: StandingApprovalTemplate, request: request, usedIndexes: map[uint32]bool{}}
		fact.readDecisions(read.entries, states)
		if !fact.stands() || recordIdOf(fact.decision.Decision.GetApproverMemberId()) != read.memberId || fact.usesLeft() != read.uses {
			t.Fatalf("the yes that counts: %+v", fact.decision)
		}
	}
}
