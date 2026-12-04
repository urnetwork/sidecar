//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestPageWorkerSignsAnApprovalOnThePage(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "check the fixture address")
	world.put(world.sidecar.currentIdentity().SidecarId, testApproverDnsSet(t, "198.51.100.9"), "this would need presence")
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 {
		t.Fatalf("pending: %+v %v", view, err)
	}
	item := view.Items[0]
	if item.Id != request.ApprovalId().String() || item.Channel != "device" || !strings.Contains(item.Text, "198.51.100.7") {
		t.Fatalf("wrong approval card: %+v", item)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove}
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) || world.decisionCount() != 0 {
		t.Fatalf("signed without a presented card: %v", err)
	}
	decision.Confirmation = item.Confirmation
	world.log.stateLock.Lock()
	world.log.pending[0].EntryId = NewId()
	world.log.stateLock.Unlock()
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) || world.decisionCount() != 0 {
		t.Fatalf("signed after the shown entry changed: %v", err)
	}
	wrong := &SidecarRequestDecision{Decision: decision.Decision, pageEntry: item.entry}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), wrong, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Fatalf("the final lookup accepted a different entry: %v", err)
	}
	view, err = channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 {
		t.Fatalf("refreshed approval: %+v %v", view, err)
	}
	decision.Confirmation = view.Items[0].Confirmation
	if err := channel.Decide(t.Context(), decision); err != nil {
		t.Fatal(err)
	}
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalUnknown) || world.decisionCount() != 1 {
		t.Fatalf("repeat decision: %v, filed %d", err, world.decisionCount())
	}
	signed := world.lastDecision()
	if err := signed.Verify(bridge.SignedKeyAlgEd25519, world.sidecar.currentIdentity().IdentityPublicKey); err != nil ||
		!signed.Binds(request) || signed.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE) {
		t.Fatalf("decision did not verify at the approver: %v", err)
	}
	_, _, ledger, _ := newTestLedger(t)
	uses := signed.Decision.GetUses()
	if _, reserved, err := reserveTestUse(t, ledger, request.ApprovalId(), "first use", uses); err != nil || !reserved {
		t.Fatalf("first spend: %t %v", reserved, err)
	}
	if _, _, err := reserveTestUse(t, ledger, request.ApprovalId(), "another use", uses); !errors.Is(err, ErrApprovalSpent) {
		t.Fatalf("a second spend: %v", err)
	}
}

func TestPageApprovalReachesAnOpenPageOnly(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	reading := make(chan struct{})
	var readOnce sync.Once
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error {
		readOnce.Do(func() { close(reading) })
		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	empty := pageApprovalDigest([]PageApprovalItem{})
	type answer struct {
		view *PageApprovalView
		err  error
	}
	finished := make(chan answer, 1)
	go func() {
		value, err := channel.Pending(t.Context(), empty)
		finished <- answer{value, err}
	}()
	<-reading
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	approvalId := request.ApprovalId()
	world.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &approvalId})
	select {
	case result := <-finished:
		if result.err != nil || len(result.view.Items) != 1 || result.view.Items[0].Id != approvalId.String() {
			t.Fatalf("pending approval: %+v", result)
		}
	case <-t.Context().Done():
		t.Fatal("the approval did not reach the open page")
	}
	channel.Close()
	if result, err := channel.Pending(t.Context(), ""); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("closed page received a view: %+v %v", result, err)
	}
	if err := channel.Decide(t.Context(), PageApprovalDecision{ApprovalId: approvalId}); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed page accepted a decision: %v", err)
	}
}

func TestPageWorkerConfirmsAnAdmissionOnThePage(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	identity := pageMemberTestBinding(t, world)
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	view, err := channel.PreviewBrowserAdmission(t.Context(), identity.SidecarId, true)
	if err != nil || view.Mode != BrowserAdmissionMemberPage {
		t.Fatalf("preview: %+v %v", view, err)
	}
	if err := channel.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, false, view.SafetyNumber, view.Confirmation); !errors.Is(err, ErrBrowserAdmissionConfirmation) {
		t.Fatalf("a changed mode kept confirmation: %v", err)
	}
	if err := channel.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, true, "", view.Confirmation); !errors.Is(err, ErrBrowserAdmissionConfirmation) {
		t.Fatalf("an unchecked safety number took confirmation: %v", err)
	}
	if world.api.postCount() != 0 {
		t.Fatal("an unconfirmed action signed")
	}
	if err := channel.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, true, view.SafetyNumber, view.Confirmation); err != nil {
		t.Fatal(err)
	}
	state := world.catchUp()
	own := PageDeviceAdmission(state, identity, false)
	if own == nil || own.Row.GetOwnerConfirmedAt() == 0 {
		t.Fatalf("missing confirmed page admission: %+v", own)
	}
}

func TestPageWorkerApprovesOnlyTheSelectedCalendarEvents(t *testing.T) {
	world := newTestCalendarApproveWorld(t)
	entry := world.save("fixture", "calendar")
	request := world.put(world.requesterId, testCalendarApproveAction(t, entry,
		testCalendarApproveAddition("First", 10, ""), testCalendarApproveAddition("Second", 11, "")), "")
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	channel.approver = func() (*ApprovalApprover, error) { return world.approver, nil }
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || view.Items[0].Calendar == nil || len(view.Items[0].Calendar.Events) != 2 {
		t.Fatalf("calendar cards: %+v %v", view, err)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: view.Items[0].Confirmation}
	for _, selection := range [][]uint32{nil, {}, {2}, {^uint32(0)}} {
		decision.Selected = selection
		if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrApprovalSelected) || world.decisionCount() != 0 {
			t.Fatalf("accepted an out-of-range or missing selection %v: %v", selection, err)
		}
	}
	decision.Selected = []uint32{view.Items[0].Calendar.Events[1].Index}
	if err := channel.Decide(t.Context(), decision); err != nil {
		t.Fatal(err)
	}
	if got := world.lastDecision().Decision.GetSelected(); !slices.Equal(got, []uint32{1}) {
		t.Fatalf("signed events %v", got)
	}
}
