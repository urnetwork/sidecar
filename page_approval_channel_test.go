//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func init() {
	registerSupportLogCanaryDriver("app", drivePageApprovalSupportLog)
}

func TestPageApprovalDecisionSupportLog(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	drivePageApprovalSupportLog(t, log)
	checkPageSupportEvents(t, log, "app", []string{
		"page_approval_refused degraded",
		"page_approval_refused degraded",
		"page_approval_failed failed",
		"page_approval_decided info",
		"page_approval_refused degraded",
		"page_approval_post_pending degraded",
	})
}

func drivePageApprovalSupportLog(t *testing.T, log *SupportLog) {
	t.Helper()
	world := newTestApproverWorld(t)
	running := world.sidecar
	running.settings.SupportLog = log
	approvalLog := &pageSupportApprovalLog{testApproverLog: world.log}
	t.Cleanup(running.InstallApproverLog(approvalLog))
	request := world.put(Id(testSupportLogCanaryIds[0]), testApproverDnsSet(t, "198.51.100.7"), testSupportLogCanaryStrings[0])
	channel, err := newPageApprovalChannel(t.Context(), running, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 {
		t.Fatalf("pending request: %+v %v", view, err)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: testSupportLogCanaryStrings[2]}
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Fatalf("changed confirmation: %v", err)
	}
	decision.Confirmation = view.Items[0].Confirmation
	approvalLog.err = fmt.Errorf("%w: %s", ErrRecordApprovalUnknown, testSupportLogCanaryStrings[7])
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrRecordApprovalUnknown) {
		t.Fatalf("missing request at file time: %v", err)
	}
	failure := fmt.Errorf("%w: %s", context.DeadlineExceeded, testSupportLogCanaryStrings[8])
	approvalLog.err = failure
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, failure) || world.decisionCount() != 0 {
		t.Fatalf("file failure: %v, filed %d", err, world.decisionCount())
	}
	approvalLog.err = nil
	if err := channel.Decide(t.Context(), decision); err != nil {
		t.Fatalf("decision after the file failures: %v", err)
	}
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalUnknown) || world.decisionCount() != 1 {
		t.Fatalf("repeated decision: %v, filed %d", err, world.decisionCount())
	}

	if err := running.TrustFirstUse(bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	// a double identity key's length, of canary bytes, so the ring and bundle scans would find it
	targetKey := bytes.Repeat(testSupportLogCanaryIds[1], bridge.SigningPublicKeySize/len(testSupportLogCanaryIds[1]))
	admission, err := running.OpenAdmission(&SidecarAdmissionRequest{SidecarId: Id(testSupportLogCanaryIds[2]), MemberId: world.memberId, IdentityPublicKey: targetKey})
	if err != nil {
		t.Fatalf("open the admission: %v", err)
	}
	view, err = channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || view.Items[0].Id != admission.String() {
		t.Fatalf("pending admission: %+v %v", view, err)
	}
	item := view.Items[0]
	running.sidecarApi.setTransport(pageSupportFailureTransport{fallback: running.sidecarApi.Transport(), method: http.MethodPost, err: failure})
	decision = PageApprovalDecision{ApprovalId: admission, Decision: SidecarDecisionApprove, Confirmation: item.Confirmation, SafetyNumber: item.SafetyNumber}
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("lost admission decision post: %v", err)
	}
	channel.Close()
	if err := channel.Decide(t.Context(), decision); !errors.Is(err, context.Canceled) {
		t.Fatalf("decision on closed channel: %v", err)
	}
}

type pageSupportApprovalLog struct {
	*testApproverLog
	err error
}

func (self *pageSupportApprovalLog) FileDecision(ctx context.Context, logId Id, storedSigned []byte, runId *Id) (*RecordEntryRef, error) {
	if self.err != nil {
		return nil, self.err
	}
	return self.testApproverLog.FileDecision(ctx, logId, storedSigned, runId)
}

func TestPageWorkerSignsAnApprovalOnThePage(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "check the fixture address")
	own := world.put(world.sidecar.currentIdentity().SidecarId, testApproverDnsSet(t, "198.51.100.9"), "this would need presence")
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 2 {
		t.Fatalf("pending: %+v %v", view, err)
	}
	item := view.Items[0]
	if item.Id != request.ApprovalId().String() || item.Channel != "device" || !strings.Contains(item.Text, "198.51.100.7") {
		t.Fatalf("wrong approval card: %+v", item)
	}
	// the page's own request takes presence, which this page has none of: shown, decided by nothing
	if ownItem := view.Items[1]; ownItem.Id != own.ApprovalId().String() || ownItem.Channel != "presence" ||
		ownItem.Presence != PagePresenceUnavailable || len(ownItem.Decisions) != 0 {
		t.Fatalf("own approval card: %+v", ownItem)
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
	if err != nil || len(view.Items) != 2 {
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
	if err := signed.Verify(bridge.SignedKeyAlgSigning, world.sidecar.currentIdentity().IdentityPublicKey); err != nil ||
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

// An answer signed on the page and not sent yet keeps its card, which says so and takes no second answer, until the
// record holds it: a page that dropped the card would tell its person that the answer had gone.
func TestPageApprovalSaysThatAnAnswerIsUnsent(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || view.Items[0].AnswerUnsent {
		t.Fatalf("pending: %+v %v", view, err)
	}
	decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: view.Items[0].Confirmation}
	if err := channel.Decide(t.Context(), decision); err != nil {
		t.Fatal(err)
	}
	unsent := func(is bool) {
		world.log.stateLock.Lock()
		defer world.log.stateLock.Unlock()
		world.log.pending[0].AnswerUnsent = is
	}
	unsent(true)
	view, err = channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || !view.Items[0].AnswerUnsent || view.Items[0].Decisions == nil || len(view.Items[0].Decisions) != 0 ||
		!strings.Contains(view.Items[0].Text, "not sent yet") {
		t.Fatalf("a signed answer that has not gone out: %+v %v", view, err)
	}
	decision.Confirmation = view.Items[0].Confirmation
	if err := channel.Decide(t.Context(), decision); err == nil || world.decisionCount() != 1 {
		t.Fatalf("a second answer: %v, filed %d", err, world.decisionCount())
	}
	unsent(false)
	if view, err = channel.Pending(t.Context(), ""); err != nil || len(view.Items) != 0 {
		t.Fatalf("an answer that went out: %+v %v", view, err)
	}
}

// The page shows an act the person signed that waits for others as a card that says so and takes no decision, and once it
// ended the card says how, until the person takes it away.
func TestPageShowsAnActThatWaitsForOthers(t *testing.T) {
	world, proposal, carried := newOwnProposalWorld(t)
	world.apply(carried)
	t.Cleanup(world.sidecar.InstallApproverLog(&testApproverLog{logIds: []Id{NewId()}}))
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || view.Items[0].Kind != SidecarApprovalProposal || view.Items[0].Decisions == nil ||
		len(view.Items[0].Decisions) != 0 || !strings.Contains(view.Items[0].Text, "has not taken effect") {
		t.Fatalf("while it waits: %+v %v", view, err)
	}
	world.apply(func(entry *SidecarAuthorityEntry) {
		entry.Effects = []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: proposal.GetStatement()}}
	})
	view, err = channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || !strings.Contains(view.Items[0].Text, "took effect") {
		t.Fatalf("once it took effect: %+v %v", view, err)
	}
	approvalId, err := ParseId(view.Items[0].Id)
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.Decide(t.Context(), PageApprovalDecision{ApprovalId: approvalId, Decision: SidecarDecisionDeny, Confirmation: view.Items[0].Confirmation}); err != nil {
		t.Fatal(err)
	}
	if view, err = channel.Pending(t.Context(), ""); err != nil || len(view.Items) != 0 {
		t.Fatalf("taken away: %+v %v", view, err)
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
		finished <- answer{view: value, err: err}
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
	decision.Selected = []uint32{view.Items[0].Calendar.Events[0].Index}
	if err := channel.Decide(t.Context(), decision); err != nil {
		t.Fatal(err)
	}
	if got := world.lastDecision().Decision.GetSelected(); !slices.Equal(got, []uint32{0}) {
		t.Fatalf("signed events %v", got)
	}
}
