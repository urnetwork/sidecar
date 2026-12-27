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
	if item.Id != request.ApprovalId().String() || item.Channel != "device" || !strings.Contains(item.Text, "198.51.100.7") || item.Page == nil {
		t.Fatalf("wrong approval card: %+v", item)
	}
	// the page's own request takes presence, which this page has none of: shown, and only the person's no is taken
	if ownItem := view.Items[1]; ownItem.Id != own.ApprovalId().String() || ownItem.Channel != "presence" ||
		ownItem.Presence != PagePresenceUnavailable || !slices.Equal(ownItem.Decisions, []string{SidecarDecisionDeny}) {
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
	wrong := &SidecarRequestDecision{Decision: decision.Decision, RequestSha256: item.entry.RequestSha256, pageEntry: item.entry}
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

// The page's own request to receive the network's mail is a card there, with the one sentence that says what a yes
// allows and for how long; without a presence key it is shown and takes the person's no alone.
func TestPageApprovalShowsItsOwnRequestToReceiveMail(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	own := world.sidecar.currentIdentity().SidecarId
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionListen), RuleId: bytes.Repeat([]byte{1}, aclAtomByteCount), Subject: own.Bytes(), GrantDst: []string{approvalRenderMailSocket},
		GrantAllow: []string{"listen"}, ExpiresMillis: AclGrantNoEnd(world.sidecar.clock.Now()).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := world.putDetail(own, action, &SidecarActionDetail{SocketName: aclMailReceiverName})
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
	want := fmt.Sprintf("Let device %x receive the network's mail until mail is turned off there, the device is removed or an admin takes this back", own.Bytes())
	if item.Id != request.ApprovalId().String() || item.SidecarId != own.String() || item.Meaning != want || !strings.Contains(item.Text, want) {
		t.Errorf("the card %+v", item)
	}
	if item.Channel != "presence" || item.Presence != PagePresenceUnavailable || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) {
		t.Errorf("without a presence key: %+v", item)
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

// Deny on ur.io takes the waiting device off the network's list, signs nothing, and leaves no answer behind that would hide
// the same device when it asks again. Where the server says that it is another admin's to refuse, the card stays.
func TestDenyOnThePageRefusesAWaitingDevice(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	t.Cleanup(world.sidecar.InstallApproverLog(&testApproverLog{}))
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	request := &SidecarAdmissionRequest{SidecarId: NewId(), MemberId: world.device.memberId, IdentityPublicKey: bytes.Repeat([]byte{7}, bridge.SigningPublicKeySize)}
	served := world.sidecar.sidecarApi.Transport()
	deny := func(answer string) (*scriptedApiTransport, error) {
		t.Helper()
		if _, err := world.sidecar.OpenAdmission(request); err != nil {
			t.Fatal(err)
		}
		view, err := channel.Pending(t.Context(), "")
		if err != nil || len(view.Items) != 1 || view.Items[0].Kind != SidecarApprovalAdmission {
			t.Fatalf("pending: %+v %v", view, err)
		}
		item := view.Items[0]
		approvalId, err := ParseId(item.Id)
		if err != nil {
			t.Fatal(err)
		}
		transport := answerWith(http.StatusOK, answer)
		world.sidecar.sidecarApi.setTransport(transport)
		defer world.sidecar.sidecarApi.setTransport(served)
		return transport, channel.Decide(t.Context(), PageApprovalDecision{ApprovalId: approvalId, Decision: SidecarDecisionDeny, Confirmation: item.Confirmation})
	}
	before := world.api.postCount()
	if _, err := deny(`{"error":{"message":"No.","code":"forbidden"}}`); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Fatalf("another admin's to refuse: %v", err)
	}
	// it still waits, and the same device asks again after it was refused
	for range 2 {
		transport, err := deny(`{}`)
		if err != nil {
			t.Fatal(err)
		}
		if asked, body := transport.onlyRequest(t); asked.URL.Path != "/sidecar/waiting-refuse" || !strings.Contains(string(body), request.SidecarId.String()) {
			t.Fatalf("asked %s: %s", asked.URL, body)
		}
		if view, err := channel.Pending(t.Context(), ""); err != nil || len(view.Items) != 0 {
			t.Fatalf("after it: %+v %v", view, err)
		}
	}
	if world.api.postCount() != before {
		t.Error("refusing signed something")
	}
}

// A page's card says which browsers letting one in signs out, and its confirmation is for these: once they are others, the
// yes signs nothing, and the card is another. The same on the way that starts at the browser's id.
func TestACardSaysWhichBrowsersItSignsOut(t *testing.T) {
	closed := []testConfigDevice{}
	world := newTestCleanupWorld(t, 100, func(world *testCleanupWorld) {
		for _, name := range []string{"first closed browser", "second closed browser"} {
			worker, _ := world.net.admitWorker(world.net.owner, name, world.device.memberId)
			closed = append(closed, worker)
		}
	})
	view := newTestWorkerUseView()
	t.Cleanup(world.sidecar.InstallWorkerUseView(view))
	t.Cleanup(world.sidecar.InstallApproverLog(&testApproverLog{}))
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	identity := pageMemberTestBinding(t, world)
	view.set(closed[0].sidecarId, true)
	view.set(closed[1].sidecarId, false)

	admission, err := channel.PreviewBrowserAdmission(t.Context(), identity.SidecarId, true)
	if err != nil || !slices.Equal(admission.SignsOut.ids(), []Id{closed[0].sidecarId}) || admission.SignsOut.Note.Id != ApprovalNoteSignsOutBrowser {
		t.Fatalf("preview: %+v %v", admission, err)
	}
	view.set(closed[1].sidecarId, true)
	before := world.api.postCount()
	if err := channel.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, true, admission.SafetyNumber, admission.Confirmation); !errors.Is(err, ErrSidecarSignsOutChanged) {
		t.Fatalf("others than were shown: %v", err)
	}

	// the first yes opened its item, whose card says those of now
	card := func() PageApprovalItem {
		t.Helper()
		pending, err := channel.Pending(t.Context(), "")
		if err != nil || len(pending.Items) != 1 || pending.Items[0].Kind != SidecarApprovalAdmission {
			t.Fatalf("pending: %+v %v", pending, err)
		}
		return pending.Items[0]
	}
	two := card()
	if len(two.SignsOut.ids()) != 2 || two.SignsOut.Note.Id != ApprovalNoteSignsOutBrowsers {
		t.Fatalf("the card: %+v", two.SignsOut)
	}
	view.set(closed[0].sidecarId, false)
	again, err := channel.PreviewBrowserAdmission(t.Context(), identity.SidecarId, true)
	if err != nil || len(again.SignsOut.ids()) != 2 || again.Confirmation == admission.Confirmation {
		t.Fatalf("shown again: %+v %v", again, err)
	}
	if err := channel.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, true, again.SafetyNumber, again.Confirmation); !errors.Is(err, ErrSidecarSignsOutChanged) {
		t.Fatalf("one ran again: %v", err)
	}
	if one := card(); !slices.Equal(one.SignsOut.ids(), []Id{closed[1].sidecarId}) || one.Confirmation == two.Confirmation {
		t.Fatalf("the card after it: %+v", one.SignsOut)
	}
	if world.api.postCount() != before {
		t.Fatal("something was signed")
	}
	last, err := channel.PreviewBrowserAdmission(t.Context(), identity.SidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.ConfirmBrowserAdmission(t.Context(), identity.SidecarId, true, last.SafetyNumber, last.Confirmation); err != nil {
		t.Fatal(err)
	}
	world.catchUp()
	if !world.admitted(closed[0]) || world.admitted(closed[1]) {
		t.Errorf("still in: %v and %v", world.admitted(closed[0]), world.admitted(closed[1]))
	}
}

// The key origin's sheet names the device that is refused by the Worker's own card (decision 1476). A name that came after the
// person read the card changes nothing of what they decide.
func TestACardNamesTheDeviceThatWaits(t *testing.T) {
	world := newTestCleanupWorld(t, 100, nil)
	t.Cleanup(world.sidecar.InstallApproverLog(&testApproverLog{}))
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	request := &SidecarAdmissionRequest{SidecarId: NewId(), MemberId: world.device.memberId, IdentityPublicKey: bytes.Repeat([]byte{7}, bridge.SigningPublicKeySize)}
	if _, err := world.sidecar.OpenAdmission(request); err != nil {
		t.Fatal(err)
	}
	card := func() PageApprovalItem {
		t.Helper()
		view, err := channel.Pending(t.Context(), "")
		if err != nil || len(view.Items) != 1 {
			t.Fatalf("pending: %+v %v", view, err)
		}
		return view.Items[0]
	}
	unnamed := card()
	world.sidecar.admissionNames.Store(request.SidecarId, &sidecarAdmissionName{name: "Studio Mac", askedAt: world.sidecar.clock.Now()})
	named := card()
	if unnamed.Claims != nil && unnamed.Claims.DeviceName != "" || named.Claims == nil || named.Claims.DeviceName != "Studio Mac" {
		t.Fatalf("named %+v, then %+v", unnamed.Claims, named.Claims)
	}
	if named.Confirmation != unnamed.Confirmation {
		t.Error("the name is a part of what is confirmed")
	}
	if named.Recovery != nil || named.SidecarId != request.SidecarId.String() {
		t.Errorf("the card is %+v", named)
	}
}

// Approving an invited person's first device lets the person in too, so whom and as what is part of what the page confirms:
// a yes to a card that said something else is of another card.
func TestACardIsConfirmedWithWhomItLetsIn(t *testing.T) {
	channel := &PageApprovalChannel{sessionId: NewId()}
	item := func(email string, role bridge.MemberRole, stands bool) *SidecarApprovalItem {
		return &SidecarApprovalItem{Kind: SidecarApprovalAdmission, Invite: &SidecarApprovalInvite{MemberStands: stands,
			SidecarMemberInvite: SidecarMemberInvite{Email: email, Role: bridge.MemberRole_MEMBER_ROLE_ADMIN, AdmitRole: role}}}
	}
	confirmation := func(item *SidecarApprovalItem) string {
		return channel.confirmation(PageApprovalItem{Kind: item.Kind, Invited: pageApprovalInvitedOf(item)})
	}
	member := bridge.MemberRole_MEMBER_ROLE_MEMBER
	if invited := pageApprovalInvitedOf(item("priya@team-test.example", member, false)); invited == nil || *invited != (PageApprovalInvited{Email: "priya@team-test.example", Role: "member"}) {
		t.Fatalf("the invited person is %+v", invited)
	}
	if invited := pageApprovalInvitedOf(&SidecarApprovalItem{Kind: SidecarApprovalAdmission}); invited != nil {
		t.Fatalf("a device that nobody here invited lets in %+v", invited)
	}
	read := confirmation(item("priya@team-test.example", member, false))
	for name, changed := range map[string]*SidecarApprovalItem{
		"another person":  item("other@team-test.example", member, false),
		"another role":    item("priya@team-test.example", bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, false),
		"in the Team now": item("priya@team-test.example", member, true),
		"no invite":       {Kind: SidecarApprovalAdmission},
	} {
		if confirmation(changed) == read {
			t.Errorf("%s: the yes to the first card counts", name)
		}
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
