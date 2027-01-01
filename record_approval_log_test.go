//go:build !sidecar_http

// record_approval_log.go on sidecartest's streams: a personal network's request, a decision by the member's other
// device, and the requester reading it back; a stored action tampered after its payload_sha256 and an action version
// this build does not know, each refused by the approver's device; §22.7's dns_set whose agent text claims other rdata
// shown by its daemon-built dns_value; a request that asks another than the author refused where no team record stands; and a tagged
// requester's non-grant action staying pending, since it reads no vault. External, as record_writer_test.go.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A dns_set action as the daemon builds it.
func testRecordDnsSet(t *testing.T, value string) *sidecar.StoredCanonicalAction {
	t.Helper()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind:     uint32(sidecar.SidecarActionDnsSet),
		DnsName:  "app.example",
		DnsType:  "A",
		DnsValue: value,
	})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

// requester's ApprovalRequest for an action's stored bytes, approvers the world's member, its summary the agent's text,
// as stored.
func (self *testRecordWorld) approvalRequest(requester *testRecordDevice, actionBytes []byte, summary string, approvers [][]byte) []byte {
	self.t.Helper()
	approvalId := sidecar.NewId()
	actionId := sidecar.ApprovalActionId(approvalId, actionBytes)
	payload := sidecar.ApprovalPayloadSha256(actionBytes)
	if approvers == nil {
		approvers = [][]byte{self.memberId.Bytes()}
	}
	request := &protocol.ApprovalRequest{
		ApprovalId:         approvalId.Bytes(),
		ActionId:           actionId[:],
		CanonicalAction:    actionBytes,
		PayloadSha256:      payload[:],
		Summary:            summary,
		Risk:               uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
		RequesterSidecarId: requester.sidecarId.Bytes(),
		Approvers:          approvers,
		NotAfterMillis:     self.clock.Now().Add(time.Hour).UnixMilli(),
		Version:            1,
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// approver's device decision on request, channel device, as stored.
func (self *testRecordDevice) decide(request *sidecar.StoredApprovalRequest) []byte {
	self.t.Helper()
	return self.decideOn(request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, nil)
}

// Signs a decision on the given channel and optionally countersigns the act with a presence key.
func (self *testRecordDevice) decideOn(request *sidecar.StoredApprovalRequest, channel protocol.ApprovalChannel, presenceKey *sidecartest.FixturePresenceKey) []byte {
	self.t.Helper()
	approverId, ok := self.world.fixture.Members[self.sidecarId]
	if !ok {
		approverId = self.world.memberId
	}
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	decision := &protocol.ApprovalDecision{
		ApprovalId:         request.Request.GetApprovalId(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE),
		Uses:               1,
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   approverId.Bytes(),
		Channel:            uint32(channel),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin:            self.world.auth.Tip().Pin(),
		Version:            1,
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(decision)
	if err != nil {
		self.t.Fatal(err)
	}
	signed := &bridge.Signed{
		Body:      body,
		SignerId:  self.sidecarId.Bytes(),
		Signature: sidecartest.SigningKeyOf(self.key).Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	}
	if presenceKey != nil {
		act := []*sidecartest.FixturePresenceStatement{{Purpose: sidecar.ApprovalPurpose, Signed: signed}}
		if err := presenceKey.Countersign(self.sidecarId.Bytes(), act); err != nil {
			self.t.Fatal(err)
		}
	}
	stored, err := proto.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// Parses a stored request, which must parse.
func testRecordParsedRequest(t *testing.T, stored []byte) *sidecar.StoredApprovalRequest {
	t.Helper()
	request, err := sidecar.ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// A personal network: a request in the member's vault, the member's other device shown it by its daemon-built fields
// and deciding it, and the requester reading the decision back, bound to its request's stored bytes; once decided,
// the request is no longer pending.
func TestRecordApprovalsRoundTripInAPersonalNetwork(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	action := testRecordDnsSet(t, "198.51.100.7")
	// §22.7: the agent's text claims other rdata than the action carries
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "set app.example A 192.0.2.10", nil))
	ref, err := requesterRecord.Approvals().FileRequest(request)
	if err != nil || ref.LogId != world.vaultId {
		t.Fatalf("filing: %+v, %v", ref, err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Refused != nil || pending[0].Request == nil {
		t.Fatalf("pending: %d", len(pending))
	}
	if !pending[0].RaisedAt.Equal(time.UnixMilli(world.clock.Now().UnixMilli())) {
		t.Errorf("filed at %s, not %s", pending[0].RaisedAt, world.clock.Now())
	}
	shown := pending[0].Request
	if shown.Action.Action.GetDnsValue() != "198.51.100.7" || shown.Request.GetSummary() != "set app.example A 192.0.2.10" {
		t.Errorf("the approver is shown %q, with summary %q", shown.Action.Action.GetDnsValue(), shown.Request.GetSummary())
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(shown), nil); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	decision, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId())
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Binds(request) || decision.Verify(bridge.SignedKeyAlgSigning, sidecartest.IdentityPublicKeyOf(approver.key)) != nil {
		t.Error("the decision does not bind or verify")
	}
	if pending, err := approverRecord.Approvals().Pending(t.Context()); err != nil || len(pending) != 0 {
		t.Errorf("still pending after its decision: %d, %v", len(pending), err)
	}
}

// A person answers while evs takes no push of the vault but still serves its reads: the request stays listed and says that
// the answer has not gone out, also after a restart, while another request says nothing. Once the answer is in, the
// request is gone.
func TestRecordApprovalsSayAnAnswerHasNotGoneOut(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	answered := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set app.example", nil))
	open := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.8").Bytes, "set app.example", nil))
	for _, request := range []*sidecar.StoredApprovalRequest{answered, open} {
		if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the approvals listed, each with whether its answer waits
	listed := func(record *sidecar.SidecarRecord) map[sidecar.Id]bool {
		t.Helper()
		pending, err := record.Approvals().Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		unsent := map[sidecar.Id]bool{}
		for _, item := range pending {
			unsent[item.Request.ApprovalId()] = item.AnswerUnsent
		}
		return unsent
	}
	if got := listed(approverRecord); !maps.Equal(got, map[sidecar.Id]bool{answered.ApprovalId(): false, open.ApprovalId(): false}) {
		t.Fatalf("before any answer: %v", got)
	}
	approver.tap.setRepoRefused(world.vaultId, true)
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(answered), nil); err != nil {
		t.Fatal(err)
	}
	waits := map[sidecar.Id]bool{answered.ApprovalId(): true, open.ApprovalId(): false}
	if got := listed(approverRecord); !maps.Equal(got, waits) {
		t.Errorf("while the answer waits: %v", got)
	}
	approverRecord = approver.cold()
	if got := listed(approverRecord); !maps.Equal(got, waits) {
		t.Errorf("while the answer waits, after a restart: %v", got)
	}
	approver.tap.setRepoRefused(world.vaultId, false)
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := listed(approverRecord); !maps.Equal(got, map[sidecar.Id]bool{open.ApprovalId(): false}) {
		t.Errorf("once the answer is in: %v", got)
	}
}

// A requester reads every decision its log holds on a request, in order, Decision the first alone. An approver's list
// holds no request that anybody approved, and a second approver's decision still files.
func TestRecordApprovalsAnswerEveryDecision(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	record := requester.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set app.example", nil))
	if _, err := record.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Approvals().Decisions(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Fatalf("before any decision: %v", err)
	}
	stored := [][]byte{}
	for i := range 2 {
		approver := world.device(true)
		approverRecord := approver.open()
		decision := approver.decide(request)
		if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, decision, nil); err != nil {
			t.Fatalf("decision %d: %v", i, err)
		}
		if err := approverRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, decision)
		if pending, err := approverRecord.Approvals().Pending(t.Context()); err != nil || len(pending) != 0 {
			t.Errorf("decision %d: %d still pending: %v", i, len(pending), err)
		}
		decisions, err := record.Approvals().Decisions(t.Context(), request.ApprovalId())
		if err != nil || len(decisions) != i+1 {
			t.Fatalf("decision %d: %d read: %v", i, len(decisions), err)
		}
		for j, decided := range decisions {
			if parsed, err := sidecar.ParseStoredApprovalDecision(stored[j]); err != nil || !bytes.Equal(parsed.Bytes, decided.Bytes) {
				t.Errorf("decision %d of %d is another: %v", j, len(decisions), err)
			}
		}
		if first, err := record.Approvals().Decision(t.Context(), request.ApprovalId()); err != nil || !bytes.Equal(first.Bytes, decisions[0].Bytes) {
			t.Errorf("the first of %d: %v", len(decisions), err)
		}
	}
}

// A requester that lost the answer to its filing files the same request again (ApprovalRouter.fileToLog). The approver is
// shown one request and answers it; two rows of one id are none an app can answer.
func TestRecordApprovalsListARequestFiledTwiceOnce(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	file := func(request *sidecar.StoredApprovalRequest) {
		t.Helper()
		if ref, err := requesterRecord.Approvals().FileRequest(request); err != nil || ref.LogId != world.vaultId {
			t.Fatalf("filing: %+v, %v", ref, err)
		}
	}
	first := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set app.example", nil))
	second := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.8").Bytes, "set app.example", nil))
	for _, request := range []*sidecar.StoredApprovalRequest{first, first, second} {
		file(request)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil || len(pending) != 2 || pending[0].Request == nil || pending[1].Request == nil ||
		pending[0].Request.ApprovalId() != first.ApprovalId() || pending[1].Request.ApprovalId() != second.ApprovalId() {
		t.Fatalf("one request filed twice beside another: %d pending, %v", len(pending), err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(pending[0].Request), nil); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pending, err := approverRecord.Approvals().Pending(t.Context()); err != nil || len(pending) != 1 || pending[0].Request.ApprovalId() != second.ApprovalId() {
		t.Errorf("after its decision: %d pending, %v", len(pending), err)
	}
}

// A used approval asks nobody: an admin's, given in the team record or by the network's log, never reaches the member's
// vault, and the use that its requester files there takes the request off the member's list.
func TestRecordApprovalsUsedRequestAsksNobody(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	used := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set app.example", nil))
	waiting := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.8").Bytes, "set app.example", nil))
	expect := func(want ...*sidecar.StoredApprovalRequest) {
		t.Helper()
		if err := requesterRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		pending, err := approverRecord.Approvals().Pending(t.Context())
		if err != nil || len(pending) != len(want) {
			t.Fatalf("%d requests wait, want %d: %v", len(pending), len(want), err)
		}
		for i, request := range want {
			if pending[i].Request == nil || pending[i].Request.ApprovalId() != request.ApprovalId() {
				t.Fatalf("request %d of the list is not the one that waits", i)
			}
		}
	}
	for _, request := range []*sidecar.StoredApprovalRequest{used, waiting} {
		if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
	}
	expect(used, waiting)
	approvalId := used.ApprovalId()
	payloadSha256 := used.Action.PayloadSha256()
	if _, err := requesterRecord.Approvals().FileUse(&protocol.ApprovalUseBody{
		ApprovalId: approvalId.Bytes(), PayloadSha256: payloadSha256[:], EffectKey: make([]byte, sha256.Size), State: 1,
	}, nil, used.Request.GetActionId()); err != nil {
		t.Fatal(err)
	}
	expect(waiting)
}

// A member's first recorded session makes their vault, so their other devices read it while it runs and not only after
// some later act of theirs happens to need the vault.
func TestRecordWriterMakesTheVaultARunWaitsFor(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	delete(world.fixture.Vaults, world.memberId)
	world.publish()
	record := device.open()
	filings := make(chan struct{}, 8)
	record.SetVaultFiler(func(context.Context) error {
		filings <- struct{}{}
		world.fixture.Vaults[world.memberId] = world.vaultId
		world.publish()
		return nil
	})
	commits := make(chan struct{}, 8)
	defer world.streams.For(world.readerId).Subscribe(world.vaultId, func(sidecar.Id) { commits <- struct{}{} })()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	runId := sidecar.NewId()
	if ref := testRecordAppend(t, record, testRecordNote(&runId, "a run's first note")); !ref.Spooled {
		t.Fatalf("a run's entry with no vault: %+v", ref)
	}
	for range 2 {
		world.awaitLoop()
		world.clock.Advance(device.settings.PushCoalesce)
	}
	testRecordAwaitCommit(t, commits)
	if len(filings) != 1 {
		t.Fatalf("the run's entry made %d vaults", len(filings))
	}
	if entries := world.storedEntries(device.sidecarId); len(entries) != 1 {
		t.Fatalf("the vault holds %d entries, not the run's one", len(entries))
	}
}

// A request filed by `ur` on a computer waits for the member's vault, which its daemon does not make unasked, so the app
// that would show the request makes it with nothing of its own to write, once.
func TestRecordMakesTheVaultAnApproversAppAsksFor(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	delete(world.fixture.Vaults, world.memberId)
	world.publish()
	record := device.open()
	filings := make(chan struct{}, 8)
	record.SetVaultFiler(func(context.Context) error {
		world.fixture.Vaults[world.memberId] = world.vaultId
		world.publish()
		filings <- struct{}{}
		return nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	if !record.Approvals().AskVault() {
		t.Error("a member with no vault has none to make")
	}
	select {
	case <-filings:
	case <-time.After(testRecordWaitTimeout):
		t.Fatal("the vault the app asked for was never filed")
	}
	if record.Approvals().AskVault() {
		t.Error("a member with a vault has one to make")
	}
	cancel()
	<-done
	if len(filings) != 0 {
		t.Error("a member with a vault was made another")
	}
}

// The app's first filing may fail, its network having just come up. The app has nothing of its own to write that would
// wake its loop, which wakes by itself until the vault stands: at PushCoalesce, then twice that.
func TestRecordTriesTheVaultAnApproversAppAskedForAgain(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	delete(world.fixture.Vaults, world.memberId)
	world.publish()
	record := device.open()
	filings := make(chan int, 8)
	count := 0
	record.SetVaultFiler(func(context.Context) error {
		count += 1
		if 2 < count {
			world.fixture.Vaults[world.memberId] = world.vaultId
			world.publish()
		}
		filings <- count
		if 2 < count {
			return nil
		}
		return errors.New("the store did not answer")
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	filed := func(want int) {
		t.Helper()
		select {
		case got := <-filings:
			if got != want {
				t.Fatalf("filing %d, want %d", got, want)
			}
		case <-time.After(testRecordWaitTimeout):
			t.Fatalf("filing %d of the vault the app asked for never came", want)
		}
	}
	if !record.Approvals().AskVault() {
		t.Fatal("a member with no vault has none to make")
	}
	filed(1)
	for index, wait := range []time.Duration{device.settings.PushCoalesce, 2 * device.settings.PushCoalesce} {
		world.awaitLoop()
		world.clock.Advance(wait - time.Millisecond)
		if len(filings) != 0 {
			t.Fatalf("filing %d came before its wait of %s", index+2, wait)
		}
		world.clock.Advance(time.Millisecond)
		filed(index + 2)
	}
	if record.Approvals().AskVault() {
		t.Error("a member with a vault has one to make")
	}
}

// The first thing a member does on their only device may need their yes, before any device has made their vault, which
// is where their devices list requests from. The push loop makes the vault for the request, trying again after a filing
// that failed, and what waited lands. A note alone asks for no vault.
func TestRecordWriterMakesTheVaultAnApprovalRequestWaitsFor(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	delete(world.fixture.Vaults, world.memberId)
	world.publish()
	record := device.open()
	filings := make(chan int, 8)
	count := 0
	record.SetVaultFiler(func(context.Context) error {
		count += 1
		filings <- count
		if count == 1 {
			return errors.New("the store did not answer")
		}
		world.fixture.Vaults[world.memberId] = world.vaultId
		world.publish()
		return nil
	})
	commits := make(chan struct{}, 8)
	defer world.streams.For(world.readerId).Subscribe(world.vaultId, func(sidecar.Id) { commits <- struct{}{} })()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	// one pass of the loop: it waits on the clock again once it has done what it can
	pass := func() {
		t.Helper()
		world.awaitLoop()
		world.clock.Advance(device.settings.PushCoalesce)
	}

	if ref := testRecordAppend(t, record, testRecordNote(nil, "a note")); !ref.Spooled {
		t.Fatalf("a note with no vault: %+v", ref)
	}
	pass()
	world.awaitLoop()
	if len(filings) != 0 {
		t.Fatal("a note alone made a vault")
	}

	stored, err := sidecar.ParseStoredApprovalRequest(world.approvalRequest(device, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := record.Approvals().FileRequest(stored)
	if err != nil || !ref.Spooled {
		t.Fatalf("a request with no vault: %+v, %v", ref, err)
	}
	for want := 1; want <= 2; want++ {
		pass()
		select {
		case got := <-filings:
			if got != want {
				t.Fatalf("filing %d, not %d", got, want)
			}
		case <-time.After(testRecordWaitTimeout):
			t.Fatalf("the vault's filing %d never came", want)
		}
	}
	pass()
	testRecordAwaitCommit(t, commits)
	pending, err := record.Approvals().Pending(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Request == nil || pending[0].Request.ApprovalId() != stored.ApprovalId() {
		t.Fatalf("the device lists %d requests: %v", len(pending), err)
	}
	if entries := world.storedEntries(device.sidecarId); len(entries) != 2 {
		t.Fatalf("the vault holds %d entries, not the note and the request", len(entries))
	}
	if len(filings) != 0 {
		t.Fatal("a member with a vault was made another")
	}
}

// A request whose stored action changed after its payload_sha256 was taken, which only a writer outside the daemon's
// own path could file, is shown refused by the approver's device, never rendered.
func TestRecordApprovalsRefusesATamperedAction(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	honest := testRecordDnsSet(t, "198.51.100.7")
	stored := world.approvalRequest(requester, honest.Bytes, "set it", nil)
	request := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(stored, request); err != nil {
		t.Fatal(err)
	}
	request.CanonicalAction = testRecordDnsSet(t, "203.0.113.66").Bytes
	tampered, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindApproval, Source: sidecar.RecordSourceObserved, NoSession: true, ActionId: request.GetActionId(), StoredBody: tampered}
	testRecordAppend(t, requesterRecord, draft)
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approver.open().Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Request != nil || !errors.Is(pending[0].Refused, sidecar.ErrRecordStoredInvalid) {
		t.Fatalf("a tampered action: %d pending", len(pending))
	}
}

// An action of a version this build's approvers do not know is refused, never rendered (§22.5's §16 row).
func TestRecordApprovalsRefusesAnUnknownActionVersion(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 12, sidecar.ErrCanonicalActionVersionUnknown, sidecar.ErrCanonicalActionInvalid)
}

// Version 8 belongs to the requested Harness grant (QD-2084). The approver recognizes it and refuses a DNS action.
func TestRecordApprovalsRefusesDnsAtVersionEight(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 8, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

// Version 9 belongs to a mail category's address (§15.9). The approver recognizes it and refuses a DNS action.
func TestRecordApprovalsRefusesDnsAtVersionNine(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 9, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

// Version 10 is the same for one agent, and no DNS action's either.
func TestRecordApprovalsRefusesDnsAtVersionTen(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 10, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

// Version 11 is an agent's whole mail, and no DNS action's either.
func TestRecordApprovalsRefusesDnsAtVersionEleven(t *testing.T) {
	testRecordApprovalsRefusesDnsVersion(t, 11, sidecar.ErrCanonicalActionInvalid, sidecar.ErrCanonicalActionVersionUnknown)
}

func testRecordApprovalsRefusesDnsVersion(t *testing.T, version uint32, want, other error) {
	t.Helper()
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	later, err := proto.Marshal(&protocol.CanonicalAction{
		Kind:     uint32(sidecar.SidecarActionDnsSet),
		Version:  version,
		DnsName:  "app.example",
		DnsType:  "A",
		DnsValue: "198.51.100.7",
	})
	if err != nil {
		t.Fatal(err)
	}
	stored := world.approvalRequest(requester, later, "a later action", nil)
	request := &protocol.ApprovalRequest{}
	if err := proto.Unmarshal(stored, request); err != nil {
		t.Fatal(err)
	}
	draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindApproval, Source: sidecar.RecordSourceObserved, NoSession: true, ActionId: request.GetActionId(), StoredBody: stored}
	testRecordAppend(t, requesterRecord, draft)
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approver.open().Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("DNS action at version %d: %d pending, want one", version, len(pending))
	}
	item := pending[0]
	if item.Request != nil || !errors.Is(item.Refused, want) || errors.Is(item.Refused, other) {
		t.Fatalf("DNS action at version %d: request %v, refusal %v, want %v", version, item.Request != nil, item.Refused, want)
	}
}

// A request naming an approver who is not the requester's author goes to the team record, RECORD-M6-01's: refused
// here, so it stays pending.
func TestRecordApprovalsRefusesAnotherMembersApprover(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	action := testRecordDnsSet(t, "198.51.100.7")
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "set it", [][]byte{sidecar.NewId().Bytes()}))
	if _, err := requester.open().Approvals().FileRequest(request); !errors.Is(err, sidecar.ErrRecordApprovalTeamRoute) {
		t.Fatalf("another member's approver: %v", err)
	}
}

// No request waits for a member whose vault no device has made yet, which ur approve says in place of an error.
func TestRecordApprovalsNoVaultNothingPending(t *testing.T) {
	world := newTestRecordWorld(t)
	approver := world.device(true)
	delete(world.fixture.Vaults, world.memberId)
	world.publish()
	pending, err := approver.open().Approvals().Pending(t.Context())
	if err != nil || len(pending) != 0 {
		t.Fatalf("with no vault %d requests wait, %v", len(pending), err)
	}
}

// A tagged sidecar files to its sponsor's vault by deposit, and its sponsor decides there; but the tagged sidecar
// reads no vault, so a decision on a non-grant action never reaches it here and stays pending, failing closed
// (plan-RECORD-deposit-only-decisions).
func TestRecordApprovalsTaggedRequestersNonGrantActionStaysPending(t *testing.T) {
	world := newTestRecordWorld(t)
	approver := world.device(true)
	tagged := world.device(false)
	delete(world.fixture.Members, tagged.sidecarId)
	world.fixture.Sponsors[tagged.sidecarId] = world.memberId
	world.publish()
	taggedRecord := tagged.open()
	action := testRecordDnsSet(t, "198.51.100.7")
	request := testRecordParsedRequest(t, world.approvalRequest(tagged, action.Bytes, "set it", nil))
	if _, err := taggedRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := taggedRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	approverRecord := approver.open()
	testRecordIngest(t, approverRecord, world)
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Request == nil {
		t.Fatalf("the sponsor's pending: %d, %v", len(pending), err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(pending[0].Request), nil); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := taggedRecord.Approvals().Decision(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalUndeliverable) {
		t.Fatalf("the tagged requester's decision: %v", err)
	}
}

// RECORD-M3-07's cancel reader, for the requester's inbox: a cancel the approver filed after its decision is found by
// Cancels, its Signed as stored, while Decision still answers the decision before it.
func TestRecordApprovalsCancelAfterDecision(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	approver := world.device(true)
	requesterRecord := requester.open()
	approverRecord := approver.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "", nil))
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := requesterRecord.Approvals().Cancels(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Errorf("no cancel yet: %v", err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(request), nil); err != nil {
		t.Fatal(err)
	}
	cancel := approver.cancel(request)
	if _, err := approverRecord.Approvals().FileCancel(t.Context(), world.vaultId, cancel); err != nil {
		t.Fatal(err)
	}
	if err := approverRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId()); err != nil {
		t.Errorf("the decision before the cancel: %v", err)
	}
	found, err := requesterRecord.Approvals().Cancels(t.Context(), request.ApprovalId())
	if err != nil || len(found) != 1 || !bytes.Equal(found[0], cancel) {
		t.Errorf("the cancel: %d, %v", len(found), err)
	}
}

// A requester takes its own request back: it leaves the approver's list, also where the requester only deposits into
// its sponsor's vault and reads none, and a decision the approver files all the same doesn't hide it.
func TestRecordApprovalsWithdrawalLeavesTheApproversList(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		world := newTestRecordWorld(t)
		approver := world.device(true)
		requester := world.device(!tagged)
		if tagged {
			delete(world.fixture.Members, requester.sidecarId)
			world.fixture.Sponsors[requester.sidecarId] = world.memberId
			world.publish()
		}
		requesterRecord, approverRecord := requester.open(), approver.open()
		listed := func() []*sidecar.RecordPendingApproval {
			if err := requesterRecord.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			if tagged {
				testRecordIngest(t, approverRecord, world)
				if err := approverRecord.Flush(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			pending, err := approverRecord.Approvals().Pending(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return pending
		}
		requests := []*sidecar.StoredApprovalRequest{}
		for _, value := range []string{"198.51.100.7", "198.51.100.8"} {
			request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, value).Bytes, "", nil))
			if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
				t.Fatal(err)
			}
			requests = append(requests, request)
		}
		if pending := listed(); len(pending) != 2 {
			t.Fatalf("tagged %t: %d listed", tagged, len(pending))
		}
		if _, err := requesterRecord.Approvals().FileWithdrawal(requests[0], requester.cancel(requests[0])); err != nil {
			t.Fatalf("tagged %t: %v", tagged, err)
		}
		pending := listed()
		if len(pending) != 1 || pending[0].Request == nil || pending[0].Request.ApprovalId() != requests[1].ApprovalId() {
			t.Fatalf("tagged %t: %d listed after the withdrawal", tagged, len(pending))
		}
		if tagged {
			continue
		}
		world.clock.Advance(time.Second)
		if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(requests[0]), nil); err != nil {
			t.Fatal(err)
		}
		if err := approverRecord.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		// which of the two a reader meets first is up to its streams, so the withdrawal is there to be asked for by itself
		if _, err := requesterRecord.Approvals().Decision(t.Context(), requests[0].ApprovalId()); err != nil && !errors.Is(err, sidecar.ErrRecordApprovalCancelled) {
			t.Fatal(err)
		}
		if _, err := requesterRecord.Approvals().Cancels(t.Context(), requests[0].ApprovalId()); err != nil {
			t.Fatalf("the withdrawal beside a decision that came after it: %v", err)
		}
	}
}

// The device that asked says that it no longer waits for a request: the approver's list keeps it, marked, with its notice
// as it was, and it is no use and no cancel. The same said by another device of the member's marks nothing. A request that
// was approved before stands approved.
func TestRecordApprovalsRetiredStaysListed(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, approver := world.device(true), world.device(true)
	requesterRecord, approverRecord := requester.open(), approver.open()
	requests := []*sidecar.StoredApprovalRequest{}
	for _, value := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, value).Bytes, "", nil))
		if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, request)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := approverRecord.Approvals().FileDecision(t.Context(), world.vaultId, approver.decide(requests[2]), nil); err != nil {
		t.Fatal(err)
	}
	for _, request := range []*sidecar.StoredApprovalRequest{requests[0], requests[2]} {
		if _, err := requesterRecord.Approvals().FileRetired(request); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := approverRecord.Approvals().FileRetired(requests[1]); err != nil {
		t.Fatal(err)
	}
	for _, record := range []*sidecar.SidecarRecord{requesterRecord, approverRecord} {
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := approverRecord.Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	retired := map[sidecar.Id]bool{}
	for _, waiting := range pending {
		retired[waiting.Request.ApprovalId()] = waiting.Retired
	}
	if len(retired) != 2 || !retired[requests[0].ApprovalId()] || retired[requests[1].ApprovalId()] {
		t.Errorf("listed %v, want %s retired and %s not", retired, requests[0].ApprovalId(), requests[1].ApprovalId())
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), requests[2].ApprovalId()); err != nil {
		t.Errorf("the approval given before: %v", err)
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), requests[0].ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Errorf("the retired request: %v", err)
	}
}

// A device of the member's finds the request another of their devices filed in the member's vault, answered or not, so
// that it can take it back there. A device that only deposits into the vault finds none.
func TestRecordApprovalsVaultRequest(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, phone, tagged := world.device(true), world.device(true), world.device(false)
	delete(world.fixture.Members, tagged.sidecarId)
	world.fixture.Sponsors[tagged.sidecarId] = world.memberId
	world.publish()
	requesterRecord, phoneRecord := requester.open(), phone.open()
	request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "", nil))
	if _, _, err := phoneRecord.Approvals().VaultRequest(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalUnknown) {
		t.Fatalf("a request nobody filed: %v", err)
	}
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, answered := range []bool{false, true} {
		if answered {
			if _, err := phoneRecord.Approvals().FileDecision(t.Context(), world.vaultId, phone.decide(request), nil); err != nil {
				t.Fatal(err)
			}
			if err := phoneRecord.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		logId, found, err := phoneRecord.Approvals().VaultRequest(t.Context(), request.ApprovalId())
		if err != nil || logId != world.vaultId || !bytes.Equal(found.Bytes, request.Bytes) {
			t.Fatalf("answered %t: the request in %s is %v, %v", answered, logId, found, err)
		}
	}
	if _, _, err := tagged.open().Approvals().VaultRequest(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalUnknown) {
		t.Fatalf("a device that only deposits found it: %v", err)
	}
}

// An answer that a writer of the vault files in the phone's name, a cancel or a denial its key did not sign, and a
// denial of the phone's own that names other bytes, close nothing: the phone still lists the request, and the requester
// reads the phone's approval past them, and a second approver's after it. The phone's own cancel and denial close it.
func TestRecordApprovalsAnswerInAnothersNameClosesNothing(t *testing.T) {
	cancelled, decided := sidecar.RecordKindApprovalCancel, sidecar.RecordKindApprovalDecision
	for _, test := range []struct {
		name       string
		kind       sidecar.RecordKind
		forged     bool
		otherBytes bool
	}{
		{name: "a forged cancel", kind: cancelled, forged: true},
		{name: "a forged denial", kind: decided, forged: true},
		{name: "a denial of other bytes", kind: decided, otherBytes: true},
		{name: "the phone's cancel", kind: cancelled},
		{name: "the phone's denial", kind: decided},
	} {
		closes := !test.forged && !test.otherBytes
		world := newTestRecordWorld(t)
		requester, phone, tablet, writer := world.device(true), world.device(true), world.device(true), world.device(true)
		records := map[*testRecordDevice]*sidecar.SidecarRecord{}
		for _, device := range []*testRecordDevice{requester, phone, tablet, writer} {
			records[device] = device.open()
		}
		request := testRecordParsedRequest(t, world.approvalRequest(requester, testRecordDnsSet(t, "198.51.100.7").Bytes, "set app.example", nil))
		if _, err := records[requester].Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
		if err := records[requester].Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		files := func(device *testRecordDevice, kind sidecar.RecordKind, stored []byte) {
			t.Helper()
			var err error
			if kind == cancelled {
				_, err = records[device].Approvals().FileCancel(t.Context(), world.vaultId, stored)
			} else {
				_, err = records[device].Approvals().FileDecision(t.Context(), world.vaultId, stored, nil)
			}
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			if err := records[device].Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		signer := phone
		if test.forged {
			signer = writer
		}
		answer := &bridge.Signed{}
		if test.kind == cancelled {
			if err := proto.Unmarshal(signer.cancel(request), answer); err != nil {
				t.Fatal(err)
			}
		} else {
			denial := &protocol.ApprovalDecision{}
			if err := proto.Unmarshal(phone.decide(request), answer); err != nil {
				t.Fatal(err)
			}
			if err := proto.Unmarshal(answer.GetBody(), denial); err != nil {
				t.Fatal(err)
			}
			denial.Decision, denial.Uses = uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY), 0
			if test.otherBytes {
				denial.RequestSha256 = make([]byte, sha256.Size)
			}
			body, err := proto.MarshalOptions{Deterministic: true}.Marshal(denial)
			if err != nil {
				t.Fatal(err)
			}
			if answer, err = signer.sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil); err != nil {
				t.Fatal(err)
			}
		}
		answer.SignerId = phone.sidecarId.Bytes()
		stored, err := proto.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		files(writer, test.kind, stored)

		pending, err := records[phone].Approvals().Pending(t.Context())
		if err != nil || (len(pending) == 0) != closes {
			t.Fatalf("%s: the phone lists %d requests: %v", test.name, len(pending), err)
		}
		decisions, err := records[requester].Approvals().Decisions(t.Context(), request.ApprovalId())
		if cancels := errors.Is(err, sidecar.ErrRecordApprovalCancelled); cancels != (closes && test.kind == cancelled) {
			t.Errorf("%s: the requester reads %d decisions: %v", test.name, len(decisions), err)
		}
		if found, err := records[requester].Approvals().Cancel(t.Context(), request.ApprovalId()); (err == nil) != (closes && test.kind == cancelled) {
			t.Errorf("%s: the requester reads a cancel of %d bytes: %v", test.name, len(found), err)
		}
		if closes {
			continue
		}
		for _, approver := range []*testRecordDevice{phone, tablet} {
			approval := approver.decide(request)
			files(approver, decided, approval)
			decisions, err := records[requester].Approvals().Decisions(t.Context(), request.ApprovalId())
			if err != nil || len(decisions) == 0 {
				t.Fatalf("%s: the requester reads %d decisions after an approval: %v", test.name, len(decisions), err)
			}
			last := decisions[len(decisions)-1]
			if !bytes.Equal(last.Signed.GetSignerId(), approver.sidecarId.Bytes()) || last.Decision.GetDecision() != uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE) {
				t.Errorf("%s: the requester's last decision is not the approval just filed", test.name)
			}
		}
		if !slices.Contains(requester.alarmReasons(), sidecar.SidecarRecordAlarmBadDecision) {
			t.Errorf("%s: the requester's record raised no alarm", test.name)
		}
	}
}

// A request that an earlier process spooled for want of a vault asks for one again as the next process takes it from the
// spool: nobody files it a second time.
func TestRecordMakesTheVaultARequestSpooledBeforeARestartWaitsFor(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	delete(world.fixture.Vaults, world.memberId)
	world.publish()
	stored, err := sidecar.ParseStoredApprovalRequest(world.approvalRequest(device, testRecordDnsSet(t, "198.51.100.7").Bytes, "set it", nil))
	if err != nil {
		t.Fatal(err)
	}
	if ref, err := device.open().Approvals().FileRequest(stored); err != nil || !ref.Spooled {
		t.Fatalf("a request with no vault: %+v, %v", ref, err)
	}
	record := device.open()
	filings := make(chan struct{}, 8)
	record.SetVaultFiler(func(context.Context) error {
		world.fixture.Vaults[world.memberId] = world.vaultId
		world.publish()
		filings <- struct{}{}
		return nil
	})
	commits := make(chan struct{}, 8)
	defer world.streams.For(world.readerId).Subscribe(world.vaultId, func(sidecar.Id) { commits <- struct{}{} })()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	world.awaitLoop()
	world.clock.Advance(device.settings.PushCoalesce)
	select {
	case <-filings:
	case <-time.After(testRecordWaitTimeout):
		t.Fatal("the vault a request waits for since before the restart was never filed")
	}
	world.awaitLoop()
	world.clock.Advance(device.settings.PushCoalesce)
	testRecordAwaitCommit(t, commits)
	if pending, err := record.Approvals().Pending(t.Context()); err != nil || len(pending) != 1 {
		t.Fatalf("the device lists %d requests: %v", len(pending), err)
	}
}

// Without the network a device still lists what it read before, and files its own request and the person's answer to it. Both go out in
// that order once the network is back, and no other device is asked.
func TestRecordApprovalsDecidedWithoutTheNetwork(t *testing.T) {
	world := newTestRecordWorld(t)
	requester, other := world.device(true), world.device(true)
	record, otherRecord := requester.open(), other.open()
	action := testRecordDnsSet(t, "198.51.100.7")
	before := testRecordParsedRequest(t, world.approvalRequest(other, action.Bytes, "", nil))
	if _, err := otherRecord.Approvals().FileRequest(before); err != nil {
		t.Fatal(err)
	}
	if err := otherRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pending, err := record.Approvals().Pending(t.Context()); err != nil || len(pending) != 1 {
		t.Fatalf("%d waiting, %v", len(pending), err)
	}

	requester.tap.setDown(true)
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "", nil))
	if _, err := record.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	decision := requester.decide(request)
	if _, err := record.Approvals().FileOwnDecisionForTest(request, decision); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Approvals().Pending(t.Context()); err == nil {
		t.Fatal("the log was read without the network")
	}
	if read, err := record.Approvals().PendingReadForTest(); err != nil || len(read) != 1 || read[0].Request.ApprovalId() != before.ApprovalId() {
		t.Fatalf("%d read before, %v", len(read), err)
	}

	requester.tap.setDown(false)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, err := otherRecord.Approvals().Pending(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Request.ApprovalId() != before.ApprovalId() {
		t.Fatalf("another device is asked for %d requests, %v", len(pending), err)
	}
	if stored, err := record.Approvals().Decision(t.Context(), request.ApprovalId()); err != nil || !stored.Binds(request) {
		t.Fatal("the answer in the log:", err)
	}
}
