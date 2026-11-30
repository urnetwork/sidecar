//go:build !ios_extension && !sidecar_http

// RecordApprovals.FileAutoDecided (record_approval_log.go; SAFE-M13-09, §27.9) on record_writer_test.go's world: the
// verdict entry, the channel-4 decision and the request it decides land in the requester's stream of the vault in one
// push, the decision first, so the member's other device never lists the request pending, and the requester's poll
// reads the decision back; and the filings it refuses, nothing written: a decision whose evidence is not its verdict
// entry, an asking verdict, a decision on another channel, and a request whose approver is not the author. External,
// on that world.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A tainted composed URL's request by requester, its verdict entry allowing it, and the channel-4 decision requester
// signs on it, as stored.
func testSafetyAutoFiling(t *testing.T, world *testRecordWorld, requester *testRecordDevice, approvers [][]byte) (*sidecar.StoredApprovalRequest, *sidecar.SafetyVerdictEntry, []byte) {
	t.Helper()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionFetchUnlistedUrl), Host: "docs.example", Url: "https://docs.example/auto",
		TaintReasons: []string{string(sidecar.RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "fetch a page", approvers))
	entry, err := sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), request.ApprovalId(), request.Request.GetActionId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{0x07}, sha256.Size)}
	body, err := sidecar.SafetyAutoDecisionBody(request, world.memberId, pin, entry)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := requester.sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return request, entry, stored
}

// Verdict, decision and request land in one push, the decision before the request; the member's phone lists nothing
// pending; the requester reads the decision back.
func TestSafetyAutoDecidedLandsInOnePush(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	phone := world.device(true)
	record := requester.open()
	request, entry, decision := testSafetyAutoFiling(t, world, requester, nil)
	if _, err := record.Approvals().FileVerdict(entry, nil); err != nil {
		t.Fatal(err)
	}
	ref, err := record.Approvals().FileAutoDecided(request, entry.Bytes, decision)
	if err != nil || ref.Spooled || ref.LogId != world.vaultId {
		t.Fatalf("filing: %+v, %v", ref, err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(requester.sidecarId)
	kinds := []sidecar.RecordKind{}
	versions := map[uint64]bool{}
	for _, item := range stored {
		kinds = append(kinds, sidecar.RecordKind(item.header.GetKind()))
		versions[item.version] = true
	}
	want := []sidecar.RecordKind{sidecar.RecordKindAutoVerdict, sidecar.RecordKindApprovalDecision, sidecar.RecordKindApproval}
	if len(kinds) != len(want) || len(versions) != 1 {
		t.Fatalf("the stream holds kinds %v in %d pushes", kinds, len(versions))
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("the stream holds kinds %v, want %v", kinds, want)
		}
	}
	for _, item := range stored[1:] {
		if item.header.GetSource() != uint32(sidecar.RecordSourceObserved) {
			t.Errorf("an entry of kind %d with source %d", item.header.GetKind(), item.header.GetSource())
		}
	}
	pending, err := phone.open().Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Errorf("the phone lists %d pending", len(pending))
	}
	read, err := record.Approvals().Decision(t.Context(), request.ApprovalId())
	if err != nil || !bytes.Equal(read.Bytes, testSafetyDecisionBodyOf(t, decision)) {
		t.Errorf("the requester's poll: %v", err)
	}
	if found, err := record.Approvals().Verdict(t.Context(), request.ApprovalId()); err != nil || found.Sha256 != entry.Sha256 {
		t.Errorf("the verdict read back: %v", err)
	}
}

// The body a stored Signed decision holds.
func testSafetyDecisionBodyOf(t *testing.T, stored []byte) []byte {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(stored, signed); err != nil {
		t.Fatal(err)
	}
	return signed.GetBody()
}

// Each filing FileAutoDecided refuses writes nothing.
func TestSafetyAutoDecidedRefusals(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	record := requester.open()
	request, entry, decision := testSafetyAutoFiling(t, world, requester, nil)

	// evidence that is not the verdict entry
	if _, err := record.Approvals().FileAutoDecided(request, append(bytes.Clone(entry.Bytes), 0x00), decision); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Errorf("another verdict: %v", err)
	}
	// an asking verdict the decision would rest on
	ask := testSafetyAllowVerdict()
	ask.Verdict, ask.Reason = sidecar.SafetyVerdictAsk, sidecar.SafetyReasonInjection
	askEntry, err := sidecar.NewSafetyVerdictEntry(ask, request.ApprovalId(), request.Request.GetActionId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Approvals().FileAutoDecided(request, askEntry.Bytes, decision); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Errorf("an ask: %v", err)
	}
	// a person's decision filed as automatic
	person := testRecordParsedRequest(t, world.approvalRequest(requester, request.Action.Bytes, "fetch a page", nil))
	if _, err := record.Approvals().FileAutoDecided(person, entry.Bytes, world.device(true).decide(person)); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Errorf("a device decision: %v", err)
	}
	// an approver who is not the author: the team record's alone
	other := sidecar.NewId()
	teamRequest, teamEntry, teamDecision := testSafetyAutoFiling(t, world, requester, [][]byte{other.Bytes()})
	if _, err := record.Approvals().FileAutoDecided(teamRequest, teamEntry.Bytes, teamDecision); !errors.Is(err, sidecar.ErrRecordApprovalTeamRoute) {
		t.Errorf("another approver: %v", err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stored := world.storedEntries(requester.sidecarId); len(stored) != 0 {
		t.Errorf("%d entries written by refused filings", len(stored))
	}
}
