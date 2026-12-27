//go:build !ios_extension && !sidecar_http && !js

// Read the applicable safety verdict from the signed history of a run.
package sidecar

import (
	"crypto/sha256"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An auto_verdict entry's body on request: reason, its inputs held as held says, and the action's text whole.
func testSafetyVerdictBody(t *testing.T, request *StoredApprovalRequest, verdict uint32, reason uint32, held ...uint32) []byte {
	t.Helper()
	body := &protocol.AutoVerdictBody{
		ApprovalId: request.Request.GetApprovalId(), ActionId: request.Request.GetActionId(),
		Verdict: verdict, Reason: reason, Score: 120, Threshold: 2000, Model: SafetyModelPromptGuard86M,
		Payload: &protocol.AutoInput{Sha256: make([]byte, sha256.Size), Size: 23, Score: 90, Held: 1},
	}
	for i, how := range held {
		digest := sha256.Sum256([]byte{byte(i)})
		body.Inputs = append(body.Inputs, &protocol.AutoInput{
			EntryId: NewId().Bytes(), Sha256: digest[:], Size: uint64(1000 + i), Score: 120, Held: how,
		})
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A channel-4 decision on request signed by deviceId for approverId's settings, naming evidence as its verdict.
func testSafetyAutoDecision(t *testing.T, request *StoredApprovalRequest, deviceId Id, approverId Id, evidence []byte) []byte {
	t.Helper()
	requestSha256 := sha256.Sum256(request.Bytes)
	payloadSha256 := request.Action.PayloadSha256()
	digest := sha256.Sum256([]byte("model"))
	decision := &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: 1,
		ApproverMemberId: approverId.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(), AuthPin: &bridge.AuthPin{}, Version: 3,
		EvidenceSha256: evidence, Auto: true,
		AutoVerdict: &protocol.AutoVerdict{
			Verdict: 1, Reason: 1, Score: 120, Threshold: 2000, Model: SafetyModelPromptGuard86M, ModelSha256: digest[:],
			InputsSha256: digest[:], Windows: 2, RunCount: 2, DayCount: 7,
		},
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: body, Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION), SignerId: deviceId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStoredApprovalDecision(signed); err != nil {
		t.Fatal(err)
	}
	return signed
}

// The history across two devices: each channel-4 decision as the device's check's, naming the device and the model and
// never the member whose setting applied, newest first, with its verdict's inputs and what a review can open; a
// decision whose verdict entry is missing or not the one it names shows no inputs; a person's decision is no item.
func TestSafetyHistoryNamesTheDeviceNeverThePerson(t *testing.T) {
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: NewId()}
	laptopId, enclaveId := NewId(), NewId()

	// on the laptop: a page and a stub, then the decision
	firstId, firstStored, first := testSafetyFetchRequest(t, "docs.example")
	reader.add(RecordKindApproval, 1000, true, firstStored)
	firstVerdict := testSafetyVerdictBody(t, first, 1, 1, 1, 3)
	reader.add(RecordKindAutoVerdict, 1001, true, firstVerdict)
	firstEvidence := sha256.Sum256(firstVerdict)
	reader.add(RecordKindApprovalDecision, 1002, true, testSafetyAutoDecision(t, first, laptopId, vault.MemberId, firstEvidence[:]))

	// in the enclave: everything held whole
	secondId, secondStored, second := testSafetyFetchRequest(t, "news.example")
	reader.add(RecordKindApproval, 2000, true, secondStored)
	secondVerdict := testSafetyVerdictBody(t, second, 1, 1, 1, 2)
	reader.add(RecordKindAutoVerdict, 2001, true, secondVerdict)
	secondEvidence := sha256.Sum256(secondVerdict)
	reader.add(RecordKindApprovalDecision, 2002, true, testSafetyAutoDecision(t, second, enclaveId, vault.MemberId, secondEvidence[:]))

	// a decision whose verdict entry is another, and one whose verdict is not held
	thirdId, thirdStored, third := testSafetyFetchRequest(t, "third.example")
	reader.add(RecordKindApproval, 3000, true, thirdStored)
	reader.add(RecordKindAutoVerdict, 3001, true, testSafetyVerdictBody(t, third, 1, 1, 1))
	reader.add(RecordKindApprovalDecision, 3002, true, testSafetyAutoDecision(t, third, laptopId, vault.MemberId, firstEvidence[:]))
	_, _, fourth := testSafetyFetchRequest(t, "fourth.example")
	reader.add(RecordKindApprovalDecision, 4002, true, testSafetyAutoDecision(t, fourth, laptopId, vault.MemberId, firstEvidence[:]))

	// a person's approval is no automatic decision
	_, personStored, person := testSafetyFetchRequest(t, "person.example")
	reader.add(RecordKindApproval, 5000, true, personStored)
	reader.add(RecordKindApprovalDecision, 5001, true, testSafetyDecision(t, person, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))

	history, err := ReadSafetyHistory(t.Context(), vault, nil, "An automatic check decides.", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !history.Complete || history.Summary != "An automatic check decides." || len(history.Items) != 4 {
		t.Fatalf("the history: complete %t, summary %q, %d items", history.Complete, history.Summary, len(history.Items))
	}
	for _, item := range history.Items {
		if item.Note == nil || item.Note.Text != SafetyAutoDecisionText || item.Note.Model != SafetyModelPromptGuard86M ||
			item.Note.Reason != "clean" || item.Note.ScoreBasisPoints != 120 || item.Note.ThresholdBasisPoints != 2000 {
			t.Fatalf("item %s's note %+v", item.ApprovalId, item.Note)
		}
		line := item.Note.Line()
		if strings.Contains(line, vault.MemberId.String()) || !strings.Contains(line, item.Note.DeviceId.String()) ||
			!strings.Contains(line, "An automatic check decides.") {
			t.Fatalf("item %s's line %q", item.ApprovalId, line)
		}
	}
	fourthItem, thirdItem, secondItem, firstItem := history.Items[0], history.Items[1], history.Items[2], history.Items[3]
	if fourthItem.Verdict != safetyHistoryVerdictMissing || fourthItem.Kind != "" || len(fourthItem.Inputs) != 0 ||
		fourthItem.Review != "this device holds no record of what the check read for it" {
		t.Fatalf("the decision without a held verdict or request: %+v", fourthItem)
	}
	if thirdItem.ApprovalId != thirdId || thirdItem.Verdict != safetyHistoryVerdictMismatch || len(thirdItem.Inputs) != 0 {
		t.Fatalf("the decision naming another verdict: %+v", thirdItem)
	}
	if secondItem.ApprovalId != secondId || secondItem.Note.DeviceId != enclaveId || secondItem.Verdict != safetyHistoryVerdictHeld ||
		secondItem.Review != "the record holds what the check read" || len(secondItem.Inputs) != 3 ||
		secondItem.Kind != "fetch_unlisted_url" || secondItem.RunCount != 2 || secondItem.DayCount != 7 {
		t.Fatalf("the enclave's decision: %+v", secondItem)
	}
	if firstItem.ApprovalId != firstId || firstItem.Note.DeviceId != laptopId || len(firstItem.Inputs) != 3 ||
		firstItem.Review != "the record holds 2 of the 3 things the check read as it read them; the rest are named with their size" {
		t.Fatalf("the laptop's decision: %+v", firstItem)
	}
	page, stub, payload := firstItem.Inputs[0], firstItem.Inputs[1], firstItem.Inputs[2]
	if !page.Opens || page.Held != "whole" || page.EntryId == nil || page.ByteCount != 1000 || page.Why != "" {
		t.Fatalf("the page %+v", page)
	}
	if stub.Opens || stub.Held != "stub" || stub.ByteCount != 1001 || !strings.Contains(stub.Why, "stub") {
		t.Fatalf("the stub %+v", stub)
	}
	if !payload.Opens || payload.EntryId != nil {
		t.Fatalf("the action's text %+v", payload)
	}

	// since, the cap, and a read that did not reach every head
	since, err := ReadSafetyHistory(t.Context(), vault, &SafetyHistoryArgs{SinceMillis: 2002}, "", nil)
	if err != nil || len(since.Items) != 3 || since.Items[2].ApprovalId != secondId {
		t.Fatalf("since 2002: %v, %+v", err, since)
	}
	settings := DefaultSafetySettings()
	settings.HistoryMaxCount = 1
	capped, err := ReadSafetyHistory(t.Context(), vault, nil, "", settings)
	if err != nil || len(capped.Items) != 1 || capped.Items[0].Verdict != safetyHistoryVerdictMissing {
		t.Fatalf("capped: %v, %+v", err, capped)
	}
	reader.partial = true
	if partial, err := ReadSafetyHistory(t.Context(), vault, nil, "", nil); err != nil || partial.Complete {
		t.Fatalf("a partial read: %v, %+v", err, partial)
	}
	if _, err := ReadSafetyHistory(t.Context(), nil, nil, "", nil); err == nil {
		t.Fatal("a history without a vault")
	}
}

// A vault that keeps entries apart whose writer's right was not judged.
type testSafetyApartReader struct {
	*testSafetyVaultReader
	apart []*RecordReadEntry
}

func (self *testSafetyApartReader) EntriesApart(logId Id) []*RecordReadEntry { return self.apart }

// The automatic decisions a removed device wrote are none of the history's items, and it says how many there are.
func TestSafetyHistoryCountsTheDecisionsItCouldNotCheck(t *testing.T) {
	judged, removed := &testSafetyVaultReader{logId: NewId()}, &testSafetyVaultReader{}
	reader := &testSafetyApartReader{testSafetyVaultReader: judged}
	vault := &SafetyVault{Reader: reader, LogId: judged.logId, MemberId: NewId()}
	add := func(reader *testSafetyVaultReader, millis int64) {
		_, _, request := testSafetyFetchRequest(t, "docs.example")
		reader.add(RecordKindApprovalDecision, millis, true, testSafetyAutoDecision(t, request, NewId(), vault.MemberId, make([]byte, sha256.Size)))
	}
	add(judged, 1000)
	add(removed, 1001)
	add(removed, 1002)
	_, _, person := testSafetyFetchRequest(t, "person.example")
	removed.add(RecordKindApprovalDecision, 1003, true, testSafetyDecision(t, person, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	reader.apart = removed.entries
	for since, want := range map[int64][2]int{0: {1, 2}, 1002: {0, 1}} {
		history, err := ReadSafetyHistory(t.Context(), vault, &SafetyHistoryArgs{SinceMillis: since}, "", nil)
		if err != nil || len(history.Items) != want[0] || history.UncheckedCount != want[1] {
			t.Errorf("since %d: %+v, %v", since, history, err)
		}
	}
}

// A vault reads one device's stream after another's: with room for two, the history keeps the two newest decisions of
// both devices, never the older ones of the device read last.
func TestSafetyHistoryKeepsTheNewestOfEveryDevice(t *testing.T) {
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: NewId()}
	laptopId, phoneId := NewId(), NewId()
	decide := func(deviceId Id, host string, millis int64) Id {
		approvalId, stored, request := testSafetyFetchRequest(t, host)
		reader.add(RecordKindApproval, millis, true, stored)
		evidence := sha256.Sum256([]byte(host))
		reader.add(RecordKindApprovalDecision, millis, true, testSafetyAutoDecision(t, request, deviceId, vault.MemberId, evidence[:]))
		return approvalId
	}
	decide(laptopId, "one.example", 1000)
	newestId := decide(laptopId, "five.example", 5000)
	// the phone's stream reads after the laptop's
	decide(phoneId, "two.example", 2000)
	secondId := decide(phoneId, "four.example", 4000)
	decide(phoneId, "three.example", 3000)
	settings := DefaultSafetySettings()
	settings.HistoryMaxCount = 2
	history, err := ReadSafetyHistory(t.Context(), vault, nil, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Items) != 2 || history.Items[0].ApprovalId != newestId || history.Items[1].ApprovalId != secondId {
		times := []int64{}
		for _, item := range history.Items {
			times = append(times, item.TimeMillis)
		}
		t.Errorf("the two newest of five decisions read as those of %v", times)
	}
}

// The ask reason a card shows on the running device is the one this device's own newest ask verdict names; another
// device's, an allow and another approval's are none.
func TestSafetyAskReasonIsTheRunningDevicesOwn(t *testing.T) {
	testSafetyAskReasonIsTheRunningDevicesOwn(t, 17)
}

// Show the floor verdict only for the running device and approval.
func TestSafetyAskReasonIsTheRunningDevicesOwnFloor(t *testing.T) {
	testSafetyAskReasonIsTheRunningDevicesOwn(t, 18)
}

func testSafetyAskReasonIsTheRunningDevicesOwn(t *testing.T, rule uint32) {
	t.Helper()
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId}
	deviceId, otherId := NewId(), NewId()
	approvalId, _, request := testSafetyFetchRequest(t, "docs.example")
	add := func(writer Id, verdict uint32, reason uint32) {
		reader.add(RecordKindAutoVerdict, 1, true, testSafetyVerdictBody(t, request, verdict, reason))
		reader.entries[len(reader.entries)-1].Header.Header.WriterSidecarId = writer.Bytes()
	}
	if _, found := safetyAskReasonIn(vault, deviceId, approvalId); found {
		t.Fatal("a reason with no verdict")
	}
	add(otherId, uint32(SafetyVerdictAsk), uint32(SafetyReasonInjection))
	add(deviceId, uint32(SafetyVerdictAllow), uint32(SafetyReasonClean))
	if _, found := safetyAskReasonIn(vault, deviceId, approvalId); found {
		t.Fatal("another device's ask or this device's allow gave a reason")
	}
	add(deviceId, uint32(SafetyVerdictAsk), uint32(SafetyReasonNotAcknowledged))
	if reason, found := safetyAskReasonIn(vault, deviceId, approvalId); !found || reason != uint32(SafetyReasonNotAcknowledged) {
		t.Fatalf("this device's ask gave %d, %t", reason, found)
	}
	if _, found := safetyAskReasonIn(vault, deviceId, NewId()); found {
		t.Fatal("another approval gave a reason")
	}
	// An earlier reason cannot stand in for an ambiguous record from this same device and request.
	body := &protocol.AutoVerdictBody{
		ApprovalId: approvalId.Bytes(), ActionId: request.Request.GetActionId(), Verdict: uint32(SafetyVerdictAsk),
		Reason: uint32(SafetyReasonRule), Rules: []uint32{rule, 19},
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	reader.add(RecordKindAutoVerdict, 2, true, data)
	reader.entries[len(reader.entries)-1].Header.Header.WriterSidecarId = deviceId.Bytes()
	if _, found := safetyAskReasonIn(vault, deviceId, approvalId); found {
		t.Fatal("an ambiguous verdict showed a reason")
	}
}
