//go:build !ios_extension && !sidecar_http

// The verdict entry (safety_verdict_entry.go; SAFE-M13-08): an allow's body field for field from its verdict, its
// stored bytes and both hashes, and a channel-4 decision carrying its AutoVerdict passing the version-3 check; an ask's
// entry with its rules, which files no decision; the shapes §27.9 refuses; and, on record_writer_test.go's world, an
// entry journaled in the requester's vault and found again by the retry path where no decision came. External, on
// that world.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The model's pin a verdict names, as the manifest writes it.
var testSafetyModelSha256 = hex.EncodeToString(bytes.Repeat([]byte{0x86}, sha256.Size))

// An allow over two inputs, the second unscored-free, as auto_ok answers it.
func testSafetyAllowVerdict() *sidecar.SafetyVerdict {
	entryId := sidecar.NewId()
	return &sidecar.SafetyVerdict{
		Verdict: sidecar.SafetyVerdictAllow, Reason: sidecar.SafetyReasonClean, Rules: []sidecar.SafetyRule{}, AutoMode: true,
		Score: 1200, Threshold: 2000, WhereInput: 0,
		Model: sidecar.SafetyModelGuardBase, ModelSha256: testSafetyModelSha256, Release: "2026.11.27-test",
		Inputs: []*sidecar.SafetyInput{
			{Index: 0, EntryId: &entryId, Pointer: "/content/0", Sha256: sha256.Sum256([]byte("page")), ByteCount: 4,
				Held: sidecar.SafetyInputHeldWhole, Score: &sidecar.SafetyScore{BasisPoints: 1200, WindowCount: 2, Window: 1}},
			{Index: 1, Pointer: "/results", Sha256: sha256.Sum256([]byte("results")), ByteCount: 7,
				Held: sidecar.SafetyInputHeldStub, Score: &sidecar.SafetyScore{BasisPoints: 300, WindowCount: 1, Normalized: true}},
		},
		Payload: &sidecar.SafetyInput{Index: -1, Sha256: sha256.Sum256([]byte("https://docs.example/a")), ByteCount: 22,
			Held: sidecar.SafetyInputHeldWhole, Score: &sidecar.SafetyScore{BasisPoints: 900, WindowCount: 1}},
		WindowCount: 4, RunCount: 2, DayCount: 7, Duration: 1500 * time.Millisecond,
	}
}

// An allow's body is its verdict field for field, never a text; its bytes the body's deterministic encoding, hashed
// for the decision's evidence; its inputs' hash over fields 9 and 10 as stored; and a channel-4 decision carrying its
// AutoVerdict passes the version-3 check.
func TestSafetyVerdictEntryAllowBody(t *testing.T) {
	verdict := testSafetyAllowVerdict()
	approvalId := sidecar.NewId()
	actionId := sha256.Sum256([]byte("action"))
	entry, err := sidecar.NewSafetyVerdictEntry(verdict, approvalId, actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	body := entry.Body
	if !bytes.Equal(body.GetApprovalId(), approvalId.Bytes()) || !bytes.Equal(body.GetActionId(), actionId[:]) ||
		body.GetVerdict() != 1 || body.GetReason() != 1 || body.GetScore() != 1200 || body.GetThreshold() != 2000 ||
		body.GetModel() != sidecar.SafetyModelGuardBase || hex.EncodeToString(body.GetModelSha256()) != testSafetyModelSha256 ||
		body.GetRunCount() != 2 || body.GetDayCount() != 7 || body.GetDurationMs() != 1500 || body.GetRelease() != "2026.11.27-test" ||
		len(body.GetRules()) != 0 {
		t.Errorf("the body %v", body)
	}
	first, second := body.GetInputs()[0], body.GetInputs()[1]
	if !bytes.Equal(first.GetEntryId(), verdict.Inputs[0].EntryId.Bytes()) || first.GetPointer() != "/content/0" ||
		first.GetSize() != 4 || first.GetHeld() != 1 || first.GetWindows() != 2 || first.GetScore() != 1200 || first.GetWindow() != 1 ||
		first.GetNormalized() {
		t.Errorf("the first input %v", first)
	}
	if len(second.GetEntryId()) != 0 || second.GetHeld() != 3 || !second.GetNormalized() || second.GetScore() != 300 {
		t.Errorf("the second input %v", second)
	}
	payload := body.GetPayload()
	if len(payload.GetEntryId()) != 0 || payload.GetHeld() != 1 || payload.GetSize() != 22 || payload.GetScore() != 900 {
		t.Errorf("the payload %v", payload)
	}

	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil || !bytes.Equal(entry.Bytes, stored) || entry.Sha256 != sha256.Sum256(stored) {
		t.Errorf("the stored bytes or their hash: %v", err)
	}
	inputs, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AutoVerdictBody{Inputs: body.GetInputs(), Payload: payload})
	if err != nil || entry.InputsSha256 != sha256.Sum256(inputs) || !bytes.Contains(stored, inputs) {
		t.Errorf("the inputs' hash is not over fields 9 and 10 as stored: %v", err)
	}
	reread, err := sidecar.ParseSafetyVerdictEntry(entry.Bytes, nil)
	if err != nil || reread.Sha256 != entry.Sha256 || reread.InputsSha256 != entry.InputsSha256 || !proto.Equal(reread.Body, body) {
		t.Errorf("read again: %v", err)
	}

	autoVerdict, err := entry.AutoVerdict()
	if err != nil {
		t.Fatal(err)
	}
	if autoVerdict.GetWindows() != 4 || !bytes.Equal(autoVerdict.GetInputsSha256(), entry.InputsSha256[:]) || autoVerdict.GetRunCount() != 2 {
		t.Errorf("the AutoVerdict %v", autoVerdict)
	}
	decision := &protocol.ApprovalDecision{
		ApprovalId: approvalId.Bytes(), RequestSha256: actionId[:], PayloadSha256: actionId[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: 1,
		ApproverMemberId: sidecar.NewId().Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO),
		EvidenceSha256: entry.Sha256[:], RequesterSidecarId: sidecar.NewId().Bytes(), AuthPin: &bridge.AuthPin{},
		Version: 3, Auto: true, AutoVerdict: autoVerdict,
	}
	decisionBytes, err := proto.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: decisionBytes, Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.ParseStoredApprovalDecision(signed); err != nil {
		t.Errorf("the version-3 check refuses the entry's decision: %v", err)
	}
}

// An ask's entry holds its reason and rules and the scores it has, and files no decision.
func TestSafetyVerdictEntryAskHoldsItsRules(t *testing.T) {
	verdict := testSafetyAllowVerdict()
	verdict.Verdict = sidecar.SafetyVerdictAsk
	verdict.Reason = sidecar.SafetyReasonRule
	verdict.Rules = []sidecar.SafetyRule{sidecar.SafetyRuleHiddenText, sidecar.SafetyRuleNewDestination}
	verdict.RunCount = 2
	actionId := sha256.Sum256([]byte("action"))
	entry, err := sidecar.NewSafetyVerdictEntry(verdict, sidecar.NewId(), actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Body.GetVerdict() != 2 || entry.Body.GetReason() != uint32(sidecar.SafetyReasonRule) ||
		len(entry.Body.GetRules()) != 2 || entry.Body.GetRules()[0] != 10 || entry.Body.GetRules()[1] != 11 {
		t.Errorf("the ask's body %v", entry.Body)
	}
	if _, err := entry.AutoVerdict(); !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
		t.Errorf("an ask's decision: %v", err)
	}
	// an ask before anything scored: no model, no inputs, the payload's hash alone
	early := &sidecar.SafetyVerdict{
		Verdict: sidecar.SafetyVerdictAsk, Reason: sidecar.SafetyReasonNotAcknowledged, AutoMode: true,
		Payload: &sidecar.SafetyInput{Index: -1, Sha256: sha256.Sum256([]byte("u")), ByteCount: 1, Held: sidecar.SafetyInputHeldWhole},
	}
	if entry, err := sidecar.NewSafetyVerdictEntry(early, sidecar.NewId(), actionId[:], nil); err != nil || len(entry.Body.GetInputs()) != 0 {
		t.Errorf("an early ask: %v", err)
	}
}

// A verdict records the target rule without reusing a number from field 70.
func TestSafetyVerdictEntryUntrustedTarget(t *testing.T) {
	verdict := testSafetyAllowVerdict()
	verdict.Verdict = sidecar.SafetyVerdictAsk
	verdict.Reason = sidecar.SafetyReasonRule
	actionId := sha256.Sum256([]byte("target"))
	for _, first := range []sidecar.SafetyRule{sidecar.SafetyRuleNewDestination, sidecar.SafetyRuleInputsUnknown} {
		verdict.Rules = []sidecar.SafetyRule{first, sidecar.SafetyRuleUntrustedTarget}
		entry, err := sidecar.NewSafetyVerdictEntry(verdict, sidecar.NewId(), actionId[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := sidecar.ParseSafetyVerdictEntry(entry.Bytes, nil)
		if err != nil {
			t.Fatal(err)
		}
		rules := stored.Body.GetRules()
		if len(rules) != 2 || rules[0] != uint32(first) || rules[1] != 19 || protocol.AutoRule(rules[1]).String() != "AUTO_RULE_UNTRUSTED_TARGET" {
			t.Fatalf("stored rules %v for %s", rules, first)
		}
		for _, altered := range [][]uint32{{17}, {17, 19}, {18}, {18, 19}, {19, 19}, {19, uint32(first)}, {20}, {19, 20}, {21}} {
			stored.Body.Rules = altered
			data, err := proto.MarshalOptions{Deterministic: true}.Marshal(stored.Body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sidecar.ParseSafetyVerdictEntry(data, nil); !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
				t.Errorf("altered rules %v: %v", altered, err)
			}
		}
	}
}

// §27.9's shape: an action id off its length, an allow that is not clean, at its threshold or beside a rule, a rule
// out of order, an input held in no form §27.9 names, a model pin that is not hex, and stored bytes that do not parse
// or carry an unknown field, each refused.
func TestSafetyVerdictEntryRefusals(t *testing.T) {
	actionId := sha256.Sum256([]byte("action"))
	cases := map[string]func(verdict *sidecar.SafetyVerdict) []byte{
		"a short action id": func(verdict *sidecar.SafetyVerdict) []byte { return actionId[:31] },
		"an allow, injection": func(verdict *sidecar.SafetyVerdict) []byte {
			verdict.Reason = sidecar.SafetyReasonInjection
			return actionId[:]
		},
		"an allow at its bound": func(verdict *sidecar.SafetyVerdict) []byte { verdict.Score = 2000; return actionId[:] },
		"an allow beside a rule": func(verdict *sidecar.SafetyVerdict) []byte {
			verdict.Rules = []sidecar.SafetyRule{sidecar.SafetyRuleSecret}
			return actionId[:]
		},
		"rules out of order": func(verdict *sidecar.SafetyVerdict) []byte {
			verdict.Verdict, verdict.Reason = sidecar.SafetyVerdictAsk, sidecar.SafetyReasonRule
			verdict.Rules = []sidecar.SafetyRule{sidecar.SafetyRuleNewDestination, sidecar.SafetyRuleSecret}
			return actionId[:]
		},
		"an input held as nothing": func(verdict *sidecar.SafetyVerdict) []byte {
			verdict.Inputs[1].Held = sidecar.SafetyInputHeldUnspecified
			return actionId[:]
		},
		"a pin that is not hex": func(verdict *sidecar.SafetyVerdict) []byte { verdict.ModelSha256 = "86"; return actionId[:] },
		"a pointer that is none": func(verdict *sidecar.SafetyVerdict) []byte {
			verdict.Inputs[0].Pointer = "content"
			return actionId[:]
		},
	}
	for name, change := range cases {
		verdict := testSafetyAllowVerdict()
		id := change(verdict)
		if _, err := sidecar.NewSafetyVerdictEntry(verdict, sidecar.NewId(), id, nil); !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := sidecar.ParseSafetyVerdictEntry([]byte{0xff, 0xff}, nil); !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
		t.Errorf("bytes that do not parse: %v", err)
	}
	entry, err := sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), sidecar.NewId(), actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	unknown := append(bytes.Clone(entry.Bytes), 0xf8, 0x06, 0x01)
	if _, err := sidecar.ParseSafetyVerdictEntry(unknown, nil); !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
		t.Errorf("an unknown field: %v", err)
	}
}

// The verdict is journaled in the requester's vault, in the request's log, kind 56, and the retry path finds it there,
// the same bytes, where no decision came; another approval's finds none.
func TestSafetyVerdictEntryFoundByTheRetryPath(t *testing.T) {
	testSafetyVerdictEntryFoundByTheRetryPath(t, 17)
}

// A floor decision must survive a retry under the original approval.
func TestSafetyVerdictEntryFoundByTheRetryPathFloor(t *testing.T) {
	testSafetyVerdictEntryFoundByTheRetryPath(t, 18)
}

func testSafetyVerdictEntryFoundByTheRetryPath(t *testing.T, rule uint32) {
	t.Helper()
	world := newTestRecordWorld(t)
	requester := world.device(true)
	requesterRecord := requester.open()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionFetchUnlistedUrl), Host: "docs.example", Url: "https://docs.example/a",
		TaintReasons: []string{string(sidecar.RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "fetch a page", nil))
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	actionId := action.ActionId(request.ApprovalId())
	entry, err := sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), request.ApprovalId(), actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := requesterRecord.Approvals().FileVerdict(entry, nil)
	if err != nil || ref.LogId != world.vaultId || ref.Spooled {
		t.Fatalf("filing: %+v, %v", ref, err)
	}
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	found, err := requesterRecord.Approvals().Verdict(t.Context(), request.ApprovalId())
	if err != nil {
		t.Fatal(err)
	}
	if found.Sha256 != entry.Sha256 || !bytes.Equal(found.Bytes, entry.Bytes) {
		t.Error("the retry path found other bytes")
	}
	if _, err := requesterRecord.Approvals().Decision(t.Context(), request.ApprovalId()); !errors.Is(err, sidecar.ErrRecordApprovalPending) {
		t.Errorf("a decision beside the verdict: %v", err)
	}
	if _, err := requesterRecord.Approvals().Verdict(t.Context(), sidecar.NewId()); !errors.Is(err, sidecar.ErrSafetyNoVerdict) {
		t.Errorf("another approval's verdict: %v", err)
	}
	if kind, ok := sidecar.RecordKindNamed("auto_verdict"); !ok || kind != sidecar.RecordKindAutoVerdict || uint32(sidecar.RecordKindAutoVerdict) != 56 ||
		kind.Class() != sidecar.RecordClassAction {
		t.Errorf("auto_verdict is kind %d of class %s", kind, kind.Class())
	}

	// A planted private record for the same approval cannot revive the older allow on retry.
	body := proto.Clone(entry.Body).(*protocol.AutoVerdictBody)
	body.Verdict, body.Reason = uint32(sidecar.SafetyVerdictAsk), uint32(sidecar.SafetyReasonRule)
	body.Rules = []uint32{rule}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	planted := &sidecar.SafetyVerdictEntry{
		Body: body, Bytes: data, Sha256: sha256.Sum256(data), InputsSha256: entry.InputsSha256,
	}
	if _, err := requesterRecord.Approvals().FileVerdict(planted, nil); !errors.Is(err, sidecar.ErrRecordDraftInvalid) {
		t.Fatalf("journaled a new ambiguous verdict: %v", err)
	}
	testRecordAppend(t, requesterRecord, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindAutoVerdict, Source: sidecar.RecordSourceObserved, NoSession: true,
		ActionId: actionId[:], StoredBody: data,
	})
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if retry, err := requesterRecord.Approvals().Verdict(t.Context(), request.ApprovalId()); retry != nil || !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
		t.Fatalf("retried the older allow: %v", err)
	}
}
