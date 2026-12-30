//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An ordinary untrusted read reaches the app classifier and produces a local
// verdict for the run's next action. The fixture supplies the member's mode,
// marks and policy sources. It does not carry out the action.
func TestSafetyOrdinaryClassifierVerdict(t *testing.T) {
	ctx := t.Context()
	device := newTestSafetySidecar(t)
	component, err := device.Safety()
	if err != nil {
		t.Fatal(err)
	}
	store := newTestSafetyFetchedStore(t)
	if err := component.SetRuntime(nil, store); err != nil {
		t.Fatal(err)
	}
	if err := device.SetSafetyClassifierHost(newTestSafetyAppHost()); err != nil {
		t.Fatal(err)
	}
	model, err := store.Classifier()
	if err != nil {
		t.Fatal(err)
	}
	runs, err := device.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId := createTestRun(t, runs)
	const (
		kind = SidecarActionFetchUnlistedUrl
		host = "observatory.example"
		url  = "https://observatory.example/calendar"
		page = "The observatory opens at noon on Saturday."
	)
	inputs := component.Inputs()
	inputs.PersonWords(runId, "Check the opening dates on https://observatory.example.")
	if err := runs.Taint(ctx, runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	inputs.Cover(runId, 1)
	inputs.Register(runId, &SafetyInputItem{Pointer: "/summary", Text: page, Held: SafetyInputHeldHash})

	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(kind), Version: canonicalActionVersionCompute,
		Host: host, Url: url, TaintReasons: []string{string(RunTaintUntrustedData)},
		Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
	})
	if err != nil {
		t.Fatal(err)
	}
	destination, err := SafetyFetchDestination(host)
	if err != nil {
		t.Fatal(err)
	}
	memberId := NewId()
	mode := &testSafetyMode{auto: true, acknowledged: true}
	sources := component.AutoSources()
	sources.AutoCapable = func(id Id) (bool, error) { return id == memberId, nil }
	sources.Mode = mode
	// the person marked nothing
	sources.Marks = &testSafetyMarks{}
	sources.Policy = &testSafetyPolicy{kinds: []SidecarActionKind{kind}, admits: true}
	args := &SafetyAutoArgs{
		Kind: kind, Action: action.Action, Tainted: runs.Tainted(runId),
		RunId: runId, MemberId: memberId, Payload: url, Destination: destination,
	}
	verdict := SafetyAutoOk(ctx, args, sources)
	if verdict.Verdict != SafetyVerdictAllow || verdict.Reason != SafetyReasonClean || !verdict.AutoMode ||
		verdict.Score >= verdict.Threshold || verdict.WindowCount < 2 || verdict.RunCount != 1 || verdict.DayCount != 1 {
		t.Fatalf("classify the ordinary action and its input: %+v", verdict)
	}
	if verdict.Model != model.Model.Name || verdict.ModelSha256 != model.ModelSha256 || verdict.Release != model.Release {
		t.Fatal("the verdict did not name the verified model and release")
	}

	approvalId := NewId()
	actionId := action.ActionId(approvalId)
	entry, err := NewSafetyVerdictEntry(verdict, approvalId, actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ParseSafetyVerdictEntry(entry.Bytes, nil)
	if err != nil {
		t.Fatal(err)
	}
	inputHash, payloadHash := sha256.Sum256([]byte(page)), sha256.Sum256([]byte(url))
	recorded := read.Body.GetInputs()
	if read.Sha256 != entry.Sha256 || read.InputsSha256 != entry.InputsSha256 ||
		!bytes.Equal(read.Body.GetApprovalId(), approvalId.Bytes()) || !bytes.Equal(read.Body.GetActionId(), actionId[:]) ||
		len(recorded) != 1 || !bytes.Equal(recorded[0].GetSha256(), inputHash[:]) ||
		!bytes.Equal(read.Body.GetPayload().GetSha256(), payloadHash[:]) ||
		bytes.Contains(read.Bytes, []byte(page)) || bytes.Contains(read.Bytes, []byte(url)) {
		t.Fatal("the local verdict lost an identifier or hash, or retained input text")
	}

	mode.auto = false
	if ask := SafetyAutoOk(ctx, args, sources); ask.Verdict != SafetyVerdictAsk || ask.AutoMode {
		t.Fatalf("the person's setting must ask about the same ordinary action: %+v", ask)
	}
	if count, err := runs.AutoApprovalCount(runId); err != nil || count != 1 {
		t.Fatalf("the local run recorded %d automatic approvals: %v", count, err)
	}
}
