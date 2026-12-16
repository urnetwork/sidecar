//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A channel-4 decision's note names the device and the model and never the member whose setting applied; a person's
// decision has none.
func TestSafetyDecisionNoteNeverThePersons(t *testing.T) {
	_, _, request := testSafetyFetchRequest(t, "docs.example")
	deviceId, memberId := NewId(), NewId()
	decision, err := ParseStoredApprovalDecision(testSafetyAutoDecision(t, request, deviceId, memberId, make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	note, ok := SafetyDecisionNoteOf(decision, "a check\x1b[2J decides")
	if !ok || note.Text != "approved automatically by this device's check" || note.DeviceId != deviceId ||
		note.Model != SafetyModelPromptGuard86M || note.Reason != "clean" || note.Summary != "a check[2J decides" {
		t.Fatalf("the note %+v", note)
	}
	if line := note.Line(); strings.Contains(line, memberId.String()) || !strings.HasPrefix(line, SafetyAutoDecisionText+": device "+deviceId.String()) {
		t.Fatalf("the line %q", line)
	}
	person, err := ParseStoredApprovalDecision(testSafetyDecision(t, request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := SafetyDecisionNoteOf(person, ""); ok {
		t.Fatal("a person's decision read as automatic")
	}
	if _, ok := SafetyDecisionNoteOf(nil, ""); ok {
		t.Fatal("no decision read as automatic")
	}
}

// A record auth that answers each writer's member alone, as the exports read it.
type testSafetyExportAuth struct {
	RecordAuthView
	members map[Id]Id
}

func (self *testSafetyExportAuth) Member(sidecarId Id) (Id, bool) {
	memberId, ok := self.members[sidecarId]
	return memberId, ok
}

func (self *testSafetyExportAuth) Sponsor(sidecarId Id) (Id, bool) {
	return Id{}, false
}

// The ocsf and otel exports carry a channel-4 decision, and the check's verdict, as the device's check's: no member as
// the actor, no approver, decided_by device_check, the note on the decision, the device as the source and the model
// among the identifiers; a person's decision keeps its member as the actor.
func TestSafetyExportsNeverThePersons(t *testing.T) {
	_, _, request := testSafetyFetchRequest(t, "docs.example")
	deviceId, memberId := NewId(), NewId()
	auth := &testSafetyExportAuth{members: map[Id]Id{deviceId: memberId}}
	entryOf := func(kind RecordKind) *RecordReadEntry {
		return &RecordReadEntry{EntryId: NewId(), Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Kind: uint32(kind), WriterSidecarId: deviceId.Bytes(), RunId: NewId().Bytes(), EntryId: NewId().Bytes(), TimeMillis: 1000,
		}}}
	}
	automatic := recordExportBodyFields(RecordKindApprovalDecision, testSafetyAutoDecision(t, request, deviceId, memberId, make([]byte, 32)))
	person := recordExportBodyFields(RecordKindApprovalDecision,
		testSafetyDecision(t, request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	verdict := recordExportBodyFields(RecordKindAutoVerdict, testSafetyVerdictBody(t, request, 1, 1, 1))
	if automatic == nil || person == nil || verdict == nil {
		t.Fatal("a body did not read")
	}

	for _, current := range []struct {
		kind   RecordKind
		fields map[string]any
		note   bool
	}{{kind: RecordKindApprovalDecision, fields: automatic, note: true}, {kind: RecordKindAutoVerdict, fields: verdict, note: false}} {
		event := recordExportOcsf(auth, entryOf(current.kind), current.fields)
		actor := event["actor"].(map[string]any)
		unmapped := event["unmapped"].(map[string]any)
		if _, named := actor["user"]; named || actor["app_name"] != "this device's check" || actor["session"] == nil {
			t.Fatalf("kind %s's actor %v", current.kind, actor)
		}
		if _, approver := unmapped["approver_member_id"]; approver || unmapped["decided_by"] != "device_check" {
			t.Fatalf("kind %s's unmapped %v", current.kind, unmapped)
		}
		if message, ok := event["message"]; current.note != ok || (ok && message != SafetyAutoDecisionText) {
			t.Fatalf("kind %s's message %v", current.kind, message)
		}
		if event["src_endpoint"].(map[string]any)["uid"] != recordExportHex(deviceId[:]) {
			t.Fatalf("kind %s's source %v", current.kind, event["src_endpoint"])
		}
		line := recordExportOtel(entryOf(current.kind), current.fields, "")
		logRecord := line["resourceLogs"].([]any)[0].(map[string]any)["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
		attributes := map[string]any{}
		for _, attribute := range logRecord["attributes"].([]any) {
			typed := attribute.(map[string]any)
			attributes[typed["key"].(string)] = typed["value"]
		}
		if attributes["sidecar.decided_by"] == nil || attributes["sidecar.body.approver_member_id"] != nil ||
			(attributes["sidecar.note"] != nil) != current.note {
			t.Fatalf("kind %s's otel attributes %v", current.kind, attributes)
		}
	}
	if automatic["auto_verdict"].(map[string]any)["model"] != SafetyModelPromptGuard86M {
		t.Fatalf("the decision's model %v", automatic["auto_verdict"])
	}

	event := recordExportOcsf(auth, entryOf(RecordKindApprovalDecision), person)
	if actor := event["actor"].(map[string]any); actor["user"] == nil || actor["app_name"] != nil || event["message"] != nil {
		t.Fatalf("a person's decision's actor %v", actor)
	}
	if unmapped := event["unmapped"].(map[string]any); unmapped["decided_by"] != nil || unmapped["approver_member_id"] == nil {
		t.Fatalf("a person's decision's unmapped %v", unmapped)
	}
}
