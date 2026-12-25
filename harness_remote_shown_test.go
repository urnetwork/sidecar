//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a watching device masks of another's run (harness_remote_shown.go).

import (
	"encoding/json"
	"strings"
	"testing"
)

// What one read of view brings, by type, agent and seq, and the whole of it as it stands.
func testHarnessRemoteRead(t *testing.T, view *harnessRemoteControlView) ([]*HarnessEvent, string) {
	t.Helper()
	raw, _, err := view.read()
	if err != nil {
		t.Fatal(err)
	}
	events, whole := []*HarnessEvent{}, ""
	for _, data := range raw {
		event := &HarnessEvent{}
		if err := json.Unmarshal(data, event); err != nil {
			t.Fatal(err)
		}
		events, whole = append(events, event), whole+string(data)+"\n"
	}
	return events, whole
}

// Dana's phone shows a run on her laptop. What she redacts, whichever device she did it on, the phone's own list masks in
// what the laptop sends and in what no surface has read, and each agent the phone showed is drawn again, under the seq it
// showed last. A closed control follows no list.
func TestHarnessRemoteViewsFollowTheirDevicesList(t *testing.T) {
	const value, later = "violet-lantern-door", "amber-lantern-gate"
	list := newTestRedactionList(t, &testRedactionListStore{}, 8)
	control := &HarnessRemoteControl{settings: DefaultHarnessSettings(), redactions: func() *RedactionList { return list }, views: map[Id]*harnessRemoteControlView{}}
	view := &harnessRemoteControlView{control: control, name: "enclave:studio", dialogs: map[string]*harnessRemoteDialog{}, questions: map[Id]*HarnessQuestionRequest{}, stop: func() {}}
	control.views[NewId()] = view
	agent := NewId().String()
	said := func(eventType HarnessEventType, seq uint64, text string) {
		t.Helper()
		encoded, err := json.Marshal(map[string]any{"type": eventType, "agent": agent, "enclave": view.name, "seq": seq,
			"message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": text}}}})
		if err != nil {
			t.Fatal(err)
		}
		event := &HarnessEvent{}
		if err := json.Unmarshal(encoded, event); err != nil {
			t.Fatal(err)
		}
		view.deliver(&HarnessRemoteSession{}, event)
	}
	said(HarnessEventMessageEnd, 1, "it opens with "+value)
	if events, whole := testHarnessRemoteRead(t, view); len(events) != 1 || !strings.Contains(whole, value) {
		t.Fatalf("before the redaction the view reads %s", whole)
	}
	said(HarnessEventMessageEnd, 2, "again, "+value)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	events, whole := testHarnessRemoteRead(t, view)
	if len(events) != 2 || events[0].Type != HarnessEventMessageEnd || events[1].Type != HarnessEventRedaction ||
		strings.Contains(whole, value) || !strings.Contains(whole, "[REDACTED:redact:") {
		t.Fatalf("at the redaction the view reads %s", whole)
	}
	if redraw := events[1]; redraw.Agent != agent || redraw.Enclave != view.name || redraw.Seq != 2 {
		t.Fatalf("the redraw is agent %s's on %s at %d", redraw.Agent, redraw.Enclave, redraw.Seq)
	}
	said(HarnessEventMessageEnd, 3, "and "+value)
	if events, whole := testHarnessRemoteRead(t, view); len(events) != 1 || strings.Contains(whole, value) {
		t.Fatalf("after the redaction the view reads %s", whole)
	}
	control.Close()
	if _, err := list.Redact([]byte(later)); err != nil {
		t.Fatal(err)
	}
	if len(list.redactedCallbacks) != 0 || len(view.events) != 0 {
		t.Fatalf("a closed control follows the list still: %d callbacks, %d events", len(list.redactedCallbacks), len(view.events))
	}
}
