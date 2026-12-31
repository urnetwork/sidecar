//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a view reads of a run's record once its person redacted a value of it (session_page_shown.go). Synthetic values only.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testShownMarker = "[REDACTED:redact:"

// A run sealed before the redaction reads with the value's marker, in a message, in a call's arguments and in what a program
// printed, and the record's own text stays as it is.
func TestSessionPageShowsARedactedValuesMarker(t *testing.T) {
	list := newTestRedactionList(t, nil, 71)
	value, other := testScrubToken("heron-", testScrubAlnum, 18, 72), testScrubToken("plover-", testScrubAlnum, 18, 73)
	pageOf := func() *SessionPage {
		page := &SessionPage{}
		for _, message := range []map[string]any{
			{"role": "user", "content": "use " + value + " and " + other},
			{"role": "assistant", "content": []any{map[string]any{"type": "toolCall", "arguments": map[string]any{"key": value}}}},
			{"role": "toolResult", "content": []any{map[string]any{"type": "text", "text": "it said\n" + value + "\n" + other}}},
		} {
			item, err := json.Marshal(map[string]any{"type": "message", "message": message})
			if err != nil {
				t.Fatal(err)
			}
			page.Nodes = append(page.Nodes, &SessionPageNode{Item: item})
		}
		// one whose text is not on this device
		page.Nodes = append(page.Nodes, &SessionPageNode{})
		return page
	}
	page := pageOf()
	if err := list.showPage(page); err != nil || page.RedactedCount != 0 {
		t.Fatalf("before any redaction: %v, %d told", err, page.RedactedCount)
	}
	for i, node := range page.Nodes[:3] {
		if !strings.Contains(string(node.Item), value) {
			t.Fatalf("before the redaction node %d reads %s", i, node.Item)
		}
	}
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	page = pageOf()
	if err := list.showPage(page); err != nil || page.RedactedCount != 1 {
		t.Fatalf("after the redaction: %v, %d told", err, page.RedactedCount)
	}
	for i, node := range page.Nodes[:3] {
		if text := string(node.Item); strings.Contains(text, value) || !strings.Contains(text, testShownMarker) || node.Invalid != "" ||
			strings.Contains(string(pageOf().Nodes[i].Item), other) != strings.Contains(text, other) {
			t.Errorf("node %d reads %s, invalid %q", i, text, node.Invalid)
		}
	}
	if away := page.Nodes[3]; len(away.Item) != 0 || away.Invalid != "" {
		t.Errorf("a text that is not here reads %+v", away)
	}
}

// A long output is read by ranges, and whichever way they cut it no range shows a piece of the value: read one after another
// they are the text with its markers.
func TestSessionPartShowsARedactedValuesMarker(t *testing.T) {
	list := newTestRedactionList(t, nil, 74)
	value := testScrubToken("heron-", testScrubAlnum, 26, 75)
	whole := strings.Repeat("a line of the output\n", 9) + value + "\n" + strings.Repeat("and more of it\n", 7) + value + value[:20] + "\nend\n"
	// at most a few bytes at a time, as a part's own bound cuts a long read
	read := func(offset int64, count int) ([]byte, error) {
		return []byte(whole[offset:min(offset+int64(min(count, 17)), int64(len(whole)))]), nil
	}
	rangeOf := func(offset int, count int) *SessionPartRange {
		t.Helper()
		part := &SessionPartRange{Offset: int64(offset), Data: []byte(whole[offset:min(offset+count, len(whole))]), Size: int64(len(whole))}
		if err := list.showPart(part, read); err != nil {
			t.Fatal(err)
		}
		return part
	}
	if part := rangeOf(0, len(whole)); string(part.Data) != whole || part.Count != 0 {
		t.Fatalf("before the redaction the output reads %q", part.Data)
	}
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	marker := string(rangeOf(strings.Index(whole, value), len(value)).Data)
	if !strings.HasPrefix(marker, testShownMarker) {
		t.Fatalf("the value reads %q", marker)
	}
	want := strings.ReplaceAll(whole, value, marker)
	for count := 1; count <= len(whole); count++ {
		shown := strings.Builder{}
		for at := 0; at < len(whole); {
			part := rangeOf(at, count)
			shown.Write(part.Data)
			taken := int(part.Count)
			if taken == 0 {
				taken = len(part.Data)
			}
			if taken < 1 {
				t.Fatalf("a range of %d at %d is of nothing", count, at)
			}
			at += taken
		}
		if shown.String() != want {
			t.Fatalf("read by %d bytes the output is %q, want %q", count, shown.String(), want)
		}
	}
	// a range from the end, or from anywhere, can begin inside the value
	for _, inside := range []int{1, len(value) / 2, len(value) - 1} {
		if part := rangeOf(strings.Index(whole, value)+inside, 40); !strings.HasPrefix(string(part.Data), marker+"\n") || strings.Contains(string(part.Data), value[inside:]) {
			t.Errorf("from byte %d of the value on the output reads %q", inside, part.Data)
		}
	}
}

// The log of a link to another device lets go of the value too, with what waits on the person and the plan, and the thread
// that reads it starts again. What can't be checked is withheld.
func TestHarnessLinkLogMasksARedactedValue(t *testing.T) {
	list := newTestRedactionList(t, nil, 76)
	value := testScrubToken("heron-", testScrubAlnum, 18, 77)
	agentId, runId := NewId(), NewId()
	log := NewHarnessLinkLog(agentId, true, nil)
	add := func(seq uint64, fields map[string]any) {
		t.Helper()
		fields["agent"], fields["seq"] = agentId, seq
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		event := &HarnessEvent{}
		if err := json.Unmarshal(encoded, event); err != nil {
			t.Fatal(err)
		}
		log.Add(event)
	}
	add(1, map[string]any{"type": HarnessEventAgentStart})
	add(2, map[string]any{"type": HarnessEventWorkUpdate, "run": runId, "revision": 1, "work": map[string]any{"revision": 1, "goal": "use " + value}})
	add(3, map[string]any{"type": HarnessEventApprovalPending, "approvalId": "an-id", "text": "send " + value})
	add(4, map[string]any{"type": HarnessEventMessageUpdate, "assistantMessageEvent": map[string]any{"type": "text_delta", "delta": value}})
	add(5, map[string]any{"type": HarnessEventMessageEnd, "entry": "00000001", "message": map[string]any{"role": "assistant", "content": "it is " + value}})
	read := func() string {
		t.Helper()
		start := log.Start()
		events, err := log.ViewEvents(t.Context(), start.After, 0)
		if err != nil {
			t.Fatal(err)
		}
		work, err := json.Marshal(log.Work().Update)
		if err != nil {
			t.Fatal(err)
		}
		standing := log.view.standingTo(agentId, 5)
		if len(standing) != 2 {
			t.Fatalf("%d events hold still", len(standing))
		}
		return fmt.Sprintf("%s\n%s\n%s", events.Events, standing, work)
	}
	if before := read(); strings.Count(before, value) != 7 {
		t.Fatalf("before the redaction the link's thread reads %s", before)
	}
	started := log.Start()
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	log.Redact(list.shownEvent)
	if again, err := log.ViewEvents(t.Context(), 5, 0); err != nil || !again.Gap || len(again.Events) != 0 {
		t.Fatalf("the thread of the link is not started again: %+v, %v", again, err)
	}
	if after := read(); strings.Contains(after, value) || strings.Count(after, testShownMarker) != 6 || !strings.Contains(after, "00000001") {
		t.Fatalf("after the redaction the link's thread reads %s", after)
	}
	if start := log.Start(); start.RestartCount != started.RestartCount+1 {
		t.Fatalf("the thread starts for the %d. time, want the %d.", start.RestartCount, started.RestartCount+1)
	}
	log.Redact(func(event *HarnessEvent) *HarnessEvent { return nil })
	if after := read(); strings.Contains(after, testShownMarker) || strings.Contains(after, "it is") || log.Work().IsKnown {
		t.Fatalf("with nothing to check it by the link's thread reads %s", after)
	}
}
