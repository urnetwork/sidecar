//go:build !ios_extension && !sidecar_http

// Where a string already went, by what a local vault holds of an attached session and of a local model's (DESIGN-COMPUTE
// §37.10, §37.13). Synthetic entries alone.
package sidecar

import (
	"context"
	"encoding/hex"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A string an attached session held was read by its harness's own model, unless the gateway's calls name the model; one
// only a local model met never left; and one whose record cannot say so claims nothing.
func TestScrubHistorySaysWhereItWent(t *testing.T) {
	const query = "violet lantern"
	type held struct {
		kind RecordKind
		body proto.Message
	}
	node := NewId()
	item := func(role, content string) *protocol.SessionEntryBody {
		return &protocol.SessionEntryBody{NodeId: node.Bytes(), Item: []byte(`{"type":"message","message":{"role":"` + role + `","content":` + content + `}}`)}
	}
	call := func(route string, context *protocol.CallContext) held {
		return held{kind: RecordKindModelCall, body: &protocol.ModelCallBody{Route: route, Provider: "synthetic", Model: "model", Context: context}}
	}
	session := held{kind: RecordKindContext, body: &protocol.ContextBody{Stage: 1, Harness: "claude"}}
	transcript := held{kind: RecordKindTranscript, body: &protocol.TranscriptBody{Lines: []byte(`{"text":"` + query + `"}` + "\n")}}
	printed := held{kind: RecordKindSessionEntry, body: item("toolResult", `[{"type":"text","text":"`+query+`"}]`)}
	reads := &protocol.CallContext{InputNodeId: node.Bytes(), Exact: true}
	for _, test := range []struct {
		name    string
		entries []held
		// the destination named, empty for none
		sentTo    string
		neverLeft bool
	}{
		{name: "attached", entries: []held{session, transcript}, sentTo: "Claude Code"},
		{name: "attached before its context is read", entries: []held{transcript, session}, sentTo: "Claude Code"},
		{name: "attached with no harness named", entries: []held{transcript}},
		{name: "a prompt of an attached session", entries: []held{{kind: RecordKindContext, body: &protocol.ContextBody{Stage: 2, Harness: "codex", Prompts: []string{query}}}}, sentTo: "Codex"},
		{name: "behind the gateway", entries: []held{session, transcript, printed, call("direct", reads)}, sentTo: "model"},
		{name: "a local model's", entries: []held{printed, call("local", reads)}, neverLeft: true},
		{name: "a run of ur's own on a local model", entries: []held{
			{kind: RecordKindContext, body: &protocol.ContextBody{Stage: 2, Harness: HarnessRunHarnessName, Prompts: []string{query}}}, printed, call("local", reads)}, neverLeft: true},
		{name: "a run of ur's own on another", entries: []held{
			{kind: RecordKindContext, body: &protocol.ContextBody{Stage: 2, Harness: HarnessRunHarnessName, Prompts: []string{query}}}, printed, call("direct", reads)}, sentTo: "model"},
		{name: "a local model's words", entries: []held{{kind: RecordKindSessionEntry, body: item("assistant", `[{"type":"text","text":"`+query+`"}]`)}, call("local", reads)}, neverLeft: true},
		{name: "a tool call's arguments", entries: []held{{kind: RecordKindSessionEntry, body: item("assistant", `[{"type":"toolCall","name":"bash","arguments":{"command":"echo `+query+`"}}]`)}, call("local", reads)}},
		{name: "a local model's grade of its result", entries: []held{printed, {kind: RecordKindSessionEntry, body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(),
			Item: []byte(`{"type":"custom_message","customType":"` + harnessCompactionCustomType + `","content":"` + query + `","display":false}`)}}, call("local", reads)}, neverLeft: true},
		{name: "a file the person saved", entries: []held{{kind: RecordKindSessionEntry, body: &protocol.SessionEntryBody{NodeId: node.Bytes(),
			Item: []byte(`{"type":"custom_message","customType":"file_edit","content":"` + query + `","display":false}`)}}, call("local", reads)}},
		{name: "a run whose record misses a call", entries: []held{printed, call("local", reads), {kind: RecordKindCoverage, body: &protocol.Coverage{Gaps: []string{RecordCoverageGapMissedEvent}}}}},
		{name: "a run that kept other values back", entries: []held{printed, call("local", reads), {kind: RecordKindCoverage, body: &protocol.Coverage{Gaps: []string{RecordCoverageGapRedaction + ":3"}}}}, neverLeft: true},
		{name: "a run that kept values back and misses calls", entries: []held{printed, call("local", reads), {kind: RecordKindCoverage, body: &protocol.Coverage{Gaps: []string{RecordCoverageGapRedaction, RecordCoverageGapMissedEvent + ":2"}}}}},
		{name: "a run whose record is whole", entries: []held{printed, call("local", reads), {kind: RecordKindCoverage, body: &protocol.Coverage{}}}, neverLeft: true},
		{name: "a call whose context is not recorded", entries: []held{printed, call("direct", nil)}},
		{name: "a file a run wrote", entries: []held{{kind: RecordKindBlob, body: &protocol.BlobBody{Content: []byte(query)}}}},
		{name: "nowhere", entries: []held{session, call("local", reads)}},
	} {
		run := NewId()
		var entries []*RecordReadEntry
		for index, entry := range test.entries {
			encoded, err := proto.Marshal(entry.body)
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Body: encoded,
				Header: &StoredRecordHeader{Header: &protocol.RecordHeader{RunId: run.Bytes(), Kind: uint32(entry.kind), TimeMillis: int64(10 + index)}}})
		}
		preview := &RedactionPreview{}
		page := func(_ context.Context, from, limit int) ([]*RecordReadEntry, int, error) {
			return entries[from:min(len(entries), from+limit)], len(entries), nil
		}
		if err := preview.scanHistory(t.Context(), []byte(query), DefaultScrubSettings(), page, nil); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		sentTo := ""
		if len(preview.Caveats) == 1 {
			sentTo = preview.Caveats[0].Sent.Model
		}
		if sentTo != test.sentTo || 1 < len(preview.Caveats) || preview.NeverLeft != test.neverLeft || !preview.PlacesCounted {
			t.Errorf("%s: went to %+v, never left %t, counted %t", test.name, preview.Caveats, preview.NeverLeft, preview.PlacesCounted)
		}
	}
}

// What the capture notes of a listed value stands on its entry once a destination and run, a value the list does not know
// adds nothing, and a scan does not name the noted session again.
func TestRedactorNotesWhereListedValuesWent(t *testing.T) {
	list := newTestRedactionList(t, nil, 121)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	token := testScrubToken("ghp_", testScrubAlnum, 36, 122)
	text := []byte("the token is " + token)
	if ids := redactor.ListedIn(text); len(ids) != 0 {
		t.Fatalf("a value no one was asked about is listed: %v", ids)
	}
	redactor.Redact(text)
	run := NewId()
	for range 2 {
		redactor.NoteSent(redactor.ListedIn(text), RedactionSentToOwnModel("claude", run, 7))
		redactor.NoteSent(redactor.ListedIn(text), &RedactionSentTo{Kind: RedactionSentToPush, Provider: "git.example/acme/app", RunId: &run, AtMs: 9})
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 || len(view.Entries[0].SentTo) != 2 || view.Entries[0].SentTo[0].Model != "Claude Code" || view.Entries[0].SentTo[1].Kind != RedactionSentToPush {
		t.Fatalf("the list after its values went: %v", err)
	}
	preview, err := list.Preview([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	var entries []*RecordReadEntry
	for kind, body := range map[RecordKind]proto.Message{
		RecordKindContext: &protocol.ContextBody{Stage: 1, Harness: "claude"}, RecordKindTranscript: &protocol.TranscriptBody{Lines: text},
	} {
		encoded, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Body: encoded,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{RunId: run.Bytes(), Kind: uint32(kind), TimeMillis: 11}}})
	}
	page := func(_ context.Context, from, limit int) ([]*RecordReadEntry, int, error) {
		return entries[from:min(len(entries), from+limit)], len(entries), nil
	}
	if err := preview.scanHistory(t.Context(), []byte(token), DefaultScrubSettings(), page, nil); err != nil || len(preview.Caveats) != 2 {
		t.Fatalf("the noted session is named %d times: %v", len(preview.Caveats)-1, err)
	}
	decided, err := list.Decide([]*RedactionDecision{{EntryId: view.Entries[0].Id, Answer: RedactionAnswerRedact}})
	if err != nil || len(decided.Caveats) != 2 || !decided.Caveats[0].Rotate {
		t.Fatalf("the person's answer says where the value had gone: %+v, %v", decided, err)
	}
}

// Two devices listed one value before they shared a key, so it stands under two, each entry with what its own device
// sent it to. The preview and the redaction name every destination of both, each once.
func TestRedactionNamesWhereEveryDeviceSentAValue(t *testing.T) {
	list := newTestRedactionList(t, &testRedactionListStore{}, 11)
	value := []byte("the violet lantern of the boathouse")
	if _, err := list.Redact(value); err != nil {
		t.Fatal(err)
	}
	if err := list.Rotate(); err != nil {
		t.Fatal(err)
	}
	run := NewId()
	both := RedactionSentTo{Kind: RedactionSentToModel, Provider: "both", Model: "model", RunId: &run}
	perhaps := both
	perhaps.Possible = true
	func() {
		list.stateLock.Lock()
		defer list.stateLock.Unlock()
		first := list.lookupWithLock(value)
		epoch := list.newestWithLock()
		// the other device's entry, as a share of the two lists brings it
		second := &RedactionEntry{Id: hex.EncodeToString(redactionMac(epoch.Key, value)), Epoch: epoch.Epoch, Rule: first.Rule, Class: ScrubClassVendor, State: RedactionStateKept}
		first.SentTo = []RedactionSentTo{both, {Kind: RedactionSentToModel, Provider: "first", Model: "model"}}
		second.SentTo = []RedactionSentTo{perhaps, {Kind: RedactionSentToPush, Provider: "example.test"}}
		if first.Epoch == second.Epoch || !list.windowWithLock(second, value) {
			t.Fatal("the value is not under two keys")
		}
		list.entries[second.Id] = second
	}()
	preview, err := list.Preview(value)
	if err != nil {
		t.Fatal(err)
	}
	decided, err := list.Redact(value)
	if err != nil {
		t.Fatal(err)
	}
	for name, caveats := range map[string][]RedactionCaveat{"preview": preview.Caveats, "redaction": decided.Caveats} {
		sent := map[string]int{}
		for _, caveat := range caveats {
			sent[caveat.Sent.Provider] += 1
			if caveat.Sent.Provider == "both" && (caveat.Possible || !caveat.Rotate) {
				t.Errorf("the %s says of what one device knows: %+v", name, caveat)
			}
		}
		if len(caveats) != 3 || sent["both"] != 1 || sent["first"] != 1 || sent["example.test"] != 1 {
			t.Errorf("the %s names %v", name, sent)
		}
	}
}
