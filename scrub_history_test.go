//go:build !ios_extension && !sidecar_http

// Local previews and detached exports (SCRUB-4, SCRUB-7 and SCRUB-18).
// The fixtures keep the original bytes and disclose no real credential.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The question counts each run and each thread once, however many entries or versions hold the value, and shows a sample of
// a longer value's places only past the most a sample holds (§37.12's count and any rows; SCRUB-9).
func TestRedactionPreviewCountsRunsAndThreads(t *testing.T) {
	settings := DefaultScrubSettings()
	settings.SamplePlaceCount = 5
	value := []byte("violet-lantern")
	first, second, threadId := NewId(), NewId(), NewId()
	entries := []*RecordReadEntry{}
	add := func(kind RecordKind, runId []byte, body proto.Message) {
		data, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Body: data,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{TimeMillis: int64(len(entries)), Kind: uint32(kind), RunId: runId}}})
	}
	blob := &protocol.BlobBody{Content: value}
	add(RecordKindBlob, first.Bytes(), blob)
	add(RecordKindBlob, first.Bytes(), blob)
	add(RecordKindBlob, second.Bytes(), blob)
	add(RecordKindThread, nil, &protocol.ThreadBody{ThreadId: threadId.Bytes(), Why: string(value)})
	add(RecordKindThread, nil, &protocol.ThreadBody{ThreadId: threadId.Bytes(), Why: string(value), Title: "again"})
	look := func() *RedactionPreview {
		t.Helper()
		preview := &RedactionPreview{}
		if err := preview.scanHistory(t.Context(), value, settings, func(_ context.Context, from, limit int) ([]*RecordReadEntry, int, error) {
			return entries[from:min(len(entries), from+limit)], len(entries), nil
		}, nil); err != nil {
			t.Fatal(err)
		}
		return preview
	}
	preview := look()
	preview.MemoryCount = 2
	if found := preview.Found(); found != "Found in 5 places: 2 runs, 2 memory entries, 1 thread." || preview.PlaceCount != 5 || preview.Sample || len(preview.Places) != 0 {
		t.Errorf("the question says %q of %+v", found, preview)
	}
	add(RecordKindBlob, nil, blob)
	if preview = look(); preview.Found() != "Found in 4 places: 2 runs, 1 thread, 1 other record." || !preview.Sample || len(preview.Places) != settings.SamplePlaceCount {
		t.Errorf("past a sample the question says %q of %+v", preview.Found(), preview)
	}
	if found := (&RedactionPreview{}).Found(); found != "Found in 0 places." {
		t.Errorf("a string found nowhere reads %q", found)
	}
}

// Paged reads see the same value in separate places. A disclosure with a
// restrictive filter or one before the first match is not a possible copy.
func TestScrubHistoryPreview(t *testing.T) {
	settings := DefaultScrubSettings()
	settings.HistoryPageCount = 2
	settings.SamplePlaceCount = 1
	value := []byte("violet")
	run := bytes.Repeat([]byte{4}, 16)
	row := func(kind RecordKind, at int64, body proto.Message) *RecordReadEntry {
		data, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{TimeMillis: at, Kind: uint32(kind), RunId: run}}, Body: data}
	}
	disclosure := func(at int64, until int64) *RecordReadEntry {
		return row(RecordKindDisclosure, at, &protocol.DisclosureBody{Act: RecordDisclosureActExport, Format: uint32(RecordExportFormatJsonl), Bodies: true, UntilMillis: until, RunId: run, Kinds: []uint32{uint32(RecordKindBlob)}})
	}
	prior := disclosure(6, 5)
	entries := []*RecordReadEntry{disclosure(1, 0), row(RecordKindBlob, 2, &protocol.BlobBody{Content: value}), row(RecordKindBlob, 3, &protocol.BlobBody{Content: value}), disclosure(4, 2), prior}
	page := func(_ context.Context, from, limit int) ([]*RecordReadEntry, int, error) {
		return entries[from:min(len(entries), from+limit)], len(entries), nil
	}
	preview := &RedactionPreview{Sample: true}
	if err := preview.scanHistory(t.Context(), value, settings, page, nil); err != nil {
		t.Fatal(err)
	}
	if !preview.PlacesCounted || preview.PlaceCount != 2 || preview.RunCount != 1 || len(preview.Places) != 1 || len(preview.Exports) != 1 || preview.Exports[0].DisclosureId != prior.EntryId {
		t.Fatalf("wrong local coverage %+v", preview)
	}
	if data, err := json.Marshal(preview); err != nil || bytes.Contains(data, value) {
		t.Fatal("preview exposed a query")
	}
	if found := preview.Found(); found != "Found in 2 places: 1 run, 1 export." {
		t.Errorf("the question says %q", found)
	}
	entries[1].Body = nil
	entries[2].State = RecordEntryErased
	preview = &RedactionPreview{}
	if err := preview.scanHistory(t.Context(), value, settings, page, nil); err != nil || preview.PlacesCounted || preview.PlaceCount != 0 {
		t.Fatal("missing body read as complete", err)
	}
}

// A change takes the hash of its new bytes and drops opaque reasoning.
// A value escaped by JSON is still matched after decoding.
func TestScrubHistoryHashAndReasoning(t *testing.T) {
	list, err := NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	value := []byte("synthetic violet")
	if _, err := list.Redact(value); err != nil {
		t.Fatal(err)
	}
	projection := scrubHistory{RedactionList: list}
	body, err := proto.Marshal(&protocol.BlobBody{Content: value, Size: uint64(len(value))})
	if err != nil {
		t.Fatal(err)
	}
	fields, n, err := projection.projectHistoryFields(RecordKindBlob, body)
	if err != nil || n == 0 || fields["redacted"] != true {
		t.Fatal("missing blob projection", err)
	}
	content, err := hex.DecodeString(fields["content"].(string))
	if err != nil || bytes.Contains(content, value) || !bytes.Contains(content, []byte("[REDACTED:redact:")) {
		t.Fatal("unsafe content")
	}
	sum := sha256.Sum256(content)
	if fields["sha256"] != hex.EncodeToString(sum[:]) || fields["size"] != uint64(len(content)) || !bytes.Contains(body, value) {
		t.Fatal("changed original or stale hash")
	}
	raw := []byte(`{"message":"synthetic \u0076iolet","encrypted_reasoning":"opaque copy"}`)
	out, count, err := projection.projectHistoryJson(raw)
	if err != nil || count != 2 || bytes.Contains(out, []byte("opaque")) || !bytes.Contains(out, []byte("[REDACTED:redact:")) {
		t.Fatal("unsafe session export", err)
	}
}

// The label at the call, even if the provider now has a different policy.
func TestScrubHistoryCaveats(t *testing.T) {
	entry := &RedactionEntry{Class: ScrubClassVendor}
	for _, label := range []string{"local", "A1", "A2", "AP", "none"} {
		entry.SentTo = append(entry.SentTo, RedactionSentTo{Kind: "model", Label: label})
	}
	entry.SentTo = append(entry.SentTo, RedactionSentTo{Kind: RedactionSentToPush, Provider: "example.test"}, *RedactionSentToOwnModel("claude", NewId(), 7))
	got := entry.Caveats()
	if len(got) != 4 || !strings.Contains(got[0].Notice, "platform") || !strings.Contains(got[1].Notice, "logs") || !strings.Contains(got[2].Notice, "clones") || !got[2].Rotate ||
		!strings.Contains(got[3].Notice, "logs") || got[3].Sent.Provider != "Anthropic" || got[3].Sent.Model != "Claude Code" || !got[3].Rotate {
		t.Fatal("wrong caveats", got)
	}
}

// A local question card can itself hold an earlier occurrence.
func TestScrubHistoryCard(t *testing.T) {
	list, err := NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(bytes.NewReader(bytes.Repeat([]byte{73}, redactKeyByteCount)))
	if err != nil {
		t.Fatal(err)
	}
	redactor.SetList(list, func() bool { return true })
	value := "purple"
	token := testScrubToken("ghp_", testScrubAlnum, 36, 255)
	redactor.Redact([]byte(value + " and " + token))
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 || !strings.Contains(view.Entries[0].Surroundings, value) {
		t.Fatal("missing card fixture", err)
	}
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	view, err = list.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range view.Entries {
		if strings.Contains(entry.Surroundings, value) {
			t.Fatal("an earlier question retained the later value")
		}
	}
}

// An ambiguous session opening must not leak a hidden first value on a
// decoder's last-key-wins path. Numbers also carry short human inputs.
func TestScrubHistoryJsonKeysAndNumbers(t *testing.T) {
	list, err := NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Redact([]byte("456789")); err != nil {
		t.Fatal(err)
	}
	projection := scrubHistory{RedactionList: list}
	raw := []byte(`{"item":{"message":"456789","\u006dessage":"safe"}}`)
	if _, _, err := projection.projectHistoryJson(raw); err == nil {
		t.Fatal("an ambiguous opening was accepted")
	}
	raw = []byte(`{"item":[456789,4567890,987650,false,null,{"456789":"safe"}]}`)
	out, n, err := projection.projectHistoryJson(raw)
	if err != nil || n != 3 || !json.Valid(out) || bytes.Count(out, []byte("[REDACTED:")) != 3 ||
		!bytes.Contains(out, []byte(",987650,false,null,")) {
		t.Fatal("a numeric echo or object key escaped the list, or another literal changed")
	}
}

// A memory read preceding the person's decision cannot create an ask.
// An earlier Keep is effective only until a later redaction or logout.
func TestScrubDetachedMemory(t *testing.T) {
	list := newTestRedactionList(t, nil, 108)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	value := testScrubToken("ghp_", testScrubAlnum, 36, 109)
	text := []byte("checked " + value)
	original := bytes.Clone(text)
	check := func(hidden bool) {
		t.Helper()
		clean, n, err := redactor.projectDetached(text)
		if err != nil || !bytes.Equal(text, original) || hidden != (n == 1) || hidden == bytes.Contains(clean, []byte(value)) ||
			hidden != bytes.Contains(clean, []byte("[REDACTED:")) {
			t.Fatal("wrong detached projection")
		}
	}
	check(true)
	view, err := list.List()
	if err != nil || len(view.Entries) != 0 || len(view.Asks) != 0 {
		t.Fatal("read recorded a new sighting")
	}
	redactor.Redact(text)
	view, err = list.List()
	if err != nil || len(view.Entries) != 1 {
		t.Fatal("missing question")
	}
	check(true)
	if _, err := list.Decide([]*RedactionDecision{{EntryId: view.Entries[0].Id, Answer: RedactionAnswerKeep}}); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	check(true)
	refused := func() {
		t.Helper()
		if clean, n, err := redactor.projectDetached(text); clean != nil || n != 0 || err == nil {
			t.Fatal("read without a current personal list")
		}
	}
	eligible := true
	redactor.SetList(list, func() bool {
		was := eligible
		eligible = false
		return was
	})
	refused()
	redactor.SetList(nil, nil)
	refused()
	redactor.SetList(newTestRedactionList(t, &testRedactionListStore{fail: ErrSidecarStoreLocked}, 110), func() bool { return true })
	refused()
}

// An earlier redaction can be encoded, or already have replaced a choice
// before the journal was sealed. Reading never starts a new sighting.
func TestScrubDetachedMarker(t *testing.T) {
	redactor := newTestRedactor(t)
	list := newTestRedactionList(t, nil, 111)
	redactor.SetList(list, func() bool { return true })
	for _, spelling := range []string{
		"[REDACTED]",
		"choose [REDACTED:token]",
		"[REDACTED:token:1234abcd]",
		"[REDACTED:list-unavailable]",
		"%5BREDACTED%3Atoken%5D",
		"\\u005bREDACTED\\u005d",
		"&#91;REDACTED:token&#93;",
		hex.EncodeToString([]byte("[REDACTED]")),
		base64.RawStdEncoding.EncodeToString([]byte("[REDACTED]")),
		base64.StdEncoding.EncodeToString([]byte("%5BREDACTED%3Atoken%5D")),
	} {
		if !redactor.unsafeDetachedMarker([]byte(spelling)) {
			t.Fatalf("accepted masked choice %q", spelling)
		}
	}
	plain := []byte("Choose the blue folder")
	if redactor.unsafeDetachedMarker(plain) ||
		redactor.unsafeDetachedMarker([]byte(base64.StdEncoding.EncodeToString(plain))) {
		t.Fatal("refused an unchanged choice")
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 0 || len(view.Asks) != 0 {
		t.Fatal("recorded a question during recovery")
	}
	refused := func() {
		t.Helper()
		if !redactor.unsafeDetachedMarker(plain) {
			t.Fatal("accepted a choice without a current personal list")
		}
	}
	eligible := true
	redactor.SetList(list, func() bool {
		was := eligible
		eligible = false
		return was
	})
	refused()
	redactor.SetList(nil, nil)
	refused()
	redactor.SetList(list, func() bool { return false })
	refused()
	redactor.SetList(newTestRedactionList(t, &testRedactionListStore{fail: ErrSidecarStoreLocked}, 112), func() bool { return true })
	refused()
	settings := DefaultScrubSettings()
	settings.DecodeByteMultiple = 1
	encoded := base64.StdEncoding.EncodeToString([]byte("%5BREDACTED%3Atoken%5D"))
	limited, err := NewRedactionList(&RedactionListArgs{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	redactor.SetList(limited, func() bool { return true })
	if !redactor.unsafeDetachedMarker([]byte(encoded)) {
		t.Fatal("accepted a partial decode")
	}
	redactor = nil
	refused()
}

// A packet names the entries it carries, so it is a possible copy only of a
// value one of them holds (SCRUB-15). Its recipient is shown less the value.
func TestScrubHistoryPackets(t *testing.T) {
	value := []byte("violet")
	row := func(kind RecordKind, at int64, body proto.Message) *RecordReadEntry {
		t.Helper()
		data, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{TimeMillis: at, Kind: uint32(kind)}}, Body: data}
	}
	packet := func(act uint32, at int64, recipient string, entries ...*RecordReadEntry) *RecordReadEntry {
		body := &protocol.DisclosureBody{Act: act, Recipient: recipient}
		for _, entry := range entries {
			body.EntryIds = append(body.EntryIds, entry.EntryId.Bytes())
		}
		return row(RecordKindDisclosure, at, body)
	}
	held := row(RecordKindBlob, 1, &protocol.BlobBody{Content: value})
	other := row(RecordKindBlob, 2, &protocol.BlobBody{Content: []byte("green")})
	sent, opened := packet(RecordDisclosureActPacket, 3, "Ben", other, held), packet(RecordDisclosureActOpening, 4, "the violet desk", held)
	entries := []*RecordReadEntry{held, other, sent, opened, packet(RecordDisclosureActPacket, 5, "Kai", other)}
	preview := &RedactionPreview{}
	if err := preview.scanHistory(t.Context(), value, DefaultScrubSettings(), func(_ context.Context, from, limit int) ([]*RecordReadEntry, int, error) {
		return entries[from:min(len(entries), from+limit)], len(entries), nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if len(preview.Exports) != 2 {
		t.Fatalf("named %d packets, want the two that hold the value", len(preview.Exports))
	}
	first, second := preview.Exports[0], preview.Exports[1]
	if first.DisclosureId != sent.EntryId || first.Act != RecordDisclosureActPacket || first.Recipient != "Ben" || first.AtMs != 3 || first.Format != 0 {
		t.Errorf("the packet is named %+v", first)
	}
	if second.DisclosureId != opened.EntryId || second.Act != RecordDisclosureActOpening || strings.Contains(second.Recipient, string(value)) || !strings.Contains(second.Recipient, "[REDACTED:") {
		t.Errorf("the opening is named %+v", second)
	}
}
