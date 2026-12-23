//go:build !js && !ios_extension && !sidecar_http

// Synthetic local projections exercise the archive choice separately from model access. All
// fixtures use the real Pi decoder, member scans, bounded staging and final release path.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A checked session node as the session reader hands it to the projection.
func testProgramHistoryMessage(t *testing.T, writer Id, seq uint64, message *HarnessPiMessage) *SessionReadNode {
	t.Helper()
	now := testAgentxWrittenTime()
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, message)
	entry.object.set("links", []string{"private-file-link"})
	entry.object.set("signed", map[string]string{"proof": "nested-signed-opening"})
	data, err := entry.Json()
	if err != nil {
		t.Fatal(err)
	}
	return &SessionReadNode{EntryId: NewId(), WriterSidecarId: writer, Seq: seq, TimeMillis: now.UnixMilli(), Source: RecordSourceObserved,
		Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Type: uint32(SessionNodeMessage), Item: data}}
}

// The review and file agree on omissions, lineage and one individual image. Neither the original
// proof, tool details, private words nor the binary leaks into the model's projection.
func TestProgramHistorySelection(t *testing.T) {
	world := newTestProgramEditor(t)
	writer, runId := NewId(), NewId()
	now := testAgentxWrittenTime().UnixMilli()
	binary := []byte("\x89PNG\r\n\x1a\nsynthetic image")
	first := testProgramHistoryMessage(t, writer, 1, NewHarnessPiUserMessage("weekly personal code synthetic editor credential", []*HarnessPiBlock{NewHarnessPiImageBlock(binary, "image/png")}, now))
	second := testProgramHistoryMessage(t, writer, 2, NewHarnessPiToolResultMessage("query", "web_search", []*HarnessPiBlock{NewHarnessPiTextBlock("withheld web answer")}, json.RawMessage(`{"proof":"tool-detail"}`), false, now))
	second.Body.ParentNodeId = first.Body.NodeId
	original := bytes.Clone(first.Body.Item)
	first.Untrusted = true
	run := &RunFile{RunId: runId, NativeHarness: true}
	candidate := &programHistoryRun{agent: "alpha", runId: runId, first: 1}
	view := &SessionRunView{RunId: runId, Nodes: []*SessionReadNode{second, first}}
	world.controller.history = func(ctx context.Context, review *programExportReview) (*programHistorySet, error) {
		matcher, err := review.matcher()
		if err != nil {
			return nil, err
		}
		defer clearProgramExportMatcher(matcher)
		scan := &programHistoryScan{matcher: matcher, project: world.controller.project, remaining: review.limits.matchMaxCount, bytes: review.limits.definitionMaxByteCount, nodes: review.settings.EntryMaxCount}
		projected := &programHistorySet{disclose: world.history.disclose}
		if err := scan.addRun(ctx, projected, candidate, run, view, writer, first.EntryId); err != nil {
			return nil, err
		}
		return projected, nil
	}
	args := &ProgramExportArgs{ProgramId: world.args.ProgramId, History: true}
	initial, err := world.controller.Review(t.Context(), args, true)
	if err != nil || len(initial.Binary) != 1 || initial.Binary[0].Included || initial.Binary[0].Type != "image/png" ||
		initial.Binary[0].Size != int64(len(binary)) || initial.RemovedCount != 2 || len(world.receipts) != 0 {
		t.Fatalf("initial selection %+v %v", initial, err)
	}
	var before bytes.Buffer
	if _, err := world.controller.Export(t.Context(), initial.ReviewId, &before, true); err != nil {
		t.Fatal(err)
	}
	excluded := testAgentxWrittenTar(t, before.Bytes())
	if bytes.Contains(excluded, binary) {
		t.Fatal("unreviewed binary in first file")
	}
	args.Binary = []string{"unknown"}
	if _, err := world.controller.Review(t.Context(), args, true); err == nil {
		t.Fatal("unknown file choice accepted")
	}
	args.Binary = []string{initial.Binary[0].Id, initial.Binary[0].Id}
	if _, err := world.controller.Review(t.Context(), args, true); err == nil {
		t.Fatal("repeated file choice accepted")
	}
	args.Binary = args.Binary[:1]
	final, err := world.controller.Review(t.Context(), args, true)
	if err != nil || len(final.Binary) != 1 || !final.Binary[0].Included {
		t.Fatalf("individual review %+v %v", final, err)
	}
	var after bytes.Buffer
	if _, err := world.controller.Export(t.Context(), final.ReviewId, &after, true); err != nil {
		t.Fatal(err)
	}
	included := testAgentxWrittenTar(t, after.Bytes())
	if !bytes.Contains(included, binary) || !bytes.Contains(included, []byte(fmt.Sprintf("files/%x", sha256.Sum256(binary)))) {
		t.Fatal("selected file did not carry its reviewed bytes")
	}
	for _, raw := range [][]byte{included, excluded} {
		for _, word := range []string{"withheld web answer", "private-file-link", "nested-signed-opening", "[REDACTED:", "c0ffee01", "tool-detail", "personal code", "synthetic editor credential"} {
			if bytes.Contains(raw, []byte(word)) {
				t.Fatalf("archive retained %q", word)
			}
		}
		for _, required := range []string{"weekly [removed] [removed]", "[web search stub]", "untrusted", "sessions/alpha.jsonl",
			fmt.Sprintf(`"parentId":"%s"`, programHistoryId(runId, recordIdOf(first.Body.NodeId)))} {
			if !bytes.Contains(raw, []byte(required)) {
				t.Fatalf("missing %q", required)
			}
		}
	}
	if !bytes.Equal(original, first.Body.Item) {
		t.Fatal("signed source was changed")
	}
	if len(world.receipts[runId]) != 4 {
		t.Fatal("unexpected disclosure cardinality")
	}
	pending, err := world.controller.Review(t.Context(), args, true)
	if err != nil {
		t.Fatal(err)
	}
	second.Body.Marks = uint32(HarnessMarkPrivate)
	var revoked bytes.Buffer
	if _, err := world.controller.Export(t.Context(), pending.ReviewId, &revoked, true); err == nil || revoked.Len() != 0 || len(world.receipts[runId]) != 4 {
		t.Fatal("new private mark was ignored")
	}
}

// A time-of-review change to text, taint, scope or the ability to record must stop delivery.
func TestProgramHistoryReleaseRechecks(t *testing.T) {
	for _, change := range []string{"removed", "words", "taint", "version", "receipt", "expiry"} {
		testProgramHistoryReleaseChange(t, change)
	}
}

// Review a fresh history, then change one input before the writer sees the release.
func testProgramHistoryReleaseChange(t *testing.T, change string) {
	t.Helper()
	world := newTestProgramEditor(t)
	args := &ProgramExportArgs{ProgramId: world.args.ProgramId, History: true}
	sheet, err := world.controller.Review(t.Context(), args, true)
	if err != nil {
		t.Fatal(err)
	}
	switch change {
	case "removed":
		world.history.nodes = world.history.nodes[1:]
	case "words":
		world.history.nodes[0].word.Text = "changed"
	case "taint":
		world.history.nodes[0].word.Untrusted = false
	case "version":
		world.versions[args.ProgramId].version = NewId()
	case "receipt":
		world.history.disclose = nil
	case "expiry":
		world.fixture.clock.Advance(world.fixture.host.settings.Program.ReviewTtl)
	}
	var out bytes.Buffer
	if result, err := world.controller.Export(t.Context(), sheet.ReviewId, &out, true); result != nil || err == nil || out.Len() != 0 || len(world.receipts) != 0 {
		t.Fatalf("published after %s", change)
	}
}

// The agent session is a single file and header even with multiple runs. Reused node ids must not
// join the runs, and the digest in the file path must be that of the projected text.
func TestProgramHistoryMultipleRuns(t *testing.T) {
	world := newTestProgramEditor(t)
	text := []byte("shown [removed]")
	world.history.nodes[0].files = []programHistoryFile{{data: text}}
	world.history.nodes[1].word.Agent = "alpha"
	id := NewId()
	for _, node := range world.history.nodes {
		node.word.Id = programHistoryId(node.runId, id)
	}
	sheet, err := world.controller.Review(t.Context(), &ProgramExportArgs{ProgramId: world.args.ProgramId, History: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := world.controller.Export(t.Context(), sheet.ReviewId, &out, true); err != nil {
		t.Fatal(err)
	}
	raw := string(testAgentxWrittenTar(t, out.Bytes()))
	if strings.Count(raw, `"type":"session"`) != 1 || strings.Count(raw, `"parentId":null`) != 2 ||
		!strings.Contains(raw, fmt.Sprintf("files/%x", sha256.Sum256(text))) || len(world.receipts) != 2 {
		t.Fatal("run boundaries, content address or disclosure lost")
	}
}

// The record of what leaves is in the person's vault before the file's first byte. Where the vault does not take it, no
// byte leaves and the person reads why and that they may ask again, in words that carry nothing of the store's answer.
func TestProgramExportSaysItsRecordDidNotLand(t *testing.T) {
	world := newTestProgramEditor(t)
	args, land, busy := &ProgramExportArgs{ProgramId: world.args.ProgramId, History: true}, world.history.disclose, true
	world.history.disclose = func(ctx context.Context, runId Id, ids []Id) error {
		if busy {
			return &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED}
		}
		return land(ctx, runId, ids)
	}
	export := func() (string, error) {
		sheet, err := world.controller.Review(t.Context(), args, true)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		_, err = world.controller.Export(t.Context(), sheet.ReviewId, &out, true)
		return out.String(), err
	}
	if out, err := export(); out != "" || err == nil || !strings.HasSuffix(err.Error(), ": "+string(errProgramExportRecord)) || strings.Contains(err.Error(), "429") {
		t.Fatalf("an export whose record did not land wrote %d bytes: %v", len(out), err)
	}
	busy = false
	if out, err := export(); out == "" || err != nil {
		t.Fatalf("the export asked for again wrote %d bytes: %v", len(out), err)
	}
}
