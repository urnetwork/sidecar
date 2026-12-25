//go:build !ios_extension

// Fixtures for the link and turn rules shared by native and attached runs.
package sidecar

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A file can be named explicitly or by one unambiguous extension-bearing
// name. Spans are byte positions. Inputs excluded by the record never link.
func TestFileLinkMentionsAndCalls(t *testing.T) {
	device, agent := NewId(), NewId()
	names := &FileLinkIndex{}
	for _, name := range []string{"a/report.md", "b/report.md", "a/tax.md", "todo", ".git/config", ".ur-index/n/m"} {
		names.AddFolderFile(device, &FileName{Path: name, FileId: NewId(), Kind: "file"})
	}
	words := fileVisibleWords([]byte(`{"type":"message","message":{"role":"user","content":[{"type":"text","text":"Δ tax.md, report.md a/report.md todo @todo .git/config .ur-index/n/m"}]}}`))
	links := names.links(words, &agent, 256)
	if len(links) != 3 || links[0].Start != uint64(len("Δ ")) || links[0].Length != uint32(len("tax.md")) || links[0].Path != "a/tax.md" || links[1].Path != "a/report.md" || links[2].Path != "todo" || links[0].Who != 1 {
		t.Fatalf("mention links %v", links)
	}
	words = fileVisibleWords([]byte(`{"role":"assistant","content":[{"type":"thinking","thinking":"tax.md"},{"type":"toolCall","name":"read","arguments":{"path":"a/report.md"}},{"type":"tool_result","content":"tax.md"}]}`))
	links = names.links(words, &agent, 256)
	if len(links) != 1 || links[0].Kind != 1 || links[0].Who != 2 || !bytes.Equal(links[0].AgentId, agent[:]) || links[0].Length != 0 {
		t.Fatalf("agent activity %v", links)
	}
	call := &protocol.ToolCallBody{ToolName: "edit", Input: []byte(`{"path":"a/tax.md"}`), Paths: []string{"a/tax.md"}, Output: []byte("a/report.md")}
	names.LinkToolCall(call)
	if len(call.Links) != 1 || call.Links[0].Kind != 3 || call.Links[0].Who != 3 || call.Links[0].Path != "a/tax.md" {
		t.Fatalf("tool links %v", call.Links)
	}
	if err := RecordBodyValidate(RecordKindToolCall, call); err != nil {
		t.Fatal(err)
	}
	failed := &protocol.ToolCallBody{ToolName: "edit", Input: []byte(`{"path":"a/tax.md","command":"cat a/report.md"}`), Paths: []string{"a/tax.md"}, ExitCode: 1}
	names.LinkToolCall(failed)
	if len(failed.Links) != 1 || failed.Links[0].Kind != 1 || failed.Links[0].Path != "a/report.md" {
		t.Fatalf("links of a call that failed %v", failed.Links)
	}
	call.Links[0].Sha256 = []byte("not a digest")
	if err := RecordBodyValidate(RecordKindToolCall, call); err == nil {
		t.Fatal("short digest accepted")
	}
}

// A fork retains links by node identity, while changing its authority or
// stripping its hash can never change the rendered item.
func TestFileLinkScopeAndWireCaps(t *testing.T) {
	file, device := NewId(), NewId()
	held := &protocol.FileLink{Kind: 1, Who: 1, Where: 2, SidecarId: device.Bytes(), FileId: file.Bytes(), Written: "notes.md", Path: "dir/notes.md", Length: 8}
	key, ok := fileLinkIdentity(held)
	if !ok || key.id != file || key.scope.deviceId != device {
		t.Fatal("missing identity")
	}
	fork := proto.Clone(held).(*protocol.FileLink)
	if other, ok := fileLinkIdentity(fork); !ok || key != other {
		t.Fatal("copy changed identity")
	}
	fork.Where = 3
	if other, ok := fileLinkIdentity(fork); !ok || key == other {
		t.Fatal("reused file id confused authorities")
	}
	fork.RepoId = NewId().Bytes()
	if _, ok := fileLinkIdentity(fork); ok {
		t.Fatal("mixed address")
	}
	settings := DefaultRecordBodySettings()
	over := slices.Repeat([]*protocol.FileLink{held}, settings.FileLinkCount+1)
	if err := RecordBodyValidate(RecordKindToolCall, &protocol.ToolCallBody{Links: over}); err == nil {
		t.Fatal("oversize call")
	}
	if err := RecordBodyValidate(RecordKindTranscript, &protocol.TranscriptBody{Links: over}); err != nil {
		t.Fatal(err)
	}
	held.Path = strings.Repeat("p", settings.FileLinkPathByteCount+1)
	if err := RecordBodyValidate(RecordKindTranscript, &protocol.TranscriptBody{Links: over}); err == nil {
		t.Fatal("oversize path")
	}
}

// Two user lines in a single attached chunk lead distinct, deterministic
// turns, with no reasoning, no tool output and no team projection.
func TestFileLinkTranscriptTurns(t *testing.T) {
	device, run, entryId := NewId(), NewId(), NewId()
	index := &FileLinkIndex{}
	for _, name := range []string{"first.md", "second.md"} {
		index.AddFolderFile(device, &FileName{Path: name, FileId: NewId(), Kind: "file"})
	}
	body := &protocol.TranscriptBody{FirstLine: 1, LineCount: 3, Lines: []byte(`{"role":"user","content":"review first.md"}
{"role":"assistant","content":[{"type":"thinking","thinking":"omitted"},{"type":"text","text":"ready"}]}
{"role":"user","content":"update second.md"}
`)}
	index.LinkTranscript(body)
	if len(body.Links) != 2 {
		t.Fatalf("links %v", body.Links)
	}
	encoded, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	entry := &indexRecordEntry{entryId: entryId, header: &protocol.RecordHeader{RunId: run.Bytes(), Kind: uint32(RecordKindTranscript), TimeMillis: 1000}, body: encoded, version: 1}
	args := &indexRunCardArgs{logKind: protocol.RepoKind_REPO_KIND_VAULT, runId: run, entries: []*indexRecordEntry{entry}, erasedAtEpoch: func(*indexRecordEntry) bool { return false }, settings: DefaultIndexRecordSettings(), format: DefaultIndexFormatSettings()}
	card, _, err := searchRunCardOf(args)
	if err != nil || card == nil {
		t.Fatalf("card %v, %v", card, err)
	}
	docs, err := indexTurnDocuments(args, card)
	if err != nil || len(docs) != 2 {
		t.Fatalf("turns %v, %v", docs, err)
	}
	first, second := string(docs[0].Fields[indexFieldBody]), string(docs[1].Fields[indexFieldBody])
	if strings.Contains(first, "omitted") || strings.Contains(first, "second") || strings.Contains(second, "first") || !strings.Contains(first, "ready") || !strings.Contains(second, "update") || !bytes.Equal(docs[1].Name, indexTurnName(run, indexTranscriptNodeId(entryId, 2))) {
		t.Fatalf("texts %q, %q", first, second)
	}
	args.logKind = protocol.RepoKind_REPO_KIND_TEAM_RECORD
	if len(indexFileTurns(args)) != 0 {
		t.Fatal("team gained a turn")
	}
	args.logKind = protocol.RepoKind_REPO_KIND_VAULT
	args.erasedAtEpoch = func(*indexRecordEntry) bool { return true }
	if len(indexFileTurns(args)) != 0 {
		t.Fatal("erased entry gained a turn")
	}
}

// Identical line-local offsets and repeated calls belong to separate turns.
func TestFileLinkTranscriptTurnsRepeated(t *testing.T) {
	device, run, entryId := NewId(), NewId(), NewId()
	index := &FileLinkIndex{}
	index.AddFolderFile(device, &FileName{Path: "notes.md", FileId: NewId(), Kind: "file"})
	body := &protocol.TranscriptBody{FirstLine: 1, LineCount: 4, Lines: []byte(`{"role":"user","content":"review notes.md"}
{"role":"assistant","content":[{"type":"tool_use","name":"Read","input":{"file_path":"notes.md"}}]}
{"role":"user","content":"update notes.md"}
{"role":"assistant","content":[{"type":"tool_use","name":"Read","input":{"file_path":"notes.md"}}]}
`)}
	index.LinkTranscript(body)
	if len(body.Links) != 4 {
		t.Fatalf("links %v", body.Links)
	}
	encoded, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	entry := &indexRecordEntry{entryId: entryId, header: &protocol.RecordHeader{RunId: run.Bytes(), Kind: uint32(RecordKindTranscript), TimeMillis: 1000}, body: encoded, version: 1}
	args := &indexRunCardArgs{logKind: protocol.RepoKind_REPO_KIND_VAULT, runId: run, entries: []*indexRecordEntry{entry}, erasedAtEpoch: func(*indexRecordEntry) bool { return false }, settings: DefaultIndexRecordSettings(), format: DefaultIndexFormatSettings()}
	turns := indexFileTurns(args)
	if len(turns) != 2 {
		t.Fatalf("turns %v", turns)
	}
	for i, turn := range turns {
		if len(turn.links) != 2 || !proto.Equal(turn.links[0], body.Links[2*i]) || !proto.Equal(turn.links[1], body.Links[2*i+1]) {
			t.Errorf("turn %d links %v", i, turn.links)
		}
	}
	docs, err := indexTurnDocuments(args, &IndexDocument{Version: 1})
	if err != nil || len(docs) != 2 {
		t.Fatalf("turns %v, %v", docs, err)
	}
	for i, word := range []string{"review", "update"} {
		if !bytes.Contains(docs[i].Fields[indexFieldTitle], []byte(word)) || bytes.Count(docs[i].Fields[indexFieldFirstRegistered+6], []byte("notes.md")) != 2 {
			t.Errorf("turn %s fields %q", word, docs[i].Fields[indexFieldFirstRegistered+6])
		}
	}
}
