//go:build !ios_extension && !sidecar_http && !js

// What a session holds and says of a file its person opened from it.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The line of each card, and that the event carries it whole to a view that reads the card back.
func TestFileCardLines(t *testing.T) {
	at := time.Date(2026, time.March, 4, 14, 2, 0, 0, time.Local).Unix()
	for _, c := range []struct {
		file *HarnessFile
		line string
	}{
		{file: &HarnessFile{Action: HarnessFileSaved, Name: "notes/123.md", Version: 14, Added: 1, Removed: 1}, line: "Saved notes/123.md · version 14 · +1 −1"},
		{file: &HarnessFile{Action: HarnessFileSaved, Name: "notes/123.md", Added: 1}, line: "Saved notes/123.md · +1"},
		{file: &HarnessFile{Action: HarnessFileMerged, Name: "a.md", Version: 9, Added: 2, Writer: "desktop", ChangedSeconds: at}, line: "Merged with desktop's change of 14:02 · Saved a.md · version 9 · +2"},
		{file: &HarnessFile{Action: HarnessFileMerged, Name: "a.md", Writer: "you"}, line: "Merged with your change · Saved a.md"},
		{file: &HarnessFile{Action: HarnessFileWaiting, Name: "out/report.txt", Location: "enclave:build1"}, line: "Waits for build1 · out/report.txt"},
		{file: &HarnessFile{Action: HarnessFileWaiting, Name: "notes/123.md", Location: "ur://dana/notes"}, line: "Waits for the store · notes/123.md"},
		{file: &HarnessFile{Action: HarnessFileConflict, Name: "a.md", Writer: "desktop"}, line: "a.md changed while you edited"},
		{file: &HarnessFile{Action: HarnessFileOpened, Name: "a.md"}, line: "Opened a.md"},
		{file: &HarnessFile{Action: "unchanged", Name: "a.md"}, line: "a.md is unchanged"},
	} {
		if line := c.file.Line(); line != c.line {
			t.Errorf("the line %q, want %q", line, c.line)
		}
		c.file.Path, c.file.Told = "ur://dana/notes/"+c.file.Name, []string{"build-helper"}
		event, err := c.file.event()
		if err != nil {
			t.Fatal(err)
		}
		lines, err := HarnessEventTerminalRendering(HarnessEventFile)(event)
		if err != nil || len(lines) != 1 || lines[0] != c.line {
			t.Errorf("the terminal shows %q, %v", lines, err)
		}
		if read := event.File(); read == nil || read.Path != c.file.Path || len(read.Told) != 1 || read.Told[0] != "build-helper" {
			t.Errorf("the card reads back as %+v", read)
		}
	}
	if (&HarnessEvent{Type: HarnessEventFile}).File() != nil || NewHarnessEvent(HarnessEventAgentEnd).File() != nil {
		t.Error("an event with no file reads as one")
	}
}

// A relative name means the file there in each shared place, and otherwise the files inside the folders of that name.
func TestFileNamedSets(t *testing.T) {
	place := func(prefix string, folder string, files ...string) *fileNameSet {
		rows := []*fileCandidate{{file: &FileName{Path: folder, Kind: "folder"}, folded: fileFoldName(folder)}}
		for _, name := range files {
			rows = append(rows, &fileCandidate{file: &FileName{Path: name, Kind: "file"}, folded: fileFoldName(name)})
		}
		return newFileNameSet(fileScope{where: 1, repoId: NewId()}, prefix, rows...)
	}
	shared := []*fileNameSet{
		place("ur://dana/notes/", "notes", "notes/123.md", "notes/old/1.md"),
		place("ur://dana/work/", "notes", "notes/123.md", "notes-old/123.md"),
	}
	for name, want := range map[string]string{
		"notes/123.md": "ur://dana/notes/notes/123.md ur://dana/work/notes/123.md",
		"notes":        "ur://dana/notes/notes/123.md ur://dana/notes/notes/old/1.md ur://dana/work/notes/123.md",
		"123.md":       "",
	} {
		out, err := findFileNames(t.Context(), FileFindArgs{Pattern: "**"}, DefaultFileFindSettings(), time.Unix(0, 0), fileNamedSets(shared, name), &fileFindAccess{})
		if err != nil {
			t.Fatal(err)
		}
		held := []string{}
		for _, match := range out.Files {
			held = append(held, match.Path)
		}
		if got := strings.Join(held, " "); got != want {
			t.Errorf("%s means %q, want %q", name, got, want)
		}
	}
	// a name a credential filter refuses neither shows nor counts
	held := fileNamedSets(shared, "notes/123.md")
	held[0].deny = func(name string) bool { return strings.HasPrefix(name, "ur://dana/notes/") }
	out, err := findFileNames(t.Context(), FileFindArgs{Query: "123"}, DefaultFileFindSettings(), time.Unix(0, 0), held, &fileFindAccess{})
	if err != nil || len(out.Files) != 1 || out.Files[0].Path != "ur://dana/work/notes/123.md" || out.Remaining != 0 {
		t.Errorf("a refused name leaves %+v, %v", out, err)
	}
}

// The person's save stands in the session it was made from as their file_edit, with a wrote link that names no agent,
// and leaves the agent's own path where it was.
func TestFileSaveJournaledInItsSession(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.router.script(harnessTextCall("Ready."))
	opened := world.agent(t, nil)
	harnessPromptIdle(t, opened, "Wait for me.")
	// the turn it started tells notices too
	if err := opened.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.harness.stateLock.Lock()
	agent := world.harness.agents[opened.Id()]
	world.harness.stateLock.Unlock()
	agent.stateLock.Lock()
	leaf := agent.leafNodeId
	agent.stateLock.Unlock()

	from := &protocol.FileLink{Kind: 1, Who: 1, Where: 1, FileId: NewId().Bytes(), RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Path: "notes/123.md", Version: 13}
	link := &protocol.FileLink{Kind: 3, Who: 1, Where: 1, FileId: from.FileId, RepoId: from.RepoId, RefId: from.RefId, Path: "notes/123.md", Version: 14}
	base := &fileEditorVersion{link: from}
	if err := agent.journalFileEdit(t.Context(), link, base, []byte("one\ntwo\n"), []byte("one\n2\n")); err != nil {
		t.Fatal(err)
	}
	world.journal.stateLock.Lock()
	last := world.journal.order[len(world.journal.order)-1]
	world.journal.stateLock.Unlock()
	node := world.journal.node(agent.run.Id(), last)
	_, session, err := SessionNodeOfHarness(node, nil)
	if err != nil || session.Type != SessionNodeFileEdit || node.fileEdit.link.Who != 1 || len(node.fileEdit.link.AgentId) != 0 {
		t.Fatalf("the session's node %+v, %v", session, err)
	}
	line, err := node.Entry.Json()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"The person saved notes/123.md", "(version 14, from 13)", "+1 −1 lines", "-two", "+2"} {
		if !bytes.Contains(line, []byte(text)) {
			t.Errorf("the session's node lacks %q: %s", text, line)
		}
	}
	if parent, _ := node.Entry.ParentId(); parent != leaf {
		t.Errorf("the save hangs on %s, not the agent's last entry %s", parent, leaf)
	}
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	if agent.leafNodeId != leaf {
		t.Error("the person's save moved the agent's own path")
	}
}

// A running agent of the device's workspace with one save of notes.md to be told of, and how often its context says so.
func testFileNoticedAgent(t *testing.T) (*harnessAgent, *harnessWorkspace, func() int) {
	t.Helper()
	core, workspace, agentId := testFileEditorHost(t)
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.router.script(harnessTextCall("Ready."))
	opened := world.agent(t, nil)
	harnessPromptIdle(t, opened, "Wait for me.")
	// the turn it started tells notices too
	if err := opened.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.harness.stateLock.Lock()
	agent := world.harness.agents[opened.Id()]
	world.harness.stateLock.Unlock()
	harness, err := core.Harness()
	if err != nil {
		t.Fatal(err)
	}
	// the agent works in the device's workspace
	harness.agents[agent.id] = harness.agents[agentId]
	target, err := core.fileTarget(agent.id.String(), "notes.md", DefaultFileEditorSettings())
	if err != nil {
		t.Fatal(err)
	}
	saved, err := target.read(t.Context(), "notes.md")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := fileLinkIdentity(saved.link)
	notice := &fileAgentNotice{owner: core, path: saved.path, token: saved.token, link: saved.link, text: "[sidecar] The person saved notes.md"}
	agent.stateLock.Lock()
	agent.fileNotices = map[fileIdentity]*fileAgentNotice{key: notice}
	agent.stateLock.Unlock()
	return agent, workspace, func() int {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		count := 0
		for _, node := range agent.contextNodes {
			if line, err := node.entry.Json(); err == nil && bytes.Contains(line, []byte(notice.text)) {
				count += 1
			}
		}
		return count
	}
}

// An agent whose own edit waited for the person's editor is still told of the save it then wrote over, once.
func TestFileSaveToldAfterTheAgentsOwnWrite(t *testing.T) {
	agent, workspace, told := testFileNoticedAgent(t)
	if _, err := workspace.WriteFile("notes.md", []byte("before, and the agent's own")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := agent.deliverFileNotices(t.Context()); err != nil {
			t.Fatal(err)
		}
		if count := told(); count != 1 {
			t.Fatalf("the agent was told of the save %d times", count)
		}
	}
}

// A context that is stopped after it was asked count times.
type testFileStoppedContext struct {
	context.Context
	count int
}

// Stopped once it was asked count times.
func (self *testFileStoppedContext) Err() error {
	if self.count == 0 {
		return context.Canceled
	}
	self.count -= 1
	return nil
}

// A turn the person stops while the save's file is read, and a store that is away then, leave the save to the next
// request. The agent is told of it there, once.
func TestFileSaveToldAfterAStoppedTurnAndAStoreAway(t *testing.T) {
	agent, workspace, told := testFileNoticedAgent(t)
	if err := agent.deliverFileNotices(&testFileStoppedContext{Context: t.Context(), count: 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("the stopped turn answered %v", err)
	}
	away := func(away bool) {
		workspace.names.stateLock.Lock()
		defer workspace.names.stateLock.Unlock()
		workspace.names.enclave = away
	}
	away(true)
	if err := agent.deliverFileNotices(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := told(); count != 0 {
		t.Fatalf("the agent was told %d times of a file nobody could read", count)
	}
	away(false)
	for range 2 {
		if err := agent.deliverFileNotices(t.Context()); err != nil {
			t.Fatal(err)
		}
		if count := told(); count != 1 {
			t.Fatalf("the agent was told of the save %d times", count)
		}
	}
}

// A card names who changed the file as the person knows them, never by a bare id.
func TestFileWriterNames(t *testing.T) {
	core, _, agentId := testFileEditorHost(t)
	harness, err := core.Harness()
	if err != nil {
		t.Fatal(err)
	}
	harness.agents[agentId].run = &HarnessRun{agentId: agentId, runId: NewId()}
	device := core.Identity().SidecarId
	if name := core.fileWriter(t.Context(), device, nil); name != "you" {
		t.Errorf("the person at this device is %q", name)
	}
	if name := core.fileWriter(t.Context(), device, &EvsPushProvenance{AgentId: &agentId}); name != "writer" {
		t.Errorf("the agent is %q", name)
	}
	if core.fileSessionAgent(NewId().String()) != nil || core.fileSessionAgent("") != nil || core.fileSessionAgent(agentId.String()) == nil {
		t.Error("an open belongs to another session")
	}
}

// Another device's agent has the name its own run recorded, and no other device can name it.
func TestFileRecordedAgentName(t *testing.T) {
	signer, agentId := NewId(), NewId()
	entry := func(writer, agent Id, label string) *RecordReadEntry {
		body, err := proto.Marshal(&protocol.ContextBody{Stage: 1, AgentLabel: label})
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{State: RecordEntryLive, Body: body,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: writer.Bytes(), AgentId: agent.Bytes()}}}
	}
	entries := []*RecordReadEntry{entry(signer, agentId, "build-helper"), entry(signer, agentId, ""), entry(signer, NewId(), "other"), entry(NewId(), agentId, "impostor")}
	if name := fileRecordedAgentName(entries, signer, agentId); name != "build-helper" {
		t.Errorf("the agent is %q", name)
	}
	if name := fileRecordedAgentName(entries, NewId(), agentId); name != "" {
		t.Errorf("another device's agent is %q", name)
	}
}

// The best of a session's matches shows its card alone where its name leads the next match's by two tiers.
func TestFileFindLead(t *testing.T) {
	settings := DefaultFileEditorSettings()
	for _, c := range []struct {
		query  string
		names  []string
		strong bool
	}{
		{query: "attic", names: []string{"letters/about the attic.md", "notes/attic.md"}, strong: true},
		{query: "attic", names: []string{"notes/attic.md", "notes/attic-old.md"}},
		{query: "attic", names: []string{"notes/attic.md", "work/attic.md"}},
		{query: "attic", names: []string{"notes/attic.md"}, strong: true},
		{query: "atc", names: []string{"notes/attic.md"}},
	} {
		rows := []*fileCandidate{}
		for _, name := range c.names {
			rows = append(rows, &fileCandidate{file: &FileName{Path: name, Kind: "file"}, folded: fileFoldName(name)})
		}
		sets := []*fileNameSet{newFileNameSet(fileScope{where: 1, repoId: NewId()}, "", rows...)}
		out, err := findFileNames(t.Context(), FileFindArgs{Query: c.query}, DefaultFileFindSettings(), time.Unix(0, 0), sets, &fileFindAccess{})
		if err != nil || len(out.Files) != len(c.names) {
			t.Fatalf("%s in %q found %+v, %v", c.query, c.names, out, err)
		}
		if strong := settings.CardLeadTierCount <= out.lead; strong != c.strong {
			t.Errorf("%s in %q leads by %d", c.query, c.names, out.lead)
		}
	}
}

// The words typed in a session show the one strong match's card alone and count the rest. Its list of names shows every
// match, and so do words that two files match alike.
func TestFileCardsShowOneStrongMatchAlone(t *testing.T) {
	core, workspace, agentId := testFileEditorHost(t)
	write := func(names ...string) {
		t.Helper()
		for _, name := range names {
			if _, err := workspace.WriteFile(name, []byte("words")); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("letters/about the attic.md", "notes/attic.md")
	for _, c := range []struct {
		what      string
		namesOnly bool
		beside    string
		cards     []string
		more      int
	}{
		{what: "one strong match", cards: []string{"notes/attic.md"}, more: 1},
		{what: "the list of names", namesOnly: true, cards: []string{"notes/attic.md", "letters/about the attic.md"}},
		{what: "two that match alike", beside: "work/attic.md", cards: []string{"work/attic.md", "notes/attic.md", "letters/about the attic.md"}},
	} {
		if c.beside != "" {
			write(c.beside)
		}
		result, err := core.fileCards(t.Context(), FileOpenArgs{AgentId: agentId.String(), Query: "attic", NamesOnly: c.namesOnly}, true)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		paths := []string{}
		for _, card := range result.Cards {
			paths = append(paths, card.Path)
		}
		if !slices.Equal(paths, c.cards) || result.More != c.more {
			t.Errorf("%s shows %q and %d more, not %q and %d", c.what, paths, result.More, c.cards, c.more)
		}
	}
}
