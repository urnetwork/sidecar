//go:build !ios_extension && !sidecar_http && !js

// A carried person's session reaches a real workspace through both codecs.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One synchronous round trip on an admitted in-process session.
type testFileSessionLink struct {
	caller   *HarnessRpcCodec
	receiver *HarnessRpcCodec
	handle   func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error)
}

// The receiver learns the caller's origin from the attach header alone.
func (self *testFileSessionLink) Call(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	if err := self.caller.WriteCommand(nil, command); err != nil {
		return nil, err
	}
	request, err := self.receiver.ReadCommand()
	if err != nil {
		return nil, err
	}
	response, err := self.handle(ctx, request)
	if err != nil {
		return nil, err
	}
	if err := self.receiver.WriteResponse(response); err != nil {
		return nil, err
	}
	reply, event, err := self.caller.ReadRecord()
	if event != nil {
		return nil, ErrHarnessRpcMalformed
	}
	return reply, err
}

// An unlocked enrollment with a harness scoped to one real workspace.
func testFileEditorHost(t *testing.T) (*Sidecar, *harnessWorkspace, Id) {
	t.Helper()
	core, _ := newTestRemoteHarnessRoster(t)
	// Unlock the committed identity for the same secret matcher used in production.
	if !core.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!core.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: core.Identity().Generation}) {
		t.Fatal("could not unlock the fixture enrollment")
	}
	workspace, agentId := newTestFileAgent(t, core)
	return core, workspace, agentId
}

// An agent on core, and its workspace with one file.
func newTestFileAgent(t *testing.T, core *Sidecar) (*harnessWorkspace, Id) {
	t.Helper()
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Clock: fixedClock{at: time.Unix(978307200, 0)}, CapByteCount: 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Remove() })
	workspace.names.setDevice(core.Identity().SidecarId)
	const name = "notes.md"
	if _, err := workspace.WriteFile(name, []byte("before")); err != nil {
		t.Fatal(err)
	}
	agentId := NewId()
	harness := &Harness{agents: map[Id]*harnessAgent{}}
	harness.agents[agentId] = &harnessAgent{harness: harness, id: agentId, name: "writer", workspace: workspace}
	// Install an already running harness without starting a daemon or its workers.
	component := &sidecarHarness{harness: harness}
	component.addOnce.Do(func() {})
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(harnessComponentName, func(*Sidecar) (*sidecarHarness, error) {
			return component, nil
		}, nil),
	}))
	if _, err := core.SecretMatcher(); err != nil {
		t.Fatal(err)
	}
	return workspace, agentId
}

// OPEN-9. An agent told of one save that has not read the file since is told of the next one from the version it last
// read, with the diff, each once. Once it read the file again, the diff starts there.
func TestFileSaveAfterAToldOneIsDiffedFromTheLastRead(t *testing.T) {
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
	// the device's session is the running agent's: what is filed for one is delivered by the other
	host := harness.agents[agentId]
	host.fileNotices = map[fileIdentity]*fileAgentNotice{}
	agent.stateLock.Lock()
	agent.fileNotices = host.fileNotices
	agent.stateLock.Unlock()

	const name = "notes.md"
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	detach, err := core.AttachFileSession("demo", &testFileSessionLink{caller: caller, receiver: receiver, handle: core.FileSessionHandler(agentId)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	target, err := core.fileRouteTarget(fileSaveRoute{Host: "demo"}, name, DefaultFileEditorSettings())
	if err != nil {
		t.Fatal(err)
	}
	version, err := target.read(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	reads := func() {
		link := proto.CloneOf(version.link)
		link.Who, link.Kind, link.AgentId = 2, 2, agentId.Bytes()
		workspace.names.remember("", []fileWords{{text: "read the note"}}, []*protocol.FileLink{link}, core.clock.Now(), false, false)
	}
	reads()
	told := func() []string {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		lines := []string{}
		for _, node := range agent.contextNodes {
			if line, err := node.entry.Json(); err == nil && bytes.Contains(line, []byte("The person saved "+name)) {
				lines = append(lines, string(line))
			}
		}
		return lines
	}
	for index, step := range []struct {
		text  string
		diff  string
		reads bool
	}{{text: "first", diff: `-before+first`}, {text: "second", diff: `-before+second`, reads: true}, {text: "third", diff: `-second+third`}} {
		if version, err = target.save(t.Context(), version, []byte(step.text)); err != nil {
			t.Fatal(err)
		}
		// the agent of the running harness opens the file by the device's session
		harness.agents[agent.id] = host
		for range 2 {
			if err := agent.deliverFileNotices(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		delete(harness.agents, agent.id)
		lines := told()
		if len(lines) != index+1 || !strings.Contains(lines[index], ": +1 −1 lines. ") || !strings.Contains(lines[index], step.diff) {
			t.Fatalf("after the save of %q the agent was told %q", step.text, lines)
		}
		if step.reads {
			reads()
		}
	}
}

// A person can save the exact file read. A stale save cannot replace
// another writer's bytes. Reusing a host label cannot revive the old link.
func TestFileEditorAttachedWorkspace(t *testing.T) {
	core, workspace, agentId := testFileEditorHost(t)
	harness, err := core.Harness()
	if err != nil {
		t.Fatal(err)
	}
	const name = "notes.md"
	attach := func() (fileOpenTarget, func()) {
		t.Helper()
		caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
		detach, err := core.AttachFileSession("demo", &testFileSessionLink{caller: caller, receiver: receiver, handle: core.FileSessionHandler(agentId)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(detach)
		target, err := core.fileRouteTarget(fileSaveRoute{Host: "demo"}, name, DefaultFileEditorSettings())
		if err != nil {
			t.Fatal(err)
		}
		return target, detach
	}
	ctx := t.Context()
	target, detach := attach()
	start, err := target.read(ctx, name)
	if err != nil || string(start.data) != "before" || start.token == "" || start.location != "demo" {
		t.Fatalf("read %v, %v", start, err)
	}
	activity := proto.CloneOf(start.link)
	activity.Who, activity.Kind, activity.AgentId = 2, 2, agentId.Bytes()
	workspace.names.remember("", []fileWords{{text: "read the note"}}, []*protocol.FileLink{activity}, core.clock.Now(), false, false)
	saved, err := target.save(ctx, start, []byte("after"))
	if err != nil || saved.token == start.token || !bytes.Equal(start.link.FileId, saved.link.FileId) {
		t.Fatalf("save %v, %v", saved, err)
	}
	if row := workspace.names.snapshot().paths[name]; row == nil || row.file.ChangedSeconds != workspace.clock.Now().Unix() || saved.changedSeconds != row.file.ChangedSeconds {
		t.Fatal("the editor published a different timestamp from the harness clock")
	}
	key, _ := fileLinkIdentity(saved.link)
	notice := harness.agents[agentId].fileNotices[key]
	if notice == nil || notice.token != saved.token || notice.link.Who != 1 || notice.link.Kind != 3 ||
		!strings.Contains(notice.text, "-before") || !strings.Contains(notice.text, "+after") {
		t.Fatalf("missing host notice %v", notice)
	}
	if data, _, err := workspace.ReadFile(name, 1024); err != nil || string(data) != "after" {
		t.Fatalf("saved bytes %q, %v", data, err)
	}
	second, err := target.save(ctx, saved, []byte("final"))
	if err != nil {
		t.Fatal(err)
	}
	coalesced := harness.agents[agentId].fileNotices[key]
	if coalesced == nil || coalesced.token != second.token || !strings.Contains(coalesced.text, "-before") || !strings.Contains(coalesced.text, "+final") || strings.Contains(coalesced.text, "-after") {
		t.Fatal("a second save discarded the reader's original basis")
	}
	saved = second
	if _, err := workspace.WriteFile(name, []byte("parallel")); err != nil {
		t.Fatal(err)
	}
	if _, err := target.save(ctx, saved, []byte("stale")); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("stale save %v", err)
	}
	replacement, _ := attach()
	detach()
	if _, err := target.read(ctx, name); !errors.Is(err, ErrFileHostAway) {
		t.Fatalf("old admission %v", err)
	}
	if _, err := replacement.save(ctx, saved, []byte("blind")); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("unseen basis %v", err)
	}
	current, err := replacement.read(ctx, name)
	if err != nil || string(current.data) != "parallel" {
		t.Fatalf("replacement %v, %v", current, err)
	}
	binary := []byte{1, 0, 2}
	if _, err := workspace.WriteFile(name, binary); err != nil {
		t.Fatal(err)
	}
	readonly, err := replacement.read(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replacement.save(ctx, readonly, []byte("replace")); !errors.Is(err, errHarnessDesignNotAllowed) {
		t.Fatalf("binary replacement %v", err)
	}
	if data, _, err := workspace.ReadFile(name, 1024); err != nil || !bytes.Equal(data, binary) {
		t.Fatalf("binary changed %q, %v", data, err)
	}
}

// The apps name the session a file is opened in by its agent. An attached agent's file is read and saved at its host, a
// path there never falls back to this device, and once the link has gone the card names the host that is away.
func TestFileEditorFollowsAnAttachedAgent(t *testing.T) {
	host, workspace, agentId := testFileEditorHost(t)
	phone, _, _ := testFileEditorHost(t)
	const name = "notes.md"
	asked := FileOpenArgs{AgentId: agentId.String(), Path: name}
	ctx := t.Context()
	if cards, err := phone.FileCards(ctx, asked); err == nil && len(cards.Cards) != 0 {
		t.Fatalf("an agent of no attached host showed %+v", cards)
	}
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	detach, err := phone.AttachFileSession("enclave:build1", &testFileSessionLink{caller: caller, receiver: receiver, handle: host.FileSessionHandler(agentId)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	phone.nameFileSession("enclave:build1", agentId)
	cards, err := phone.FileCards(ctx, asked)
	if err != nil || len(cards.Cards) != 1 || cards.Cards[0].Location != "enclave:build1" || cards.Cards[0].Preview != "before" || cards.Cards[0].ReadOnly != "" {
		t.Fatalf("the card %+v, %v", cards, err)
	}
	if args := phone.fileHostArgs(asked); args.Host != "enclave:build1" || args.AgentId != "" || args.Path != name {
		t.Fatalf("the file leads to %+v", args)
	}
	for _, elsewhere := range []FileOpenArgs{
		{AgentId: agentId.String(), Path: "ur://notes.example/notes.md"},
		{AgentId: NewId().String(), Path: name},
		{Path: name},
	} {
		if args := phone.fileHostArgs(elsewhere); args != elsewhere {
			t.Fatalf("%+v leads to %+v", elsewhere, args)
		}
	}
	for _, outside := range []string{"/etc/passwd", "../private"} {
		if cards, err := phone.FileCards(ctx, FileOpenArgs{AgentId: agentId.String(), Path: outside}); !errors.Is(err, errHarnessDesignNotAllowed) {
			t.Fatalf("%s showed %+v, %v", outside, cards, err)
		}
	}
	detach()
	away, err := phone.FileCards(ctx, asked)
	if err != nil || len(away.Cards) != 1 || away.Cards[0].Path != name || away.Cards[0].Location != "enclave:build1" ||
		away.Cards[0].ReadOnly != "build1 is offline" || away.Cards[0].Preview != "" {
		t.Fatalf("the card of a host that is away %+v, %v", away, err)
	}
	if cards, err := phone.FileCards(ctx, FileOpenArgs{AgentId: agentId.String(), Path: "/etc/passwd"}); !errors.Is(err, errHarnessDesignNotAllowed) {
		t.Fatalf("a path outside showed %+v, %v while the host was away", cards, err)
	}
	if opened, err := phone.FileOpen(ctx, asked); !errors.Is(err, ErrFileHostAway) || err.Error() != "build1 is offline" {
		t.Fatalf("opened %+v, %v", opened, err)
	}
	if err := fileHostAway("device:" + NewId().String()); err != ErrFileHostAway {
		t.Fatalf("a host without a name is told as %v", err)
	}
	if data, _, err := workspace.ReadFile(name, 1024); err != nil || string(data) != "before" {
		t.Fatalf("the host's file reads %q, %v", data, err)
	}
}

// A small transport bound exercises the whole multi-part exchange and
// the single-save escape. Each operation uses the real session codec.
func TestFileEditorAttachedLineBound(t *testing.T) {
	core, workspace, agentId := testFileEditorHost(t)
	const name = "notes.md"
	settings := DefaultFileEditorSettings()
	settings.SessionLineByteCount = 2048
	settings.SessionChunkByteCount = 512
	transport := DefaultHarnessSettings()
	transport.RpcLineByteCount = settings.SessionLineByteCount
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, transport)
	handler := core.fileSessionHandler(agentId, settings)
	var offsets []int
	var saves int
	var interrupt func(*HarnessRpcCommand)
	var alter func(*fileSessionVersion)
	var oldPeer bool
	handle := func(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		switch command.Type {
		case HarnessRpcFileRead:
			var offset int
			if command.Decode("offset", &offset) && interrupt != nil {
				interrupt(command)
			}
			offsets = append(offsets, offset)
		case HarnessRpcFileSave:
			saves++
			if oldPeer && len(command.fields) != 3 {
				return NewHarnessRpcFailure(command.Id, command.Type, "file_unavailable"), nil
			}
			var encoding string
			if !command.Decode("text_encoding", &encoding) || encoding != "base64" {
				t.Fatal("oversized save did not use the binary encoding")
			}
		}
		response, err := handler(ctx, command)
		if err != nil || !response.Success || alter == nil || command.Field("offset") == nil {
			return response, err
		}
		part := &fileSessionVersion{}
		if err := json.Unmarshal(response.Data, part); err != nil {
			return nil, err
		}
		alter(part)
		return NewHarnessRpcSuccess(command.Id, command.Type, part)
	}
	detach, err := core.AttachFileSession("demo", &testFileSessionLink{caller: caller, receiver: receiver, handle: handle})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	target, err := core.fileRouteTarget(fileSaveRoute{Host: "demo"}, name, settings)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	large := bytes.Repeat([]byte("abc"), 661)
	write := func(data []byte) {
		t.Helper()
		if _, err := workspace.WriteFile(name, data); err != nil {
			t.Fatal(err)
		}
	}
	write(large)
	base, err := target.read(ctx, name)
	if err != nil || !bytes.Equal(base.data, large) || len(offsets) != 4 || offsets[0] != 0 || offsets[1] != 512 || offsets[2] != 1024 || offsets[3] != 1536 {
		t.Fatalf("continued read %v, %v", offsets, err)
	}
	escaped := bytes.Repeat([]byte{1}, 450)
	version, err := target.save(ctx, base, escaped)
	if err != nil || !bytes.Equal(version.data, escaped) || saves != 1 {
		t.Fatalf("save count %d, %v", saves, err)
	}
	oldPeer = true
	if saved, err := target.save(ctx, version, bytes.Repeat([]byte{2}, 451)); saved != nil || !errors.Is(err, errHarnessDesignNotAllowed) || saves != 2 {
		t.Fatalf("old peer save %d, %v", saves, err)
	}
	if data, _, err := workspace.ReadFile(name, 1024); err != nil || !bytes.Equal(data, escaped) {
		t.Fatal("old peer wrote an encoded value")
	}
	oldPeer = false
	write(large)
	for _, fault := range []func(*fileSessionVersion){
		func(part *fileSessionVersion) { *part.Offset-- },
		func(part *fileSessionVersion) { part.Total++ },
		func(part *fileSessionVersion) { part.File.SidecarId = NewId().Bytes() },
		func(part *fileSessionVersion) { part.File.FileId = NewId().Bytes() },
		func(part *fileSessionVersion) { part.Bytes[0] ^= 1 },
	} {
		alter = fault
		if version, err := target.read(ctx, name); version != nil || !errors.Is(err, ErrHarnessRpcMalformed) {
			t.Fatalf("accepted invalid part %v, %v", version, err)
		}
	}
	alter = nil
	interrupt = func(command *HarnessRpcCommand) {
		if err := command.SetField("offset", 1024); err != nil {
			t.Fatal(err)
		}
	}
	if version, err := target.read(ctx, name); version != nil || !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("gap %v, %v", version, err)
	}
	interrupt = func(*HarnessRpcCommand) { write([]byte("intervening")) }
	if version, err := target.read(ctx, name); version != nil || !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("substitution %v, %v", version, err)
	}
	write(large)
	interrupt = func(*HarnessRpcCommand) { detach() }
	if version, err := target.read(ctx, name); version != nil || !errors.Is(err, ErrFileHostAway) {
		t.Fatalf("revoked admission %v, %v", version, err)
	}
}

// Account for metadata even for a nearly empty body. Only a command
// exceeding the ordinary encoding limit can opt into the binary escape.
func TestFileEditorTransferLimits(t *testing.T) {
	settings := DefaultFileEditorSettings()
	if settings.EditByteCount != 4<<20 || settings.ReadByteCount != 16<<20 ||
		settings.SessionChunkByteCount != 4<<20 || settings.SessionLineByteCount != 16<<20 {
		t.Fatal("session and file limits diverged")
	}
	settings.SessionLineByteCount = 1024
	settings.SessionChunkByteCount = 128
	settings.ReadByteCount = 512
	settings.EditByteCount = 64
	command := NewHarnessRpcCommand(strings.Repeat("x", 950), HarnessRpcFileRead)
	version := &fileEditorVersion{path: "notes.md", data: make([]byte, settings.ReadByteCount)}
	if response, _, err := fileSessionReply(command, version, 0, settings); response != nil || !errors.Is(err, ErrHarnessRpcLineTooLong) {
		t.Fatal("metadata exceeded the line")
	}
	if fileSessionSaveFits(command, version.path, []byte("hi"), settings) {
		t.Fatal("save allowed without space for acknowledgment")
	}
	command.Id = "one"
	version.data = append(version.data, 0)
	if response, _, err := fileSessionReply(command, version, 0, settings); response != nil || !errors.Is(err, ErrHarnessRpcMalformed) {
		t.Fatal("over-limit file read")
	}
	command = NewHarnessRpcCommand("two", HarnessRpcFileSave)
	for field, value := range map[string]any{"path": "notes.md", "text": strings.Repeat("a", 65), "base": "read"} {
		if err := command.SetField(field, value); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fileSessionSaveText(command, "notes.md", settings); err == nil {
		t.Fatal("oversized text")
	}
	if err := command.SetField("text_encoding", "base64"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []any{"YQ==", "not base64", strings.Repeat("a", 100), nil} {
		if err := command.SetField("text", bad); err != nil {
			t.Fatal(err)
		}
		if _, err := fileSessionSaveText(command, "notes.md", settings); err == nil {
			t.Fatal("accepted an invalid save encoding")
		}
	}
}

// Which files deleted mail holds and which repos have their names put away is a device's word about itself: the answer of
// another computer brings its cards and neither of these, whose lines would speak of this device (DESIGN-COMPUTE §39.5).
func TestFileCardsOfAnotherComputerSayNothingOfThisOne(t *testing.T) {
	core, _, _ := testFileEditorHost(t)
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	handle := func(_ context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		return NewHarnessRpcSuccess(command.Id, command.Type, &FileCardResult{
			Cards:   []*FileCard{{Name: "notes.md", Path: "notes.md"}},
			Deleted: []*FileCard{{Name: "gone.md", Path: "gone.md"}}, DeletedCount: 1,
			Away: newFileReposAway(2, "on this phone"),
		})
	}
	detach, err := core.AttachFileSession("demo", &testFileSessionLink{caller: caller, receiver: receiver, handle: handle})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	found, err := core.FileCards(t.Context(), FileOpenArgs{Host: "demo", Query: "notes", NamesOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(found.Cards) != 1 || found.Cards[0].Path != "notes.md" || found.Cards[0].Location != "demo" {
		t.Errorf("the other computer's files are %+v", found.Cards)
	}
	if found.Deleted != nil || found.DeletedCount != 0 {
		t.Errorf("the other computer's answer names %d files of deleted mail", found.DeletedCount)
	}
	if found.Away != nil {
		t.Errorf("the other computer's answer says %+v", found.Away)
	}
}

// The host committed before its admission was withdrawn. Keep the
// draft across restart without silently repeating the write.
func TestFileEditorAttachedUnconfirmedSave(t *testing.T) {
	core, workspace, agentId := testFileEditorHost(t)
	const name = "notes.md"
	ctx := t.Context()
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	handler := core.FileSessionHandler(agentId)
	var release func()
	var saves int
	handle := func(ctx context.Context, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		response, err := handler(ctx, command)
		if command.Type == HarnessRpcFileSave {
			saves++
			release()
		}
		return response, err
	}
	var err error
	release, err = core.AttachFileSession("demo", &testFileSessionLink{caller: caller, receiver: receiver, handle: handle})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	route := fileSaveRoute{Host: "demo"}
	settings := DefaultFileEditorSettings()
	target, err := core.fileRouteTarget(route, name, settings)
	if err != nil {
		t.Fatal(err)
	}
	base, err := target.read(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	vault := &testFileDraftVault{now: core.clock.Now()}
	checkpoint := &fileDraftCheckpoint{vault: vault, clock: vault}
	mine := []byte("after")
	if err := checkpoint.write(ctx, base, base.link, mine, true); err != nil {
		t.Fatal(err)
	}
	store := &fileOpenStore{sidecar: core, route: route, checkpoint: checkpoint, fileOpenTarget: target}
	session := &fileEditorSession{settings: settings, store: store, base: base, mine: mine, waiting: true}
	if _, err := session.retry(ctx); !errors.Is(err, errFileSaveUnconfirmed) || session.waiting {
		t.Fatalf("unconfirmed save %v", err)
	}
	if _, err := session.retry(ctx); !errors.Is(err, ErrFileConflictChoice) || saves != 1 {
		t.Fatalf("retried %d saves, %v", saves, err)
	}
	if data, _, err := workspace.ReadFile(name, 1024); err != nil || !bytes.Equal(data, mine) {
		t.Fatalf("host bytes %q, %v", data, err)
	}
	reopened := &fileDraftCheckpoint{vault: vault, clock: vault}
	_, edit, waiting, err := reopened.resume(ctx, checkpoint.id, base.link, name, settings, false)
	if err != nil || waiting || !bytes.Equal(edit, mine) {
		t.Fatalf("restart %q, waiting %t, %v", edit, waiting, err)
	}
}
