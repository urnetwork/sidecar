//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testFileWriteBody(t *testing.T, body proto.Message) []byte {
	t.Helper()
	encoded, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// What the record says of files: the writes of agents and of the person, with the name of whose run it was. Reads,
// another program's changes and links that name no file count for nothing.
func TestFileWritesOfTheRecord(t *testing.T) {
	device, codex, own, named := NewId(), NewId(), NewId(), NewId()
	file, repoFile, repo, ref, agent := NewId(), NewId(), NewId(), NewId(), NewId()
	header := func(run Id, millis int64) *protocol.RecordHeader {
		return &protocol.RecordHeader{RunId: run.Bytes(), WriterSidecarId: device.Bytes(), TimeMillis: millis}
	}
	link := func(kind uint32, who uint32) *protocol.FileLink {
		named := &protocol.FileLink{Kind: kind, Who: who, Where: 3, SidecarId: device.Bytes(), FileId: file.Bytes(), Path: "notes.md", Written: "notes.md"}
		if who == 2 {
			named.AgentId = agent.Bytes()
		}
		return named
	}
	writes := newFileWrites()
	writes.add(RecordKindToolCall, header(codex, 5), testFileWriteBody(t, &protocol.ToolCallBody{Links: []*protocol.FileLink{link(2, 2), link(3, 2), {Kind: 3}}}))
	writes.add(RecordKindSessionEntry, header(codex, 6), testFileWriteBody(t, &protocol.SessionEntryBody{Links: []*protocol.FileLink{link(3, 1)}}))
	writes.add(RecordKindTranscript, header(own, 7), testFileWriteBody(t, &protocol.TranscriptBody{Links: []*protocol.FileLink{
		{Kind: 4, Who: 2, AgentId: agent.Bytes(), Where: 1, RepoId: repo.Bytes(), RefId: ref.Bytes(), FileId: repoFile.Bytes(), Path: "plan.md", Written: "plan.md", Version: 9},
	}}))
	writes.add(RecordKindChange, header(codex, 8), testFileWriteBody(t, &protocol.ChangeBody{Paths: []*protocol.ChangedPath{{Path: "a.md", Attribution: 1}, {Path: "b.md", Attribution: 3}, {Path: "c.md", Attribution: 4}}}))
	writes.add(RecordKindChange, header(codex, 9), testFileWriteBody(t, &protocol.ChangeBody{RepoId: repo.Bytes(), Paths: []*protocol.ChangedPath{{Path: "a.md", Attribution: 2}}}))
	writes.add(RecordKindContext, header(codex, 1), testFileWriteBody(t, &protocol.ContextBody{Harness: "codex"}))
	writes.add(RecordKindContext, header(named, 1), testFileWriteBody(t, &protocol.ContextBody{Harness: "codex", AgentLabel: "Builder"}))
	writes.add(RecordKindContext, header(own, 1), testFileWriteBody(t, &protocol.ContextBody{Harness: HarnessRunHarnessName}))
	writes.add(RecordKindToolCall, header(codex, 5), []byte("\xff"))

	onDisk := writes.files[fileIdentity{scope: fileScope{where: 3, deviceId: device}, id: file}]
	if len(onDisk) != 2 || onDisk[0].person || onDisk[0].runId != codex || onDisk[0].millis != 5 || !onDisk[1].person {
		t.Errorf("the writes on the disk: %+v", onDisk)
	}
	if inRepo := writes.files[fileIdentity{scope: fileScope{where: 1, repoId: repo, refId: ref}, id: repoFile}]; len(inRepo) != 1 || inRepo[0].version != 9 || inRepo[0].runId != own {
		t.Errorf("the writes in the repo: %+v", inRepo)
	}
	if len(writes.files) != 2 || len(writes.paths) != 3 || writes.paths[fileWritePath{deviceId: device, path: "b.md"}] != nil {
		t.Errorf("the files %v, the paths %v", writes.files, writes.paths)
	}
	if person := writes.paths[fileWritePath{deviceId: device, path: "c.md"}]; len(person) != 1 || !person[0].person {
		t.Errorf("the person's change: %+v", person)
	}
	if inRepo := writes.paths[fileWritePath{repoId: repo, path: "a.md"}]; len(inRepo) != 1 || inRepo[0].person {
		t.Errorf("a change in a repo: %+v", inRepo)
	}
	// the device's own harness has no name to say
	if len(writes.agents) != 2 || writes.agents[codex] != "Codex" || writes.agents[named] != "Builder" {
		t.Errorf("the agents %v", writes.agents)
	}
}

// A Go app of the person's signs for itself, and its writes read by its name and the device it runs on, once the vault
// told whose tag it is.
func TestFileChangeNamesTheGoApp(t *testing.T) {
	net := newTestConfigNet(t)
	delegation := net.allowGoApp(net.owner, "notes", net.ownerMemberId, 4)
	process := net.startGoApp(delegation, "notes 1")
	changes := &fileChanges{
		deviceId: NewId(), memberId: net.ownerMemberId, state: net.log.State(), window: time.Minute,
		devices: map[Id]string{net.owner.sidecarId: "Laptop"}, writes: newFileWrites(), until: time.Unix(1, 0),
	}
	of := func() fileChange { return changes.repo(NewId(), NewId(), NewId(), "a", process.sidecarId, 1, 1) }
	if got := of(); got != (fileChange{}) {
		t.Errorf("without the vault: %+v", got)
	}
	changes.goApp = func(tagId Id) *goAppWriter {
		if tagId != delegation.tagIds[0] {
			return nil
		}
		return &goAppWriter{Name: "notes-api", DeviceId: net.owner.sidecarId}
	}
	if got := of(); got != (fileChange{by: FileChangedByAgent, writer: "notes-api", device: "Laptop"}) {
		t.Errorf("by a Go app: %+v", got)
	}
}

// Who changed a file is said by name, and only where it is known: never an id.
func TestFileChangeNamesOnlyWhatIsKnown(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	laptop := net.admitRemoteHarnessDevice("laptop")
	unnamed := net.admitRemoteHarnessDevice("unnamed")
	enclave := net.incarnation("a build enclave")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(enclave, net.member, testConfigId("changes enclave")))
	state := net.log.State()
	run, unknownRun := NewId(), NewId()
	repo, ref, file, onDisk := NewId(), NewId(), NewId(), NewId()
	here := net.sponsorDevice.sidecarId
	const changed = 5000
	changes := &fileChanges{
		deviceId: here, memberId: net.member, state: state, window: 2 * time.Minute,
		devices: map[Id]string{here: "This laptop", laptop.sidecarId: "Laptop", enclave.sidecarId: "Build", net.owner.sidecarId: "Office"},
		members: map[Id]string{net.member: "me@acme.example", state.Sidecar(net.owner.sidecarId).MemberId: "sam@acme.example"},
		writes:  newFileWrites(),
		until:   time.Unix(changed, 0),
	}
	changes.writes.agents[run] = "Codex"
	key := fileIdentity{scope: fileScope{where: 1, repoId: repo, refId: ref}, id: file}
	inRepo := func(signerId Id, version uint64) fileChange {
		return changes.repo(repo, ref, file, "plan.md", signerId, version, changed)
	}
	for name, one := range map[string]struct {
		got  fileChange
		want fileChange
	}{
		"here":                {got: inRepo(here, 9), want: fileChange{by: FileChangedByYou}},
		"on another device":   {got: inRepo(laptop.sidecarId, 9), want: fileChange{by: FileChangedByYou, device: "Laptop"}},
		"on one with no name": {got: inRepo(unnamed.sidecarId, 9), want: fileChange{by: FileChangedByYou}},
		"by a member":         {got: inRepo(net.owner.sidecarId, 9), want: fileChange{by: FileChangedByPerson, writer: "sam@acme.example", device: "Office"}},
		"by an enclave":       {got: inRepo(enclave.sidecarId, 9), want: fileChange{}},
		"by nobody known":     {got: inRepo(NewId(), 9), want: fileChange{}},
		"without a signer":    {got: inRepo(Id{}, 9), want: fileChange{}},
	} {
		if one.got != one.want {
			t.Errorf("%s: %+v", name, one.got)
		}
	}
	// the record knows an agent's version, and its name
	changes.writes.files[key] = []*fileWrite{{runId: run, millis: 1, version: 9}, {runId: unknownRun, millis: 1, version: 8}, {person: true, millis: 1, version: 7}}
	for version, want := range map[uint64]fileChange{
		9: {by: FileChangedByAgent, writer: "Codex", device: "Build"}, 8: {}, 7: {by: FileChangedByYou, device: "Build"}, 6: {},
	} {
		if got := inRepo(enclave.sidecarId, version); got != want {
			t.Errorf("version %d: %+v", version, got)
		}
	}
	// before the record was read, an agent of the person's may have made it
	if got := changes.repo(repo, ref, file, "plan.md", here, 1, changed+1); got != (fileChange{}) {
		t.Errorf("a change after what was read: %+v", got)
	}
	writes := changes.writes
	changes.writes = nil
	if got := inRepo(here, 1); got != (fileChange{}) {
		t.Errorf("without the record: %+v", got)
	}
	changes.writes = writes
	delete(changes.members, state.Sidecar(net.owner.sidecarId).MemberId)
	if got := inRepo(net.owner.sidecarId, 9); got != (fileChange{}) {
		t.Errorf("a member with no name here: %+v", got)
	}

	// on a disk only the record says who, by the contents or by the time
	disk := fileIdentity{scope: fileScope{where: 3, deviceId: here}, id: onDisk}
	if got := changes.disk(disk, "a.md", nil, changed); got != (fileChange{}) {
		t.Errorf("a file that another program changed: %+v", got)
	}
	changes.writes.files[disk] = []*fileWrite{{person: true, millis: 1000 * (changed + 60)}, {runId: run, millis: 1000 * (changed - 30)}, {runId: unknownRun, millis: 1000 * (changed + 600), sum: []byte{7}}}
	if got := changes.disk(disk, "a.md", nil, changed); got != (fileChange{by: FileChangedByAgent, writer: "Codex"}) {
		t.Errorf("the nearest write: %+v", got)
	}
	if got := changes.disk(disk, "a.md", nil, changed+3600); got != (fileChange{}) {
		t.Errorf("a change long after: %+v", got)
	}
	changes.writes.paths[fileWritePath{deviceId: here, path: "a.md"}] = []*fileWrite{{person: true, millis: 1, sum: []byte{8}}}
	if got := changes.disk(disk, "a.md", []byte{8}, changed+3600); got != (fileChange{by: FileChangedByYou}) {
		t.Errorf("the write of these contents: %+v", got)
	}
	if core.Identity().SidecarId != here {
		t.Error("the fixture's device is another")
	}
}

// Another host says who changed its file, which is shown only as one of the three, and never on its word alone as an id.
func TestFileChangeOfAnotherHost(t *testing.T) {
	for _, one := range []struct {
		by, writer, device string
		want               fileChange
	}{
		{by: "you", writer: "Sam", device: "Phone", want: fileChange{by: FileChangedByYou, device: "Phone"}},
		{by: "agent", writer: "Codex", device: "", want: fileChange{by: FileChangedByAgent, writer: "Codex"}},
		{by: "person", writer: "Sam\x1b[31m", device: "Office", want: fileChange{by: FileChangedByPerson, writer: mailCleanLine("Sam\x1b[31m", 256), device: "Office"}},
		{by: "agent", writer: "", device: "Phone", want: fileChange{}},
		{by: "", writer: "0191b2-an-id", device: "Phone", want: fileChange{}},
		{by: "root", writer: "root", device: "", want: fileChange{}},
	} {
		if got := fileChangeOfHost(one.by, one.writer, one.device); got != one.want {
			t.Errorf("%q %q: %+v", one.by, one.writer, got)
		}
	}
}

// Each letter is answered from the names that were read, with no file opened and nothing in it but names. Whether the
// person may read one is asked again at every letter.
func TestFileCardsAtEachLetter(t *testing.T) {
	core, _, _ := testFileEditorHost(t)
	allowed := map[string]bool{"": true, "plans/roof.md": true, "plans/rooms.md": true}
	repo := &FileFindRepo{Remote: EvsRepoRemote{Url: "ur://acme/shared"}, Allow: func(name string) bool { return allowed[name] }}
	gone := testFileMailCandidate("notes/roofs-gone.txt", 1)
	folder := testFileMailCandidate("roof", 1)
	folder.file.Kind = "folder"
	held := []*fileCandidate{}
	for _, name := range []string{"plans/roof.md", "plans/rooms.md"} {
		candidate := testFileMailCandidate(name, 1)
		candidate.repo = repo
		held = append(held, candidate)
	}
	sets := []*fileNameSet{newFileNameSet(fileScope{where: 3, deviceId: core.Identity().SidecarId}, "", gone, folder), newFileNameSet(fileScope{where: 1}, "ur://acme/shared/", held...)}
	core.editors().typed = &fileTypedNames{deviceId: core.Identity().SidecarId, read: core.clock.Now(), sets: sets}
	typed := func(words string) []string {
		t.Helper()
		found, err := core.FileCards(t.Context(), FileOpenArgs{Query: words, Typing: true})
		if err != nil {
			t.Fatal(err)
		}
		paths := []string{}
		for _, card := range found.Cards {
			if card.Preview != "" || card.Mail != nil || len(card.DraftIds) != 0 || card.Name == "" || card.Location == "" {
				t.Errorf("a name's card: %+v", card)
			}
			paths = append(paths, card.Path)
		}
		slices.Sort(paths)
		return paths
	}
	if got := typed("roo"); !slices.Equal(got, []string{"notes/roofs-gone.txt", "ur://acme/shared/plans/roof.md", "ur://acme/shared/plans/rooms.md"}) {
		t.Errorf("three letters: %v", got)
	}
	allowed["plans/roof.md"] = false
	if got := typed("roof"); !slices.Equal(got, []string{"notes/roofs-gone.txt"}) {
		t.Errorf("a file that was taken away between two letters: %v", got)
	}
	allowed[""] = false
	if got := typed("room"); len(got) != 0 {
		t.Errorf("a repo that was taken away: %v", got)
	}
	// typing opens nothing
	if _, err := core.FileOpen(t.Context(), FileOpenArgs{Path: "notes/roofs-gone.txt", Typing: true}); err == nil {
		t.Error("a file opened while its name was typed")
	}
}

// A version that an agent of theirs has just written is the agent's, though their record can't say so yet: the merge
// notice said "your change" of it.
func TestFileEditorVersionChangedByTheirAgent(t *testing.T) {
	you, agent := fileChange{by: FileChangedByYou, device: "build1"}, fileChange{by: FileChangedByAgent, writer: "build-helper"}
	for _, each := range []struct {
		name    string
		version fileEditorVersion
		want    fileChange
	}{
		{name: "the record has nothing of it", version: fileEditorVersion{writer: "build-helper", byAgent: true, change: you},
			want: fileChange{by: FileChangedByAgent, writer: "build-helper", device: "build1"}},
		{name: "nothing says who", version: fileEditorVersion{writer: "build-helper", byAgent: true}, want: agent},
		{name: "the record names it", version: fileEditorVersion{writer: "an agent on build1", byAgent: true, change: agent}, want: agent},
		{name: "the person's own", version: fileEditorVersion{writer: fileWriterPerson, change: you}, want: you},
		{name: "another person's agent", version: fileEditorVersion{writer: "an agent on Ben's laptop", byAgent: true,
			change: fileChange{by: FileChangedByPerson, writer: "ben@example.com"}}, want: fileChange{by: FileChangedByPerson, writer: "ben@example.com"}},
		{name: "the record says only that it is the person's", version: fileEditorVersion{writer: "build-helper", byAgent: true,
			change: fileChange{by: FileChangedByYou}}, want: agent},
		{name: "the record names another agent", version: fileEditorVersion{writer: "build-helper", byAgent: true,
			change: fileChange{by: FileChangedByAgent, writer: "Codex"}}, want: fileChange{by: FileChangedByAgent, writer: "Codex"}},
		{name: "a device of the person's", version: fileEditorVersion{writer: "Office", change: fileChange{by: FileChangedByYou, device: "Office"}},
			want: fileChange{by: FileChangedByYou, device: "Office"}},
		{name: "a device that the record doesn't know", version: fileEditorVersion{writer: "Office"}, want: fileChange{writer: "Office"}},
		{name: "a writer that is only an id", version: fileEditorVersion{writer: NewId().String()}, want: fileChange{}},
	} {
		if changed := each.version.changedBy(); changed != each.want {
			t.Errorf("%s: changed by %+v, want %+v", each.name, changed, each.want)
		}
	}
}
