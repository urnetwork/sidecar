//go:build !ios_extension && !sidecar_http

// A device's list in the network's listeners repo on both sides of §19.11's format2 gate (DESIGN-COMPUTE §26.6): kept
// while the gate is closed, versionless once it is open, and read alike.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The list of writer's device with a socket at port, as its publisher marshals it at updated.
func listenersKeptTestFile(t *testing.T, sidecarId Id, port uint32, updated time.Time) []byte {
	t.Helper()
	data, err := MarshalListenersFile(&protocol.ListenersFile{
		V: ListenersFileVersion, Sidecar: sidecarId.Bytes(), Updated: updated.UnixMilli(),
		Entries: []*protocol.ListenersEntry{{
			Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: port, Bind: listenersBindAnyIpv4, Desc: "sample",
			DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_LABEL,
		}},
	}, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Outside the gate a list lands kept, the same list writes nothing, a changed one lands, and only the newest reads. Once
// the gate opens the same list is written versionless. The viewer's own reading takes each from another device.
func TestListenersFileOnBothSidesOfTheFormatGate(t *testing.T) {
	writer, readerId := newListenersRepoEvsWriter(t)
	writerId := writer.world.signer.sidecarId
	path := ListenersFilePath(writerId)
	settings := DefaultListenersSettings()
	writer.server.know(listenersFileDirectory, path)
	admitted := false
	writer.server.format2 = false
	writer.test.client.SetFormat2Source(func() bool { return admitted })
	reader := writer.world.reader(t, readerId)
	reader.client.EnableFormat2Reader()
	readerRepo := reader.client.Repo(writer.world.repoId)

	write := func(port uint32, updated time.Time) {
		t.Helper()
		if err := writeListenersFile(t.Context(), writer.repo, writerId, listenersKeptTestFile(t, writerId, port, updated), settings); err != nil {
			t.Fatal(err)
		}
	}
	// what another device's view reads, which must be the file's version of versioning, listing port
	requireRead := func(port uint32, version uint64, versioning protocol.EvsVersioning) {
		t.Helper()
		info, err := readerRepo.ReadHead(t.Context(), &EvsReadArgs{Path: path, Fresh: true}, &bytes.Buffer{})
		if err != nil || info.Version != version || info.Versioning != uint32(versioning) {
			t.Fatalf("the newest is %+v, %v; want version %d of %s", info, err, version, versioning)
		}
		reads, err := readListenersFiles(t.Context(), readerRepo, nil, settings)
		if err != nil || len(reads) != 1 || reads[0].SidecarId != writerId || reads[0].Signer != writerId || reads[0].Version != version {
			t.Fatalf("the view reads %+v, %v", reads, err)
		}
		file, err := ParseListenersFile(reads[0].Data, writerId, settings)
		if err != nil || len(file.GetEntries()) != 1 || file.GetEntries()[0].GetPort() != port {
			t.Fatalf("the view's list: %v, %v", file, err)
		}
	}

	start := aclTestNow
	write(3000, start)
	requireRead(3000, 1, protocol.EvsVersioning_EVS_VERSIONING_KEPT)
	posts, _ := writer.server.sentCounts()
	write(3000, start.Add(6*time.Hour))
	if again, _ := writer.server.sentCounts(); again != posts {
		t.Fatalf("an unchanged list took %d pushes", again-posts)
	}
	write(4000, start.Add(7*time.Hour))
	requireRead(4000, 2, protocol.EvsVersioning_EVS_VERSIONING_KEPT)

	// the older list may show what its person has hidden since, so its number reads nothing
	older := &bytes.Buffer{}
	if info, err := readerRepo.ReadVersion(t.Context(), &EvsReadArgs{Path: path, Version: 1}, older); info != nil ||
		!errors.Is(err, ErrEvsCollected) || older.Len() != 0 {
		t.Fatalf("an older list reads: %+v, %v, %d bytes", info, err, older.Len())
	}

	admitted = true
	writer.server.format2 = true
	write(4000, start.Add(13*time.Hour))
	requireRead(4000, 3, protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
	write(5000, start.Add(14*time.Hour))
	requireRead(5000, 4, protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
}

// The one versioning of a list, whatever the rules or the path's newest version say, and what a list never takes.
func TestListenersFileVersioningFollowsTheGate(t *testing.T) {
	for _, admitted := range []bool{true, false} {
		args := func(change func(args *EvsVersioningArgs)) *EvsVersioningArgs {
			args := &EvsVersioningArgs{
				Options: &EvsWriteOptions{}, RepoKind: protocol.RepoKind_REPO_KIND_LISTENERS, RefName: EvsMainRefName,
				RefMode: protocol.EvsRefMode_EVS_REF_FILE, Path: ListenersFilePath(evsTestId("a lister")), Format2Admitted: admitted,
			}
			if change != nil {
				change(args)
			}
			return args
		}
		if versioning, err := EvsVersioningFor(args(nil)); err != nil || versioning != EvsListenersVersioning(admitted) {
			t.Errorf("admitted %t: %d, %v", admitted, versioning, err)
		}
		for name, change := range map[string]func(args *EvsVersioningArgs){
			"a git ref":     func(args *EvsVersioningArgs) { args.RefMode = protocol.EvsRefMode_EVS_REF_GIT },
			"creates only":  func(args *EvsVersioningArgs) { args.CreatesOnly = true },
			"a locked repo": func(args *EvsVersioningArgs) { args.Locked = true },
			"versioning on": func(args *EvsVersioningArgs) { args.Options.Versioning = EvsVersioningOn },
			"the index":     func(args *EvsVersioningArgs) { args.Options.Reserved = EvsReservedIndex },
		} {
			if versioning, err := EvsVersioningFor(args(change)); !errors.Is(err, ErrEvsVersioningSetting) {
				t.Errorf("%s, admitted %t: %d, %v", name, admitted, versioning, err)
			}
		}
	}
}
