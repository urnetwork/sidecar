//go:build !ios_extension && !sidecar_http

// A device's list in the network's listeners repo (DESIGN-COMPUTE §26.6): versionless, so only the newest one exists.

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

// Each list lands versionless, and only the newest reads. The viewer's own reading takes each from another device.
func TestListenersFileKeepsItsNewestListAlone(t *testing.T) {
	writer, readerId := newListenersRepoEvsWriter(t)
	writerId := writer.world.signer.sidecarId
	path := ListenersFilePath(writerId)
	settings := DefaultListenersSettings()
	writer.server.know(listenersFileDirectory, path)
	// as the hosted store does with a versionless file's replaced content
	writer.world.collectedPaths = map[string]bool{path: true}
	reader := writer.world.reader(t, readerId)
	readerRepo := reader.client.Repo(writer.world.repoId)

	write := func(port uint32, updated time.Time) {
		t.Helper()
		if err := writeListenersFile(t.Context(), writer.repo, writerId, listenersKeptTestFile(t, writerId, port, updated)); err != nil {
			t.Fatal(err)
		}
	}
	// what another device's view reads, which must be the file's version, versionless, listing port
	requireRead := func(port uint32, version uint64) {
		t.Helper()
		info, err := readerRepo.ReadHead(t.Context(), &EvsReadArgs{Path: path, Fresh: true}, &bytes.Buffer{})
		if err != nil || info.Version != version || info.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
			t.Fatalf("the newest is %+v, %v; want version %d, versionless", info, err, version)
		}
		reads, err := readListenersSlots(t.Context(), readerRepo, settings, nil)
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
	requireRead(3000, 1)
	write(4000, start.Add(7*time.Hour))
	requireRead(4000, 2)

	// the older list may show what its person has hidden since, so its number reads nothing
	older := &bytes.Buffer{}
	if info, err := readerRepo.ReadVersion(t.Context(), &EvsReadArgs{Path: path, Version: 1}, older); info != nil ||
		!errors.Is(err, ErrEvsCollected) || older.Len() != 0 {
		t.Fatalf("an older list reads: %+v, %v, %d bytes", info, err, older.Len())
	}
}

// The one versioning of a list, whatever the rules or the path's newest version say, and what a list never takes.
func TestListenersFileVersioningIsOne(t *testing.T) {
	args := func(change func(args *EvsVersioningArgs)) *EvsVersioningArgs {
		args := &EvsVersioningArgs{
			Options: &EvsWriteOptions{}, RepoKind: protocol.RepoKind_REPO_KIND_LISTENERS, RefName: EvsMainRefName,
			RefMode: protocol.EvsRefMode_EVS_REF_FILE, Path: ListenersFilePath(evsTestId("a lister")), WritesFormat2: true,
		}
		if change != nil {
			change(args)
		}
		return args
	}
	if versioning, err := EvsVersioningFor(args(nil)); err != nil || versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		t.Errorf("a list: %d, %v", versioning, err)
	}
	for name, change := range map[string]func(args *EvsVersioningArgs){
		"a git ref":     func(args *EvsVersioningArgs) { args.RefMode = protocol.EvsRefMode_EVS_REF_GIT },
		"creates only":  func(args *EvsVersioningArgs) { args.CreatesOnly = true },
		"a locked repo": func(args *EvsVersioningArgs) { args.Locked = true },
		"versioning on": func(args *EvsVersioningArgs) { args.Options.Versioning = EvsVersioningOn },
		"the index":     func(args *EvsVersioningArgs) { args.Options.Reserved = EvsReservedIndex },
	} {
		if versioning, err := EvsVersioningFor(args(change)); !errors.Is(err, ErrEvsVersioningSetting) {
			t.Errorf("%s: %d, %v", name, versioning, err)
		}
	}
}
