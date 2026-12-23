//go:build !ios_extension

// Erasing one file, against the stand-in evs at format 2 (§11.12's file and holders rows; STORE-4; evs_file_erase.go,
// evs_erase_holders.go, evs_peer_refs.go): the removal and the one DROP a file's erasure sends in an ordinary general
// repo, held to what the person was shown; who may erase, and where, each refused before anything is sent; the sealed
// note's layout, which mail's reader takes for another's; and what peers name in HeadCheck, kept for repos they read,
// bounded and read back after a restart. The keys route and the holders on evs's engine are
// sidecartest/evs_file_erase_test.go's, and the history route's evsservice/check_file_erase_client_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestEvsFileEraseNoteLayout(t *testing.T) {
	refId := evsTestId("ref")
	for _, path := range []string{"notes/plan.md", "a", "two\nlines", " spaced "} {
		note := &evsFileEraseNote{refId: refId, version: 7, removalVersion: 12, path: path}
		parsed, ok := parseEvsFileEraseNote(note.bytes())
		if !ok || *parsed != *note {
			t.Fatalf("%q read back as %+v, %t", path, parsed, ok)
		}
		if _, _, ok := parseMailErasureNote(note.bytes()); ok {
			t.Fatalf("mail reads the note of %q as its own", path)
		}
	}
	whole := (&evsFileEraseNote{refId: refId, version: 7, removalVersion: 12, path: "a"}).bytes()
	for label, foreign := range map[string][]byte{
		"none":                   nil,
		"a message's":            []byte("m/202612/ab/" + refId.String()),
		"no path":                bytes.TrimSuffix(whole, []byte("a")),
		"another header":         append([]byte("x"), whole...),
		"a version with a plus":  bytes.Replace(whole, []byte("7 12"), []byte("+7 12"), 1),
		"a version of leading 0": bytes.Replace(whole, []byte("7 12"), []byte("07 12"), 1),
	} {
		if _, ok := parseEvsFileEraseNote(foreign); ok {
			t.Fatalf("%s parsed as a file erasure's note", label)
		}
	}
	// a run again of one erasure is that erasure, and another file's or version's is not
	id := evsFileErasureId(evsTestId("repo"), refId, "a", 7)
	if id != evsFileErasureId(evsTestId("repo"), refId, "a", 7) || id == evsFileErasureId(evsTestId("repo"), refId, "a", 8) ||
		id == evsFileErasureId(evsTestId("repo"), refId, "b", 7) {
		t.Fatal("an erasure's id does not follow its file and version")
	}
}

// A writer at format 2, a repo admin, whose dry runs always match, with readers besides itself.
func newEvsTestFileEraser(t *testing.T, readers ...Id) (*evsTestWriter, *evsTestDropServer, *evsTestDropCapture) {
	t.Helper()
	writer, server, capture := newEvsTestDropPusher(t)
	matches := true
	server.listMatch = &matches
	config := writer.world.config
	config.stateLock.Lock()
	config.readers = append(config.readers, readers...)
	config.stateLock.Unlock()
	return writer, server, capture
}

func TestEvsFileEraseSendsARemovalAndOneDropNow(t *testing.T) {
	reader := evsTestId("another reader")
	writer, server, capture := newEvsTestFileEraser(t, reader)
	for _, content := range []string{"one", "two"} {
		if _, err := writer.write(t, "secret.txt", []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	preview, err := writer.repo.PreviewFileErase(context.Background(), &EvsFileErasePreviewArgs{Path: "secret.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Route != EvsFileEraseHistory || preview.VersionCount != 2 || preview.FreedBytes != 4096 {
		t.Fatalf("the preview %+v", preview)
	}
	if len(preview.Holders) != 1 || preview.Holders[0].SidecarId != reader {
		t.Fatalf("the preview's holders %+v", preview.Holders)
	}
	standing, _ := writer.world.head()
	erased, err := writer.repo.EraseFile(context.Background(), &EvsFileEraseArgs{PreviewId: preview.PreviewId, ConfirmPath: "secret.txt", ConfirmWord: EvsFileEraseConfirmWord})
	if err != nil {
		t.Fatal(err)
	}
	head, _ := writer.world.head()
	drops := capture.drops(t)
	if head != standing+2 || len(drops) != 1 {
		t.Fatalf("the head moved from %d to %d with %d drops", standing, head, len(drops))
	}
	dropped := drops[0]
	path := dropped.Drop.History.GetPaths()[0]
	if len(dropped.Changes) != 0 || path.GetBoundary() != EvsDropBoundaryRemoved || path.GetThroughVersion() != 3 ||
		dropped.Drop.History.GetNotBeforeMs() != dropped.Statement.Push.GetTimeMs() {
		t.Fatalf("the DROP %v", dropped.Drop.History)
	}
	metadata, err := EvsOpenMetadata(evsTestKeys(t, writer.world.repoId, dropped.Statement.Push.GetGeneration()).manifest, dropped.SealedMetadata)
	if err != nil {
		t.Fatal(err)
	}
	erasureId, complete, callerNote, err := ParseEvsEraseNote(metadata.GetErasureNote())
	if err != nil || !complete || erasureId != erased.ErasureId {
		t.Fatalf("the DROP's note names %s, complete %t: %v", erasureId, complete, err)
	}
	note, ok := parseEvsFileEraseNote(callerNote)
	if !ok || note.path != "secret.txt" || note.version != 2 || note.removalVersion != standing+1 {
		t.Fatalf("the DROP's note %+v", note)
	}

	// as evs lists the drop, the erasure in each of its states
	dropId, _ := IdFromBytes(dropped.Drop.History.GetDropId())
	status := &protocol.EvsDropStatus{
		DropId: dropId.Bytes(), RefId: writer.world.refId.Bytes(), PushId: dropped.Statement.Push.GetPushId(), Version: head,
		NotBeforeMs: dropped.Drop.History.GetNotBeforeMs(), State: protocol.EvsDropState_EVS_DROP_PENDING,
	}
	server.stateLock.Lock()
	server.drops = []*protocol.EvsDropStatus{status}
	server.stateLock.Unlock()
	for _, c := range []struct {
		state protocol.EvsDropState
		want  string
	}{
		{state: protocol.EvsDropState_EVS_DROP_PENDING, want: SidecarErasureRewriting},
		{state: protocol.EvsDropState_EVS_DROP_EXECUTING, want: SidecarErasureRewriting},
		{state: protocol.EvsDropState_EVS_DROP_REFUSED, want: SidecarErasureStalled},
		{state: protocol.EvsDropState_EVS_DROP_DONE, want: SidecarErasureDone},
	} {
		server.stateLock.Lock()
		status.State = c.state
		server.stateLock.Unlock()
		listed, err := writer.repo.fileEraseDrops(context.Background())
		if err != nil || len(listed) != 1 {
			t.Fatalf("the drop in state %s lists %v: %v", c.state, listed, err)
		}
		if erasure := listed[0].erasure; erasure.State != c.want || erasure.Path != "secret.txt" || erasure.ErasureId != erased.ErasureId || erasure.Finish.IsZero() == (c.want == SidecarErasureRewriting) {
			t.Fatalf("the drop in state %s: %+v", c.state, erasure)
		}
		if mark := listed[0].mark; mark.version != head || mark.refId != writer.world.refId {
			t.Fatalf("a device must sync past %d of %s", mark.version, mark.refId)
		}
	}
}

func TestEvsFileEraseHoldsToWhatThePersonWasShown(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	if _, err := writer.write(t, "secret.txt", []byte("one")); err != nil {
		t.Fatal(err)
	}
	preview, err := writer.repo.PreviewFileErase(context.Background(), &EvsFileErasePreviewArgs{Path: "secret.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.write(t, "secret.txt", []byte("two")); err != nil {
		t.Fatal(err)
	}
	standing, _ := writer.world.head()
	args := &EvsFileEraseArgs{PreviewId: preview.PreviewId, ConfirmPath: "secret.txt", ConfirmWord: EvsFileEraseConfirmWord}
	if _, err := writer.repo.EraseFile(context.Background(), args); !errors.Is(err, ErrEvsFileEraseStale) {
		t.Fatalf("a file written since the preview: %v", err)
	}
	// the lock turned on since the preview: judged at the act
	if preview, err = writer.repo.PreviewFileErase(context.Background(), &EvsFileErasePreviewArgs{Path: "secret.txt"}); err != nil {
		t.Fatal(err)
	}
	writer.world.config.repo.Lock = protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED
	args.PreviewId = preview.PreviewId
	if _, err := writer.repo.EraseFile(context.Background(), args); !errors.Is(err, ErrEvsFileEraseRefused) {
		t.Fatalf("a repo locked since the preview: %v", err)
	}
	if head, _ := writer.world.head(); head != standing || len(capture.drops(t)) != 0 {
		t.Fatalf("a refused erasure moved the head from %d to %d with %d drops", standing, head, len(capture.drops(t)))
	}
}

func TestEvsFileEraseRefusesWhereItCannotDestroy(t *testing.T) {
	writer, _, _ := newEvsTestFileEraser(t)
	if _, err := writer.write(t, "notes/secret.txt", []byte("one")); err != nil {
		t.Fatal(err)
	}
	preview := func(path string) error {
		_, err := writer.repo.PreviewFileErase(context.Background(), &EvsFileErasePreviewArgs{Path: path})
		return err
	}
	if err := preview("notes/secret.txt"); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]error{
		"notes":                 ErrEvsFileErasePath,
		".ur-index/i1/settings": ErrEvsFileErasePath,
		"":                      ErrEvsFileErasePath,
		"absent.txt":            ErrEvsPathAbsent,
	} {
		if err := preview(path); !errors.Is(err, want) {
			t.Fatalf("%q: %v, want %v", path, err, want)
		}
	}
	if _, err := writer.repo.PreviewFileErase(context.Background(), &EvsFileErasePreviewArgs{RefName: evsIndexRefName, Path: "x"}); !errors.Is(err, ErrEvsFileErasePath) {
		t.Fatalf("a reserved ref: %v", err)
	}
	repo := writer.world.config.repo
	for _, kind := range []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET,
		protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_AGENTS,
	} {
		repo.Kind = kind
		if err := preview("notes/secret.txt"); !errors.Is(err, ErrEvsFileEraseRefused) {
			t.Fatalf("a repo of kind %s: %v", kind, err)
		}
	}
	repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	evsTestDropSignerEnclave(writer.world.config, writer.world.signer.sidecarId, true)
	if err := preview("notes/secret.txt"); !errors.Is(err, ErrEvsFileEraseRefused) {
		t.Fatalf("an enclave: %v", err)
	}
	evsTestDropSignerEnclave(writer.world.config, writer.world.signer.sidecarId, false)
	admins := repo.Admins
	repo.Admins = nil
	if err := preview("notes/secret.txt"); !errors.Is(err, ErrEvsFileEraseRefused) {
		t.Fatalf("no admin of the repo: %v", err)
	}
	repo.Admins = admins
	// outside format 2 an ordinary repo's content cannot be destroyed, and the act says so before it removes anything
	writer.test.client.SetFormat2Source(func() bool { return false })
	if err := preview("notes/secret.txt"); !errors.Is(err, ErrEvsFileEraseUnsupported) {
		t.Fatalf("outside format 2: %v", err)
	}
}

func TestEvsPeerRefsKeepWhatAReaderNamed(t *testing.T) {
	world := newEvsTestWorld(t)
	reader, stranger := evsTestId("reader peer"), evsTestId("stranger peer")
	world.config.stateLock.Lock()
	world.config.readers = append(world.config.readers, reader)
	world.config.stateLock.Unlock()
	client := world.reader(t, evsTestId("reader")).client
	named := func(refId Id, version uint64) []*protocol.RefHead {
		return []*protocol.RefHead{{RepoId: world.repoId.Bytes(), RefId: refId.Bytes(), Version: version, Chain: evsTestBytes("chain", 32)}}
	}
	client.NotePeerRefs(reader, named(world.refId, 4))
	client.NotePeerRefs(stranger, named(world.refId, 9))
	client.NotePeerRefs(reader, []*protocol.RefHead{{RepoId: []byte("short"), RefId: world.refId.Bytes(), Version: 9}})
	kept := client.peerRefNotes().of(world.repoId, world.refId)
	if len(kept) != 1 || kept[reader].version != 4 {
		t.Fatalf("the notes %v", kept)
	}
	// the newest exchange stands, and a restarted device reads it back
	client.NotePeerRefs(reader, named(world.refId, 6))
	restarted := &EvsClient{args: client.args, settings: client.settings, clock: client.clock, log: client.log}
	if kept := restarted.peerRefNotes().of(world.repoId, world.refId); len(kept) != 1 || kept[reader].version != 6 || kept[reader].at.IsZero() {
		t.Fatalf("the notes read back %v", kept)
	}
	// past the bound the oldest goes, from the store too
	notes := restarted.peerRefNotes()
	settings := *client.settings
	settings.PeerRefNoteCount = 1
	notes.settings = &settings
	later := evsPeerRefKey{peerId: reader, repoId: world.repoId, refId: evsTestId("another ref")}
	now := client.clock.Now().Add(time.Minute)
	notes.note(map[evsPeerRefKey]evsSyncMark{later: {version: 2, at: now}}, now)
	again := (&EvsClient{args: client.args, settings: client.settings, clock: client.clock, log: client.log}).peerRefNotes()
	if len(again.of(world.repoId, world.refId)) != 0 || again.of(world.repoId, later.refId)[reader].version != 2 {
		t.Fatalf("past the bound: %v", again.notes)
	}
}

// A device that read the repo at the ERASE's pin and is not known to have synced since is listed; one whose access is
// gone is marked; and a pin this device no longer keeps falls back to who reads now.
func TestEvsErasureHoldersFollowThePinAndTheSyncs(t *testing.T) {
	world := newEvsTestWorld(t)
	client := world.reader(t, evsTestId("reader")).client
	repo := client.Repo(world.repoId)
	self := client.args.Identity().SidecarId
	eraser, synced, early, away := evsTestId("eraser"), evsTestId("synced"), evsTestId("early"), evsTestId("away")
	at := client.clock.Now()
	then := &evsTestConfig{repo: world.config.repo, readers: []Id{self, eraser, synced, early, away}}
	world.config.stateLock.Lock()
	world.config.readers = []Id{self, eraser, synced, early}
	world.config.states = map[uint64]GkmAuthView{41: then}
	world.config.stateLock.Unlock()
	mark := &evsErasureMark{at: at, authPin: &bridge.AuthPin{Version: 41, Chain: evsTestBytes("auth chain", 32)}, eraserId: eraser, eraseVersion: 3, refId: world.refId, version: 8}
	syncs := map[Id]map[Id]evsSyncMark{
		world.refId: {
			synced: {version: 8, at: at.Add(time.Minute)},
			// the removal was in what it read, and it signed before the keys went: it may hold them
			early: {version: 8, at: at.Add(-time.Second)},
		},
		EvsErasureRefId(world.repoId): {away: {version: 2, at: at.Add(-time.Hour)}},
	}
	holders := repo.erasureHolders(world.config, mark, syncs)
	found := map[Id]*SidecarErasureHolder{}
	for _, holder := range holders {
		found[holder.SidecarId] = holder
	}
	if len(found) != 2 || found[early] == nil || found[early].Removed || found[away] == nil || !found[away].Removed || !found[away].LastSync.Equal(at.Add(-time.Hour)) {
		t.Fatalf("the holders %v", found)
	}
	// the ERASE itself read is enough
	syncs[EvsErasureRefId(world.repoId)][away] = evsSyncMark{version: 3, at: at}
	if holders := repo.erasureHolders(world.config, mark, syncs); len(holders) != 1 || holders[0].SidecarId != early {
		t.Fatalf("once away read the ERASE: %v", holders)
	}
	world.config.stateLock.Lock()
	world.config.atErr = ErrConfigPinNotRetained
	world.config.stateLock.Unlock()
	delete(syncs, EvsErasureRefId(world.repoId))
	if holders := repo.erasureHolders(world.config, mark, syncs); len(holders) != 1 || holders[0].SidecarId != early {
		t.Fatalf("at a pin no longer kept: %v", holders)
	}
}
