//go:build !ios_extension

// Erasing one file, against the stand-in evs at format 2 (§11.12's file and holders rows; STORE-4; evs_file_erase.go,
// evs_erase_holders.go, evs_peer_refs.go): the removal and the one DROP a file's erasure sends in an ordinary general
// repo, held to what the person was shown; who may erase, and where, each refused before anything is sent; the sealed
// note's layout, which mail's reader takes for another's; what peers name in HeadCheck, kept for repos they read,
// bounded and read back after a restart; and the record of an erasure not finished (evs_file_erase_journal.go), carried on
// by the client's loop and held once this device may erase there no more. The keys route and the holders on evs's engine are
// sidecartest/evs_file_erase_test.go's, and the history route's evsservice/check_file_erase_client_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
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
		if mark := listed[0].mark; mark.dropVersion != head || mark.refId != writer.world.refId {
			t.Fatalf("a device must sync past %d of %s", mark.dropVersion, mark.refId)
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

// A device that read the repo at an ERASE's pin and is not known to have read past the newest ERASE is listed, whatever it
// signed on the file's ref and whenever; one whose access is gone is marked; and a pin this device no longer keeps falls
// back to who reads now.
func TestEvsErasureHoldersFollowThePinsAndTheSyncs(t *testing.T) {
	world := newEvsTestWorld(t)
	client := world.reader(t, evsTestId("reader")).client
	repo := client.Repo(world.repoId)
	self := client.args.Identity().SidecarId
	eraser, synced, filed, away := evsTestId("eraser"), evsTestId("synced"), evsTestId("filed"), evsTestId("away")
	at := client.clock.Now()
	first := &evsTestConfig{repo: world.config.repo, readers: []Id{self, eraser, synced, filed, away}}
	world.config.stateLock.Lock()
	world.config.readers = []Id{self, eraser, synced, filed}
	world.config.states = map[uint64]GkmAuthView{41: first, 42: &evsTestConfig{repo: world.config.repo, readers: []Id{self, eraser, synced, filed}}}
	world.config.stateLock.Unlock()
	pin := func(version uint64) *bridge.AuthPin {
		return &bridge.AuthPin{Version: version, Chain: evsTestBytes("auth chain", 32)}
	}
	// away read the repo at the first ERASE alone
	mark := &evsErasureMark{
		reads: []evsErasureRead{{at: at.Add(-time.Hour), authPin: pin(41)}, {at: at, authPin: pin(42)}},
		at:    at, eraserId: eraser, eraseVersion: 3, refId: world.refId,
	}
	erasureRefId := EvsErasureRefId(world.repoId)
	syncs := map[Id]map[Id][]evsSyncMark{
		world.refId: {
			// it read and wrote the file's ref long after, which says nothing of the keys it holds
			filed: {{version: 7, at: at.Add(-time.Minute)}, {version: 90, at: at.Add(time.Hour)}},
		},
		erasureRefId: {
			// its clock is behind: what it read decides
			synced: {{version: 3, at: at.Add(-time.Hour)}},
			away:   {{version: 2, at: at.Add(-time.Hour)}},
		},
	}
	list := func(mark *evsErasureMark) map[Id]*SidecarErasureHolder {
		found := map[Id]*SidecarErasureHolder{}
		for _, holder := range repo.erasureHolders(world.config, mark, syncs) {
			found[holder.SidecarId] = holder
		}
		return found
	}
	found := list(mark)
	if len(found) != 2 || found[filed] == nil || found[filed].Removed || !found[filed].LastSync.Equal(at.Add(-time.Minute)) ||
		found[away] == nil || !found[away].Removed || !found[away].LastSync.Equal(at.Add(-time.Hour)) {
		t.Fatalf("the holders %v", found)
	}
	// the newest ERASE itself read is enough
	syncs[erasureRefId][away] = append(syncs[erasureRefId][away], evsSyncMark{version: 3, at: at})
	if found := list(mark); len(found) != 1 || found[filed] == nil {
		t.Fatalf("once away read the ERASE: %v", found)
	}
	// a DROP is on the file's ref, and what that ref shows counts for it
	dropped := &evsErasureMark{reads: mark.reads[1:], at: at, eraserId: eraser, refId: world.refId, dropVersion: 90}
	if found := list(dropped); len(found) != 1 || found[synced] == nil {
		t.Fatalf("a file erased by a DROP: %v", found)
	}
	world.config.stateLock.Lock()
	world.config.atErr = ErrConfigPinNotRetained
	world.config.stateLock.Unlock()
	delete(syncs[erasureRefId], away)
	if found := list(mark); len(found) != 1 || found[filed] == nil {
		t.Fatalf("at a pin no longer kept: %v", found)
	}
}

// Answers a stand-in's requests, running then, once armed, right after the next push it takes, and refusing those refuse
// picks as a lost connection does.
type evsTestAfterPush struct {
	handler http.Handler

	stateLock sync.Mutex
	then      func()
	refuse    func(request *http.Request) bool
}

func (self *evsTestAfterPush) RoundTrip(request *http.Request) (*http.Response, error) {
	push := request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push")
	refuse, then := func() (func(request *http.Request) bool, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		then := self.then
		if push {
			self.then = nil
		}
		return self.refuse, then
	}()
	if refuse != nil && refuse(request) {
		return nil, errors.New("the connection was lost")
	}
	response, err := (&evsTestTransport{handler: self.handler}).RoundTrip(request)
	if push && then != nil {
		then()
	}
	return response, err
}

func (self *evsTestAfterPush) set(then func(), refuse func(request *http.Request) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.then, self.refuse = then, refuse
}

// Puts an evsTestAfterPush between writer and what it reaches.
func evsTestAfterPushOf(writer *evsTestWriter) *evsTestAfterPush {
	client := writer.test.client
	after := &evsTestAfterPush{handler: client.args.Transport.(*evsTestTransport).handler}
	client.args.Transport = after
	client.http.transport = wrapSidecarApiTransport(after)
	return after
}

// Whether a request starts a drop's dry run.
func evsTestIsDryRun(request *http.Request) bool {
	return strings.HasSuffix(request.URL.Path, "/drops/preview")
}

// Previews and erases path as a person who typed what the preview shows.
func evsTestEraseFile(t *testing.T, writer *evsTestWriter, path string, before func()) (*EvsFileErased, error) {
	t.Helper()
	preview, err := writer.repo.PreviewFileErase(context.Background(), &EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	before()
	return writer.repo.EraseFile(context.Background(), &EvsFileEraseArgs{PreviewId: preview.PreviewId, ConfirmPath: path, ConfirmWord: EvsFileEraseConfirmWord})
}

// Between the removal and its DROP another device writes the path and removes it again: that life was never shown, so
// nothing is dropped.
func TestEvsFileEraseDropsNoLifeThePersonWasNotShown(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	if _, err := writer.write(t, "secret.txt", []byte("one")); err != nil {
		t.Fatal(err)
	}
	other := writer.otherWriter(t, "other writer")
	other.test.client.SetFormat2Source(func() bool { return true })
	other.test.client.EnableFormat2Reader()
	after := evsTestAfterPushOf(writer)
	_, err := evsTestEraseFile(t, writer, "secret.txt", func() {
		after.set(func() {
			for _, content := range [][]byte{[]byte("two"), nil} {
				if _, err := other.write(t, "secret.txt", content); err != nil {
					t.Error(err)
				}
			}
		}, nil)
	})
	if !errors.Is(err, ErrEvsFileEraseUnfinished) || !errors.Is(err, ErrEvsFileEraseStale) || len(capture.drops(t)) != 0 {
		t.Fatalf("a life written and removed since: %v, %d drops", err, len(capture.drops(t)))
	}
	// the person looks again: nothing goes on by itself
	if next, err := writer.test.client.ResumeFileErasures(context.Background()); err != nil || !next.IsZero() || len(capture.drops(t)) != 0 {
		t.Fatalf("carried on: due %s, %v, %d drops", next, err, len(capture.drops(t)))
	}
}

// An erasure whose DROP was not sent is carried on by the client's loop, and by none once this device may erase there no
// more, rights given back included.
func TestEvsFileEraseIsCarriedOnByTheLoopAndHeldWithoutRights(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	client := writer.test.client
	after := evsTestAfterPushOf(writer)
	cut := func(path string) {
		t.Helper()
		if _, err := writer.write(t, path, []byte("one")); err != nil {
			t.Fatal(err)
		}
		if _, err := evsTestEraseFile(t, writer, path, func() { after.set(nil, evsTestIsDryRun) }); !errors.Is(err, ErrEvsFileEraseUnfinished) {
			t.Fatalf("an erasure whose dry run is not sent: %v", err)
		}
		after.set(nil, nil)
	}
	records := func() []*evsFileEraseRecord {
		t.Helper()
		records, err := client.fileEraseJournal().records()
		if err != nil {
			t.Fatal(err)
		}
		return records
	}

	cut("refused.txt")
	repo := writer.world.config.repo
	admins := repo.Admins
	repo.Admins = nil
	client.fileEraseJournal().due(t)
	if next, err := client.ResumeFileErasures(context.Background()); err != nil || !next.IsZero() || !records()[0].held {
		t.Fatalf("with no rights: due %s, %v", next, err)
	}
	repo.Admins = admins
	if next, err := client.ResumeFileErasures(context.Background()); err != nil || !next.IsZero() || len(capture.drops(t)) != 0 {
		t.Fatalf("with its rights back: due %s, %v, %d drops", next, err, len(capture.drops(t)))
	}

	cut("carried.txt")
	client.fileEraseJournal().due(t)
	// as a generation of the running daemon or app attaches the client, its other loops' waits never ending
	client.clock = &evsSubscribeLoopClock{evsTestClock: writer.test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	ctx, cancel := context.WithCancel(context.Background())
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	defer func() {
		cancel()
		queue.closeAndWait()
	}()
	if err := NewEvsComponent(client).Attach(&SidecarEnv{Ctx: ctx, queue: queue}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(30 * time.Second)
	for len(records()) != 1 {
		select {
		case <-deadline:
			t.Fatalf("the loop left %d records", len(records()))
		default:
			runtime.Gosched()
		}
	}
	if dropped := capture.drops(t); len(dropped) != 1 {
		t.Fatalf("the loop sent %d drops", len(dropped))
	}
	// while it runs, what is left to it says when it goes on
	cut("later.txt")
	erasures, err := client.fileEraseJournal().listed(writer.world.repoId, writer.world.signer.sidecarId, nil)
	if err != nil || len(erasures) != 2 {
		t.Fatalf("the erasures not finished %v: %v", erasures, err)
	}
	for _, erasure := range erasures {
		if want := map[string]string{"refused.txt": SidecarErasureStalled, "later.txt": SidecarErasureWaiting}[erasure.Path]; erasure.State != want || erasure.NextTry.IsZero() != (want == SidecarErasureStalled) {
			t.Fatalf("the erasure of %s is %+v", erasure.Path, erasure)
		}
	}
	// the store's file names say nothing of the path or of the erasure's id, which is drawn from it
	entries, err := client.args.Store.List(evsFileEraseDirectory)
	if err != nil || len(entries) != 2 {
		t.Fatalf("the records' files %v: %v", entries, err)
	}
	for _, record := range records() {
		for _, entry := range entries {
			if strings.Contains(entry.Name, record.erasureId().String()) {
				t.Fatalf("a record's file is named by its erasure: %s", entry.Name)
			}
		}
	}
}

// Makes every record due now, as their waits' ends do.
func (self *evsFileEraseJournal) due(t *testing.T) {
	t.Helper()
	records, err := self.records()
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		record.nextTry = self.clock.Now()
		if err := self.write(record); err != nil {
			t.Fatal(err)
		}
	}
}

// Failed tries wait twice as long each time, to FileEraseRetryMaxWait, and a wait evs named starts them over.
func TestEvsFileEraseTriesBackOff(t *testing.T) {
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	journal := client.fileEraseJournal()
	record := &evsFileEraseRecord{recordId: evsTestId("record"), repoId: evsTestId("repo"), refId: evsTestId("ref"), path: "a", version: 1}
	now := client.clock.Now()
	for i, want := range []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 320 * time.Minute, 6 * time.Hour, 6 * time.Hour} {
		if journal.later(record, time.Time{}); !record.nextTry.Equal(now.Add(want)) {
			t.Fatalf("try %d waits %s, want %s", i+1, record.nextTry.Sub(now), want)
		}
	}
	journal.later(record, now.Add(time.Hour))
	if journal.later(record, time.Time{}); !record.nextTry.Equal(now.Add(10 * time.Minute)) {
		t.Fatalf("the try after a named wait waits %s", record.nextTry.Sub(now))
	}
}

// A file of more versions than one part's list holds is dropped in parts, and its erasure is listed all the same; a DROP
// whose note names a path it does not list is none.
func TestEvsFileEraseIsListedFromADropInParts(t *testing.T) {
	writer, server, _ := newEvsTestFileEraser(t)
	if _, err := writer.write(t, "secret.txt", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.write(t, "secret.txt", nil); err != nil {
		t.Fatal(err)
	}
	drop := func(label string, path string) {
		t.Helper()
		lineage, err := writer.repo.DropLineage(context.Background(), nil, "secret.txt")
		if err != nil {
			t.Fatal(err)
		}
		defer lineage.Close()
		values := [][]byte{}
		for i := range DefaultEvsFormatSettings().PayloadMaxByteCount/sha256.Size + 1 {
			value := sha256.Sum256([]byte(strconv.Itoa(i)))
			values = append(values, value[:])
		}
		if err := lineage.Relist(values); err != nil {
			t.Fatal(err)
		}
		if lineage.DropPath.Count, lineage.DropPath.ListedSha256, err = evsDropListedSha256(lineage.Listed); err != nil {
			t.Fatal(err)
		}
		lineage.DropPath.ThroughVersion = uint64(len(values)) + 1
		spec, err := newEvsDropSpec([]*EvsDropLineage{lineage}, evsTestBytes("preview", 16), true)
		if err != nil {
			t.Fatal(err)
		}
		note := &evsFileEraseNote{refId: writer.world.refId, version: 1, removalVersion: 2, path: path}
		spec.erasureNote = EvsEraseNote(evsTestId(label), true, note.bytes())
		pushId, version, err := writer.repo.dropSend(context.Background(), EvsMainRefName, spec, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		body := spec.bodyOf(pushId)
		server.stateLock.Lock()
		defer server.stateLock.Unlock()
		server.drops = append(server.drops, &protocol.EvsDropStatus{
			DropId: body.GetDropId(), RefId: writer.world.refId.Bytes(), PushId: pushId.Bytes(), Version: version,
			NotBeforeMs: body.GetNotBeforeMs(), State: protocol.EvsDropState_EVS_DROP_PENDING,
		})
	}
	drop("erased", "secret.txt")
	drop("claimed", "another.txt")
	if posted := len(writer.server.postedParts); posted < 2 {
		t.Fatalf("CONTROL FAILED: %d parts posted", posted)
	}
	listed, err := writer.repo.fileEraseDrops(context.Background())
	if err != nil || len(listed) != 1 || listed[0].erasure.ErasureId != evsTestId("erased") || listed[0].erasure.Path != "secret.txt" {
		t.Fatalf("the erasures listed %v: %v", listed, err)
	}
}
