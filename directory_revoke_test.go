//go:build !sidecar_http

// RECORD-M6-20's revocation on sidecartest's fakes, FS-99's M6 cases at the revoker and at readers: a revoke with no
// admin daemon running hides the name at once and reads pending with its age; its marker goes over the repo's file and
// its erasure_request is an entry (§16.11's revoke row); a second revoke, and a revoke resumed after a failed append,
// file one request id; a marker goes above another admin's that its device had not read, and a stale item never over
// one; a revoke waits on a version that its device cannot judge yet; a revocation lapsed by its repo announced again stays lapsed under a later marker (owner decision 472); a
// person's act alone revokes; and a reader takes a directory ERASE only from a directory admin, alarming on any other.

package sidecar_test

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device of a new member that the state names a directory admin and evs mints admin to.
func (self *testDirectoryWorld) adminDevice() *testDirectoryDevice {
	self.t.Helper()
	writer := self.memberWriter(sidecar.NewId())
	self.directoryFixture.Sidecars[writer.sidecarId].ConfigWriter = true
	repo := self.recordFixture.Repos[self.directoryId]
	repo.Admins = append(repo.Admins, writer.sidecarId)
	if err := self.streams.Grant(self.directoryId, writer.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		self.t.Fatal(err)
	}
	self.publish()
	return self.device(writer)
}

// A repo P of kind general whose admin is a new member's device, announced as title and pushed.
func (self *testDirectoryWorld) announcedRepo(title string) (*testDirectoryDevice, sidecar.Id) {
	self.t.Helper()
	writer := self.memberWriter(sidecar.NewId())
	self.publish()
	repoId := self.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	owner := self.device(writer)
	if _, err := owner.client.AnnounceRepo(self.t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: title, Confirmed: true}); err != nil {
		self.t.Fatal(err)
	}
	owner.flush(self.t)
	return owner, repoId
}

// announcedRepo by a build before storage format 2: the item is an announce entry of its owner's stream, not the
// repo's file.
func (self *testDirectoryWorld) announcedRepoOnEntry(title string) (*testDirectoryDevice, sidecar.Id) {
	self.t.Helper()
	writer := self.memberWriter(sidecar.NewId())
	self.publish()
	repoId := self.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	owner := self.device(writer)
	if _, err := owner.client.AnnounceRepoOnEntryForTest(self.t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: title, Confirmed: true}); err != nil {
		self.t.Fatal(err)
	}
	owner.flush(self.t)
	return owner, repoId
}

// The directory's entries of kind as a device's own record reads them at evs now.
func (self *testDirectoryDevice) entriesAtEvs(t *testing.T, kind sidecar.RecordKind) []*sidecar.RecordReadEntry {
	t.Helper()
	reader := self.record.Reader()
	if err := reader.Sync(t.Context(), self.writer.world.directoryId); err != nil {
		t.Fatal(err)
	}
	entries, _ := reader.EntriesOfKinds(self.writer.world.directoryId, 0, kind)
	return entries
}

// A record writer that fails each append past the first failAfter, appending through next otherwise.
type testFailingWriter struct {
	next sidecar.RecordWriter

	stateLock sync.Mutex
	failAfter int
	appended  int
}

func (self *testFailingWriter) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	fail := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.appended += 1
		return 0 <= self.failAfter && self.failAfter < self.appended
	}()
	if fail {
		return nil, errors.New("the writer stopped")
	}
	return self.next.Append(draft)
}

func TestDirectoryRevokeHidesAtOnceAndWaitsForARunner(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	owner, repoId := world.announcedRepo("design notes")
	reader := world.reader(nil)
	reader.mustSync(t)
	if item := testRepoItemShown(t, reader, repoId); item == nil || item.Announcement.GetWhat().GetTitle() != "design notes" {
		t.Fatalf("the announced item: %v", item)
	}
	owner.mustSync(t)

	// a person's act alone
	for _, args := range []*sidecar.DirectoryRevokeArgs{
		{RepoId: repoId},
		{RepoId: repoId, Confirmed: true, HarnessAncestor: true},
	} {
		if _, err := owner.client.RevokeRepo(t.Context(), args); !errors.Is(err, sidecar.ErrDirectoryRevokeUnconfirmed) {
			t.Fatalf("an unconfirmed revoke: %v", err)
		}
	}
	// and its repo's admin's alone
	stranger := world.device(world.memberWriter(sidecar.NewId()))
	world.publish()
	if _, err := stranger.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true}); !errors.Is(err, sidecar.ErrDirectoryRepoRight) {
		t.Fatalf("a revoke by a device with no right on the repo: %v", err)
	}

	revocation, err := owner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if revocation.State != sidecar.DirectoryRevocationPending || revocation.MarkerVersion != 2 || revocation.MarkerEntryId != nil || revocation.RequestEntryId == nil ||
		!slices.Equal(revocation.Warnings, []string{sidecar.DirectoryRepoLabelWarning}) {
		t.Fatalf("the revocation: %+v", revocation)
	}
	// the marker is over the repo's file already, before the request's push
	early := world.reader(nil)
	early.mustSync(t)
	if marker := testRepoItemShown(t, early, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetWhat().GetTitle() != "" {
		t.Fatalf("the marker before the request's push: %v", marker)
	}
	if version := world.cardFileVersion(sidecar.DirectoryRepoPath(repoId)); version != 2 {
		t.Fatalf("the repo's file stands at version %d", version)
	}
	owner.flush(t)

	// the request alone is an entry of the owner's stream: neither the item nor its marker is
	versions, err := world.streams.For(world.readerId).ReadStream(t.Context(), world.directoryId, owner.writer.sidecarId, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || len(versions[0].Entries) != 1 {
		t.Fatalf("the owner's stream: %d pushes, not the request's alone", len(versions))
	}
	if entries := owner.entriesAtEvs(t, sidecar.RecordKindAnnounce); len(entries) != 0 {
		t.Fatalf("%d announce entries of a repo whose item is its file", len(entries))
	}
	requests := owner.entriesAtEvs(t, sidecar.RecordKindErasureRequest)
	if len(requests) != 1 {
		t.Fatalf("%d erasure_request entries", len(requests))
	}
	request, err := sidecar.DirectoryDecodeErasureRequest(requests[0].Body)
	if err != nil || sidecar.Id(request.GetRequestId()) != revocation.RequestId || sidecar.Id(request.GetRepoId()) != repoId || request.GetMarkerVersion() != 2 {
		t.Fatalf("the request: %v, %v", request, err)
	}

	// every honest reader stops showing the name at once, with nothing erased
	reader.mustSync(t)
	marker := testRepoItemShown(t, reader, repoId)
	if marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetWhat().GetTitle() != "" ||
		proto.Size(marker.Announcement) != sidecar.DirectoryRepoEntryStepByteCount {
		t.Fatalf("the marker: %v", marker)
	}
	if views := reader.client.ErasureRequests(); len(views) != 1 || views[0].Erased || views[0].RequestId != revocation.RequestId || views[0].SignerSidecarId != owner.writer.sidecarId {
		t.Fatalf("the request as a reader holds it: %+v", views)
	}

	// a second revoke files nothing and answers the first, pending with its age
	world.clock.Advance(3 * time.Hour)
	owner.mustSync(t)
	again, err := owner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || again.RequestId != revocation.RequestId || again.State != sidecar.DirectoryRevocationPending || again.Age != 3*time.Hour {
		t.Fatalf("a second revoke: %+v, %v", again, err)
	}
	owner.flush(t)
	if requests := owner.entriesAtEvs(t, sidecar.RecordKindErasureRequest); len(requests) != 1 {
		t.Fatalf("%d erasure_request entries after a second revoke", len(requests))
	}
	lines := owner.client.RevocationStatusLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "pending for 3h") || !strings.Contains(lines[0], repoId.String()) {
		t.Errorf("the revoker's status lines: %v", lines)
	}
	if erasures, err := world.streams.For(world.readerId).ReadErasures(t.Context(), world.directoryId, 0); err != nil || len(erasures) != 0 {
		t.Errorf("ERASEs with no admin daemon running: %d, %v", len(erasures), err)
	}
}

func TestDirectoryRevokeResumedFilesOneRequest(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	owner, repoId := world.announcedRepo("design notes")
	owner.mustSync(t)
	// a client of the same device whose writer stops once the marker is on the repo's file
	failing := &testFailingWriter{next: owner.record.Writer(), failAfter: 0}
	client := world.clientWith(owner.writer.sidecarId, failing, false, &testDirectoryClientOptions{sign: owner.writer.sign})
	client.mustSync(t)
	if _, err := client.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true}); err == nil {
		t.Fatal("a revoke whose request was not appended answered")
	}
	if revocations, err := client.client.Revocations(); err != nil || len(revocations) != 1 || revocations[0].RequestEntryId != nil {
		t.Fatalf("the journal after the stop: %+v, %v", revocations, err)
	}
	requestId := func() sidecar.Id {
		revocations, _ := client.client.Revocations()
		return revocations[0].RequestId
	}()
	reader := world.reader(nil)
	reader.mustSync(t)
	if marker := testRepoItemShown(t, reader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetVersion() != 2 {
		t.Fatalf("the marker after the stop: %v", marker)
	}
	failing.stateLock.Lock()
	failing.failAfter = -1
	failing.stateLock.Unlock()
	revocation, err := client.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || revocation.RequestId != requestId || revocation.MarkerVersion != 2 || revocation.RequestEntryId == nil {
		t.Fatalf("the resumed revoke: %+v, %v", revocation, err)
	}
	owner.flush(t)
	requests := owner.entriesAtEvs(t, sidecar.RecordKindErasureRequest)
	if len(requests) != 1 {
		t.Fatalf("%d erasure_request entries", len(requests))
	}
	// the marker written twice is one version of the item, the item, its marker and the marker again on the one file
	if entries := owner.entriesAtEvs(t, sidecar.RecordKindAnnounce); len(entries) != 0 {
		t.Errorf("%d announce entries", len(entries))
	}
	if version := world.cardFileVersion(sidecar.DirectoryRepoPath(repoId)); version != 3 {
		t.Errorf("the repo's file at version %d", version)
	}
	reader.mustSync(t)
	if views := reader.client.ErasureRequests(); len(views) != 1 || views[0].RequestId != requestId {
		t.Errorf("the request as a reader holds it: %+v", views)
	}
	if marker := testRepoItemShown(t, reader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetVersion() != 2 {
		t.Errorf("the marker: %v", marker)
	}
}

// The repo's file holds one item, so a put from a stale copy would replace what stands. P's other admin announces it
// again (version 2) and revokes it (marker version 3) while the first admin's copy still shows version 1. A full item
// the first admin's device writes meanwhile, at version 2, is refused and leaves the marker standing, so the name does
// not come back; its person's revoke goes above that marker, at version 4, its request naming that version, and the
// other admin's revocation reads superseded (QD-1061), its repo covered by the later request.
func TestDirectoryRevokeGoesAboveAMarkerItHadNotRead(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	firstWriter := world.memberWriter(sidecar.NewId())
	secondWriter := world.memberWriter(sidecar.NewId())
	world.publish()
	repoId := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, firstWriter, secondWriter)
	firstOwner := world.device(firstWriter)
	secondOwner := world.device(secondWriter)
	if _, err := firstOwner.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	firstOwner.mustSync(t)
	secondOwner.mustSync(t)
	// a second copy of the first admin's device that reads nothing more until its put
	stale := world.clientWith(firstWriter.sidecarId, firstOwner.record.Writer(), false, &testDirectoryClientOptions{sign: firstWriter.sign})
	stale.mustSync(t)
	if _, err := secondOwner.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Description: "the redesign", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	secondOwner.mustSync(t)
	second, err := secondOwner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || second.MarkerVersion != 3 {
		t.Fatalf("the second admin's revocation: %+v, %v", second, err)
	}
	secondOwner.flush(t)

	_, err = stale.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Confirmed: true})
	if code, ok := sidecar.RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
		t.Fatalf("a stale item over the marker: %v", err)
	}
	reader := world.reader(nil)
	reader.mustSync(t)
	if marker := testRepoItemShown(t, reader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetVersion() != 3 {
		t.Fatalf("the marker after a stale item: %v", marker)
	}

	first, err := firstOwner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || first.MarkerVersion != 4 || first.RequestId == second.RequestId || first.State != sidecar.DirectoryRevocationPending {
		t.Fatalf("the first admin's revocation: %+v, %v", first, err)
	}
	firstOwner.flush(t)
	requests := firstOwner.entriesAtEvs(t, sidecar.RecordKindErasureRequest)
	named := map[sidecar.Id]uint64{}
	for _, entry := range requests {
		request, err := sidecar.DirectoryDecodeErasureRequest(entry.Body)
		if err != nil {
			t.Fatal(err)
		}
		named[sidecar.Id(request.GetRequestId())] = request.GetMarkerVersion()
	}
	if len(requests) != 2 || named[first.RequestId] != 4 || named[second.RequestId] != 3 {
		t.Fatalf("the requests' marker versions: %v", named)
	}
	reader.mustSync(t)
	if marker := testRepoItemShown(t, reader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetVersion() != 4 {
		t.Fatalf("the marker that stands: %v", marker)
	}
	secondOwner.mustSync(t)
	revocations, err := secondOwner.client.Revocations()
	if err != nil || len(revocations) != 1 || revocations[0].State != sidecar.DirectoryRevocationLapsed || !revocations[0].Superseded {
		t.Fatalf("the second admin's revocation under the later marker: %+v, %v", revocations, err)
	}
}

// P's other admin announces it anew twice, at a pin ahead of the first admin's state. That admin's revoke then cannot
// tell what its marker must rise above: a marker at the seq after the last one it judged is a replay to every reader
// that took the newer versions, and they would go on showing the name while the person reads pending. So the revoke is
// refused as a path conflict and files nothing; at that pin the same revoke goes above both, and readers take it.
func TestDirectoryRevokeWaitsOnAVersionItCannotJudge(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	firstWriter := world.memberWriter(sidecar.NewId())
	secondWriter := world.memberWriter(sidecar.NewId())
	world.publish()
	repoId := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, firstWriter, secondWriter)
	secondOwner := world.device(secondWriter)
	announce := func(description string) {
		t.Helper()
		if _, err := secondOwner.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes", Description: description, Confirmed: true}); err != nil {
			t.Fatal(err)
		}
		secondOwner.mustSync(t)
	}
	announce("")
	stale := world.directoryAuth.Tip()
	behind := true
	firstOwner := world.deviceWith(firstWriter, &testDirectoryClientOptions{auth: func() sidecar.DirectoryAuthView {
		if behind {
			return stale
		}
		return world.directoryAuth.Tip()
	}})
	firstOwner.mustSync(t)
	world.publish()
	announce("the redesign")
	announce("the redesign, again")
	reader := world.reader(nil)
	reader.mustSync(t)

	revocation, err := firstOwner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if code, ok := sidecar.RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
		t.Fatalf("a revoke over a version its device cannot judge yet: %+v, %v", revocation, err)
	}
	firstOwner.flush(t)
	if requests := firstOwner.entriesAtEvs(t, sidecar.RecordKindErasureRequest); len(requests) != 0 {
		t.Errorf("%d erasure_request entries of a revoke that was refused", len(requests))
	}

	behind = false
	revocation, err = firstOwner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || revocation.MarkerVersion != 4 || revocation.State != sidecar.DirectoryRevocationPending {
		t.Fatalf("the revoke at that version's pin: %+v, %v", revocation, err)
	}
	firstOwner.flush(t)
	if requests := firstOwner.entriesAtEvs(t, sidecar.RecordKindErasureRequest); len(requests) != 1 {
		t.Errorf("%d erasure_request entries", len(requests))
	}
	reader.mustSync(t)
	if marker := testRepoItemShown(t, reader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetVersion() != 4 {
		t.Errorf("the marker as a reader that took the newer versions holds it: %v", marker)
	}
	if alarms := reader.alarmReasons(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

func TestDirectoryRevokeLapsesWhenTheRepoIsAnnouncedAgain(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	owner, repoId := world.announcedRepo("design notes")
	owner.mustSync(t)
	first, err := owner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes, again", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	owner.flush(t)
	owner.mustSync(t)
	revocations, err := owner.client.Revocations()
	if err != nil || len(revocations) != 1 || revocations[0].State != sidecar.DirectoryRevocationLapsed {
		t.Fatalf("the revocation after a new announcement: %+v, %v", revocations, err)
	}
	if lines := owner.client.RevocationStatusLines(); len(lines) != 0 {
		t.Errorf("a lapsed revocation's status lines: %v", lines)
	}
	// a revoke of the item announced again is a new request above it
	second, err := owner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || second.RequestId == first.RequestId || second.MarkerVersion != 4 || second.State != sidecar.DirectoryRevocationPending {
		t.Fatalf("the second revocation: %+v, %v", second, err)
	}
}

// The revoker's half of owner decision 472: P revoked (request 1, marker version 2), announced again (version 3) and
// then marked private (version 4, a marker that files no request). The revoker reads request 1 lapsed, not pending,
// under the private item that stands above it; a revoke then files a new request above that item instead of answering
// the lapsed one; and a runner works the new request alone.
func TestDirectoryRevokeLapsedStaysLapsedUnderALaterMarker(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	owner, repoId := world.announcedRepoOnEntry("design notes")
	owner.mustSync(t)
	first, err := owner.client.RevokeRepoOnEntriesForTest(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || first.MarkerVersion != 2 {
		t.Fatalf("the first revocation: %+v, %v", first, err)
	}
	owner.flush(t)
	owner.mustSync(t)
	if _, err := owner.client.AnnounceRepoOnEntryForTest(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, DisplayName: "design notes, again", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	owner.flush(t)
	owner.mustSync(t)
	if _, err := owner.client.AnnounceRepoOnEntryForTest(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: repoId, Private: true, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	owner.flush(t)
	owner.mustSync(t)
	if marker := testRepoItemShown(t, owner.testDirectoryReader, repoId); marker == nil || marker.Display != sidecar.DirectoryItemPrivate || marker.Announcement.GetVersion() != 4 {
		t.Fatalf("the private item: %v", marker)
	}
	revocations, err := owner.client.Revocations()
	if err != nil || len(revocations) != 1 || revocations[0].RequestId != first.RequestId || revocations[0].State != sidecar.DirectoryRevocationLapsed {
		t.Fatalf("the revocation under the private item: %+v, %v", revocations, err)
	}
	if lines := owner.client.RevocationStatusLines(); len(lines) != 0 {
		t.Errorf("a lapsed revocation's status lines: %v", lines)
	}

	second, err := owner.client.RevokeRepo(t.Context(), &sidecar.DirectoryRevokeArgs{RepoId: repoId, Confirmed: true})
	if err != nil || second.RequestId == first.RequestId || second.MarkerVersion != 5 || second.State != sidecar.DirectoryRevocationPending {
		t.Fatalf("a revoke under the private item: %+v, %v", second, err)
	}
	owner.flush(t)
	if requests := owner.entriesAtEvs(t, sidecar.RecordKindErasureRequest); len(requests) != 2 {
		t.Fatalf("%d erasure_request entries", len(requests))
	}
	admin := world.adminDevice()
	runner, _ := admin.runner(t, 0, nil)
	pass := admin.pass(t, runner)
	// every version below the new marker: the first item, the first marker, the item announced again and the private one
	if !slices.Equal(pass.Refused, []sidecar.Id{first.RequestId}) || len(pass.Erased) != 1 || len(pass.Erased[second.RequestId]) != 4 {
		t.Fatalf("the runner's pass: %+v", pass)
	}
	if count := admin.alarmsNaming(sidecar.SidecarRecordAlarmBadErasure, owner.writer.sidecarId); count != 1 {
		t.Errorf("%d bad_erasure alarms naming the lapsed request's signer", count)
	}
}

func TestDirectoryReaderRefusesAnEraseFromANonAdmin(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	owner, repoId := world.announcedRepoOnEntry("design notes")
	reader := world.reader(nil)
	reader.mustSync(t)
	// a sidecar the state names no admin, which a server breaching the scope rule lets erase
	rogue := world.memberWriter(sidecar.NewId())
	world.publish()
	if err := world.streams.Grant(world.directoryId, rogue.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		t.Fatal(err)
	}
	entries := owner.entriesAtEvs(t, sidecar.RecordKindAnnounce)
	if len(entries) != 1 || len(entries[0].Copies) != 1 {
		t.Fatalf("%d announce entries", len(entries))
	}
	erasureId := sidecar.NewId()
	note, err := proto.Marshal(&protocol.ErasureBody{ErasureId: erasureId.Bytes(), EntryIds: [][]byte{entries[0].EntryId.Bytes()}, Reason: uint32(sidecar.RecordErasureReasonModeration)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.streams.For(rogue.sidecarId).Erase(t.Context(), world.directoryId, &sidecar.RecordStreamErase{
		PushId: sidecar.NewId(), ErasureId: erasureId, Complete: true, SealedNote: note,
		Keys: []*sidecar.RecordSlotKey{{SlotId: entries[0].Copies[0].SlotId, KeyIndex: entries[0].Copies[0].KeyIndex}},
	}); err != nil {
		t.Fatal(err)
	}
	reader.mustSync(t)
	reader.mustSync(t)
	if item := testRepoItemShown(t, reader, repoId); item == nil || item.Announcement.GetWhat().GetTitle() != "design notes" {
		t.Errorf("the item after a non-admin's ERASE: %v", item)
	}
	if count := reader.alarmsNaming(sidecar.SidecarRecordAlarmBadErasure, rogue.sidecarId); count != 1 {
		t.Errorf("%d bad_erasure alarms naming the signer", count)
	}
	if _, ok := reader.client.ErasureOf(entries[0].EntryId); ok {
		t.Error("a non-admin's ERASE reads as an erasure")
	}
}
