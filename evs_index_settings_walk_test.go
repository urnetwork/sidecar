//go:build !ios_extension && !sidecar_http

// The index settings under a writer who is no admin (§11.14's settings row): however often it writes over them, what an
// admin set still counts, and while that isn't read yet the index reads as off, never as the defaults.
package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An index's settings on the stand-in evs: an admin's, then those another writer of the repo put over them. A reader
// lists at most historyCount versions a History.
type evsIndexSettingsWorld struct {
	t      *testing.T
	admin  *evsTestWriter
	member *evsTestWriter
	path   string
}

func newEvsIndexSettingsWorld(t *testing.T, historyCount int) *evsIndexSettingsWorld {
	t.Helper()
	admin := newEvsTestWriter(t)
	world := &evsIndexSettingsWorld{t: t, admin: admin, member: admin.otherWriter(t, "a member"), path: indexNewPaths(false, indexRootNumber).settings()}
	admin.server.know(world.path)
	admin.test.client.settings.HistoryVersionCount = historyCount
	return world
}

// One settings version of writer's, a removal with nil.
func (self *evsIndexSettingsWorld) write(writer *evsTestWriter, settings *protocol.IndexSettings) {
	self.t.Helper()
	if settings == nil {
		self.writeFile(writer, nil)
		return
	}
	plaintext, err := indexEncodeSettings(settings)
	if err != nil {
		self.t.Fatal(err)
	}
	self.writeFile(writer, plaintext)
}

// One version of writer's at the settings' path, whatever it holds, a removal with nil.
func (self *evsIndexSettingsWorld) writeFile(writer *evsTestWriter, plaintext []byte) {
	self.t.Helper()
	store := newIndexEvsStore(writer.repo, nil, false)
	listing, err := store.List(self.t.Context(), 0)
	if err != nil {
		self.t.Fatal(err)
	}
	replaces := uint64(0)
	for _, file := range listing.files {
		if file.path == self.path {
			replaces = file.version
		}
	}
	push := &indexPush{pushId: NewId(), kind: indexPushIndex, baseVersion: listing.head.version, signedTimeMs: writer.test.clock.Now().UnixMilli()}
	if plaintext == nil {
		push.removals = []*indexPushRemoval{{path: self.path, version: replaces}}
	} else {
		push.files = []*indexPushFile{{path: self.path, plaintext: plaintext, replaces: replaces}}
	}
	if _, err := store.Commit(self.t.Context(), push); err != nil {
		self.t.Fatal(err)
	}
}

func (self *evsIndexSettingsWorld) isAdmin(file *indexFileVersion) bool {
	return file.signerSidecarId == self.admin.world.signer.sidecarId
}

// The root as one more read of the admin's device has it.
func (self *evsIndexSettingsWorld) root() (*indexView, *indexViewRoot) {
	self.t.Helper()
	view, err := indexLoadView(self.t.Context(), &indexViewArgs{
		store: newIndexEvsStore(self.admin.repo, nil, false), repoId: self.admin.world.repoId, refId: self.admin.world.refId,
		repoKind: protocol.RepoKind_REPO_KIND_GENERAL, isAdmin: self.isAdmin, settings: DefaultIndexFormatSettings(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return view, view.root(indexRootNumber)
}

// A member's versions past what one walk lists leave an admin's off standing, at the first read as at those after it.
func TestIndexSettingsOutlastAMembersVersions(t *testing.T) {
	world := newEvsIndexSettingsWorld(t, 4)
	world.write(world.admin, &protocol.IndexSettings{Off: true, WindowDays: 7})
	for range 10 {
		world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	}
	for read := range 4 {
		if _, root := world.root(); !root.off() {
			t.Fatalf("read %d takes the index as on", read+1)
		}
	}
	_, root := world.root()
	if root.settingsFile == nil || root.settingsFile.version != 1 || root.settings.WindowDays != 7 {
		t.Fatalf("the settings that count: %+v", root.settings)
	}
}

// A member's removal of the settings leaves an admin's off standing too, and so does what a member writes after it.
func TestIndexSettingsOutlastAMembersRemoval(t *testing.T) {
	world := newEvsIndexSettingsWorld(t, 4)
	world.write(world.admin, &protocol.IndexSettings{Off: true})
	world.write(world.member, nil)
	if view, _ := world.root(); !view.writeRoot().off() {
		t.Fatal("a member's removal of the settings turned the index on")
	}
	world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	if view, _ := world.root(); !view.writeRoot().off() {
		t.Fatal("a member's removal and new settings turned the index on")
	}
}

// The same for a reader with no write access, whose listing names the settings before it opens any.
func TestMemberIndexSettingsOutlastAWritersVersions(t *testing.T) {
	world := newEvsIndexSettingsWorld(t, 4)
	world.write(world.admin, &protocol.IndexSettings{Off: true})
	for range 10 {
		world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	}
	store := newIndexEvsStore(world.admin.repo, nil, false)
	store.searchMetadata = true
	source := &memberIndexSource{
		member: &memberSearchSource{host: &memberSearchHost{running: newTestSidecar(t)}}, store: store, nonWriter: true,
		kind: protocol.RepoKind_REPO_KIND_GENERAL, contentRef: world.admin.world.refId,
	}
	listing, err := store.List(context.Background(), 0)
	if err != nil || len(listing.files) != 1 {
		t.Fatalf("the listing: %+v, %v", listing, err)
	}
	for read := range 4 {
		file, err := source.protectedSettings(context.Background(), listing.files[0], listing.head.version, world.isAdmin)
		if err == nil && file == nil {
			t.Fatalf("read %d takes the index to have no settings", read+1)
		}
		if err == nil && file.version == 1 {
			return
		}
	}
	t.Fatal("the admin's version was not found")
}

// Until an admin's settings are read, the status says so and `ur evs index on` changes nothing; then it changes them and
// not the defaults, and a member's version over the same settings doesn't hold up the next change.
func TestIndexSettingsChangeWaitsForWhatStands(t *testing.T) {
	world := newEvsIndexSettingsWorld(t, 4)
	world.write(world.admin, &protocol.IndexSettings{Off: true, WindowDays: 7})
	for range 10 {
		world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	}
	view, _ := world.root()
	listing, err := view.store.List(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if statuses := indexStatusOf(view, listing); len(statuses) != 1 || statuses[0].state != EvsIndexStateSettingsUnread {
		t.Fatalf("the status: %+v", statuses)
	}
	on, err := indexSettingsChangeOf(EvsIndexOn, 0)
	if err != nil {
		t.Fatal(err)
	}
	args := testIndexLimitSettingsArgs(world.admin)
	args.isAdmin, args.attemptCount = world.isAdmin, 1
	unreadCount := 0
	for _, version := range []uint64{12, 14} {
		outcomes, err := indexApplySettings(t.Context(), args, on)
		for errors.Is(err, ErrEvsIndexSettingsUnread) && unreadCount < 4 {
			unreadCount += 1
			outcomes, err = indexApplySettings(t.Context(), args, on)
		}
		if err != nil || len(outcomes) != 1 || outcomes[0].version != version || outcomes[0].settings.Off || outcomes[0].settings.WindowDays != 7 {
			t.Fatalf("the change after %d unread: %+v, %v", unreadCount, outcomes, err)
		}
		world.write(world.member, &protocol.IndexSettings{Off: true})
	}
	if _, root := world.root(); root.off() || root.settings.WindowDays != 7 {
		t.Fatalf("the settings that count: %+v", root.settings)
	}
}

// A walk goes on below the versions written since, and forgets what it passed over once its writer is an admin.
func TestIndexSettingsWalkJoinsAndJudgesAgain(t *testing.T) {
	world := newEvsIndexSettingsWorld(t, 4)
	world.write(world.admin, &protocol.IndexSettings{Off: true, WindowDays: 7})
	for range 6 {
		world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	}
	if _, root := world.root(); !root.settingsUnread {
		t.Fatalf("six versions over an admin's in one read of four: %+v", root.settings)
	}
	for range 3 {
		world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	}
	// the three since, then the two left and the admin's
	world.root()
	if _, root := world.root(); root.settingsUnread || root.settings.GetWindowDays() != 7 {
		t.Fatalf("read on: %+v", root)
	}
	walk := world.admin.test.client.indexSettingsWalks().walkOf(indexSettingsKey{repoId: world.admin.world.repoId, refId: world.admin.world.refId, path: world.path})
	if len(walk.spans) != 1 || walk.spans[0].newestVersion != 10 || len(walk.spans[0].notes.writers) != 1 {
		t.Fatalf("the walk: %+v", walk.spans)
	}
	isAdmin := func(*indexFileVersion) bool { return true }
	found, err := newIndexEvsStore(world.admin.repo, nil, false).Settings(t.Context(), world.path, 0, isAdmin, func(*indexFileVersion) (bool, error) { return true, nil })
	if err != nil || found.file == nil || found.file.version != 10 {
		t.Fatalf("once its writer is an admin: %+v, %v", found, err)
	}
}

// Two admin's versions that don't read as settings are alarmed at every read, not at the first alone, with a member's
// over and between them, and the older version that does read counts.
func TestIndexSettingsThatDontReadAreAlarmedAtEachRead(t *testing.T) {
	world := newEvsIndexSettingsWorld(t, 4)
	world.write(world.admin, &protocol.IndexSettings{Off: true, WindowDays: 7})
	world.writeFile(world.admin, []byte("no settings"))
	world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	world.writeFile(world.admin, []byte("none here either"))
	world.root()
	for read := range 3 {
		view, root := world.root()
		malformedCount := 0
		for _, alarm := range view.alarms {
			if alarm.reason == indexViewAlarmMalformed {
				malformedCount += 1
			}
		}
		if malformedCount != 2 || len(view.alarms) != 3 {
			t.Fatalf("read %d alarms %d malformed versions of %d alarms", read+2, malformedCount, len(view.alarms))
		}
		if !root.off() || root.settingsUnread || root.settings.GetWindowDays() != 7 {
			t.Fatalf("read %d: the settings that count: %+v", read+2, root)
		}
		world.write(world.member, &protocol.IndexSettings{WindowDays: 365})
	}
	// settings an admin writes over them end it
	world.write(world.admin, &protocol.IndexSettings{WindowDays: 14})
	if view, root := world.root(); len(view.alarms) != 0 || root.off() || root.settings.GetWindowDays() != 14 {
		t.Fatalf("an admin's new settings: %+v, %d alarms", root.settings, len(view.alarms))
	}
}
