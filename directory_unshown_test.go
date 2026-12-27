//go:build !sidecar_http

// Decision 1487 in the directory's upkeep: a repo that a person made while no directory stood, and that their team isn't
// shown, gets its private marker once one stands, from any of the person's own devices, and is never announced.

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A person's notes as one of their devices reads them.
type testUnshownNotes struct {
	noted     map[sidecar.Id]bool
	err       error
	readCount int
}

func (self *testUnshownNotes) read(ctx context.Context) (map[sidecar.Id]bool, error) {
	self.readCount += 1
	return self.noted, self.err
}

// Made while members' requests were off, and then a directory stands: whether or not this release announces what predates
// it, a colleague sees nothing of the noted repo, neither its name nor that it is one of the shown.
func TestDirectoryNeverShowsARepoThatItsPersonNoted(t *testing.T) {
	for _, holdUnasked := range []bool{true, false} {
		world := newTestDirectoryWorld(t, nil)
		person, colleague := sidecar.NewId(), sidecar.NewId()
		phone, laptop := world.memberWriter(person), world.memberWriter(person)
		world.memberWriter(colleague)
		world.publish()
		noted := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, phone, laptop)
		unnoted := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, phone, laptop)
		// the network's first directory, after them
		world.directoryFixture.Repos[world.directoryId].Admins[0].At = world.directoryAuth.Tip().Pin().GetVersion() + 1
		world.publish()
		// one more, by a device that didn't know of the directory
		later := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, phone, laptop)

		notes := &testUnshownNotes{noted: map[sidecar.Id]bool{noted: true, later: true}}
		naming := func(repoId sidecar.Id) string { return "acquisition talks" }
		// not the device that made them
		device := world.deviceWith(laptop, &testDirectoryClientOptions{holdUnasked: holdUnasked, repoDisplayName: naming, unshownRepos: notes.read})
		device.mustSync(t)
		writes, err := device.client.MaintainRepos(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		marked := map[sidecar.Id]bool{}
		for _, write := range writes {
			marked[sidecar.Id(write.Item.GetWhere().GetRepoId())] = write.Item.GetWhere().GetPrivate() && write.Item.GetWhat().GetTitle() == ""
		}
		if !marked[noted] || !marked[later] || marked[unnoted] || (len(writes) == 2) != holdUnasked {
			t.Fatalf("hold %t: %d writes, marked %v", holdUnasked, len(writes), marked)
		}
		device.flush(t)

		reader := world.reader(nil)
		reader.mustSync(t)
		shown, err := reader.client.List(&sidecar.DirectoryFilter{Kind: sidecar.DirectoryAnnouncementKindRepo})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range shown {
			if repoId := sidecar.Id(item.Announcement.GetWhere().GetRepoId()); holdUnasked || repoId != unnoted {
				t.Errorf("hold %t: a colleague is shown %s as %q", holdUnasked, repoId, item.Announcement.GetWhat().GetTitle())
			}
		}
		for _, repoId := range []sidecar.Id{noted, later} {
			if item := testRepoItemShown(t, reader, repoId); item == nil || item.Display != sidecar.DirectoryItemPrivate || item.Announcement.GetWhat().GetTitle() != "" {
				t.Errorf("hold %t: the marker is %+v", holdUnasked, item)
			}
		}
		if len(reader.alarmReasons()) != 0 {
			t.Errorf("alarms %v", reader.alarmReasons())
		}

		// the marker stands, and the one without a note isn't asked about again
		device.mustSync(t)
		if again, err := device.client.MaintainRepos(t.Context()); err != nil || len(again) != 0 || notes.readCount != 1 {
			t.Errorf("hold %t: a second pass writes %d after %d readings: %v", holdUnasked, len(again), notes.readCount, err)
		}

		// the person shows it after all
		if _, err := device.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: noted, DisplayName: "handbook", Confirmed: true}); err != nil {
			t.Fatal(err)
		}
		device.flush(t)
		device.mustSync(t)
		if again, err := device.client.MaintainRepos(t.Context()); err != nil || len(again) != 0 {
			t.Errorf("hold %t: the note takes back what the person shows: %d writes, %v", holdUnasked, len(again), err)
		}
		reader.mustSync(t)
		if item := testRepoItemShown(t, reader, noted); item == nil || item.Announcement.GetWhat().GetTitle() != "handbook" {
			t.Errorf("hold %t: shown as %+v", holdUnasked, item)
		}
	}
}

// While the notes don't read, no repo without an item is announced, not even one that has none. The next pass that reads
// them goes on.
func TestDirectoryWaitsForThePersonsNotes(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	writer := world.memberWriter(sidecar.NewId())
	world.publish()
	noted := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	world.directoryFixture.Repos[world.directoryId].Admins[0].At = world.directoryAuth.Tip().Pin().GetVersion() + 1
	world.publish()
	notes := &testUnshownNotes{noted: map[sidecar.Id]bool{noted: true}, err: errors.New("the holder is away")}
	device := world.deviceWith(writer, &testDirectoryClientOptions{unshownRepos: notes.read})
	device.mustSync(t)
	for pass := 1; pass <= 2; pass += 1 {
		if writes, err := device.client.MaintainRepos(t.Context()); err != nil || len(writes) != 0 || notes.readCount != pass {
			t.Fatalf("pass %d writes %d after %d readings: %v", pass, len(writes), notes.readCount, err)
		}
	}
	notes.err = nil
	writes, err := device.client.MaintainRepos(t.Context())
	if err != nil || len(writes) != 2 {
		t.Fatalf("%d writes: %v", len(writes), err)
	}
	for _, write := range writes {
		where := write.Item.GetWhere()
		if where.GetPrivate() != (sidecar.Id(where.GetRepoId()) == noted) {
			t.Errorf("written %v", write.Item)
		}
	}
}
