//go:build !sidecar_http

package sidecar_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Supplies the verified Team inbox marker to the ordinary in-process directory fixture.
type testDirectoryTeamInboxView struct {
	sidecar.DirectoryAuthView
	repoId sidecar.Id
}

func (self *testDirectoryTeamInboxView) Repo(repoId sidecar.Id) (*sidecar.DirectoryRepo, bool) {
	repo, ok := self.DirectoryAuthView.Repo(repoId)
	if !ok || repoId != self.repoId {
		return repo, ok
	}
	marked := *repo
	marked.TeamInbox = true
	return &marked, true
}

func (self *testDirectoryTeamInboxView) Repos() []*sidecar.DirectoryRepo {
	repos := slices.Clone(self.DirectoryAuthView.Repos())
	for i, repo := range repos {
		if repo.RepoId == self.repoId {
			repos[i], _ = self.Repo(repo.RepoId)
		}
	}
	return repos
}

func TestDirectoryTeamInboxMaintenanceAndResumeKeepRequestsClosed(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	writer := world.memberWriter(sidecar.NewId())
	world.publish()
	team := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	ordinary := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	// Both repos predate the directory, so upkeep supplies their first announcements.
	world.directoryFixture.Repos[world.directoryId].Admins[0].At = world.directoryAuth.Tip().Pin().GetVersion() + 1
	world.publish()
	device := world.deviceWith(writer, &testDirectoryClientOptions{
		auth: func() sidecar.DirectoryAuthView {
			return &testDirectoryTeamInboxView{DirectoryAuthView: world.directoryAuth.Tip(), repoId: team}
		},
		repoDisplayName: func(sidecar.Id) string { return "normal project" },
	})
	device.mustSync(t)
	writes, err := device.client.MaintainRepos(t.Context())
	if err != nil || len(writes) != 2 {
		t.Fatalf("maintenance writes %d, %v", len(writes), err)
	}
	for _, write := range writes {
		what := write.Item.GetWhat()
		switch sidecar.Id(write.Item.GetWhere().GetRepoId()) {
		case team:
			if what.GetRequests() != uint32(sidecar.DirectoryRequestsClosed) || len(what.GetRoles()) != 0 || what.GetTitle() != "agents-team" {
				t.Fatalf("maintenance opened Team inbox access: %v", what)
			}
		case ordinary:
			if what.GetRequests() != uint32(sidecar.DirectoryRequestsOpen) || !slices.Equal(what.GetRoles(), []uint32{2, 3}) || what.GetTitle() != "normal project" {
				t.Fatalf("maintenance changed ordinary repo access: %v", what)
			}
		default:
			t.Fatalf("maintenance wrote another repo: %v", write.Item)
		}
	}
	device.flush(t)
	device.mustSync(t)
	resumed, err := device.client.AnnounceNewRepo(t.Context(), &sidecar.EvsRepoCreated{
		RepoId: team, Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: "agents-team",
	})
	if err != nil || resumed == nil || resumed.Item == nil || resumed.Item.GetVersion() != 1 || resumed.Entry != nil ||
		resumed.Item.GetWhat().GetRequests() != uint32(sidecar.DirectoryRequestsClosed) {
		t.Fatalf("resume should find the existing closed announcement: %+v, %v", resumed, err)
	}
}

func TestDirectoryTeamInboxRefusesRequestsBeforeAndAfterRepair(t *testing.T) {
	env := newTestRequestsEnv(t)
	world := env.world
	writer := env.approver.writer
	team := world.createRepo(protocol.RepoKind_REPO_KIND_GENERAL, nil, writer)
	auth := func() sidecar.DirectoryAuthView {
		return &testDirectoryTeamInboxView{DirectoryAuthView: world.directoryAuth.Tip(), repoId: team}
	}
	env.approver.client.Bind(nil, auth)
	env.requester.client.Bind(nil, auth)
	// Seed the historical announcements through the approver's RecordWriter so the same stream assigns their paths
	// and the paths for the directory client's repairs and privacy changes.
	appendAnnouncement := func(item *protocol.Announcement) {
		t.Helper()
		refs, err := env.approver.record.Writer().Append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindAnnounce, Source: sidecar.RecordSourceObserved, NoSession: true, Body: item,
		})
		if err != nil || len(refs) != 1 || refs[0].LogId != world.directoryId || refs[0].Spooled {
			t.Fatalf("seed directory announcement: %+v, %v", refs, err)
		}
		env.approver.flush(t)
	}
	ask := env.ask()
	ask.Target = &protocol.RequestTarget{RepoId: team.Bytes()}
	if filed, err := env.requester.client.Request(t.Context(), ask); !errors.Is(err, sidecar.ErrDirectoryRequestsClosed) || filed != nil {
		t.Fatalf("request before the Team announcement: %+v, %v", filed, err)
	}
	// A prior release announced this general repo as open despite its signed Team marker.
	old := testRepoItem(t, writer.sidecarId, &env.approverMember, team, protocol.RepoKind_REPO_KIND_GENERAL,
		1, world.clock.Now().UnixMilli(), "old Team inbox", false)
	old.What.Requests = uint32(sidecar.DirectoryRequestsOpen)
	appendAnnouncement(old)
	env.requester.mustSync(t)
	if held := testRepoItemShown(t, env.requester.testDirectoryReader, team); held == nil ||
		held.Announcement.GetWhat().GetRequests() != uint32(sidecar.DirectoryRequestsOpen) {
		t.Fatalf("old accepted announcement did not stand: %+v", held)
	}
	if filed, err := env.requester.client.Request(t.Context(), ask); !errors.Is(err, sidecar.ErrDirectoryRequestsClosed) || filed != nil {
		t.Fatalf("request despite old open announcement: %+v, %v", filed, err)
	}
	if filed := env.mustFile(env.requester, env.ask()); filed == nil || !filed.NoticeWritten {
		t.Fatalf("ordinary general repo request: %+v", filed)
	}
	env.approver.mustSync(t)
	writes, err := env.approver.client.MaintainRepos(t.Context())
	if err != nil || len(writes) != 1 || sidecar.Id(writes[0].Item.GetWhere().GetRepoId()) != team {
		t.Fatalf("repair wrote %+v, %v", writes, err)
	}
	if what := writes[0].Item.GetWhat(); what.GetRequests() != uint32(sidecar.DirectoryRequestsClosed) ||
		len(what.GetRoles()) != 0 || what.GetTitle() != "agents-team" {
		t.Fatalf("repaired Team inbox announcement: %v", what)
	}
	env.approver.flush(t)
	env.approver.mustSync(t)
	if _, err := env.approver.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: team, Private: true}); err != nil {
		t.Fatal(err)
	}
	env.approver.flush(t)
	env.approver.mustSync(t)
	if writes, err := env.approver.client.MaintainRepos(t.Context()); err != nil || len(writes) != 0 {
		t.Fatalf("maintenance rewrote a deliberate private marker: %+v, %v", writes, err)
	}
	// Another item kind can have the same announcement id without changing the Team repo marker.
	announcementId := sidecar.DirectoryRepoAnnouncementId(team)
	appendAnnouncement(testRunItem(writer.sidecarId, &env.approverMember, announcementId, 1, world.clock.Now().UnixMilli()))
	env.approver.mustSync(t)
	if items, err := env.approver.client.List(&sidecar.DirectoryFilter{Kind: sidecar.DirectoryAnnouncementKindRun}); err != nil || len(items) != 1 || items[0].Key.AnnouncementId != announcementId {
		t.Fatalf("same-id run fixture did not land: %+v, %v", items, err)
	}
	if _, err := env.approver.client.Get(announcementId, nil); !errors.Is(err, sidecar.ErrDirectoryItemAmbiguous) {
		t.Fatalf("untyped lookup did not see the collision: %v", err)
	}
	resumed, err := env.approver.client.AnnounceNewRepo(t.Context(), &sidecar.EvsRepoCreated{
		RepoId: team, Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: "agents-team",
	})
	if err != nil || resumed == nil || !resumed.Item.GetWhere().GetPrivate() || resumed.Entry != nil {
		t.Fatalf("automatic resume republished a private marker: %+v, %v", resumed, err)
	}
	published, err := env.approver.client.AnnounceRepo(t.Context(), &sidecar.DirectoryRepoAnnounceArgs{RepoId: team, Confirmed: true})
	if err != nil || published == nil || published.Item.GetWhere().GetPrivate() ||
		published.Item.GetWhat().GetRequests() != uint32(sidecar.DirectoryRequestsClosed) {
		t.Fatalf("the person's explicit publication: %+v, %v", published, err)
	}
}
