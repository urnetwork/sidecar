//go:build !sidecar_http

package sidecar_test

import (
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
