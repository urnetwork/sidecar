//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo's entry in the directory, shown by member on device under name.
func testTeamProjectItem(repoId Id, memberId Id, deviceId Id, name string) *DirectoryItem {
	return &DirectoryItem{
		SignerSidecarId: deviceId, MemberId: &memberId,
		Announcement: &protocol.Announcement{
			Kind:  uint32(DirectoryAnnouncementKindRepo),
			What:  &protocol.AnnounceWhat{Title: name, Requests: uint32(DirectoryRequestsOpen), Roles: []uint32{uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)}},
			Where: &protocol.AnnounceWhere{RepoId: repoId.Bytes()},
		},
	}
}

// The projects of the repo access test's network as one of its devices reads them.
func (self *testRepoAccess) view(sidecarId Id, memberId Id) *teamProjectsView {
	state := self.net.log.State()
	return &teamProjectsView{
		state: state, sidecarId: sidecarId, memberId: memberId, now: state.TimeMs(),
		names: &teamProjectNames{
			members: map[Id]string{self.reader: "reader@example.com", self.net.ownerMemberId: "owner@example.com"},
			devices: map[Id]string{self.net.owner.sidecarId: "Owner's laptop"},
		},
	}
}

// A teammate reads whose a project is, what they may do there and until when, and nobody else's access; its admin's
// device reads whom it gave access.
func TestTeamProjectsAsEachReadsThem(t *testing.T) {
	test := newTestRepoAccess(t)
	owner := test.net.owner.sidecarId
	items := []*DirectoryItem{testTeamProjectItem(test.repoId, test.net.ownerMemberId, owner, "Design notes")}
	readerDevice := NewId()
	seen := test.view(readerDevice, test.reader).projects(items, &TeamProjectsArgs{})
	if len(seen) != 1 {
		t.Fatalf("%d projects", len(seen))
	}
	project := seen[0]
	if !project.Shown || project.Name != "Design notes" || project.MemberName != "owner@example.com" || project.DeviceName != "Owner's laptop" ||
		!project.Open || !project.Read || project.Write || project.Own || project.Admin || !project.Named || project.UntilMillis == 0 || len(project.Access) != 0 {
		t.Errorf("a teammate reads %+v", project)
	}
	own := test.view(owner, test.net.ownerMemberId).projects(items, &TeamProjectsArgs{})[0]
	if !own.Own || !own.Admin || !own.MayWrite || own.UntilMillis != 0 || len(own.Access) != 2 {
		t.Fatalf("its admin reads %+v", own)
	}
	named := 0
	for _, given := range own.Access {
		if given.MemberId == test.reader && given.MemberName == "reader@example.com" && given.DeviceName == "" {
			named += 1
		}
	}
	if named != 1 {
		t.Errorf("the access given: %+v", own.Access)
	}
	asAgent := test.view(owner, test.net.ownerMemberId)
	asAgent.forAgent = true
	if seen := asAgent.projects(items, &TeamProjectsArgs{RepoId: &test.repoId}); len(seen) != 1 || len(seen[0].Access) != 0 {
		t.Errorf("an agent on its admin's device reads %+v", seen[0])
	}
	if other := test.view(readerDevice, test.reader).projects(items, &TeamProjectsArgs{MemberId: &test.writer}); len(other) != 0 {
		t.Errorf("another member's projects: %+v", other)
	}
}

// While asking is off no project is listed and none can be shown, and the repo's admin still reads who has access.
func TestTeamProjectsOffKeepTheAdminsList(t *testing.T) {
	test := newTestRepoAccess(t)
	test.sidecar.settings.Directory.AccessRequests = false
	if _, err := test.sidecar.TeamProjects(t.Context(), nil); !errors.Is(err, ErrDirectoryNone) {
		t.Fatalf("a list while it is off: %v", err)
	}
	projects, err := test.sidecar.TeamProjects(t.Context(), &TeamProjectsArgs{RepoId: &test.repoId})
	if err != nil || len(projects) != 1 || projects[0].Offered || projects[0].Shown || !projects[0].Admin || len(projects[0].Access) != 2 {
		t.Fatalf("the admin's own: %+v, %v", projects, err)
	}
	if _, err := test.sidecar.AnnounceRepoToTeam(t.Context(), &DirectoryRepoAnnounceArgs{RepoId: test.repoId, DisplayName: "A project", Confirmed: true}); !errors.Is(err, ErrDirectoryNone) {
		t.Fatalf("shown while it is off: %v", err)
	}
	if posts := test.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted", len(posts))
	}
	test.sidecar.identity.SidecarId = NewId()
	if projects, err := test.sidecar.TeamProjects(t.Context(), &TeamProjectsArgs{RepoId: &test.repoId}); err != nil || len(projects) != 0 {
		t.Fatalf("another device reads %+v, %v", projects, err)
	}
}

// What nobody chose to show is in no list. Read by its id it answers on its admin's device alone, and a marker that
// keeps it private hides its name there too.
func TestTeamProjectsKeepWhatIsNotShown(t *testing.T) {
	test := newTestRepoAccess(t)
	owner := test.net.owner.sidecarId
	marker := testTeamProjectItem(test.repoId, test.net.ownerMemberId, owner, "a private name")
	marker.Announcement.Where.Private = true
	strange := testTeamProjectItem(NewId(), test.net.ownerMemberId, owner, "a repo this network has not")
	items := []*DirectoryItem{marker, strange}
	asked := &TeamProjectsArgs{RepoId: &test.repoId}
	for _, args := range []*TeamProjectsArgs{{}, asked} {
		if seen := test.view(NewId(), test.reader).projects(items, args); len(seen) != 0 {
			t.Errorf("a teammate reads %+v", seen[0])
		}
	}
	if listed := test.view(owner, test.net.ownerMemberId).projects(items, &TeamProjectsArgs{}); len(listed) != 0 {
		t.Errorf("its admin's list has %+v", listed[0])
	}
	own := test.view(owner, test.net.ownerMemberId).projects(items, asked)
	if len(own) != 1 || own[0].Shown || own[0].Name != "" || !own[0].Admin || len(own[0].Access) != 2 {
		t.Errorf("its admin reads %+v", own)
	}
}

// The newest request of the person's own stands for a project, from whichever of their devices, and none that they took
// back, that is somebody else's or that is for another repo.
func TestTeamProjectsShowThePersonsNewestRequest(t *testing.T) {
	test := newTestRepoAccess(t)
	view := test.view(NewId(), test.reader)
	request := func(subject Id, repoId Id, state DirectoryRequestState, at time.Duration, mine bool) *DirectoryRequestView {
		return &DirectoryRequestView{
			RequestId: NewId(), TargetKind: DirectoryTargetKindRepo, State: state, Mine: mine, PushTimeMillis: at.Milliseconds(),
			Request: &protocol.DirectoryRequest{
				Subject: subject.Bytes(), SubjectIsMember: true, Role: uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER),
				Target: &protocol.RequestTarget{RepoId: repoId.Bytes()},
			},
		}
	}
	denied := request(test.reader, test.repoId, DirectoryRequestDenied, time.Minute, true)
	elsewhere := request(test.reader, test.repoId, DirectoryRequestPending, 2*time.Minute, false)
	view.requests = []*DirectoryRequestView{
		denied, elsewhere,
		request(test.reader, test.repoId, DirectoryRequestCancelled, 3*time.Minute, true),
		request(test.writer, test.repoId, DirectoryRequestPending, 4*time.Minute, false),
		request(test.reader, NewId(), DirectoryRequestPending, 5*time.Minute, true),
	}
	newest := view.request(test.repoId)
	if newest == nil || newest.RequestId != elsewhere.RequestId || newest.Mine {
		t.Fatalf("the newest request: %+v", newest)
	}
	approved := request(test.reader, test.repoId, DirectoryRequestApproved, 6*time.Minute, true)
	approved.Decisions = []*DirectoryDecisionView{{Eligible: true, Decision: &protocol.DirectoryDecision{
		Outcome: uint32(DirectoryOutcomeApproved), StatementPosition: view.state.n + 1, GrantExpiresMillis: 1893456000000,
	}}}
	view.requests = append(view.requests, approved)
	if newest := view.request(test.repoId); newest == nil || !newest.Landing || newest.AccessUntilMillis != 1893456000000 || !newest.Mine {
		t.Fatalf("an approval this device's log has not reached: %+v", newest)
	}
	approved.Decisions[0].Decision.StatementPosition = view.state.n
	if newest := view.request(test.repoId); newest.Landing {
		t.Error("an approval the log holds is still landing")
	}
	view.requests = nil
	if view.request(test.repoId) != nil {
		t.Error("a request from nothing")
	}
}
