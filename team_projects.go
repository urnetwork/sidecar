//go:build !ios_extension && !sidecar_http

// The team's projects as one of its people sees them (§16.11): the general repos that somebody chose to show in the
// team's directory, whose each is, what this person may do there, their newest request for it, and, on a repo's admin
// device, whom its admins gave access. One read for every app and ur, all of it this device's own copy; the acts are
// DirectoryClient's Request, Cancel, AnnounceRepo and RevokeRepo, and EndRepoAccess.
//
//	names    a person is named by the address the network's config resolves them to, and a device by the name the config
//	         gives it; "" where it has none. A project's name and description are its announcer's words: untrusted text
//	private  a repo whose entry is a private marker is in no one's list, and one that nobody chose to show in none
//	repo     read by its id, a repo this person's device is an admin of answers though it is not shown

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What TeamProjects reads; the zero value reads every project.
type TeamProjectsArgs struct {
	// The projects this member shows.
	MemberId *Id
	// This repo alone.
	RepoId *Id
	// An agent asks: whom a repo's admins gave access is for a person.
	ForAgent bool
}

// One project.
type TeamProject struct {
	RepoId Id `json:"repo_id"`
	// Untrusted text, "" for a repo that is not shown.
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	// The team's directory shows it; and whether showing one, and asking for one, is on here.
	Shown   bool `json:"shown,omitempty"`
	Offered bool `json:"offered,omitempty"`
	// Who shows it, and the device they did it on, which decides on requests; zero for a repo that is not shown.
	MemberId   Id     `json:"member_id"`
	MemberName string `json:"member_name,omitempty"`
	DeviceId   Id     `json:"device_id"`
	DeviceName string `json:"device_name,omitempty"`
	// It is this person's own.
	Own bool `json:"own,omitempty"`
	// It takes requests, and for a reader's and a writer's access.
	Open  bool `json:"open,omitempty"`
	Read  bool `json:"read,omitempty"`
	Write bool `json:"write,omitempty"`
	// What this device may do there now, by any rule or grant; whether this person has access by name, which an approval
	// would replace, and when that ends, 0 for never.
	MayRead     bool  `json:"may_read,omitempty"`
	MayWrite    bool  `json:"may_write,omitempty"`
	Named       bool  `json:"named,omitempty"`
	UntilMillis int64 `json:"until_millis,omitempty"`
	// This person's newest request, from whichever of their devices; nil for none and for one they took back.
	Request *TeamProjectRequest `json:"request,omitempty"`
	// This device is an admin of the repo; the rest is for one alone.
	Admin  bool                 `json:"admin,omitempty"`
	Access []*TeamProjectAccess `json:"access,omitempty"`
}

// A person's own request for a project.
type TeamProjectRequest struct {
	RequestId Id                    `json:"request_id"`
	State     DirectoryRequestState `json:"state"`
	Role      uint32                `json:"role"`
	AtMillis  int64                 `json:"at_millis"`
	// When the request itself ends unanswered.
	NotAfterMillis int64 `json:"not_after_millis,omitempty"`
	// When the access asked for, or given, ends; 0 for never.
	AccessUntilMillis int64 `json:"access_until_millis,omitempty"`
	// Approved, and this device's copy of the network's log has not reached the grant yet.
	Landing bool `json:"landing,omitempty"`
	// This device filed it, and can take it back.
	Mine bool `json:"mine,omitempty"`
}

// One person's or device's access by name.
type TeamProjectAccess struct {
	RepoAccessRow
	MemberName string `json:"member_name,omitempty"`
	// "" for a member's access, which all their devices have.
	DeviceName string `json:"device_name,omitempty"`
}

// The names an access page says: each member's address and each device's name, as the config has them.
type teamProjectNames struct {
	members map[Id]string
	devices map[Id]string
}

// The names as the config has them now. A read that fails leaves the devices without theirs.
func (self *Sidecar) teamProjectNames(ctx context.Context) *teamProjectNames {
	devices, err := self.computeConfigSidecarNames(ctx)
	if err != nil {
		// a name is for people: a page shows ids without them
		devices = map[Id]string{}
	}
	return &teamProjectNames{members: self.computeConfigMemberEmails(), devices: devices}
}

// Who asks, as the person who decides on a request reads it. The names are teamProjectNames'; a project's is its
// announcer's words.
type DirectoryRequestNames struct {
	MemberId    Id     `json:"member_id"`
	MemberName  string `json:"member_name,omitempty"`
	DeviceName  string `json:"device_name,omitempty"`
	ProjectName string `json:"project_name,omitempty"`
	// The access by name that whoever the request is for has already, nil for none. One stands for each, so an approval
	// replaces it: a question says so, and until when, where what stands lasts longer or allows more.
	Stands *RepoAccessRow `json:"stands,omitempty"`
}

// The names of each of requests, which GetRequests answered, in its order.
func (self *Sidecar) DirectoryRequestNames(ctx context.Context, requests []*DirectoryRequestView) []*DirectoryRequestNames {
	names := self.teamProjectNames(ctx)
	client, identity := self.Directory(), self.Identity()
	state, _ := self.verifiedConfigState()
	named := make([]*DirectoryRequestNames, 0, len(requests))
	for _, request := range requests {
		row := &DirectoryRequestNames{DeviceName: names.devices[request.RequesterSidecarId]}
		if state != nil {
			row.MemberId = state.memberIdOf(request.RequesterSidecarId)
			row.MemberName = names.members[row.MemberId]
		}
		if request.TargetKind == DirectoryTargetKindRepo {
			repoId := recordIdOf(request.Request.GetTarget().GetRepoId())
			if client != nil {
				if item, shown := client.RepoItem(repoId); shown {
					row.ProjectName = item.Announcement.GetWhat().GetTitle()
				}
			}
			if state != nil && identity != nil {
				row.Stands = state.repoAccessOf(repoId, recordIdOf(request.Request.GetSubject()), identity.SidecarId, clockOrReal(self.clock).Now())
			}
		}
		named = append(named, row)
	}
	return named
}

// Whether this network's people can show each other projects and ask for access: it is a team, by its directory or by
// api's last word on its tier, and SidecarDirectorySettings.AccessRequests is on.
func (self *Sidecar) offersTeamProjects() bool {
	if !self.settings.Directory.AccessRequests {
		return false
	}
	if self.Directory() != nil {
		return true
	}
	limits, ok := self.StorageLimits()
	return ok && limits != nil && limits.Tier == quotaTierTeam
}

// Shows a general repo to the team, as DirectoryClient.AnnounceRepo does, on the person's word. A team without a
// directory gets its first one where this device may file it, else ErrDirectoryPrivateNeedsDirectory with nothing
// written. A private marker, and any repo while SidecarDirectorySettings.AccessRequests is off, readies none. A browser
// takes the person's word in the key origin's sheet alone, and the name from the core (confirmRepoShown).
func (self *Sidecar) AnnounceRepoToTeam(ctx context.Context, args *DirectoryRepoAnnounceArgs) (*DirectoryRepoWrite, error) {
	if args == nil {
		return nil, ErrDirectoryNone
	}
	if self.asksInBrowser() && !args.Private {
		if self.Directory() == nil && !self.offersTeamProjects() {
			return nil, ErrDirectoryNone
		}
		shown, err := self.confirmRepoShown(ctx, args.RepoId, self.ownRepositoryNames)
		if err != nil {
			return nil, err
		}
		args = shown
	}
	if self.Directory() == nil && args.Confirmed && !args.Private && self.offersTeamProjects() {
		access, err := self.RepoAccess(args.RepoId)
		if err != nil {
			return nil, err
		}
		if !access.Admin {
			return nil, ErrRepoAccessAdmin
		}
		if err := self.readyPrivateRepo(ctx, self.EvsClient(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Private: true}); err != nil {
			return nil, err
		}
	}
	client := self.Directory()
	if client == nil {
		return nil, ErrDirectoryNone
	}
	write, err := client.AnnounceRepo(ctx, args)
	if err == nil && !args.Private {
		self.dropUnshownNote(ctx, args.RepoId)
	}
	return write, err
}

// The team's projects, by name. ErrDirectoryNone where offersTeamProjects says no, but for one repo by its id: whom its
// admins gave access is read, and ended, without a directory too.
func (self *Sidecar) TeamProjects(ctx context.Context, args *TeamProjectsArgs) ([]*TeamProject, error) {
	if args == nil {
		args = &TeamProjectsArgs{}
	}
	offered := self.offersTeamProjects()
	if !offered && args.RepoId == nil {
		return nil, ErrDirectoryNone
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	var requests []*DirectoryRequestView
	var items []*DirectoryItem
	if client := self.Directory(); client != nil && offered {
		// asks for a sync too, since a person is about to read
		if requests, err = client.GetRequests(ctx, nil); err != nil && !errors.Is(err, ErrDirectoryLimitsUnavailable) {
			return nil, err
		}
		if items, err = client.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRepo}); err != nil {
			return nil, err
		}
	}
	view := &teamProjectsView{
		state: state, sidecarId: identity.SidecarId, memberId: state.memberIdOf(identity.SidecarId),
		now: clockOrReal(self.clock).Now().UnixMilli(), requests: requests, names: self.teamProjectNames(ctx), forAgent: args.ForAgent, offered: offered,
	}
	return view.projects(items, args), nil
}

// What one read is made of.
type teamProjectsView struct {
	state     *ConfigState
	sidecarId Id
	// this device's member, zero for none
	memberId Id
	now      int64
	requests []*DirectoryRequestView
	names    *teamProjectNames
	forAgent bool
	offered  bool
}

// The projects of items that args ask for, by name. A repo asked for by its id that nobody announced is there for who
// administers it.
func (self *teamProjectsView) projects(items []*DirectoryItem, args *TeamProjectsArgs) []*TeamProject {
	projects := []*TeamProject{}
	for _, item := range items {
		repoId, err := IdFromBytes(item.Announcement.GetWhere().GetRepoId())
		if err != nil || item.Announcement.GetWhere().GetPrivate() || args.RepoId != nil && *args.RepoId != repoId ||
			args.MemberId != nil && (item.MemberId == nil || *args.MemberId != *item.MemberId) {
			continue
		}
		if project := self.project(repoId, item); project != nil {
			projects = append(projects, project)
		}
	}
	if args.RepoId != nil && len(projects) == 0 {
		if project := self.project(*args.RepoId, nil); project != nil && project.Admin {
			projects = append(projects, project)
		}
	}
	slices.SortFunc(projects, func(a *TeamProject, b *TeamProject) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), a.RepoId.Cmp(b.RepoId))
	})
	return projects
}

// The project of a repo and its item, nil for none; nil for a repo that takes no access by name, an inbox among them.
func (self *teamProjectsView) project(repoId Id, item *DirectoryItem) *TeamProject {
	access, err := self.state.repoAccess(repoId, self.sidecarId, self.memberId, time.UnixMilli(self.now))
	if err != nil || self.state.Repo(repoId).GetInbox() != protocol.RepoInbox_REPO_INBOX_NONE {
		return nil
	}
	project := &TeamProject{RepoId: repoId, Offered: self.offered, MayRead: access.Read, MayWrite: access.Write, Admin: access.Admin, Request: self.request(repoId)}
	if item != nil {
		what := item.Announcement.GetWhat()
		project.Shown, project.Name, project.Description = true, what.GetTitle(), what.GetDescription()
		project.Open = DirectoryRequests(what.GetRequests()) != DirectoryRequestsClosed
		project.Read = slices.Contains(what.GetRoles(), uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER))
		project.Write = slices.Contains(what.GetRoles(), uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER))
		project.DeviceId, project.DeviceName = item.SignerSidecarId, self.names.devices[item.SignerSidecarId]
		if item.MemberId != nil {
			project.MemberId, project.MemberName = *item.MemberId, self.names.members[*item.MemberId]
			project.Own = self.memberId != (Id{}) && *item.MemberId == self.memberId
		}
	}
	for _, row := range access.Rows {
		if row.isOf(self.sidecarId, self.memberId) {
			project.Named, project.UntilMillis = true, row.ExpiresMillis
		}
		if !access.Admin || self.forAgent {
			continue
		}
		given := &TeamProjectAccess{RepoAccessRow: *row, MemberName: self.names.members[row.MemberId]}
		if !row.SubjectIsMember {
			given.DeviceName = self.names.devices[row.Subject]
		}
		project.Access = append(project.Access, given)
	}
	return project
}

// This person's newest request for a repo that they did not take back, nil for none.
func (self *teamProjectsView) request(repoId Id) *TeamProjectRequest {
	var newest *DirectoryRequestView
	for _, view := range self.requests {
		subject, err := IdFromBytes(view.Request.GetSubject())
		mine := view.Mine || err == nil && view.Request.GetSubjectIsMember() && self.memberId != (Id{}) && subject == self.memberId
		if !mine || view.TargetKind != DirectoryTargetKindRepo || recordIdOf(view.Request.GetTarget().GetRepoId()) != repoId ||
			view.State == DirectoryRequestCancelled || newest != nil && view.PushTimeMillis <= newest.PushTimeMillis {
			continue
		}
		newest = view
	}
	if newest == nil {
		return nil
	}
	request := &TeamProjectRequest{
		RequestId: newest.RequestId, State: newest.State, Role: newest.Request.GetRole(), AtMillis: newest.PushTimeMillis,
		NotAfterMillis: newest.Request.GetNotAfterMillis(), AccessUntilMillis: newest.Request.GetGrantExpiresMillis(), Mine: newest.Mine,
	}
	if newest.State == DirectoryRequestApproved {
		for _, decision := range newest.Decisions {
			if decision.Eligible && decision.Decision != nil && DirectoryOutcome(decision.Decision.GetOutcome()) == DirectoryOutcomeApproved {
				request.AccessUntilMillis = decision.Decision.GetGrantExpiresMillis()
				request.Landing = self.state.n < decision.Decision.GetStatementPosition()
			}
		}
	}
	return request
}
