//go:build !sidecar_http && !ios_extension

// The storage folders and git repositories of a takeout: whose they are, what they are called, and which of them this copy
// has.
//
//	alone    a network of one person: every one that this device opens
//	team     a member's copy has those that they made for themselves. What the Team's directory shows is the Team's, and
//	         an Owner's copy has it; another member's says so and names it. What somebody else keeps to themselves and
//	         only let this member open is in neither, and is counted
//	name     the person's own name for it, else the one that the Team's directory shows, else a part of its id. Two of one
//	         name both get a part of their id, so none changes its name when another comes
//
// What a person may read is asked of the network's verified state at each walk, so a copy that goes on has nothing more of
// what was taken from them meanwhile.

package sidecar

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One storage folder or git repository that the copy has.
type takeoutRepo struct {
	repoId Id
	title  string
	repo   *EvsRepo
}

// What takeoutRepos finds.
type takeoutRepoList struct {
	// by id
	repos []*takeoutRepo
	// the names of the Team's that an Owner's copy has
	team []string
	// how many others keep to themselves, and how many this device can't open
	members int64
	closed  int64
}

// Whether the person whose device this is is in a Team, and whether they are an Owner of it.
func (self *Sidecar) takeoutRole() (memberId Id, team bool, owner bool, err error) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return Id{}, false, false, errTakeoutAway
	}
	memberId, ok := self.OwnMemberId()
	if !ok {
		return Id{}, false, false, &TakeoutError{Problem: TakeoutProblemUnavailable, Err: ErrSidecarNoIdentity}
	}
	return memberId, NewRecordAuthView(state).Logs().Team, state.Member(memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER, nil
}

// The storage folders and repositories: see the file header.
func (self *Sidecar) takeoutRepos(ctx context.Context) (*takeoutRepoList, error) {
	memberId, team, owner, err := self.takeoutRole()
	if err != nil {
		return nil, err
	}
	state, err := self.verifiedConfigState()
	client := self.EvsClient()
	if err != nil || client == nil {
		return nil, errTakeoutAway
	}
	names := map[Id]string{}
	if setup, err := self.GitHostSetup(); err == nil {
		if names, err = setup.RepositoryNames(ctx); err != nil {
			if takeoutAway(err) {
				return nil, err
			}
			// a file of names that doesn't read costs the names alone
			names = map[Id]string{}
		}
	}
	shown := map[Id]string{}
	if directory, err := self.DirectoryClient(); err == nil {
		items, _ := directory.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRepo})
		for _, item := range items {
			shown[recordIdOf(item.Announcement.GetWhere().GetRepoId())] = item.Announcement.GetWhat().GetTitle()
		}
	}
	network := &harnessSidecarNetwork{sidecar: self}
	now := self.clock.Now()
	list := &takeoutRepoList{}
	for _, repoId := range network.RepoIds() {
		row := state.Repo(repoId)
		if row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || row.GetInbox() != protocol.RepoInbox_REPO_INBOX_NONE || !aclRepoRowStands(row) {
			continue
		}
		check, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now)
		if !installed || !check.Allowed {
			if !team {
				list.closed += 1
			}
			continue
		}
		title, isShown := shown[repoId]
		if team && isShown && !owner {
			list.team = append(list.team, cmp.Or(title, takeoutShortId(repoId)))
			continue
		}
		if team && !isShown && takeoutRepoMaker(state, row) != memberId {
			list.members += 1
			continue
		}
		list.repos = append(list.repos, &takeoutRepo{repoId: repoId, title: cmp.Or(strings.TrimSpace(names[repoId]), strings.TrimSpace(title)), repo: client.Repo(repoId)})
	}
	slices.Sort(list.team)
	slices.SortFunc(list.repos, func(a *takeoutRepo, b *takeoutRepo) int { return slices.Compare(a.repoId[:], b.repoId[:]) })
	count := map[string]int{}
	for _, repo := range list.repos {
		count[strings.ToLower(repo.title)] += 1
	}
	for _, repo := range list.repos {
		switch {
		case repo.title == "":
			repo.title = takeoutShortId(repo.repoId)
		case 1 < count[strings.ToLower(repo.title)]:
			repo.title += " " + takeoutShortId(repo.repoId)
		}
	}
	return list, nil
}

// A part of an id, which tells one from another for a person.
func takeoutShortId(id Id) string {
	return hex.EncodeToString(id[len(id)-4:])
}

// The member whose device made the repository: its first admin is the one that did. The zero id where the state doesn't
// hold that device any more.
func takeoutRepoMaker(state *ConfigState, row *protocol.AclRepo) Id {
	var first *protocol.AclRepoAdminRow
	for _, admin := range row.GetAdmins() {
		if first == nil || admin.GetAt() < first.GetAt() {
			first = admin
		}
	}
	sidecarId, err := IdFromBytes(first.GetSidecarId())
	if err != nil {
		return Id{}
	}
	if sidecar := state.Sidecar(sidecarId); sidecar != nil {
		return sidecar.MemberId
	}
	return Id{}
}

// A repo with the refs that stand in it, or false where it can't be read, which walk is told.
func (self *takeoutRepo) refs(ctx context.Context, walk takeoutWalk) (*evsStandingRefs, bool, error) {
	standing, err := self.repo.standingRefs(ctx)
	if err == nil {
		return standing, true, nil
	}
	if ctx.Err() != nil || takeoutAway(err) {
		return nil, false, err
	}
	walk.unread(self.title, err)
	return nil, false, nil
}

// Whether the repo is one of git, by the refs that stand: a folder of files has none that is.
func (self *evsStandingRefs) isGit() bool {
	return slices.ContainsFunc(self.Refs, func(ref *evsStandingRef) bool { return ref.Head.GetRefMode() == protocol.EvsRefMode_EVS_REF_GIT })
}

// How many erasures a repo has had, as takeoutItem.erased.
func (self *evsStandingRefs) erased() string {
	return fmt.Sprint(self.ErasureVersion)
}
