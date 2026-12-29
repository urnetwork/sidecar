//go:build !sidecar_http && !ios_extension

// The storage folders and git repositories of a takeout: whose they are, what they are called, and which of them this copy
// has.
//
//	alone    a network of one person: every one that this device opens
//	team     a member's copy has those that they made for themselves. What the Team's directory shows is the Team's: an
//	         Owner's copy has what that Owner can open, and names the rest. A member's names it, but has what they made
//	         themselves and no Owner can open. What somebody else keeps to themselves and only let this member open is in
//	         neither, and is counted
//	shown    asked of the directory at each walk, after a sync. While it can't be asked, what others made is neither the
//	         Team's nor theirs: a copy waits where that is for a moment, and else says it, and takes nothing away for it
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
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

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
	// the names of the Team's that an Owner's copy has, and of those that none has but their maker's
	team       []string
	teamClosed []string
	// the names of those that this device can't open, and how many others keep to themselves
	closed  []string
	members int64
	// those of which the directory couldn't say whether they are the Team's, and why
	unsure    []Id
	unsureErr error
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

// What the list is told from: see the file header.
type takeoutRepoSource struct {
	state    *ConfigState
	repoIds  []Id
	memberId Id
	team     bool
	owner    bool
	// the person's own names
	names map[Id]string
	// what the Team's directory shows, by its titles, or why it doesn't say
	shown    map[Id]string
	shownErr error
	// whether this device may read one, and whether an Owner's may
	readable func(repoId Id) bool
	ownerMay func(repoId Id) bool
	repoOf   func(repoId Id) *EvsRepo
}

// Sorts the network's storage folders and repositories into those this copy takes and those it leaves, each with a title.
func (self *takeoutRepoSource) list() *takeoutRepoList {
	list := &takeoutRepoList{}
	for _, repoId := range self.repoIds {
		row := self.state.Repo(repoId)
		if row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || row.GetInbox() != protocol.RepoInbox_REPO_INBOX_NONE || !aclRepoRowStands(row) {
			continue
		}
		shownTitle, isShown := self.shown[repoId]
		title := cmp.Or(strings.TrimSpace(self.names[repoId]), strings.TrimSpace(shownTitle))
		name := cmp.Or(title, takeoutShortId(repoId))
		mine := !self.team || takeoutRepoMaker(self.state, row) == self.memberId
		readable := self.readable(repoId)
		switch {
		case !mine && self.shownErr != nil:
			if readable || self.owner {
				list.unsure, list.unsureErr = append(list.unsure, repoId), self.shownErr
			}
			continue
		case !readable && isShown && self.owner:
			list.teamClosed = append(list.teamClosed, name)
			continue
		case !readable:
			// another member's that isn't shown is no matter of this person's
			if mine {
				list.closed = append(list.closed, name)
			}
			continue
		case self.team && isShown && !self.owner && self.ownerMay(repoId):
			list.team = append(list.team, name)
			continue
		case !mine && isShown && !self.owner:
			list.teamClosed = append(list.teamClosed, name)
			continue
		case !mine && !isShown:
			list.members += 1
			continue
		}
		list.repos = append(list.repos, &takeoutRepo{repoId: repoId, title: title, repo: self.repoOf(repoId)})
	}
	for _, names := range [][]string{list.team, list.teamClosed, list.closed} {
		slices.Sort(names)
	}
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
	return list
}

// The storage folders and repositories of this person.
func (self *Sidecar) takeoutRepos(ctx context.Context) (*takeoutRepoList, error) {
	memberId, team, owner, err := self.takeoutRole()
	if err != nil {
		return nil, err
	}
	state, err := self.verifiedConfigState()
	client := self.EvsClient()
	network := &harnessSidecarNetwork{sidecar: self}
	engine := network.engine()
	if err != nil || client == nil || engine == nil || engine.State() == nil || self.Identity() == nil {
		// nothing says yet, or any more, what this device may read, which isn't nothing
		return nil, errTakeoutAway
	}
	source := &takeoutRepoSource{
		state: state, repoIds: engine.State().RepoIds(), memberId: memberId, team: team, owner: owner, names: map[Id]string{}, shown: map[Id]string{}, repoOf: client.Repo,
	}
	if setup, err := self.GitHostSetup(); err == nil {
		if names, err := setup.RepositoryNames(ctx); err == nil {
			source.names = names
		} else if ctx.Err() != nil || takeoutAway(err) {
			return nil, err
		}
		// a file of names that doesn't read costs the names alone
	}
	if team {
		if source.shown, source.shownErr = self.takeoutShown(ctx, state, source.repoIds); source.shownErr != nil && (ctx.Err() != nil || takeoutAway(source.shownErr)) {
			return nil, source.shownErr
		}
	}
	now := self.clock.Now()
	source.readable = func(repoId Id) bool {
		check, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now)
		return installed && check.Allowed
	}
	source.ownerMay = func(repoId Id) bool { return takeoutOwnerMay(state, engine.State(), repoId, now) }
	return source.list(), nil
}

// Whether a device of one of the Team's Owners may read the repository.
func takeoutOwnerMay(state *ConfigState, acl *AclState, repoId Id, now time.Time) bool {
	return slices.ContainsFunc(acl.RepoReaders(repoId, now), func(sidecarId Id) bool {
		memberId, ok := configRowMember(state.SidecarRow(sidecarId))
		return ok && state.Member(memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER
	})
}

// The repositories that the Team's directory shows, with their titles, as it is now.
func (self *Sidecar) takeoutShown(ctx context.Context, state *ConfigState, repoIds []Id) (map[Id]string, error) {
	if !slices.ContainsFunc(repoIds, func(repoId Id) bool {
		row := state.Repo(repoId)
		return row.GetKind() == protocol.RepoKind_REPO_KIND_DIRECTORY && aclRepoRowStands(row)
	}) {
		// a Team that has made none yet shows nothing
		return map[Id]string{}, nil
	}
	if !self.settings.Directory.AccessRequests {
		return nil, errors.New("this device doesn't read the Team's directory")
	}
	client, err := self.DirectoryClient()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errTakeoutAway, err)
	}
	return takeoutShownBy(ctx, client)
}

// What client's directory shows after a sync: a copy that isn't read yet, or was read a while ago, says nothing of what is
// missing in it.
func takeoutShownBy(ctx context.Context, client *DirectoryClient) (map[Id]string, error) {
	err := client.Sync(ctx)
	if err == nil {
		var items []*DirectoryItem
		if items, err = client.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRepo}); err == nil {
			shown := map[Id]string{}
			for _, item := range items {
				shown[recordIdOf(item.Announcement.GetWhere().GetRepoId())] = item.Announcement.GetWhat().GetTitle()
			}
			return shown, nil
		}
	}
	if errors.Is(err, ErrDirectoryNone) || errors.Is(err, ErrDirectoryAuthUnavailable) {
		// it stands in the network's state, and this device hasn't come to it yet
		return nil, fmt.Errorf("%w: %w", errTakeoutAway, err)
	}
	return nil, err
}

// A part of an id, which tells one from another for a person.
func takeoutShortId(id Id) string {
	return hex.EncodeToString(id[len(id)-4:])
}

// The member whose device made the repository: its first admin is the one that did. The zero id where the state doesn't
// say.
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
	// a device that was removed keeps its row, and one that works for a member is theirs
	memberId, _ := state.searchWriterMember(sidecarId)
	return memberId
}

// What the keys of the repository's things in a part begin with.
func (self *takeoutRepo) key(kind TakeoutPartKind) string {
	return takeoutKey(kind, fmt.Sprintf("%x/", self.repoId[:]))
}

// A repo with the refs that stand in it, or false where it can't be read, which walk is told for the part.
func (self *takeoutRepo) refs(ctx context.Context, walk takeoutWalk, kind TakeoutPartKind) (*evsStandingRefs, bool, error) {
	standing, err := self.repo.standingRefs(ctx)
	if err == nil {
		return standing, true, nil
	}
	if ctx.Err() != nil || takeoutAway(err) {
		return nil, false, err
	}
	walk.missing(self.key(kind), self.title, 0, err)
	return nil, false, nil
}

// Says what of a repo's branches isn't copied: those that a device keeps to itself, and those whose names don't open.
func (self *takeoutRepo) leaveRefs(walk takeoutWalk, standing *evsStandingRefs) {
	walk.leave(TakeoutLeftDrafts, int64(standing.OwnedCount))
	for index := range standing.UnreadCount {
		walk.missing("", fmt.Sprintf("%s (%d)", self.title, index+1), 0, errors.New("its name doesn't open on this device"))
	}
}

// Whether the repo is one of git, by the refs that stand: a folder of files has none that is.
func (self *evsStandingRefs) isGit() bool {
	return slices.ContainsFunc(self.Refs, func(ref *evsStandingRef) bool { return ref.Head.GetRefMode() == protocol.EvsRefMode_EVS_REF_GIT })
}

// How many erasures a repo has had, as takeoutItem.erased.
func (self *evsStandingRefs) erased() string {
	return fmt.Sprint(self.ErasureVersion)
}
