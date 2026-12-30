//go:build !sidecar_http && !ios_extension

// Whose folders a move of the network's storage leaves where they are (owner decision 1619): the device that has the
// storage gets no right to what another member keeps, whichever way the storage goes. The person who says yes reads
// before it whose they are, and each member's own device moves them later by itself (storage_own_part.go).

package sidecar

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How long a page waits for this device's own store, which reads one small file for the answer.
const storageRepoOpenTimeout = 2 * time.Second

// A member whose folders a move leaves where they are.
type StorageStaysMember struct {
	MemberId Id     `json:"member_id"`
	Name     string `json:"name"`
	// The person's own, which only the device Name administers.
	Device    bool `json:"device,omitempty"`
	RepoCount int  `json:"repo_count"`
	// No device of theirs that stands administers these, so nobody can move them.
	NoDevice bool `json:"no_device,omitempty"`
}

// Whether the move leaves to each member what is theirs. A storage that leaves a device for good, since the person takes
// it out of the network, asks for each folder as before: nobody could fetch it there later.
func (self *SidecarMigration) leavesToMembers() bool {
	return self.home() && !self.removesStore()
}

// Whether the move leaves repo where it is, to a device of its member's: it is no part of what is counted and shown.
func (self *SidecarMigration) repoStays(repo *SidecarMigrationRepo) bool {
	return repo.Stays != nil && repo.Step != SidecarMigrationStepFreed && (self.Stage != "" || self.leavesToMembers())
}

// What the move brings, without what it leaves to other members.
func (self *SidecarMigration) MovingRepos() []*SidecarMigrationRepo {
	return slices.DeleteFunc(slices.Clone(self.Repos), self.repoStays)
}

// What an offer brings, of what it found.
func StorageMovingRepos(repos []*SidecarMigrationRepo) []*SidecarMigrationRepo {
	return slices.DeleteFunc(slices.Clone(repos), func(repo *SidecarMigrationRepo) bool { return repo.Stays != nil })
}

// The repos that were deleted and that the log still lets a person restore. A move leaves them where they are and brings
// nothing of them to where the storage goes, so they can't be restored once it is there: said before the yes.
func storageRestorableRepos(state *ConfigState, now time.Time) ([]Id, error) {
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	settings, repoIds := DefaultAclAccessLogSettings(), []Id{}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if deletion := repo.GetDeletion(); storageSecondDeleted(repo) && !deletion.GetNow() &&
			settings.RepoRestoreWithinWindow(deletion.GetDeletedTimeMs(), now.UnixMilli()) {
			repoIds = append(repoIds, repoId)
		}
	}
	return repoIds, nil
}

// When our servers delete what a move from source leaves there, since the plan that kept it has ended; nil where no day is
// set, and for a store of a device's.
func (self *Sidecar) StorageStaysDeleteTime(source StorageStoreRef) *time.Time {
	if source.Mode != StorageModeHosted {
		return nil
	}
	limits, _ := self.StorageLimits()
	if limits == nil || limits.PlanEnd == nil || limits.PlanEnd.DeleteTime == nil {
		return nil
	}
	deleteTime := *limits.PlanEnd.DeleteTime
	return &deleteTime
}

// The member who alone may have the repo of row moved, where that isn't sidecarId's person: nil for one that this person
// answers for, which is their own by its owner or by a device of theirs that administers it, and for the network's. Where no
// standing device of a person's administers it, the devices that did say whose it is, parked and removed ones among them,
// and a repo that another member had a part in stays that one's: but for the Team's own mail (storageTeamMail), which would
// stay for everybody. The zero id is nobody known: only a machine administers it.
func storageRepoStays(state *ConfigState, row *protocol.AclRepo, sidecarId Id) *Id {
	thisId, member := configRowMember(state.SidecarRow(sidecarId))
	if !member || row == nil {
		return nil
	}
	switch row.GetKind() {
	case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_DIRECTORY:
		return nil
	}
	if aclRepoRowOwnerBound(row) {
		ownerId, err := IdFromBytes(row.GetOwnerMemberId())
		if err != nil || ownerId == thisId {
			return nil
		}
		return &ownerId
	}
	var otherId *Id
	for _, memberId := range storageRepoAdminMembers(state, row) {
		if memberId == thisId {
			return nil
		}
		if otherId == nil {
			otherId = &memberId
		}
	}
	if otherId != nil {
		return otherId
	}
	if storageTeamMail(row) {
		return nil
	}
	own := false
	for _, admin := range slices.Backward(row.GetAdmins()) {
		adminId, err := IdFromBytes(admin.GetSidecarId())
		if err != nil || !AclRepoAdminStands(admin) {
			continue
		}
		switch memberId, member := configRowMember(state.SidecarRow(adminId)); {
		case !member:
		case memberId != thisId:
			return &memberId
		default:
			own = true
		}
	}
	if own {
		return nil
	}
	return &Id{}
}

// Whether the repo of row is the whole network's by what it is: its mail settings, its admin inbox or its Team inbox. A
// removal hands them to nobody, the log takes another Owner's or Admin's device as an admin of them, and there is one of
// each, so a new one can't be made in its place. A group's inbox is its members'.
func storageTeamMail(row *protocol.AclRepo) bool {
	return row.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG && !aclRepoRowOwnerBound(row) || AclRepoIsTeamInbox(row) ||
		AclRepoIsInbox(row) && row.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN
}

// The members whose standing devices administer the repo of row, in the rows' order.
func storageRepoAdminMembers(state *ConfigState, row *protocol.AclRepo) []Id {
	memberIds := []Id{}
	for _, admin := range row.GetAdmins() {
		if !AclRepoAdminStands(admin) {
			continue
		}
		adminId, err := IdFromBytes(admin.GetSidecarId())
		if err != nil {
			continue
		}
		adminRow := state.SidecarRow(adminId)
		if memberId, member := configRowMember(adminRow); member && storageMigrateMemberDevice(adminRow) && !slices.Contains(memberIds, memberId) {
			memberIds = append(memberIds, memberId)
		}
	}
	return memberIds
}

// Whose of repos stay where they are, by name.
func (self *Sidecar) storageStays(state *ConfigState, repos []*SidecarMigrationRepo) []*StorageStaysMember {
	stays := []*StorageStaysMember{}
	acl, err := state.Acl()
	if err != nil {
		return stays
	}
	names, devices := self.proposalMemberNames(), self.deviceNames()
	thisId := Id{}
	if identity := self.currentIdentity(); identity != nil {
		thisId, _ = configRowMember(state.SidecarRow(identity.SidecarId))
	}
	for _, repo := range repos {
		if repo.Stays == nil || repo.Admin || repo.Step == SidecarMigrationStepFreed {
			continue
		}
		who := StorageStaysMember{MemberId: *repo.Stays, Name: names[*repo.Stays]}
		if who.MemberId == thisId && thisId != (Id{}) {
			who.Device, who.Name = true, ""
			if repo.AdminDeviceId != nil {
				who.Name = devices[*repo.AdminDeviceId]
			}
		}
		who.NoDevice = len(storageRepoAdminMembers(state, acl.Repo(repo.RepoId))) == 0
		at := slices.IndexFunc(stays, func(held *StorageStaysMember) bool {
			return held.MemberId == who.MemberId && held.Device == who.Device && held.NoDevice == who.NoDevice && held.Name == who.Name
		})
		if at < 0 {
			stays, at = append(stays, &who), len(stays)
		}
		stays[at].RepoCount += 1
	}
	slices.SortStableFunc(stays, func(a *StorageStaysMember, b *StorageStaysMember) int { return strings.Compare(a.Name, b.Name) })
	return stays
}

// Whose folders migration leaves, or has left, where they are. Where this device has the storage since, one that has come
// after it isn't there any more.
func (self *Sidecar) StorageStays(migration *SidecarMigration) []*StorageStaysMember {
	if migration == nil || migration.Home.part() || !slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool { return repo.Stays != nil }) {
		return nil
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil
	}
	repos := migration.Repos
	if component := self.storageComponent(); component != nil && migration.State == SidecarMigrationDone {
		if store, ok := component.held().(storageRepoOpener); ok && store.NetworkId() == state.NetworkId() {
			repos = slices.DeleteFunc(slices.Clone(repos), func(repo *SidecarMigrationRepo) bool { return repo.Stays != nil && store.repoOpen(repo.RepoId) })
		}
	}
	return self.storageStays(state, repos)
}

// A store that this device holds and can look into.
type storageRepoOpener interface {
	NetworkId() Id
	repoOpen(repoId Id) bool
}

// Whether repoId is in use in this store.
func (self *StorageService) repoOpen(repoId Id) bool {
	ctx, cancel := context.WithTimeout(self.Context(), storageRepoOpenTimeout)
	defer cancel()
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return false
	}
	repo, _, err := ReadEvsRepoObject(ctx, cluster, repoId)
	return err == nil && repo.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE
}

// Whether a yes that named a is one that would name b: the same people, whatever their count of folders by now.
func storageStaysEqual(a []*StorageStaysMember, b []*StorageStaysMember) bool {
	return slices.EqualFunc(a, b, func(a *StorageStaysMember, b *StorageStaysMember) bool {
		return a.MemberId == b.MemberId && a.Name == b.Name && a.Device == b.Device && a.NoDevice == b.NoDevice
	})
}
