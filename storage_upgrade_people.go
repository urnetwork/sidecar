//go:build !sidecar_http && !ios_extension

// Who moves what on the way to our servers, where the device that has the storage doesn't administer it (owner decision
// 1619). With the person's yes it joins the admins of what their other devices made, in the log that still takes entries.
// It gets no right to anybody else's: that stays here in use, and its member's own device brings it
// (storage_own_part.go). This device's store is deleted only once nothing in it is in use (homeEmpty), so it waits for
// them for as long as that takes, and the move is done for everybody else.

package sidecar

import (
	"context"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Says of each repo that sidecarId doesn't administer at state whether the yes makes it an admin (Own), or whose device
// moves it (Stays).
func storageUpgradeRights(state *ConfigState, sidecarId Id, repos []*SidecarMigrationRepo, now time.Time) error {
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	thisId, _ := configRowMember(state.SidecarRow(sidecarId))
	for _, repo := range repos {
		repo.Joins, repo.Own, repo.Stays = false, false, nil
		if repo.Admin {
			continue
		}
		if repo.Stays = storageRepoStays(state, acl.Repo(repo.RepoId), sidecarId); repo.Stays != nil {
			continue
		}
		repo.Joins = acl.takesRepoAdmin(sidecarId, repo.RepoId, state.Pin().GetVersion()+1, now)
		if repo.Own = repo.Joins; !repo.Own {
			// the person's own, which the log lets another device of theirs alone administer
			memberId := thisId
			repo.Stays = &memberId
		}
	}
	return nil
}

// Has this device join the admins of what the yes names, before its designation, and answers whether it did any. One that
// is cut off after it has changed nothing else, and the next yes finds the rights standing.
func (self *storageTeamMover) joinAdmins(ctx context.Context, source *storageUpgradeSource, repos []*SidecarMigrationRepo, origin SidecarActOrigin) (bool, error) {
	act, err := self.sidecar.newAct(origin)
	if err != nil {
		return false, err
	}
	joins := false
	for _, repo := range repos {
		if !repo.JoinsAdmins() {
			continue
		}
		joins = true
		if err := act.Add(bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			RepoId: repo.RepoId.Bytes(), SidecarId: source.identity.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
		}); err != nil {
			return false, err
		}
	}
	if !joins {
		return false, nil
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return false, err
	}
	source.state, err = self.awaitLog(ctx, pins[len(pins)-1])
	return true, err
}

// The state of the log of the store here, and whether it has this device administer a repo.
func (self *storageUpgradeRun) heldRights(ctx context.Context) (*ConfigState, func(repoId Id) bool, error) {
	state, err := self.held.service.sequencer.State(ctx, self.held.service.networkId)
	if err != nil {
		return nil, nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, nil, err
	}
	now := self.mover.sidecar.clock.Now()
	return state, func(repoId Id) bool {
		return acl.EvsAccess(AclSidecarSubject(self.held.identity.SidecarId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsAdmin | AclEvsRead)
	}, nil
}

// Judges the record's repos by the log of the store here, which stopped where it was handed over: what the network's log
// says of a right since then opens nothing here. One that its member's device brought is over for this move.
func (self *storageUpgradeRun) judgeRights(ctx context.Context) error {
	state, administers, err := self.heldRights(ctx)
	if err != nil {
		return err
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	thisId := self.held.identity.SidecarId
	_, stands := state.standingSidecar(thisId, self.mover.sidecar.clock.Now().UnixMilli())
	for _, repo := range self.migration.Repos {
		if repo.Step != SidecarMigrationStepNone && repo.Step != SidecarMigrationStepInventoried {
			continue
		}
		if repo.Admin = administers(repo.RepoId); repo.Admin {
			repo.Stays, repo.AdminDeviceId = nil, nil
			continue
		}
		if repo.Stays == nil {
			if !stands || state.Suspended(thisId) {
				// the network took this device out in the middle, which the store here has in its log and doesn't judge by yet.
				// Nobody else has what is only here, so the move doesn't end as one that brought everything: our servers then ask
				// the person's other devices whether to go on without this one
				return fmt.Errorf("%w: this device's rights in the network ended before the move did", ErrStorageMoveAway)
			}
			if repo.Stays = storageRepoStays(state, acl.Repo(repo.RepoId), thisId); repo.Stays == nil {
				memberId, _ := configRowMember(state.SidecarRow(thisId))
				repo.Stays = &memberId
			}
		}
		// where it is closed, that person's own device did it and goes on with it: this move would wait for it before all others
		repo.Closed = nil
		object, err := self.homeRepo(ctx, repo.RepoId)
		if err != nil {
			return err
		}
		if !storageUpgradeInUse(object) {
			repo.Step = SidecarMigrationStepFreed
		}
	}
	return nil
}
