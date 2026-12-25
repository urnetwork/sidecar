//go:build !ios_extension && !sidecar_http

// A secret repo of the member's whose RepoCreate stands in the network's log while its placement at evs, its group or its
// activation is missing, as an outage of evs between them leaves it (DESIGN.md §11.12's creation). Nothing was ever
// written to it, and no reader can tell so: each of the member's devices fails on it, so their connections do not list and
// their redaction key is neither found nor made. The device that filed it finishes it when it next reads it: the steps
// resume, and no statement is filed again. Where that device was removed from the network first, nobody places the repo
// any more, and the member's other devices pass over it (errDeviceSealRepoAbandoned).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

// CreateRepo of a secret repo of the member's by args, whose id a failure answers too, for the repo may stand in the log
// half made: the next read of it on this device finishes it (finishRepo). An id that another creator placed first is
// given up for another, as placeRepo does, and withdrawn (withdrawSecretRepo); the zero Id once every try's was. A
// daemon's evs client files nothing by itself, so there the person's yes that args carry files the statements
// (ConfirmedStatements); neither RepoCreate nor RepoDelete is an act the presence row covers (config_presence.go).
func (self *Sidecar) createSecretRepo(ctx context.Context, client *EvsClient, args EvsCreateRepoArgs) (Id, error) {
	if args.Confirmed && args.statements(client) == nil {
		args.FileStatement = self.ConfirmedStatements(nil)
	}
	for retryCount := 0; ; retryCount += 1 {
		repoId := NewEvsRepoId()
		err := self.createSecretRepoAt(ctx, client, repoId, args)
		if !IsEvsRepoPlaced(err) {
			return repoId, err
		}
		self.withdrawSecretRepo(ctx, client, repoId, args)
		if client.settings.RepoPlacedRetryCount <= retryCount {
			return Id{}, err
		}
		client.log.Warningf("[evs]repo %s is placed by another creator: creating under another id", repoId)
	}
}

// Files the RepoDelete of repoId, whose RepoCreate this device just filed and evs refused as another creator's. That
// refusal reaches this device alone: to the member's others the repo reads as one that this device may yet place, so each
// would wait for it and then list none of their connections, for good. The statement alone goes, never the DELETE that
// follows one: the repo evs has under that id is the other creator's. One that is not filed is no failure of the
// creation, which goes on under another id.
func (self *Sidecar) withdrawSecretRepo(ctx context.Context, client *EvsClient, repoId Id, args EvsCreateRepoArgs) {
	if _, _, err := client.Repo(repoId).FiledBy(args.statements(client)).fileDelete(ctx, true); err != nil {
		client.log.Warningf("[evs]repo %s, placed by another creator, was not withdrawn: %v", repoId, err)
	}
}

// Deletes a secret repo of the member's now, as part of what its person confirmed: the end of a connection, a plan's
// login, a calendar link or a saved value, or of one whose making failed. Their yes files the statements where the evs
// client files none by itself, as it does for createSecretRepo.
func (self *Sidecar) deleteSecretRepo(ctx context.Context, client *EvsClient, repoId Id) error {
	repo := client.Repo(repoId)
	if repo.statements() == nil {
		repo = repo.FiledBy(self.ConfirmedStatements(nil))
	}
	return repo.DeleteOwned(ctx, true)
}

// CreateRepo of a secret repo of the member's under repoId, an id drawn for it, which no read finishes meanwhile.
func (self *Sidecar) createSecretRepoAt(ctx context.Context, client *EvsClient, repoId Id, args EvsCreateRepoArgs) error {
	args.Kind, args.proposedRepoId = protocol.RepoKind_REPO_KIND_SECRET, &repoId
	self.unfinishedSecretRepos.begin(repoId)
	_, err := client.CreateRepo(ctx, &args)
	if err == nil {
		self.unfinishedSecretRepos.settled(repoId)
	} else if IsEvsRepoPlaced(err) {
		self.unfinishedSecretRepos.refused(repoId, err)
	} else {
		self.unfinishedSecretRepos.stopped(repoId)
	}
	return err
}

// The device that filed a repo's RepoCreate left the network before evs placed the repo. That device alone would have
// placed it, so the repo holds nothing and never will.
var errDeviceSealRepoAbandoned = errors.New("device seal: the device that filed the repo was removed before the repo was made")

// Whether a read's error says that its repo's creation stopped halfway: gkm has no placement or no group of it, or evs
// has not activated it.
func deviceSealRepoHalfMade(err error) bool {
	return errors.Is(err, errGkmGroupUnformed) || deviceSealRepoUnplaced(err) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}

// Whether a read's error says that gkm has no placement of its repo.
func deviceSealRepoUnplaced(err error) bool {
	return errors.Is(err, ErrGkmKeyMissing) && IsGkmStatus(err, http.StatusNotFound)
}

// Whether the device that filed repo's RepoCreate, whose admin row is the earliest that stands, is still of the network.
func deviceSealRepoFilerStands(state *ConfigState, repo *protocol.AclRepo) bool {
	createdAt := mailRepoCreatedAt(repo)
	for _, admin := range repo.GetAdmins() {
		if !AclRepoAdminStands(admin) || admin.GetAt() != createdAt {
			continue
		}
		filerId, err := IdFromBytes(admin.GetSidecarId())
		if err != nil {
			return true
		}
		row := state.SidecarRow(filerId)
		return row != nil && row.GetRevokedAt() == 0
	}
	return false
}

// Finishes repoId's creation where readErr, a read's, says that it stopped halfway, this device filed it, and it has
// stood so for DeviceSealSettings.RepoFinishWait. Whether it did, or readErr with why it could not: one that evs refuses
// as another creator's, an id createSecretRepo gave up, is not asked for again, and that refusal is the answer each time,
// since whoever takes another id by it may have failed to keep that one; and one whose filer was removed is
// errDeviceSealRepoAbandoned.
func (self *deviceSealSidecarStore) finishRepo(ctx context.Context, client *EvsClient, repoId Id, readErr error) (bool, error) {
	if !deviceSealRepoHalfMade(readErr) {
		if readErr == nil {
			self.sidecar.unfinishedSecretRepos.settled(repoId)
		}
		return false, nil
	}
	identity := self.sidecar.currentIdentity()
	state, err := (&deviceSealSidecarHost{sidecar: self.sidecar}).state()
	if identity == nil || err != nil {
		return false, nil
	}
	repo := state.Repo(repoId)
	ownerId, err := IdFromBytes(repo.GetOwnerMemberId())
	if err != nil || repo.GetKind() != protocol.RepoKind_REPO_KIND_SECRET || deviceSealRepoDeleted(repo) {
		return false, nil
	}
	if !aclRepoCreatedBy(repo, identity.SidecarId) {
		// a group unformed holds nothing as it is, and evs says keying of a repo that arrives in a move too
		if deviceSealRepoUnplaced(readErr) && !deviceSealRepoFilerStands(state, repo) {
			return false, fmt.Errorf("%w: %w", errDeviceSealRepoAbandoned, readErr)
		}
		return false, nil
	}
	if refusal := self.sidecar.unfinishedSecretRepos.refusal(repoId); refusal != nil {
		return false, fmt.Errorf("%w; its creation did not finish: %w", readErr, refusal)
	}
	settings := DefaultDeviceSealSettings()
	if self.sidecar.settings != nil && self.sidecar.settings.Oauth != nil && self.sidecar.settings.Oauth.Seal != nil {
		settings = self.sidecar.settings.Oauth.Seal
	}
	if !self.sidecar.unfinishedSecretRepos.take(repoId, self.sidecar.clock.Now(), settings.RepoFinishWait) {
		return false, nil
	}
	args := &EvsCreateRepoArgs{Kind: repo.GetKind(), OwnerMemberId: &ownerId, ResumeRepoId: &repoId}
	if client.args.FileStatement == nil {
		// a resumed creation files nothing, but asks for a poster
		args.FileStatement = self.sidecar.ConfirmedStatements(nil)
	}
	if _, err := client.CreateRepo(ctx, args); err != nil {
		if IsEvsRepoPlaced(err) {
			self.sidecar.unfinishedSecretRepos.refused(repoId, err)
		} else {
			self.sidecar.unfinishedSecretRepos.stopped(repoId)
		}
		return false, fmt.Errorf("%w; its creation did not finish: %w", readErr, err)
	}
	self.sidecar.unfinishedSecretRepos.settled(repoId)
	return true, nil
}
