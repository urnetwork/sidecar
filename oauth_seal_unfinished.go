//go:build !ios_extension && !sidecar_http

// A secret repo of the member's whose RepoCreate stands in the network's log while its placement at evs, its group or its
// activation is missing, as an outage of evs between them leaves it (DESIGN.md §11.12's creation). Nothing was ever
// written to it, and no reader can tell so: each of the member's devices fails on it, so their connections do not list and
// their redaction key is neither found nor made. The device that filed it finishes it when it next reads it: the steps
// resume, and no statement is filed again.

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
// given up for another, as placeRepo does; the zero Id once every try's was.
func (self *Sidecar) createSecretRepo(ctx context.Context, client *EvsClient, args EvsCreateRepoArgs) (Id, error) {
	for retryCount := 0; ; retryCount += 1 {
		repoId := NewEvsRepoId()
		args.Kind, args.proposedRepoId = protocol.RepoKind_REPO_KIND_SECRET, &repoId
		self.unfinishedSecretRepos.begin(repoId)
		_, err := client.CreateRepo(ctx, &args)
		switch {
		case err == nil:
			self.unfinishedSecretRepos.settled(repoId)
			return repoId, nil
		case !IsEvsRepoPlaced(err):
			self.unfinishedSecretRepos.stopped(repoId)
			return repoId, err
		}
		self.unfinishedSecretRepos.settled(repoId)
		if client.settings.RepoPlacedRetryCount <= retryCount {
			return Id{}, err
		}
		client.log.Warningf("[evs]repo %s is placed by another creator: creating under another id", repoId)
	}
}

// Whether a read's error says that its repo's creation stopped halfway: gkm has no placement or no group of it, or evs
// has not activated it.
func deviceSealRepoHalfMade(err error) bool {
	return errors.Is(err, errGkmGroupUnformed) || errors.Is(err, ErrGkmKeyMissing) && IsGkmStatus(err, http.StatusNotFound) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}

// Finishes repoId's creation where readErr, a read's, says that it stopped halfway, this device filed it, and it has
// stood so for DeviceSealSettings.RepoFinishWait. Whether it did, or readErr with why it could not.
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
	if err != nil || repo.GetKind() != protocol.RepoKind_REPO_KIND_SECRET || deviceSealRepoDeleted(repo) || !aclRepoCreatedBy(repo, identity.SidecarId) {
		return false, nil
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
		self.sidecar.unfinishedSecretRepos.stopped(repoId)
		return false, fmt.Errorf("%w; its creation did not finish: %w", readErr, err)
	}
	self.sidecar.unfinishedSecretRepos.settled(repoId)
	return true, nil
}
