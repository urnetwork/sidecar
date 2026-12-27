//go:build !ios_extension && !sidecar_http

// A migration's inventory (§11.13.1's inventory row): each repo's objects and bytes from the source's list route (GET
// /evs/v1/repos/<id>/objects, paged by ?after=, one page held at a time), the destination's room, the admin check the
// Repos function answers with a device that can where this one cannot, a vault's history counted apart, and the time
// estimate at SidecarStorageMigrateSettings.EstimateByteRate. The inventory asks the person's review when the
// destination lacks the room, a repo no admin here can move, or a vault's history is among the repos. A move a
// designation, a join or a store move records counts its repos before anyone starts it (countRepos), for the bar.
//
// The room (question storage-plan-wizard-hosted-room, QD-1581): the Room function's answer, -1 when it cannot tell,
// which asks no review on its own. A Sidecar's own engine reads, with no I/O (storageMigrationRoom):
//
//	hosted     api's last GET /sidecar/limits answer: the storage limit less the network's hosted stored_byte_count
//	           (storageMigrateHostedRoom); -1 before any answer, where the limit is none, while
//	           enforce_sidecar_limits is off (a local pre-check refuses nothing dark, quotaLocalLimit), and on Team,
//	           whose storage_overage_max (2 TiB over the pooled storage) the answer does not carry
//	held store the one in use, this device's own or another's: the cap its service enforces less the store's bytes,
//	           and the disk's free space less Storage.ReserveByteCount, whichever is less (storageMigrateHeldRoom), as
//	           the service last sampled them, or its holder last reported them (storage_holder_status.go), into Status;
//	           -1 while the holder has not answered, and for a store this device does not use
//
// While the review waits the room is read again at each reading of the record, and the person may leave repos out until
// the rest fits (Resolve's skip; D-UI-5). A store that runs out of room under the copy stops the one repo as a no_room
// clash, which a retry copies again and a skip leaves in its source.
//
// The repos (storageMigrateConfigRepos): a Sidecar's own engine proposes every repo its verified config holds but
// the config repo, which only a whole move carries, after the log (storage_migrate_whole.go); each with this device's
// admin check, the config's standing RepoAdmins, naming another standing admin that is a member device where this one
// is none; a vault's history apart (REPO_KIND_VAULT); and the mail repos marked, which a downgrade's whole move takes
// first: a MAILBOX, or a general repo whose inbox is GROUP or ADMIN, as evsservice's QuotaMailRepo reads them.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// QuotaLimits' key of the hosted store's limit (§20.4's sidecar: storage).
const storageMigrateHostedLimitKey = "storage"

// Whether the migration's inventory is recorded.
func storageMigrationInventoried(migration *SidecarMigration) bool {
	for _, repo := range migration.Repos {
		if repo.Step == SidecarMigrationStepNone {
			return false
		}
	}
	return true
}

// See the file header.
func (self *storageMigrationRun) inventory(ctx context.Context) error {
	if err := self.relistSource(ctx); err != nil {
		return err
	}
	migration := self.migration
	migration.ByteCount = 0
	kept := make([]*SidecarMigrationRepo, 0, len(migration.Repos))
	for _, repo := range migration.Repos {
		if repo.Step != SidecarMigrationStepNone {
			migration.ByteCount += repo.ByteCount
			kept = append(kept, repo)
			continue
		}
		objectCount, byteCount, err := storageMigrateCountObjects(ctx, self.source, repo.RepoId)
		if !migration.Whole && err != nil {
			var out bool
			if out, objectCount, byteCount, err = self.judgeUnlisted(ctx, repo, err); out {
				continue
			}
			if err == nil && repo.Step == SidecarMigrationStepSkipped {
				kept = append(kept, repo)
				continue
			}
		}
		if migration.Whole && err != nil {
			empty := false
			if empty, err = self.emptyAtSource(ctx, repo.RepoId, err); empty {
				// the log names it, so the move does: its step judges it again once the log has stopped
				objectCount, byteCount = 0, 0
			} else if err == nil {
				objectCount, byteCount, err = storageMigrateCountObjects(ctx, self.source, repo.RepoId)
			}
		}
		if err != nil {
			return err
		}
		kept = append(kept, repo)
		repo.ObjectCount, repo.ByteCount = objectCount, byteCount
		repo.Step = SidecarMigrationStepInventoried
		migration.ByteCount += byteCount
		if !repo.Admin || repo.Vault {
			migration.NeedsReview = true
		}
	}
	migration.Repos = kept
	migration.RoomByteCount = -1
	if room := self.engine.args.Room; room != nil {
		roomByteCount, err := room(ctx, *migration.Destination)
		if err != nil {
			return err
		}
		migration.RoomByteCount = roomByteCount
	}
	if 0 <= migration.RoomByteCount && migration.RoomByteCount < migration.ByteCount {
		migration.NeedsReview = true
	}
	migration.Estimate = self.timeLeft()
	return nil
}

// Whether err is the source's word that a repo has no key there: it was created and never got its first one, its device
// stopped before its last call, or it is still arriving from the store that has all of it. The other repos do not wait for
// it, and a merge says which it was (judgeUnlisted).
func storageMigrateUnkeyed(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}

// Whether err, the source's answer for a repo, says that its creation was filed in the log and never reached the store,
// as when its device was cut off between the two: the store holds nothing of it, and its device creates it wherever the
// network's store is by then. A repo this device has read any of is no such one: its store lost it, which stops a move.
func (self *storageMigrationRun) unplacedAtSource(repoId Id, err error) bool {
	if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) || self.source == nil {
		return false
	}
	pins, pinsErr := self.source.Pins().Pins(&repoId)
	return pinsErr == nil && len(pins) == 0
}

// Whether err, the source's answer for a repo of a whole move, says that it holds nothing of it: it never held it, or
// the repo waits for its first key, so that nobody has written to it. The log carries its row over, and its own device
// goes on with its creation at the store it uses by then. A repo whose keys are there, whose device stopped before its
// last call, is activated here as any admin may: false with no error, and its source answers for it from then on.
func (self *storageMigrationRun) emptyAtSource(ctx context.Context, repoId Id, err error) (bool, error) {
	if self.unplacedAtSource(repoId, err) {
		return true, nil
	}
	if !storageMigrateUnkeyed(err) || self.source == nil {
		return false, err
	}
	call := evsActivateCall(repoId)
	call.retry = true
	err = self.source.http.callMessage(ctx, call, nil)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY) {
		return true, nil
	}
	return false, err
}

// Whether a count's answer says that the store holds nothing of a vault: none listed, or it never got its first key.
func storageMigrateHoldsNone(objectCount int64, err error) bool {
	return err == nil && objectCount == 0 || storageMigrateUnkeyed(err)
}

// The objects a store holds of repoId, and their bytes.
func storageMigrateCountObjects(ctx context.Context, client *EvsClient, repoId Id) (int64, int64, error) {
	objectCount, byteCount := int64(0), int64(0)
	err := storageMigrateListObjects(ctx, client, repoId, func(object *protocol.EvsListedObject) error {
		objectCount += 1
		byteCount += int64(object.GetByteCount())
		return nil
	})
	return objectCount, byteCount, err
}

// Copies of repos with what source holds of each, for a proposal's record. A repo the source refuses to list, one
// deleted there among them, stays at 0; a source that does not answer in time is an error. The hosted store lists a
// repo for its admins alone, whose token api refuses anyone else, so a whole move asks it for none this device does not
// administer: the start, which joins the admins or asks, counts those. With leaveEmptyVaults a vault the source says
// holds nothing, or that has no key yet, is left out (StorageMigrationProposal.LeaveEmptyVaults).
func (self *StorageMigrationEngine) countRepos(ctx context.Context, source StorageStoreRef, repos []*SidecarMigrationRepo, whole bool, leaveEmptyVaults bool) ([]*SidecarMigrationRepo, error) {
	timeout := self.settings.ProposalCountTimeout
	if timeout <= 0 {
		timeout = DefaultSidecarStorageSettings().Migrate.ProposalCountTimeout
	}
	countCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := self.args.Client(countCtx, source)
	if err != nil {
		return nil, err
	}
	counted := make([]*SidecarMigrationRepo, 0, len(repos))
	for _, repo := range repos {
		copied := repo.clone()
		if whole && storageRefHosted(source) && !repo.Admin {
			copied.ObjectCount, copied.ByteCount = 0, 0
			counted = append(counted, copied)
			continue
		}
		objectCount, byteCount, err := storageMigrateCountObjects(countCtx, client, repo.RepoId)
		if leaveEmptyVaults && repo.Vault && storageMigrateHoldsNone(objectCount, err) {
			continue
		}
		if err != nil {
			if _, refused := EvsErrorOf(err); !refused {
				return nil, err
			}
			objectCount, byteCount = 0, 0
		}
		copied.ObjectCount, copied.ByteCount = objectCount, byteCount
		counted = append(counted, copied)
	}
	return counted, nil
}

// Visits every object the store lists for repoId, a page at a time, in key order.
func storageMigrateListObjects(ctx context.Context, client *EvsClient, repoId Id, visit func(object *protocol.EvsListedObject) error) error {
	for after := ""; ; {
		path := "/evs/v1/repos/" + evsUrlId(repoId) + "/objects"
		if after != "" {
			path += "?after=" + url.QueryEscape(after)
		}
		call := &evsCall{
			route:  "GET /evs/v1/repos/{repo_id}/objects",
			method: http.MethodGet,
			path:   path,
			repoId: repoId,
			role:   evsScopeAdmin,
		}
		// asked again by retryRefusingNothing alone: a read's own tries inside each of its own would multiply the two
		reply := &protocol.EvsObjectsReply{}
		err := client.retryRefusingNothing(ctx, func() error {
			reply = &protocol.EvsObjectsReply{}
			return client.http.callMessage(ctx, call, reply)
		})
		if err != nil {
			return err
		}
		for _, object := range reply.GetObjects() {
			if err := visit(object); err != nil {
				return err
			}
		}
		if reply.GetAfter() == "" {
			return nil
		}
		if reply.GetAfter() <= after {
			// never read as the list's end: a copy would leave the rest behind and free it
			return fmt.Errorf("%w: the store's list of the repo does not go on", ErrStorageMigrateMismatch)
		}
		after = reply.GetAfter()
	}
}

// The hosted store's room from api's limits answer, -1 where it cannot tell. See the file header.
func storageMigrateHostedRoom(limits *QuotaLimits) int64 {
	if limits == nil || limits.Tier == "team" {
		return -1
	}
	limit := quotaLocalLimit(limits, storageMigrateHostedLimitKey)
	if limit < 0 {
		return -1
	}
	return max(0, limit-limits.StoredByteCount)
}

// A held store's room: its cap (0: none) less its bytes, and its disk's free space (a disk of 0 bytes: not sampled)
// less the reserve, whichever is less; -1 where it has neither a cap nor a sampled disk. See the file header.
func storageMigrateHeldRoom(storeBytes int64, capBytes int64, diskBytes int64, freeBytes int64, reserveBytes int64) int64 {
	room := int64(-1)
	if 0 < capBytes {
		room = max(0, capBytes-storeBytes)
	}
	if 0 < diskBytes {
		disk := max(0, freeBytes-max(0, reserveBytes))
		if room < 0 || disk < room {
			room = disk
		}
	}
	return room
}

// Whether a repo of kind and inbox holds mail (§15.4), as evsservice's QuotaMailRepo reads it: a MAILBOX, or a general
// repo whose inbox is GROUP or ADMIN.
func storageMigrateMailRepo(kind protocol.RepoKind, inbox protocol.RepoInbox) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_MAILBOX:
		return true
	case protocol.RepoKind_REPO_KIND_GENERAL:
		return inbox == protocol.RepoInbox_REPO_INBOX_GROUP || inbox == protocol.RepoInbox_REPO_INBOX_ADMIN
	}
	return false
}

// The repos a migration of a store whose config holds repoIds moves, in their order: every repo but the config repo,
// each with sidecarId's admin check and, where it is none, the first other standing admin device names a member
// device. row answers each repo's §8.8 row, nil for none. See the file header.
func storageMigrateConfigRepos(repoIds []Id, configRepoId Id, row func(Id) *protocol.AclRepo, sidecarId Id, device func(Id) bool) []*SidecarMigrationRepo {
	repos := []*SidecarMigrationRepo{}
	for _, repoId := range repoIds {
		repoRow := row(repoId)
		if repoRow == nil || repoId == configRepoId || repoRow.GetKind() == protocol.RepoKind_REPO_KIND_CONFIG {
			continue
		}
		repo := &SidecarMigrationRepo{
			RepoId: repoId,
			Vault:  repoRow.GetKind() == protocol.RepoKind_REPO_KIND_VAULT,
			Mail:   storageMigrateMailRepo(repoRow.GetKind(), repoRow.GetInbox()),
		}
		for _, admin := range repoRow.GetAdmins() {
			if !AclRepoAdminStands(admin) {
				continue
			}
			if bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes()) {
				repo.Admin = true
				repo.AdminDeviceId = nil
				break
			}
			adminId, err := IdFromBytes(admin.GetSidecarId())
			if err != nil || repo.AdminDeviceId != nil || (device != nil && !device(adminId)) {
				continue
			}
			repo.AdminDeviceId = &adminId
		}
		repos = append(repos, repo)
	}
	return repos
}

// Whether row admits a member device that stands: untagged, not ephemeral, not revoked or parked.
func storageMigrateMemberDevice(row *bridge.SidecarRow) bool {
	return row != nil && 0 < len(row.GetMemberId()) && len(row.GetTagIds()) == 0 && !row.GetEphemeral() &&
		row.GetRevokedAt() == 0 && row.GetParkedAt() == 0
}
