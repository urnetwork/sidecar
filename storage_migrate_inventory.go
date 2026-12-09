//go:build !ios_extension && !sidecar_http

// A migration's inventory (§11.13.1's inventory row): each repo's objects and bytes from the source's list route (GET
// /evs/v1/repos/<id>/objects, paged by ?after=, one page held at a time), the destination's room, the admin check the
// Repos function answers with a device that can where this one cannot, a vault's history counted apart, and the time
// estimate at SidecarStorageMigrateSettings.EstimateByteRate. The inventory asks the person's review when the
// destination lacks the room, a repo no admin here can move, or a vault's history is among the repos.
//
// The room (question storage-plan-wizard-hosted-room): the Room function's answer, -1 when it cannot tell, which
// asks no review on its own; a Sidecar's own engine has none yet (incomplete: QuotaLimits' hosted limit less the
// network's stored bytes, and a held store's cap and disk, are storage-limits' and the wizard's).

package sidecar

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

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
	migration := self.migration
	migration.ByteCount = 0
	for _, repo := range migration.Repos {
		if repo.Step != SidecarMigrationStepNone {
			migration.ByteCount += repo.ByteCount
			continue
		}
		objectCount, byteCount := int64(0), int64(0)
		err := storageMigrateListObjects(ctx, self.source, repo.RepoId, func(object *protocol.EvsListedObject) error {
			objectCount += 1
			byteCount += int64(object.GetByteCount())
			return nil
		})
		if err != nil {
			return err
		}
		repo.ObjectCount, repo.ByteCount = objectCount, byteCount
		repo.Step = SidecarMigrationStepInventoried
		migration.ByteCount += byteCount
		if !repo.Admin || repo.Vault {
			migration.NeedsReview = true
		}
	}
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
	rate := self.engine.settings.EstimateByteRate
	if rate <= 0 {
		rate = DefaultSidecarStorageSettings().Migrate.EstimateByteRate
	}
	migration.Estimate = time.Duration(migration.ByteCount/rate+1) * time.Second
	return nil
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
			retry:  true,
		}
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
		if reply.GetAfter() == "" || reply.GetAfter() == after {
			return nil
		}
		after = reply.GetAfter()
	}
}
