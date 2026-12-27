// §11.12's shred of a repo's gkm objects (§10.8's erasure; owner decisions 82, 133): ShredGroup, which evs's shred job
// calls at its step 3 and again at step 6, ten minutes later, for stragglers. It deletes every group the repo's
// GroupForms name, each group's objects on the repo's cluster, its recovery wraps on every metadata cluster and its
// {gka_<group_id>} acks. Both the owner markers and the forms survive step 3. Step 6 deletes the markers only
// after the dependent deletes succeed, and deletes only the forms that were checked.
// No hold pauses a user's shred (owner decision 133), so none is read here.
//
// Safe to repeat: a key already gone is no error, and a write in flight at step 3, which gkm issued before it reread
// repo/ as shredding, lands within the store's request deadline, which step 6's ten minutes outlast (§10.6's checks
// row). A moved repo can turn arriving again, so where the caller's context carries a check of repo/ each delete asks it
// first (sidecar.EvsRemovalDeleteContext), and the shred ends at the first that no longer allows one.
//
// Every delete is §11.13's P0 of kind shred, issued at once on the cluster it deletes from, never queued or refused
// (owner decision 186; budget.go), so host needs a write budget.

package gkmservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// An in-flight HSET after a prior DEL can leave just a leaf field and no since field.
var gkmAckExistsScript = &sidecar.RedisScript{
	Name:   sidecar.GkmAckExistsScriptName,
	Source: "return redis.call('EXISTS', KEYS[1])",
}

// Deletes repoId's gkm objects on its metadata cluster. The final pass also deletes its GroupForms.
// The caller must quiesce group writers and prevent reuse of group ids across clusters through the final pass.
// Checking the other clusters cannot reserve the group id or fence a Redis write that already issued.
func ShredGroup(ctx context.Context, host *sidecar.ServiceHost, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool, settings *GkmServiceSettings) error {
	if host == nil || host.Blobs == nil || cluster == nil {
		return errors.New("gkm's shred needs a host with Blobs and the repo's cluster")
	}
	if host.Budget == nil {
		return errors.New("gkm's shred needs a write budget: no metadata write may go unpriced (§11.13)")
	}
	if settings == nil {
		settings = DefaultGkmServiceSettings()
	}
	// a shred step's deletes, P0 on each cluster they reach
	deletes := func(cluster sidecar.BlobCluster) *gkmShredDeletes {
		return &gkmShredDeletes{budget: host.Budget, cluster: cluster, byteCount: settings.Prices.delete()}
	}
	kind := gkmShredInventory
	if final {
		kind = gkmFinalShredInventory
	}
	forms, err := readGkmRepoGroups(ctx, cluster, repoId, settings, kind)
	if err != nil || len(forms) == 0 {
		return err
	}
	if host.Redis == nil {
		return errors.New("gkm's shred needs Redis to check and remove acknowledgments")
	}
	owned := make(map[sidecar.Id]bool, len(forms))
	for _, form := range forms {
		if found, prior := owned[form.groupId]; prior && found != form.owned {
			return fmt.Errorf("%w: the group owner changed during the inventory", errGkmStoreFault)
		}
		owned[form.groupId] = form.owned
	}
	// Recovery paths and ack hashes identify groups without a repo. A conflicting marker on
	// another cluster would make selection by group id alone ambiguous.
	clusterIds := host.Blobs.MetadataClusterIds()
	if !slices.Contains(clusterIds, cluster.ClusterId()) {
		return fmt.Errorf("%w: the repo's cluster is missing from the recovery scan", errGkmStoreFault)
	}
	for _, clusterId := range clusterIds {
		if clusterId == cluster.ClusterId() {
			continue
		}
		other, err := host.Blobs.Cluster(clusterId)
		if err != nil {
			return err
		}
		for groupId := range owned {
			if _, err := other.Head(ctx, GkmGroupOwnerKey(groupId)); err == nil {
				return fmt.Errorf("%w: a group owner on another metadata cluster", errGkmStoreFault)
			} else if !errors.Is(err, sidecar.ErrBlobNotFound) {
				return err
			}
		}
	}
	local := deletes(cluster)
	// Check every local page before deleting even the first owned object.
	// A final retry may retire its own leftover form only when all dependents are absent.
	for groupId, found := range owned {
		if err := local.walkGroup(ctx, groupId, settings.ListPageCount, found, false); err != nil {
			return err
		}
		if found {
			continue
		}
		reply, err := host.Redis.RunScript(ctx, gkmAckExistsScript, []string{GkmAckRedisKey(groupId)}, nil)
		if err != nil {
			return err
		}
		if reply == nil || reply.Kind != sidecar.RedisReplyInteger || reply.Integer != 0 {
			return fmt.Errorf("%w: cannot establish absence of acks without an owner", errGkmStoreFault)
		}
	}
	// Recovery keys are ordered by member. Walk every page on every metadata cluster
	// before deleting anything, then repeat the walk instead of retaining the selected keys.
	walkRecovery := func(remove bool) error {
		for _, clusterId := range clusterIds {
			recoveryCluster, err := host.Blobs.Cluster(clusterId)
			if err != nil {
				return err
			}
			if err := deletes(recoveryCluster).walkRecoveryWraps(ctx, owned, settings.ListPageCount, remove); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walkRecovery(false); err != nil {
		return err
	}
	for groupId, found := range owned {
		if !found {
			continue
		}
		if err := local.walkGroup(ctx, groupId, settings.ListPageCount, found, true); err != nil {
			return err
		}
		deleteCtx, err := sidecar.EvsRemovalDeleteContext(ctx)
		if err != nil {
			return err
		}
		if err := host.Redis.Delete(deleteCtx, []string{GkmAckRedisKey(groupId)}); err != nil {
			return err
		}
	}
	if err := walkRecovery(true); err != nil {
		return err
	}
	if !final {
		return nil
	}
	for groupId, found := range owned {
		if !found {
			continue
		}
		if err := local.delete(ctx, GkmGroupOwnerKey(groupId)); err != nil {
			return err
		}
	}
	for _, form := range forms {
		if err := local.delete(ctx, GkmFormKey(repoId, form.seq)); err != nil {
			return err
		}
	}
	return nil
}

// A shred's deletes on one cluster, each issued as P0 of kind shred before it is sent.
type gkmShredDeletes struct {
	budget    sidecar.WriteBudget
	cluster   sidecar.BlobCluster
	byteCount int64
}

// Deletes key, P0 at once, where the caller's check still allows it. A key already gone is no error.
func (self *gkmShredDeletes) delete(ctx context.Context, key string) error {
	ctx, err := sidecar.EvsRemovalDeleteContext(ctx)
	if err != nil {
		return err
	}
	ctx = self.budget.IssueP0(ctx, self.cluster.ClusterId(), sidecar.WriteP0KindShred, self.byteCount)
	return deleteGkmObject(ctx, self.cluster, key)
}

// Walks a prefix once, checking each page before any key on it can select a delete.
func (self *gkmShredDeletes) walk(ctx context.Context, prefix string, pageCount int, visit func(string) error) error {
	after := ""
	for {
		infos, more, err := self.cluster.List(ctx, prefix, after, pageCount)
		if err != nil {
			return err
		}
		if len(infos) > pageCount || more && len(infos) == 0 {
			return fmt.Errorf("%w: an invalid shred page", errGkmStoreFault)
		}
		for _, info := range infos {
			if info == nil || info.Key <= after || !strings.HasPrefix(info.Key, prefix) {
				return fmt.Errorf("%w: shred keys outside their ordered prefix", errGkmStoreFault)
			}
			after = info.Key
		}
		for _, info := range infos {
			if err := visit(info.Key); err != nil {
				return err
			}
		}
		if !more {
			return nil
		}
	}
}

// Require the listing to agree with the direct owner read. Recheck each page on the removal pass
// so a malformed second listing cannot select a key outside the group.
func (self *gkmShredDeletes) walkGroup(ctx context.Context, groupId sidecar.Id, pageCount int, owned bool, remove bool) error {
	seenOwner := false
	err := self.walk(ctx, GkmGroupPrefix(groupId), pageCount, func(key string) error {
		if !owned {
			return fmt.Errorf("%w: group objects without an owner", errGkmStoreFault)
		}
		named, ok := parseGkmMigrateKey(sidecar.Id{}, key)
		if !ok || named.groupId != groupId {
			return fmt.Errorf("%w: invalid group object key", errGkmStoreFault)
		}
		if named.owner {
			seenOwner = true
			return nil
		}
		if !remove {
			return nil
		}
		return self.delete(ctx, key)
	})
	if err != nil {
		return err
	}
	if seenOwner != owned {
		return fmt.Errorf("%w: group owner missing from the listing", errGkmStoreFault)
	}
	return nil
}

// Recovery wraps are keyed by member first. A marker already removed by a final pass can leave
// a form pending but must never leave a recovery wrap. Never select a wrap from that form alone.
func (self *gkmShredDeletes) walkRecoveryWraps(ctx context.Context, owned map[sidecar.Id]bool, pageCount int, remove bool) error {
	return self.walk(ctx, gkmRecoveryKeyPrefix, pageCount, func(key string) error {
		// Legacy migration accepts an opaque suffix under <member>/<group>/.
		// A malformed member or suffix cannot hide a selected group's remaining data.
		parts := strings.SplitN(strings.TrimPrefix(key, gkmRecoveryKeyPrefix), "/", 3)
		if len(parts) < 2 {
			return nil
		}
		groupId, err := parseGkmHexId(parts[1])
		found, selected := owned[groupId]
		if err != nil || !selected {
			return nil
		}
		if _, ok := parseGkmMigrateKey(sidecar.Id{}, key); !ok {
			return fmt.Errorf("%w: invalid recovery key for a selected group", errGkmStoreFault)
		}
		if !found {
			return fmt.Errorf("%w: a recovery wrap without a group owner", errGkmStoreFault)
		}
		if !remove {
			return nil
		}
		return self.delete(ctx, key)
	})
}
