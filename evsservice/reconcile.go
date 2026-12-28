// §11.12's reconciler (the log first row; EVS1-M2-19): taskworker's daily job evs.reconcile, a walk of every repo/
// on every metadata cluster, so the state the access log records is the state repo/ shows even when a device was
// killed between filing its statement and calling the route, and every shred a lost queue dropped is queued again.
//
//	apply  the newest projection's RepoDelete a repo/ lacks is applied as DELETE would apply it (decideDelete), from
//	       its row's time and signer on any day (QD-743, QD-798), so a RepoDelete whose entry the gate's log no longer
//	       keeps, or never held, still reaches deleted and its shred's start; and a projected RepoRestore of the
//	       deletion repo/ shows, or of a later one, as restore would (decideRestore), each P0 lifecycle. A hidden copy
//	       whose repo is deleted before it opened is given up (decideTakeBackDeleted)
//	queue  each deleted repo's start, 7 d 10 min after its RepoDelete's entry, and each shredding repo's shred, under
//	       the shred's once keys (shred.go); and a moved repo's frees while the store still holds an object or a key of
//	       it or they have not written their end, since a kill or a queue that did not answer between the move's
//	       completion and its queueing leaves them unqueued, and the hosted evs has no queue of its own (it holds no
//	       Postgres), so there this walk is what frees a repo that moved home. A moved repo's frees ask nothing of the
//	       projection, which a device's store has yet to load as it opens
//	held   the final pass of every removal of which held/ keeps something (held.go), which deletes that once no hold
//	       covers the repo: evacuation's records come there with no pass queued
//
// The walk lists repo/ a page at a time and reads each object from the cluster. A repo/ that names no network is
// held to plan-EVSB-repo-network: nothing is applied to it, though a shred it already shows is queued, which keeps
// its ciphertext under step 4's hold rule. A repo whose projection cannot be read is left as it is, and the walk goes
// on. Not built: a checkpoint between pages (connect/CODESTYLE.md's bounded passes), so a walk killed midway begins
// again at the next run.

package evsservice

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The job's name in taskworker's registry.
const EvsReconcileTaskName = "evs.reconcile"

// What the reconciler runs on beyond its host.
type EvsReconcileDeps struct {
	// The newest projection's RepoDelete of each repo. nil applies nothing, the walk only queueing shreds.
	Deletions EvsRepoDeletionSource
	// nil: the defaults.
	Settings *EvsSettings
	// nil discards.
	Log sidecar.Logger
}

// What one walk did, for its log line and a test.
type EvsReconcileCounts struct {
	// repo/ objects read.
	Repos int
	// Statements applied: deletions and restores.
	Applied int
	// Shred passes queued, a moved repo's frees among them.
	Queued int
	// Repos left as they were for an error, which the next walk tries again.
	Failed int
}

// One walk: see the file header. An error only for a cluster that could not be listed; each repo's own failure is
// counted and the walk goes on.
func RunReconcile(ctx context.Context, host *sidecar.ServiceHost, deps *EvsReconcileDeps) (*EvsReconcileCounts, error) {
	if host == nil || host.Blobs == nil || host.Budget == nil || host.Tasks == nil {
		return nil, errors.New("evs's reconciler needs a host with Blobs, a write budget and a task queue")
	}
	if deps == nil {
		deps = &EvsReconcileDeps{}
	}
	settings := deps.Settings
	if settings == nil {
		settings = DefaultEvsSettings()
	}
	log := deps.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	priceTable, err := DefaultPriceTable(settings.PriceBlockByteCount)
	if err != nil {
		return nil, err
	}
	clock := host.ClockOrReal()
	blobs := NewBudgetedBlobs(host.Blobs)
	repos := NewRepoCache(clock, settings)
	counts := &EvsReconcileCounts{}
	for _, clusterId := range blobs.MetadataClusterIds() {
		cluster, err := blobs.Cluster(clusterId)
		if err != nil {
			return counts, err
		}
		startAfter := ""
		for {
			infos, more, err := cluster.List(ctx, repoKeyPrefix, startAfter, settings.ShredListPageCount)
			if err != nil {
				return counts, err
			}
			for _, info := range infos {
				repoId, err := parseEvsHexId(strings.TrimPrefix(info.Key, repoKeyPrefix))
				if err != nil {
					continue
				}
				counts.Repos += 1
				if err := reconcileRepo(ctx, host, deps.Deletions, settings, priceTable, repos, blobs, cluster, repoId, counts); err != nil {
					counts.Failed += 1
					log.Warningf("[evs] reconcile of repo %s: %v", sidecar.EvsKeyId(repoId), err)
				}
			}
			if !more || len(infos) == 0 {
				break
			}
			startAfter = infos[len(infos)-1].Key
		}
	}
	return counts, reconcileHeld(ctx, host, log, repos, blobs, counts)
}

// Queues the final pass for each folder under held/, but for a repo still being shredded, whose own passes come to it.
func reconcileHeld(ctx context.Context, host *sidecar.ServiceHost, log sidecar.Logger, repos *RepoCache, blobs sidecar.BlobStore, counts *EvsReconcileCounts) error {
	segmentCluster, err := blobs.SegmentCluster()
	if err != nil {
		return err
	}
	startAfter := ""
	for {
		// one key a folder: the next listing starts past every key of the last one's
		infos, _, err := segmentCluster.List(ctx, heldKeyPrefix, startAfter, 1)
		if err != nil || len(infos) == 0 {
			return err
		}
		folder, repoId, removalId, ok := parseHeldFolder(infos[0].Key)
		if !ok {
			startAfter = infos[0].Key
			continue
		}
		startAfter = strings.TrimSuffix(folder, "/") + "0"
		if err := reconcileHeldFolder(ctx, host, repos, blobs, repoId, removalId, counts); err != nil {
			counts.Failed += 1
			log.Warningf("[evs] reconcile of repo %s: %v", sidecar.EvsKeyId(repoId), err)
		}
	}
}

// Queues one folder's final pass.
func reconcileHeldFolder(ctx context.Context, host *sidecar.ServiceHost, repos *RepoCache, blobs sidecar.BlobStore, repoId sidecar.Id, removalId sidecar.Id, counts *EvsReconcileCounts) error {
	firstCluster, err := blobs.FirstCluster()
	if err != nil {
		return err
	}
	place, err := sidecar.ReadEvsRepoPlace(ctx, firstCluster, repoId)
	if err != nil {
		return err
	}
	cluster, err := blobs.Cluster(place.ClusterId)
	if err != nil {
		return err
	}
	read, err := repos.ReadFresh(ctx, cluster, repoId)
	if err != nil {
		return err
	}
	if read.Object.GetState() == protocol.EvsRepoState_EVS_REPO_SHREDDING && evsRepoNamesDeletion(read.Object, removalId) ||
		evsRepoMovedUnder(read.Object, removalId) && read.Object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
		return nil
	}
	if err := host.Tasks.Schedule(ctx, evsShredTaskRequest(repoId, removalId, true, host.ClockOrReal().Now())); err != nil {
		return err
	}
	counts.Queued += 1
	return nil
}

// Whether the hidden copy of a deleted repo goes now. An ordinary or a whole move's does at once: until it opens, the repo
// is where it comes from. A merge's stays for as long as the deletion can be undone, since its store may have been given
// over, never opens again, and the network has no other copy then.
func evsDeletedCopyGoes(object *protocol.EvsRepoObject, deletion *EvsRepoDeletionFacts, now time.Time) bool {
	return !sidecar.EvsRepoMergeArrival(object.GetState()) || deletion.Now ||
		!deletion.Time.IsZero() && evsShredStartAfter <= now.Sub(deletion.Time)
}

// One repo: apply what the projection holds that repo/ lacks, then queue what its state leaves due.
func reconcileRepo(ctx context.Context, host *sidecar.ServiceHost, deletions EvsRepoDeletionSource, settings *EvsSettings, priceTable *PriceTable, repos *RepoCache, blobs sidecar.BlobStore, cluster sidecar.BlobCluster, repoId sidecar.Id, counts *EvsReconcileCounts) error {
	read, err := repos.ReadFresh(ctx, cluster, repoId)
	if err != nil {
		return err
	}
	object := read.Object
	// a statement of the projection changes no repo/ in another state
	applies := object.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE || object.GetState() == protocol.EvsRepoState_EVS_REPO_DELETED ||
		evsRepoHiddenCopy(object.GetState())
	if deletions != nil && applies && len(object.GetNetworkId()) == 16 {
		deletion, err := deletions.RepoDeletion(ctx, sidecar.Id(object.GetNetworkId()), repoId)
		if err != nil {
			return err
		}
		var decide repoDecide
		switch {
		case deletion == nil:
		case deletion.Restored && object.GetState() == protocol.EvsRepoState_EVS_REPO_DELETED &&
			(evsRepoNamesDeletion(object, deletion.DeletionId) || evsRepoDeletedBefore(object, deletion)):
			decide = decideRestore(deletion, host.ClockOrReal().Now())
		case !deletion.Restored && !evsRepoNamesDeletion(object, deletion.DeletionId) &&
			(object.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE ||
				object.GetState() == protocol.EvsRepoState_EVS_REPO_DELETED && (deletion.Now || evsRepoDeletedBefore(object, deletion))):
			decide = decideDelete(deletion, host.ClockOrReal().Now())
		case !deletion.Restored && evsRepoHiddenCopy(object.GetState()) && evsDeletedCopyGoes(object, deletion, host.ClockOrReal().Now()):
			// deleted before its move got this far: nothing else would ever take the copy away
			decide = decideTakeBackDeleted(host.ClockOrReal().Now())
		}
		if decide != nil {
			written, err := transitionRepo(ctx, cluster, repos, repoId, settings.RepoTransitionRetryCount,
				evsP0Class(host.Budget, priceTable, cluster, sidecar.WriteP0KindLifecycle), decide)
			var refusal *EvsRepoRefusal
			switch {
			case errors.As(err, &refusal):
				// the state moved between the read and the decision: the next walk sees it
			case err != nil:
				return err
			default:
				counts.Applied += 1
				object = written.Object
			}
		}
	}
	request, ok := evsShredRequest(repoId, object, host.ClockOrReal().Now())
	if !ok {
		if request, ok = evsMovedFreeRequest(repoId, object, host.ClockOrReal().Now()); !ok {
			return nil
		}
		// a finished move's tombstone stays for good and queues nothing; one whose frees never wrote their end would
		// keep the repo from coming back
		left, err := EvsMovedRepoLeft(ctx, blobs, cluster, repoId)
		if err != nil {
			return err
		}
		if !left && object.GetMovedFrees() == protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
			return nil
		}
	}
	if err := host.Tasks.Schedule(ctx, request); err != nil {
		return err
	}
	counts.Queued += 1
	return nil
}
