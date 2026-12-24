// A DROP whose table append comes late (§11.13's who row; QD-179's rule 4; DESIGN-DETAILS 10.5's lost-append row). An
// append is made again by the next push or read that meets the DROP in its head's window, or by evacuation within 26 h.
// When evs itself was off, all of them come later than EvictGuard, and by then the entry of a drop that ran may have
// left the table: neither entry nor void record means a drop that ran, or one whose append was lost. A job's snap-0
// tells them apart. It names every drop the job covered, it is written before the job may delete, and it stays for the
// repo's life; and a drop named there that did not run left a void record or an entry that never leaves (observed).
//
//	append    a late DROP that a snap-0 names adds nothing. Any other is appended pending, with seen_ms the append's own
//	          clock, so its entry shows that it came late and its cite bound runs from then
//	start     a late entry is checked again before its job starts anything: named in a snap-0, it leaves the table and
//	          nothing is deleted; with the evidence not readable whole, it stays pending, starts nothing and is logged at
//	          each try; else it runs as any drop does. A cancel in its ref's history ends it first, evidence or none
//	listing   GET .../drops gives a pending entry past its not_before_ms whose evidence cannot be read the reason
//	          UNPROVEN, so the repo's owner sees that evs cannot tell and waits
//
// Nothing is stored for any of this: a late entry is one whose seen_ms is more than EvictGuard after its place's
// minute, which no append before this rule wrote.

package evsservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Whether a DROP committed in minute and appended at seen is late: an entry of an earlier append may have come and gone.
func (self *DropSettings) lateAppend(minute uint32, seen time.Time) bool {
	return self.EvictGuard < seen.Sub(batchMinuteTime(minute))
}

// Whether the entry is of a late append, not started yet.
func (self *DropTableEntry) late(settings *DropSettings) bool {
	return self.State == DropStatePending && settings.lateAppend(self.Place.GetMinute(), time.UnixMilli(self.SeenMs))
}

// Those of dropIds that a job of the repo covered, by the snap-0 files on segmentCluster. An error means that the
// evidence is not whole: what is in the answer did run or will not run again, and of the others nobody can tell. A job
// that left files only a job writes and no snap-0 is such an error; a dry run writes none of those.
func dropsCovered(ctx context.Context, segmentCluster sidecar.BlobCluster, repoId sidecar.Id, dropIds []sidecar.Id, settings *DropSettings) (map[sidecar.Id]bool, error) {
	covered := map[sidecar.Id]bool{}
	prefix := dropscanKeyPrefix + sidecar.EvsKeyId(repoId) + "/"
	// whether each job has its snap-0
	jobs := map[sidecar.Id]bool{}
	startAfter := ""
	for {
		objects, more, err := segmentCluster.List(ctx, prefix, startAfter, settings.ListLimit)
		if err != nil {
			return covered, err
		}
		for _, object := range objects {
			jobText, name, ok := strings.Cut(object.Key[len(prefix):], "/")
			if !ok {
				continue
			}
			jobId, err := parseEvsHexId(jobText)
			if err != nil {
				continue
			}
			if object.Key == DropFileKey(repoId, jobId, DropFileSnap, 0) {
				jobs[jobId] = true
				continue
			}
			for _, kind := range []DropFileKind{DropFileSnap, DropFileList, DropFileMark, DropFileDel, DropFileHeld} {
				if strings.HasPrefix(name, kind.String()+"-") && !jobs[jobId] {
					jobs[jobId] = false
				}
			}
		}
		if !more || len(objects) == 0 {
			break
		}
		startAfter = objects[len(objects)-1].Key
	}
	var unreadable error
	for jobId, hasSnap := range jobs {
		var file *DropFile
		err := fmt.Errorf("%w: job %s has no snap-0", ErrDropJobState, sidecar.EvsKeyId(jobId))
		if hasSnap {
			if file, err = NewDropFiles(segmentCluster, repoId, jobId, settings).Read(ctx, DropFileSnap, 0); err == nil && file == nil {
				err = fmt.Errorf("%w: job %s's snap-0 is listed and gone", ErrDropJobState, sidecar.EvsKeyId(jobId))
			}
		}
		if err != nil {
			unreadable = errors.Join(unreadable, err)
			continue
		}
		for _, drop := range file.Covered {
			if slices.Contains(dropIds, drop.DropId) {
				covered[drop.DropId] = true
			}
		}
	}
	return covered, unreadable
}

// Whether a late append of dropId is to add nothing: the table lacks the drop and a job covered it, so it ran and its
// entry has left. Evidence that cannot be read refuses no append: the entry waits at its job's start.
func (self *DropTable) ranBefore(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, dropId sidecar.Id) (bool, error) {
	read, err := self.Read(ctx, cluster, repoId)
	if err != nil {
		return false, err
	}
	if read.State.Drop(dropId) != nil || read.State.Void(dropId) != nil {
		return false, nil
	}
	covered, err := self.covered(ctx, repoId, []sidecar.Id{dropId})
	switch {
	case covered[dropId]:
		self.log.Infof("[evs] drop append late: repo %s drop %s: a job covered it and its entry has left, so nothing is appended", sidecar.EvsKeyId(repoId), sidecar.EvsKeyId(dropId))
		return true, nil
	case err != nil:
		self.log.Warningf("[evs] drop append late: repo %s drop %s: appended, and does not start until its job reads whether it ran: %v", sidecar.EvsKeyId(repoId), sidecar.EvsKeyId(dropId), err)
	default:
		self.log.Infof("[evs] drop append late: repo %s drop %s: no job covered it, so it runs", sidecar.EvsKeyId(repoId), sidecar.EvsKeyId(dropId))
	}
	return false, nil
}

// dropsCovered on the store's segment cluster.
func (self *DropTable) covered(ctx context.Context, repoId sidecar.Id, dropIds []sidecar.Id) (map[sidecar.Id]bool, error) {
	segmentCluster, err := self.blobs.SegmentCluster()
	if err != nil {
		return nil, err
	}
	return dropsCovered(ctx, segmentCluster, repoId, dropIds, self.settings)
}

// The startable drops that may start: every one but the late entries that ran before, which leave the table here, and
// those nobody can tell of, which stay pending and are kept in unproven. A late entry with a cancel after it passes,
// since the start ends it.
func (self *dropJobRun) proveLate(startable []*DropTableEntry) ([]*DropTableEntry, error) {
	lateIds := []sidecar.Id{}
	for _, entry := range startable {
		if entry.late(self.job.settings) {
			lateIds = append(lateIds, entry.DropId)
		}
	}
	if len(lateIds) == 0 {
		return startable, nil
	}
	covered, unreadable := dropsCovered(self.ctx, self.segmentCluster, self.repoId, lateIds, self.job.settings)
	if err := self.ctx.Err(); err != nil {
		return nil, err
	}
	if 0 < len(covered) {
		_, err := self.update(func(table *DropTableState, now time.Time) (bool, error) {
			count := len(table.Drops)
			table.Drops = slices.DeleteFunc(table.Drops, func(entry *DropTableEntry) bool {
				return covered[entry.DropId] && entry.late(self.job.settings)
			})
			return len(table.Drops) != count, nil
		})
		if err != nil {
			return nil, err
		}
	}
	kept := []*DropTableEntry{}
	for _, entry := range startable {
		if !entry.late(self.job.settings) {
			kept = append(kept, entry)
			continue
		}
		if covered[entry.DropId] {
			self.job.log.Infof("[evs] drop ran before: repo %s drop %s: its append came late, its entry leaves and nothing is deleted", sidecar.EvsKeyId(self.repoId), sidecar.EvsKeyId(entry.DropId))
			continue
		}
		if unreadable != nil {
			if cancelled, err := self.job.cancelAfter(self.ctx, self.cluster, self.repoId, entry); err != nil || !cancelled {
				self.job.log.Errorf("[evs] page drop_unproven: repo %s drop %s: its append came late and nothing shows whether it ran, so it does not start: %v", sidecar.EvsKeyId(self.repoId), sidecar.EvsKeyId(entry.DropId), errors.Join(unreadable, err))
				self.unproven[entry.DropId] = true
				continue
			}
		}
		kept = append(kept, entry)
	}
	if 0 < len(self.unproven) {
		self.result.Waiting, self.result.Next = DropWaitUnproven, self.job.clock.Now().Add(self.job.settings.HorizonRetryInterval)
	}
	return kept, nil
}

// The listing's reasons for the late entries past their not_before_ms, read as the job's start reads them: UNPROVEN
// where nothing shows whether the drop ran. One that did run is left out, as its entry leaves at the job's next run.
func (self *DropTable) explainLate(ctx context.Context, repoId sidecar.Id, state *DropTableState, now time.Time, reply *protocol.EvsDropsReply) {
	lateIds := map[sidecar.Id]bool{}
	for _, entry := range state.Drops {
		if entry.late(self.settings) && !now.Before(time.UnixMilli(entry.NotBeforeMs)) {
			lateIds[entry.DropId] = true
		}
	}
	if len(lateIds) == 0 {
		return
	}
	dropIds := []sidecar.Id{}
	for dropId := range lateIds {
		dropIds = append(dropIds, dropId)
	}
	covered, err := self.covered(ctx, repoId, dropIds)
	drops := reply.GetDrops()[:0:0]
	for _, status := range reply.GetDrops() {
		dropId := sidecar.Id(status.GetDropId())
		if covered[dropId] {
			continue
		}
		if err != nil && lateIds[dropId] {
			status = proto.Clone(status).(*protocol.EvsDropStatus)
			status.Reason = protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNPROVEN
		}
		drops = append(drops, status)
	}
	reply.Drops = drops
}
