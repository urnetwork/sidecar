// The times of a late ask's follow-up (GkmGroupClient.followLateAsk, DESIGN 10.6's late wraps).

package sidecar

import (
	"context"
	"time"
)

// How old a first ask grows before its follow-ups end.
func (self *GkmGroupClient) lateAskFollowAge() time.Duration {
	return max(self.settings.ResyncInterval, self.settings.LateAskInterval)
}

// One wake of a repo's late-ask follow-up: syncs the repo, which asks again, and answers when to look next, or the zero
// time once its newest generation has its key or the first ask of it is too old. The follow-up may have started for an
// earlier generation, or for the group a site loss took, whose key came or is no longer newest: where the newest was
// asked for later than that, its own next ask is waited for, since a sync before it would ask nothing and leave the
// recipient waiting almost two intervals. since is the first ask of the generation the follow-up started for.
func (self *GkmGroupClient) lateAskWake(ctx context.Context, repoId Id, since time.Time) time.Time {
	now := self.clock.Now()
	top, err := self.newestHeldGeneration(repoId)
	if err != nil || top.key != nil || top.poisoned {
		return time.Time{}
	}
	if pins, err := self.repoPins(repoId); err == nil {
		if first, next, ok := self.lateAsks.next(pins.groupId, top.generation.Rotate.GetGeneration()); ok {
			since = first
			if now.Before(next) {
				return next
			}
		}
	}
	if self.lateAskFollowAge() < now.Sub(since) {
		return time.Time{}
	}
	self.hintWork(ctx, "sync", repoId, func() { self.logFlowError("late ask", self.SyncRepo(ctx, repoId)) })
	return now.Add(self.settings.LateAskInterval)
}
