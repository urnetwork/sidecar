//go:build !sidecar_http && !ios_extension

// The mail component's search index (§15.7's search index row; owner decision 169): mail that a mailbox or an inbox took
// before its index existed is in none, and search never finds it, until one full build on a device that holds the mail
// (MailIndexBuildOnce, mail_index_build.go). From then on each ingest's own push carries its messages' entries.
//
//	repos  those whose trash this device erases: the member's mailbox, and each group or admin inbox it administers
//	when   at each pass of the component, for each repo at most once an IndexLookInterval, so an index that was off and
//	       is turned on again is built too, and a build that failed or was cut off is tried again. A repo built once
//	       answers from its index's own files
//	where  ur daemon at any time; an app while its device charges on an unmetered network, as it merges
//	       (Sidecar.mayMergeIndexes), since a build reads every message. So a phone alone builds its own
//	many   the index's lock lets one device build at a time, and the others find it built at their next look
//	apart  on a goroutine of its own, joined as the generation ends, each repo one work item that ends as the app pauses
//
// Nothing logged names a message (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// Starts the generation's looks: one at once and one at each wake, which the component's passes send. stop ends and
// joins them.
func (self *MailClient) startIndexBuild(run *mailComponentRun) (stop func()) {
	ctx, cancel := context.WithCancel(run.ctx)
	run.indexWake = make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lookTimes := map[Id]time.Time{}
		mailRunPasses(ctx, self.clock, 0, run.indexWake, func() time.Duration {
			self.passIndexBuild(ctx, lookTimes)
			return 0
		})
	}()
	return func() {
		cancel()
		<-done
	}
}

// Asks for a look soon. Never blocks.
func (self *mailComponentRun) wakeIndexBuild() {
	select {
	case self.indexWake <- struct{}{}:
	default:
	}
}

// One look at each repo that is due one, building the index of those that need it. lookTimes holds each repo's last.
func (self *MailClient) passIndexBuild(ctx context.Context, lookTimes map[Id]time.Time) {
	binding, _, state, err := self.state()
	if err != nil || binding.Evs == nil || !binding.Evs.Format2Admitted() || self.mailWaits() || self.onlyWoken() ||
		(self.sidecar != nil && !self.sidecar.mayMergeIndexes()) {
		return
	}
	for _, repoId := range self.trashRepoIds(state, &MailEraseAclAuthority{Engine: binding.Engine, Clock: self.clock}) {
		now := self.clock.Now()
		if lookTime, ok := lookTimes[repoId]; ok && !now.Before(lookTime) && now.Before(lookTime.Add(self.settings.IndexLookInterval)) {
			continue
		}
		lookTimes[repoId] = now
		built, paused, err := self.buildRepoIndex(ctx, binding.Evs.Repo(repoId))
		switch {
		case ctx.Err() != nil:
			return
		case paused:
			// the app closed under it: the next pass goes on
			delete(lookTimes, repoId)
		case errors.Is(err, ErrEvsIndexLocked):
			// another device builds it
		case err != nil:
			self.log.Warningf("[mail]the search index of %s isn't built: %v", repoId, err)
		case built != nil && built.Version != 0:
			self.log.Infof("[mail]the search index of %s built from %d messages, %d left out", repoId, built.MessageCount, built.LeftOutCount)
		}
	}
}

// One repo's build where it needs one, as one work item: paused where the app's pause ended it.
func (self *MailClient) buildRepoIndex(ctx context.Context, repo *EvsRepo) (built *MailIndexBuildResult, paused bool, err error) {
	itemCtx := ctx
	if self.sidecar != nil {
		release, err := self.sidecar.awaitWorkItem(ctx)
		if err != nil {
			return nil, false, err
		}
		defer release()
		workCtx, stop := self.sidecar.untilWorkPauses(ctx)
		defer stop()
		itemCtx = workCtx
	}
	built, err = MailIndexBuildOnce(itemCtx, &MailIndexBuildArgs{Repo: repo, Log: self.log})
	return built, err != nil && itemCtx.Err() != nil, err
}
