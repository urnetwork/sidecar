//go:build !ios_extension && !sidecar_http

// The run's end names unfinished parallel work without copying private
// output. A job's result is journaled in the run itself before filing.

package sidecar

import "context"

// Keep an unread completion or a pushed branch the parent has yet to merge. Filed again, each meets its open thread.
func (self *harnessAgent) fileParallelThreads() {
	threads := self.harness.threads
	if threads == nil {
		return
	}
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	pending := []*Thread{}
	for _, id := range self.jobs.unanswered() {
		pending = append(pending, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatJobResult, Source: source,
			Title: "Unread job result", Why: "The run ended before it read the result.",
			Next: "Continue the run with the job result.", Where: ThreadWhere{Message: id},
			State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Found: true,
		})
	}
	self.stateLock.Lock()
	for branch, tip := range self.childTips {
		oid, err := evsGitOidDecodeHex([]byte(tip))
		if err != nil {
			continue
		}
		pending = append(pending, &Thread{
			Kind: ThreadKindWork, What: ThreadWhatChildBranch, Source: source,
			Title: "Unmerged child branch", Why: "The run ended before it merged the child's changes.",
			Next:  "Fetch the branch, merge it and check the combined changes.",
			Where: ThreadWhere{Repository: branch.remote, Branch: branch.name, Oid: &oid},
			State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Found: true,
		})
	}
	self.stateLock.Unlock()
	if len(pending) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), threads.store.Settings().EndCheckTimeout)
	defer cancel()
	for _, thread := range pending {
		filing, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
		if err != nil {
			self.harness.log.Warningf("[harness]could not file unfinished work: %v", err)
			continue
		}
		if thread.What == ThreadWhatJobResult && filing.Version.Thread.State.Counted() {
			self.jobs.keepThread(thread.Where.Message, filing.Version.Thread.Id)
		}
	}
}

// A result the run went on to read is settled, whatever message took it there. A Finish that has the run at work closes
// its own thread.
func (self *harnessAgent) closeReadJobThreads(ctx context.Context) {
	threads := self.harness.threads
	if threads == nil {
		return
	}
	ids := self.jobs.takeReadThreads()
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(threadRunContext(ctx, threads.store.Settings()), threads.store.Settings().EndCheckTimeout)
	defer cancel()
	for _, id := range ids {
		if threads.continuing(id) {
			continue
		}
		close := &ThreadClose{By: ThreadCloserEvidence, AtMillis: threads.store.Now().UnixMilli(), Evidence: ThreadEvidenceSettled, Text: "the run read the result"}
		if _, err := threads.store.Close(ctx, id, ThreadStateFinished, close, RecordSourceObserved); err != nil {
			self.harness.log.Warningf("[harness]a job result's thread did not close: %v", err)
		}
	}
}
