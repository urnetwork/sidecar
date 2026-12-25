//go:build !ios_extension && !sidecar_http

// A completion can arrive after the last delivered message. Preserve the
// same bounded notice for Finish, with privacy and trust exactly as live.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// Marks the job's result as in the conversation, for the run to record what it did: nil where the run has already.
// A live read of partial output never acknowledges the eventual result.
// A completed invocation is immutable once the job publishes it.
func (self *harnessJobs) consume(id string) *harnessCallResult {
	if id == "" {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.idJobs[id]
	if job == nil || job.result == nil {
		return nil
	}
	job.consumed = true
	if job.recorded {
		return nil
	}
	job.recorded = true
	return job.result
}

// job_read or job_wait answered with the ended job, so its notice has nothing left to tell. The run records what the job
// did at its next boundary (takeHanded), since the tool may run beside others.
func (self *harnessJobs) handOver(id string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if job := self.idJobs[id]; job != nil && job.result != nil {
		job.consumed = true
	}
}

// Whether the job's result is in the conversation already. False for no job.
func (self *harnessJobs) handed(id string) bool {
	if id == "" {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.idJobs[id]
	return job != nil && job.consumed
}

// Whether the model has answered since the job's result came into the conversation. False for no job.
func (self *harnessJobs) readByModel(id string) bool {
	if id == "" {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.idJobs[id]
	return job != nil && job.read
}

// The results a tool handed over whose doings the run has not recorded, in the order of their ids. Each is taken once.
func (self *harnessJobs) takeHanded() []*harnessCallResult {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []string{}
	for id, job := range self.idJobs {
		if job.consumed && !job.recorded && job.result != nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	results := make([]*harnessCallResult, 0, len(ids))
	for _, id := range ids {
		self.idJobs[id].recorded = true
		results = append(results, self.idJobs[id].result)
	}
	return results
}

// The model has answered, so it read every result handed over before that.
func (self *harnessJobs) answered() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, job := range self.idJobs {
		if job.consumed && job.result != nil {
			job.read = true
		}
	}
}

// The ids of the results no model has read, in order: one that never reached the conversation, and one whose turn ended
// before the model was asked, as a turn after the deadline's stop does.
func (self *harnessJobs) unanswered() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []string{}
	for id, job := range self.idJobs {
		if job.result != nil && !job.read {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// Names the open thread that keeps one job's result.
func (self *harnessJobs) keepThread(id string, threadId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if job := self.idJobs[id]; job != nil {
		job.threadId = threadId
	}
}

// Takes the threads of the results the model has read since they were filed.
func (self *harnessJobs) takeReadThreads() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []Id{}
	for _, job := range self.idJobs {
		if job.read && job.threadId != (Id{}) {
			ids = append(ids, job.threadId)
			job.threadId = Id{}
		}
	}
	return ids
}

// A completed job's own notice, private until journaled for this run.
type harnessUnreadJob struct {
	id        string
	text      string
	untrusted bool
}

// Snapshot in id order to keep recovery deterministic after cancellation.
func (self *harnessJobs) unread(limit int) []harnessUnreadJob {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := make([]string, 0, len(self.idJobs))
	for id, job := range self.idJobs {
		if !job.consumed && job.result != nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	notices := make([]harnessUnreadJob, 0, len(ids))
	for _, id := range ids {
		view, untrusted := self.idJobs[id].viewWithLock()
		view.Result = self.idJobs[id].excerpt(view.Result, limit)
		view.SoFar = self.idJobs[id].excerpt(view.SoFar, limit)
		data, err := json.Marshal(view)
		if err == nil {
			notices = append(notices, harnessUnreadJob{id: id, text: "Job result\n" + string(data), untrusted: untrusted})
		}
	}
	return notices
}

// The prompt has stopped and every worker has joined. Preserve notices
// without starting an inference or copying the output to a thread title.
func (self *harnessAgent) retainUnreadJobs() {
	notices := self.jobs.unread(self.harness.settings.JobExcerptByteCount)
	if len(notices) == 0 {
		return
	}
	ctx := context.Background()
	for _, notice := range notices {
		if notice.untrusted {
			if err := self.run.Taint(ctx, RunTaintUntrustedData); err != nil {
				self.harness.log.Warningf("[harness]job notice withheld after marking failed: %v", err)
				continue
			}
		}
		message := NewHarnessPiUserMessage(notice.text, nil, self.harness.clock.Now().UnixMilli())
		if _, err := self.journalMessage(ctx, message, notice.untrusted, "job "+notice.id); err != nil {
			self.harness.log.Warningf("[harness]job notice could not be journaled: %v", err)
		}
	}
	if err := self.harness.journal.TurnEnd(ctx, self.run.Id()); err != nil {
		self.harness.log.Warningf("[harness]job entries could not be flushed: %v", err)
	}
}
