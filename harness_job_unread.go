//go:build !ios_extension && !sidecar_http

// A completion can arrive after the last delivered message. Preserve the
// same bounded notice for Finish, with privacy and trust exactly as live.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// A live read of partial output never acknowledges the eventual result.
// A completed invocation is immutable once the job publishes it.
func (self *harnessJobs) consume(id string) *harnessCallResult {
	if id == "" {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if job := self.idJobs[id]; job != nil && job.result != nil {
		job.consumed = true
		return job.result
	}
	return nil
}

// A completed job's own notice, private until journaled for this run.
type harnessUnreadJob struct {
	id        string
	call      string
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
		view.Result = harnessJobExcerpt(view.Result, limit)
		view.SoFar = harnessJobExcerpt(view.SoFar, limit)
		data, err := json.Marshal(view)
		if err == nil {
			notices = append(notices, harnessUnreadJob{id: id, call: view.Call, text: "Job result\n" + string(data), untrusted: untrusted})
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
		harnessStampResultOf(message, []string{notice.call})
		if _, err := self.journalMessage(ctx, message, notice.untrusted, "job "+notice.id); err != nil {
			self.harness.log.Warningf("[harness]job notice could not be journaled: %v", err)
		}
	}
	if err := self.harness.journal.TurnEnd(ctx, self.run.Id()); err != nil {
		self.harness.log.Warningf("[harness]job entries could not be flushed: %v", err)
	}
}
