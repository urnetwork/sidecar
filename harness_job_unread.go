//go:build !ios_extension && !sidecar_http

// A completion can arrive after the last delivered message. Preserve the
// same bounded notice for Finish, with privacy and trust exactly as live.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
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

// The notice of a completed job whose whole result one of messages, the run's so far, already gave as job_wait or
// job_read answers it: the job, its call, how it ended and the tool that gave its result, and not the result again
// (§34.6). "" for a job whose notice is the first to give all of it.
func (self *harnessJobs) givenNotice(id string, messages []*HarnessPiMessage) string {
	if id == "" {
		return ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.idJobs[id]
	if job == nil || job.result == nil || !job.consumed {
		return ""
	}
	view, _ := job.viewWithLock()
	whole, err := json.Marshal(view)
	if err != nil || view.Result == "" && view.SoFar == "" {
		return ""
	}
	// the very bytes, so an answer of some of its lines, or one cut on its way to the model, is not all of it
	at := slices.IndexFunc(messages, func(message *HarnessPiMessage) bool {
		return message.Role() == HarnessPiRoleToolResult && !message.IsError() && strings.Contains(message.Text(), string(whole))
	})
	if at < 0 {
		return ""
	}
	view.Result, view.SoFar, view.GivenBy = "", "", messages[at].ToolName()
	data, err := json.Marshal(view)
	if err != nil {
		return ""
	}
	return harnessJobNoticePrefix + string(data)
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
		view.Result = self.idJobs[id].excerpt(view.Result, limit)
		view.SoFar = self.idJobs[id].excerpt(view.SoFar, limit)
		data, err := json.Marshal(view)
		if err == nil {
			notices = append(notices, harnessUnreadJob{id: id, call: view.Call, text: harnessJobNoticePrefix + string(data), untrusted: untrusted})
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
