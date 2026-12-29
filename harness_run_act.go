//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"cmp"
	"slices"
)

// The agent's jobs that have not ended, the oldest first, and its messages that wait, in the order in which it is given them.
func (self *Harness) JobsAndMessages(agentId Id) (*HarnessRunWork, error) {
	agent, err := self.runActAgent(agentId)
	if err != nil {
		return nil, err
	}
	work := &HarnessRunWork{Jobs: agent.jobs.rows(), Queued: agent.queuedRows()}
	return work, nil
}

// Stops one job for the person and lets the run go on. The agent hears of it as of any other end, with who stopped it.
func (self *Harness) StopJob(agentId Id, job string) (*HarnessRunActReply, error) {
	agent, err := self.runActAgent(agentId)
	if err != nil {
		return nil, err
	}
	return agent.jobs.stopForPerson(job)
}

// Gives the person a message of theirs back that the model has not been given. The queue's lock decides between this and the turn that
// takes the queue, so a message is given back or given to the model and never both.
func (self *Harness) TakeBackMessage(agentId Id, message string) (*HarnessRunActReply, error) {
	agent, err := self.runActAgent(agentId)
	if err != nil {
		return nil, err
	}
	id, err := ParseId(message)
	if err != nil {
		return nil, ErrHarnessRunActRefused
	}
	item, known := agent.takeQueued(id)
	switch {
	case item != nil:
		agent.emitQueues()
		return &HarnessRunActReply{State: HarnessRunActReturned, Text: item.text}, nil
	case known:
		return nil, ErrHarnessRunActRefused
	}
	return &HarnessRunActReply{State: HarnessRunActTaken}, nil
}

// The agent of this Harness whose jobs and waiting messages can be acted on: another kind of harness refuses.
func (self *Harness) runActAgent(agentId Id) (*harnessAgent, error) {
	agent, ok := self.Agent(agentId)
	if !ok {
		return nil, ErrHarnessAgentUnknown
	}
	native, ok := agent.(*harnessAgent)
	if !ok {
		return nil, ErrHarnessRunActRefused
	}
	return native, nil
}

// Whether the person at this harness wrote it and it is nothing but their words. A message with images is none: a composer takes the text
// alone, so the images would be lost.
func (self *harnessQueued) isPersons() bool {
	return self.origin != nil && self.origin.Kind == HarnessOriginPerson && self.origin.guest == nil &&
		!self.wake && self.job == "" && self.step == nil && self.calendar == nil && len(self.images) == 0 &&
		// neither an answer to a question, a child's, another host's or a decided call's, nor what the agent's inbox gave
		!self.person && self.answers == nil && self.remote == nil && self.decided == nil &&
		len(self.decisions) == 0 && len(self.resultOf) == 0 && self.inbox == nil
}

// The rows of the messages that wait. A message gets its id as it is first shown.
func (self *harnessAgent) queuedRows() []*HarnessQueuedMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.queuedRowsWithLock()
}

// The messages that wait for the agent, in the order it is given them, each with an id by which it can be taken back.
func (self *harnessAgent) queuedRowsWithLock() []*HarnessQueuedMessage {
	rows := []*HarnessQueuedMessage{}
	add := func(items []*harnessQueued, how string) {
		for _, item := range items {
			if item.id == (Id{}) {
				item.id = NewId()
			}
			rows = append(rows, &HarnessQueuedMessage{Id: item.id.String(), How: how, Text: item.text, Mine: item.isPersons()})
		}
	}
	add(self.shownSteeringWithLock(), HarnessQueuedSteer)
	add(self.followUps, HarnessQueuedFollowUp)
	return rows
}

// Takes the person's message id out of its queue. known says that a message of that id waits, the person's or not.
func (self *harnessAgent) takeQueued(id Id) (taken *harnessQueued, known bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, queue := range []*[]*harnessQueued{&self.steering, &self.followUps} {
		i := slices.IndexFunc(*queue, func(item *harnessQueued) bool { return item.id == id })
		if i < 0 {
			continue
		}
		item := (*queue)[i]
		if !item.isPersons() {
			return nil, true
		}
		// a reader may still hold the queue as it was
		*queue = slices.Delete(slices.Clone(*queue), i, i+1)
		return item, true
	}
	return nil, false
}

// The agent's jobs that have not ended, the oldest first, as a person is shown them.
func (self *harnessJobs) rows() []*HarnessJobRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	jobs := []*harnessJob{}
	for _, job := range self.idJobs {
		if job.result == nil {
			jobs = append(jobs, job)
		}
	}
	slices.SortFunc(jobs, func(a, b *harnessJob) int {
		return cmp.Or(a.queuedAt.Compare(b.queuedAt), cmp.Compare(a.id, b.id))
	})
	rows := []*HarnessJobRow{}
	for _, job := range jobs {
		view, _ := job.viewWithLock()
		row := &HarnessJobRow{Job: job.id, Call: job.call.Id, Tool: job.call.Name, Status: view.Status}
		if !job.started.IsZero() {
			row.ElapsedMillis = max(job.agent.harness.clock.Now().Sub(job.started).Milliseconds(), 0)
		}
		rows = append(rows, row)
	}
	return rows
}

// See Harness.StopJob.
func (self *harnessJobs) stopForPerson(id string) (*HarnessRunActReply, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.idJobs[id]
	if job == nil {
		return nil, ErrHarnessRunActRefused
	}
	if job.result != nil {
		return &HarnessRunActReply{State: HarnessRunActEnded}, nil
	}
	if !job.stopped {
		job.stopped, job.personStopped = true, true
		job.cancel()
	}
	return &HarnessRunActReply{State: HarnessRunActStopping}, nil
}
