//go:build !ios_extension && !sidecar_http

// Keeps the local person's Work view bound to its admitted agent through close.

package sidecar

import "context"

// An admitted local Work subscription's read handle. It ends with the
// subscription's context and does not follow another instance of the agent.
type HarnessWorkObservation struct {
	ctx    context.Context
	agent  *harnessAgent
	report *harnessWorkCloseReport
}

// The immutable final report, published by the agent's existing close signal.
type harnessWorkCloseReport struct {
	// Retains the run's drain marker when its terminal projection is unavailable.
	reported bool
	event    *HarnessEvent
}

// With stateLock held, admits a final read or shares one from the same close.
func (self *harnessAgent) workCloseReportLocked() *harnessWorkCloseReport {
	if self.workCloseReport == nil && !self.closed {
		self.workCloseReport = &harnessWorkCloseReport{}
	}
	return self.workCloseReport
}

// Closes the agent already selected by the confirmed daemon call and reads
// its report after publication. Overlapping closes share the same report.
func (self *harnessAgent) closeWithWorkReport() (*HarnessWorkUpdate, bool) {
	self.stateLock.Lock()
	report := self.workCloseReportLocked()
	self.stateLock.Unlock()
	self.Close()
	if report == nil {
		return nil, false
	}
	self.waitWorkClosed()
	return report.update(), report.reported
}

// Decodes an independent copy after the close signal publishes this report.
func (self *harnessWorkCloseReport) update() *HarnessWorkUpdate {
	if self.event == nil {
		return nil
	}
	return self.event.WorkUpdate()
}

// Registers an exact local agent's Work listener before reading its initial
// snapshot. Stopping the subscription also withdraws its final read.
func (self *Harness) ObserveWork(ctx context.Context, agentId, runId Id, listener func(*HarnessEvent)) (*HarnessWorkUpdate, *HarnessWorkObservation, func(), error) {
	if ctx == nil || listener == nil {
		return nil, nil, nil, ErrHarnessSpecInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, nil, nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	agentText := agentId.String()
	agent.stateLock.Lock()
	if agent.closed {
		agent.stateLock.Unlock()
		cancel()
		return nil, nil, nil, ErrHarnessAgentUnknown
	}
	report := agent.workCloseReportLocked()
	unsubscribe := agent.Subscribe(func(event *HarnessEvent) {
		if ctx.Err() == nil && event.Type == HarnessEventWorkUpdate && event.Agent == agentText {
			if update := event.WorkUpdate(); update != nil && update.RunId == runId {
				listener(event)
			}
		}
	})
	agent.stateLock.Unlock()
	stopOnCancel := context.AfterFunc(ctx, unsubscribe)
	stop := func() {
		cancel()
		stopOnCancel()
		unsubscribe()
	}
	observation := &HarnessWorkObservation{ctx: ctx, agent: agent, report: report}

	testHookBarrier("harness.work_subscribe.registered", runId.String())
	initial, err := self.WorkState(agentId, runId)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !observation.Live() {
		err = ErrHarnessAgentUnknown
	}
	if err != nil {
		stop()
		return nil, nil, nil, err
	}
	return initial, observation, stop, nil
}

// Whether the admitted agent still accepts live Work reads.
func (self *HarnessWorkObservation) Live() bool {
	return self.ctx.Err() == nil && !self.agent.isClosed()
}

// Reads the final report after publication drains. A completed close with no
// available report returns nil, true. An explicit clear retains its revision.
func (self *HarnessWorkObservation) Final() (*HarnessWorkUpdate, bool) {
	if self.ctx.Err() != nil {
		return nil, false
	}
	agent := self.agent
	agent.stateLock.Lock()
	done := agent.closeWorkDone
	agent.stateLock.Unlock()
	select {
	case <-done:
		// The close watermark publishes the immutable event, without
		// waiting for any observer to consume its copy.
	default:
		return nil, false
	}
	update := self.report.update()
	if self.ctx.Err() != nil {
		return nil, false
	}
	return update, true
}

// Keeps the final report at close time. The internal event encoding gives
// each later reader its own values, without adding an event to any stream.
func (self *harnessAgent) captureClosedWork() {
	self.stateLock.Lock()
	report, terminal := self.workCloseReport, self.closedWorkProgress
	self.stateLock.Unlock()
	if report == nil {
		return
	}

	update := self.run.workUpdate(self.harness.clock.Now(), self.harness.workSettings())
	if update == nil {
		return
	}
	report.reported = true
	if update.Work != nil {
		if !terminal.matches(update.Work) || terminal.progress.Ended == nil {
			return
		}
		progress := terminal.progress.copy()
		update.Work.Progress = &progress
		update.ProgressRevision = terminal.publication
	}
	report.event = NewHarnessWorkUpdateEvent(update)
}
