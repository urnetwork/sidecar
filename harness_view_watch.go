//go:build !ios_extension && !sidecar_http

// One agent's live view for a screen in this process (DESIGN-COMPUTE §7.6, §7.10): what harness.events answers a view over
// the daemon's socket, by the same cursor over the same log, so a thread follows a run the same way in both.
//
// The view asks for what follows the seq it holds. While it is away, or its screen is slow, nothing queues for it: the
// log joins the text it has not read and keeps it within its bounds (harness_view_log.go), and past them the read says gap,
// upon which the view opens again and reads the run's record (session_page.go) up to there.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// What one read of an agent's live view answers.
type HarnessViewEvents struct {
	// §7.6's events past the seq asked, oldest first, each its JSON. Text a view had not read is joined, in one event of
	// its last delta's seq.
	Events []json.RawMessage
	// The seq to ask from next.
	Next uint64
	// The log no longer holds some event past the seq asked: the run's record has what they said.
	Gap bool
	// The agent closed and nothing follows Next.
	Closed bool
	// The dialogs and questions waiting on the agent's run now, for a view that missed the event that raised one.
	Pending   []*HarnessUiRequest
	Questions []*HarnessQuestionRequest
}

// Where a thread of an agent starts: the run's record holds what is up to LeafNodeId, and the events after After tell the
// rest, so the two never say one thing twice.
type HarnessViewStart struct {
	AgentId Id `json:"agent"`
	RunId   Id `json:"run"`
	// The seq to ask ViewEvents from.
	After uint64 `json:"after"`
	// The last node of the run's session before After, by its entry's id (SessionPageArgs.FromItemId), empty for a run that
	// has none.
	LeafNodeId string `json:"leaf,omitempty"`
	Running    bool   `json:"running,omitempty"`
	// What events up to After said that still holds, in the order they said it: approvals and dialogs that wait, jobs at
	// work, the queue, the run's cost and plan, its models' labels. Each an event's JSON.
	Standing []json.RawMessage `json:"standing"`
}

// Opens a thread of agentId and keeps the agent's events for it until close, which may be called again.
// ErrHarnessAgentUnknown where the agent is not open.
func (self *Harness) OpenThread(agentId Id) (start *HarnessViewStart, close func(), err error) {
	agent, ok := self.openAgent(agentId)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrHarnessAgentUnknown, agentId)
	}
	view := self.threadLog()
	opened := view.openThread(agentId, self.stamper.seqOf(agentId))
	return harnessViewStartOf(agent, opened), sync.OnceFunc(func() { view.closeThread(agentId) }), nil
}

// The open agent that is at the run runId, whose thread is live. False where none here is: the run is its record.
func (self *Harness) AgentOfRun(runId Id) (agentId Id, ok bool) {
	for _, agent := range self.Agents() {
		if agent.Run().Id() == runId {
			return agent.Id(), true
		}
	}
	return Id{}, false
}

// The agent of this Harness with id.
func (self *Harness) openAgent(agentId Id) (*harnessAgent, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	agent, ok := self.agents[agentId]
	return agent, ok
}

// What a watch of agent begins from: the place opened gives, with the agent's state now where its view has not started.
func harnessViewStartOf(agent *harnessAgent, opened *harnessViewStart) *HarnessViewStart {
	// The agent says that it settled a moment before it is idle. A thread that starts between the two has that event behind
	// it and is told nothing more, so what the events say counts, and the agent only where they say nothing.
	running := opened.running
	if !opened.started {
		running = agent.Running()
	}
	start := &HarnessViewStart{AgentId: agent.id, RunId: agent.run.Id(), After: opened.after, LeafNodeId: opened.leafId,
		Running: running, Standing: opened.standing}
	if !opened.started {
		// no turn yet: a new agent, or one opened again from its record
		start.LeafNodeId = func() string {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			return agent.leafNodeId
		}()
	}
	if work := harnessViewWorkOf(agent, opened); work != nil {
		start.Standing = append(start.Standing, work)
	}
	return start
}

// The agent's plan now, as an event, where the log does not have it: a plan that changes with nothing watching makes no
// event (harnessAgent.workObserved), and the next change could not be told from the plan before it. Nil where the log has it.
func harnessViewWorkOf(agent *harnessAgent, opened *harnessViewStart) json.RawMessage {
	update, err := agent.harness.WorkState(agent.id, agent.run.Id())
	if err != nil || update == nil || update.Revision == 0 {
		return nil
	}
	told := &HarnessEvent{}
	if opened.work != nil && json.Unmarshal(opened.work, told) == nil {
		if held := told.WorkUpdate(); held != nil && held.RunId == update.RunId && update.Revision <= held.Revision {
			return nil
		}
	}
	event := NewHarnessWorkUpdateEvent(update)
	event.Agent, event.Seq = agent.id.String(), opened.after
	encoded, err := event.Json()
	if err != nil {
		return nil
	}
	return encoded
}

// The agent's events past after, at once where there are some, else after the first or after wait. ErrHarnessAgentUnknown
// for an agent the log does not hold.
func (self *Harness) ViewEvents(ctx context.Context, agentId Id, after uint64, wait time.Duration) (*HarnessViewEvents, error) {
	read, err := self.threadLog().await(ctx, self.clock, agentId, after, wait, nil)
	if err != nil {
		return nil, err
	}
	events := harnessViewEventsOf(read)
	if agent, ok := self.Agent(agentId); ok {
		events.Pending = self.UiBroker().Pending(agent.Run().Id())
		events.Questions = self.PendingQuestions(agentId, agent.Run().Id())
	}
	return events, nil
}

// read as a watcher gets it. After a gap with nothing kept past it, the watcher goes on from where the log does.
func harnessViewEventsOf(read *harnessViewRead) *HarnessViewEvents {
	events := &HarnessViewEvents{Events: read.events, Next: read.next, Gap: read.gap, Closed: read.closed}
	if read.gap && len(read.events) == 0 {
		events.Next, events.Closed = read.resumeAfter, read.resumeClosed
	}
	return events
}

// One reply's worth of the agent's events past after, at once where there are some, a gap, a close or isOver says so, else
// after the first or after wait. ErrHarnessAgentUnknown for an agent the log does not hold.
func (self *harnessViewLog) await(
	ctx context.Context, clock Clock, agentId Id, after uint64, wait time.Duration, isOver func() bool,
) (*harnessViewRead, error) {
	settings := self.settings
	timeout := make(chan struct{})
	if wait = min(wait, settings.DaemonViewWait); 0 < wait {
		stop := clockOrReal(clock).AfterFunc(wait, func() { close(timeout) })
		defer stop()
	} else {
		close(timeout)
	}
	for expired := false; ; {
		read := self.read(agentId, after, max(1, settings.DaemonViewReplyEventCount), settings.DaemonViewReplyByteCount)
		if !read.known {
			return nil, fmt.Errorf("%w: %s", ErrHarnessAgentUnknown, agentId)
		}
		if 0 < len(read.events) || read.gap || read.closed || expired || isOver != nil && isOver() {
			return read, nil
		}
		select {
		case <-read.changed:
		case <-timeout:
			expired = true
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
