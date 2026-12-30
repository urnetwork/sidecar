//go:build !ios_extension && !sidecar_http

// What a console or an app is shown of a run once the person redacts a value (DESIGN-COMPUTE §37.11, D-SCRUB-13). The
// model reads the value's marker (harness_scrub.go) and the record seals it, so without this the screens alone would
// go on showing the value, and one opened later would replay it.
//
//	shown      the person's list masks each event before the view log keeps it and before a listener gets it
//	kept       a redaction masks what the view log already keeps, in place
//	redaction  each open agent then emits HarnessEventRedaction, on which a view drops what it drew of the agent and
//	           draws it again from the oldest event kept
//
// A value that is asked about or kept shows as written, as in the person's own history. A view on another device is
// masked and redrawn by that device's own list (harness_remote_shown.go).

package sidecar

import (
	"encoding/json"
	"sync"
)

// The state a redaction event names. A format value.
const harnessRedactionRedacted = "redacted"

// The redaction event of a value the person redacted: never the value, nor how long it is.
func NewHarnessRedactionEvent() *HarnessEvent {
	return newHarnessEventOf(HarnessEventRedaction, "state", harnessRedactionRedacted)
}

// The list whose redactions the Harness's views, or whose answers its recorder, follow. Safe for concurrent use.
type harnessShownWatch struct {
	stateLock sync.Mutex
	list      *RedactionList
	stop      func()
	closed    bool
}

// Follows list by subscribe in place of the one before, which another network or an unlock can change.
func (self *harnessShownWatch) follow(list *RedactionList, subscribe func(list *RedactionList) (remove func())) {
	stop := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.list == list {
			return nil
		}
		stop := self.stop
		self.list, self.stop = list, nil
		if list != nil {
			self.stop = subscribe(list)
		}
		return stop
	}()
	if stop != nil {
		stop()
	}
}

// Ends the watch with its Harness.
func (self *harnessShownWatch) close() {
	stop := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stop := self.stop
		self.list, self.stop, self.closed = nil, nil, true
		return stop
	}()
	if stop != nil {
		stop()
	}
}

// event as the person's screens may show it: event itself where the list changes nothing in it.
func (self *Harness) shownEvent(event *HarnessEvent) *HarnessEvent {
	list := self.liveCheck.activeList()
	self.shown.follow(list, func(list *RedactionList) func() { return list.onRedacted(self.redrawViews) })
	// an answer's deltas passed the list before they were emitted (harnessScrubStream)
	if list == nil || event.Type == HarnessEventMessageUpdate {
		return event
	}
	return list.shownEvent(event)
}

// Masks what the views kept, then has every open agent's views draw it again.
func (self *Harness) redrawViews() {
	if view := self.view.Load(); view != nil {
		for _, agentId := range self.stamper.agentIds() {
			// an event that read the list before the redaction is kept by now, and each later one reads the list after it
			func() {
				defer self.stamper.lockAgent(agentId)()
				view.mask(agentId, self.shownEvent)
			}()
		}
	}
	for _, agentId := range self.openAgentIds() {
		self.Emit(agentId, NewHarnessRedactionEvent())
	}
}

// The agents not yet closed.
func (self *Harness) openAgentIds() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []Id{}
	for id, agent := range self.agents {
		if !agent.isClosed() {
			ids = append(ids, id)
		}
	}
	return ids
}

// event with each value the list redacts as its marker, in every member. A member that cannot be checked is withheld.
func (self *RedactionList) shownEvent(event *HarnessEvent) *HarnessEvent {
	redacts, err := self.redactsShown()
	if err == nil && !redacts {
		return event
	}
	projection := scrubHistory{RedactionList: self}
	shown := event
	for index, member := range event.fields {
		masked, count, err := projection.projectHistoryJson(member.value)
		if err == nil && count == 0 {
			continue
		}
		if shown == event {
			copied := *event
			copied.fields = event.fields.clone()
			shown = &copied
		}
		if err != nil {
			masked = json.RawMessage("null")
		}
		shown.fields[index].value = masked
	}
	return shown
}

// Whether any value reads as its marker now.
func (self *RedactionList) redactsShown() (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, err
	}
	return self.historyRedacted, nil
}

// Masks every kept event of the agent as shown has it, also those that say what still holds. An answer's deltas go: a value can lie
// across two of them, and the answer's end holds the whole of it. Of an event that shown answers nil for, its place alone stays.
func (self *harnessViewLog) mask(agentId Id, shown func(*HarnessEvent) *HarnessEvent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		clean := func(encoded json.RawMessage) json.RawMessage {
			event := &HarnessEvent{}
			if err := json.Unmarshal(encoded, event); err != nil || event.Type == HarnessEventMessageUpdate {
				return nil
			}
			masked := shown(event)
			if masked == event {
				return encoded
			}
			if masked == nil {
				masked = &HarnessEvent{Type: event.Type, Agent: event.Agent, Seq: event.Seq, Enclave: event.Enclave}
				return harnessViewStub(masked, len(encoded))
			}
			rewritten, err := masked.Json()
			if err != nil {
				return harnessViewStub(event, len(encoded))
			}
			return rewritten
		}
		ring.journal.rewrite(clean)
		for id, standing := range ring.standing {
			if standing.json = clean(standing.json); standing.json == nil {
				delete(ring.standing, id)
			}
		}
		self.countWithLock(ring)
		self.notifyWithLock(ring)
	}
}
