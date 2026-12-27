//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What this device shows of a run on another one once its person redacts a value (DESIGN-COMPUTE §37.11, D-SCRUB-13).
// A host masks its own views by its own list (harness_shown.go) and tells no other device of it, since a redraw asks the
// list of the device that draws. Each device's list takes the decision (§37.6), so each has its own views of a host:
//
//	shown      this device's list masks each event of a host's before a view keeps it
//	kept       a redaction masks what a view keeps and no surface has read
//	redaction  each agent the view showed something of then gives HarnessEventRedaction, under the last seq it showed,
//	           on which a surface draws it again
//
// An answer's deltas pass as the host sends them, by the host's list: a part of a value is no match. The message that
// ends them is masked.

package sidecar

import (
	"encoding/json"
	"maps"
	"slices"
)

// The list this device's views of other hosts are masked by, nil for none, with a redaction of it redrawing them.
func (self *HarnessRemoteControl) shownList() *RedactionList {
	if self.redactions == nil {
		return nil
	}
	list := self.redactions()
	self.shown.follow(list, func(list *RedactionList) func() { return list.onRedacted(self.redrawViews) })
	return list
}

// Masks what every view keeps, then has each agent it showed drawn again.
func (self *HarnessRemoteControl) redrawViews() {
	views := func() []*harnessRemoteControlView {
		self.lock.Lock()
		defer self.lock.Unlock()
		return slices.Collect(maps.Values(self.views))
	}()
	list := self.shownList()
	for _, view := range views {
		view.redraw(list)
	}
}

// event as list has it shown.
func harnessRemoteShown(list *RedactionList, event *HarnessEvent) *HarnessEvent {
	if list == nil || event.Type == HarnessEventMessageUpdate {
		return event
	}
	return list.shownEvent(event)
}

// See HarnessRemoteControl.redrawViews. No event is kept between the two, so none kept as it was written follows.
func (self *harnessRemoteControlView) redraw(list *RedactionList) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.overflow {
		return
	}
	kept := self.events
	self.events, self.byteCount = nil, 0
	for _, data := range kept {
		event := &HarnessEvent{}
		if json.Unmarshal(data, event) != nil {
			self.overflowWithLock()
			return
		}
		if !self.keepWithLock(harnessRemoteShown(list, event)) {
			return
		}
	}
	for _, agent := range slices.Sorted(maps.Keys(self.agentSeqs)) {
		event := NewHarnessRedactionEvent()
		event.Agent, event.Seq, event.Enclave = agent, self.agentSeqs[agent], self.name
		if !self.keepWithLock(event) {
			return
		}
	}
}

// Keeps event for the surface to read, false where it ends the view.
func (self *harnessRemoteControlView) keepWithLock(event *HarnessEvent) bool {
	settings := self.control.settings
	data, err := event.Json()
	if err != nil || len(data) > settings.DaemonViewReplyByteCount || len(self.events) >= 2*settings.DaemonViewEventCount ||
		self.byteCount+int64(len(data)) > 2*settings.DaemonViewEventByteCount || len(self.questions) > settings.DaemonViewEventCount {
		self.overflowWithLock()
		return false
	}
	self.events = append(self.events, data)
	self.byteCount += int64(len(data))
	if self.agentSeqs == nil {
		self.agentSeqs = map[string]uint64{}
	}
	self.agentSeqs[event.Agent] = event.Seq
	return true
}

// Ends the view's useful lifetime rather than hide a gap.
func (self *harnessRemoteControlView) overflowWithLock() {
	self.overflow = true
	self.events, self.dialogs, self.answeredDialogs, self.questions = nil, nil, nil, nil
}
