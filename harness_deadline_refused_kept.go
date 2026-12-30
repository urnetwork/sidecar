//go:build !ios_extension && !sidecar_http

// Who knows of a refused file (§35.7): the agent whose write it was, every agent above it, whose plan may hold the step
// the file belongs to, and all of them again after the daemon restarted, each from its own run's journal: what was refused
// to the agent itself from its recorded calls, and what was refused under it from the record it keeps of that, since a
// child may be closed by then, or its refusals belong to a request before the last.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
)

// The refusals of the agents under this one. Their turns add to them while this agent's own turn reads them.
type harnessChildRefusals struct {
	// Held over a record's write, so that the last record is the last state.
	writeLock sync.Mutex

	stateLock sync.Mutex
	// By file, the agents whose write of it was refused and has not landed since.
	fileAgents map[string]map[Id]bool
	// Whether a child changed them since the last record.
	unrecorded bool
}

// Keeps agentId's refusal of file.
func (self *harnessChildRefusals) add(agentId Id, file string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fileAgents == nil {
		self.fileAgents = map[string]map[Id]bool{}
	}
	if self.fileAgents[file] == nil {
		self.fileAgents[file] = map[Id]bool{}
	}
	self.unrecorded = self.unrecorded || !self.fileAgents[file][agentId]
	self.fileAgents[file][agentId] = true
}

// Ends agentId's refusal of file, which it wrote in a workspace of its own.
func (self *harnessChildRefusals) remove(agentId Id, file string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unrecorded = self.unrecorded || self.fileAgents[file][agentId]
	delete(self.fileAgents[file], agentId)
	if len(self.fileAgents[file]) == 0 {
		delete(self.fileAgents, file)
	}
}

// Ends every refusal of file, which was written where this agent works.
func (self *harnessChildRefusals) forget(file string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unrecorded = self.unrecorded || len(self.fileAgents[file]) != 0
	delete(self.fileAgents, file)
}

// Ends all of them. A new request does, whose own entry says so on the record.
func (self *harnessChildRefusals) clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fileAgents, self.unrecorded = nil, false
}

// All of them as a record holds them, and whether the last record holds something else.
func (self *harnessChildRefusals) record() (*harnessRefusalRecord, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := self.unrecorded
	self.unrecorded = false
	record := &harnessRefusalRecord{Files: map[string][]Id{}}
	for file, agents := range self.fileAgents {
		record.Files[file] = slices.Collect(maps.Keys(agents))
	}
	return record, changed
}

// Takes the refusals up as a record holds them, in place of those before it.
func (self *harnessChildRefusals) restore(record *harnessRefusalRecord) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fileAgents, self.unrecorded = map[string]map[Id]bool{}, false
	for file, agents := range record.Files {
		self.fileAgents[file] = map[Id]bool{}
		for _, agentId := range agents {
			self.fileAgents[file][agentId] = true
		}
	}
}

// The files with a refusal that stands.
func (self *harnessChildRefusals) files() map[string]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	files := map[string]bool{}
	for file := range self.fileAgents {
		files[file] = true
	}
	return files
}

// Whether the agent above plans with this one's files. An internal attempt's are compared before any of them is used,
// and a later item's are no part of the first pass.
func (self *harnessAgent) tellsRefusals() bool {
	return self.parent != nil && (self.spec == nil || self.spec.attemptDir == "" && !self.spec.laterStep)
}

// Keeps the refusal of a write or an edit of file for this agent alone.
func (self *harnessAgent) keepRefused(file string) {
	if self.amplifier.unparsed == nil {
		self.amplifier.unparsed = map[string]bool{}
	}
	self.amplifier.unparsed[file] = true
}

// Keeps the refusal of a write or an edit of file, for this agent and those above it.
func (self *harnessAgent) noteRefused(file string) {
	self.keepRefused(file)
	for agent := self; agent.tellsRefusals(); agent = agent.parent {
		agent.parent.childRefusals.add(self.id, file)
	}
}

// Keeps which file stood there as the change of it was refused, over, empty where none did. One that this prompt wrote
// before is the step's own, whose later change was refused: it is judged as it stands.
func (self *harnessAgent) keepUntouched(file string, over string) {
	for name := range self.amplifier.files {
		if held, err := harnessWorkspacePath(name); err == nil && held == file {
			over = ""
		}
	}
	if over == "" {
		delete(self.amplifier.unparsedOver, file)
		return
	}
	if self.amplifier.unparsedOver == nil {
		self.amplifier.unparsedOver = map[string]string{}
	}
	self.amplifier.unparsedOver[file] = over
}

// Whether data, which file holds, is what stood there as this agent's change of it was refused.
func (self *harnessAgent) untouched(file string, data []byte) bool {
	over := self.amplifier.unparsedOver[file]
	return over != "" && over == harnessRefusedDigest(data)
}

// Ends this agent's refusals of a file that was written after all, and those under it, where it works.
func (self *harnessAgent) keepWritten(file string) {
	delete(self.amplifier.unparsed, file)
	delete(self.amplifier.unparsedOver, file)
	self.childRefusals.forget(file)
}

// Ends the refusals of a file that was written after all, so a command that moves it later leaves no refused file behind.
// In a workspace of its own a child wrote it for itself alone: the refusals of others stand until the file is there.
func (self *harnessAgent) noteWritten(file string) {
	self.keepWritten(file)
	for agent := self; agent.tellsRefusals(); agent = agent.parent {
		if self.workspaceRef == agent.parent.workspaceRef {
			agent.parent.childRefusals.forget(file)
		} else {
			agent.parent.childRefusals.remove(self.id, file)
		}
	}
}

// Ends all refusals with the request they came in.
func (self *harnessAgent) forgetRefusals() {
	self.amplifier.unparsed, self.amplifier.unparsedOver = nil, nil
	self.childRefusals.clear()
}

// Puts what this agent's write changed for the agents above it in the journal of each. One that does not journal costs
// them the refusal at the next restart alone.
func (self *harnessAgent) recordRefusals() {
	for agent := self; agent.tellsRefusals(); agent = agent.parent {
		if err := agent.parent.recordChildRefusals(); err != nil && !errors.Is(err, context.Canceled) {
			self.harness.log.Warningf("[harness]a child's refused file was not recorded: %v", err)
		}
	}
}

// Writes the refusals under this agent beside its run's messages, if a child changed them. An agent without a message of
// its own has no plan yet, and its first request forgets them.
func (self *harnessAgent) recordChildRefusals() error {
	refusals := &self.childRefusals
	refusals.writeLock.Lock()
	defer refusals.writeLock.Unlock()
	record, changed := refusals.record()
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	if !changed || leaf == "" {
		return nil
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessRefusalEntry, data)
	return self.appendJournalNode(self.lifeCtx, entry, nil, false, "", nil)
}

// The files that were refused to this agent or to one under it and not written since.
func (self *harnessAgent) refusedFiles() map[string]bool {
	files := self.childRefusals.files()
	maps.Copy(files, self.amplifier.unparsed)
	return files
}

// The steps called done without a file of theirs that was refused (refusedSteps), in the words that hold later work back
// by their names (§35.6), and a line for each file; none without one.
func (self *harnessAgent) refusedFailures() []string {
	ids, files := self.refusedSteps()
	if len(ids) == 0 {
		return nil
	}
	failures := []string{"finish the first pass first: " + harnessOpenSteps(ids) + " open"}
	for _, name := range files {
		failures = append(failures, name+" isn't there: its write was refused, since it doesn't parse")
	}
	return failures
}

// The files of the plan's step this agent was launched for that are refused still, as the parent's journal keeps them
// with the step's end: a run opened again reads the journal of no child that ended before.
func (self *harnessAgent) refusedMakes() []string {
	if self.place == nil {
		return nil
	}
	refused := self.refusedFiles()
	var files []string
	for _, name := range self.place.step.Makes {
		if held, err := harnessWorkspacePath(name); err == nil && refused[held] {
			files = append(files, held)
		}
	}
	return files
}

// Takes one journaled message of a reopened run: the answer of a write or an edit, or the message that ends one which
// waited for the person. calls holds the calls of the messages before it.
func (self *harnessAgent) replayRefusal(calls map[string]*HarnessPiToolCall, message *HarnessPiMessage) {
	if message == nil {
		return
	}
	for _, call := range message.ToolCalls() {
		calls[call.Id] = call
	}
	text := message.Text()
	switch message.Role() {
	case HarnessPiRoleToolResult:
		if call := calls[message.ToolCallId()]; call != nil {
			self.replayWrite(call, text, message.IsError())
		}
	case HarnessPiRoleUser:
		for _, call := range calls {
			ended, ok := strings.CutPrefix(text, harnessParkedEndText(call.Id, call.Name))
			if !ok {
				continue
			}
			for _, words := range []string{harnessParkedRefusedWords, harnessParkedFileRefusedWords, harnessParkedJudgedRefusedWords, harnessParkedDoneFailedWords} {
				if _, answer, refused := strings.Cut(ended, "): "+words); refused {
					self.replayWrite(call, answer, true)
				}
			}
			for _, words := range []string{harnessParkedRanWords, harnessParkedFileRanWords, harnessParkedJudgedRanWords} {
				if _, answer, ran := strings.Cut(ended, "): "+words); ran {
					self.replayWrite(call, answer, false)
				}
			}
		}
	}
}

// Whether a recorded answer of write or edit is that of one that landed: a line of ours that begins as those of
// harness_changed.go do, and in a record of an earlier release its own words.
func harnessSaysWritten(text string) bool {
	text, isOurs := strings.CutPrefix(text, harnessOwnLinePrefix+" ")
	return strings.HasPrefix(text, "Successfully ") || isOurs && slices.ContainsFunc([]string{"changed ", "new ", "emptied ", "wrote over ", "Nothing was changed: "}, func(start string) bool {
		return strings.HasPrefix(text, start)
	})
}

// Takes the recorded answer of a write or an edit: that it was refused, or that it landed. A gate's refusal is the
// parser's error, which starts with the file's name as no other error of these tools does. The agents above have both on
// their own records.
func (self *harnessAgent) replayWrite(call *HarnessPiToolCall, text string, isError bool) {
	name := harnessWrittenName(call)
	held, err := harnessWorkspacePath(name)
	if name == "" || err != nil {
		return
	}
	if !isError {
		// a call that waits for the person answers without an error too, and has written nothing
		if harnessSaysWritten(text) {
			self.keepWritten(held)
		}
		return
	}
	// write names the file as the workspace holds it, edit and apply_patch as the call does
	if known, _ := harnessParseFile(held, nil); known && (strings.HasPrefix(text, held+": ") || strings.HasPrefix(text, name+": ")) {
		self.keepRefused(held)
	}
}
