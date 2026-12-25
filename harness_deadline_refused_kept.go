//go:build !ios_extension && !sidecar_http

// Who knows of a refused file (§35.7): the agent whose write it was, every agent above it, whose plan may hold the step
// the file belongs to, and all of them again after the daemon restarted, from the journals their runs have anyway.
package sidecar

import (
	"maps"
	"strings"
	"sync"
)

// The refusals of the agents under this one. Their turns add to them while this agent's own turn reads them.
type harnessChildRefusals struct {
	stateLock sync.Mutex
	// By file, the agents whose write of it was refused and has not landed since.
	fileAgents map[string]map[Id]bool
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
	self.fileAgents[file][agentId] = true
}

// Ends agentId's refusal of file, which it wrote in a workspace of its own.
func (self *harnessChildRefusals) remove(agentId Id, file string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.fileAgents[file], agentId)
	if len(self.fileAgents[file]) == 0 {
		delete(self.fileAgents, file)
	}
}

// Ends every refusal of file, which was written where this agent works.
func (self *harnessChildRefusals) forget(file string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.fileAgents, file)
}

// Ends all of them.
func (self *harnessChildRefusals) clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fileAgents = nil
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

// Keeps the refusal of a write or an edit of file, for this agent and those above it.
func (self *harnessAgent) noteRefused(file string) {
	if self.amplifier.unparsed == nil {
		self.amplifier.unparsed = map[string]bool{}
	}
	self.amplifier.unparsed[file] = true
	for agent := self; agent.tellsRefusals(); agent = agent.parent {
		agent.parent.childRefusals.add(self.id, file)
	}
}

// Ends the refusals of a file that was written after all, so a command that moves it later leaves no refused file behind.
// In a workspace of its own a child wrote it for itself alone: the refusals of others stand until the file is there.
func (self *harnessAgent) noteWritten(file string) {
	delete(self.amplifier.unparsed, file)
	self.childRefusals.forget(file)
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
	self.amplifier.unparsed = nil
	self.childRefusals.clear()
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

// Takes one journaled message of a reopened run: a write or an edit that was refused, or that landed after that. A gate's
// refusal is the parser's error, which starts with the file's name as no other error of these tools does. calls holds the
// calls of the messages before it.
func (self *harnessAgent) replayRefusal(calls map[string]*HarnessPiToolCall, message *HarnessPiMessage) {
	if message == nil {
		return
	}
	for _, call := range message.ToolCalls() {
		calls[call.Id] = call
	}
	call := calls[message.ToolCallId()]
	if message.Role() != HarnessPiRoleToolResult || call == nil {
		return
	}
	name := harnessWrittenName(call)
	held, err := harnessWorkspacePath(name)
	if name == "" || err != nil {
		return
	}
	text := message.Text()
	if !message.IsError() {
		// a call that waits for the person answers without an error too, and has written nothing
		if strings.HasPrefix(text, "Successfully ") {
			self.noteWritten(held)
		}
		return
	}
	// write names the file as the workspace holds it, edit and apply_patch as the call does
	if known, _ := harnessParseFile(held, nil); known && (strings.HasPrefix(text, held+": ") || strings.HasPrefix(text, name+": ")) {
		self.noteRefused(held)
	}
}
