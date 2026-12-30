//go:build !ios_extension && !sidecar_http

// What a mechanical summary says of a run (DESIGN-COMPUTE §20.6): the files its tools wrote, the commands it ran and
// the person's last request, from what the Harness saw complete and never from the model's words.
package sidecar

import (
	"crypto/rand"
	"encoding/json"
	"slices"
)

// The run's work as its results came, touched only on the run's goroutine once the agent is open.
type harnessSummaryFacts struct {
	// the most of each kept, SkillSettings.SummaryFactCount
	count int
	// newest last, each once
	files    []string
	commands []string
}

// values with value as its newest, once, and no more than count of them.
func harnessNewestOnce(values []string, value string, count int) []string {
	if value == "" {
		return values
	}
	kept := append(slices.DeleteFunc(slices.Clone(values), func(held string) bool { return held == value }), value)
	return kept[max(0, len(kept)-count):]
}

// Counts one completed call: the path it wrote, "" for none, and its command where it was a shell's.
func (self *harnessSummaryFacts) completed(writtenPath string, call *HarnessPiToolCall) {
	self.files = harnessNewestOnce(self.files, writtenPath, self.count)
	if call == nil || call.Name != harnessToolBash {
		return
	}
	var in harnessBashArgs
	if json.Unmarshal(call.recordedArguments(), &in) == nil && in.Command != nil {
		self.commands = harnessNewestOnce(self.commands, *in.Command, self.count)
	}
}

// Takes a reopened run's work back from its record: every write and command that has its result. What `ur` ran for the
// model is recorded by its command line, which names no path here.
func (self *harnessSummaryFacts) restore(nodes []*HarnessJournalNode, runId Id) {
	calls := map[string]*HarnessPiToolCall{}
	for _, node := range nodes {
		if node == nil || node.RunId != runId {
			continue
		}
		message := node.Entry.Message()
		if message == nil {
			continue
		}
		for _, call := range message.ToolCalls() {
			calls[call.Id] = call
		}
		call := calls[message.ToolCallId()]
		if message.Role() != HarnessPiRoleToolResult || message.IsError() || call == nil {
			continue
		}
		self.completed(harnessWrittenName(call), call)
	}
}

// The file a recorded call of a file tool writes, as the call names it, "" for any other call.
func harnessWrittenName(call *HarnessPiToolCall) string {
	written := struct {
		Path string `json:"path"`
	}{}
	switch call.Name {
	case "write", "edit":
		json.Unmarshal(call.recordedArguments(), &written)
	case "apply_patch":
		if patch, err := harnessParsePatch(call.readArguments()); err == nil {
			written.Path = patch.Path
		}
	}
	return written.Path
}

// The run's facts for a summary, which every agent of the member reads: a secret in a command or a request is covered
// as the record covers it. Nil where the redactor can't be read, so nothing goes out uncovered.
func (self *harnessAgent) SummaryFacts() *AgentSummaryFactSet {
	redactor, err := self.summaryRedactor()
	if err != nil {
		self.harness.log.Warningf("[harness]a summary went out without its facts: %v", err)
		return nil
	}
	covered := func(text string) string {
		clean, _ := redactor.RedactShared([]byte(text))
		return string(clean)
	}
	facts := &AgentSummaryFactSet{}
	for _, file := range self.summaryFacts.files {
		facts.FilesTouched = append(facts.FilesTouched, covered(file))
	}
	for _, command := range self.summaryFacts.commands {
		facts.CommandsRun = append(facts.CommandsRun, covered(command))
	}
	facts.LastUserRequest = covered(func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.personMessages) == 0 {
			return ""
		}
		return self.personMessages[len(self.personMessages)-1].text
	}())
	return facts
}

// The network's capture redactor, or one with the rules alone for a Harness without a Sidecar.
func (self *harnessAgent) summaryRedactor() (*Redactor, error) {
	owner, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok {
		return NewRedactor(rand.Reader)
	}
	spool, err := owner.sidecar.Spool()
	if err != nil {
		return nil, err
	}
	return spool.Redactor(), nil
}
