//go:build !ios_extension && !sidecar_http

// What the Harness itself has to say at a run's end, to the model and to the person (DESIGN-COMPUTE §36.10).
//
//	facts     once a prompt, before a run ends by itself: what is open by the record of its calls, and never a guess at what
//	          the person wanted. A last message with no word in it, and a change of a file that was refused last, with
//	          nothing changed since. A change that the person was asked about is no such fact: their no stands
//	guard     a run that a guard ends, its turn cap, a loop or turns that brought nothing, gets one more message to say where
//	          it stands. None of the calls in it runs. A template's program reports by itself and gets none
//	person    agent_end names the files that the prompt changed, so its person sees them whatever the model says

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// The member of agent_end that holds the files the prompt changed.
const harnessChangedFilesMember = "changed"

// The files that a prompt changed, as its end names them to the person.
type HarnessChangedFiles struct {
	Names []string `json:"names"`
	// How many others there are.
	More int `json:"more,omitempty"`
	// A command ran that may have changed files without saying which.
	Unnamed bool `json:"unnamed,omitempty"`
}

// The files in one line, "" for none.
func (self *HarnessChangedFiles) Text() string {
	if self == nil || len(self.Names) == 0 && self.More == 0 {
		return ""
	}
	files := []string{}
	for _, name := range self.Names {
		files = append(files, HarnessSanitizeLine(name))
	}
	if self.More == 1 {
		files = append(files, "1 more")
	} else if self.More != 0 {
		files = append(files, fmt.Sprintf("%d more", self.More))
	}
	text := "Changed in this run: " + strings.Join(files, ", ")
	if len(self.Names) == 0 {
		text = strings.TrimSuffix(text, " more")
		if self.More == 1 {
			text += " file"
		} else {
			text += " files"
		}
	}
	if self.Unnamed {
		text += ". A command may have changed others"
	}
	return text + "."
}

// The last change of a file that a tool refused.
type harnessRefusedChange struct {
	name string
	turn int
	// The changes that the session had made by then.
	changeCount uint64
}

// Notes a change that its tool refused, with no word of the person's in it.
func (self *harnessAgent) noteRefusedChange(result *harnessCallResult) {
	switch result.toolCall.Name {
	case "write", "edit", HarnessToolEvsWrite:
	default:
		return
	}
	if result.refused == "" && result.authority != harnessContextEditOrdinary || result.isReceipt {
		return
	}
	args := struct {
		Path string `json:"path"`
		Repo string `json:"repo"`
	}{}
	if json.Unmarshal(result.toolCall.Arguments, &args) != nil || args.Repo != "" || !self.run.plainName(args.Path) {
		args.Path = ""
	}
	self.written.stateLock.Lock()
	defer self.written.stateLock.Unlock()
	self.written.refused = &harnessRefusedChange{name: args.Path, turn: self.lastTurn, changeCount: self.written.changeCount}
}

// Starts a prompt's own record: what was changed and refused under the one before is no part of its end.
func (self *harnessWritten) startPrompt() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused, self.prompt, self.isPrompt = nil, nil, nil
}

// Tells the agent once what is open before its run ends, false where nothing is or where it was told.
func (self *harnessAgent) tellRunEnd(ctx context.Context, facts []string, isEmpty bool, named []string, messages *[]*HarnessPiMessage) bool {
	text := harnessRunEndText(facts, isEmpty, named)
	if text == "" || !self.deliverThreadsFollowUp(ctx, text, messages) {
		return false
	}
	self.threadCheck.factsCount += 1
	return true
}

// What is open now by the record, each fact in words that follow "Before you end:".
func (self *harnessAgent) endFacts(messages []*HarnessPiMessage) (facts []string, isEmpty bool) {
	if self.harness.settings.EndFactsCount <= self.threadCheck.factsCount || self.template.isMeasured() || self.stoppedAtDeadline() {
		return nil, false
	}
	if turnCap := self.turnCap(); 0 < turnCap && turnCap <= self.lastTurn {
		// no turn is left to answer in, and a run that ended by itself would read as one that its cap ended
		return nil, false
	}
	at := harnessLastIndex(messages, func(message *HarnessPiMessage) bool { return message.Role() == HarnessPiRoleAssistant })
	if 0 <= at && strings.TrimSpace(messages[at].Text()) == "" && len(messages[at].ToolCalls()) == 0 {
		reader := "your person gets"
		if self.parent != nil {
			reader = "the agent that asked you gets"
		}
		facts, isEmpty = append(facts, "your last message is empty, and it is all that "+reader), true
	}
	written := &self.written
	written.stateLock.Lock()
	defer written.stateLock.Unlock()
	if refused := written.refused; refused != nil && refused.changeCount == written.changeCount && 0 < refused.turn {
		name := refused.name
		if name == "" {
			name = "a file"
		}
		facts = append(facts, fmt.Sprintf("your change of %s at turn %d was refused, and nothing was changed since", name, refused.turn))
	}
	return facts, isEmpty
}

// Where the last of items that is one is, -1 for none.
func harnessLastIndex[T any](items []T, is func(T) bool) int {
	for i := len(items) - 1; 0 <= i; i -= 1 {
		if is(items[i]) {
			return i
		}
	}
	return -1
}

// The note before a run's end, "" where nothing is open. named are the threads that the agent files itself (§36.10).
func harnessRunEndText(facts []string, isEmpty bool, named []string) string {
	threads := ""
	if len(named) != 0 {
		threads = harnessThreadsFollowUpText(named)
	}
	if len(facts) == 0 {
		return threads
	}
	now := "Go on, or say so in your last message."
	if isEmpty {
		now = "Say what you did and what is open."
	}
	text := "[sidecar] Before you end: " + facts[0] + ". " + now
	if len(facts) != 1 {
		text = "[sidecar] Before you end:\n- " + strings.Join(facts, "\n- ") + "\nGo on, or say what you did and what is open."
	}
	if threads != "" {
		text += "\n" + threads
	}
	return text
}

// The one more message of a run that a guard ended, since its person would otherwise get no word of what was done. It is
// asked for once and not again, and end stands whatever it says.
func (self *harnessAgent) lastWords(ctx context.Context, end *harnessRunEnd, messages *[]*HarnessPiMessage) {
	why := ""
	switch end.stopReason {
	case HarnessStopMaxTurns:
		why = fmt.Sprintf("it has had its %d turns", self.turnCap())
	case HarnessStopLoop:
		why = "it made the same calls again and again"
	case HarnessStopNoProgress:
		why = "its last turns changed nothing and showed nothing new"
	}
	if why == "" || self.harness.settings.GuardAnswerCount <= 0 || self.template != nil || ctx.Err() != nil || !self.lease.open() ||
		!self.foreground() || self.stoppedAtDeadline() {
		return
	}
	reader := "your person"
	if self.parent != nil {
		reader = "the agent that asked you"
	}
	text := fmt.Sprintf("[sidecar] This run ends here: %s. No call runs any more. Tell %s now what is done, what isn't, and what is open.", why, reader)
	if err := self.steerAmplifier(ctx, nil, text, messages); err != nil {
		self.harness.log.Warningf("[harness]a guard's end was not journaled: %v", err)
		return
	}
	self.emit(NewHarnessTurnStartEvent())
	message, failure, err := self.call(ctx, false)
	if failure != nil {
		err = failure
	}
	if err != nil || message == nil {
		self.harness.log.Infof("[harness]a run that a guard ended has no last message: %v", err)
		return
	}
	self.dropEarlyReads(ctx, message.earlyReads)
	*messages = append(*messages, message)
	self.emit(NewHarnessTurnEndEvent(message, nil))
}

// The files that the prompt changed, for its person: the last of them by name. nil for none.
func (self *harnessAgent) changedInPrompt(ctx context.Context) *HarnessChangedFiles {
	changed, isUnnamed := func() ([]harnessWrittenChange, bool) {
		self.written.stateLock.Lock()
		defer self.written.stateLock.Unlock()
		return slices.Clone(self.written.prompt), self.written.unnamed
	}()
	count := self.harness.settings.EndChangedCount
	if len(changed) == 0 || count <= 0 {
		return nil
	}
	files := &HarnessChangedFiles{Names: []string{}, Unnamed: isUnnamed}
	for _, name := range self.changeNames(ctx, changed[max(0, len(changed)-count):]) {
		// the person's own files, so any name of one line stands
		if name = self.run.checkedText(HarnessSanitizeLine(name)); name != "" {
			files.Names = append(files.Names, name)
		}
	}
	files.More = len(changed) - len(files.Names)
	return files
}
