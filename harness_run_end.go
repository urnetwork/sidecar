//go:build !ios_extension && !sidecar_http

// What the Harness itself has to say at a run's end, to the model and to the person (DESIGN-COMPUTE §36.10).
//
//	facts     once a prompt, before a run ends by itself: the person's words again, and what is open by the record of its
//	          calls and by the files as they are now, never a guess at what the person wanted. A last message with no word
//	          in it; a repository that waits for the person's yes and that the last message says nothing of
//	          (harness_repository_waits.go); a change that was refused, that failed or that fitted nothing, with that
//	          file as it was (harness_open_facts.go); work that isn't pushed; and a file for the person that stands in the
//	          agent's own folder alone. A change that the person was asked about is no such fact: their no stands. A run
//	          with nothing open pays nothing. One that was told in the middle of its work, since its message had no word in
//	          it, is told once more at its end, of what is new since
//	weighed   behind them, and in words of its own, what may be as the person meant it: that is to be held against their
//	          words, and none of it is an order
//	guard     a run that a guard ends, its turn cap, a loop or turns that brought nothing, gets one more message to say where
//	          it stands. None of the calls in it runs. A template's program reports by itself and gets none
//	person    agent_end names the files that the prompt changed, so its person sees them whatever the model says, and says
//	          that nothing was changed where a change was tried and none stands

package sidecar

import (
	"cmp"
	"context"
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
	// Nothing was changed, and a change was tried.
	None bool `json:"none,omitempty"`
	// The person's files that it moved, each as "a to b", and those that it deleted. None of them is among the others. Kept
	// is whether each that was deleted has a version that can be read again.
	Moved       []string `json:"moved,omitempty"`
	MovedMore   int      `json:"movedMore,omitempty"`
	Deleted     []string `json:"deleted,omitempty"`
	DeletedMore int      `json:"deletedMore,omitempty"`
	Kept        bool     `json:"kept,omitempty"`
}

// The files in one line, "" for none.
func (self *HarnessChangedFiles) Text() string {
	if self == nil {
		return ""
	}
	list := func(names []string, more int) string {
		if len(names) == 0 {
			return harnessCounted(more, "file", "files")
		}
		files := []string{}
		for _, name := range names {
			files = append(files, HarnessSanitizeLine(name))
		}
		if more != 0 {
			files = append(files, fmt.Sprintf("%d more", more))
		}
		return strings.Join(files, ", ")
	}
	said := []string{}
	for _, one := range []struct {
		how   string
		names []string
		more  int
	}{{"Changed in this run", self.Names, self.More}, {"Moved", self.Moved, self.MovedMore}, {"Deleted", self.Deleted, self.DeletedMore}} {
		if count := len(one.names) + one.more; count != 0 {
			if len(said) == 0 && one.how != "Changed in this run" {
				one.how += " in this run"
			}
			said = append(said, one.how+": "+list(one.names, one.more))
		}
	}
	switch {
	case len(said) == 0 && self.None:
		return "Nothing was changed in this run."
	case len(said) == 0:
		return ""
	}
	if count := len(self.Deleted) + self.DeletedMore; self.Kept && count == 1 {
		said = append(said, "Its last version is kept")
	} else if self.Kept && count != 0 {
		said = append(said, "Their last versions are kept")
	}
	if self.Unnamed {
		said = append(said, "A command may have changed others")
	}
	return strings.Join(said, ". ") + "."
}

// Notes a change that its tool refused, with no word of the person's in it.
func (self *harnessAgent) noteRefusedChange(result *harnessCallResult) {
	how, until := result.toolCall.Name, harnessOpenUntilChanged
	switch how {
	case "write", "edit", HarnessToolEvsWrite:
	case HarnessToolEvsDelete:
		until = harnessOpenUntilGone
	default:
		return
	}
	if result.isReceipt || result.refused == "" && !result.isUnplaced && result.authority != harnessContextEditOrdinary {
		return
	}
	var places *EvsPlaces
	if network := self.harness.network; network != nil {
		places = harnessPlacesOf(context.Background(), network, self.harness.clock.Now())
	}
	self.runMemory(self.run.runId).failed(&harnessOpenChange{file: harnessRefusedFile(result, places), how: how, until: until})
}

// Starts a prompt's own record: what was changed under the one before is no part of its end.
func (self *harnessWritten) startPrompt() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.prompt, self.isPrompt, self.promptChangeCount = nil, nil, self.changeCount
}

// What an end tells: what is certain, and what the person may have meant as it is.
type harnessEndFacts struct {
	certain, weighed []string
}

func (self *harnessEndFacts) all() []string {
	if self == nil {
		return nil
	}
	return slices.Concat(self.certain, self.weighed)
}

// Tells the agent once what is open before its run ends, false where nothing is or where it was told.
func (self *harnessAgent) tellRunEnd(ctx context.Context, facts *harnessEndFacts, named []string, messages *[]*HarnessPiMessage) bool {
	text := harnessRunEndText(self.askedNow(), facts, named)
	if text == "" || !self.deliverThreadsFollowUp(ctx, text, messages) {
		return false
	}
	self.threadCheck.factsCount += 1
	if self.threadCheck.told == nil {
		self.threadCheck.told = map[string]bool{}
	}
	for _, fact := range facts.all() {
		self.threadCheck.told[harnessTurnless(fact)] = true
		self.threadCheck.isEmptyTold = self.threadCheck.isEmptyTold || strings.HasPrefix(fact, harnessEmptyFact)
	}
	return true
}

const harnessEmptyFact = "your last message is empty, and it is all that "

// A fact without the turn that it is of.
func harnessTurnless(fact string) string {
	if turn, rest, ok := strings.Cut(fact, ": "); ok && strings.HasPrefix(turn, "turn ") {
		return rest
	}
	return fact
}

// What is open now by the record of the prompt's calls and by the files as they are, the nearest to what was asked first. nil
// for nothing.
func (self *harnessAgent) endFacts(ctx context.Context, messages []*HarnessPiMessage) *harnessEndFacts {
	count := self.harness.settings.EndFactsCount
	if count != 0 && self.threadCheck.isEmptyTold {
		// a run that was told so in the middle of its work has its end before it
		count += 1
	}
	if count <= self.threadCheck.factsCount || self.template.isMeasured() || self.stoppedAtDeadline() {
		return nil
	}
	if turnCap := self.turnCap(); 0 < turnCap && turnCap <= self.lastTurn {
		// no turn is left to answer in, and a run that ended by itself would read as one that its cap ended
		return nil
	}
	facts, answer := []string{}, ""
	at := harnessLastIndex(messages, func(message *HarnessPiMessage) bool { return message.Role() == HarnessPiRoleAssistant })
	if 0 <= at {
		answer = messages[at].Text()
	}
	if 0 <= at && strings.TrimSpace(answer) == "" && len(messages[at].ToolCalls()) == 0 {
		reader := "your person gets"
		if self.parent != nil {
			reader = "the agent that asked you gets"
		}
		facts = append(facts, harnessEmptyFact+reader)
	}
	open := self.openFacts(ctx)
	facts = append(facts, open.wrong...)
	facts = append(facts, self.repositoriesUnsaidFacts(answer)...)
	facts = append(facts, open.failed...)
	if unpushed := self.unpushed(ctx); len(unpushed) != 0 {
		facts = append(facts, unpushed...)
		self.run.copiesTold.told()
	}
	if names := self.keptToItself(answer); len(names) != 0 {
		facts = append(facts, "your last message names "+harnessNoteNames(names, DefaultHarnessNoteSettings())+", which stands in your own folder. Your person never sees that one, and nothing of theirs was changed")
	}
	told := &harnessEndFacts{}
	// at the most so many are left to tell
	room := harnessEndFactCount
	for _, one := range []struct {
		from []string
		to   *[]string
	}{{append(facts, open.missed...), &told.certain}, {open.weighed, &told.weighed}} {
		held := slices.DeleteFunc(one.from, func(fact string) bool { return self.threadCheck.told[harnessTurnless(fact)] })
		if count := min(len(held), room); count < len(held) && 0 < count {
			held = append(held[:count:count], fmt.Sprintf("and %d more", len(held)-count))
		} else {
			held = held[:count]
		}
		*one.to, room = held, room-min(len(held), room)
	}
	if len(told.all()) == 0 {
		return nil
	}
	return told
}

// How many facts a run's end tells, what is certain before the rest.
const harnessEndFactCount = 5

// The person's own words that the run answers now, cut in the middle where they are many. "" for a run that another agent
// began.
func (self *harnessAgent) askedNow() string {
	words := []rune(self.askedWhole())
	if most := self.harness.settings.EndAskedCharCount; most < len(words) {
		words = slices.Concat(words[:most*2/3], []rune(" … "), words[len(words)-most/3:])
	}
	return string(words)
}

// The person's own words that the run answers now, in one line, "" for a run that another agent began.
func (self *harnessAgent) askedWhole() string {
	if self.parent != nil {
		return ""
	}
	self.stateLock.Lock()
	text := ""
	if count := len(self.personMessages); count != 0 {
		text = self.personMessages[count-1].text
	}
	self.stateLock.Unlock()
	return strings.TrimSpace(HarnessSanitizeLine(self.run.checkedText(text)))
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

// The note before a run's end, "" where nothing is open. asked are the person's words, and named the threads that the agent
// files itself (§36.10).
func harnessRunEndText(asked string, facts *harnessEndFacts, named []string) string {
	threads := ""
	if len(named) != 0 {
		threads = harnessThreadsFollowUpText(named)
	}
	if len(facts.all()) == 0 {
		return threads
	}
	text, words := "[sidecar] Before you end:", "what you were asked"
	if asked != "" {
		text, words = "[sidecar] Before you end. Your person asked: \""+asked+"\"", "your person's words"
	}
	if len(facts.certain) != 0 {
		text += "\n- " + strings.Join(facts.certain, "\n- ") +
			"\nDo now what is still to be done of it, and put right what went wrong. Don't work round a refusal. What can't be done goes in your last message, with the reason."
	}
	if len(facts.weighed) != 0 {
		text += "\nThis may be just as it was meant. Hold it against " + words + ":\n- " + strings.Join(facts.weighed, "\n- ") +
			"\nLeave what fits them as it is, and see to what doesn't. Then give your whole answer, since only your last message is read."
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
	changed, isUnnamed, isUnchanged := func() ([]harnessWrittenChange, bool, bool) {
		self.written.stateLock.Lock()
		defer self.written.stateLock.Unlock()
		return slices.Clone(self.written.prompt), self.written.unnamed, self.written.changeCount == self.written.promptChangeCount
	}()
	count := self.harness.settings.EndChangedCount
	if isUnchanged && !isUnnamed && 0 < count && self.runMemory(self.run.runId).isInVain() {
		return &HarnessChangedFiles{Names: []string{}, None: true}
	}
	if len(changed) == 0 || count <= 0 {
		return nil
	}
	files, memory := &HarnessChangedFiles{Unnamed: isUnnamed, Kept: true}, self.runMemory(self.run.runId)
	names, moved, deleted := []string{}, []string{}, []string{}
	for _, name := range self.changeNames(ctx, changed) {
		file := memory.file(name)
		if file == nil || !file.isGone && (file.origin == "" || file.isEdited) {
			names = append(names, name)
		}
		switch {
		case file == nil || !file.isGone && file.origin == "":
		case file.isGone && file.isMade:
			// it made it and took it away
		case file.isGone && file.movedTo == "":
			deleted, files.Kept = append(deleted, cmp.Or(file.origin, name)), files.Kept && file.version != 0
		case !file.isGone && !slices.ContainsFunc(moved, func(held string) bool { return strings.HasSuffix(held, " to "+name) }):
			moved = append(moved, file.origin+" to "+name)
		case file.isGone && memory.file(file.movedTo) == nil:
			moved = append(moved, name+" to "+file.movedTo)
		}
	}
	shown := func(names []string) ([]string, int) {
		held := []string{}
		for _, name := range names[max(0, len(names)-count):] {
			// the person's own files, so any name of one line stands
			if name = self.run.checkedText(HarnessSanitizeLine(name)); name != "" {
				held = append(held, name)
			}
		}
		return held, len(names) - len(held)
	}
	files.Names, files.More = shown(names)
	files.Moved, files.MovedMore = shown(moved)
	files.Deleted, files.DeletedMore = shown(deleted)
	files.Kept = files.Kept && len(deleted) != 0
	if len(names)+len(moved)+len(deleted) == 0 && !isUnnamed {
		return nil
	}
	return files
}
