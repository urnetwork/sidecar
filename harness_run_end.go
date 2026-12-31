//go:build !ios_extension && !sidecar_http

// What the Harness itself has to say at a run's end, to the model and to the person (DESIGN-COMPUTE §36.10).
//
//	facts     once a prompt, before a run ends by itself: the person's words again, and what is open by the record of its
//	          calls and by the files as they are now, never a guess at what the person wanted. A last message with no word
//	          in it; a change that was refused, that failed or that fitted nothing, with that file as it was, and a text
//	          that was replaced and still stands where they asked for it (harness_open_facts.go); work that isn't pushed;
//	          and a file for the person that stands in the agent's own folder alone. A change that the person was asked
//	          about is no such fact: their no stands. A run with nothing open pays nothing. One that was told in the middle
//	          of its work, since its message had no word in it, is told once more at its end, of what is new since
//	order     one, and at the end, with the calls above it. No sentence lets the work go: a model that was told that it may
//	          all be meant, and that what can't be done goes into its last message, wrote that in place of doing it
//	weighed   behind the work, what may be as the person meant it, to be held against their words. No order goes with it
//	waits     apart from the work, what only the person can do and that the last message has to say: a repository that waits
//	          for them (harness_repository_waits.go)
//	changed   the lines that the prompt changed, where the note comes for another reason anyway
//	guard     a run that a guard ends, its turn cap, a loop or turns that brought nothing, gets one more message to say where
//	          it stands. None of the calls in it runs. A template's program reports by itself and gets none
//	person    agent_end names the files that the prompt changed, so its person sees them whatever the model says, and says
//	          that nothing was changed where a change was tried and none stands

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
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
	// it may have been a rule's or a right's, which no reason here says
	self.runMemory(self.run.runId).failed(&harnessOpenChange{file: harnessRefusedFile(result, places), how: how, until: until, isRefused: true})
}

// Starts a prompt's own record: what was changed under the one before is no part of its end.
func (self *harnessWritten) startPrompt() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.prompt, self.isPrompt, self.promptChangeCount = nil, nil, self.changeCount
}

// What an end tells.
type harnessEndFacts struct {
	// Still to be done, what the person may have meant as it is, and what waits for them.
	work, weighed, waits []*harnessEndFact
	// The lines that the prompt changed.
	changed []string
	// Facts that there was no room for.
	more int
}

func (self *harnessEndFacts) all() []*harnessEndFact {
	if self == nil {
		return nil
	}
	return slices.Concat(self.work, self.weighed, self.waits)
}

// Tells the agent once what is open before its run ends, false where nothing is or where it was told.
func (self *harnessAgent) tellRunEnd(ctx context.Context, facts *harnessEndFacts, named []string, messages *[]*HarnessPiMessage) bool {
	text := harnessRunEndText(self.askedNow(), facts, named, self.answeredTo())
	if text == "" || !self.deliverThreadsFollowUp(ctx, text, messages) {
		return false
	}
	self.threadCheck.factsCount += 1
	if self.threadCheck.told == nil {
		self.threadCheck.told = map[string]bool{}
	}
	for _, fact := range facts.all() {
		self.threadCheck.told[harnessTurnless(fact.text)] = true
		self.threadCheck.isEmptyTold = self.threadCheck.isEmptyTold || strings.HasPrefix(fact.text, harnessEmptyFact)
	}
	return true
}

// Who reads the last message.
func (self *harnessAgent) answeredTo() string {
	if self.parent != nil {
		return "the agent that asked you"
	}
	return "your person"
}

const harnessEmptyFact = "your last message is empty, and it is all that "

// A fact without the turns that it is of.
func harnessTurnless(fact string) string { return harnessTurnPattern().ReplaceAllString(fact, "turn") }

var harnessTurnPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\bturn \d+`) })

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
	facts, answer := []*harnessEndFact{}, ""
	at := harnessLastIndex(messages, func(message *HarnessPiMessage) bool { return message.Role() == HarnessPiRoleAssistant })
	if 0 <= at {
		answer = messages[at].Text()
	}
	if 0 <= at && strings.TrimSpace(answer) == "" && len(messages[at].ToolCalls()) == 0 {
		facts = append(facts, &harnessEndFact{text: harnessEmptyFact + self.answeredTo() + " gets"})
	}
	facts = append(facts, harnessCountedDayFacts(answer, self.harness.timeZone().DayText(self.harness.clock.Now().UnixMilli()))...)
	open := self.openFacts(ctx, answer)
	facts = slices.Concat(facts, open.wrong, open.failed)
	if unpushed := self.unpushed(ctx); len(unpushed) != 0 {
		for _, one := range unpushed {
			facts = append(facts, &harnessEndFact{text: one})
		}
		self.run.copiesTold.told()
	}
	if names := self.keptToItself(answer); len(names) != 0 {
		facts = append(facts, &harnessEndFact{text: "your last message names " + harnessNoteNames(names, DefaultHarnessNoteSettings()) + ", which stands in your own folder. Your person never sees that one, and nothing of theirs was changed"})
	}
	told := &harnessEndFacts{changed: open.changed}
	// at the most so many are left to tell
	room := harnessEndFactCount
	for _, one := range []struct {
		from []*harnessEndFact
		to   *[]*harnessEndFact
	}{{append(facts, open.missed...), &told.work}, {open.waits, &told.waits}, {open.weighed, &told.weighed}} {
		held := slices.DeleteFunc(one.from, func(fact *harnessEndFact) bool { return self.threadCheck.told[harnessTurnless(fact.text)] })
		count := min(len(held), room)
		*one.to, room, told.more = held[:count], room-count, told.more+len(held)-count
	}
	if !slices.ContainsFunc(told.all(), func(fact *harnessEndFact) bool { return !fact.isSaid }) {
		return nil
	}
	return told
}

// How many facts a run's end tells, the work before the rest.
const harnessEndFactCount = 6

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

// The note before a run's end, "" where nothing is open. asked are the person's words, named the threads that the agent files
// itself (§36.10), and reader is who gets the last message.
func harnessRunEndText(asked string, facts *harnessEndFacts, named []string, reader string) string {
	threads := ""
	if len(named) != 0 {
		threads = harnessThreadsFollowUpText(named)
	}
	if len(facts.all()) == 0 {
		return threads
	}
	lines, words := []string{"[sidecar] Before you end."}, "what you were asked"
	if len(facts.work) != 0 {
		lines[0] = "[sidecar] Not finished yet."
	}
	if asked != "" {
		lines[0] += " Your person asked: \"" + asked + "\""
		words = "their words"
	}
	isRefused, uncalledCount := false, 0
	for _, fact := range facts.work {
		lines, isRefused = append(lines, "- "+fact.said()), isRefused || fact.isRefused
		if fact.call == "" {
			uncalledCount += 1
		}
	}
	if facts.more != 0 {
		lines = append(lines, fmt.Sprintf("- and %d more", facts.more))
	}
	if len(facts.changed) != 0 {
		lines = append(append(lines, "What this run changed:"), "  "+strings.Join(facts.changed, "\n  "))
	}
	if len(facts.weighed) != 0 {
		if len(lines) != 1 {
			lines = append(lines, "How it stands now:")
		}
		lines = append(lines, "- "+strings.Join(harnessFactsSaid(facts.weighed), "\n- "), "Change what doesn't fit "+words+".")
	}
	order, isApart := "", len(facts.weighed)+len(facts.changed) != 0
	switch {
	case len(facts.work) == 0:
	case uncalledCount == 0 && !isApart:
		order = "Run these now. "
	case uncalledCount == 0:
		order = "Run the calls above now. "
	case !isApart:
		order = "Do these now. "
	default:
		order = "Do the work above now. "
	}
	if order != "" {
		order += "Leave one out only where " + map[bool]string{true: "your person's own words do", false: "what you were asked does"}[asked != ""] + ". "
	}
	if isRefused {
		order += "Don't work round a refusal. "
	}
	write := "Write"
	if order != "" || len(facts.weighed) != 0 {
		write = "Then write"
	}
	order += write + " your whole answer to " + reader + ", who sees only that and not this note."
	if len(facts.waits) != 0 {
		order += " Say there what waits for them:\n- " + strings.Join(harnessFactsSaid(facts.waits), "\n- ")
	}
	if lines = append(lines, order); threads != "" {
		lines = append(lines, threads)
	}
	return strings.Join(lines, "\n")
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
	text := fmt.Sprintf("[sidecar] This run ends here: %s. No call runs any more. Tell %s now what is done, what isn't, and what is open.", why, self.answeredTo())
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
