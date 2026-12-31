//go:build !ios_extension && !sidecar_http

// What a run's own calls left open, for the one look at its record before it ends (harness_run_end.go; DESIGN-COMPUTE
// §36.10).
//
//	failed     a change of a file of the network that its tool refused, that a command of a script couldn't make, or that
//	           fitted nothing in it: kept by the file, the last of each. Closed by a change of that same file since, in the
//	           network, in its working copy or in a clone of its repository; for a file that was to move or go, by its being
//	           gone from there; for one that was to be made, by its being there. A person's no is no such one
//	standing   what a call left in the files that it changed, looked up as they are now
//	flaws      what the answers said of a file that the prompt wrote and what is still so: a row of names among a table's
//	           values, a line of a list that is now there twice (flawsLeft)
//	order      what was surely done by accident, since that is worse than nothing done; then what is to be done; then a sed
//	           that fitted nothing, which is told only where the file has something near to it, or where the prompt changed
//	           nothing at all. One whose text it took out of another file at the same time left nothing open
//	call       each piece of work has the call that does it, where there is one: which way a file is to be changed is seldom
//	           known, and a call that is offered may be run twice (harness_offered_call.go)
//	weighed    what the person may have meant just so, apart from the work and with no call: a longer number or word that a
//	           replacement went into, half of a part that came back, a line that is there twice, a replaced text that stands
//	           where nothing shows that they meant that place too, and a search in vain that left places out. Their own words
//	           decide, which the model reads and a program doesn't. Where those words name the place that was changed or
//	           searched, the others aren't told
//	waits      a repository that their words want and that isn't there is no work that failed but one that waits for them: one
//	           line with all that is to go into it (harness_repository_waits.go)
//	said       in words of the Harness's own, by turns, plain names, lines and versions. A line of a file stands in one only
//	           where nothing from outside went into that file, and a word that was searched for never, since it is said
//	           outside the marks of what a stranger wrote
//
// It is kept for the prompt at hand and is in no record.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// How a change that wasn't made is known to be made after all.
type harnessOpenUntil int

const (
	harnessOpenUntilChanged harnessOpenUntil = iota
	harnessOpenUntilGone
	harnessOpenUntilThere
)

type harnessOpenChange struct {
	// The whole name of the file, "" for one that has none here.
	file string
	turn int
	// "edit", "mv", and why in the tool's words, "" for a reason that isn't said again.
	how, why string
	until    harnessOpenUntil
	// Nothing in the file is near to what sed looked for.
	isFar bool
	// It was the person's no, a rule's or a right's that is missing, and no other way leads there.
	isRefused bool
}

// Something that a call left in the files. now is what stands so still, nil for nothing.
type harnessOpenStanding struct {
	key string
	now func(ctx context.Context, look *harnessOpenLook) *harnessEndFact
}

// One thing that an end tells.
type harnessEndFact struct {
	text string
	// The call that does it, which the text leads to, "" where none can be given.
	call string
	// The person may have meant it as it is. Else it is work that is still to be done.
	isWeighed bool
	// See harnessOpenChange.
	isRefused bool
	// Only the person can do it, and whether the last message says so by now.
	isWaiting, isSaid bool
}

func (self *harnessEndFact) said() string {
	if self.call == "" {
		return self.text
	}
	return self.text + ": " + self.call
}

func harnessFactsSaid(facts []*harnessEndFact) []string {
	said := []string{}
	for _, fact := range facts {
		said = append(said, fact.said())
	}
	return said
}

// What an end looks things up with.
type harnessOpenLook struct {
	look   *harnessQuietLook
	places *EvsPlaces
	// The person's words that the run answers, whole, "" for a run that another agent began.
	asked string
	// The last message so far.
	answer string
}

// What is open, in the order in which it is told.
type harnessOpenFacts struct {
	// Done, not meant, and still so, or left where the same change was to be made.
	wrong []*harnessEndFact
	// Not done.
	failed []*harnessEndFact
	// A sed that fitted nothing in a file.
	missed []*harnessEndFact
	// What may have been meant as it is.
	weighed []*harnessEndFact
	// What only the person can do.
	waits []*harnessEndFact
	// The lines that the prompt changed.
	changed []string
}

// How many of each are kept.
const harnessOpenCount = 100

// Keeps a change that wasn't made, in place of an earlier one of the same file.
func (self *harnessRunMemory) failed(change *harnessOpenChange) {
	if self == nil {
		return
	}
	if change.turn == 0 && self.turn != nil {
		change.turn = self.turn()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isTried = true
	self.open = slices.DeleteFunc(self.open, func(held *harnessOpenChange) bool { return held.file == change.file && held.file != "" })
	if len(self.open) < harnessOpenCount {
		self.open = append(self.open, change)
	}
}

// Keeps what a call left in the files, in place of what had the same key.
func (self *harnessRunMemory) stands(key string, now func(ctx context.Context, look *harnessOpenLook) *harnessEndFact) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.standing = slices.DeleteFunc(self.standing, func(held *harnessOpenStanding) bool { return held.key == key })
	if len(self.standing) < harnessOpenCount {
		self.standing = append(self.standing, &harnessOpenStanding{key: key, now: now})
	}
}

// The changes in a folder that weren't made, oldest first.
func (self *harnessRunMemory) openIn(folder string) []*harnessOpenChange {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.open), func(change *harnessOpenChange) bool { return !harnessIsWithin(change.file, folder) })
}

// The turn at which the next call of the run is made, as its status line numbers it.
func (self *harnessRunMemory) atTurn() int {
	if self == nil || self.turn == nil {
		return 0
	}
	return self.turn()
}

// Begins a prompt's own record: what was open under the one before is no part of its end.
func (self *harnessRunMemory) startPrompt() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open, self.standing, self.isTried, self.isPlaceChanged, self.looked, self.written = nil, nil, false, false, nil, nil
	self.replaced, self.vainPlaces = nil, nil
}

// Closes what was open of a file that is another one now.
func (self *harnessRunMemory) closeWithLock(change *harnessChange) {
	if change.before != nil && change.after != nil && *change.before == *change.after {
		return
	}
	self.isPlaceChanged = self.isPlaceChanged || isEvsPlaceText(change.path) || isEvsPlaceText(change.movedTo)
	self.open = slices.DeleteFunc(self.open, func(held *harnessOpenChange) bool {
		return held.file == "" || held.file == change.path && (held.until == harnessOpenUntilChanged || change.removed)
	})
}

// Closes what was open of a file of the workspace that write or edit wrote.
func (self *harnessRunMemory) wroteHeld(name string, workspace *harnessWorkspace) {
	if self == nil {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closeWithLock(&harnessChange{path: name})
	}()
	if held, err := harnessWorkspacePath(name); err == nil {
		self.closeCloned(harnessPathInClone(workspace, held))
	}
}

// Whether the prompt tried to change something and changed no file of the network.
func (self *harnessRunMemory) isInVain() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isTried && !self.isPlaceChanged
}

// Closes what was open of a file of a repository that a clone of it holds changed, inRepo being its path there.
func (self *harnessRunMemory) closeCloned(inRepo string) {
	if self == nil || inRepo == "" {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open = slices.DeleteFunc(self.open, func(held *harnessOpenChange) bool {
		_, rest, ok := strings.Cut(strings.TrimPrefix(held.file, evsPlaceRoot+"/"), "/")
		return ok && rest == inRepo && held.until == harnessOpenUntilChanged
	})
}

// The path that a file of the workspace has in the clone that it is in, "" for one that is in none.
func harnessPathInClone(workspace *harnessWorkspace, held string) string {
	if workspace == nil {
		return ""
	}
	for folder := path.Dir(held); ; folder = path.Dir(folder) {
		if _, _, err := workspace.Stat(path.Join(folder, ".git")); err == nil {
			if folder == "." {
				return held
			}
			return strings.TrimPrefix(held, folder+"/")
		}
		if folder == "." || folder == "/" {
			return ""
		}
	}
}

// Whether a pattern that fitted nothing in one file took its text out of another in the same script: then the first had
// nothing of it.
func (self *harnessShellNoter) hitElsewhere(patterns []string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		return slices.ContainsFunc(self.seen.replaced, func(replaced *harnessShellReplaced) bool {
			if replaced.text == pattern {
				return true
			}
			expression, err := regexp.Compile("^(?:" + pattern + ")$")
			return err == nil && expression.MatchString(replaced.text)
		})
	})
}

// What a script's commands couldn't do to files of the network, and what sed fitted nowhere in.
func (self *harnessShellNoter) failed(ctx context.Context) {
	for _, one := range self.seen.failed {
		name := one.names[0]
		until := harnessOpenUntilChanged
		switch one.command {
		case "mv":
			if until = harnessOpenUntilGone; len(one.names) == 1 {
				until = harnessOpenUntilThere
			}
		case "rm", "rmdir":
			until = harnessOpenUntilGone
		case "cp", "ln", "install", "mkdir", "touch":
			until = harnessOpenUntilThere
		}
		if !isEvsPlaceText(name) && len(one.names) == 2 {
			// a file of the run's own that didn't get to its person
			name, until = one.names[1], harnessOpenUntilThere
		}
		if !isEvsPlaceText(name) || one.reason == "File exists" || until == harnessOpenUntilGone && self.memory.isHeldDeletion(name) {
			continue
		}
		how := one.command
		if how == "" {
			how = "the script's >"
		}
		self.memory.failed(&harnessOpenChange{file: name, how: how, why: one.reason, until: until, isRefused: harnessRefusedPattern().MatchString(one.reason)})
	}
	for _, one := range self.seen.unchanged {
		if isEvsPlaceText(one.name) && !self.hitElsewhere(one.patterns) {
			self.memory.failed(&harnessOpenChange{file: one.name, how: harnessOpenSed, isFar: self.missedIn(ctx, one) == ""})
		}
	}
}

const harnessOpenSed = "sed"

// The reasons of a command that are no slip of the agent's.
var harnessRefusedPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:permission denied|not permitted|not allowed|read-only|refused|locked)\b`)
})

// The words between quotation marks in a reason.
var harnessQuotedPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`"([^"]*)"|'([^']*)'`) })

// Why a change failed, as it may stand among the Harness's own words: "" where a name in it isn't plain.
func (self *harnessAgent) openReason(why string) string {
	why = HarnessSanitizeLine(why)
	if harnessOpenReasonLength < utf8.RuneCountInString(why) || self.run.checkedText(why) != why {
		return ""
	}
	for _, quoted := range harnessQuotedPattern().FindAllStringSubmatch(why, -1) {
		if name := quoted[1] + quoted[2]; name != "" && !harnessPlainName(name) {
			return ""
		}
	}
	return why
}

const harnessOpenReasonLength = 200

// What the calls of the prompt left open by the files as they are now: what they did that nobody meant, the changes that
// weren't made, those of one kind and one turn together, what the person may have meant as it is, and what waits for them.
// answer is the last message so far.
func (self *harnessAgent) openFacts(ctx context.Context, answer string) *harnessOpenFacts {
	facts, memory := &harnessOpenFacts{}, self.runMemory(self.run.runId)
	memory.stateLock.Lock()
	changes, standing, written := slices.Clone(memory.open), slices.Clone(memory.standing), len(memory.written)
	memory.stateLock.Unlock()
	if len(changes) == 0 && len(standing) == 0 && written == 0 {
		facts.waits = self.repositoriesUnsaidFacts(answer)
		return facts
	}
	isInVain := memory.isInVain()
	ctx, cancel := context.WithTimeout(ctx, DefaultHarnessShellNoteSettings().Time)
	defer cancel()
	look := &harnessOpenLook{asked: self.askedWhole(), answer: answer}
	if network := self.harness.network; network != nil {
		call := self.newLoopCall(self.run, &HarnessPiToolCall{Name: "read"})
		ctx = harnessCallContext(ctx, call)
		look.look = newHarnessQuietLook(network, self.harness.clock, &harnessShellGuard{network: network, call: call})
		look.places = harnessPlacesOf(ctx, network, self.harness.clock.Now())
	}
	type group struct {
		*harnessOpenChange
		names []string
	}
	groups, absent := []*group{}, []*harnessOpenChange{}
	for _, change := range changes {
		if harnessNoRepositoryOf(change.why) != "" {
			if isThere, isKnown := look.isThere(ctx, change.file); !isKnown || !isThere || change.until == harnessOpenUntilGone {
				absent = append(absent, change)
			}
			continue
		}
		if change.isFar && !isInVain {
			// it had nothing of what was looked for, and others were changed
			continue
		}
		// a file that a change in it was meant for and that isn't there was a wrong name
		if wants := change.until == harnessOpenUntilThere; change.how != "write" && change.how != HarnessToolEvsWrite {
			if isThere, isKnown := look.isThere(ctx, change.file); isKnown && isThere == wants {
				continue
			}
		}
		name := "a file"
		if self.run.plainName(change.file) {
			name = change.file
		}
		at := slices.IndexFunc(groups, func(one *group) bool {
			return one.turn == change.turn && one.how == change.how && one.why == change.why && one.until == change.until
		})
		if at < 0 {
			at, groups = len(groups), append(groups, &group{harnessOpenChange: change})
		}
		if !slices.Contains(groups[at].names, name) {
			groups[at].names = append(groups[at].names, name)
		}
	}
	for _, one := range groups {
		names := harnessNoteNames(one.names, DefaultHarnessNoteSettings())
		if one.how == harnessOpenSed {
			facts.missed = append(facts.missed, &harnessEndFact{text: fmt.Sprintf("%s %s: your sed at turn %d fitted none of %s lines", names,
				map[bool]string{true: "is as it was", false: "are as they were"}[len(one.names) == 1], one.turn, map[bool]string{true: "its", false: "their"}[len(one.names) == 1])})
			continue
		}
		fact := fmt.Sprintf("turn %d: %s of %s failed", one.turn, one.how, names)
		if why := self.openReason(one.why); why != "" {
			fact += ": " + strings.TrimSuffix(why, ".")
		}
		if one.until == harnessOpenUntilGone {
			fact += map[bool]string{true: ". The file is where it was", false: ". The files are where they were"}[len(one.names) == 1]
		}
		facts.failed = append(facts.failed, &harnessEndFact{text: fact, isRefused: one.isRefused})
	}
	still := []*harnessEndFact{}
	for _, one := range standing {
		switch fact := one.now(ctx, look); {
		case fact == nil:
		case fact.isWaiting:
			facts.waits = append(facts.waits, fact)
		case fact.isWeighed:
			facts.weighed = append(facts.weighed, fact)
		case strings.HasPrefix(one.key, harnessStillKey):
			still = append(still, fact)
		default:
			facts.wrong = append(facts.wrong, fact)
		}
	}
	for _, fact := range memory.flawsLeft(ctx, look, self.run.plainName) {
		if fact.isWeighed {
			facts.weighed = append(facts.weighed, fact)
		} else {
			facts.wrong = append(facts.wrong, fact)
		}
	}
	facts.wrong = append(facts.wrong, still...)
	for _, fact := range self.absentRepositoryFacts(ctx, look, absent, answer) {
		switch {
		case fact.isWaiting:
			facts.waits = append(facts.waits, fact)
		case fact.isWeighed:
			facts.weighed = append(facts.weighed, fact)
		default:
			facts.failed = append(facts.failed, fact)
		}
	}
	facts.waits = append(facts.waits, self.repositoriesUnsaidFacts(answer)...)
	facts.changed = memory.changedLines(ctx, look, self.run)
	return facts
}

// How many of the lines that the prompt changed an end shows.
const harnessEndChangedCount = 6

// The lines of the person's files that the prompt changed, as they were and as they are now. Of a file that anything from
// outside went into there is none.
func (self *harnessRunMemory) changedLines(ctx context.Context, look *harnessOpenLook, run *HarnessRun) []string {
	files, lines, more := []*harnessRemembered{}, []string{}, 0
	self.stateLock.Lock()
	for _, file := range self.files {
		if self.written[file.name] && !file.isGone && !file.isMade && file.version != 0 && len(files) < harnessFlawFileCount {
			held := *file
			files = append(files, &held)
		}
	}
	self.stateLock.Unlock()
	slices.SortFunc(files, func(a *harnessRemembered, b *harnessRemembered) int { return strings.Compare(a.name, b.name) })
	settings := DefaultHarnessNoteSettings()
	for _, file := range files {
		before, after := look.clean(ctx, cmp.Or(file.origin, file.name), file.version), look.clean(ctx, file.name, 0)
		if before == nil || after == nil || !run.plainName(file.name) || run.checkedText(*before) != *before || run.checkedText(*after) != *after {
			continue
		}
		compared := harnessCompare(*before, *after)
		quoted := func(line []byte) string {
			return strconv.Quote(harnessNoteLine(strings.TrimSpace(string(line)), 0, settings))
		}
		for _, pair := range compared.pairs {
			if len(lines) == harnessEndChangedCount {
				more += 1
				continue
			}
			switch {
			case pair.after == -1:
				lines = append(lines, file.name+"  "+quoted(compared.beforeLines[pair.before])+" is gone")
			case pair.before == -1:
				lines = append(lines, fmt.Sprintf("%s:%d  %s is new", file.name, pair.after+1, quoted(compared.afterLines[pair.after])))
			default:
				lines = append(lines, fmt.Sprintf("%s:%d  %s is %s now", file.name, pair.after+1, quoted(compared.beforeLines[pair.before]), quoted(compared.afterLines[pair.after])))
			}
		}
	}
	if more != 0 {
		lines = append(lines, "and "+harnessCounted(more, "more line", "more lines"))
	}
	return lines
}

// What a file held in a version, 0 for the last, nil where that isn't known or where anything from outside went into it: a
// line of it may be shown.
func (self *harnessOpenLook) clean(ctx context.Context, name string, version uint64) *string {
	if self.look == nil {
		return nil
	}
	place, err := self.places.Place("", name)
	if err != nil || place.Path == "" || place.Ref != "" {
		return nil
	}
	read := self.look.read(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path}, version)
	if read == nil || !utf8.Valid(read.content) {
		return nil
	}
	text := string(read.content)
	return &text
}

// A file that the run changed, as it is now, nil for one that isn't there or isn't to be read here. Its text is compared and
// counted, and never quoted: after a mail was read it may hold a stranger's words.
func (self *harnessOpenLook) read(ctx context.Context, name string) *harnessShellRead {
	if self.look == nil {
		return nil
	}
	place, err := self.places.Place("", name)
	if err != nil || place.Path == "" || place.Ref != "" {
		return nil
	}
	return self.look.readOwn(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path}, 0, true)
}

// Whether something stands at a whole name now, and whether that is known.
func (self *harnessOpenLook) isThere(ctx context.Context, name string) (isThere bool, isKnown bool) {
	if self.look == nil {
		return false, false
	}
	place, err := self.places.Place("", name)
	if err != nil || place.Path == "" {
		return false, false
	}
	names := self.look.names(ctx, harnessShellPlace{repoId: place.RepoId, ref: place.Ref, path: path.Dir(place.Path)})
	if names == nil {
		return false, false
	}
	base := path.Base(place.Path)
	return slices.Contains(names, base) || slices.Contains(names, base+"/"), true
}

// What a call that a tool refused was to change, "" for none that has a name.
func harnessRefusedFile(result *harnessCallResult, places *EvsPlaces) string {
	args := struct {
		Path string `json:"path"`
		Repo string `json:"repo"`
	}{}
	if json.Unmarshal(result.toolCall.Arguments, &args) != nil || args.Path == "" {
		return ""
	}
	if places == nil || args.Repo == "" && !isEvsPlaceText(args.Path) {
		return args.Path
	}
	place, err := places.Place(args.Repo, args.Path)
	if err != nil || place.Path == "" {
		return args.Path
	}
	return places.Path(place.RepoId, place.Path)
}

// The files in the agent's own folder that its last message names, where nothing of its person's was changed: they get
// none of them. None where the folder is a checkout, which is where that agent's work belongs.
func (self *harnessAgent) keptToItself(answer string) []string {
	memory, workspace := self.runMemory(self.run.runId), self.workspace
	memory.stateLock.Lock()
	isPlaceChanged := memory.isPlaceChanged
	memory.stateLock.Unlock()
	if isPlaceChanged || workspace == nil || self.harness.network == nil {
		return nil
	}
	names := []string{}
	for _, name := range harnessShellNamePattern().FindAllString(answer, -1) {
		name = strings.TrimRight(name, ".,:;")
		held, ok := harnessShellPath(workspace, name)
		if !ok || slices.Contains(names, name) || !self.run.plainName(name) {
			continue
		}
		if info, _, err := workspace.Stat(held); err != nil || !info.Mode().IsRegular() || harnessPathInClone(workspace, held) != "" {
			continue
		}
		names = append(names, name)
	}
	return names
}

var harnessShellNamePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(harnessShellFolder) + "/[^\\s'\"`)\\]>*]+")
})
