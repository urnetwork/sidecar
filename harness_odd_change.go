//go:build !ios_extension && !sidecar_http

// A line that hardly was meant to become what a change makes of it (DESIGN-COMPUTE §31.5; CO-278). The whole change is looked at
// before anything of it is written, and an odd one isn't made: the answer names the line, the call that does what is meant most
// likely, and the one that does it as asked. An agent reads that in the same turn; one that had written it would have to find
// out by itself, and seldom does.
//
//	same      the line becomes what the line beside it says, of which it had less than half the words. It was to go, and its
//	          neighbour stands there twice
//	another   an item of a list in a text, there since before the run, becomes one that has no word of it. A new item took the
//	          place of an old one
//	where     edit, and what a command of ur_bash saves. In an agent's ur bash at a terminal, where nothing is known of the
//	          person's words nor of the run, the second is said after the change and stops nothing. write and evs_write have the
//	          whole file in their call, and are taken as they are
//	as asked  a call that names the line in another way too: an edit whose oldText has the line beside it as well, sed's c or s
//	          with the line's number, and a script that has the line beside it, for the first both of them, one below the other.
//	          The same call once more isn't one
//	not one   a change of more than one line; for the second a line that the person's words name, one of this run, and a
//	          replacement that is made in other files too; and any change of a program that they approved

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errHarnessOddChange = errors.New("a line would become another than was meant")

// What a script's save is refused with, beside the text that says why.
const scriptOddChange = "it wasn't changed"

// How long a line, and how many of them, a call that is offered may have.
const (
	harnessOddLineCharCount = 160
	harnessOddLineCount     = 3
)

// A line that a change makes another of.
type harnessOddLine struct {
	// By its number in the file as it stands, as it is, and as it would be: more lines than one for another.
	number int
	held   string
	now    []string
	// The number of the line beside it that says the same, 0 for another.
	sameAs int
	// The next line that isn't blank, with what is between them, and whether it comes before. "" for none.
	beside       string
	between      []string
	isBesideOver bool
}

var harnessListItem = regexp.MustCompile(`^\s*(?:[-*+•]|\d+[.)])\s+\S`)

// The words and numbers of a line, in small letters.
func harnessLineWords(line string) []string {
	return strings.FieldsFunc(strings.ToLower(line), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// How many of words are in others, two endings of one being the same where isAnyEnding.
func harnessWordsShared(words []string, others []string, isAnyEnding bool) int {
	count := 0
	for _, word := range words {
		if slices.ContainsFunc(others, func(other string) bool {
			return word == other || isAnyEnding && (harnessSameStem(word, other) || 2 < len(word) && strings.TrimSuffix(word, "s") == strings.TrimSuffix(other, "s"))
		}) {
			count += 1
		}
	}
	return count
}

// The odd line of a change, nil for none.
func harnessOddLineOf(name string, before string, after string) *harnessOddLine {
	split := func(text string) []string {
		return strings.Split(strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), "\n")
	}
	held, now := split(before), split(after)
	first := 0
	for first < len(held) && first < len(now) && held[first] == now[first] {
		first += 1
	}
	last := 0
	for last < len(held)-first && last < len(now)-first && held[len(held)-1-last] == now[len(now)-1-last] {
		last += 1
	}
	if len(held)-first-last != 1 || len(now)-first-last < 1 || strings.TrimSpace(held[first]) == "" {
		return nil
	}
	odd := &harnessOddLine{number: first + 1, held: held[first], now: now[first : len(now)-last]}
	words, nowWords := harnessLineWords(odd.held), harnessLineWords(strings.Join(odd.now, "\n"))
	shared := harnessWordsShared(words, nowWords, false)
	for _, step := range []int{1, -1} {
		at := first + step
		for 0 <= at && at < len(held) && strings.TrimSpace(held[at]) == "" {
			at += step
		}
		if at < 0 || len(held) <= at {
			continue
		}
		isSame := at == first+step && len(odd.now) == 1 && strings.TrimSpace(held[at]) == strings.TrimSpace(odd.now[0]) &&
			harnessIsPhrase(held[at]) && 2*shared < len(words)
		if odd.beside == "" || isSame {
			odd.beside, odd.isBesideOver, odd.between = held[at], step < 0, held[min(at, first)+1:max(at, first)]
		}
		if isSame {
			odd.sameAs = at + 1
			return odd
		}
	}
	isText := slices.Contains([]string{"", ".md", ".markdown", ".txt", ".text", ".docx"}, strings.ToLower(path.Ext(name)))
	hasWord := func(words []string) bool {
		return slices.ContainsFunc(words, func(word string) bool { return strings.ContainsFunc(word, unicode.IsLetter) })
	}
	if !isText || odd.beside == "" || !harnessListItem.MatchString(odd.held) || !hasWord(words) || !hasWord(nowWords) || shared != 0 {
		return nil
	}
	if len(nowWords) <= len(words)+1 && harnessWordsShared(words, nowWords, true) != 0 {
		// "2 pears" and "1 pear"
		return nil
	}
	return odd
}

// Whether what the person said names the line that goes, and most of what comes in its place.
func (self *harnessOddLine) isNamed(asked string) bool {
	letters := func(words []string) []string {
		return slices.DeleteFunc(words, func(word string) bool { return !strings.ContainsFunc(word, unicode.IsLetter) })
	}
	askedWords, words := harnessLineWords(asked), harnessLineWords(self.held)
	if harnessWordsShared(words, askedWords, true) == len(words) {
		return true
	}
	words = letters(words)
	long := slices.DeleteFunc(letters(harnessLineWords(strings.Join(self.now, "\n"))), func(word string) bool { return utf8.RuneCountInString(word) < 3 })
	return harnessWordsShared(words, askedWords, true) == len(words) && len(long) <= 2*harnessWordsShared(long, askedWords, true)
}

// Whether a run may have meant what it does to a line of the file name after all.
func (self *harnessAgent) passesOddLine(name string, odd *harnessOddLine) bool {
	if self.template != nil {
		return true
	}
	if file := self.runMemory(self.run.runId).file(name); file != nil && (file.isMade || file.before == nil ||
		!slices.Contains(strings.Split(strings.ReplaceAll(*file.before, "\r\n", "\n"), "\n"), odd.held)) {
		// its own line
		return true
	}
	return odd.sameAs == 0 && odd.isNamed(self.personWords())
}

// Whether texts can stand in a call that is offered: as they are, and short.
func (self *harnessOddLine) isShown(texts ...string) bool {
	return !slices.ContainsFunc(texts, func(text string) bool {
		return HarnessSanitizeLine(text) != text || harnessOddLineCharCount < utf8.RuneCountInString(text)
	})
}

// What is wrong with the line, for a sentence that begins with the file's name. isOutside leaves out what the file says.
func (self *harnessOddLine) reason(isOutside bool, settings *HarnessNoteSettings) string {
	quote := func(line string) string {
		if isOutside {
			return ""
		}
		return ", " + strconv.Quote(harnessNoteLine(strings.TrimSpace(line), 0, settings)) + ","
	}
	if self.sameAs != 0 {
		return fmt.Sprintf("line %d%s would say the same as line %d%s which then stands there twice", self.number, quote(self.held), self.sameAs, quote(self.beside))
	}
	return fmt.Sprintf("line %d%s was there before you began, and would be lost: %s has no word of it",
		self.number, quote(self.held), strconv.Quote(harnessNoteLine(strings.TrimSpace(self.now[0]), 0, settings)))
}

// The two ways on, by how each is written.
func (self *harnessOddLine) ways(isOutside bool, likely string, asked string) string {
	first, second := "To add the new line and keep the old one", "To replace the old one all the same"
	if self.sameAs != 0 {
		first, second = fmt.Sprintf("To take line %d out", self.number), "To have the other one twice all the same"
	}
	if likely == "" || asked == "" || isOutside || !self.isShown(append([]string{self.held, self.beside}, self.now...)...) || harnessOddLineCount < len(self.now) {
		likely, asked = "begin newText with the old one", "have the line beside it in oldText and in newText too"
		if self.sameAs != 0 {
			likely, asked = "have both lines in oldText, and in newText the one that stays", "have both lines in oldText, and the other one twice in newText"
		}
		return first + ", " + likely + ". " + second + ", " + asked
	}
	return first + ": " + likely + "\n" + second + ": " + asked
}

// Why an edit isn't made, nil for one that is. before and after are the file's text, and isOutside one that others wrote.
func (self *harnessEditArgs) oddChange(agent *harnessAgent, name string, before string, after string, isOutside bool) error {
	odd := harnessOddLineOf(name, before, after)
	if odd == nil || agent == nil || agent.passesOddLine(name, odd) {
		return nil
	}
	if slices.ContainsFunc(self.Edits, func(edit *harnessEditReplacement) bool {
		return slices.Contains(strings.Split(harnessEditLineEnds(edit.OldText), "\n"), odd.beside)
	}) {
		return nil
	}
	lines := func(line []string) string {
		parts := append(append(slices.Clone(line), odd.between...), odd.beside)
		if odd.isBesideOver {
			parts = append(append([]string{odd.beside}, odd.between...), line...)
		}
		return strings.Join(parts, "\n")
	}
	call := func(oldText string, newText string) string {
		if self.patch || strings.Count(before, oldText) != 1 {
			return ""
		}
		arguments, err := harnessToolReadingJson(map[string]any{"path": self.Path, "edits": []*harnessEditReplacement{{OldText: oldText, NewText: newText}}})
		if err != nil {
			return ""
		}
		return string(arguments)
	}
	likely := call(odd.held, odd.held+"\n"+strings.Join(odd.now, "\n"))
	if odd.sameAs != 0 {
		likely = call(lines([]string{odd.held}), odd.beside)
	}
	return refusalSaying(errHarnessOddChange, "Nothing was changed in "+name+": "+odd.reason(isOutside, DefaultHarnessNoteSettings())+
		"\n"+odd.ways(isOutside, likely, call(lines([]string{odd.held}), lines(odd.now))))
}

// What an agent's script saves is looked at with.
type ScriptOddLook struct {
	// Its text, as the agent wrote it.
	Script string
	// What stands in the file of a change, false where that can't be told, and the file's whole name.
	Read func(ctx context.Context, repoId Id, change *ScriptChange) (before string, ok bool)
	Name func(ctx context.Context, repoId Id, change *ScriptChange) string
	// Whether the line may have been meant so. Nil where nothing is known of the person's words nor of the run: another line
	// is then said and not stopped.
	passes func(name string, repoId Id, change *ScriptChange, odd *harnessOddLine) bool
}

// Why a script's save isn't made, with what the agent is told of it. No refusal, and a text, for a line that the save is over
// with.
func (self *ScriptOddLook) Of(ctx context.Context, params *ScriptSaveParams) (refusal *ScriptRefusal, text string) {
	type changed struct {
		change        *ScriptChange
		before, after string
	}
	changes, notes, settings := []*changed{}, []string{}, DefaultHarnessNoteSettings()
	for _, change := range params.Changes {
		if change.Remove || change.Folder || change.BaseVersion == 0 || settings.ContentByteCount < int64(len(change.Content)) || !utf8.Valid(change.Content) {
			continue
		}
		if before, ok := self.Read(ctx, params.RepoId, change); ok && utf8.ValidString(before) {
			changes = append(changes, &changed{change: change, before: before, after: string(change.Content)})
		}
	}
	for _, one := range changes {
		name := self.Name(ctx, params.RepoId, one.change)
		odd := harnessOddLineOf(name, one.before, one.after)
		if odd == nil || self.isAsked(odd) || self.passes != nil && self.passes(name, params.RepoId, one.change, odd) {
			continue
		}
		bare := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(odd.held), "-*+•"))
		if odd.sameAs == 0 && slices.ContainsFunc(changes, func(other *changed) bool {
			return other != one && strings.Contains(other.before, bare) && !strings.Contains(other.after, bare)
		}) {
			// one name for another, wherever it stands
			continue
		}
		sed := func(command string, lines ...string) string {
			if strings.Contains(one.before, "\r") {
				return ""
			}
			script := strconv.Itoa(odd.number) + command
			if len(lines) != 0 {
				// each in one line of the command, as GNU's sed reads it
				script += `\` + strings.ReplaceAll(strings.ReplaceAll(strings.Join(lines, "\n"), `\`, `\\`), "\n", `\n`)
			}
			return "sed -i '" + strings.ReplaceAll(script, "'", `'\''`) + "' " + harnessNoteWord(HarnessSanitizeLine(name))
		}
		if self.passes == nil && odd.sameAs == 0 {
			note := fmt.Sprintf("line %d of %s, %s, was replaced by one that has no word of it", odd.number, HarnessSanitizeLine(name),
				strconv.Quote(harnessNoteLine(strings.TrimSpace(odd.held), 0, settings)))
			if back := sed("i", odd.held); back != "" && odd.isShown(odd.held) {
				note += ". If it was to stay: " + back
			}
			notes = append(notes, note)
			continue
		}
		likely := sed("a", odd.now...)
		if odd.sameAs != 0 {
			likely = sed("d")
		}
		text = HarnessSanitizeLine(name) + " wasn't changed: " + odd.reason(false, settings) + "\n" + odd.ways(false, likely, sed("c", odd.now...))
		if others := len(params.Changes) - 1; 0 < others {
			text += "\n" + harnessCounted(others, "other change was", "other changes were") + " to be saved with it, and that wasn't done either"
		}
		return &ScriptRefusal{Kind: ScriptDenied, Path: one.change.Path, Text: scriptOddChange}, text
	}
	return nil, strings.Join(notes, "\n")
}

// Whether the script names the line in another way than by its words: by its number, or with the line beside it. One that makes
// the two the same has the other one's words in any case, so there it has to have both, one below the other.
func (self *ScriptOddLook) isAsked(odd *harnessOddLine) bool {
	beside := strings.TrimSpace(odd.beside)
	if odd.sameAs != 0 {
		beside += "\n" + strings.TrimRightFunc(odd.beside, unicode.IsSpace)
	}
	// sed's number stands where a command of it begins, and not in words, as "3 cups" and "3cm"
	number := strconv.Itoa(odd.number)
	return strings.Contains(strings.ReplaceAll(self.Script, `\n`, "\n"), beside) ||
		regexp.MustCompile(`(?:^|['";{\n]|\d,)\s*`+number+`(?:c|\s*c\\|\s*s[^\w\s])|\s`+number+`(?:c\\|s[^\w\s])`).MatchString(self.Script)
}

// Why a save of an agent's script isn't made, nil for one that is.
func (self *harnessAgent) oddSave(ctx context.Context, look *harnessQuietLook, seen *harnessShellSeen, script string, params *ScriptSaveParams) *ScriptRefusal {
	if self.template != nil {
		return nil
	}
	places := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now())
	odd := &ScriptOddLook{
		Script: script,
		Name: func(_ context.Context, repoId Id, change *ScriptChange) string {
			return places.File(EvsPlace{RepoId: repoId, Path: change.Path})
		},
		Read: func(ctx context.Context, repoId Id, change *ScriptChange) (string, bool) {
			// the version that the script had, whose text the run may be shown
			if read := look.read(ctx, harnessShellPlace{repoId: repoId, path: change.Path}, 0); read != nil && read.version.Version == change.BaseVersion {
				return string(read.content), true
			}
			return "", false
		},
		passes: func(name string, repoId Id, change *ScriptChange, odd *harnessOddLine) bool {
			return seen.isOwnOrMoved(harnessShellPlace{repoId: repoId, path: change.Path}, name) || self.passesOddLine(name, odd)
		},
	}
	refusal, text := odd.Of(ctx, params)
	if refusal != nil {
		seen.noteSaid(text)
	}
	return refusal
}
