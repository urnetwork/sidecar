//go:build !ios_extension && !sidecar_http

// A change that puts the person's new value in the place of another one than theirs (DESIGN-COMPUTE §31.5; CO-278). It isn't
// made, by edit and by what a command of ur_bash saves, and the answer names what stands there:
//
//	number  the name with its number that goes is another one than the person's words have, as Pier 63 is beside Pier 6, and
//	        what comes in its place is theirs. No call that makes it all the same is offered: a model took that one
//	unit    a number alone was replaced, on the line of a name that says nothing of the unit that it has in the person's words
//	        or in what this run replaced before, and another name of the file has exactly as much in its own unit. "bars: 2"
//	        is no 2 days beside "keep_hours: 48". Both calls are offered. Where no other name has as much, the number is
//	        taken as it is: "retry_after: 5" may well be what they meant
//	not one what the person's words have as it stands, a call that names the value by its name, a line that this run wrote,
//	        and any change of a program that they approved

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errHarnessOtherValue = errors.New("another value would be changed than was meant")

// A line whose value isn't the one that the person's words have.
type harnessOtherValue struct {
	// Counted from 1.
	number int
	line   string
	// The name with its number that goes, and the one that their words have, "" for a number of another unit.
	held, asked string
	// The value that the line has and the one that it would have, how much the number was taken for, and the value beside it
	// that is as much, nil for another number.
	value, now, beside *harnessNamedValue
	amount             *harnessAmount
	// Whether the value beside it is changed as well.
	isBesideChanged bool
	// How many other lines the change has, and how many other changes were to be saved with it.
	otherCount, otherChangeCount int
}

// The value of a change that isn't the person's, nil for none. isNamed is whether the call says a value's name, and replaced
// are the texts that the run replaced before.
func harnessOtherValueOf(before string, after string, asked string, replaced []string, isNamed func(name string) bool) *harnessOtherValue {
	pairs := harnessCompare(before, after).pairs
	held, now := harnessTextLines(before), harnessTextLines(after)
	amounts := harnessAskedAmounts(asked)
	for _, text := range replaced {
		amounts = append(amounts, harnessAmountsIn(text)...)
	}
	values := []*harnessNamedValue(nil)
	for _, pair := range pairs {
		if pair.before == -1 || pair.after == -1 || len(held) <= pair.before || len(now) <= pair.after {
			continue
		}
		other := &harnessOtherValue{number: pair.before + 1, line: held[pair.before], otherCount: len(pairs) - 1}
		if other.held, other.asked = harnessOtherNumber(held[pair.before], now[pair.after], asked); other.held != "" {
			return other
		}
		if len(amounts) == 0 {
			continue
		}
		other.value, other.now = harnessNamedValueOf(held[pair.before], pair.before+1), harnessNamedValueOf(now[pair.after], pair.after+1)
		if other.value == nil || other.now == nil || other.value.name != other.now.name || other.value.value == other.now.value || isNamed(other.value.name) {
			continue
		}
		at := slices.IndexFunc(amounts, func(amount *harnessAmount) bool {
			return harnessSameNumber(amount.number, other.now.value) || harnessSameNumber(amount.number, other.value.value)
		})
		if at < 0 {
			continue
		}
		other.amount = &harnessAmount{number: other.value.value, unit: amounts[at].unit}
		if other.value.unit != nil && other.value.unit.kind == other.amount.unit.kind || harnessSaysNameOf(asked, other.value.name) {
			continue
		}
		if values == nil {
			values = harnessNamedValuesIn(before)
		}
		beside := slices.IndexFunc(values, func(value *harnessNamedValue) bool {
			return value.number != other.number && value.unit != nil && harnessSameAmount(value.value, value.unit, other.amount.number, other.amount.unit)
		})
		if 0 <= beside {
			other.beside = values[beside]
			other.isBesideChanged = slices.ContainsFunc(pairs, func(pair *harnessChangedPair) bool { return pair.before == other.beside.number-1 })
			return other
		}
	}
	return nil
}

// The name with a number that a line has and another one has something else for, and the shorter one of asked that it begins
// with: "Pier 63", "Pier 6". "" for none.
func harnessOtherNumber(line string, now string, asked string) (held string, shorter string) {
	held, by := harnessLineReplaced(line, now)
	if held == "" || by == "" || !harnessHasNumber(asked, by) || harnessHasNumber(asked, held) {
		return "", ""
	}
	for end := len(held) - 1; 0 < end && strings.ContainsRune("0123456789.,", rune(held[end])); end -= 1 {
		if shorter = held[:end]; '0' <= held[end-1] && held[end-1] <= '9' && strings.ContainsFunc(shorter, unicode.IsLetter) && shorter != by && harnessHasNumber(asked, shorter) {
			return held, shorter
		}
	}
	return "", ""
}

// What one line had where another one has something else, as whole words, a number with the word before it.
func harnessLineReplaced(line string, now string) (held string, by string) {
	start, end := harnessSameStart([]byte(line), []byte(now)), 0
	for end < len(line)-start && end < len(now)-start && line[len(line)-1-end] == now[len(now)-1-end] {
		end += 1
	}
	for 0 < start && start < len(line) && !utf8.RuneStart(line[start]) {
		start -= 1
	}
	if len(line)-end <= start || len(now)-end <= start {
		return "", ""
	}
	from, to := harnessWholeAround([]byte(line), start, len(line)-end)
	if first, _ := utf8.DecodeRuneInString(line[from:]); unicode.IsDigit(first) {
		word := strings.TrimRight(line[:from], " ")
		at := strings.LastIndexFunc(word, func(r rune) bool { return !unicode.IsLetter(r) }) + 1
		if at < len(word) && len(word) < from {
			from = at
		}
	}
	if len(now)-(len(line)-to) < from {
		return "", ""
	}
	return strings.TrimSpace(line[from:to]), strings.TrimSpace(now[from : len(now)-(len(line)-to)])
}

// Whether a person's words have one of the words of a name.
func harnessSaysNameOf(asked string, name string) bool {
	words := harnessLineWords(asked)
	return slices.ContainsFunc(harnessNameWords(name), func(word string) bool {
		return 2 < utf8.RuneCountInString(word) && harnessWordsShared([]string{word}, words, true) != 0
	})
}

// What an agent hears of it. offer writes the call that gives the value of a line another number, "" for none, and isOutside
// leaves out what the file says.
func (self *harnessOtherValue) text(name string, isOutside bool, offer func(value *harnessNamedValue, number string) string, settings *HarnessNoteSettings) string {
	quoted := func(line string) string {
		return strconv.Quote(harnessNoteLine(strings.TrimRight(strings.TrimSpace(line), ","), 0, settings))
	}
	text := "Nothing was changed in " + harnessShownName(name) + ": line " + strconv.Itoa(self.number)
	if self.beside == nil {
		if isOutside {
			return text + " has a longer number than the one in your person's words, and that is another one. Leave the line as it is" + self.others()
		}
		return text + ", " + quoted(self.line) + ", has " + quoted(self.held) + ". Your person's words have " + quoted(self.asked) + ", and that is another one. Leave the line as it is" + self.others()
	}
	if isOutside {
		return text + " has a number of something else than " + self.amount.unit.many + ". Line " + strconv.Itoa(self.beside.number) + " has as much, in " + self.beside.unit.many + self.others()
	}
	where := ""
	if self.beside.unit != self.amount.unit {
		where = ", in " + self.beside.unit.many
	}
	stands := map[bool]string{true: "stands", false: "stand"}[self.amount.number == 1]
	text += fmt.Sprintf(", %s, has the number %s and says nothing of %s. %s %s in line %d%s: %s", quoted(self.value.line), self.value.text, self.amount.unit.many,
		self.amount.text(), stands, self.beside.number, where, quoted(self.beside.line))
	text += self.others()
	if number, ok := harnessInUnit(self.amount.number, self.amount.unit, self.beside.value, self.beside.unit, self.now.value); ok && !self.isBesideChanged {
		wanted := &harnessAmount{number: self.now.value, unit: self.amount.unit}
		if call := offer(self.beside, harnessNumberText(number)); call != "" {
			text += "\nFor " + wanted.text() + " there: " + call
		}
	}
	if call := offer(self.value, self.now.text); call != "" {
		text += fmt.Sprintf("\nIf you mean line %d all the same: %s", self.number, call)
	}
	return text
}

// What else wasn't done, on the first line: the ones behind it are the ways on (harnessWayIn).
func (self *harnessOtherValue) others() string {
	text := ""
	if self.otherCount != 0 {
		text = ". " + harnessCounted(self.otherCount, "other line of it was", "other lines of it were") + " to be changed with it, and that wasn't done either: do that by itself"
	}
	if self.otherChangeCount != 0 {
		text += ". " + harnessCounted(self.otherChangeCount, "other change was", "other changes were") + " to be saved with it, and that wasn't done either"
	}
	return text
}

// The texts that the prompt replaced, for the units that they say.
func (self *harnessRunMemory) replacedTexts() []string {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	texts := []string{}
	for text := range self.replaced {
		texts = append(texts, text)
	}
	slices.Sort(texts)
	return texts
}

// The value of a change that isn't the person's, nil for none and for a change that they or the run may well have meant.
func (self *harnessAgent) otherValue(name string, before string, after string, isNamed func(name string) bool) *harnessOtherValue {
	if self == nil || self.template != nil || self.run == nil {
		return nil
	}
	memory := self.runMemory(self.run.runId)
	other := harnessOtherValueOf(before, after, self.personWords(), memory.replacedTexts(), isNamed)
	if other == nil || self.ownsLine(name, other.line) {
		return nil
	}
	return other
}

// Why an edit isn't made, nil for one that is. See oddChange.
func (self *harnessEditArgs) otherValue(agent *harnessAgent, name string, before string, after string, isOutside bool) error {
	other := agent.otherValue(name, before, after, func(name string) bool {
		return slices.ContainsFunc(self.Edits, func(edit *harnessEditReplacement) bool { return strings.Contains(edit.OldText, name) })
	})
	if other == nil {
		return nil
	}
	return refusalSaying(errHarnessOtherValue, other.text(name, isOutside, func(value *harnessNamedValue, number string) string {
		if self.patch || strings.Count(before, value.line) != 1 || strings.Count(value.line, value.text) != 1 {
			return ""
		}
		return harnessEditCall(self.Path, &harnessEditReplacement{OldText: value.line, NewText: strings.Replace(value.line, value.text, number, 1)})
	}, DefaultHarnessNoteSettings()))
}

// Why a save of an agent's script isn't made, nil for one that is.
func (self *harnessAgent) otherSave(ctx context.Context, look *harnessQuietLook, seen *harnessShellSeen, script string, params *ScriptSaveParams) *ScriptRefusal {
	places, settings := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()), DefaultHarnessNoteSettings()
	for _, change := range params.Changes {
		if change.Remove || change.Folder || change.BaseVersion == 0 || settings.ContentByteCount < int64(len(change.Content)) || !utf8.Valid(change.Content) {
			continue
		}
		place := harnessShellPlace{repoId: params.RepoId, path: change.Path}
		name := places.File(EvsPlace{RepoId: params.RepoId, Path: change.Path})
		// the version that the script had, whose text the run may be shown
		read := look.read(ctx, place, 0)
		if read == nil || read.version.Version != change.BaseVersion || !utf8.Valid(read.content) || seen.isOwnOrMoved(place, name) {
			continue
		}
		before := string(read.content)
		other := self.otherValue(name, before, string(change.Content), func(name string) bool { return strings.Contains(script, name) })
		if other == nil {
			continue
		}
		other.otherChangeCount = len(params.Changes) - 1
		text := other.text(name, false, func(value *harnessNamedValue, number string) string {
			if strings.Count(before, value.name) != 1 || !harnessIsOffered(value.name, number) {
				return ""
			}
			return "sed -i " + harnessShellQuoted("/"+harnessSedPattern(value.name)+"/s/"+harnessSedPattern(value.text)+"/"+number+"/") + " " + harnessNoteWord(name)
		}, settings)
		seen.noteSaid(text)
		return &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: scriptOddChange}
	}
	return nil
}
