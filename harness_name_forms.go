//go:build !ios_extension && !sidecar_http

// How the files of a folder are named that stood there before the run (DESIGN-COMPUTE §33.8). A model that was asked to name
// new files as the others are moved them under their old names, since the answer to a move spoke only of folders where two or
// more stood.
//
//	many  each of two or more names begins with a day: said of a new name that doesn't
//	one   a single file is proof enough where its name is made of its text: a day that stands there, and the words of one of
//	      its lines. The same places of the new file's text are said beside it
//	call  the move that names the new file so, where the line is a few plain words
//	end   where the person's words speak of names, it is said once more before the last message

package sidecar

import (
	"cmp"
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// How a file is named by its text.
type harnessNameForm struct {
	name string
	// The day in its text, and the line whose words follow it in the name, "" for a day alone, with its place among the lines
	// that say something.
	day, line string
	lineIndex int
	// The name's day as it is written there, what stands behind it, and between two words.
	dayPart, sign, wordSign string
	isWholeLine, isLower    bool
}

var harnessNameWish = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(?:call|calls|called|label|labels|labelled|labeled|name|names|named|naming|rename|renamed|title|titles|titled)\b`)
})

func harnessNameParts(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

func harnessSayingLines(text string) []string {
	lines := []string{}
	for _, line := range harnessTextLines(harnessEditLineEnds(text)) {
		if line = strings.TrimSpace(line); strings.ContainsFunc(line, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			lines = append(lines, line)
		}
	}
	return lines
}

// How a file's name is made of its text, nil for one that isn't, or not in a way that is known here.
func harnessNameFormOf(name string, text string) *harnessNameForm {
	begin := harnessDayPlacePatterns()["start"].FindString(name)
	if begin == "" {
		return nil
	}
	day := begin
	if last, size := utf8.DecodeLastRuneInString(begin); last < '0' || '9' < last {
		day = begin[:len(begin)-size]
	}
	form := &harnessNameForm{name: name, dayPart: day}
	days, _ := harnessWrittenDays(harnessPathInText().ReplaceAllString(text, " "))
	at := slices.IndexFunc(days, func(one harnessWrittenDay) bool { return one.digits == harnessDigitsOf(day) })
	if at < 0 {
		return nil
	}
	form.day = days[at].text
	rest := strings.TrimSuffix(name[len(day):], path.Ext(name[len(day):]))
	words := harnessNameParts(rest)
	if len(words) == 0 {
		return form
	}
	form.sign = rest[:strings.Index(rest, words[0])]
	if behind := rest[len(form.sign)+len(words[0]):]; 1 < len(words) {
		form.wordSign = behind[:strings.Index(behind, words[1])]
	} else {
		form.wordSign = form.sign
	}
	form.isLower = rest == strings.ToLower(rest)
	for i, line := range harnessSayingLines(text) {
		held := []string{}
		for _, word := range harnessNameParts(line) {
			held = append(held, harnessNearFold(word))
		}
		if !slices.ContainsFunc(words, func(word string) bool { return !slices.Contains(held, harnessNearFold(word)) }) {
			form.line, form.lineIndex, form.isWholeLine = line, i, len(held) == len(words)
			return form
		}
	}
	return nil
}

// What there is to say of a file beside one that is named by its text, and its name made the same way, "" for none. "" and ""
// where its text has no day.
func (self *harnessNameForm) saidOf(name string, text string, settings *HarnessNoteSettings) (said string, wanted string) {
	days, _ := harnessWrittenDays(harnessPathInText().ReplaceAllString(text, " "))
	if len(days) == 0 {
		return "", ""
	}
	quoted := func(line string) string { return strconv.Quote(harnessNoteLine(line, 0, settings)) }
	said = harnessShownName(self.name)
	lines, line := harnessSayingLines(text), ""
	if self.line != "" {
		said += ", " + quoted(self.line)
		if self.lineIndex < len(lines) {
			line = lines[self.lineIndex]
		}
	}
	said += ", " + strconv.Quote(self.day) + ". " + harnessShownName(name) + " has "
	if line != "" {
		said += quoted(line) + ", "
	}
	said += strconv.Quote(days[0].text) + ", and isn't named so"
	part, at := []byte(self.dayPart), 0
	for i, letter := range part {
		if '0' <= letter && letter <= '9' {
			part[i], at = days[0].digits[at], at+1
		}
	}
	words := harnessNameParts(line)
	switch wanted = string(part); {
	case len(days) != 1 || self.line != "" && (!self.isWholeLine || len(words) == 0 || harnessNameWordCount < len(words)):
		return said, ""
	case self.line != "":
		wanted += self.sign + strings.Join(words, self.wordSign)
	}
	if self.isLower {
		wanted = strings.ToLower(wanted)
	}
	return said, wanted + path.Ext(name)
}

// How many words of a line make a name.
const harnessNameWordCount = 6

// Says of new names in a folder that they aren't made as those are that were there before the run.
func (self *harnessShellNoter) withNameForms(ctx context.Context, changes []*harnessChange) {
	begins := func(name string) bool { return harnessDayPatterns()["begin"].MatchString(name) }
	for _, change := range changes {
		at := cmp.Or(change.movedTo, change.path)
		if change.beside == nil || change.isOutside || begins(path.Base(at)) || change.movedTo == "" && (change.stood || change.removed) {
			continue
		}
		folder := path.Dir(at)
		before := slices.DeleteFunc(slices.Clone(change.beside), func(name string) bool {
			whole := path.Join(folder, name)
			return strings.HasSuffix(name, "/") || path.Base(at) == name || self.memory.file(whole) != nil ||
				slices.ContainsFunc(changes, func(one *harnessChange) bool { return one.path == whole || one.movedTo == whole })
		})
		if len(before) == 0 || slices.ContainsFunc(before, func(name string) bool { return !begins(name) }) {
			continue
		}
		said, wanted := self.namedByText(ctx, folder, before, change, at)
		first := "The " + strconv.Itoa(len(before)) + " that were there before this run begin with a day, and " + harnessShownName(path.Base(at)) + " doesn't"
		if len(before) == 1 {
			if said == "" || self.memory.isTold("names\x00"+at) {
				continue
			}
			first = "The file that was there is named by its own text: " + said
		} else if wanted == "" && self.memory.isTold("names\x00"+folder) || wanted != "" && self.memory.isTold("names\x00"+at) {
			continue
		}
		call := ""
		if target := path.Join(folder, wanted); wanted != "" && !slices.Contains(change.beside, wanted) {
			call = "mv " + harnessNoteWord(at) + " " + harnessNoteWord(target)
			first += "\nTo name it so: " + call
		}
		change.formNews = first
		run := self.look.guard.call.run
		if call == "" || !run.plainName(at) || !harnessNameWish().MatchString(self.look.guard.call.agent.personWords()) {
			continue
		}
		self.memory.stands("form\x00"+at, func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
			if isThere, isKnown := look.isThere(ctx, at); !isKnown || !isThere {
				return nil
			}
			return &harnessEndFact{text: at + " isn't named as what was there before is", call: call}
		})
	}
}

// How many files of a folder are looked at for how they are named.
const harnessNamedFileCount = 3

// What a new file's text has where one of those that were there is named by it.
func (self *harnessShellNoter) namedByText(ctx context.Context, folder string, before []string, change *harnessChange, at string) (said string, wanted string) {
	text := change.after
	if text == nil {
		text = change.before
	}
	if text == nil {
		if place := self.placeOf(at); place != nil {
			text = self.text(self.read(ctx, *place, 0))
		}
	}
	if text == nil {
		return "", ""
	}
	settings := self.seen.settings.HarnessNoteSettings
	for _, name := range before[:min(len(before), harnessNamedFileCount)] {
		place := self.placeOf(path.Join(folder, name))
		if place == nil {
			continue
		}
		read := self.look.read(ctx, *place, 0)
		if read == nil || !utf8.Valid(read.content) || settings.ContentByteCount < int64(len(read.content)) {
			continue
		}
		if form := harnessNameFormOf(name, string(read.content)); form != nil {
			return form.saidOf(path.Base(at), *text, settings)
		}
	}
	return "", ""
}
