//go:build !ios_extension && !sidecar_http

// What keeps a pattern of sed's that fitted nothing from the one line that is near to it, with the call that does what was
// meant (DESIGN-COMPUTE §31.5, §33.8). The pattern and the nearest line stood in one sentence and looked the same, since one
// had a space more, and the line was left where it was:
//
//	Nothing was changed: line 3 of /evs/shed/list.md differs from your pattern only in white space: "- Oil the lamp"
//	  to take that line out: sed -i '/^- Oil the lamp$/d' /evs/shed/list.md
//
//	sign      the line has the pattern letter for letter, and one of its signs, as [, means something else in a pattern
//	space     only the white space differs. A space between two digits counts, since 3 4 isn't 34
//	capitals  only large and small letters do
//	call      where one line alone is that near, and the script did one thing: for a deletion, and for a replacement by nothing
//	          of all that the line says, the call that takes the line out, else the same replacement with the line's own words.
//	          It finds the line by its words, and run once more it changes nothing (harness_offered_call.go)
//
// A longer number isn't near: 6 isn't in 63. A pattern with more in it than words and signs for themselves, as .*, is held
// against no line here.

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// How far a line is from a pattern, the nearest first.
const (
	harnessMissedBySign = iota
	harnessMissedBySpace
	harnessMissedByCase
	harnessMissedByBoth
	harnessMissedCount
)

// How many letters and digits a pattern has at least that is held against lines so.
const harnessMissedLetterCount = 3

// The line that a pattern nearly fits.
type harnessMissedLine struct {
	kind int
	// Counted from 1, and how many others are as near.
	number, otherCount int
	line               string
	// The part of it that the pattern was meant for.
	from, to int
	sign     string
}

// A pattern of sed's read as the text that whoever wrote it had before them: a sign after a backslash is that sign. isBegin and
// isEnd are its ^ and $, and sign is the first in it that means something else to sed, "" for none.
func harnessMissedText(pattern string) (text string, sign string, isBegin bool, isEnd bool) {
	pattern, isBegin = strings.CutPrefix(pattern, "^")
	if strings.HasSuffix(pattern, "$") && !strings.HasSuffix(pattern, `\$`) {
		pattern, isEnd = pattern[:len(pattern)-1], true
	}
	letters, runes, escaped, plain := strings.Builder{}, []rune(pattern), "", ""
	for i := 0; i < len(runes); i += 1 {
		letter := runes[i]
		switch {
		case letter == '\\' && i+1 < len(runes) && !unicode.IsLetter(runes[i+1]) && !unicode.IsDigit(runes[i+1]):
			i += 1
			if letter = runes[i]; strings.ContainsRune("(){}+?|", letter) {
				escaped = cmp.Or(escaped, `\`+string(letter))
			}
		case strings.ContainsRune("[*", letter):
			sign = cmp.Or(sign, string(letter))
		case strings.ContainsRune("(){}+?|", letter):
			plain = cmp.Or(plain, string(letter))
		}
		letters.WriteRune(letter)
	}
	return letters.String(), cmp.Or(sign, escaped, plain), isBegin, isEnd
}

// A text without its white space, but for one space between two digits, and where in the text each byte of it stood.
func harnessWithoutSpace(text string) (bare string, places []int) {
	letters, last, isAfterSpace := []byte{}, ' ', false
	for at, letter := range text {
		if unicode.IsSpace(letter) {
			isAfterSpace = true
			continue
		}
		if isAfterSpace && unicode.IsDigit(last) && unicode.IsDigit(letter) {
			letters, places = append(letters, ' '), append(places, at-1)
		}
		size := utf8.RuneLen(letter)
		for i := range size {
			places = append(places, at+i)
		}
		letters, last, isAfterSpace = utf8.AppendRune(letters, letter), letter, false
	}
	return string(letters), places
}

// Where a text stands in a line as what the pattern was meant for, and never as a part of a longer number. false for nowhere.
func harnessMissedAt(line string, text string, isBegin bool, isEnd bool) (from int, to int, ok bool) {
	for at := 0; at <= len(line)-len(text) && text != ""; at += 1 {
		next := strings.Index(line[at:], text)
		if next < 0 {
			return 0, 0, false
		}
		at += next
		before, _ := utf8.DecodeLastRuneInString(line[:at])
		after, _ := utf8.DecodeRuneInString(line[at+len(text):])
		first, _ := utf8.DecodeRuneInString(text)
		last, _ := utf8.DecodeLastRuneInString(text)
		isPart := unicode.IsDigit(before) && unicode.IsDigit(first) || unicode.IsDigit(last) && unicode.IsDigit(after)
		if !isPart && (!isBegin || at == 0) && (!isEnd || at+len(text) == len(line)) {
			return at, at + len(text), true
		}
	}
	return 0, 0, false
}

// The line that differs from a pattern in the least of those ways, nil for none.
func harnessMissedLineOf(pattern string, lines []string) *harnessMissedLine {
	text, sign, isBegin, isEnd := harnessMissedText(pattern)
	bare, _ := harnessWithoutSpace(text)
	count := 0
	for _, letter := range bare {
		if harnessNearLetter(letter) {
			count += 1
		}
	}
	// a letter whose small form is of another length has other places
	small := strings.ToLower(bare)
	if count < harnessMissedLetterCount || !utf8.ValidString(pattern) || len(small) != len(bare) {
		return nil
	}
	var best *harnessMissedLine
	for i, line := range lines {
		if !utf8.ValidString(line) || sign == "" && strings.Contains(line, text) {
			// what it fits as it is was left for another reason, as an address
			continue
		}
		held := &harnessMissedLine{kind: harnessMissedCount, number: i + 1, line: line, sign: sign}
		lineBare, places := harnessWithoutSpace(line)
		lineSmall := strings.ToLower(lineBare)
		take := func(kind int, from int, to int, ok bool) {
			if ok && kind < held.kind {
				held.kind, held.from, held.to = kind, from, to
			}
		}
		taken := func(kind int, from int, to int, ok bool) {
			if ok {
				take(kind, places[from], places[to-1]+1, true)
			}
		}
		if from, to, ok := harnessMissedAt(line, text, isBegin, isEnd); sign != "" {
			take(harnessMissedBySign, from, to, ok)
		}
		from, to, ok := harnessMissedAt(lineBare, bare, isBegin, isEnd)
		taken(harnessMissedBySpace, from, to, ok)
		if len(lineSmall) == len(lineBare) {
			if from, to, ok := harnessMissedAt(strings.ToLower(line), strings.ToLower(text), isBegin, isEnd); len(strings.ToLower(line)) == len(line) {
				take(harnessMissedByCase, from, to, ok)
			}
			from, to, ok := harnessMissedAt(lineSmall, small, isBegin, isEnd)
			taken(harnessMissedByBoth, from, to, ok)
		}
		switch {
		case held.kind == harnessMissedCount || best != nil && best.kind < held.kind:
		case best != nil && best.kind == held.kind:
			best.otherCount += 1
		default:
			best = held
		}
	}
	return best
}

// What differs, as the answer says it behind the line's place.
func (self *harnessMissedLine) why() string {
	switch self.kind {
	case harnessMissedBySign:
		return "has your pattern letter for letter, but " + self.sign + " means something else in a pattern"
	case harnessMissedBySpace:
		return "differs from your pattern only in white space"
	case harnessMissedByCase:
		return "differs from your pattern only in large and small letters"
	}
	return "differs from your pattern only in white space and in large and small letters"
}

// What a script's one command of sed did to a line that its pattern fits: took it out, or put to in place of the pattern, with
// flags. false for anything else.
func harnessMissedCommand(commands string, pattern string) (isDeletion bool, to string, flags string, ok bool) {
	if commands == "/"+pattern+"/d" || commands == "/"+pattern+"/Id" {
		return true, "", "", true
	}
	rest, isReplacement := strings.CutPrefix(commands, "s/"+pattern+"/")
	at := strings.LastIndexByte(rest, '/')
	if !isReplacement || at < 0 {
		return false, "", "", false
	}
	to, flags = rest[:at], strings.ReplaceAll(rest[at+1:], "I", "")
	for i := 0; i < len(to); i += 1 {
		switch {
		case to[i] == '\\' && i+1 < len(to) && strings.ContainsRune(`/\&`, rune(to[i+1])):
			i += 1
		case strings.ContainsRune(`/\&`, rune(to[i])):
			// a group, the text itself or a second command, which the line's own words have no place for
			return false, "", "", false
		}
	}
	return false, to, flags, true
}

// The call that does to the line what the script was to do, and what it does, "" for none.
func (self *harnessMissedLine) call(name string, content string, commands string, pattern string) (what string, call string) {
	isDeletion, to, flags, ok := harnessMissedCommand(commands, pattern)
	if !ok || self.otherCount != 0 {
		return "", ""
	}
	offered := &harnessOfferedLine{name: name, content: content, number: self.number}
	if line, count, ok := offered.line(); !ok || line != self.line || count != 1 {
		return "", ""
	}
	own, left := self.line[self.from:self.to], strings.TrimSpace(self.line[:self.from]+self.line[self.to:])
	if isDeletion || to == "" && !strings.ContainsFunc(left, harnessNearLetter) {
		return "to take that line out", offered.takeOut()
	}
	now := strings.NewReplacer(`\\`, `\`, `\/`, "/", `\&`, "&").Replace(to)
	if !harnessIsOffered(own, now) || strings.Contains(now, own) {
		return "", ""
	}
	return "to change that line", offered.sed("s/" + harnessSedPattern(own) + "/" + to + "/" + flags)
}

// What keeps the patterns of a sed that left a file as it was from a line of it, and what is to be done about it with its call,
// "" where no line is that near.
func (self *harnessShellNoter) missedWhy(ctx context.Context, one *harnessShellUnchanged) (said string, what string, call string) {
	place := self.placeOf(one.name)
	if place == nil {
		return "", "", ""
	}
	text := self.text(self.read(ctx, *place, 0))
	if text == nil {
		return "", "", ""
	}
	// what the person hid goes before a line is held against anything
	lines := harnessTextLines(self.seen.check(*text))
	for _, pattern := range one.patterns {
		if harnessPatternLineEnd().MatchString(pattern) {
			continue
		}
		near := harnessMissedLineOf(pattern, lines)
		if near == nil {
			continue
		}
		said = fmt.Sprintf("line %d of %s %s: %s", near.number, harnessShownName(one.name), near.why(),
			strconv.Quote(harnessNoteLine(near.line, 0, self.seen.settings.HarnessNoteSettings)))
		if near.otherCount == 1 {
			said += ". So does another line"
		} else if near.otherCount != 0 {
			said += fmt.Sprintf(". So do %d other lines", near.otherCount)
		}
		what, call = near.call(one.name, *text, one.commands, pattern)
		return said, what, call
	}
	return "", "", ""
}

// Says it of the first file that has such a line in place of what the last of lines says, or behind that where sed left more
// than one as it was. false where none has.
func (self *harnessShellNoter) withMissedWhy(ctx context.Context, lines []string) bool {
	for _, one := range self.seen.unchanged {
		said, what, call := self.missedWhy(ctx, one)
		if said == "" {
			continue
		}
		if call != "" {
			call = "\n  " + what + ": " + call
		}
		last := &lines[len(lines)-1]
		if len(self.seen.unchanged) == 1 {
			*last = "Nothing was changed: " + said + call
		} else {
			*last += ". " + harnessCapital(said) + call
		}
		return true
	}
	return false
}

// A sed that left a file as it was, for the run's end.
func (self *harnessShellNoter) missedChange(ctx context.Context, one *harnessShellUnchanged) *harnessOpenChange {
	said, what, call := self.missedWhy(ctx, one)
	return &harnessOpenChange{file: one.name, how: harnessOpenSed, isFar: said == "" && self.missedIn(ctx, one) == "", what: what, call: call}
}

// What the end says of files whose lines a sed didn't fit, with the call that does it where it is one file's.
func (self *harnessOpenChange) missedFact(names []string, run *HarnessRun) *harnessEndFact {
	if len(names) != 1 {
		return &harnessEndFact{text: fmt.Sprintf("%s are as they were: your sed at turn %d fitted none of their lines", harnessNoteNames(names, DefaultHarnessNoteSettings()), self.turn)}
	}
	fact := &harnessEndFact{text: fmt.Sprintf("%s is as it was: your sed at turn %d fitted none of its lines", names[0], self.turn)}
	if self.call != "" && run.checkedText(self.call) == self.call {
		fact.text, fact.call = fact.text+". "+harnessCapital(self.what), self.call
	}
	return fact
}

func harnessCapital(text string) string { return strings.ToUpper(text[:1]) + text[1:] }
