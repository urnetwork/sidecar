//go:build !ios_extension && !sidecar_http

// A move that gives a file a year, a month or a day that nothing known says of it isn't made (DESIGN-COMPUTE §33.8). A model
// that puts files in folders by their years put one without any into the newest folder, was told that no year stands in it, and
// left it there.
//
//	place  a folder whose whole name is a year, a month of one, a month within a year's folder or a day, or a new name that begins with a day: 2026,
//	       2026-03, 2026-03-21-mast.md. A folder that only has one in its name, as room-2014, is none
//	known  the text of the file says it, or may say it in a form that isn't known here; the old name or a folder above it has
//	       the year; the person's words have it, "last year" too; a line that the run read has it beside the file's name; or
//	       they speak of when the files came, and the file is of that year
//	held   the file alone. All else that the command moves is moved, and it is no call that failed. Where the text names
//	       another day, the move that its text wants is offered; else the file waits, and the last message names it
//	else   what isn't a text goes as it is asked, as a picture does, and so do a folder, a file that the run made and any move
//	       of a program that the person approved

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
	"time"
	"unicode/utf8"
)

var harnessDayPlacePatterns = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		"folder": regexp.MustCompile(`^(?:19|20)\d\d(?:[-_.]?(?:0[1-9]|1[0-2])(?:[-_.]?(?:0[1-9]|[12]\d|3[01]))?)?$`),
		// in a folder whose whole name is a year
		"month": regexp.MustCompile(`^(?:19|20)\d\d/(?:0[1-9]|1[0-2])$`),
		"start": regexp.MustCompile(`^(?:19|20)\d\d[-_.]?(?:0[1-9]|1[0-2])[-_.]?(?:0[1-9]|[12]\d|3[01])(?:$|\D)`),
		"came":  regexp.MustCompile(`(?i)\b(?:added|arrived|came|changed|created|modified|received|saved|uploaded|written|wrote)\b`),
		"now":   regexp.MustCompile(`(?i)\b(?:this (?:year|month|week)|today|now|current year)\b`),
		"last":  regexp.MustCompile(`(?i)\b(?:last|previous|past) year\b`),
		"next":  regexp.MustCompile(`(?i)\bnext year\b`),
	}
})

// The day in a place that a file is moved to.
type harnessDayPlace struct {
	// As it is written there, and as digits.
	part, digits string
	// The whole name of a folder, "" for the beginning of the file's own name.
	folder string
}

// The days of the place that a file is moved to and that its old one doesn't have.
func harnessDayPlacesOf(from string, to string) []*harnessDayPlace {
	patterns, places := harnessDayPlacePatterns(), []*harnessDayPlace{}
	add := func(part string, folder string) {
		if part = strings.TrimRight(part, "-_. "); !strings.Contains(from, part[:4]) {
			places = append(places, &harnessDayPlace{part: part, digits: harnessDigitsOf(part), folder: folder})
		}
	}
	if begin := patterns["start"].FindString(path.Base(to)); begin != "" {
		part := begin
		if last, size := utf8.DecodeLastRuneInString(begin); last < '0' || '9' < last {
			part = begin[:len(begin)-size]
		}
		add(part, "")
	}
	for folder := path.Dir(to); folder != "/" && folder != "." && folder != evsPlaceRoot; folder = path.Dir(folder) {
		if both := path.Join(path.Base(path.Dir(folder)), path.Base(folder)); patterns["month"].MatchString(both) {
			add(both, folder)
			break
		}
		if patterns["folder"].MatchString(path.Base(folder)) {
			add(path.Base(folder), folder)
			break
		}
	}
	return places
}

func harnessDigitsOf(text string) string {
	return strings.Map(func(r rune) rune {
		if r < '0' || '9' < r {
			return -1
		}
		return r
	}, text)
}

// Whether words of a person speak of a year: they have it, or say it by the clock.
func harnessSaysYear(asked string, year string, now time.Time) bool {
	for start := 0; ; {
		at := strings.Index(asked[start:], year)
		if at < 0 {
			break
		}
		at += start
		if start = at + len(year); (at == 0 || asked[at-1] < '0' || '9' < asked[at-1]) && (start == len(asked) || asked[start] < '0' || '9' < asked[start]) {
			return true
		}
	}
	patterns := harnessDayPlacePatterns()
	for name, yearCount := range map[string]int{"now": 0, "last": -1, "next": 1} {
		if patterns[name].MatchString(asked) && strconv.Itoa(now.Year()+yearCount) == year {
			return true
		}
	}
	return false
}

// A move that isn't made.
type harnessHeldMove struct {
	from  string
	place *harnessDayPlace
	// The days in its text, none where no year stands in it, and the call that puts the file where they want it, "" for none.
	days []string
	call string
}

func (self *harnessHeldMove) text() string {
	text := harnessShownName(self.from) + " is where it was: the "
	if self.place.folder != "" {
		text += "folder"
	} else {
		text += "new name"
	}
	text += " is of " + self.place.part + ", and "
	if len(self.days) == 0 {
		return text + "no year stands in the file's text, in its name or in your person's words. Leave it there, do all the rest, and name it in your last message"
	}
	text += "its text says " + strings.Join(self.days[:min(len(self.days), harnessNamedDayCount)], ", ")
	if self.call != "" {
		text += ": " + self.call
	}
	return text
}

// Whether a move is not to be made, by the text of the file. nil for one that may be. lines are those that the run read.
func harnessHeldMoveOf(from string, to string, text string, asked string, lines []string, came time.Time, now time.Time) *harnessHeldMove {
	for _, place := range harnessDayPlacesOf(from, to) {
		year := place.digits[:4]
		days, isSame := harnessDaysAgainst(place.digits, text)
		if isSame || harnessSaysYear(asked, year, now) ||
			!came.IsZero() && strconv.Itoa(came.In(now.Location()).Year()) == year && harnessDayPlacePatterns()["came"].MatchString(asked) ||
			slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, path.Base(from)) && strings.Contains(line, year) }) {
			continue
		}
		held := &harnessHeldMove{from: from, place: place}
		wanted := ""
		for _, day := range days {
			held.days = append(held.days, day.text)
			switch part := day.digits[:min(len(day.digits), len(place.digits))]; {
			case wanted == "":
				wanted = part
			case wanted != part:
				wanted = "none"
			}
		}
		if len(wanted) == len(place.digits) {
			// written as it is there
			part, at := []byte(place.part), 0
			for i, letter := range part {
				if '0' <= letter && letter <= '9' {
					part[i], at = wanted[at], at+1
				}
			}
			target := path.Join(path.Dir(to), string(part)+strings.TrimPrefix(path.Base(to), place.part))
			if place.folder != "" {
				target = strings.TrimSuffix(place.folder, place.part) + string(part) + strings.TrimPrefix(to, place.folder)
			}
			if again := harnessHeldMoveOf(from, target, text, asked, lines, came, now); again == nil {
				held.call = "mv " + harnessNoteWord(from) + " " + harnessNoteWord(target)
				if path.Dir(target) != path.Dir(to) {
					held.call = "mkdir -p " + harnessNoteWord(path.Dir(target)) + " && " + held.call
				}
			}
		}
		return held
	}
	return nil
}

// Whether a move that a script is about to make waits, and what is said of it then. "" for one that goes on.
func (self *harnessAgent) heldMove(ctx context.Context, look *harnessQuietLook, seen *harnessShellSeen, from string, to string) string {
	if self == nil || self.template != nil || !isEvsPlaceText(from) || !isEvsPlaceText(to) || len(harnessDayPlacesOf(from, to)) == 0 {
		return ""
	}
	places := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now())
	at, err := places.Place("", from)
	if err != nil || at.Path == "" {
		return ""
	}
	memory, place := self.runMemory(self.run.runId), harnessShellPlace{repoId: at.RepoId, ref: at.Ref, path: at.Path}
	if file := memory.file(from); file != nil && file.isMade || seen.isOwnOrMoved(place, from) {
		return ""
	}
	read := look.read(ctx, place, 0)
	if read == nil || !utf8.Valid(read.content) || slices.Contains(read.content, 0) || DefaultHarnessNoteSettings().ContentByteCount < int64(len(read.content)) {
		return ""
	}
	lines := []string{}
	memory.stateLock.Lock()
	for _, text := range memory.texts {
		lines = append(lines, harnessTextLines(text.text)...)
	}
	memory.stateLock.Unlock()
	held := harnessHeldMoveOf(from, to, string(read.content), self.personWords(), lines, time.UnixMilli(read.version.TimeMillis), self.harness.clock.Now().In(harnessTimeZoneOf(self.harness.network).location()))
	if held == nil {
		return ""
	}
	if self.run.plainName(from) {
		memory.stands("day\x00"+from, func(ctx context.Context, look *harnessOpenLook) *harnessEndFact {
			if isThere, isKnown := look.isThere(ctx, from); !isKnown || !isThere {
				return nil
			}
			if len(held.days) != 0 {
				return &harnessEndFact{text: from + " is where it was, and its text is of " + cmp.Or(held.days[0], "another day"), call: held.call}
			}
			return &harnessEndFact{text: from + " wasn't moved, since no year stands in it. Name it", isWaiting: true, isSaid: harnessSaysWords(look.answer, path.Base(from))}
		})
	}
	return held.text()
}

// Asks before mv moves a file of the network, and says why where it isn't to.
func (self *harnessShellSeen) MayMove(ctx context.Context, from string, to string) bool {
	if self.mayMove == nil {
		return true
	}
	text := self.mayMove(ctx, from, to)
	if text != "" {
		self.noteSaid(text)
	}
	return text == ""
}
