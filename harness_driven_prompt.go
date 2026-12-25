//go:build !ios_extension && !sidecar_http && !js

// A driven harness's question and permission prompts, put to the person (DESIGN-COMPUTE §43.11, §7.12; K-124).
//
//	permission  one card for one act, answered Allow once or Deny. Words typed in place of a choice deny it and reach
//	            the harness as the reason. Nothing the harness offers beside, an "always" or a rule for later acts, is
//	            shown or sent back
//	shown       what would be done, whole, with every character that could hide or reorder text written out. An act too
//	            long to show whole is denied unasked. A file's new content alone may be cut, with its size stated
//	question    the harness's own, with its own choices, as ask_person shows one
//	unanswered  denied at PromptTimeout, and the harness is told nobody answered. Nothing is decided for the person
//	many        PromptMaxCount wait for the person at once. One past them is denied unasked, and the harness is told why
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// The permission card's two choices, by index.
	harnessDrivenAllow = 0
	harnessDrivenDeny  = 1

	// What a question card takes (validateHarnessQuestions).
	harnessDrivenQuestionCharCount    = 300
	harnessDrivenHeaderCharCount      = 12
	harnessDrivenLabelCharCount       = 60
	harnessDrivenDescriptionCharCount = 200
	// The longest name of a tool a card's one line has room for.
	harnessDrivenToolCharCount = 120
)

// One prompt of the harness's.
type harnessDrivenAsk struct {
	// The harness's id for it, by which it takes one back.
	id        string
	questions []HarnessQuestion
	// Why the harness is told no with nobody asked, "" to ask.
	refused string
	// Tells the harness: the person's resolution, or nil and why there is none.
	answer func(resolution *HarnessQuestionResolution, refused string) error
}

// Tells the harness, unless ctx says that it took the prompt back or that the turn is over.
func (self *harnessDrivenAsk) tell(ctx context.Context, resolution *HarnessQuestionResolution, refused string) error {
	if ctx.Err() != nil {
		return nil
	}
	return self.answer(resolution, refused)
}

// What a permission would let the harness do.
type harnessDrivenAct struct {
	// Who asks and for what, as "Claude Code wants to run a command."
	wants string
	// What would be done, shown whole or not at all.
	shown string
	// A file's new content, of which the card shows the start.
	contents string
}

// The prompt for one permission. check reads what the card shows the start of whole first, since a value the person hid
// shows in a part of it as none. answer gets whether the person allowed this one act, and where not, why.
func newHarnessDrivenPermission(id string, act *harnessDrivenAct, check func(text string) string, answer func(allowed bool, why string) error) *harnessDrivenAsk {
	ask := &harnessDrivenAsk{id: id, answer: func(resolution *HarnessQuestionResolution, refused string) error {
		if resolution == nil {
			return answer(false, refused)
		}
		if len(resolution.Answers) == 1 {
			given := resolution.Answers[0]
			if given.Other != nil {
				return answer(false, "The person denied it: "+*given.Other)
			}
			if slices.Equal(given.Choices, []int{harnessDrivenAllow}) {
				return answer(true, "")
			}
		}
		return answer(false, "The person denied it.")
	}}
	shown := harnessDrivenText(act.shown)
	if harnessQuestionPreviewByteCount < len(shown) {
		ask.refused = fmt.Sprintf("Nobody was asked: a permission card shows the whole of what would be done, up to %d bytes, and this is %d. Do it in smaller steps, or write it to a file first.",
			harnessQuestionPreviewByteCount, len(shown))
		return ask
	}
	if act.contents != "" {
		shown += harnessDrivenContents(check(act.contents), harnessQuestionPreviewByteCount-len(shown))
	}
	ask.questions = []HarnessQuestion{{
		Header:   "Permission",
		Question: harnessDrivenCut(harnessDrivenLine(check(act.wants)), harnessDrivenQuestionCharCount),
		Options: []HarnessQuestionOption{
			harnessDrivenAllow: {Label: "Allow once", Description: "Lets it do exactly this, this once.", Preview: shown},
			harnessDrivenDeny:  {Label: "Deny", Description: "Nothing is done, and it's told so."},
		},
	}}
	return ask
}

// The start of a file's new content for a card with room bytes left, saying how much is left out. Empty where not even
// that fits.
func harnessDrivenContents(contents string, room int) string {
	text := harnessDrivenText(contents)
	if len(text)+1 <= room {
		return "\n" + text
	}
	note := fmt.Sprintf("\n[the start of %d bytes]", len(contents))
	cut := room - 1 - len(note)
	if cut <= 0 {
		return note[:max(min(room, len(note)), 0)]
	}
	for 0 < cut && !utf8.RuneStart(text[cut]) {
		cut -= 1
	}
	return "\n" + text[:cut] + note
}

// text as a card shows it: a character that would hide text, or show it in another order, is written as its number.
func harnessDrivenText(text string) string {
	shown := &strings.Builder{}
	for _, r := range strings.ToValidUTF8(text, string(utf8.RuneError)) {
		if r == '\n' || r == '\t' || !harnessDrivenHides(r) {
			shown.WriteRune(r)
			continue
		}
		fmt.Fprintf(shown, `\u{%X}`, r)
	}
	return shown.String()
}

// text on one line, for a card's question, header and labels.
func harnessDrivenLine(text string) string {
	return harnessDrivenText(strings.Join(strings.Fields(text), " "))
}

// Whether a card must not hold r itself: controls, format characters such as the bidirectional ones, line and
// paragraph separators, and the characters with nothing to show.
func harnessDrivenHides(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' ||
		unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// A time limit in words: whole minutes or seconds, or as Go writes it.
func harnessDrivenTime(limit time.Duration) string {
	for unit, name := range map[time.Duration]string{time.Minute: "minute", time.Second: "second"} {
		switch count := limit / unit; {
		case limit <= 0 || limit%unit != 0 || unit == time.Second && limit%time.Minute == 0:
		case count == 1:
			return "1 " + name
		default:
			return fmt.Sprintf("%d %ss", count, name)
		}
	}
	return limit.String()
}

// The members of a tool's arguments as a card shows them, one to a line in the order of their names, a string as it
// is and any other value as its JSON. Members named in contents are a file's new content, kept apart.
func harnessDrivenArguments(arguments json.RawMessage, contents ...string) (string, string) {
	members := map[string]json.RawMessage{}
	if json.Unmarshal(arguments, &members) != nil {
		return string(arguments), ""
	}
	shown, content := []string{}, []string{}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		value := string(members[name])
		var text string
		if json.Unmarshal(members[name], &text) == nil {
			value = text
		}
		if slices.Contains(contents, name) {
			content = append(content, name+":\n"+value)
		} else {
			shown = append(shown, name+": "+value)
		}
	}
	return strings.Join(shown, "\n"), strings.Join(content, "\n")
}

// A question of the harness's own.
type harnessDrivenQuestion struct {
	question string
	header   string
	multi    bool
	options  []harnessDrivenOption
}

// One of its choices.
type harnessDrivenOption struct {
	label       string
	description string
	preview     string
}

// The prompt for the harness's own questions. answer gets, for each of them, the labels the person picked as the
// harness wrote them, or the words they typed; nil, with why, where nobody answered or the card can't show them.
func newHarnessDrivenQuestions(id string, asked []harnessDrivenQuestion, check func(text string) string, answer func(answers [][]string, why string) error) *harnessDrivenAsk {
	ask := &harnessDrivenAsk{id: id, answer: func(resolution *HarnessQuestionResolution, refused string) error {
		if resolution == nil {
			return answer(nil, refused)
		}
		answers := make([][]string, len(asked))
		for _, given := range resolution.Answers {
			if given.Question < 0 || len(asked) <= given.Question {
				continue
			}
			if given.Other != nil {
				answers[given.Question] = []string{*given.Other}
				continue
			}
			for _, choice := range given.Choices {
				answers[given.Question] = append(answers[given.Question], asked[given.Question].options[choice].label)
			}
		}
		return answer(answers, "")
	}}
	for _, one := range asked {
		question := HarnessQuestion{
			Header:      harnessDrivenCut(harnessDrivenLine(check(cmp.Or(strings.TrimSpace(one.header), "Question"))), harnessDrivenHeaderCharCount),
			Question:    harnessDrivenCut(harnessDrivenLine(check(one.question)), harnessDrivenQuestionCharCount),
			MultiSelect: one.multi,
		}
		for _, option := range one.options {
			label := harnessDrivenLine(check(option.label))
			if key := harnessQuestionLabelKey(label); strings.EqualFold(key, "Other") || strings.EqualFold(key, "Approve") {
				// a card keeps both words for its own use
				label = "Choose: " + label
			}
			label = harnessDrivenCut(label, harnessDrivenLabelCharCount)
			preview := ""
			if text := harnessDrivenContents(check(option.preview), harnessQuestionPreviewByteCount); strings.TrimSpace(option.preview) != "" {
				preview = strings.TrimPrefix(text, "\n")
			}
			question.Options = append(question.Options, HarnessQuestionOption{
				Label:       label,
				Description: harnessDrivenCut(harnessDrivenLine(check(cmp.Or(strings.TrimSpace(option.description), label))), harnessDrivenDescriptionCharCount),
				Preview:     preview,
			})
		}
		ask.questions = append(ask.questions, question)
	}
	if err := validateHarnessQuestions(ask.questions); err != nil {
		ask.refused = "Nobody was asked: a card shows one to four questions, each with two to four different choices and nothing secret. Ask it that way, or in your reply."
	}
	return ask
}
