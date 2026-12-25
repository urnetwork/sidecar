//go:build !ios_extension

// An agent's sentences as a person reads them before a yes: a question, an answer's label, a request's title and
// message, a step's name, a task (DESIGN-UI.md's T5, T22, T32, T33, T42). The full rule (approval_compute_untrusted.go)
// writes out every character a screen would not show, which in a sentence would break ordinary spelling: Persian and
// Hindi need the joiners, and an emoji is often several characters held together by one. So a sentence keeps
//
//	joiners    U+200C and U+200D, only where RFC 5892's CONTEXTJ rules let a word have one: after a virama, or, for
//	           U+200C, between letters that join as Arabic's do. Never between Latin, Greek, Cyrillic or digits, nor
//	           between two scripts
//	emoji      U+200D between two pictographs, and U+FE0E or U+FE0F right after one or in a keycap
//
// and has everything else as the full rule writes it. No more than two empty lines in a row stay, there and in a preview:
// more could push the end out of sight, so each further line feed is written out. What is approved to the byte, a call, a command, an address or a
// path, takes the full rule, not this one, and so does an answer's preview, but for the tabs that indent it.
//
// Package-level functions, safe for concurrent use.

package sidecar

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	approvalZeroWidthNonJoiner = '\u200c'
	approvalZeroWidthJoiner    = '\u200d'
	approvalTextSelector       = '\ufe0e'
	approvalEmojiSelector      = '\ufe0f'
	approvalKeycap             = '\u20e3'
)

// How many empty lines in a row stay.
const approvalEmptyLinesMaxCount = 2

// How many tabs in a row may indent a line of a preview.
const approvalPreviewIndentMaxCount = 16

// The CONTEXTJ rules alone: no mapping, no length, no hyphen rule.
var approvalJoiners = idna.New(idna.CheckJoiners(true))

// The characters that emoji sequences are made of (Unicode's emoji-variation-sequences.txt and emoji-zwj-sequences.txt,
// version 16), the blocks of pictographs whole. Keycaps apart.
var approvalPictographs = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x00a9, 0x00ae, 5}, {0x203c, 0x2049, 13}, {0x2122, 0x2139, 23}, {0x2194, 0x2199, 1}, {0x21a9, 0x21aa, 1},
		{0x231a, 0x231b, 1}, {0x2328, 0x23cf, 167}, {0x23e9, 0x23f3, 1}, {0x23f8, 0x23fa, 1}, {0x24c2, 0x24c2, 1},
		{0x25aa, 0x25ab, 1}, {0x25b6, 0x25c0, 10}, {0x25fb, 0x25fe, 1}, {0x2600, 0x2604, 1}, {0x260e, 0x2611, 3},
		{0x2614, 0x2615, 1}, {0x2618, 0x261d, 5}, {0x2620, 0x2620, 1}, {0x2622, 0x2623, 1}, {0x2626, 0x262a, 4},
		{0x262e, 0x262f, 1}, {0x2638, 0x263a, 1}, {0x2640, 0x2642, 2}, {0x2648, 0x2653, 1}, {0x265f, 0x2660, 1},
		{0x2663, 0x2663, 1}, {0x2665, 0x2666, 1}, {0x2668, 0x267b, 19}, {0x267e, 0x267f, 1}, {0x2692, 0x2697, 1},
		{0x2699, 0x2699, 1}, {0x269b, 0x269c, 1}, {0x26a0, 0x26a1, 1}, {0x26a7, 0x26a7, 1}, {0x26aa, 0x26ab, 1},
		{0x26b0, 0x26b1, 1}, {0x26bd, 0x26be, 1}, {0x26c4, 0x26c5, 1}, {0x26c8, 0x26c8, 1}, {0x26ce, 0x26cf, 1},
		{0x26d1, 0x26d1, 1}, {0x26d3, 0x26d4, 1}, {0x26e9, 0x26ea, 1}, {0x26f0, 0x26f5, 1}, {0x26f7, 0x26fa, 1},
		{0x26fd, 0x2702, 5}, {0x2705, 0x2705, 1}, {0x2708, 0x270d, 1}, {0x270f, 0x2712, 3}, {0x2714, 0x2716, 2},
		{0x271d, 0x2721, 4}, {0x2728, 0x2728, 1}, {0x2733, 0x2734, 1}, {0x2744, 0x2747, 3}, {0x274c, 0x274e, 2},
		{0x2753, 0x2755, 1}, {0x2757, 0x2757, 1}, {0x2763, 0x2764, 1}, {0x2795, 0x2797, 1}, {0x27a1, 0x27b0, 15},
		{0x27bf, 0x27bf, 1}, {0x2934, 0x2935, 1}, {0x2b05, 0x2b07, 1}, {0x2b1b, 0x2b1c, 1}, {0x2b50, 0x2b55, 5},
		{0x3030, 0x303d, 13}, {0x3297, 0x3299, 2},
	},
	R32: []unicode.Range32{
		{0x1f004, 0x1f004, 1}, {0x1f0cf, 0x1f0cf, 1}, {0x1f170, 0x1f171, 1}, {0x1f17e, 0x1f17f, 1}, {0x1f18e, 0x1f18e, 1},
		{0x1f191, 0x1f19a, 1}, {0x1f201, 0x1f202, 1}, {0x1f21a, 0x1f21a, 1}, {0x1f22f, 0x1f22f, 1}, {0x1f232, 0x1f23a, 1},
		{0x1f250, 0x1f251, 1}, {0x1f300, 0x1f64f, 1}, {0x1f680, 0x1f6ff, 1}, {0x1f7e0, 0x1f7f0, 1}, {0x1f90c, 0x1f9ff, 1},
		{0x1fa70, 0x1faff, 1},
	},
	LatinOffset: 1,
}

// Whether before ends in a pictograph, with the selector or the skin tone that may follow one.
func approvalPictographEnds(before string) bool {
	r, size := utf8.DecodeLastRuneInString(before)
	if r == approvalEmojiSelector {
		r, _ = utf8.DecodeLastRuneInString(before[:len(before)-size])
	}
	return unicode.Is(approvalPictographs, r)
}

// The letters and marks that before ends in and that after starts with: the word around a joiner, up to another one.
func approvalWordAround(before string, after string) (string, string) {
	isOther := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) || approvalUntrustedEscaped(r) }
	if at := strings.LastIndexFunc(before, isOther); 0 <= at {
		_, size := utf8.DecodeRuneInString(before[at:])
		before = before[at+size:]
	}
	if at := strings.IndexFunc(after, isOther); 0 <= at {
		after = after[:at]
	}
	return before, after
}

// Whether the letter that ends word is of the same script as the one that starts next, marks apart. A word that ends
// at the joiner has no other script after it.
func approvalOneScript(word string, next string) bool {
	next = strings.TrimLeftFunc(next, unicode.IsMark)
	if next == "" {
		return true
	}
	last, _ := utf8.DecodeLastRuneInString(strings.TrimRightFunc(word, unicode.IsMark))
	first, _ := utf8.DecodeRuneInString(next)
	for _, script := range unicode.Scripts {
		if unicode.Is(script, last) {
			return unicode.Is(script, first)
		}
	}
	return false
}

// Whether a sentence keeps joiner, U+200C or U+200D or a selector, between before and after: see the file header.
func approvalProseKeeps(before string, joiner rune, after string) bool {
	switch joiner {
	case approvalTextSelector, approvalEmojiSelector:
		last, _ := utf8.DecodeLastRuneInString(before)
		if next, _ := utf8.DecodeRuneInString(after); next == approvalKeycap {
			return strings.ContainsRune("0123456789#*", last)
		}
		return unicode.Is(approvalPictographs, last)
	case approvalZeroWidthJoiner:
		if next, _ := utf8.DecodeRuneInString(after); unicode.Is(approvalPictographs, next) && approvalPictographEnds(before) {
			return true
		}
	case approvalZeroWidthNonJoiner:
	default:
		return false
	}
	start, end := approvalWordAround(before, after)
	// a word starts with its letter, never with a mark
	if first, _ := utf8.DecodeRuneInString(start); start == "" || unicode.IsMark(first) {
		return false
	}
	// idna asks for a joining letter before the joiner and takes any letter after it
	if !approvalOneScript(start, end) {
		return false
	}
	_, err := approvalJoiners.ToUnicode(start + string(joiner) + end)
	return err == nil
}

// text as sentences a person reads before a yes, its lines kept: see the file header.
func ApprovalUntrustedProse(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = approvalProseLine(line)
	}
	return approvalUntrustedJoin(lines)
}

// Escapes untrusted characters in one line of prose, keeping those that ordinary writing needs where they stand.
func approvalProseLine(line string) string {
	builder := strings.Builder{}
	start := 0
	for at, r := range line {
		if approvalUntrustedEscaped(r) && approvalProseKeeps(line[:at], r, line[at+utf8.RuneLen(r):]) {
			approvalUntrustedWrite(&builder, line[start:at])
			builder.WriteRune(r)
			start = at + utf8.RuneLen(r)
		}
	}
	approvalUntrustedWrite(&builder, line[start:])
	return builder.String()
}

// Whether a line as shown has nothing to see: spaces alone, or the empty braille pattern.
func approvalUntrustedIsEmpty(line string) bool {
	return !strings.ContainsFunc(line, func(r rune) bool { return !unicode.Is(unicode.Zs, r) && r != '\u2800' })
}

// Lines as shown under each other. The line feed that ends a third empty line in a row, or a further one, is written
// out, so that what follows stands right below.
func approvalUntrustedJoin(lines []string) string {
	builder := strings.Builder{}
	emptyCount := 0
	for i, line := range lines {
		if 0 < i {
			if approvalEmptyLinesMaxCount < emptyCount {
				approvalUntrustedWrite(&builder, "\n")
			} else {
				builder.WriteByte('\n')
			}
		}
		builder.WriteString(line)
		if approvalUntrustedIsEmpty(line) {
			emptyCount += 1
		} else {
			emptyCount = 0
		}
	}
	return builder.String()
}

// The answers of one question as ApprovalUntrustedProse has them, each on one line, its line feeds written out. See
// approvalUntrustedApart.
func ApprovalUntrustedChoices(texts []string) []string {
	shown := approvalUntrustedApart(texts, ApprovalUntrustedProse)
	for i, text := range shown {
		shown[i] = strings.ReplaceAll(text, "\n", ApprovalUntrustedText("\n"))
	}
	return shown
}

// The previews beside the answers of one question by the full rule, their lines kept. A tab that indents a line is
// drawn as two spaces, for code; past the 16th, or after the line's first character, it could push text out of sight
// and is written out. See approvalUntrustedApart.
func ApprovalUntrustedPreviews(texts []string) []string {
	return approvalUntrustedApart(texts, func(text string) string {
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			words := strings.TrimLeft(line, " \t")
			indent := strings.Replace(line[:len(line)-len(words)], "\t", "  ", approvalPreviewIndentMaxCount)
			lines[i] = ApprovalUntrustedText(indent + words)
		}
		return approvalUntrustedJoin(lines)
	})
}

// The texts as show has them. Different ones that would then look the same, by what draws nothing or by their spaces,
// each have an exact form instead, so a person can tell them apart.
func approvalUntrustedApart(texts []string, show func(text string) string) []string {
	shown := make([]string, len(texts))
	keys := make([]string, len(texts))
	alike := map[string]map[string]bool{}
	for i, text := range texts {
		shown[i] = show(text)
		keys[i] = approvalUntrustedSeen(shown[i])
		if alike[keys[i]] == nil {
			alike[keys[i]] = map[string]bool{}
		}
		alike[keys[i]][text] = true
	}
	for i, text := range texts {
		if 1 < len(alike[keys[i]]) {
			lines := strings.Split(text, "\n")
			for j, line := range lines {
				lines[j] = approvalUntrustedExactLine(line)
			}
			shown[i] = approvalUntrustedJoin(lines)
		}
	}
	return shown
}

// What a person can tell of text at a glance: nothing that draws nothing, and any spaces in a row as one.
func approvalUntrustedSeen(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
			if approvalUntrustedEscaped(r) {
				return -1
			}
			return r
		}, line)), " ")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

// line by the full rule, with each space written out too that a person could miss: at either end, after another one, or
// of another kind than the usual one.
func approvalUntrustedExactLine(line string) string {
	builder := strings.Builder{}
	start := 0
	for at, r := range line {
		// no space is a broken byte, so its length is its rune's
		next := at + utf8.RuneLen(r)
		if !unicode.Is(unicode.Zs, r) || r == ' ' && 0 < at && next < len(line) && line[at-1] != ' ' {
			continue
		}
		approvalUntrustedWrite(&builder, line[start:at])
		fmt.Fprintf(&builder, `\u{%04X}`, r)
		start = next
	}
	approvalUntrustedWrite(&builder, line[start:])
	return builder.String()
}
