//go:build !ios_extension

// A text of our own without the secrets in it (DESIGN-COMPUTE §31.5): what a tool says beside its result, as the lines that an
// edit changed. SecretMatcher.MatchesDecoded reads JSON and refuses what doesn't decode, and a plain text with a backslash
// in it is none. A quoted line of a settings file has one before each quotation mark, so such an answer was dropped whole,
// without a word, as if it held a secret.
//
// Here the text is read as each of its readers may read it: as it stands, as a string in JSON, with its escapes undone, once
// and again as long as there are any, for a quoted line of a file that holds JSON in JSON, and with its lines put together,
// for a value that goes over two of them. What reads as a secret in one of these is traced back to where it stands, and that
// alone gives way to the redactor's marker. The rest stays, and the reader is told. A text that still doesn't pass, or that
// can't be read to its end, isn't shown, and the reader is told that too.
//
// What it can't know: a value without a form of its own, as a password, that goes on in the next line though nothing says so,
// neither a sign nor a quotation mark that is open. Its first half is taken out, and the second stays.

package sidecar

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// How often a text's escapes are undone. One with more of them in each other isn't shown.
	secretTextEscapeCount = 8
	// How often what was found is taken out, and the rest read again.
	secretTextCutCount = 32
	// The longest text that is read, and how many bytes all of its readings and checks may have together. No answer waits for
	// more, and one that would need it isn't shown.
	secretTextByteCount     = 256 << 10
	secretTextReadByteCount = 8 << 20

	secretTextTakenOut = " taken out of this, where [REDACTED:...] stands"
	secretTextUntold   = "The rest isn't shown: it reads as if it held a secret, and which part of it is one can't be told"
	secretTextUnread   = "The rest isn't shown: whether it holds a secret can't be checked now"
)

// text as it may be shown, "" for not at all, and what its reader has to know of that, "" where it is whole.
func (self *SecretMatcher) TextWithout(text string) (shown string, note string) {
	matches := func(data []byte) bool { return self.Matches(data) || self.MatchesDecoded(data) }
	return (&secretTextReader{matches: matches, isCredential: self.MatchesCredential}).without(text)
}

// Takes the secrets out of a text by a network's own checks.
type secretTextReader struct {
	// Of a whole result, in JSON.
	matches func(data []byte) bool
	// Of any text.
	isCredential func(text []byte) bool

	// How much was read so far.
	byteCount int
}

// Whether count more bytes may be read, and counts them where they may.
func (self *secretTextReader) mayRead(count int) bool {
	if secretTextReadByteCount-self.byteCount < count {
		return false
	}
	self.byteCount += count
	return true
}

// SecretMatcher.TextWithout.
func (self *secretTextReader) without(text string) (shown string, note string) {
	if secretTextByteCount < len(text) {
		return "", secretTextUnread
	}
	count := 0
	for range secretTextCutCount {
		found, foundCount, isRead := self.found([]byte(text))
		if !isRead {
			return "", secretTextUnread
		}
		if foundCount == 0 {
			// what the answer's own check would refuse, with all else that is in it
			quoted, err := json.Marshal(text)
			switch {
			case err != nil || !self.mayRead(len(quoted)):
				return "", secretTextUnread
			case self.matches(quoted):
				return "", secretTextUntold
			case count == 0:
				return text, ""
			case count == 1:
				return text, "1 secret was" + secretTextTakenOut
			}
			return text, strconv.Itoa(count) + " secrets were" + secretTextTakenOut
		}
		count += foundCount
		text = string(applyRedactMatches([]byte(text), found, func(match RedactMatch) string { return "[REDACTED:" + match.Rule + "]" }))
	}
	return "", secretTextUnread
}

// A text as one of its readers reads it, and where in the text itself each byte of that begins and ends.
type secretReading struct {
	text     []byte
	from, to []int
}

// Takes in text, whose every byte stands at from to to of the text itself.
func (self *secretReading) add(text []byte, from int, to int) {
	for _, one := range text {
		self.text, self.from, self.to = append(self.text, one), append(self.from, from), append(self.to, to)
	}
}

// text[start:end] of other as it stands there.
func (self *secretReading) addOf(other *secretReading, start int, end int) {
	self.text = append(self.text, other.text[start:end]...)
	self.from, self.to = append(self.from, other.from[start:end]...), append(self.to, other.to[start:end]...)
}

// The parts of the text itself that text[start:end] was read from, each as a match of rule.
func (self *secretReading) parts(rule string, start int, end int) []RedactMatch {
	parts := []RedactMatch{}
	for i := start; i < end; i += 1 {
		if last := len(parts) - 1; 0 <= last && self.from[i] <= parts[last].End {
			parts[last].End = max(parts[last].End, self.to[i])
			continue
		}
		parts = append(parts, RedactMatch{Rule: rule, Start: self.from[i], End: self.to[i]})
	}
	return parts
}

// The secrets of the first reading of text that has any, each in the parts that it stands in, sorted and apart, and how many
// they are. isRead is false where not every reading could be made.
func (self *secretTextReader) found(text []byte) (found []RedactMatch, count int, isRead bool) {
	reading := &secretReading{}
	for i := range text {
		reading.add(text[i:i+1], i, i+1)
	}
	isRead = true
	take := func(reading *secretReading, matches []RedactMatch) {
		for _, match := range matches {
			found, count = append(found, reading.parts(match.Rule, match.Start, match.End)...), count+1
		}
	}
	// each says whether the readings end with it
	of := func(reading *secretReading, withGeneric bool) bool {
		if isRead = self.mayRead(len(reading.text)); !isRead {
			return true
		}
		var spans []RedactMatch
		if spans, isRead = self.credentials(reading.text); !isRead {
			return true
		}
		take(reading, spans)
		matches, _ := redactMatchesIn(reading.text, false, withGeneric, nil)
		take(reading, matches)
		return count != 0
	}
	ofPairs := func(reading *secretReading, end *regexp.Regexp) bool {
		pairs, seams := reading.pairs(end)
		if isRead = self.mayRead(2 * len(pairs.text)); !isRead {
			return true
		}
		take(pairs, secretSplitMatches(pairs.text, seams))
		return count != 0
	}
	// a reading that says nothing new isn't read again
	ofOther := func(other *secretReading, withGeneric bool) bool {
		return len(other.text) != len(reading.text) && of(other, withGeneric)
	}
	bare, framed := secretLineEndPattern(), secretFramedEndPattern()
	defer func() { found = secretTextApart(found) }()
	for range secretTextEscapeCount {
		// a value over two lines first, since the half of it on the first one may read as a whole one
		if ofPairs(reading, bare) || ofPairs(reading, framed) || of(reading, true) || ofOther(reading.joined(bare), false) || ofOther(reading.joined(framed), false) || ofOther(reading.quoted(), true) {
			return found, count, isRead
		}
		next, isChanged := reading.unescaped()
		if !isChanged {
			return found, count, true
		}
		reading = next
	}
	return found, count, false
}

// Matches that may meet, sorted, with those that do as one.
func secretTextApart(matches []RedactMatch) []RedactMatch {
	slices.SortFunc(matches, func(a RedactMatch, b RedactMatch) int { return a.Start - b.Start })
	apart := []RedactMatch{}
	for _, match := range matches {
		if last := len(apart) - 1; 0 <= last && match.Start < apart[last].End {
			apart[last].End = max(apart[last].End, match.End)
			continue
		}
		apart = append(apart, match)
	}
	return apart
}

// Where the credentials stand in text: of each the shortest beginning that has it, from the end of the last one on, and that
// one's shortest end. It is looked for near by first, since what has to be read grows with the way to it.
func (self *secretTextReader) credentials(text []byte) (spans []RedactMatch, isRead bool) {
	isRead = true
	holds := func(part []byte) bool {
		isRead = isRead && self.mayRead(len(part))
		return isRead && self.isCredential(part)
	}
	for from := 0; holds(text[from:]); {
		rest := text[from:]
		size := min(64, len(rest))
		for size < len(rest) && !holds(rest[:size]) {
			size = min(2*size, len(rest))
		}
		end := sort.Search(size, func(at int) bool { return holds(rest[:at]) })
		for size = min(64, end); size < end && !holds(rest[end-size:end]); {
			size = min(2*size, end)
		}
		start := end - size + max(sort.Search(size, func(at int) bool { return !holds(rest[end-size+at : end]) })-1, 0)
		spans = append(spans, RedactMatch{Rule: SecretMatchCredential, Start: from + start, End: from + end})
		from += end
	}
	return spans, isRead
}

// The reading with each escape as what it stands for, once.
func (self *secretReading) unescaped() (next *secretReading, isChanged bool) {
	next = &secretReading{}
	for at := 0; at < len(self.text); {
		if means, size := secretEscape(self.text[at:]); size != 0 {
			next.add(means, self.from[at], self.to[at+size-1])
			at, isChanged = at+size, true
			continue
		}
		next.addOf(self, at, at+1)
		at += 1
	}
	return next, isChanged
}

// What the escape that text begins with means, as JSON, Go and a shell's $” write them, and how long it is, 0 for none.
func secretEscape(text []byte) (means []byte, size int) {
	if len(text) < 2 || text[0] != '\\' {
		return nil, 0
	}
	number := func(from int, count int, base int) (rune, bool) {
		if len(text) < from+count {
			return 0, false
		}
		value, err := strconv.ParseUint(string(text[from:from+count]), base, 32)
		return rune(value), err == nil && value <= unicode.MaxRune
	}
	switch one := text[1]; one {
	case '"', '\'', '\\', '/', '`':
		return []byte{one}, 2
	case 'a', 'b', 'f', 'n', 'r', 't', 'v':
		return []byte{map[byte]byte{'a': '\a', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v'}[one]}, 2
	case 'x':
		if value, ok := number(2, 2, 16); ok {
			return []byte{byte(value)}, 4
		}
	case 'u':
		value, ok := number(2, 4, 16)
		if !ok {
			return nil, 0
		}
		if utf16.IsSurrogate(value) && bytes.HasPrefix(text[6:], []byte(`\u`)) {
			if second, ok := number(8, 4, 16); ok {
				if both := utf16.DecodeRune(value, second); both != unicode.ReplacementChar {
					return utf8.AppendRune(nil, both), 12
				}
			}
		}
		return utf8.AppendRune(nil, value), 6
	case 'U':
		if value, ok := number(2, 8, 16); ok {
			return utf8.AppendRune(nil, value), 10
		}
	case '0', '1', '2', '3':
		if value, ok := number(1, 3, 8); ok {
			return []byte{byte(value)}, 4
		}
	}
	return nil, 0
}

// The reading as a string of JSON, in which a rule may find what it doesn't find in the text.
func (self *secretReading) quoted() *secretReading {
	next := &secretReading{}
	for at := 0; at < len(self.text); {
		_, size := utf8.DecodeRune(self.text[at:])
		written, err := json.Marshal(string(self.text[at : at+size]))
		if err != nil {
			written = []byte(`" "`)
		}
		next.add(written[1:len(written)-1], self.from[at], self.to[at+size-1])
		at += size
	}
	return next
}

// Where one line goes on in the next, with nothing but the break, a shell's sign for it and the white space behind it.
var secretLineEndPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\\?\r?\n[ \t]*`) })

// The same with what stands around it: the quotation marks, a sign that puts two texts together, and what an answer of ours has
// before a line, its number or its file. A key may have such a sign itself, as base64 has +, so the lines are read both ways.
var secretFramedEndPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile("[ \\t]*[\"'`]?[ \\t]*[+\\\\.&]?[ \\t]*\\r?\\n[ \\t]*(?:>[ \\t]*)?(?:[^\\s\"'`]*:\\d+[ \\t]+|\\d+[ \\t]*[-+|:]?[ \\t]+)?[\"'`]?")
})

// The reading with all of its lines put together.
func (self *secretReading) joined(ends *regexp.Regexp) *secretReading {
	next, at := &secretReading{}, 0
	for _, end := range ends.FindAllIndex(self.text, -1) {
		next.addOf(self, at, end[0])
		at = end[1]
	}
	next.addOf(self, at, len(self.text))
	return next
}

// Where two lines meet in pairs, and whether the first one says that it goes on: by a sign, or by a quotation mark that is open.
type secretSeam struct {
	at     int
	isOpen bool
}

// The reading with each line put together with the next one alone, for a value that ends where a line does.
func (self *secretReading) pairs(lineEnds *regexp.Regexp) (next *secretReading, seams []secretSeam) {
	next = &secretReading{}
	ends, at := lineEnds.FindAllIndex(self.text, -1), 0
	for i, end := range ends {
		until := len(self.text)
		if i+1 < len(ends) {
			until = ends[i+1][0]
		}
		next.addOf(self, at, end[0])
		first, _, _ := bytes.Cut(self.text[end[0]:end[1]], []byte{'\n'})
		seams = append(seams, secretSeam{at: len(next.text), isOpen: bytes.ContainsAny(first, `+\`) || (bytes.Count(self.text[at:end[0]], []byte{'"'})+bytes.Count(first, []byte{'"'}))%2 == 1})
		next.addOf(self, end[1], until)
		next.add([]byte{'\n'}, self.from[end[0]], self.from[end[0]])
		at = end[1]
	}
	return next, seams
}

// The secrets that go over a seam of text. Where the first line doesn't say that it goes on, only what has the form of a token
// is one, and not a whole token with the next line's first word behind it.
func secretSplitMatches(text []byte, seams []secretSeam) []RedactMatch {
	split := []RedactMatch{}
	for _, withGeneric := range []bool{true, false} {
		if !slices.ContainsFunc(seams, func(seam secretSeam) bool { return seam.isOpen == withGeneric }) {
			continue
		}
		matches, _ := redactMatchesIn(text, false, withGeneric, nil)
		for _, match := range matches {
			for _, seam := range seams {
				if seam.isOpen != withGeneric || seam.at <= match.Start || match.End <= seam.at {
					continue
				}
				if !seam.isOpen && secretIsWord(text[seam.at:match.End]) {
					if whole, _ := redactMatchesIn(text[match.Start:seam.at], false, false, nil); len(whole) != 0 {
						continue
					}
				}
				split = append(split, match)
			}
		}
	}
	return split
}

// Whether text is a word as people write one: letters, and no big one but the first.
func secretIsWord(text []byte) bool {
	for i, one := range string(text) {
		if !unicode.IsLetter(one) || i != 0 && unicode.IsUpper(one) {
			return false
		}
	}
	return true
}
