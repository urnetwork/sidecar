package curl

import (
	"fmt"
	"strconv"
	"strings"
)

// An address with braces and brackets, which stands for several: http://site/{a,b}/[1-9].
type pattern struct {
	pieces []*piece
}

// One part of a pattern: a text, or the words that stand at its place in turn.
type piece struct {
	words []string
	// Counts the braces and brackets, 0 for a text between them.
	number int
}

// One address of a pattern, and what stood at each of its braces and brackets.
type matched struct {
	text  string
	words []string
}

// Reads a pattern. limit is how many addresses it may stand for.
func parsePattern(text string, limit int) (*pattern, error) {
	parsed := &pattern{}
	literal := strings.Builder{}
	flush := func() {
		if 0 < literal.Len() {
			parsed.pieces = append(parsed.pieces, &piece{words: []string{literal.String()}})
			literal.Reset()
		}
	}
	number, amount := 0, 1
	for i := 0; i < len(text); {
		switch b := text[i]; {
		case b == '\\' && i+1 < len(text) && strings.IndexByte("{}[]", text[i+1]) != -1:
			literal.WriteByte(text[i+1])
			i += 2
		case b == '[' && isAddressInBrackets(text[i:]):
			end := i + strings.IndexByte(text[i:], ']') + 1
			literal.WriteString(text[i:end])
			i = end
		case b == '{' || b == '[':
			flush()
			read := readSet
			if b == '[' {
				read = readRange
			}
			words, end, problem, at := read(text, i+1, limit)
			if problem != "" {
				return nil, patternFailure(text, problem, at)
			}
			if amount *= len(words); limit < amount {
				return nil, failed(StatusBadAddress, "the pattern stands for more than %d addresses, the most that one call takes here. Make it smaller, or call curl in a loop", limit)
			}
			number++
			parsed.pieces = append(parsed.pieces, &piece{words: words, number: number})
			i = end
		case b == '}' || b == ']':
			return nil, patternFailure(text, "unmatched close brace/bracket", i+1)
		default:
			literal.WriteByte(b)
			i++
		}
	}
	flush()
	return parsed, nil
}

// Curl shows where in the address the mistake is.
func patternFailure(text string, problem string, at int) *Failure {
	if at == 0 {
		return failed(StatusBadAddress, "%s", problem)
	}
	return failed(StatusBadAddress, "%s in URL position %d:\n%s\n%s^", problem, at, text, strings.Repeat(" ", max(at-1, 1)))
}

// Whether the brackets have an IPv6 address in them, or nothing, which are no pattern.
func isAddressInBrackets(text string) bool {
	end := strings.IndexByte(text, ']')
	if end == 1 {
		return true
	}
	if end < 0 || 128 < end {
		return false
	}
	_, err := parseAddress(text[:end+1], addressRules{})
	return err == nil
}

// Reads the words of {a,b}, from after the brace on. at counts from 1.
func readSet(text string, start int, limit int) (words []string, end int, problem string, at int) {
	word := strings.Builder{}
	for i := start; i < len(text); i++ {
		switch b := text[i]; b {
		case '{', '[':
			return nil, 0, "nested brace", i + 1
		case ']':
			return nil, 0, "unexpected close bracket", i + 1
		case '}', ',':
			if b == '}' && i == start {
				return nil, 0, "empty string within braces", i + 1
			}
			words = append(words, word.String())
			word.Reset()
			if b == '}' {
				return words, i + 1, "", 0
			}
			if limit < len(words) {
				return nil, 0, "range overflow", 0
			}
		case '\\':
			if i+1 < len(text) {
				i++
			}
			word.WriteByte(text[i])
		default:
			word.WriteByte(b)
		}
	}
	return nil, 0, "unmatched brace", start
}

// Reads [1-9], [001-100:10] or [a-z:2], from after the bracket on.
func readRange(text string, start int, limit int) (words []string, end int, problem string, at int) {
	length := strings.IndexByte(text[start:], ']')
	if start == len(text) || !isLetter(text[start]) && !isDigit(text[start]) {
		return nil, 0, "bad range specification", start + 1
	}
	if length < 0 {
		return nil, 0, "bad range", len(text) + 1
	}
	end = start + length + 1
	bounds, stepText, hasStep := strings.Cut(text[start:end-1], ":")
	step := uint64(1)
	if hasStep {
		read, err := strconv.ParseUint(stepText, 10, 62)
		if err != nil {
			return nil, 0, "bad range", end + 1
		}
		step = read
	}
	fromText, toText, _ := strings.Cut(bounds, "-")
	isLetters := isLetter(text[start])
	from, to := uint64(0), uint64(0)
	if isLetters {
		if len(fromText) != 1 || len(toText) != 1 || 'z'-'a' < int(toText[0])-int(fromText[0]) {
			return nil, 0, "bad range", end + 1
		}
		from, to = uint64(fromText[0]), uint64(toText[0])
	} else {
		first, firstErr := strconv.ParseUint(fromText, 10, 62)
		last, lastErr := strconv.ParseUint(strings.TrimLeft(toText, " "), 10, 62)
		if firstErr != nil || lastErr != nil {
			return nil, 0, "bad range", end + 1
		}
		from, to = first, last
	}
	if step == 0 || to < from || from == to && step != 1 || from != to && to-from < step {
		return nil, 0, "bad range", end + 1
	}
	if uint64(limit) < (to-from)/step+1 {
		return nil, 0, fmt.Sprintf("the pattern stands for more than %d addresses, the most that one call takes here. Make it smaller, or call curl in a loop", limit), 0
	}
	width := 0
	if fromText[0] == '0' {
		width = len(fromText)
	}
	for value := from; value <= to; value += step {
		if isLetters {
			words = append(words, string(rune(value)))
		} else {
			words = append(words, fmt.Sprintf("%0*d", width, value))
		}
	}
	return words, end, "", 0
}

// Calls visit with each address, the last pattern's words changing first, until visit answers false.
func (self *pattern) each(visit func(*matched) bool) {
	places := make([]int, len(self.pieces))
	for {
		address := &matched{}
		for i, piece := range self.pieces {
			address.text += piece.words[places[i]]
			if piece.number != 0 {
				address.words = append(address.words, piece.words[places[i]])
			}
		}
		if !visit(address) {
			return
		}
		i := len(places) - 1
		for ; 0 <= i; i-- {
			if places[i]++; places[i] < len(self.pieces[i].words) {
				break
			}
			places[i] = 0
		}
		if i < 0 {
			return
		}
	}
}

// Puts a pattern's words into a file's name, at #1, #2 and so on.
func (self *matched) fill(name string) string {
	filled := strings.Builder{}
	for i := 0; i < len(name); {
		end := i + 1
		for name[i] == '#' && end < len(name) && isDigit(name[end]) {
			end++
		}
		if number, err := strconv.Atoi(name[i+1 : end]); err == nil && 0 < number && number <= len(self.words) {
			filled.WriteString(self.words[number-1])
			i = end
			continue
		}
		filled.WriteByte(name[i])
		i++
	}
	return filled.String()
}
