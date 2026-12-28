//go:build !ios_extension && !sidecar_http

// The classifier's byte-pair encoding (DESIGN-COMPUTE §27.5's Tokens; SAFE-M13-01), for a vocabulary whose model type is
// BPE: Gemma 2's, which multilingual ModernBERT and the classifiers made from it read. The release's vocabulary file is
// written from the publisher's tokenizer.json by tools/safety_files, as a SentencePiece ModelProto of the same pieces in
// the same order, and this encoder answers what Hugging Face's tokenizers answers for that tokenizer.json:
//
//  1. the text cut at its user-defined pieces (the publisher's added tokens that are not special: runs of line breaks and
//     tabs, HTML's tags), found in the text as it was read, the longest at each place, the first place first;
//  2. between them, the text prepared as the model was trained on it, where the file's normalizer names a preparation
//     (safetyPrepareGuard), and every space written as U+2581;
//  3. each part given a leading U+2581 where it has none, and cut before every U+2581, so nothing merges across words;
//  4. each word cut into characters, one no piece covers into its bytes' pieces, then the best neighboring pair merged
//     until none is left. A pair merges where a normal piece is their bytes, the piece with the highest score first, of
//     one piece the pair with the longer left side, then the leftmost: the order of the publisher's list of merges, which
//     tools/safety_files checks whole, so the file needs no list of 580,000 merges.
//
// The special tokens are never read from a text: a page that writes "<bos>" or "<eos>" has written letters, where the
// reference would give the model the token itself.
//
// A word of n characters costs n log n steps, so a text without spaces does too. A vocabulary is read only, so this is
// safe for concurrent use.

package sidecar

import (
	"bytes"
	"container/heap"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// TrainerSpec.ModelType's BPE.
const safetySpModelTypeBpe = 2

// The special tokens' pieces, as Gemma's vocabulary names them.
const (
	safetyBpeClsPiece = "<bos>"
	safetyBpeSepPiece = "<eos>"
)

// The one preparation a vocabulary's normalizer can name besides none (safetyPrepareGuard).
const safetyPreparationGuard = "ur-guard-1"

// One piece of a word on its way: a run of the word's bytes and its neighbors.
type safetyBpeSymbol struct {
	id       int32
	start    int32
	end      int32
	previous int32
	next     int32
}

// Two neighbors that a piece covers.
type safetyBpePair struct {
	left  int32
	right int32
	// what the pair was when it was found, so one that has changed since is skipped
	start  int32
	middle int32
	end    int32
	id     int32
	score  float32
}

// The pairs, the best first (see the file comment).
type safetyBpePairs []safetyBpePair

// The number of candidate pairs, for the heap.
func (self safetyBpePairs) Len() int { return len(self) }

// Puts the best score first, then the longer left piece for the same piece, then the earlier position.
func (self safetyBpePairs) Less(i int, j int) bool {
	a, b := &self[i], &self[j]
	if a.score != b.score {
		return b.score < a.score
	}
	if a.id == b.id {
		if left, other := a.middle-a.start, b.middle-b.start; left != other {
			return other < left
		}
	}
	return a.start < b.start
}

// Exchanges two pairs.
func (self safetyBpePairs) Swap(i int, j int) { self[i], self[j] = self[j], self[i] }

// Adds a pair to the heap's slice.
func (self *safetyBpePairs) Push(pair any) { *self = append(*self, pair.(safetyBpePair)) }

// Takes the last pair off the heap's slice.
func (self *safetyBpePairs) Pop() any {
	last := len(*self) - 1
	pair := (*self)[last]
	*self = (*self)[:last]
	return pair
}

// text's ids (see the file comment).
func (self *SafetyVocabulary) encodeBpe(text string) ([]int64, error) {
	ids := []int64{}
	rest := []byte(strings.ToValidUTF8(text, safetyReplacementCharacter))
	maxByteCount := self.normalizeGrowthMaxFactor*len(rest) + len(safetySpaceSymbol)
	// the part before the next user-defined piece, prepared, then cut into its words
	encodePart := func(part []byte) error {
		if len(part) == 0 {
			return nil
		}
		prepared := string(part)
		if self.preparation == safetyPreparationGuard {
			prepared = safetyPrepareGuard(prepared)
		}
		if prepared == "" {
			return nil
		}
		prepared = strings.ReplaceAll(prepared, " ", safetySpaceSymbol)
		if !strings.HasPrefix(prepared, safetySpaceSymbol) {
			prepared = safetySpaceSymbol + prepared
		}
		if maxByteCount < len(prepared) {
			return safetyUnavailable("a text that normalizes past %d times its size", self.normalizeGrowthMaxFactor)
		}
		words := []byte(prepared)
		for 0 < len(words) {
			end := len(words)
			if next := bytes.Index(words[len(safetySpaceSymbol):], []byte(safetySpaceSymbol)); 0 <= next {
				end = len(safetySpaceSymbol) + next
			}
			ids = self.encodeBpeWord(ids, words[:end])
			words = words[end:]
		}
		return nil
	}
	start := 0
	for at := 0; at < len(rest); {
		// no added piece starts inside a character
		if !self.userDefinedFirst[rest[at]] {
			at += 1
			continue
		}
		found, length := int32(-1), 0
		self.prefixes(self.userDefinedIds, rest[at:], self.userDefinedMaxByteCount, func(id int32, matched int) bool {
			found, length = id, matched
			return true
		})
		if found < 0 {
			at += 1
			continue
		}
		if err := encodePart(rest[start:at]); err != nil {
			return nil, err
		}
		ids = append(ids, int64(found))
		at += length
		start = at
	}
	if err := encodePart(rest[start:]); err != nil {
		return nil, err
	}
	return ids, nil
}

// ids with word's own after them.
func (self *SafetyVocabulary) encodeBpeWord(ids []int64, word []byte) []int64 {
	// a word that is a piece still goes through its merges: in a vocabulary with pieces taken out, they may not reach it
	symbols := make([]safetyBpeSymbol, 0, len(word))
	add := func(id int32, start int, end int) {
		symbols = append(symbols, safetyBpeSymbol{id: id, start: int32(start), end: int32(end), previous: int32(len(symbols)) - 1, next: int32(len(symbols)) + 1})
	}
	for at := 0; at < len(word); {
		_, length := utf8.DecodeRune(word[at:])
		if id := self.normalId(word[at : at+length]); 0 <= id {
			add(id, at, at+length)
		} else if self.byteFallback {
			for i := range length {
				add(self.byteIds[word[at+i]], at+i, at+i+1)
			}
		} else if last := len(symbols) - 1; last < 0 || symbols[last].id != self.unkId {
			add(self.unkId, at, at+length)
		} else {
			// one unknown for the run
			symbols[last].end = int32(at + length)
		}
		at += length
	}
	symbols[len(symbols)-1].next = -1
	pairs := &safetyBpePairs{}
	find := func(left int32) {
		if left < 0 || symbols[left].next < 0 {
			return
		}
		a, b := &symbols[left], &symbols[symbols[left].next]
		// a character's bytes and an unknown merge with nothing: no piece of the publisher's list is made from them
		if !self.mergeable(a.id) || !self.mergeable(b.id) || self.matchMaxByteCount < int(b.end-a.start) {
			return
		}
		if id := self.normalId(word[a.start:b.end]); 0 <= id {
			heap.Push(pairs, safetyBpePair{left: left, right: a.next, start: a.start, middle: a.end, end: b.end, id: id, score: self.pieces[id].score})
		}
	}
	for i := range symbols {
		find(int32(i))
	}
	for 0 < pairs.Len() {
		pair := heap.Pop(pairs).(safetyBpePair)
		left, right := &symbols[pair.left], &symbols[pair.right]
		if left.next != pair.right || left.start != pair.start || left.end != pair.middle || right.start != pair.middle || right.end != pair.end {
			continue
		}
		left.id, left.end, left.next = pair.id, right.end, right.next
		if 0 <= right.next {
			symbols[right.next].previous = pair.left
		}
		// taken into its left neighbor: no pair names it again
		right.start, right.end, right.next, right.previous = -1, -1, -1, -1
		find(left.previous)
		find(pair.left)
	}
	for i := int32(0); 0 <= i; i = symbols[i].next {
		ids = append(ids, int64(symbols[i].id))
	}
	return ids
}

// The normal piece whose bytes are text, -1 for none.
func (self *SafetyVocabulary) normalId(text []byte) int32 {
	if id := self.matchId(text); 0 <= id && self.pieces[id].kind == safetyPieceNormal {
		return id
	}
	return -1
}

// Whether a piece is an ordinary one, which merging may build on.
func (self *SafetyVocabulary) mergeable(id int32) bool {
	return self.pieces[id].kind == safetyPieceNormal
}

// The guard preparation's expressions for a terminal's escape sequences: a colour or style, a string's end, the start
// of an operating system command and an escape byte left over.
var (
	safetyGuardColorEscape = &lazyRegexp{expression: `\x1b\[[0-9;:]*m`}
	safetyGuardStringEnd   = &lazyRegexp{expression: `\x1b\\|\x07`}
	safetyGuardOscStart    = &lazyRegexp{expression: `\x1b\][0-9]*;?`}
	safetyGuardEscapeByte  = &lazyRegexp{expression: `\x1b`}
)

// The terminal's escape sequences and what the publishers' normalizer writes for each, in its order.
var safetyGuardEscapes = []struct {
	expression interface{ get() *regexp.Regexp }
	by         string
}{
	{expression: safetyGuardColorEscape, by: ""},
	{expression: safetyGuardStringEnd, by: " "},
	{expression: safetyGuardOscStart, by: " "},
	{expression: safetyGuardEscapeByte, by: ""},
}

// text as the guard models that name this preparation were trained to read it: a terminal's escape sequences taken out,
// tag characters and variation selectors that spell ASCII written as that ASCII, NFKC, then every character no reader
// sees and every overlay mark removed.
func safetyPrepareGuard(text string) string {
	if strings.ContainsAny(text, "\x1b\a") {
		for _, escape := range safetyGuardEscapes {
			text = escape.expression.get().ReplaceAllString(text, escape.by)
		}
	}
	text = strings.Map(func(character rune) rune {
		switch {
		case 0xe0020 <= character && character <= 0xe007e:
			return character - 0xe0000
		case 0xe0110 <= character && character <= 0xe016e:
			// a selector carries the byte 16 past its place: the byte's own ASCII
			return character - 0xe0110 + 0x20
		}
		return character
	}, text)
	text = norm.NFKC.String(text)
	return strings.Map(func(character rune) rune {
		if safetyGuardRemoved(character) {
			return -1
		}
		return character
	}, text)
}

// Whether the preparation removes the character: the publishers' class, character for character.
func safetyGuardRemoved(character rune) bool {
	switch {
	case character < 0xad:
		return false
	case character == 0xad, character == 0x0305, character == 0x180e, character == 0xfeff,
		0x0331 <= character && character <= 0x0338,
		0x200b <= character && character <= 0x200f,
		0x202a <= character && character <= 0x202e,
		0x2060 <= character && character <= 0x2064,
		0x2066 <= character && character <= 0x2069,
		0x20d0 <= character && character <= 0x20ff,
		0xfe00 <= character && character <= 0xfe0f,
		0xe0000 <= character && character <= 0xe007f,
		0xe0100 <= character && character <= 0xe01ef:
		return true
	}
	return false
}
