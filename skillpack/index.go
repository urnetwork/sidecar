package skillpack

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strings"
)

// A word index over texts by their numbers, and BM25 over it: a text ranks by how often it has the words, the rare ones
// the most, its length taken off. Read only once it is made, so safe for concurrent use.
type Index struct {
	settings *Settings
	// Each text's length in words, and their mean.
	lengths    []uint32
	meanLength float64
	// Sorted, with where each word's postings begin.
	words    []string
	offsets  []uint32
	postings []byte
}

var errIndex = errors.New("the word index doesn't read")

const indexMagic = "urskills index 1\n"

// Makes the index of texts.
func NewIndex(texts []string, settings *Settings) *Index {
	index := &Index{settings: settings, lengths: make([]uint32, len(texts))}
	wordCounts := map[string][][2]uint32{}
	for number, text := range texts {
		counts := map[string]uint32{}
		eachWord(text, func(word string) {
			counts[word] += 1
			index.lengths[number] += 1
		})
		for word, count := range counts {
			wordCounts[word] = append(wordCounts[word], [2]uint32{uint32(number), count})
		}
	}
	for word := range wordCounts {
		index.words = append(index.words, word)
	}
	slices.Sort(index.words)
	for _, word := range index.words {
		index.offsets = append(index.offsets, uint32(len(index.postings)))
		before := uint32(0)
		index.postings = binary.AppendUvarint(index.postings, uint64(len(wordCounts[word])))
		for _, posting := range wordCounts[word] {
			// texts are taken in order, so each number is past the one before
			index.postings = binary.AppendUvarint(index.postings, uint64(posting[0]-before))
			index.postings = binary.AppendUvarint(index.postings, uint64(posting[1]))
			before = posting[0]
		}
	}
	index.setMean()
	return index
}

func (self *Index) setMean() {
	total := uint64(0)
	for _, length := range self.lengths {
		total += uint64(length)
	}
	self.meanLength = float64(total) / float64(max(1, len(self.lengths)))
}

// The index's bytes, the same for the same texts.
func (self *Index) Encode() []byte {
	data := []byte(indexMagic)
	data = binary.AppendUvarint(data, uint64(len(self.lengths)))
	for _, length := range self.lengths {
		data = binary.AppendUvarint(data, uint64(length))
	}
	data = binary.AppendUvarint(data, uint64(len(self.words)))
	before, beforeOffset := "", uint32(0)
	for i, word := range self.words {
		// a word shares its start with the one before
		shared := 0
		for shared < min(len(before), len(word)) && before[shared] == word[shared] {
			shared += 1
		}
		data = binary.AppendUvarint(data, uint64(shared))
		data = binary.AppendUvarint(data, uint64(len(word)-shared))
		data = append(data, word[shared:]...)
		data = binary.AppendUvarint(data, uint64(self.offsets[i]-beforeOffset))
		before, beforeOffset = word, self.offsets[i]
	}
	data = binary.AppendUvarint(data, uint64(len(self.postings)))
	return append(data, self.postings...)
}

type indexReader struct {
	data []byte
	bad  bool
}

func (self *indexReader) number(most int) int { return int(self.wide(uint64(most))) }

// How often a text has a word, or how many it has: past what an int holds where that has 32 bits.
func (self *indexReader) count() uint32 { return uint32(self.wide(math.MaxUint32)) }

func (self *indexReader) wide(most uint64) uint64 {
	value, count := binary.Uvarint(self.data)
	if count <= 0 || most < value {
		self.bad = true
		return 0
	}
	self.data = self.data[count:]
	return value
}

func (self *indexReader) bytes(count int) []byte {
	if len(self.data) < count {
		self.bad = true
		return nil
	}
	taken := self.data[:count]
	self.data = self.data[count:]
	return taken
}

// Reads what Encode wrote. Any other bytes are refused, whatever they are.
func DecodeIndex(data []byte, settings *Settings) (*Index, error) {
	rest, ok := strings.CutPrefix(string(data[:min(len(data), len(indexMagic))]), indexMagic)
	if !ok || rest != "" {
		return nil, errIndex
	}
	reader := &indexReader{data: data[len(indexMagic):]}
	index := &Index{settings: settings}
	// nothing holds more entries than there are bytes
	for range reader.number(len(data)) {
		index.lengths = append(index.lengths, reader.count())
		if reader.bad {
			return nil, errIndex
		}
	}
	before, offset := "", 0
	for range reader.number(len(data)) {
		shared := reader.number(len(before))
		added := reader.bytes(reader.number(len(data)))
		offset += reader.number(len(data))
		// at each word: a sum of many would begin again at 0 where an int has 32 bits
		if reader.bad || len(data) < offset {
			return nil, errIndex
		}
		word := before[:shared] + string(added)
		if word <= before {
			return nil, errIndex
		}
		index.words, index.offsets = append(index.words, word), append(index.offsets, uint32(offset))
		before = word
	}
	index.postings = reader.bytes(reader.number(len(data)))
	if reader.bad || len(reader.data) != 0 || 0 < len(index.offsets) && len(index.postings) <= offset {
		return nil, errIndex
	}
	index.setMean()
	return index, nil
}

// A text a search found.
type Hit struct {
	Number int
	Score  float64
}

// The texts that fit words best, at most count, the best first.
func (self *Index) Search(words string, count int) []Hit {
	scores, seen := map[int]float64{}, map[string]bool{}
	eachWord(words, func(word string) {
		if seen[word] {
			return
		}
		seen[word] = true
		self.addScores(word, scores)
	})
	hits := make([]Hit, 0, len(scores))
	for number, score := range scores {
		hits = append(hits, Hit{Number: number, Score: score})
	}
	slices.SortFunc(hits, func(a Hit, b Hit) int {
		switch {
		case b.Score < a.Score:
			return -1
		case a.Score < b.Score:
			return 1
		}
		return a.Number - b.Number
	})
	return hits[:min(count, len(hits))]
}

func (self *Index) addScores(word string, scores map[int]float64) {
	at, ok := slices.BinarySearch(self.words, word)
	if !ok {
		return
	}
	reader := &indexReader{data: self.postings[self.offsets[at]:]}
	found := reader.number(len(self.lengths))
	textCount := float64(len(self.lengths))
	rarity := math.Log(1 + (textCount-float64(found)+0.5)/(float64(found)+0.5))
	number := 0
	for range found {
		number += reader.number(len(self.lengths))
		times := float64(reader.count())
		if reader.bad || len(self.lengths) <= number {
			return
		}
		saturation, weight := self.settings.WordSaturation, self.settings.LengthWeight
		length := float64(self.lengths[number]) / max(1, self.meanLength)
		scores[number] += rarity * times * (saturation + 1) / (times + saturation*(1-weight+weight*length))
	}
}
