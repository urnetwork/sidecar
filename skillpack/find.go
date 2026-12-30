package skillpack

import (
	"cmp"
	"math"
	"slices"
)

// A skill of the person's or the Team's, or one of ours: its text as a search takes it.
type OwnSkill struct {
	Name        string
	Description string
	// Whose it is, for the words beside a result.
	Origin string

	wordCounts map[string]uint32
	length     uint32
}

func NewOwnSkill(name string, description string, origin string, text string) *OwnSkill {
	skill := &OwnSkill{Name: name, Description: description, Origin: origin, wordCounts: map[string]uint32{}}
	eachWord(text, func(word string) {
		skill.wordCounts[word] += 1
		skill.length += 1
	})
	return skill
}

// The own skill whose text has this front matter, nil for a text that isn't a skill's.
func ReadOwnSkill(name string, origin string, text string) *OwnSkill {
	description, ok := frontDescription(text)
	if !ok {
		return nil
	}
	return NewOwnSkill(name, description, origin, text)
}

// What a search found: one of Own and Library is set.
type Found struct {
	Own     *OwnSkill
	Library *Skill
	Score   float64
}

func (self *Found) Name() string {
	if self.Own != nil {
		return self.Own.Name
	}
	return self.Library.Name
}

// The skills that fit what is needed best, at most count, the person's own and the library's ranked together. pack is nil
// where the session has the library off. An own skill takes the place of the library's of its name.
func Find(words string, own []*OwnSkill, pack *Pack, count int, settings *Settings) []*Found {
	found, ownNames := []*Found{}, map[string]bool{}
	index := NewIndex(nil, settings)
	if pack != nil {
		index = pack.index
	}
	for _, skill := range own {
		ownNames[NormalName(skill.Name)] = true
		if score := index.scoreOwn(words, skill, len(own)); 0 < score {
			found = append(found, &Found{Own: skill, Score: score})
		}
	}
	if pack != nil {
		// as many more as own ones may stand in the place of
		for _, hit := range index.Search(words, count+len(own)) {
			if skill := pack.Catalog.Skills[hit.Number]; !ownNames[skill.Name] {
				found = append(found, &Found{Library: skill, Score: hit.Score})
			}
		}
	}
	slices.SortStableFunc(found, func(a *Found, b *Found) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(a.Name(), b.Name()))
	})
	return found[:min(count, len(found))]
}

// An own skill's score as if it were one more text of the index, so that it can be ranked among them. A word that no
// text of the library has is as rare as one that a single text has.
func (self *Index) scoreOwn(words string, skill *OwnSkill, ownCount int) float64 {
	score, seen := 0.0, map[string]bool{}
	textCount := float64(max(len(self.lengths), ownCount))
	meanLength := self.meanLength
	if meanLength == 0 {
		meanLength = float64(max(1, skill.length))
	}
	eachWord(words, func(word string) {
		if seen[word] {
			return
		}
		seen[word] = true
		times := float64(skill.wordCounts[word])
		if times == 0 {
			return
		}
		found := 1.0
		if at, ok := slices.BinarySearch(self.words, word); ok {
			found = float64((&indexReader{data: self.postings[self.offsets[at]:]}).number(len(self.lengths)))
		}
		rarity := math.Log(1 + (textCount-found+0.5)/(found+0.5))
		saturation, weight := self.settings.WordSaturation, self.settings.LengthWeight
		score += rarity * times * (saturation + 1) / (times + saturation*(1-weight+weight*float64(skill.length)/meanLength))
	})
	return score
}
