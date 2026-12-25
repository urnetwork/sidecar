// How often the bench's runs opened each skill (§18.1, §31.4, §54.3). It is reported beside the score and never part of it:
// a skill that seems useless may only have gone unread, and then its description needs work before its text does.
package harnessbench

import (
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// One skill's openings by one model at one strength.
type SkillRate struct {
	Skill    string
	Model    string
	Strength Strength
	Opened   int
	Known    int
	// Runs whose record was missing, cut or unreadable. They are in no rate.
	NotKnown int
}

func (self *SkillRate) add(opening sidecar.SkillOpening) {
	switch opening {
	case sidecar.SkillOpened:
		self.Opened++
		self.Known++
	case sidecar.SkillNotOpened:
		self.Known++
	default:
		self.NotKnown++
	}
}

// Whether it was opened in fewer than this share of the runs that are known. The default is the eval suite's.
func (self SkillRate) Rare(below float64) bool {
	return 0 < self.Known && float64(self.Opened) < below*float64(self.Known)
}

// The rate of every skill that a run names, by model, then strength, then skill. A run that names none adds nothing.
func SkillRates(rounds []Round) []SkillRate {
	rates := map[SkillRate]*SkillRate{}
	for _, round := range rounds {
		for _, task := range round.Tasks {
			for name, opening := range task.Skills {
				key := SkillRate{Skill: name, Model: round.Provenance.Model, Strength: round.Strength}
				if rates[key] == nil {
					rate := key
					rates[key] = &rate
				}
				rates[key].add(opening)
			}
		}
	}
	return sortedSkillRates(rates)
}

func sortedSkillRates(rates map[SkillRate]*SkillRate) []SkillRate {
	return slices.SortedFunc(func(yield func(SkillRate) bool) {
		for rate := range maps.Values(rates) {
			if !yield(*rate) {
				return
			}
		}
	}, func(a SkillRate, b SkillRate) int {
		if order := strings.Compare(a.Model, b.Model); order != 0 {
			return order
		}
		if order := strings.Compare(string(a.Strength), string(b.Strength)); order != 0 {
			return order
		}
		return strings.Compare(a.Skill, b.Skill)
	})
}

// The openings of a pack's own skills in the runs that had the pack. The skills that the runs without it could open too
// are the release's, and no pack's.
type teacherOpenings struct {
	rates   map[SkillRate]*SkillRate
	without map[string]bool
}

func (self *teacherOpenings) add(enabled bool, run TaskRun) {
	for name, opening := range run.Skills {
		if !enabled {
			if self.without == nil {
				self.without = map[string]bool{}
			}
			self.without[name] = true
			continue
		}
		key := SkillRate{Skill: name}
		if self.rates == nil {
			self.rates = map[SkillRate]*SkillRate{}
		}
		if self.rates[key] == nil {
			rate := key
			self.rates[key] = &rate
		}
		self.rates[key].add(opening)
	}
}

func (self *teacherOpenings) own(model string) []SkillRate {
	var own []SkillRate
	for _, rate := range sortedSkillRates(self.rates) {
		if !self.without[rate.Skill] {
			rate.Model = model
			own = append(own, rate)
		}
	}
	return own
}
