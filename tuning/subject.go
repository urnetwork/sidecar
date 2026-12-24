//go:build !ios_extension && !sidecar_http

package tuning

import (
	"maps"
	"time"

	"github.com/urnetwork/sidecar"
)

// How a run's cost is counted for the comparison.
type Counting string

const (
	// What was charged.
	CountCharged Counting = "charged"
	// A person's own key: tokens at the plan's fixed weights, so a result says nothing of the price they entered, while
	// the estimate, the spending and the limit are money at that price.
	CountEntered Counting = "entered"
	// Tokens at fixed weights, since a plan charges nothing for a call.
	CountWeights Counting = "weights"
	// Time, since a local model costs nothing else.
	CountTime Counting = "time"
)

// Prices per million tokens, in nano-USD.
type Price struct {
	Input  int64 `json:"input"`
	Cached int64 `json:"cached"`
	Output int64 `json:"output"`
}

// The model a tuning measures and the release's side of the comparison, read from the catalog at its start. A tuning
// goes on only while the catalog still gives the same one.
type Subject struct {
	Model    string                   `json:"model"`
	Provider string                   `json:"provider"`
	Kind     sidecar.InferCatalogKind `json:"kind"`
	// Empty in a file that is sent for a model of a person's own key.
	Pin      string                  `json:"pin,omitempty"`
	Base     string                  `json:"base"`
	Strength sidecar.HarnessStrength `json:"strength"`
	// The efforts to try from low up, and the one the release runs the model at.
	Efforts       []sidecar.InferEffort `json:"efforts"`
	ReleaseEffort sidecar.InferEffort   `json:"release_effort"`
	// The groups to try at each effort.
	Groups map[sidecar.InferEffort][]Group `json:"groups"`
	// Each effort's full model name, on this computer only.
	Names    map[sidecar.InferEffort]string `json:"names,omitempty"`
	Counting Counting                       `json:"counting"`
	// Nil where nothing is charged or no price is known. All 0 for a server of the person's own that they said costs
	// nothing. What a person entered stays on their device, and no agent reads it.
	Price *Price `json:"price,omitempty"`
	// What each field does in this Harness.
	Revisions map[string]int `json:"revisions"`
}

// A group of switches tried together (sidecar.HarnessTunedGroup).
type Group struct {
	Name     string                       `json:"name"`
	Settings sidecar.HarnessTunedSettings `json:"settings"`
}

// The subject an entry of the catalog makes.
func NewSubject(entry *sidecar.InferCatalogEntry) *Subject {
	subject := &Subject{Model: sidecar.HarnessTunedModel(entry), Provider: entry.Provider, Kind: entry.Kind, Pin: sidecar.HarnessTunedPin(entry),
		Base: sidecar.HarnessTunedBase(entry), Strength: sidecar.HarnessStrengthStrong, Efforts: sidecar.HarnessTunedEfforts(entry),
		ReleaseEffort: entry.DefaultEffort, Groups: map[sidecar.InferEffort][]Group{}, Names: map[sidecar.InferEffort]string{}, Counting: CountCharged,
		Revisions: sidecar.HarnessTunedRevisions()}
	if entry.HarnessStrength == sidecar.HarnessStrengthWeak {
		subject.Strength = sidecar.HarnessStrengthWeak
	}
	for _, effort := range subject.Efforts {
		subject.Names[effort] = entry.Name(effort)
		for _, group := range sidecar.HarnessTunedGroups(entry, effort) {
			subject.Groups[effort] = append(subject.Groups[effort], Group(group))
		}
	}
	switch entry.Kind {
	case sidecar.InferCatalogKindPlan:
		subject.Counting = CountWeights
	case sidecar.InferCatalogKindLocal:
		subject.Counting = CountTime
	case sidecar.InferCatalogKindKey:
		subject.Counting = CountEntered
		if entry.Key != nil && entry.Key.Price != nil {
			subject.Price = enteredPrice(entry.Key.Price)
		}
	default:
		if entry.Remote != nil {
			subject.Price = &Price{Input: entry.Remote.InputNanoUsdPerMillion, Cached: entry.Remote.CachedInputNanoUsdPerMillion, Output: entry.Remote.OutputNanoUsdPerMillion}
		}
	}
	return subject
}

// The price a person entered as an estimate counts it: fresh input is written to the cache where that is dearer, and a
// model that is free up to a length of input is counted beyond it.
func enteredPrice(entered *sidecar.ProviderKeyPrice) *Price {
	price := &Price{Input: max(entered.InputNanoUsdPerMillion, entered.CacheWriteNanoUsdPerMillion), Cached: entered.CacheReadNanoUsdPerMillion,
		Output: entered.OutputNanoUsdPerMillion}
	if above := entered.Above; above != nil && *price == (Price{}) {
		price = &Price{Input: max(above.InputNanoUsdPerMillion, above.CacheWriteNanoUsdPerMillion), Cached: above.CacheReadNanoUsdPerMillion,
			Output: above.OutputNanoUsdPerMillion}
	}
	return price
}

// Whether what a run measures is still the same. A price may change: the limit counts what is charged, and both sides
// of a comparison are played in the same minutes. Calls that cost nothing before and now do are another matter, since a
// limit in runs holds no money.
func (self *Subject) same(other *Subject) bool {
	return self.Pin == other.Pin && self.Base == other.Base && maps.Equal(self.Revisions, other.Revisions) && (self.Charged() || !other.Charged())
}

// Whether a call is paid for one by one, so the limit is money. Else it is a number of runs.
func (self *Subject) Charged() bool {
	return self.Counting == CountCharged || self.Counting == CountEntered && (self.Price == nil || *self.Price != Price{})
}

// Whether a call takes nothing from the person: no money, and nothing of a plan's limits.
func (self *Subject) free() bool {
	return self.Counting == CountTime || self.Counting == CountEntered && !self.Charged()
}

// Whether a limit in money can be kept: nothing is charged, or somebody knows how much.
func (self *Subject) priceKnown() bool {
	return !self.Charged() || self.Price != nil && (0 < self.Price.Input || 0 < self.Price.Output)
}

// The runs at once.
func (self *Subject) concurrent(settings *Settings) int {
	switch self.Counting {
	case CountWeights:
		return settings.PlanConcurrentCount
	case CountTime:
		return settings.LocalConcurrentCount
	}
	return settings.ConcurrentCount
}

// Tokens at the subject's price, a write to the cache as fresh input. 0 where no price is known.
func (self *Subject) priced(input uint64, cached uint64, output uint64) uint64 {
	if self.Price == nil {
		return 0
	}
	fresh := input - min(cached, input)
	return (fresh*uint64(max(self.Price.Input, 0)) + cached*uint64(max(self.Price.Cached, 0)) + output*uint64(max(self.Price.Output, 0))) / 1_000_000
}

// What a run was charged.
func (self *Subject) charge(usage *sidecar.HarnessTrialUsage) uint64 {
	if usage.ChargeNanoUsd != 0 {
		return usage.ChargeNanoUsd
	}
	// the charge came without its amount
	return self.priced(usage.InputTokens, usage.CachedTokens, usage.OutputTokens)
}

// What a run counts as in the comparison, never zero.
func (self *Subject) cost(usage *sidecar.HarnessTrialUsage, elapsed time.Duration) uint64 {
	cost := uint64(0)
	switch self.Counting {
	case CountWeights, CountEntered:
		// in thousandths of a fresh token
		fresh := usage.InputTokens - min(usage.CachedTokens+usage.CacheWriteTokens, usage.InputTokens)
		cost = fresh*1000 + usage.CachedTokens*100 + usage.CacheWriteTokens*1250 + usage.OutputTokens*5000
	case CountTime:
		cost = uint64(max(elapsed, 0))
	default:
		cost = self.charge(usage)
	}
	return max(cost, 1)
}
