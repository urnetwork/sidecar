// How often each drafting model's drafts help (§54.5). The author matters as much as the method: two frontier models given
// the same runs came to 93% and 62%, so a model is suggested for drafting by this and not by its class alone.
package harnessbench

import (
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// One draft that a model wrote, and how it was measured on tasks the model hadn't seen. A nil Report is a draft that was
// given up before that, since a command in it fails or it broke a rule of its file.
type DraftingTrial struct {
	Model  string
	Report *sidecar.ProgramEvalDraftReport
}

// One model's drafts. A dropped one counts as one that didn't help, because the person paid for its session.
type DraftingRate struct {
	Model   string
	Drafts  int
	Helped  int
	Dropped int
}

// Each model's rate, the best first, and of two that are equal the one with more drafts.
func DraftingRates(trials []DraftingTrial) []DraftingRate {
	var rates []DraftingRate
	for _, trial := range trials {
		at := slices.IndexFunc(rates, func(rate DraftingRate) bool { return rate.Model == trial.Model })
		if at < 0 {
			at = len(rates)
			rates = append(rates, DraftingRate{Model: trial.Model})
		}
		rates[at].Drafts++
		switch {
		case trial.Report == nil:
			rates[at].Dropped++
		case trial.Report.ProposedRule != "":
			// only a draft that helps proposes its text
			rates[at].Helped++
		}
	}
	slices.SortFunc(rates, func(a DraftingRate, b DraftingRate) int {
		// shares of whole numbers, compared without dividing
		if order := b.Helped*a.Drafts - a.Helped*b.Drafts; order != 0 {
			return order
		}
		if order := b.Drafts - a.Drafts; order != 0 {
			return order
		}
		return strings.Compare(a.Model, b.Model)
	})
	return rates
}
