//go:build !ios_extension && !sidecar_http

// The device chooses the reviewer shown on the setup card. The worker
// cannot nominate one, change a disclosure or turn a failed check off.
package sidecar

import (
	"errors"
	"math"
)

// A change of privacy label needs the person's own choice.
var ErrHarnessReviewAcknowledgment = errors.New("confirm who sees the task, the result and the evidence before using this reviewer")

// The member's review switch applies to unattended agents. Explicit choices
// are supplied by a verified setup or confirmed changes, never a child.
type harnessReviewSetup struct {
	program       bool
	schedule      bool
	standing      bool
	longRun       bool
	launched      bool
	chat          bool
	choice        *HarnessReviewer
	defaultChoice *HarnessReviewer
}

// Whether there will be a person watching this run at delivery.
func (self *harnessReviewSetup) unattended() bool {
	return self.program || self.schedule || self.standing || self.longRun || self.launched
}

// Chat, and an attended agent without an explicit switch, take no reviewer.
// A child never inherits a switch from its launch arguments.
func (self *harnessReviewSetup) reviewer() HarnessReviewer {
	if self.chat {
		return HarnessReviewer{}
	}
	if self.choice != nil && !self.launched {
		return *self.choice
	}
	if !self.unattended() {
		return HarnessReviewer{}
	}
	if self.defaultChoice != nil {
		return *self.defaultChoice
	}
	return HarnessReviewer{Model: "auto", On: true}
}

// A row of the current device's catalog after network floors, its provider
// list, grant, person allow list and the model's own limits have been applied.
// The score is the task's bench success or its projection, never price or
// cache hit rate. Acknowledgment binds the exact named offer at setup.
type harnessReviewOffer struct {
	planFamily   string
	selection    *InferCatalogResolution
	success      float64
	disclosed    bool
	acknowledged bool
	// the budget that has no room for a call to it, nil where that isn't known
	exceeded *ComputeBudgetExceededError
}

// Whether err, the check of a call to the offer, is that a budget has no room for it, which the offer keeps then.
func (self *harnessReviewOffer) lacksRoom(err error) bool {
	var refusal *InferError
	if !errors.As(err, &refusal) || refusal.Code != InferErrorInsufficientQuota || refusal.Reason != InferQuotaReasonBudget {
		return false
	}
	self.exceeded = refusal.exceeded
	return true
}

// What the reviewer sheet presents and the run holds fixed until delivery.
type harnessReviewPick struct {
	selection  *InferCatalogResolution
	sameFamily bool
}

// A smaller number is a more private route. Managed harnesses and search
// endpoints have no route here. A changed signed pin invalidates a row.
func harnessReviewPrivacy(selection *InferCatalogResolution) int {
	if selection == nil || selection.Entry == nil || selection.Name == "" {
		return 0
	}
	entry := selection.Entry
	if entry.Unavailable != "" || entry.policyModel != nil && !entry.matchesPolicyModel() {
		return 0
	}
	switch entry.Kind {
	case InferCatalogKindLocal:
		return 1
	case InferCatalogKindTee:
		if entry.modelTier() == ModelTierEnterprise {
			return 2
		}
		return 3
	case InferCatalogKindDirect, "plan":
		return harnessReviewNotPrivate
	}
	return 0
}

// The least private route, whose provider reads the work.
const harnessReviewNotPrivate = 4

// A named model takes precedence, but cannot override allow, privacy or
// acknowledgment. An unknown family cannot establish independence.
func harnessPickReviewer(model string, workers []*InferCatalogResolution, mentor *InferCatalogResolution, offers []harnessReviewOffer) (*harnessReviewPick, error) {
	if len(workers) == 0 || model == "" {
		return nil, ErrHarnessReviewUnavailable
	}
	families := map[string]bool{}
	privacy := math.MaxInt
	for _, worker := range workers {
		level := harnessReviewPrivacy(worker)
		if level == 0 {
			return nil, ErrHarnessReviewUnavailable
		}
		privacy = min(privacy, level)
		families[worker.Entry.Family] = true
	}
	if mentor != nil {
		if mentor.Entry == nil {
			return nil, ErrHarnessReviewUnavailable
		}
		families[mentor.Entry.Family] = true
	}
	var best *harnessReviewPick
	var score float64
	for _, offer := range offers {
		candidate := offer.selection
		level := harnessReviewPrivacy(candidate)
		if level == 0 || math.IsNaN(offer.success) || offer.success < 0 || offer.success > 1 {
			continue
		}
		family := candidate.Entry.Family
		if candidate.Entry.Kind == InferCatalogKindPlan && offer.planFamily != "" {
			family = offer.planFamily
		}
		overlap := families[""] || family == "" || families[family]
		if model != "auto" {
			if model != candidate.Name {
				continue
			}
			if (level > privacy || level == harnessReviewNotPrivate && !offer.disclosed) && !offer.acknowledged {
				return nil, ErrHarnessReviewAcknowledgment
			}
			return &harnessReviewPick{selection: candidate, sameFamily: overlap}, nil
		}
		if level > privacy || level == harnessReviewNotPrivate && !offer.disclosed {
			continue
		}
		if best != nil && (overlap && !best.sameFamily || overlap == best.sameFamily && (offer.success < score || offer.success == score && candidate.Name >= best.selection.Name)) {
			continue
		}
		best = &harnessReviewPick{selection: candidate, sameFamily: overlap}
		score = offer.success
	}
	if best == nil {
		return nil, ErrHarnessReviewUnavailable
	}
	return best, nil
}
