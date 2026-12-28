//go:build !ios_extension && !sidecar_http

// Another monthly compute plan from the next renewal (DESIGN-COMPUTE §48.6): nothing is charged when it is chosen, the
// plan in force runs to the end of the month that was paid for, and the renewal is then the chosen plan's, once and at
// its own price. Until then it can be changed again, and taken back by choosing the plan in force.
//
// Every surface asks for it in the same way: with the review that the person agreed to, whose Current says what the plan
// renews as now. api changes it only where that still holds, so of two changes at once one is refused and none is lost.
package sidecar

import (
	"errors"
	"time"
)

// Why a change from the next renewal is refused, beside the refusals of any purchase of a plan.
const (
	// Another plan renews than the one that was reviewed, or none does any more. Nothing changed.
	ComputeRefusalPlanMoved = "plan_moved"
	// A store bills the plan, so it is changed there (§48.6).
	ComputeRefusalPlanInStore = "plan_in_store"
	// Another member's card pays for the plan, who alone changes it.
	ComputeRefusalPlanPayer = "plan_payer"
)

// The plan that the next renewal is for, empty where nothing renews.
func (self *ComputePeriod) RenewsTier() string {
	switch {
	case self == nil || self.State == "ending" || self.State == "ended":
		return ""
	case self.NextTier != "":
		return self.NextTier
	}
	return self.Tier
}

// When the plan that renews next begins: what api says of one that waits, or the end of the month that was paid for.
func (self *ComputePeriod) RenewTime() time.Time {
	if self.NextTier != "" && 0 < self.NextStartMs {
		return time.UnixMilli(self.NextStartMs)
	}
	return time.UnixMilli(self.EndMs)
}

// The change that waits for the renewal, "Compute Mini starts on Jan 3, 2027", empty for none.
func (self *ComputePeriod) NextLine() string {
	if self == nil || self.NextTier == "" || self.RenewsTier() != self.NextTier {
		return ""
	}
	next, ok := ParseComputeTier(self.NextTier)
	if !ok {
		return ""
	}
	return next.Name() + " starts on " + computeDayText(self.RenewTime())
}

// A day in UTC as a person reads it, such as "Jan 2, 2006".
func computeDayText(at time.Time) string {
	return at.UTC().Format("Jan 2, 2006")
}

// What a person is shown before the change to tier from the next renewal, nil where there is none to make: no plan that a
// card pays is in force, tier renews anyway, or its price isn't known. A larger plan is sold only while plans are; a
// smaller one, and the plan in force, can always be gone back to.
func (self *ComputeTiers) ReviewAtRenewal(tier ComputeTier) *ComputeTierReview {
	if self == nil || self.Period == nil || self.Period.Market != "stripe" || self.Period.State == "ended" ||
		tier.String() == "" || tier.String() == self.Period.RenewsTier() || self.RenewalRefusal(tier) != nil {
		return nil
	}
	open := *self
	open.SalesOpen = true
	review := open.Review(tier)
	if review != nil {
		review.AtRenewal = true
	}
	return review
}

// The review that a purchase of a plan takes, for a change now or from the next renewal.
func (self *ComputeTiers) ReviewOf(args *ComputeCheckoutArgs) *ComputeTierReview {
	if args.AtRenewal {
		return self.ReviewAtRenewal(args.Tier)
	}
	return self.Review(args.Tier)
}

// Why the one who read these plans can't have tier from the next renewal, nil where they can.
func (self *ComputeTiers) RenewalRefusal(tier ComputeTier) error {
	if !self.MayBuy {
		return computeTiersRefusal(ComputeRefusalMayNotBuy)
	}
	if self.Period != nil {
		if current, ok := ParseComputeTier(self.Period.Tier); ok && tier <= current {
			return nil
		}
	}
	return self.PlanRefusal()
}

// Why the plan can't be bought or chosen as asked, at once or for the next renewal, or nil when it can.
func (self *ComputeTiers) refusalOf(args *ComputeCheckoutArgs) error {
	if args.AtRenewal {
		return self.RenewalRefusal(args.Tier)
	}
	return self.PlanRefusal()
}

// What is sent once the person agreed to the review.
func (self *ComputeTierReview) CheckoutArgs() *ComputeCheckoutArgs {
	args := &ComputeCheckoutArgs{Tier: self.Tier, AtRenewal: self.AtRenewal}
	if self.AtRenewal {
		args.RenewsTier, _ = ParseComputeTier(self.Current.RenewsTier())
	}
	return args
}

// Whether args are the ones that the review was agreed to for.
func (self *ComputeTierReview) covers(args *ComputeCheckoutArgs) bool {
	return *self.CheckoutArgs() == *args
}

// Whether the review takes a change back, so that the plan in force renews as itself.
func (self *ComputeTierReview) Keeps() bool {
	return self.AtRenewal && self.Current.NextTier != "" && self.Tier.String() == self.Current.Tier
}

// The change from the next renewal as the person is asked about it: the old plan and until when, the new one, its price
// and from when. Empty for a change now.
func (self *ComputeTierReview) AtRenewalLine() string {
	current, ok := ParseComputeTier(self.Current.Tier)
	if !self.AtRenewal || !ok {
		return ""
	}
	day, price := computeDayText(self.Current.RenewTime()), ComputeMoneyText(self.MonthNanoUsd)+" a month"
	switch next, _ := ParseComputeTier(self.Current.NextTier); {
	case self.Keeps():
		return current.Name() + " stays, at " + price + ", and renews on " + day + ". The change to " + next.Name() + " is taken back. Nothing is charged now."
	case self.Tier == current:
		return current.Name() + " doesn't end on " + day + ": it renews then, at " + price + ". Nothing is charged now."
	}
	return current.Name() + " stays until " + day + ". From then on it is " + self.Tier.Name() + " at " + price + ". Nothing is charged now."
}

// What holds once it was made, from start, which api read where the plan is billed: a renewal that was already under way
// is still the old plan's, and the next one is the new plan's.
func (self *ComputeTierReview) AtRenewalDoneLine(start time.Time) string {
	day := computeDayText(start)
	line := self.Tier.Name() + " starts on " + day + ". Nothing was charged."
	if self.Tier.String() == self.Current.Tier {
		line = self.Tier.Name() + " stays and renews on " + day + ". Nothing was charged."
	}
	if self.Current.RenewTime().Before(start.Add(-computeRenewalDayGap)) {
		line += " A renewal was already under way, so this holds from the one after it."
	}
	return line
}

// Two ends of one month may differ by some hours, and two renewals by weeks.
const computeRenewalDayGap = 7 * 24 * time.Hour

var errComputeCheckoutRenewal = errors.New("a change from the next renewal names a plan, and the one that renews now")

// Whether args name a change from the next renewal rightly, or none.
func (self *ComputeCheckoutArgs) checkRenewal() error {
	switch {
	case !self.AtRenewal && self.RenewsTier == 0:
		return nil
	case !self.AtRenewal || self.Tier == 0 || self.RenewsTier == self.Tier || self.RenewsTier != 0 && self.RenewsTier.String() == "":
		return errComputeCheckoutRenewal
	}
	return nil
}
