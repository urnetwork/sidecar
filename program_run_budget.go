//go:build !ios_extension && !sidecar_http

package sidecar

// Whether the budget caps any period.
func (self *HarnessBudget) asks() bool {
	return self != nil && (self.DayNanoUsd != 0 || self.MonthNanoUsd != 0 || self.RunNanoUsd != 0)
}

// The budget that asked starts with under the ceilings: a day's and a month's at most their own, a run's at most the day's,
// as a grant's is (ComputeBudgetClampGrant). A period that asks none keeps none, since the ledger's own caps hold it. It is
// a copy, nil for nil. Nil ceilings stand for a program whose agents ask no budget at all.
func (self *ProgramRunCeilings) hold(asked *HarnessBudget) *HarnessBudget {
	if asked == nil {
		return nil
	}
	held := *asked
	if self == nil {
		return &held
	}
	for _, period := range []struct {
		nanoUsd *uint64
		ceiling uint64
	}{{nanoUsd: &held.DayNanoUsd, ceiling: self.DayNanoUsd}, {nanoUsd: &held.MonthNanoUsd, ceiling: self.MonthNanoUsd}, {nanoUsd: &held.RunNanoUsd, ceiling: self.DayNanoUsd}} {
		if period.ceiling != 0 && period.ceiling < *period.nanoUsd {
			*period.nanoUsd = period.ceiling
		}
	}
	return &held
}
