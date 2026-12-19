//go:build !ios_extension && !sidecar_http

// Signed cache limits and priors, §50.6, §50.9, QD-2131.
package sidecar

import "time"

// The owner's limit on linkage across two runs of one program.
// A missing or zero limit allows no such linkage.
type ComputePolicyCache struct {
	BurstSeconds uint32                    `json:"burst_seconds"`
	Priors       []ComputePolicyCachePrior `json:"priors,omitempty"`
}

// The expected number of uses may exceed the number of observations.
// Wait returns, in contrast, are a probability.
type ComputePolicyCachePrior struct {
	TaskType     string `json:"task_type"`
	Observations uint64 `json:"observations"`
	LongUses     uint64 `json:"long_uses"`
	WaitReturns  uint64 `json:"wait_returns"`
}

// Treat an excessive cap or an ambiguous prior as an invalid policy.
func (self *ComputePolicyCache) valid() bool {
	if self == nil {
		return true
	}
	if time.Duration(self.BurstSeconds)*time.Second > 30*time.Minute {
		return false
	}
	seen := map[string]bool{}
	for _, row := range self.Priors {
		task := InferBenchCache{TaskType: row.TaskType, Strength: "strong", InputTokens: 1}
		if !task.Valid() || seen[row.TaskType] || row.Observations == 0 || row.WaitReturns > row.Observations {
			return false
		}
		seen[row.TaskType] = true
	}
	return true
}

// No prediction is made for a task the policy did not measure.
func (self *ComputePolicy) cachePrior(now time.Time, task string, wait bool) inferCacheFrequency {
	if self != nil && self.Cache != nil && self.Current(now) {
		for _, row := range self.Cache.Priors {
			if row.TaskType == task {
				uses := row.LongUses
				if wait {
					uses = row.WaitReturns
				}
				return inferCacheFrequency{uses: uses, observations: row.Observations}
			}
		}
	}
	return inferCacheFrequency{}
}

// The reader is deployed first. Apply the same publication hold to a
// policy built here, an unchanged reissue and a document built elsewhere.
func (self *ComputePolicyBuilder) checkCachePublication(policy *ComputePolicy) error {
	if policy.Cache != nil && !self.settings.CacheSignable {
		return computePolicyBuildError(errComputePolicyBuildFormat, "cache before every release in use reads it (CacheSignable)")
	}
	return nil
}
