//go:build !ios_extension && !sidecar_http

// The model's §34.12 controls come from the admitted settings snapshot.
// They can suppress optional mechanisms but cannot add slots, turn on a
// disabled host feature or remove a required approval.
package sidecar

import (
	"math"
	"slices"
	"time"
)

// First-token p95 by effort for one pinned provider and model. A missing
// band keeps the router's configured fallback. Value fields keep copies of
// a catalog row, a running agent and the signed record independent.
type InferEffortTimings struct {
	Off     InferFirstTokenTimes `json:"off,omitzero"`
	Minimal InferFirstTokenTimes `json:"minimal,omitzero"`
	Low     InferFirstTokenTimes `json:"low,omitzero"`
	Medium  InferFirstTokenTimes `json:"medium,omitzero"`
	High    InferFirstTokenTimes `json:"high,omitzero"`
	Xhigh   InferFirstTokenTimes `json:"xhigh,omitzero"`
	Max     InferFirstTokenTimes `json:"max,omitzero"`
}

// The band table for an exact provider effort. A missing effort never
// borrows the measurements of a different one.
func (self *InferEffortTimings) For(effort InferEffort) *InferFirstTokenTimes {
	switch effort {
	case InferEffortOff:
		return &self.Off
	case InferEffortMinimal:
		return &self.Minimal
	case InferEffortLow:
		return &self.Low
	case InferEffortMedium:
		return &self.Medium
	case InferEffortHigh:
		return &self.High
	case InferEffortXhigh:
		return &self.Xhigh
	case InferEffortMax:
		return &self.Max
	}
	return nil
}

// Check each duration range and, when the provider is known, every effort.
func (self *InferEffortTimings) valid(efforts []InferEffort) bool {
	for _, effort := range []InferEffort{InferEffortOff, InferEffortMinimal, InferEffortLow, InferEffortMedium, InferEffortHigh, InferEffortXhigh, InferEffortMax} {
		row := self.For(effort)
		if *row == (InferFirstTokenTimes{}) {
			continue
		}
		if efforts != nil && !slices.Contains(efforts, effort) {
			return false
		}
		for _, ms := range []int64{row.Under8K, row.Under32K, row.Through128K, row.Over128K} {
			if ms < 0 || ms > math.MaxInt64/int64(time.Millisecond) {
				return false
			}
		}
	}
	return true
}

// The device's count and foreground limits apply even to a measured on.
// A polling model may keep its calls foreground for longer.
func (self *HarnessSettings) parallelFor(controls HarnessModelSettings) *HarnessSettings {
	if controls.Jobs == HarnessSwitchDefault && controls.JobForegroundMs == 0 {
		return self
	}
	settings := *self
	if !controls.Jobs.enabled(true) {
		settings.JobForegroundLimit = 0
	} else if settings.JobForegroundLimit > 0 {
		settings.JobForegroundLimit = max(settings.JobForegroundLimit, time.Duration(controls.JobForegroundMs)*time.Millisecond)
	}
	return &settings
}

// Whether both the device and the model offer jobs.
func (self *HarnessSettings) jobsEnabled() bool {
	return 0 < self.JobForegroundLimit && 0 < self.JobConcurrentCount
}

// An invocation, including a parked one, obeys the settings of its owner.
func (self *harnessAgent) jobsEnabled() bool {
	return self.harness.settings.jobsEnabled() && self.controls.Jobs.enabled(true)
}

// The loop never reserves jobs for a model that was measured without them.
func harnessJobControl(name string) bool {
	return name == HarnessToolJobWait || name == HarnessToolJobRead || name == HarnessToolJobStop
}

// A disabled job mechanism exposes the tool's native schema.
func (self *harnessToolSet) schema(tool HarnessTool) []byte {
	if self.noJobs {
		return tool.Schema()
	}
	return harnessJobSchema(tool)
}
