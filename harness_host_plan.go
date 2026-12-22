//go:build !ios_extension && !sidecar_http

// Forecast with a bounded serial schedule generation scheme. It is a
// forecast only. Actual ready work still competes for live host leases.
package sidecar

import (
	"cmp"
	"context"
	"math"
	"slices"
	"time"
)

// All values are corrected minutes. The upper bound includes a serial
// tail, even if the simulated schedule finishes much earlier.
type HarnessHostForecast struct {
	Cores   int      `json:"cores"`
	Floor   int      `json:"floor"`
	Ceiling int      `json:"ceiling"`
	Minutes int      `json:"minutes"`
	Order   []string `json:"order"`
}

// One step's latest finish and start in an unlimited-capacity schedule.
type harnessScheduleStep struct {
	step         AgentWorkStep
	latestStart  int
	latestFinish int
}

// The first schedule uses latest start plus latest finish, followed by
// longest-first and latest-start alternatives. A tie keeps plan order.
func (self harnessScheduleStep) before(other harnessScheduleStep, pass int) bool {
	switch pass {
	case 0:
		a := uint64(self.latestStart) + uint64(self.latestFinish)
		b := uint64(other.latestStart) + uint64(other.latestFinish)
		if a != b {
			return a < b
		}
	case 1:
		if self.step.Estimate != other.step.Estimate {
			return self.step.Estimate > other.step.Estimate
		}
	default:
		if self.latestStart != other.latestStart {
			return self.latestStart < other.latestStart
		}
	}
	return self.step.Estimate > other.step.Estimate
}

// One core's committed service interval. Gaps remain available for a
// later-ranked ready step whose inputs exist sooner.
type harnessScheduleInterval struct{ start, end int }

// Fit into the first gap long enough after dependencies finish.
func harnessScheduleStart(line []harnessScheduleInterval, ready, duration int) int {
	for _, slot := range line {
		if ready <= slot.start && slot.start-ready >= duration {
			break
		}
		ready = max(ready, slot.end)
	}
	return ready
}

// Simulate a complete first pass. The graph parser checks identity,
// edges and cycles before the arithmetic below uses the plan.
func harnessSimulatePlan(plan *AgentWorkPlan, cores, passes int) (HarnessHostForecast, error) {
	graph, err := plan.Graph()
	if err != nil {
		return HarnessHostForecast{}, err
	}
	result := HarnessHostForecast{Cores: max(1, cores)}
	if len(plan.Steps) == 0 {
		return result, nil
	}
	steps := map[string]*harnessScheduleStep{}
	work := 0
	for _, step := range plan.Steps {
		if step.Estimate < 0 || step.Estimate > math.MaxInt-work {
			return result, ErrAgentToolArguments
		}
		work += step.Estimate
		steps[step.Id] = &harnessScheduleStep{step: step, latestFinish: graph.Estimate}
	}
	for i := len(graph.Lanes) - 1; i >= 0; i-- {
		for _, id := range graph.Lanes[i] {
			item := steps[id]
			item.latestStart = item.latestFinish - item.step.Estimate
			for _, parent := range item.step.After {
				steps[parent].latestFinish = min(steps[parent].latestFinish, item.latestStart)
			}
		}
	}
	share := work / result.Cores
	if work%result.Cores != 0 {
		share++
	}
	result.Floor = max(graph.Estimate, share)
	result.Ceiling = graph.Estimate + min(share, math.MaxInt-graph.Estimate)
	result.Minutes = math.MaxInt
	for pass := 0; pass < max(1, min(passes, 3)); pass++ {
		lines := make([][]harnessScheduleInterval, min(result.Cores, len(plan.Steps)))
		finish := map[string]int{}
		order := make([]string, 0, len(plan.Steps))
		elapsed := 0
		for len(order) < len(plan.Steps) {
			var next *harnessScheduleStep
			earliest := 0
			for _, step := range plan.Steps {
				if _, scheduled := finish[step.Id]; scheduled {
					continue
				}
				ready := 0
				for _, parent := range step.After {
					end, ok := finish[parent]
					if !ok {
						ready = -1
						break
					}
					ready = max(ready, end)
				}
				candidate := steps[step.Id]
				if ready >= 0 && (next == nil || candidate.before(*next, pass)) {
					next, earliest = candidate, ready
				}
			}
			if next == nil {
				return result, ErrAgentToolArguments
			}
			duration := next.step.Estimate
			selected, start := 0, math.MaxInt
			for index, line := range lines {
				if free := harnessScheduleStart(line, earliest, duration); free < start {
					selected, start = index, free
				}
			}
			slot := harnessScheduleInterval{start: start, end: start + duration}
			line := lines[selected]
			i, _ := slices.BinarySearchFunc(line, slot, func(a, b harnessScheduleInterval) int { return cmp.Compare(a.start, b.start) })
			lines[selected] = slices.Insert(line, i, slot)
			finish[next.step.Id] = slot.end
			order = append(order, next.step.Id)
			elapsed = max(elapsed, slot.end)
		}
		if elapsed < result.Minutes || result.Order == nil {
			result.Minutes, result.Order = elapsed, order
		}
	}
	return result, nil
}

// Add capacity only when the schedule improves. Stale or sleeping hosts
// and devices unable to execute enclave-only work add no cores. This
// machine is awake to ask, so the age of its own sample costs it none.
func (self *HarnessHostPool) forecast(plan *AgentWorkPlan, enclave bool) (HarnessHostForecast, error) {
	eligible := self.sourceSnapshot()
	for id, source := range eligible {
		if !source.Allowed(context.Background()) {
			delete(eligible, id)
		}
	}
	self.stateLock.Lock()
	now := self.clock.Now()
	var capacities []int
	for _, source := range eligible {
		host := self.activeHostWithLock(source)
		if host == nil {
			continue
		}
		sample := host.sample
		if !host.reachable || !host.source.Local && now.Sub(sample.At) > self.settings.MaximumAge || enclave != host.source.Enclave || !host.source.Local && host.source.launch == nil ||
			sample.Pressure || sample.Thermal == "critical" || host.source.Phone && !sample.Foreground {
			continue
		}
		cores := sample.cores(self.settings) * sample.target(self.settings)
		if cores > 0 {
			capacities = append(capacities, int(math.Ceil(min(cores, float64(len(plan.Steps))))))
		}
	}
	self.stateLock.Unlock()
	slices.Sort(capacities)
	best, err := harnessSimulatePlan(plan, 1, self.settings.FitPassCount)
	if err != nil {
		return best, err
	}
	available := 0
	for _, count := range slices.Backward(capacities) {
		trial := available + count
		candidate, err := harnessSimulatePlan(plan, trial, self.settings.FitPassCount)
		if err != nil {
			return best, err
		}
		if available == 0 || candidate.Minutes < best.Minutes {
			best, available = candidate, trial
		}
	}
	return best, nil
}

// A device lacking reports keeps its original single-device estimate.
func (self *harnessAgent) fittedMinutes(plan *AgentWorkPlan) time.Duration {
	forecast, err := self.harness.hostPool().forecast(plan, self.profile == HarnessProfileEnclave)
	if err != nil {
		return time.Duration(math.MaxInt64)
	}
	return harnessCorrectedMinutes(forecast.Minutes, 100)
}
