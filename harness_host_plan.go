//go:build !ios_extension && !sidecar_http

// Forecast with a bounded serial schedule generation scheme. It is a
// forecast only. Actual ready work still competes for live host leases.
package sidecar

import (
	"cmp"
	"context"
	"errors"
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

// How many cores the step keeps busy at once (§35.17).
func (self *AgentWorkStep) width() int { return max(1, self.Width) }

// One host's cores in a simulated schedule: from each time on, how many are
// taken until the next one. The last entry always takes none.
type harnessScheduleHost struct {
	cores int
	line  []harnessScheduleUse
}

// See harnessScheduleHost.
type harnessScheduleUse struct{ at, taken int }

// The whole host, free from the start.
func newHarnessScheduleHost(cores int) *harnessScheduleHost {
	return &harnessScheduleHost{cores: cores, line: []harnessScheduleUse{{}}}
}

// The first time from ready on at which width cores stay free for duration,
// gaps between earlier work included. The width is at most the host's cores.
func (self *harnessScheduleHost) start(ready, width, duration int) int {
	start := ready
	for i, next := range self.line[1:] {
		if next.at <= start {
			continue
		}
		if self.cores < self.line[i].taken+width {
			start = next.at
		} else if duration <= next.at-start {
			break
		}
	}
	return start
}

// How many cores are free the whole time from start to start plus duration.
func (self *harnessScheduleHost) free(start, duration int) int {
	free := self.cores
	for i, use := range self.line {
		if use.at < start+max(1, duration) && (i+1 == len(self.line) || start < self.line[i+1].at) {
			free = min(free, self.cores-use.taken)
		}
	}
	return free
}

// Take width cores for that time.
func (self *harnessScheduleHost) take(start, width, duration int) {
	if duration == 0 {
		return
	}
	for _, at := range []int{start, start + duration} {
		i, found := slices.BinarySearchFunc(self.line, at, func(use harnessScheduleUse, at int) int { return cmp.Compare(use.at, at) })
		if !found {
			self.line = slices.Insert(self.line, i, harnessScheduleUse{at: at, taken: self.line[i-1].taken})
		}
	}
	for i := range self.line {
		if use := &self.line[i]; start <= use.at && use.at < start+duration {
			use.taken += width
		}
	}
}

// Give the step the cores on which it ends first, and return that end. A step
// sits on one host, a smaller one than it is wide taking as much longer. The
// shards of a step go wherever a core is free, each taking the step's time.
func harnessSchedulePlace(hosts []*harnessScheduleHost, step *AgentWorkStep, ready int) int {
	if !step.Shards {
		var host *harnessScheduleHost
		width, start, duration, end := 0, 0, 0, math.MaxInt
		for _, candidate := range hosts {
			cores := min(step.width(), candidate.cores)
			minutes := harnessScheduleShare(step.Estimate*step.width(), cores)
			at := candidate.start(ready, cores, minutes)
			// Between two that end it together, the smaller keeps the larger free.
			if at+minutes < end || at+minutes == end && candidate.cores < host.cores {
				host, width, start, duration, end = candidate, cores, at, minutes, at+minutes
			}
		}
		host.take(start, width, duration)
		return end
	}
	end := ready
	for left := step.width(); left > 0; {
		var host *harnessScheduleHost
		start := math.MaxInt
		for _, candidate := range hosts {
			if at := candidate.start(ready, 1, step.Estimate); at < start {
				host, start = candidate, at
			}
		}
		count := left
		if step.Estimate > 0 {
			count = min(left, host.free(start, step.Estimate))
		}
		host.take(start, count, step.Estimate)
		left -= count
		end = max(end, start+step.Estimate)
	}
	return end
}

// The whole minutes that work core-minutes take on so many cores.
func harnessScheduleShare(work, cores int) int {
	share := work / cores
	if work%cores != 0 {
		share++
	}
	return share
}

// Simulate a complete first pass on hosts of so many cores each. The graph
// parser checks identity, edges and cycles before the arithmetic below uses
// the plan.
func harnessSimulatePlan(plan *AgentWorkPlan, cores []int, passes int) (HarnessHostForecast, error) {
	graph, err := plan.Graph()
	if err != nil {
		return HarnessHostForecast{}, err
	}
	result := HarnessHostForecast{}
	for _, count := range cores {
		result.Cores += max(1, count)
	}
	if result.Cores == 0 {
		return result, errors.New("a schedule needs a host")
	}
	if len(plan.Steps) == 0 {
		return result, nil
	}
	steps := map[string]*harnessScheduleStep{}
	work := 0
	for _, step := range plan.Steps {
		if step.Estimate < 0 || step.Estimate > (math.MaxInt-work)/step.width() {
			return result, ErrAgentToolArguments
		}
		work += step.Estimate * step.width()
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
	share := harnessScheduleShare(work, result.Cores)
	result.Floor = max(graph.Estimate, share)
	result.Ceiling = graph.Estimate + min(share, math.MaxInt-graph.Estimate)
	result.Minutes = math.MaxInt
	for pass := 0; pass < max(1, min(passes, 3)); pass++ {
		var hosts []*harnessScheduleHost
		for _, count := range cores {
			hosts = append(hosts, newHarnessScheduleHost(max(1, count)))
		}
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
			end := harnessSchedulePlace(hosts, &next.step, earliest)
			finish[next.step.Id] = end
			order = append(order, next.step.Id)
			elapsed = max(elapsed, end)
		}
		if elapsed < result.Minutes || result.Order == nil {
			result.Minutes, result.Order = elapsed, order
		}
	}
	// Graham's upper bound holds for steps of one core. A wide one can leave
	// cores idle that no other step fits.
	result.Ceiling = max(result.Ceiling, result.Minutes)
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
	// No schedule keeps more cores busy than all of its steps at once.
	wanted := 0
	for i := range plan.Steps {
		wanted += min(plan.Steps[i].width(), math.MaxInt-wanted)
	}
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
		cores := sample.cores(self.settings) * sample.target(host.source.classSettings(self.settings))
		if cores > 0 {
			capacities = append(capacities, int(math.Ceil(min(cores, float64(wanted)))))
		}
	}
	self.stateLock.Unlock()
	slices.Sort(capacities)
	best, err := harnessSimulatePlan(plan, []int{1}, self.settings.FitPassCount)
	if err != nil {
		return best, err
	}
	var hosts []int
	for _, count := range slices.Backward(capacities) {
		trial := append(slices.Clone(hosts), count)
		candidate, err := harnessSimulatePlan(plan, trial, self.settings.FitPassCount)
		if err != nil {
			return best, err
		}
		if len(hosts) == 0 || candidate.Minutes < best.Minutes {
			best, hosts = candidate, trial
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
