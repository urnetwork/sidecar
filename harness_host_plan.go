//go:build !ios_extension && !sidecar_http

// Forecast with a bounded serial schedule generation scheme. It is a
// forecast only. Actual ready work still competes for live host leases.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
	step AgentWorkStep
	// It is a build or test shards, or a helper that sends commands.
	commands     bool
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

// Whether the step's work is commands, which run on fewer hosts than a step's
// helper does (§35.16): a build or test shards, or a helper that holds the
// command tool.
func (self *AgentWorkStep) runsCommands() bool {
	return self.Shards || self.width() > 1 || self.Agent != nil && slices.Contains(self.Agent.Tools, "ssh_exec")
}

// One host's cores in a simulated schedule: from each time on, how many are
// taken until the next one. The last entry always takes none.
type harnessScheduleHost struct {
	harnessForecastHost
	line []harnessScheduleUse
}

// A host's cores under its target, and what may run there: the plan's steps,
// the commands of its builds and test shards, or both.
type harnessForecastHost struct {
	cores           int
	steps, commands bool
}

// See harnessScheduleHost.
type harnessScheduleUse struct{ at, taken int }

// The whole host, free from the start.
func newHarnessScheduleHost(host harnessForecastHost) *harnessScheduleHost {
	host.cores = max(1, host.cores)
	return &harnessScheduleHost{harnessForecastHost: host, line: []harnessScheduleUse{{}}}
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
	// A time at which nothing changes is not kept, or many rounds of shards
	// would make each later look for a gap as long as all of them.
	self.line = slices.CompactFunc(self.line, func(before, after harnessScheduleUse) bool { return before.taken == after.taken })
}

// Whether the step may run there.
func (self *harnessScheduleHost) takes(item *harnessScheduleStep) bool {
	return item.commands && self.commands || !item.commands && self.steps
}

// Give the step the cores on which it ends first, and return that end. A step
// sits on one host, a smaller one than it is wide taking as much longer. The
// shards of a step go wherever a core is free, each taking the step's time.
func harnessSchedulePlace(hosts []*harnessScheduleHost, item *harnessScheduleStep, ready int) int {
	step := &item.step
	hosts = slices.DeleteFunc(slices.Clone(hosts), func(host *harnessScheduleHost) bool { return !host.takes(item) })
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
	hosts := make([]harnessForecastHost, 0, len(cores))
	for _, count := range cores {
		hosts = append(hosts, harnessForecastHost{cores: count, steps: true, commands: true})
	}
	return harnessSimulateHosts(plan, hosts, passes)
}

// The same, where some hosts take only steps or only commands. One must take
// each.
func harnessSimulateHosts(plan *AgentWorkPlan, capacity []harnessForecastHost, passes int) (HarnessHostForecast, error) {
	graph, err := plan.Graph()
	if err != nil {
		return HarnessHostForecast{}, err
	}
	result := HarnessHostForecast{}
	steps, commands := false, false
	for _, host := range capacity {
		result.Cores += max(1, host.cores)
		steps, commands = steps || host.steps, commands || host.commands
	}
	if !steps || !commands {
		return result, errors.New("a schedule needs a host")
	}
	if len(plan.Steps) == 0 {
		return result, nil
	}
	items := map[string]*harnessScheduleStep{}
	work := 0
	for _, step := range plan.Steps {
		if step.Estimate < 0 || step.Estimate > (math.MaxInt-work)/step.width() {
			return result, ErrAgentToolArguments
		}
		work += step.Estimate * step.width()
		items[step.Id] = &harnessScheduleStep{step: step, commands: step.runsCommands(), latestFinish: graph.Estimate}
	}
	for i := len(graph.Lanes) - 1; i >= 0; i-- {
		for _, id := range graph.Lanes[i] {
			item := items[id]
			item.latestStart = item.latestFinish - item.step.Estimate
			for _, parent := range item.step.After {
				items[parent].latestFinish = min(items[parent].latestFinish, item.latestStart)
			}
		}
	}
	share := harnessScheduleShare(work, result.Cores)
	result.Floor = max(graph.Estimate, share)
	result.Ceiling = graph.Estimate + min(share, math.MaxInt-graph.Estimate)
	result.Minutes = math.MaxInt
	for pass := 0; pass < max(1, min(passes, 3)); pass++ {
		var hosts []*harnessScheduleHost
		for _, host := range capacity {
			hosts = append(hosts, newHarnessScheduleHost(host))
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
				candidate := items[step.Id]
				if ready >= 0 && (next == nil || candidate.before(*next, pass)) {
					next, earliest = candidate, ready
				}
			}
			if next == nil {
				return result, ErrAgentToolArguments
			}
			end := harnessSchedulePlace(hosts, next, earliest)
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

// Whether agents here had the host report for their commands, also while the
// person's own session with it is the link in use.
func (self *HarnessHostPool) reportsForCommandsWithLock(id Id) bool {
	return slices.ContainsFunc(self.links[id], func(link HarnessHostSource) bool {
		return link.commands && link.attachment.ctx.Err() == nil
	})
}

// Add capacity only when the schedule improves. Stale or sleeping hosts
// and devices unable to execute enclave-only work add no cores. This
// machine is awake to ask, so the age of its own sample costs it none.
//
// A step runs on any host of the agent's own kind that takes helpers. A
// command doesn't: an enclave's agent runs its own where it is, and a device's
// in the enclaves that report for its commands, while places says that they
// may still go to more than one (§35.16).
func (self *HarnessHostPool) forecast(agent *harnessAgent, plan *AgentWorkPlan, enclave, places bool) (HarnessHostForecast, error) {
	eligible := self.sourceSnapshot()
	for id, source := range eligible {
		if !source.Allowed(context.Background()) {
			delete(eligible, id)
		}
	}
	self.stateLock.Lock()
	now := self.clock.Now()
	var capacity []harnessForecastHost
	// No schedule keeps more cores busy than all of its steps at once.
	wanted := 0
	for i := range plan.Steps {
		wanted += min(plan.Steps[i].width(), math.MaxInt-wanted)
	}
	for _, source := range eligible {
		host := self.activeHostWithLock(source)
		if host == nil || !host.reachable || !host.source.Local && now.Sub(host.sample.At) > self.settings.MaximumAge {
			continue
		}
		sample := host.sample
		free := !sample.Pressure && sample.Thermal != "critical" && (!host.source.Phone || sample.Foreground)
		take := harnessForecastHost{steps: free && enclave == host.source.Enclave && (host.source.Local || host.source.takesStepsOf(agent))}
		if enclave {
			// Its own host is the only one its commands have, busy or not.
			take.commands = host.source.Local
		} else {
			take.commands = places && free && host.source.Enclave && self.reportsForCommandsWithLock(source.SidecarId)
		}
		cores := sample.cores(self.settings) * sample.target(host.source.classSettings(self.settings))
		if cores > 0 && (take.steps || take.commands) {
			take.cores = int(math.Ceil(min(cores, float64(wanted))))
			capacity = append(capacity, take)
		}
	}
	self.stateLock.Unlock()
	if !slices.ContainsFunc(capacity, func(host harnessForecastHost) bool { return host.commands }) {
		// Nothing says where they will run. They count as other steps do.
		for i := range capacity {
			capacity[i].commands = true
		}
	}
	both := func(host harnessForecastHost) int {
		if host.steps && host.commands {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(capacity, func(a, b harnessForecastHost) int {
		return cmp.Or(cmp.Compare(b.cores, a.cores), cmp.Compare(both(b), both(a)))
	})
	// The largest host for each comes first, since a schedule needs both.
	var hosts []harnessForecastHost
	for _, first := range []func(harnessForecastHost) bool{
		func(host harnessForecastHost) bool { return host.steps }, func(host harnessForecastHost) bool { return host.commands },
	} {
		if slices.ContainsFunc(hosts, first) {
			continue
		}
		if i := slices.IndexFunc(capacity, first); i >= 0 {
			hosts = append(hosts, capacity[i])
			capacity = slices.Delete(capacity, i, i+1)
		} else {
			hosts = append(hosts, harnessForecastHost{cores: 1, steps: true, commands: len(capacity) == 0 && len(hosts) == 0})
		}
	}
	best, err := harnessSimulateHosts(plan, hosts, self.settings.FitPassCount)
	if err != nil {
		return best, err
	}
	for _, host := range capacity {
		trial := append(slices.Clone(hosts), host)
		candidate, err := harnessSimulateHosts(plan, trial, self.settings.FitPassCount)
		if err != nil {
			return best, err
		}
		if candidate.Minutes < best.Minutes {
			best, hosts = candidate, trial
		}
	}
	return best, nil
}

// What one more enclave would save the plan. All values but the cores are
// minutes of the simulated schedule.
type harnessEnclaveSaving struct {
	cores, before, after int
}

// Simulate the plan with the enclaves its commands run in now, and with one
// more like the largest of them. A device's agent alone asks. No answer means
// that no such enclave reports, or that one more shortens nothing.
func (self *HarnessHostPool) enclaveSaving(plan *AgentWorkPlan) (*harnessEnclaveSaving, error) {
	if self == nil || !slices.ContainsFunc(plan.Steps, func(step AgentWorkStep) bool { return step.runsCommands() }) {
		return nil, nil
	}
	eligible := self.sourceSnapshot()
	for id, source := range eligible {
		if !source.Enclave || source.Local || !source.Allowed(context.Background()) {
			delete(eligible, id)
		}
	}
	saving := &harnessEnclaveSaving{}
	// The device's own steps take one core of it, and the commands the rest.
	hosts := []harnessForecastHost{{cores: 1, steps: true}}
	largest := 0
	self.stateLock.Lock()
	now := self.clock.Now()
	for _, source := range eligible {
		host := self.activeHostWithLock(source)
		if host == nil || !host.reachable || now.Sub(host.sample.At) > self.settings.MaximumAge {
			continue
		}
		cores := int(math.Ceil(host.sample.cores(self.settings) * host.sample.target(host.source.classSettings(self.settings))))
		hosts = append(hosts, harnessForecastHost{cores: cores, commands: true})
		largest = max(largest, cores)
		saving.cores = max(saving.cores, host.sample.Physical)
	}
	self.stateLock.Unlock()
	if len(hosts) == 1 {
		return nil, nil
	}
	present, err := harnessSimulateHosts(plan, hosts, self.settings.FitPassCount)
	if err != nil {
		return nil, err
	}
	more, err := harnessSimulateHosts(plan, append(hosts, harnessForecastHost{cores: largest, commands: true}), self.settings.FitPassCount)
	if err != nil || present.Minutes <= more.Minutes {
		return nil, err
	}
	saving.before, saving.after = present.Minutes, more.Minutes
	return saving, nil
}

// What a new enclave would save the first pass, for the person who decides on
// it. The estimates are the agent's own, so an approver shows it as the
// agent's words and never as something the Harness vouches for.
func (self *harnessAgent) enclaveProposal() string {
	saving, err := self.harness.hostPool().enclaveSaving(self.remainingPass())
	if err != nil || saving == nil {
		return ""
	}
	return fmt.Sprintf("One more enclave of %d cores would shorten the first pass by about %d min, from %d to %d min, by the plan's own estimates.",
		saving.cores, saving.before-saving.after, saving.before, saving.after)
}

// A device lacking reports keeps its original single-device estimate.
func (self *harnessAgent) fittedMinutes(plan *AgentWorkPlan) time.Duration {
	forecast, err := self.forecast(plan)
	if err != nil {
		return time.Duration(math.MaxInt64)
	}
	return harnessCorrectedMinutes(forecast.Minutes, 100)
}

// The schedule of the agent's own plan on the hosts its work may take.
func (self *harnessAgent) forecast(plan *AgentWorkPlan) (HarnessHostForecast, error) {
	enclave := self.profile == HarnessProfileEnclave
	return self.harness.hostPool().forecast(self, plan, enclave, !enclave && self.placesCommands())
}
