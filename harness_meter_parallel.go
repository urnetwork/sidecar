//go:build !ios_extension && !sidecar_http

// Measures the run's parallel work (§34.12). The entry agent owns the
// clocks, so work by a child still counts after that child closes.
// Overlap counts once per admitted operation, once in wall time and at
// most once in the share of wall time inside tools.

package sidecar

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// One immutable observation, with independent times for overlapping waits.
// ToolMs measures the union of tool intervals. WorkMs sums work intervals.
type HarnessParallelMeter struct {
	WallMs    int64                      `json:"wallMs"`
	WorkMs    int64                      `json:"workMs"`
	ToolMs    int64                      `json:"toolMs"`
	Waits     map[HarnessWaitCause]int64 `json:"waits,omitempty"`
	Parallel  float64                    `json:"parallel"`
	ToolShare float64                    `json:"toolShare"`
}

// The cause order used by the model's meter and the terminal.
var harnessMeterCauses = []HarnessWaitCause{
	HarnessWaitPerson, HarnessWaitApproval, HarnessWaitJob, HarnessWaitAgent, HarnessWaitProvider,
	HarnessWaitStore, HarnessWaitSession, HarnessWaitDevice, HarnessWaitKey, HarnessWaitHost,
}

// Checks only fixed cause names and nonnegative counters from stored data.
// A missing parallel meter identifies recordings made before §34.12.
func (self *HarnessParallelMeter) valid() bool {
	if self == nil {
		return true
	}
	if self.WallMs < 0 || self.WorkMs < 0 || self.ToolMs < 0 || self.WallMs < self.ToolMs {
		return false
	}
	for cause, ms := range self.Waits {
		if ms < 0 || !slices.Contains(harnessMeterCauses, cause) {
			return false
		}
	}
	measured := *self
	measured.ratios()
	return self.Parallel == measured.Parallel && self.ToolShare == measured.ToolShare
}

// Ratios describe the same rounded millisecond counts an observer can read.
func (self *HarnessParallelMeter) ratios() {
	self.Parallel, self.ToolShare = 0, 0
	if 0 < self.WallMs {
		self.Parallel = float64(self.WorkMs) / float64(self.WallMs)
		self.ToolShare = float64(self.ToolMs) / float64(self.WallMs)
	}
}

// Times on the run card and on the meter use the same units.
func harnessWaitTime(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%d ms", ms)
	}
	if ms < 60000 {
		return fmt.Sprintf("%d s", ms/1000)
	}
	return fmt.Sprintf("%d min", ms/60000)
}

// Waits appear only after a wait has accrued time. Only built-in cause
// names can reach the model, never the description of a pending action.
func (self *HarnessParallelMeter) text() string {
	total := int64(0)
	var causes []string
	for _, cause := range harnessMeterCauses {
		if ms := self.Waits[cause]; 0 < ms {
			total += min(ms, math.MaxInt64-total)
			causes = append(causes, fmt.Sprintf("%s %s", cause, harnessWaitTime(ms)))
		}
	}
	line := ""
	if 0 < total {
		line = fmt.Sprintf(" | waits %s (%s)", harnessWaitTime(total), strings.Join(causes, ", "))
	}
	return line + fmt.Sprintf(" | parallel %.1f", self.Parallel)
}

// Under the activity lock, maintain the integral of the number of operations
// doing work. Only open waits and unsettled long wait descriptions need ids.
type harnessParallelClock struct {
	observed time.Time
	work     time.Duration
	tools    agentWorkTime
	waits    map[HarnessWaitCause]time.Duration
	open     map[uint64]HarnessWaitRecord
	long     []HarnessWaitRecord
}

// Sum the work done before a change of active count. Saturate extreme
// durations so even a huge forward clock jump cannot invert the counter.
func (self *harnessParallelClock) advance(at time.Time, active int) {
	if !self.observed.Before(at) {
		return
	}
	if 0 < active && !self.observed.IsZero() {
		elapsed := at.Sub(self.observed)
		room := time.Duration(math.MaxInt64) - self.work
		if elapsed > room/time.Duration(active) {
			self.work = math.MaxInt64
		} else {
			self.work += elapsed * time.Duration(active)
		}
	}
	self.observed = at
}

// The wait becomes visible to the card before its start is published.
func (self *agentWorkActivity) openParallelWait(wait *HarnessWaitRecord) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.parallel.open == nil {
		self.parallel.open = map[uint64]HarnessWaitRecord{}
	}
	self.parallel.open[wait.Id] = *wait
}

// Keep the exact duration until presentation so many short waits count.
func (self *agentWorkActivity) closeParallelWait(wait *HarnessWaitRecord, elapsed, threshold time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.parallel.open[wait.Id]; !ok {
		return
	}
	delete(self.parallel.open, wait.Id)
	if self.parallel.waits == nil {
		self.parallel.waits = map[HarnessWaitCause]time.Duration{}
	}
	self.parallel.waits[wait.Cause] += min(time.Duration(math.MaxInt64)-self.parallel.waits[wait.Cause], elapsed)
	if elapsed > threshold {
		self.parallel.long = append(self.parallel.long, *wait)
	}
}

// A result names each completed long wait once, without replaying it on the
// next prompt. Descriptions are private display data, absent from the meter.
func (self *agentWorkActivity) resultWaits() []HarnessWaitRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	waits := self.parallel.long
	self.parallel.long = nil
	return waits
}

// A tree's counters as of one clock observation.
// Detached copies keep the rendering independent of concurrent completions.
func (self *agentWorkActivity) parallelAt(at, started time.Time, previous *HarnessParallelMeter) *HarnessParallelMeter {
	self.stateLock.Lock()
	at = self.observeWithLock(at)
	clock := &self.parallel
	active := self.clock.active
	clock.advance(at, active)
	meter := &HarnessParallelMeter{WorkMs: clock.work.Milliseconds(), ToolMs: clock.tools.duration(at).Milliseconds()}
	if !started.IsZero() {
		meter.WallMs = max(int64(0), at.Sub(started).Milliseconds())
	}
	waits := map[HarnessWaitCause]time.Duration{}
	for cause, total := range clock.waits {
		waits[cause] = total
	}
	for _, wait := range clock.open {
		if wait.within {
			continue
		}
		elapsed := max(time.Duration(0), at.Sub(wait.Started))
		waits[wait.Cause] += min(time.Duration(math.MaxInt64)-waits[wait.Cause], elapsed)
	}
	self.stateLock.Unlock()
	if previous != nil {
		meter.WallMs = max(meter.WallMs, previous.WallMs)
		meter.WorkMs += min(previous.WorkMs, math.MaxInt64-meter.WorkMs)
		meter.ToolMs += min(previous.ToolMs, math.MaxInt64-meter.ToolMs)
	}
	meter.ToolMs = min(meter.WallMs, meter.ToolMs)
	for _, cause := range harnessMeterCauses {
		ms := waits[cause].Milliseconds()
		if previous != nil {
			ms += min(previous.Waits[cause], math.MaxInt64-ms)
		}
		if 0 < ms {
			if meter.Waits == nil {
				meter.Waits = map[HarnessWaitCause]int64{}
			}
			meter.Waits[cause] = ms
		}
	}
	meter.ratios()
	return meter
}

// Entry and children use the same run origin and the same reopened counters.
func (self *harnessAgent) parallelMeter(at time.Time) *HarnessParallelMeter {
	entry := self.workEntryAgent()
	entry.stateLock.Lock()
	started, previous := entry.meter.started, entry.meter.previous
	entry.stateLock.Unlock()
	return entry.workActivity.parallelAt(at, started, previous)
}

// The parallel counters on a usage event, including tool-free turns.
func (self *HarnessEvent) ParallelMeter() *HarnessParallelMeter {
	meter := &HarnessParallelMeter{}
	if self.Type != HarnessEventUsage || !self.Decode("parallel", meter) || !meter.valid() {
		return nil
	}
	return meter
}

// The run's parallel counters as this message was made: a tool result's turn meter holds them, and so does the usage of a
// response that called no tool, which no result follows.
func (self *HarnessPiMessage) ParallelMeter() *HarnessParallelMeter {
	var meter *HarnessParallelMeter
	if turn := self.TurnMeter(); turn != nil {
		meter = turn.Parallel
	} else if self.Role() == HarnessPiRoleAssistant {
		if response := harnessResponseUsageOf(self); response != nil {
			meter = response.Parallel
		}
	}
	if !meter.valid() {
		return nil
	}
	return meter
}

// Use one stable card order even when several agents started waits on the
// same clock tick.
func compareHarnessWaits(a, b HarnessWaitRecord) int {
	if order := a.Started.Compare(b.Started); order != 0 {
		return order
	}
	return cmp.Compare(a.Id, b.Id)
}

// A person opening the entry sees all of its agents. A view opened on an
// individual child remains confined to that child's activity.
func (self *Harness) RunActivity(agentId, runId Id) (AgentWorkActivity, error) {
	entry, err := self.workAgent(agentId, runId)
	if err != nil {
		return AgentWorkActivity{}, err
	}
	if entry.parent != nil {
		return self.WorkActivity(agentId, runId)
	}
	self.stateLock.Lock()
	var agents []*harnessAgent
	for _, agent := range self.agents {
		if agent.workEntryAgent() == entry {
			agents = append(agents, agent)
		}
	}
	self.stateLock.Unlock()
	at := self.clock.Now()
	var members []AgentWorkMember
	for _, agent := range agents {
		member, _, _ := agent.workMember(at)
		members = append(members, member)
	}
	return ProjectAgentWorkRun(runId, agentId, members, nil).AgentWorkActivity, nil
}

// A local view can recover the entry's counters even if it missed the usage
// event. A stale agent/run pair cannot select another run.
func (self *Harness) ParallelMeter(agentId, runId Id) (*HarnessParallelMeter, error) {
	entry, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	if entry.parent != nil {
		return nil, nil
	}
	entry.stateLock.Lock()
	started := !entry.meter.started.IsZero()
	entry.stateLock.Unlock()
	if !started {
		return nil, nil
	}
	return entry.parallelMeter(self.clock.Now()), nil
}

// The authorized run state sent to a device recovering a gap in its event
// stream. The activity, counters and cards are sampled independently.
type HarnessRunActivity struct {
	Deadline *HarnessDeadline      `json:"deadline,omitempty"`
	Activity *AgentWorkActivity    `json:"activity,omitempty"`
	Parallel *HarnessParallelMeter `json:"parallel,omitempty"`
	Parked   []*HarnessParkedCall  `json:"parked,omitempty"`
	Jobs     []HarnessRunningJob   `json:"jobs,omitempty"`
}

// A job still attached to the run. Private tool details are absent.
type HarnessRunningJob struct {
	Id       string `json:"job"`
	Revision uint64 `json:"revision"`
	Tool     string `json:"tool"`
	Call     string `json:"call"`
	Status   string `json:"status"`
	Output   string `json:"output,omitempty"`
}

// Snapshot the last published revisions, without invoking a tool's output
// reader under the jobs lock.
func (self *harnessJobs) running() []HarnessRunningJob {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var jobs []HarnessRunningJob
	for id, job := range self.idJobs {
		if job.result == nil && job.revision != 0 {
			jobs = append(jobs, HarnessRunningJob{Id: id, Revision: job.revision, Tool: job.call.Name, Call: job.call.Id,
				Status: job.lastStatus, Output: job.lastOutput})
		}
	}
	slices.SortFunc(jobs, func(a, b HarnessRunningJob) int { return cmp.Compare(a.Id, b.Id) })
	return jobs
}

// Recover only an admitted local agent's state. Remote callers must check
// the person's view authorization before serializing the snapshot.
func (self *Harness) RunActivityState(agentId, runId Id) (*HarnessRunActivity, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	activity, err := self.RunActivity(agentId, runId)
	if err != nil {
		return nil, err
	}
	meter, err := self.ParallelMeter(agentId, runId)
	if err != nil {
		return nil, err
	}
	deadline, _ := self.Deadline(agentId, runId)
	return &HarnessRunActivity{Deadline: deadline, Activity: &activity, Parallel: meter, Parked: self.ParkedCalls(runId), Jobs: agent.jobs.running()}, nil
}
