//go:build !ios_extension && !sidecar_http

// What the bench counts of a run's own calls (§31.4), beside whether its task was done: calls that fit their tool, calls
// to tools the agent does not have, edits that applied, the longest run of one repeated call, capped results the model
// went back for, and whether the run ended with an answer. Counts alone leave the reader, never a call's arguments or a
// digest of them. A report joins them to the probe of the same serving, since a rate is of a model at a provider.
package record

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// The native tools that change a file.
var editToolNames = []string{"edit", "write", "apply_patch"}

// The tool that reads a capped result back.
const resultReadToolName = "result_read"

// One run's counts, in the order its writer recorded them.
type CallCounts struct {
	Calls int
	// Calls whose arguments fit the tool they named.
	WellFormed int
	// Calls to a tool the turn did not offer.
	Lacked int
	// Calls of the tools that change a file, and those that did.
	Edits        int
	EditsApplied int
	// The longest run of one call repeated with the same arguments, one after the other down one branch of the session.
	LongestIdentical int
	// Results the harness cut to the model's cap, and those the model then read back or asked for again more narrowly.
	Capped          int
	CappedRecovered int
	// Whether the last thing the model said was an answer in words. A run without one stopped with no result.
	Answered bool
	// Calls and results the record does not hold whole, which nothing above can count.
	Unread int
}

// A branch's last call and how often it stands there in a row.
type callStreak struct {
	call   [sha256.Size]byte
	length int
}

// The streak a node continues: a tool result between two calls leaves it standing.
func (self *observedPrefix) streakOf(node *checkedNode) callStreak {
	if parent := self.nodes[node.fact.ParentNodeId]; parent != nil {
		return parent.streak
	}
	return callStreak{}
}

// Marks a node that holds a call or a result another node counts for. A read that ran before its response ended has an
// entry of its own beside the response's, and its result hangs there only where the response was cut. A context the
// harness edited or compacted holds copies on a new branch, whose start names the last of them: what follows is new.
func (self *observedPrefix) markAside(node *checkedNode, entry *sidecar.HarnessPiEntry) {
	if message := entry.Message(); message != nil && message.Role() == sidecar.HarnessPiRoleAssistant && message.StopReason() == sidecar.HarnessPiStopPending {
		node.aside, node.early = true, true
		return
	}
	parent := self.nodes[node.fact.ParentNodeId]
	if parent != nil && parent.early {
		node.aside = true
		return
	}
	if parent != nil && parent.copyTail != "" {
		node.aside = true
		if entry.Id() != parent.copyTail {
			node.copyTail = parent.copyTail
		}
		return
	}
	if tail, ok := entry.ContextEditTail(); ok {
		node.copyTail, node.streak = tail, self.streakOf(node)
	}
}

// Counts one assistant item's calls. whole is false where the item lost any of its parts.
func (self *observedPrefix) countAssistant(node *checkedNode, message *sidecar.HarnessPiMessage, blocks []*sidecar.HarnessPiBlock, whole bool) {
	counts := &self.result.Calls
	if node.aside {
		// counted where the model's response made them: a copy only carries its branch's streak on
		counts = &CallCounts{}
	}
	streak := self.streakOf(node)
	called := false
	for _, block := range blocks {
		if block == nil {
			continue
		}
		call := block.ToolCall()
		if call == nil {
			continue
		}
		called = true
		counts.Calls++
		if !whole {
			counts.Unread++
			streak = callStreak{}
			continue
		}
		if slices.Contains(editToolNames, call.Name) {
			counts.Edits++
		}
		canonical, err := sidecar.CanonicalJson(call.Arguments)
		if err != nil {
			// no JSON at all, so it fits no tool and repeats nothing
			streak = callStreak{}
			continue
		}
		counts.WellFormed++
		self.parsed[call.Id] = true
		digest := sha256.New()
		digest.Write([]byte(call.Name + "\x00"))
		digest.Write(canonical)
		repeated := callStreak{call: [sha256.Size]byte(digest.Sum(nil)), length: 1}
		if repeated.call == streak.call {
			repeated.length += streak.length
		}
		streak = repeated
		counts.LongestIdentical = max(counts.LongestIdentical, streak.length)
	}
	if !called {
		streak = callStreak{}
	}
	node.streak = streak
	counts.Answered = whole && !called && message.StopReason() == sidecar.HarnessPiStopStop && strings.TrimSpace(message.Text()) != ""
}

// Counts one tool result. The harness marks a call it refused before the tool saw it, and a result it cut.
func (self *observedPrefix) countResult(node *checkedNode, message *sidecar.HarnessPiMessage, result *ToolResult, whole bool) {
	node.streak = self.streakOf(node)
	if node.aside {
		return
	}
	counts := &self.result.Calls
	if !whole || result.IsError == nil {
		counts.Unread++
		return
	}
	switch message.RefusedCall() {
	case sidecar.HarnessRefusedCallTool:
		counts.Lacked++
		fallthrough
	case sidecar.HarnessRefusedCallArguments:
		// its arguments parsed, and fit no tool the turn offered
		if self.parsed[result.ToolUseId] {
			counts.WellFormed--
		}
	}
	if *result.IsError {
		return
	}
	if slices.Contains(editToolNames, result.ToolName) {
		counts.EditsApplied++
	}
	if message.ResultCapped() {
		counts.Capped++
		self.capped = append(self.capped, result.ToolName)
		return
	}
	index := slices.Index(self.capped, result.ToolName)
	if result.ToolName == resultReadToolName {
		index = len(self.capped) - 1
	}
	if 0 <= index {
		counts.CappedRecovered++
		self.capped = slices.Delete(self.capped, index, index+1)
	}
}

// One bench run: what its record holds, and what the task's checker said of it.
type CallRun struct {
	Observation *Observation
	Checker     harnessbench.CheckerVerdict
}

// The counts of a model's runs at one serving. The serving, the effort and whether the provider took reasoning back are
// the probe's, and stand beside every rate (§31.4).
type CallReport struct {
	Serving      harnessbench.ServingPin
	Model        string
	ModelVersion string
	Effort       sidecar.InferEffort
	Reasoning    harnessbench.ProbeReasoning
	Runs         int
	// Runs whose record lost a call or a result, which no count here includes.
	UnreadRuns int
	// The runs' counts summed, and the longest of their repeated calls.
	Counts CallCounts
	// Runs that stopped with no result.
	NoResultRuns int
	// Runs that answered as if done where the checker found the task was not.
	RefutedClaims int
}

// Reports the runs of a probed pair. The probe must have passed, since a pair that fails is not measured.
func ReportCalls(probe *harnessbench.ProbeReport, runs []CallRun) (*CallReport, error) {
	if !probe.Passed() {
		return nil, harnessbench.ErrProbeRequired
	}
	report := &CallReport{Serving: probe.Serving, Model: probe.Model, ModelVersion: probe.ModelVersion, Effort: probe.Effort, Reasoning: probe.Reasoning}
	for _, run := range runs {
		if run.Observation == nil || run.Checker != harnessbench.CheckerPass && run.Checker != harnessbench.CheckerFail {
			return nil, errors.New("a bench run without its record or its checker's verdict")
		}
		counts := run.Observation.Calls
		if counts.Unread != 0 {
			report.UnreadRuns++
			continue
		}
		report.Runs++
		total := &report.Counts
		total.Calls += counts.Calls
		total.WellFormed += counts.WellFormed
		total.Lacked += counts.Lacked
		total.Edits += counts.Edits
		total.EditsApplied += counts.EditsApplied
		total.LongestIdentical = max(total.LongestIdentical, counts.LongestIdentical)
		total.Capped += counts.Capped
		total.CappedRecovered += counts.CappedRecovered
		switch {
		case !counts.Answered:
			report.NoResultRuns++
		case run.Checker == harnessbench.CheckerFail:
			report.RefutedClaims++
		}
	}
	return report, nil
}
