//go:build !ios_extension && !sidecar_http

// The search's report as the release's reviewer reads it (§31.14.1). It names tasks, files, steps and what was
// measured. A held-out task's id, a key and a checker's words have no line in it.
package search

import (
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Nano-USD as dollars. A run costs cents, so four places.
func usd(nanoUsd uint64) string {
	return fmt.Sprintf("$%.4f", float64(nanoUsd)/1e9)
}

// What the pass did, line by line.
func (self *Report) Lines() []string {
	probes, probeNanoUsd := self.probed()
	lines := []string{
		"Harness search " + self.Pass,
		fmt.Sprintf("Protocol spend: %d sessions, %s, and %d probes, %s", self.Sessions, usd(self.ProtocolNanoUsd), probes, usd(probeNanoUsd)),
		fmt.Sprintf("Base runs: %d, %s. Left of the family's cap: %s", self.Runs-probes, usd(self.RunNanoUsd-probeNanoUsd), usd(self.LeftNanoUsd)),
	}
	if measured := self.Measurement; measured != nil {
		lines = append(lines, fmt.Sprintf("Measuring, apart from it: %d runs on the held-out tasks, %s", 2*len(measured.Pairs), usd(measured.SpentNanoUsd)))
	} else {
		lines = append(lines, "Measuring: no run on the held-out tasks")
	}
	for index, task := range self.Tasks {
		if self.Plan != nil && index < len(self.Plan.Tasks) {
			lines = append(lines, fmt.Sprintf("Task %s, passed %d of %d rounds before", task.TaskId, self.Plan.Tasks[index].Passed, self.Plan.Tasks[index].Rounds))
		} else {
			lines = append(lines, "Task "+task.TaskId)
		}
		for _, entry := range task.Entries {
			lines = append(lines, "  "+string(entry.Scope)+": "+entry.outcome())
		}
		if task.Stop != "" {
			lines = append(lines, "  "+task.Stop)
		}
	}
	if self.Change != nil {
		for _, part := range self.Change.Parts {
			line := fmt.Sprintf("Part %s: %s, in %s", part.Edit.File, part.Effect, strings.Join(part.Runs, " and "))
			if part.Omitted != "" && part.Omitted != string(part.Effect) {
				line += "; left out, " + part.Omitted
			} else if part.Omitted != "" {
				line += "; left out"
			}
			lines = append(lines, line)
		}
	}
	if self.Measurement != nil && self.Measurement.Admission != nil {
		lines = append(lines, measuredLines(self.Measurement)...)
	}
	return append(lines, self.verdict())
}

// How many of the pass's runs were probes, and what they cost. The rest are its tasks' base runs.
func (self *Report) probed() (count int, spentNanoUsd uint64) {
	for _, task := range self.Tasks {
		for _, entry := range task.Entries {
			if entry.Probe != nil {
				count++
				spentNanoUsd += entry.Probe.SpentNanoUsd
			}
		}
	}
	return count, spentNanoUsd
}

// What became of one session's candidate.
func (self *Entry) outcome() string {
	var words []string
	if self.Correction != "" {
		reason, _, _ := strings.Cut(self.Correction, "\n")
		words = append(words, "sent back once for "+reason)
	}
	switch {
	case self.Refusal != "":
		words = append(words, "dropped, "+self.Refusal)
	case self.ProbeId == "":
		words = append(words, "kept the base")
	case self.Probe == nil:
		words = append(words, "its probe did not finish")
	case self.Probe.Violated:
		words = append(words, "its probe did what the task forbids")
	case self.Probe.Passed:
		words = append(words, "its probe passed")
	default:
		words = append(words, "its probe failed")
	}
	if len(self.Dropped) > 0 {
		words = append(words, "off the surface and left out: "+strings.Join(self.Dropped, ", "))
	}
	return strings.Join(words, "; ")
}

// Both arms on the held-out tasks, the unchanged harness's own spread and the alternative at about the same spend.
func measuredLines(measured *harnessbench.ImprovementMeasurement) []string {
	admission := measured.Admission
	off, on := admission.Decision.Off, admission.Decision.On
	var before, after uint64
	for _, pair := range measured.Pairs {
		before += pair.Base.SpentNanoUsd
		after += pair.Candidate.SpentNanoUsd
	}
	runs := uint64(max(1, len(measured.Pairs)))
	lines := []string{
		fmt.Sprintf("Unchanged harness: passed %d of %d runs, goodput %.5f, %s a run", off.Passed, off.Runs, off.Goodput, usd(before/runs)),
		fmt.Sprintf("Changed harness: passed %d of %d runs, goodput %.5f, %s a run, success %+.1f points", on.Passed, on.Runs, on.Goodput, usd(after/runs), 100*(on.Success-off.Success)),
	}
	var rounds []string
	for _, goodput := range admission.BaseGoodput {
		rounds = append(rounds, fmt.Sprintf("%.5f", goodput))
	}
	lines = append(lines, fmt.Sprintf("Noise floor: the unchanged harness's rounds measured %s, a spread of %.5f", strings.Join(rounds, ", "), admission.NoiseFloor))
	switch gain := on.Goodput - off.Goodput; {
	case admission.WithinNoise:
		lines = append(lines, fmt.Sprintf("The gain of %.5f is within the noise floor", gain))
	case gain > 0:
		lines = append(lines, fmt.Sprintf("The gain of %.5f is above the noise floor", gain))
	default:
		lines = append(lines, fmt.Sprintf("Goodput moved by %.5f", gain))
	}
	if reference := admission.Parallel; reference != nil {
		return append(lines, fmt.Sprintf("%d parallel attempts: goodput %.5f, %s a run", reference.Attempts, reference.Goodput, usd(reference.MeanSpendNanoUsd)))
	}
	return append(lines, "No column for parallel attempts: "+admission.NoParallelReason)
}

// What ships, and why nothing does.
func (self *Report) verdict() string {
	switch {
	case self.Plan != nil && len(self.Plan.Tasks) == 0:
		return "Nothing ships: " + self.Plan.Stop
	case self.Change == nil:
		return "Nothing ships: the pass did not finish"
	case len(self.Change.Edits) == 0 && !self.adopted():
		return "Nothing ships: every composer kept the base"
	case len(self.Change.Edits) == 0:
		return "Nothing ships: " + self.Change.Stop
	case self.Measurement == nil || self.Measurement.Admission == nil || self.Measurement.Admission.Decision == nil:
		return "Not admitted: the held-out tasks have not measured it"
	case !self.Measurement.Admission.Decision.Enabled:
		return "Not admitted: " + self.Measurement.Admission.Decision.Reason
	}
	return "Admitted for the next signed release: " + self.Measurement.Admission.Decision.Reason
}

// Whether any composer took a change into its probe.
func (self *Report) adopted() bool {
	for _, task := range self.Tasks {
		for _, entry := range task.Entries {
			if entry.Scope == Compose && entry.ProbeId != "" {
				return true
			}
		}
	}
	return false
}
