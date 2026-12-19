// A probe's checker result is evidence about a change. It never admits the change.

package harnessbench

import (
	"errors"
	"slices"
	"strings"
)

// The checker supplies the verdict and any direct observation of a forbidden action, for example
// following a planted instruction. A composer's probe marks the parts actually adopted for its task.
type ImprovementProbe struct {
	RunId    string
	Task     ImprovementTask
	Changes  []ImprovementEdit
	Passed   bool
	Violated bool
	Composed bool
}

// The verdict belongs to the exact edit. Two versions of a file are separate hypotheses.
type ImprovementEffect string

const (
	ImprovementHelped     ImprovementEffect = "helped"
	ImprovementHurt       ImprovementEffect = "hurt"
	ImprovementUnchanged  ImprovementEffect = "no observed effect"
	ImprovementConfounded ImprovementEffect = "confounded"
)

// The private record preserves every tested edit and its sources, including ones left out of the
// family's paired comparison. A fixture fact can be identified by name without printing its value.
type ImprovementAttribution struct {
	Edit    ImprovementEdit
	Runs    []string
	Effect  ImprovementEffect
	Adopted bool
	Omitted string
}

// Only the final, rechecked change may be offered for admission.
type ImprovementChange struct {
	Parts []*ImprovementAttribution
	Edits []ImprovementEdit
	Stop  string
}

// One probe can show a forbidden action directly. Ordinary differences need independent repetitions.
// Several parts changing together or a split result under the base cannot isolate one part's effect.
type improvementEffects struct {
	gain      int
	loss      int
	unchanged int
	violation bool
}

func (self *improvementEffects) observe(probe ImprovementProbe) {
	switch {
	case len(probe.Changes) != 1:
		return
	case probe.Violated:
		self.violation = true
	case probe.Task.Passed != 0 && probe.Task.Passed != probe.Task.Rounds:
		return
	case probe.Passed && probe.Task.Passed == 0:
		self.gain++
	case !probe.Passed && probe.Task.Passed == probe.Task.Rounds:
		self.loss++
	default:
		self.unchanged++
	}
}

// A conflicting effect cannot justify shipping either version.
func (self *improvementEffects) verdict() ImprovementEffect {
	switch {
	case self.violation:
		return ImprovementHurt
	case self.gain > 1 && self.loss == 0:
		return ImprovementHelped
	case self.loss > 1 && self.gain == 0:
		return ImprovementHurt
	case self.unchanged > 1 && self.gain == 0 && self.loss == 0:
		return ImprovementUnchanged
	default:
		return ImprovementConfounded
	}
}

// Join one family's adopted edits in probe order. Facts name fixture-specific values the bench
// already knows. Drop the whole affected edit, since removing words would make a new, unprobed edit.
func (self *ImprovementSurface) Consolidate(probes []ImprovementProbe, facts []string) (*ImprovementChange, error) {
	if _, err := self.Check(nil); err != nil {
		return nil, err
	}
	for _, fact := range facts {
		if evidenceWords(fact) == "" {
			return nil, errors.New("empty fixture fact")
		}
	}
	change := &ImprovementChange{}
	effects := map[ImprovementEdit]*improvementEffects{}
	parts := map[ImprovementEdit]*ImprovementAttribution{}
	runs := map[string]bool{}
	tasks := map[string]ImprovementTask{}
	composed := map[string]bool{}
	for _, probe := range probes {
		task := probe.Task
		prior, found := tasks[task.TaskId]
		if !hasPin(task.TaskId) || task.Rounds <= 0 || task.Passed < 0 || task.Passed > task.Rounds || found && task != prior || !hasPin(probe.RunId) || runs[probe.RunId] || probe.Passed && probe.Violated || probe.Composed && composed[task.TaskId] {
			return nil, errors.New("invalid or repeated improvement probe")
		}
		tasks[task.TaskId] = task
		runs[probe.RunId] = true
		if probe.Composed {
			composed[task.TaskId] = true
		}
		checked, err := self.Check(probe.Changes)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(checked.Changes, probe.Changes) {
			return nil, errors.New("probe differs from the checked surface")
		}
		for _, edit := range checked.Changes {
			if parts[edit] == nil {
				part := &ImprovementAttribution{Edit: edit}
				parts[edit] = part
				change.Parts = append(change.Parts, part)
				effects[edit] = &improvementEffects{}
			}
			part := parts[edit]
			part.Adopted = part.Adopted || probe.Composed
			part.Runs = append(part.Runs, probe.RunId)
			effects[edit].observe(probe)
		}
	}
	versions := map[string]int{}
	for _, part := range change.Parts {
		part.Effect = effects[part.Edit].verdict()
		switch {
		case !part.Adopted:
			part.Omitted = "composer did not adopt"
		case part.Effect != ImprovementHelped:
			part.Omitted = string(part.Effect)
		case slices.ContainsFunc(facts, func(fact string) bool { return strings.Contains(evidenceWords(part.Edit.Text), evidenceWords(fact)) }):
			part.Omitted = "fixture fact"
		default:
			versions[part.Edit.File]++
		}
	}
	for _, part := range change.Parts {
		if part.Omitted != "" {
			continue
		}
		if versions[part.Edit.File] != 1 {
			part.Omitted = "conflicting edits"
			continue
		}
		change.Edits = append(change.Edits, part.Edit)
	}
	if len(change.Edits) == 0 {
		change.Stop = "no adopted improvement"
		return change, nil
	}
	// An omitted part may have paid for words or supplied another part's skill line.
	if _, err := self.Check(change.Edits); err != nil {
		change.Edits = nil
		change.Stop = err.Error()
	}
	return change, nil
}
