//go:build !ios_extension && !sidecar_http

// The model row a set of surface files makes (§31.10, §31.14.1). The bench's test policy and the signed policy carry
// the same row, so what a probe and the held-out tasks measured is what ships. The prompts, the tool descriptions and
// the templates have no place in a policy. They wait for a release's own manifest.
package search

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// What one set of surface files gives a model.
type ModelRow struct {
	Amplifiers sidecar.InferAmplifiers
	// Each measured setting's value, by its name in the signed row.
	Switches map[string]bool
}

// Reads files, a checked set of the surface's, as the row of a model at effort. The release says what each file is. A
// pack needs its workflow notes and examples here, as the signed one does.
func RowOf(surface *harnessbench.ImprovementSurface, files map[string]string, effort sidecar.InferEffort) (*ModelRow, error) {
	row := &ModelRow{Switches: map[string]bool{}}
	content := &sidecar.HarnessTeacherContent{Effort: effort, Examples: []string{}}
	var taught, workflow []string
	for _, file := range slices.Sorted(maps.Keys(files)) {
		part, text := surface.Editable[file], strings.TrimSpace(files[file])
		if text == "" {
			continue
		}
		switch part.Role {
		case harnessbench.ImprovementParagraph:
			taught = append(taught, text)
		case harnessbench.ImprovementWorkflow:
			workflow = append(workflow, text)
		case harnessbench.ImprovementExample:
			content.Examples = append(content.Examples, text)
		case harnessbench.ImprovementHint:
			pitfall, err := harnessbench.ParseImprovementPitfall(text)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			content.Hints = append(content.Hints, sidecar.HarnessTeacherHint{Tool: pitfall.Tool, Match: pitfall.Match, Note: pitfall.Note})
		case harnessbench.ImprovementSkill:
			_, body, _ := harnessbench.ImprovementFrontMatter(text)
			content.Skills = append(content.Skills, sidecar.HarnessTeacherSkill{Name: part.Name, WhenToRead: skillSituation(part.Name, files[part.Line]), Body: strings.TrimSpace(body)})
		case harnessbench.ImprovementSetting:
			row.Switches[part.Name] = text == "true"
		}
	}
	row.Amplifiers.TunedPrompt = strings.Join(taught, "\n\n")
	content.Workflow = strings.Join(workflow, "\n\n")
	if content.Workflow == "" && len(content.Examples)+len(content.Skills)+len(content.Hints) == 0 {
		return row, nil
	}
	encoded, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(encoded, &row.Amplifiers.TeacherPack); err != nil {
		return nil, fmt.Errorf("the teacher pack: %w", err)
	}
	return row, nil
}

// The situation a skill's line names, without the name the pack's own line starts with.
func skillSituation(name, line string) string {
	line = strings.TrimSpace(line)
	if rest, found := strings.CutPrefix(strings.TrimLeft(line, "-* `"), name); found {
		return strings.TrimLeft(rest, " `:,.-—\t")
	}
	return line
}

// Puts the row's switches in settings, nil for a model with none measured yet. A name no signed row has is an error.
func (self *ModelRow) Settings(settings *sidecar.HarnessModelSettings, effort sidecar.InferEffort, measuredOn string) (*sidecar.HarnessModelSettings, error) {
	if len(self.Switches) == 0 {
		return settings, nil
	}
	fields := map[string]any{}
	if settings != nil {
		if settings.Effort != "" && settings.Effort != effort {
			return nil, errors.New("the change was measured at another effort than the model's settings")
		}
		encoded, err := json.Marshal(settings)
		if err != nil {
			return nil, err
		}
		held := map[string]json.RawMessage{}
		if err := json.Unmarshal(encoded, &held); err != nil {
			return nil, err
		}
		for name, value := range held {
			fields[name] = value
		}
	}
	fields["measured_on"], fields["effort"] = measuredOn, effort
	for name, on := range self.Switches {
		fields[name] = on
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	next := &sidecar.HarnessModelSettings{}
	if err := json.Unmarshal(encoded, next); err != nil {
		return nil, fmt.Errorf("the change's settings: %w", err)
	}
	return next, nil
}

// Whether the surface declares a file of one of roles.
func declares(surface *harnessbench.ImprovementSurface, roles ...harnessbench.ImprovementRole) bool {
	for _, part := range surface.Editable {
		if slices.Contains(roles, part.Role) {
			return true
		}
	}
	return false
}

// Puts a change the held-out tasks admitted in model, its row as the last policy has it, and answers with the edits only
// a release's manifest can carry. A change that was not admitted, or was measured for another model, is an error and
// leaves the row alone. The policy's own builder and signers publish the row.
func (self *Pass) Propose(report *Report, measuredOn string, model *sidecar.ComputePolicyModelChange) ([]harnessbench.ImprovementEdit, error) {
	if self == nil || self.Surface == nil || model == nil || report == nil || report.Pass != self.Id {
		return nil, errors.New("no report of this pass, or no model row")
	}
	if report.Change == nil || report.Measurement == nil || report.Measurement.Admission == nil || report.Measurement.Admission.Decision == nil || len(report.Measurement.Pairs) == 0 {
		return nil, errors.New("the held-out tasks measured nothing")
	}
	admission := report.Measurement.Admission
	if !admission.Decision.Enabled || !admission.Decision.Measured {
		return nil, fmt.Errorf("the held-out tasks did not admit the change: %s", admission.Decision.Reason)
	}
	if change, err := self.Surface.ChangeHash(report.Change.Edits); err != nil || change != admission.Change {
		return nil, errors.Join(errors.New("the change is not the one measured"), err)
	}
	pins := admission.Provenance
	if model.Provider == "" || model.Provider != pins.Serving.Provider || model.Model != pins.Model || model.ProviderModelId != pins.ModelVersion {
		return nil, errors.New("the change was measured for another model")
	}
	if _, err := time.Parse(time.DateOnly, measuredOn); err != nil {
		return nil, err
	}
	checked, err := self.Surface.Check(report.Change.Edits)
	if err != nil {
		return nil, err
	}
	effort := sidecar.InferEffort(report.Measurement.Pairs[0].Candidate.Request.Effort)
	row, err := RowOf(self.Surface, checked.Files, effort)
	if err != nil {
		return nil, err
	}
	settings, err := row.Settings(model.HarnessSettings, effort, measuredOn)
	if err != nil {
		return nil, err
	}
	pack := declares(self.Surface, harnessbench.ImprovementWorkflow, harnessbench.ImprovementExample, harnessbench.ImprovementHint, harnessbench.ImprovementSkill)
	tuned := declares(self.Surface, harnessbench.ImprovementParagraph)
	if pack || tuned {
		amplifiers := sidecar.InferAmplifiers{}
		if model.Amplifiers != nil {
			amplifiers = *model.Amplifiers
		}
		if pack {
			amplifiers.TeacherPack = row.Amplifiers.TeacherPack
		}
		if tuned {
			amplifiers.TunedPrompt = row.Amplifiers.TunedPrompt
		}
		model.Amplifiers = &amplifiers
	}
	model.HarnessSettings = settings
	var manifest []harnessbench.ImprovementEdit
	for _, edit := range checked.Changes {
		switch self.Surface.Editable[edit.File].Role {
		case harnessbench.ImprovementWeakPrompt, harnessbench.ImprovementStrongPrompt, harnessbench.ImprovementDescription, harnessbench.ImprovementTemplate:
			manifest = append(manifest, edit)
		}
	}
	return manifest, nil
}
