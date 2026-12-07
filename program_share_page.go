//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// The declared-work partial for a frozen program share's signed-in graph page.

package sidecar

import (
	_ "embed"
	"html/template"
	"io"
)

const (
	programShareSmallStepCount   = 12
	programShareCompactTodoCount = 3
)

//go:embed programpage/declared_steps.html
var programShareDeclaredStepsHtml string

var programShareDeclaredStepsTemplate = template.Must(template.New("program-share-work").Funcs(template.FuncMap{
	"stateLabel": programShareWorkStateLabel,
}).Parse(programShareDeclaredStepsHtml))

// One declared step with its position in the frozen definition.
type programShareStepView struct {
	Ordinal int
	Title   string
	State   AgentWorkState
	Note    string
	Count   *AgentWorkCount
}

// The steps inside one compact, independently expandable state group.
type programShareStepGroup struct {
	State AgentWorkState
	Steps []programShareStepView
}

// The medium tier's compact layout keeps priority steps outside its disclosures.
type programShareCompactSteps struct {
	VisibleSteps []programShareStepView
	Groups       []programShareStepGroup
}

// The declaration's display fields. A compact layout is present only for the medium tier.
type programShareDeclaredStepsView struct {
	Goal      string
	OpenEnded bool
	Steps     []programShareStepView
	Compact   *programShareCompactSteps
}

// Writes the partial under the graph after the caller admits the viewer to the frozen share.
// The caller supplies the preview of those same approved archive bytes. The graph page's
// same-origin assets include the declared_steps stylesheet and focus enhancement.
func renderProgramShareDeclaredSteps(writer io.Writer, preview *agentxWorkPreview) error {
	if preview == nil || preview.declaredWork == nil {
		return nil
	}
	work := preview.declaredWork
	view := programShareDeclaredStepsView{
		Goal:      work.Goal,
		OpenEnded: work.OpenEnded,
		Steps:     make([]programShareStepView, len(work.Steps)),
	}
	for index, step := range work.Steps {
		view.Steps[index] = programShareStepView{
			Ordinal: index + 1,
			Title:   step.Title,
			State:   step.State,
			Note:    step.Note,
			Count:   step.Count,
		}
	}
	if programShareSmallStepCount < len(view.Steps) {
		view.Compact = compactProgramShareSteps(view.Steps)
	}
	return programShareDeclaredStepsTemplate.Execute(writer, view)
}

// Keeps the declaration order within the priority, next and folded rows.
func compactProgramShareSteps(steps []programShareStepView) *programShareCompactSteps {
	var prioritySteps, nextSteps []programShareStepView
	foldedSteps := make(map[AgentWorkState][]programShareStepView)
	for _, step := range steps {
		switch {
		case step.State == AgentWorkDoing || step.State == AgentWorkBlocked:
			prioritySteps = append(prioritySteps, step)
		case step.State == AgentWorkTodo && len(nextSteps) < programShareCompactTodoCount:
			nextSteps = append(nextSteps, step)
		default:
			foldedSteps[step.State] = append(foldedSteps[step.State], step)
		}
	}
	compact := &programShareCompactSteps{VisibleSteps: append(prioritySteps, nextSteps...)}
	for _, state := range [...]AgentWorkState{AgentWorkTodo, AgentWorkDone, AgentWorkFailed, AgentWorkSkipped} {
		if group := foldedSteps[state]; len(group) != 0 {
			compact.Groups = append(compact.Groups, programShareStepGroup{State: state, Steps: group})
		}
	}
	return compact
}

// Gives the frozen declaration's canonical state its visible text.
func programShareWorkStateLabel(state AgentWorkState) string {
	switch state {
	case AgentWorkTodo:
		return "To do"
	case AgentWorkDoing:
		return "Doing"
	case AgentWorkDone:
		return "Done"
	case AgentWorkFailed:
		return "Failed"
	case AgentWorkSkipped:
		return "Skipped"
	case AgentWorkBlocked:
		return "Blocked"
	default:
		return ""
	}
}
