//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// The declared-work partial for a frozen program share's signed-in graph page.

package sidecar

import (
	"crypto/sha256"
	_ "embed"
	"html/template"
	"io"

	"github.com/urnetwork/sidecar/protocol"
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

// The graph handler must admit the viewer and supply the current verified share record.
// Bind the preview to the exact compressed bytes that record names before writing any HTML.
func renderProgramShareDeclaredSteps(writer io.Writer, share *protocol.ProgramShareBody, input io.Reader, settings *ProgramSettings) error {
	preview, err := readProgramShareFrozenPreview(share, input, settings)
	if err != nil {
		return err
	}
	return renderProgramShareDeclaredStepsOf(writer, preview, settings)
}

// Reads input as the frozen archive share names, refusing it unless its size and SHA-256 are exactly the record's and
// the record is not revoked: the one read behind the declared steps and the share page's graph (program_share_graph.go).
func readProgramShareFrozenPreview(share *protocol.ProgramShareBody, input io.Reader, settings *ProgramSettings) (*agentxWorkPreview, error) {
	const mismatch = agentxRefusal("frozen share archive")
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if share == nil || share.RevokedMillis != 0 || input == nil || len(share.AgentxSha256) != sha256.Size ||
		share.AgentxSize == 0 || settings.CompressedMaxByteCount <= 0 || share.AgentxSize > uint64(settings.CompressedMaxByteCount) {
		return nil, mismatch
	}
	digest := [sha256.Size]byte(share.AgentxSha256)
	archive := &agentxByteLimit{reader: input, remaining: int64(share.AgentxSize), refusal: mismatch}
	// a shared import's file is its reference alone (DESIGN-COMPUTE §43.5), which the page shows as the program it describes
	read, err := readAgentxForReview(archive, settings, nil, true)
	if err != nil {
		return nil, err
	}
	if read.reference != nil {
		read.definition = read.reference.program(Id{})
	}
	preview := agentxWorkPreviewOf(read)
	if archive.remaining != 0 || preview.archive.sourceSha256 != digest {
		return nil, mismatch
	}
	return preview, nil
}

// Writes a bound preview's declared steps (readProgramShareFrozenPreview), nothing for an archive that declares none.
func renderProgramShareDeclaredStepsOf(writer io.Writer, preview *agentxWorkPreview, settings *ProgramSettings) error {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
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
	if settings.ShareStepListMaxCount < len(view.Steps) {
		view.Compact = compactProgramShareSteps(view.Steps, settings.ShareCompactTodoCount)
	}
	return programShareDeclaredStepsTemplate.Execute(writer, view)
}

// Keeps the declaration order within the priority, next and folded rows.
func compactProgramShareSteps(steps []programShareStepView, todoCount int) *programShareCompactSteps {
	var prioritySteps, nextSteps []programShareStepView
	foldedSteps := make(map[AgentWorkState][]programShareStepView)
	for _, step := range steps {
		switch {
		case step.State == AgentWorkDoing || step.State == AgentWorkBlocked:
			prioritySteps = append(prioritySteps, step)
		case step.State == AgentWorkTodo && len(nextSteps) < todoCount:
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
