//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The declared-work partial for a frozen program share's signed-in graph page.

package sidecar

import (
	"crypto/sha256"
	"io"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
)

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
// A shared import's archive is its reference alone (§29.11), so its preview has no definition.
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
	content, err := readAgentxForReview(archive, settings, nil, true)
	if err != nil {
		return nil, err
	}
	if archive.remaining != 0 || content.sourceSha256 != digest {
		return nil, mismatch
	}
	if content.reference != nil {
		return &agentxWorkPreview{archive: content}, nil
	}
	return agentxWorkPreviewOf(content), nil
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
	page := &htmlPage{}
	page.declaredSteps(&view)
	_, err := io.WriteString(writer, page.String())
	return err
}

// The declared steps' section: the goal, then every step in one list, and for a wide list the compact layout beside it,
// which stays hidden without the page's script.
func (self *htmlPage) declaredSteps(view *programShareDeclaredStepsView) {
	self.markup(`<section class="program-share-work" aria-labelledby="program-share-work-heading">
  <h2 id="program-share-work-heading">Declared steps</h2>
  <p class="program-share-work__goal"><bdi>`)
	self.text(view.Goal)
	self.markup("</bdi></p>\n")
	if view.OpenEnded {
		self.markup("  <p class=\"program-share-work__kind\">Open-ended</p>\n")
	}
	if len(view.Steps) == 0 {
		self.markup("  <p>No steps declared</p>\n</section>\n")
		return
	}
	if view.Compact == nil {
		self.markup(`  <ol class="program-share-work__list">`)
	} else {
		self.markup(`  <ol class="program-share-work__list program-share-work__list--wide">`)
	}
	self.declaredStepRows(view.Steps)
	self.markup("</ol>\n")
	if view.Compact != nil {
		self.markup("  <div class=\"program-share-work__compact\" hidden>\n")
		if len(view.Compact.VisibleSteps) != 0 {
			self.markup(`    <ol class="program-share-work__list">`)
			self.declaredStepRows(view.Compact.VisibleSteps)
			self.markup("</ol>\n")
		}
		for _, group := range view.Compact.Groups {
			self.markup("    <details class=\"program-share-work__group\">\n      <summary>")
			self.text(programShareWorkStateLabel(group.State))
			self.markup(" (")
			self.text(strconv.Itoa(len(group.Steps)))
			self.markup(")</summary>\n      <ol class=\"program-share-work__list\">")
			self.declaredStepRows(group.Steps)
			self.markup("</ol>\n    </details>\n")
		}
		self.markup("  </div>\n")
	}
	self.markup("</section>\n")
}

// One list's steps, each with its own number, since a compact list leaves some out.
func (self *htmlPage) declaredStepRows(steps []programShareStepView) {
	for _, step := range steps {
		self.markup(`<li value="`)
		self.text(strconv.Itoa(step.Ordinal))
		self.markup(`" class="program-share-work__step" tabindex="-1">
  <div class="program-share-work__line">
    <bdi class="program-share-work__title">`)
		self.text(step.Title)
		self.markup("</bdi>\n    <span class=\"program-share-work__state\">")
		self.text(programShareWorkStateLabel(step.State))
		self.markup("</span>\n  </div>\n")
		if step.Count != nil {
			self.markup("  <p class=\"program-share-work__count\">")
			self.text(strconv.FormatInt(step.Count.Done, 10))
			self.markup(" of ")
			self.text(strconv.FormatInt(step.Count.Total, 10))
			self.textIn(" <bdi>", step.Count.Unit, "</bdi>")
			self.markup("</p>\n")
		}
		self.textIn("  <p class=\"program-share-work__note\"><bdi>", step.Note, "</bdi></p>\n")
		self.markup("</li>")
	}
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
