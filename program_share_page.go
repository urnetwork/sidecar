//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The declared-work partial for a frozen program share's signed-in graph page, and the writer of that page's markup. A
// Mac's app serves these pages too, and the apps link no template package, which would keep every exported method in
// them (DESIGN.md §18.10): the markup is written here, and each text goes in escaped.

package sidecar

import (
	"crypto/sha256"
	"html"
	"io"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The markup of a page, where a text of a person's or an import's is text and never markup.
type programPageMarkup struct {
	strings.Builder
}

// Writes markup, each %s of which takes the next of texts, escaped as an element's text and a quoted attribute need it.
// markup is the source's own and never a text that came from elsewhere.
func (self *programPageMarkup) put(markup string, texts ...string) {
	for _, text := range texts {
		before, after, _ := strings.Cut(markup, "%s")
		self.WriteString(before)
		self.WriteString(html.EscapeString(text))
		markup = after
	}
	self.WriteString(markup)
}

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
	var markup programPageMarkup
	markup.putDeclaredSteps(&view)
	_, err := io.WriteString(writer, markup.String())
	return err
}

// The section of the declared steps: the goal, and the steps whole. The medium tier has the compact layout beside them,
// which the page's script shows in their place.
func (self *programPageMarkup) putDeclaredSteps(view *programShareDeclaredStepsView) {
	self.put(`<section class="program-share-work" aria-labelledby="program-share-work-heading">
  <h2 id="program-share-work-heading">Declared steps</h2>
  <p class="program-share-work__goal"><bdi>%s</bdi></p>
`, view.Goal)
	if view.OpenEnded {
		self.put("  <p class=\"program-share-work__kind\">Open-ended</p>\n")
	}
	if len(view.Steps) == 0 {
		self.put("  <p>No steps declared</p>\n</section>\n")
		return
	}
	if view.Compact == nil {
		self.putStepList("program-share-work__list", view.Steps)
	} else {
		self.putStepList("program-share-work__list program-share-work__list--wide", view.Steps)
		self.put("  <div class=\"program-share-work__compact\" hidden>\n")
		if len(view.Compact.VisibleSteps) != 0 {
			self.putStepList("program-share-work__list", view.Compact.VisibleSteps)
		}
		for _, group := range view.Compact.Groups {
			self.put(`    <details class="program-share-work__group">
      <summary>%s (%s)</summary>
`, programShareWorkStateLabel(group.State), strconv.Itoa(len(group.Steps)))
			self.putStepList("program-share-work__list", group.Steps)
			self.put("    </details>\n")
		}
		self.put("  </div>\n")
	}
	self.put("</section>\n")
}

// One list of steps, each with its place in the declaration.
func (self *programPageMarkup) putStepList(class string, steps []programShareStepView) {
	self.put("  <ol class=\"%s\">\n", class)
	for _, step := range steps {
		self.put(`    <li value="%s" class="program-share-work__step" tabindex="-1">
      <div class="program-share-work__line">
        <bdi class="program-share-work__title">%s</bdi>
        <span class="program-share-work__state">%s</span>
      </div>
`, strconv.Itoa(step.Ordinal), step.Title, programShareWorkStateLabel(step.State))
		if step.Count != nil {
			self.put("      <p class=\"program-share-work__count\">%s of %s", strconv.FormatInt(step.Count.Done, 10), strconv.FormatInt(step.Count.Total, 10))
			if step.Count.Unit != "" {
				self.put(" <bdi>%s</bdi>", step.Count.Unit)
			}
			self.put("</p>\n")
		}
		if step.Note != "" {
			self.put("      <p class=\"program-share-work__note\"><bdi>%s</bdi></p>\n", step.Note)
		}
		self.put("    </li>\n")
	}
	self.put("  </ol>\n")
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
