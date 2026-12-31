// An attended template browser for the controlling terminal. Its repository,
// template choice and confirmation are isolated from the model and history.
package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// No input authorizes anything until the complete preview is on screen and
// the corresponding question has been painted on the controlling terminal.
type urTemplateConsole struct {
	rows            []sidecar.ProgramTemplateRow
	index           int
	request         sidecar.ProgramTemplateRequest
	repositoryInput bool
	preview         *sidecar.ProgramTemplatePreview
	offset          int
	last            int
	size            urHarnessConsoleSize
	painted         bool
	ask             bool
	message         string
}

// Only the attended console can enter this view. A plain or redirected command
// uses the explicit dry-run or typed confirmation path instead.
func openUrTemplateConsole(view *urHarnessView, repository string) (*urTemplateConsole, error) {
	if view == nil || !view.person || view.json {
		return nil, errUrNoTty
	}
	rows := sidecar.ProgramTemplates()
	if len(rows) == 0 {
		return nil, sidecar.ErrProgramTemplateUnavailable
	}
	if repository != "" && !urTemplateRepository(repository) {
		return nil, sidecar.ErrProgramInvalid
	}
	return &urTemplateConsole{rows: rows, request: sidecar.ProgramTemplateRequest{Network: view.network, Repository: repository}}, nil
}

// The same unambiguous relative paths as the repository reader. Refuse
// terminal controls and aliases before using the name in a question.
func urTemplateRepository(repository string) bool {
	if !fs.ValidPath(repository) || strings.ContainsAny(repository, "\\:") || sidecar.HarnessSanitizeLine(repository) != repository {
		return false
	}
	for part := range strings.SplitSeq(repository, "/") {
		if strings.EqualFold(part, ".git") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	return true
}

// A release preview is tied to the same template and repository as the row.
// An unavailable host can deny a request, but never replace the selection.
func (self *urTemplateConsole) load(ctx context.Context, view *urHarnessView) {
	provider := &sidecar.EnclaveProviderAnswer{}
	err := view.cli.callDaemon(ctx, sidecar.DaemonMethodEnclaveProvider, &sidecar.EnclaveProviderParams{Network: view.network}, false, provider)
	// a daemon from before the question installs none either. Any other failure is the preview's to say
	if urDaemonLacksMethod(err) || err == nil && !provider.Templates {
		self.message = urNoCloudComputer
		return
	}
	row := self.rows[self.index]
	if !urTemplateRepository(self.request.Repository) {
		self.repositoryInput = true
		return
	}
	self.repositoryInput = false
	self.request.Repository = sidecar.ToolIdTextOf(self.request.Repository)
	self.request.Template = row.Id
	self.request.PreviewSha256 = ""
	preview := &sidecar.ProgramTemplatePreview{}
	if err := view.cli.callDaemon(ctx, sidecar.DaemonMethodProgramTemplatePreview, &self.request, false, preview); err != nil {
		self.message = "Preview unavailable. No approval filed."
		return
	}
	digest, err := hex.DecodeString(preview.PreviewSha256)
	if err != nil || len(digest) != 32 || preview.PreviewSha256 == strings.Repeat("0", 64) || preview.PreviewSha256 != hex.EncodeToString(digest) ||
		preview.Repository != self.request.Repository || preview.Template != row.Id || preview.Name != row.Name ||
		preview.Version != row.Version || preview.Sha256 != row.Sha256 || preview.Task != row.Task || preview.Prefix != "ur/"+row.Id+"/" ||
		preview.PreviousEntryId != nil || preview.Previous != "" {
		self.message = "The selection changed. No approval filed."
		return
	}
	self.preview = preview
	self.offset = 0
}

// Consume the selection before sending an approval. Lost responses must be
// checked in Programs. A second key cannot retry the write.
func (self *urTemplateConsole) file(ctx context.Context, view *urHarnessView) {
	self.request.PreviewSha256 = self.preview.PreviewSha256
	self.preview = nil
	self.ask = false
	result := &sidecar.ProgramTemplateResult{}
	if err := view.cli.awaitDaemon(ctx, sidecar.DaemonMethodProgramTemplateInstall, &self.request, true, result); err != nil {
		self.message = "Check Programs for the result before trying again."
		return
	}
	switch {
	case result.Pending != "":
		self.message = "Waiting for approval " + sidecar.HarnessSanitizeLine(result.Pending)
	case result.Words != "":
		self.message = sidecar.HarnessSanitizeLine(result.Words)
	case result.Running:
		self.message = "Approved. The first run is on its way."
	case result.Parked && result.Pull == "":
		self.message = "Waiting for review. Nothing pushed."
	default:
		self.message = "Program " + result.Program.String() + " · " + sidecar.HarnessSanitizeLine(result.Branch)
	}
}

// A fresh gesture is required after a change of view and after scrolling.
// Escape and an empty answer never confirm. A bracketed paste cannot say yes.
func (self *urTemplateConsole) receive(ctx context.Context, view *urHarnessView, event *urHarnessConsoleInputEvent) bool {
	if event.key == urHarnessKeyDetach || event.key == urHarnessKeyEscape || event.key == urHarnessKeyClear || !view.person || view.json || self.request.Network != view.network || ctx.Err() != nil {
		return false
	}
	if !self.painted {
		return true
	}
	if self.message != "" {
		return event.key != urHarnessKeyEnter
	}
	if self.repositoryInput {
		switch event.key {
		case urHarnessKeyText, urHarnessKeyPaste:
			value := self.request.Repository + event.text
			if len(value) <= 1024 && !strings.ContainsAny(value, "\r\n") && sidecar.HarnessSanitizeLine(value) == value {
				self.request.Repository = value
			}
		case urHarnessKeyBackspace:
			name := self.request.Repository
			_, n := utf8.DecodeLastRuneInString(name)
			self.request.Repository = name[:len(name)-n]
		case urHarnessKeyEnter:
			self.painted = false
			self.load(ctx, view)
		}
		return true
	}
	self.painted = false
	if self.preview == nil {
		switch event.key {
		case urHarnessKeyUp:
			self.index = max(0, self.index-1)
		case urHarnessKeyDown:
			self.index = min(len(self.rows)-1, self.index+1)
		case urHarnessKeyEnter:
			self.load(ctx, view)
		}
		return true
	}
	switch event.key {
	case urHarnessKeyPageDown, urHarnessKeyDown:
		self.offset = min(self.last, self.offset+1)
	case urHarnessKeyPageUp, urHarnessKeyUp:
		self.offset = max(0, self.offset-1)
	case urHarnessKeyEnter:
		if self.offset == self.last {
			return false
		}
		self.offset++
	case urHarnessKeyText:
		if strings.EqualFold(event.text, "n") {
			return false
		}
		if self.ask && strings.EqualFold(event.text, "y") {
			self.file(ctx, view)
		}
	}
	return true
}

// Render the complete diff in pages, keeping approval outside the repository
// text. If the trusted question cannot fit, no key can authorize the request.
func (self *urTemplateConsole) layout(size urHarnessConsoleSize) urHarnessConsoleLayout {
	frame := urHarnessConsoleLayout{rows: make([]string, size.rows), cursorRow: 1, cursorColumn: 1}
	self.ask = false
	if self.size != size {
		self.size = size
		self.offset = 0
	}
	self.painted = size.rows >= 4 && size.columns >= 16
	if !self.painted {
		return frame
	}
	width := size.columns - 1
	height := size.rows - 2
	frame.rows[0] = urHarnessConsoleClip("Templates · Esc back", width)
	hint := "Esc back"
	switch {
	case self.message != "":
		copy(frame.rows[1:], urHarnessConsoleWrap(self.message, width))
	case self.repositoryInput:
		hint = "Enter preview · Esc back"
		lines := urHarnessConsoleWrap("Repository  "+self.request.Repository, width)
		copy(frame.rows[1:], lines[max(0, len(lines)-height):])
	case self.preview != nil:
		lines := urHarnessConsoleWrap(urProgramTemplateText(self.preview), width)
		self.last = max(0, (len(lines)-1)/height)
		self.offset = min(self.offset, self.last)
		copy(frame.rows[1:], lines[self.offset*height:])
		hint = fmt.Sprintf("Page %d/%d · ↑ ↓ · Esc back", self.offset+1, self.last+1)
		if self.offset == self.last && self.preview.CanInstall && !self.preview.Proposal && len(self.preview.MissingPins) == 0 {
			question := fmt.Sprintf("Install %s in %s? [y/N]", self.request.Template, self.request.Repository)
			if urHarnessConsoleColumns(question) <= width {
				hint = question
				self.ask = true
			} else {
				hint = "Widen the terminal to confirm."
			}
		}
	default:
		start := max(0, self.index-height+1)
		for i := start; i < len(self.rows) && i-start < height; i++ {
			row := self.rows[i]
			marker := "  "
			if i == self.index {
				marker = "› "
			}
			line := marker + row.Name + " " + row.Version + " · " + row.Summary
			frame.rows[i-start+1] = urHarnessConsoleClip(sidecar.HarnessSanitizeLine(line), width)
		}
		hint = "↑ ↓ · Enter preview · Esc back"
	}
	frame.rows[size.rows-1] = urHarnessConsoleClip(hint, width)
	frame.cursorRow = size.rows
	return frame
}
