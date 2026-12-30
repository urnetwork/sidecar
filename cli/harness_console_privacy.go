// CN10 and CN11. The keyboard lifetime owns a separate private buffer.
// The normal draft, history, completion, search, clipboard, events and
// display frame see only masks. Escape releases the buffer and leaves a
// pending human prompt with its owner.
package cli

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// Ends every result of a redaction, which never rewrites git history
// (DESIGN-COMPUTE.md §37.10).
const urRedactionCommits = "Commits aren't changed. If this text is in one, change the password or key."

// The view owner supplies actions over the daemon and the private
// presence channel. There is deliberately no ordinary chat callback.
type urHarnessConsolePrivacy struct {
	ctx     context.Context
	cli     *urCli
	network string
	human   *sidecar.HumanInputRequest
	// The platform owns the presence prompt and signature verification.
	// Submit must consume the borrowed buffers before returning.
	submit      func(context.Context, *sidecar.HumanInputRequest, [][]byte, []string) error
	decline     func(sidecar.Id)
	otherDevice string
	// What the person reads once submit took the answer, "Submitted." where it is empty.
	submitted string
}

// Each page of a disclosure has its own acknowledgment. A frame held
// by the display goroutine cannot acknowledge a later request.
type urHarnessPrivateReview struct {
	next atomic.Int64
}

// One takeover's private edit state. A code can never enter the draft.
type urHarnessPrivateEdit struct {
	values  [][]byte
	uses    []string
	index   int
	request *sidecar.HumanInputRequest
	preview *sidecar.RedactionPreview
	cancel  bool
	// What a redaction left where no program of the person's reaches, read until they close it, and the hint after.
	result string
	done   string
}

// Wipe the complete capacity including bytes deleted while editing.
func (self *urHarnessPrivateEdit) close() {
	if self == nil {
		return
	}
	for _, value := range self.values {
		clear(value[:cap(value)])
	}
	clear(self.values)
	clear(self.uses)
}

// Consumes /redact before a pasted argument or a following space can
// become part of an ordinary intent. Bare /redact waits for Enter.
func (self *urHarnessConsoleInputView) beginRedact(enter bool) bool {
	command := strings.TrimLeft(self.frame.draft, " \t")
	if !(enter && command == "/redact") && !strings.HasPrefix(command, "/redact ") && !strings.HasPrefix(command, "/redact\t") {
		return false
	}
	value := strings.TrimPrefix(command, "/redact")
	if value != "" {
		value = value[1:]
	}
	self.lifetime.private = &urHarnessPrivateEdit{values: [][]byte{[]byte(value)}}
	self.frame.draft = ""
	self.frame.draftCursor = 0
	self.paintPrivate()
	return true
}

// CN11 is entered by choosing a request in Needs you. A device with no
// presence channel must not even open a field.
func (self *urHarnessConsoleInputView) beginHuman(owner *urHarnessConsolePrivacy) bool {
	if self.lifetime == nil || self.lifetime.closed || self.lifetime.private != nil || owner == nil || owner.human == nil || len(owner.human.Fields) == 0 {
		return false
	}
	if owner.submit == nil {
		self.frame.hint = "Presence required. Open Needs you on " + sidecar.HarnessSanitizeLine(owner.otherDevice) + "."
		return false
	}
	self.privacy = owner
	request := *owner.human
	request.Fields = slices.Clone(owner.human.Fields)
	self.lifetime.private = &urHarnessPrivateEdit{request: &request, values: make([][]byte, len(request.Fields)), uses: make([]string, len(request.Fields))}
	self.paintPrivate()
	return true
}

// What the person reads before they type field: the warning, who asks and why, the call, and where the value goes. All of
// it but our own words is an agent's or a host's text, for the caller to sanitize.
func urHumanRequestText(request *sidecar.HumanInputRequest, field sidecar.HumanInputField) string {
	dest := request.Destination
	warning := ""
	if request.Tainted {
		warning = "This run read outside content. Check where this goes.\n"
	}
	text := fmt.Sprintf("%s%s asks for %q (%s)\n%s\nCall %q\nDestination %q %s", warning, urHarnessHumanAsker(request), field.Label, field.Kind,
		urHarnessHumanTask(request), request.Call, dest.Origin, dest.Warning)
	if dest.ConnectionId != (sidecar.Id{}) {
		text += fmt.Sprintf("\nConnection %s", dest.ConnectionId)
	}
	if dest.EnclaveId != (sidecar.Id{}) {
		text += fmt.Sprintf("\nEnclave %q (%s), egress %q. Files saved by the command may be visible to agents.", dest.Provider, dest.Label, dest.Egress)
	}
	return text
}

// Paint only the agent's public request, its destination and the mask.
// The taint warning precedes all agent-supplied text and control bytes
// are removed by the same sanitizer as the rest of the viewport.
func (self *urHarnessConsoleInputView) paintPrivate() {
	edit := self.lifetime.private
	title := "Redact"
	if request := edit.request; request != nil {
		field := request.Fields[edit.index]
		title = urHumanRequestText(request, field)
		switch {
		case field.Saved:
			title += fmt.Sprintf("\nUse your saved %q in this run?", field.Label)
			if request.Once {
				title += " Once, with this computer's unlock."
			}
		case field.Kind == "code":
			title += "\nThis code can be used only once."
		default:
			title += "\n← / →  "
			switch edit.uses[edit.index] {
			case sidecar.HumanInputUseRun:
				title += "Use for this run"
			case sidecar.HumanInputSave:
				title += "Save to my vault for this destination"
			default:
				title += "Use once"
			}
		}
	}
	if edit.preview != nil {
		preview := edit.preview
		title = preview.Found()
		if !preview.PlacesCounted {
			title += " Some earlier history could not be checked."
		}
		for _, place := range preview.Places {
			title += fmt.Sprintf("\n%s %s at %s", place.EntryId, place.Kind, time.UnixMilli(place.AtMs).UTC().Format(time.RFC3339))
		}
		for _, export := range preview.Exports {
			title += "\n" + urRedactionExport(export)
		}
		for _, caveat := range preview.Caveats {
			title += "\n" + urRedactionCaveat(caveat)
		}
		if preview.NeverLeft {
			title += "\n" + urRedactionNeverLeft
		}
		title += "\nRedact all, and wherever it is met from now on?\n" + urRedactionCommits
	}
	if edit.result != "" {
		title = edit.result
	}
	next := sidecar.HarnessSanitize(title)
	if next != self.frame.privateText {
		self.frame.review = &urHarnessPrivateReview{}
		self.frame.privateStart = 0
	}
	self.frame.privateText = next
	self.frame.privateMask = strings.Repeat("•", utf8.RuneCount(edit.values[edit.index]))
	self.frame.hint = "Enter Submit · ↓ Cancel · Esc return"
	if edit.cancel {
		self.frame.hint = "Enter Cancel · ↑ Submit · Esc return"
	}
	if edit.result != "" {
		self.frame.hint = "Enter Close"
	}
}

// Returning to the ordinary prompt never inserts input into its draft.
func (self *urHarnessConsoleInputView) endPrivate(hint string) {
	self.lifetime.private.close()
	self.lifetime.private = nil
	self.frame.review = nil
	self.frame.privateStart = 0
	self.frame.privateText = ""
	self.frame.privateMask = ""
	self.frame.hint = hint
	self.prompt()
}

// No gesture in a private field can escape to a prompt, command history,
// an editor, a completion provider or a search.
func (self *urHarnessConsoleInputView) privateKey(event *urHarnessConsoleInputEvent) urHarnessConsoleIntent {
	edit := self.lifetime.private
	switch event.key {
	case urHarnessKeyEscape, urHarnessKeyDetach:
		self.endPrivate(edit.done)
		if event.key == urHarnessKeyDetach {
			self.lifetime.closed = true
			return self.draftRequest(urHarnessIntentDetach)
		}
		return urHarnessConsoleIntent{}
	case urHarnessKeyPageUp:
		self.frame.privateStart = 0
		self.frame.review = &urHarnessPrivateReview{}
	case urHarnessKeyPageDown:
		if next := int(self.frame.review.next.Load()); next > self.frame.privateStart && next < len(self.frame.privateText) {
			self.frame.privateStart = next
			self.frame.review = &urHarnessPrivateReview{}
		}
	case urHarnessKeyLeft, urHarnessKeyRight:
		if edit.request == nil || edit.cancel {
			break
		}
		field := edit.request.Fields[edit.index]
		if field.Saved || field.Kind == "code" {
			break
		}
		choices := []string{""}
		if edit.request.CanUseForRun(field) {
			choices = append(choices, sidecar.HumanInputUseRun)
		}
		if edit.request.CanSave(field) {
			choices = append(choices, sidecar.HumanInputSave)
		}
		index := slices.Index(choices, edit.uses[edit.index])
		if event.key == urHarnessKeyLeft {
			index--
		} else {
			index++
		}
		if 0 <= index && index < len(choices) {
			edit.uses[edit.index] = choices[index]
		}
	case urHarnessKeyUp:
		edit.cancel = false
	case urHarnessKeyDown:
		edit.cancel = true
	case urHarnessKeyEnter:
		self.submitPrivate()
		return urHarnessConsoleIntent{}
	case urHarnessKeyText, urHarnessKeyPaste, urHarnessKeyBackspace, urHarnessKeyClear:
		if edit.preview != nil || edit.request != nil && edit.request.Fields[edit.index].Saved {
			break
		}
		old := edit.values[edit.index]
		switch event.key {
		case urHarnessKeyBackspace:
			_, n := utf8.DecodeLastRune(old)
			clear(old[len(old)-n:])
			edit.values[edit.index] = old[:len(old)-n]
		case urHarnessKeyClear:
			clear(old)
			edit.values[edit.index] = old[:0]
		default:
			if len(old)+len(event.text) > sidecar.DefaultHumanInputSettings().ValueByteCount {
				self.endPrivate("Input too long. Nothing was submitted.")
				return urHarnessConsoleIntent{}
			}
			updated := append(old, event.text...)
			if cap(updated) != cap(old) {
				clear(old)
			}
			edit.values[edit.index] = updated
		}
	}
	self.paintPrivate()
	return urHarnessConsoleIntent{}
}

// CN11 submits to the trusted host only. CN10 first previews through
// the read-only daemon method and confirms on a separate Enter.
func (self *urHarnessConsoleInputView) submitPrivate() {
	edit := self.lifetime.private
	owner := self.privacy
	if edit.result != "" {
		if int(self.frame.review.next.Load()) != len(self.frame.privateText) {
			// an Enter typed while the redaction ran, or on a page before the last, closes nothing the person has not read
			self.frame.hint = "Page Down to read each place it went · Esc Close"
			return
		}
		self.endPrivate(edit.done)
		return
	}
	if edit.cancel {
		if edit.request != nil && owner != nil && owner.decline != nil {
			owner.decline(edit.request.RequestId)
		}
		self.endPrivate("Cancelled.")
		return
	}
	if owner == nil || owner.ctx == nil || owner.ctx.Err() != nil {
		self.endPrivate("The secure control session is unavailable.")
		return
	}
	if len(edit.values[edit.index]) == 0 && (edit.request == nil || !edit.request.Fields[edit.index].Saved) {
		return
	}
	if (edit.preview != nil || edit.request != nil) && int(self.frame.review.next.Load()) != len(self.frame.privateText) {
		self.frame.hint = "Page Down to review the complete request before submitting."
		return
	}
	if request := edit.request; request != nil {
		if edit.index+1 < len(edit.values) {
			edit.index++
			self.paintPrivate()
			return
		}
		current, currentErr := owner.human.Approval(edit.uses)
		shown, shownErr := request.Approval(edit.uses)
		if currentErr != nil || shownErr != nil || !bytes.Equal(current, shown) || owner.submit == nil {
			self.endPrivate("This request has changed. Open Needs you to read it again.")
			return
		}
		if err := owner.submit(owner.ctx, request, edit.values, slices.Clone(edit.uses)); err != nil {
			self.endPrivate(urHarnessHumanUnverified)
			return
		}
		submitted := owner.submitted
		if submitted == "" {
			submitted = urHarnessHumanSubmitted
		}
		self.endPrivate(submitted)
		return
	}
	if owner.cli == nil {
		self.endPrivate("The redaction list is unavailable.")
		return
	}
	value := edit.values[0]
	params := &sidecar.RedactionsValueParams{Network: owner.network, Value: value}
	if edit.preview == nil {
		preview := &sidecar.RedactionPreview{}
		if err := owner.cli.callDaemon(owner.ctx, sidecar.RedactionsDaemonMethodPreview, params, false, preview); err != nil {
			self.endPrivate("Could not check earlier records. Nothing was changed.")
			return
		}
		edit.preview = preview
		self.paintPrivate()
		return
	}
	decided := &sidecar.RedactionDecided{}
	if err := owner.cli.callDaemon(owner.ctx, sidecar.RedactionsDaemonMethodRedact, params, true, decided); err != nil {
		self.endPrivate("The decision could not be confirmed.")
		return
	}
	if self.frame.redactions == nil {
		self.frame.redactions, _ = sidecar.NewRedactionList(nil)
	}
	if self.frame.redactions == nil {
		self.frame.withholdHistory = true
	} else if _, err := self.frame.redactions.Redact(value); err != nil {
		self.frame.withholdHistory = true
	}
	self.history = nil
	self.search = urHarnessConsoleSearchResults{}
	self.query = ""
	const redacted = "Redacted on this device."
	rest := sidecar.RedactionUnreached
	if decided.Stores != nil {
		rest += " Connected harnesses' own files may hold it too: " + urRedactionStoresCommand(decided.EntryIds) + " in a terminal names each and asks."
	}
	left := urRedactionLeft(decided)
	if len(left) == 0 {
		if decided.NeverLeft {
			rest = urRedactionNeverLeft + " " + rest
		}
		// the hint is one row, so what the person may have to do comes first
		self.endPrivate(redacted + " " + urRedactionCommits + " " + rest)
		return
	}
	// a line for each place it went is more than the hint holds, so the takeover stays until the person has read them
	edit.close()
	edit.cancel, edit.done = false, redacted
	edit.result = strings.Join(slices.Concat([]string{redacted}, left, []string{urRedactionCommits, rest}), "\n")
	self.paintPrivate()
}

// Each place a redacted value stands that no redaction changes, a line each: who was sent it, the exports that hold it
// and the files named by it.
func urRedactionLeft(decided *sidecar.RedactionDecided) []string {
	lines := []string{}
	add := func(line string) {
		// several of its places may have gone to one destination
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	for _, caveat := range decided.Caveats {
		add(urRedactionCaveat(caveat))
	}
	for _, export := range decided.Exports {
		add(urRedactionExport(export))
	}
	for _, repo := range decided.FileRepositories {
		add(fmt.Sprintf("Also in a file's name in %s. The name has not changed.", repo))
	}
	return lines
}

// Replace the retained bytes too, so resizing or paging up cannot reveal
// the original text. The renderer may append additional text later.
func (self *urHarnessConsoleTranscript) applyRedactions(frame urHarnessConsoleFrame) bool {
	if len(self.data) == 0 || frame.redactions == nil && !frame.withholdHistory {
		return false
	}
	var clean []byte
	var err error
	if !frame.withholdHistory {
		clean, err = frame.redactions.RedactedDisplay(self.data)
		if err == nil && clean == nil {
			return false
		}
	}
	clear(self.data[:cap(self.data)])
	self.data = self.data[:0]
	self.discarded = 0
	if err == nil && clean != nil {
		self.Write(clean)
	}
	return true
}

// A long command must be readable in order, starting with the taint
// warning. Paging uses byte offsets, so resizing cannot skip a field.
func (self urHarnessConsoleFrame) layoutPrivate(size urHarnessConsoleSize) urHarnessConsoleLayout {
	self.draft = urHarnessConsoleClip(self.privateMask, max(0, size.columns-3))
	self.draftCursor = utf8.RuneCountInString(self.draft)
	layout := self.layoutRegions(size)
	if self.review == nil || size.columns < 2 || layout.transcriptRows == 0 {
		return layout
	}
	visible := []string{}
	next := len(self.privateText)
	urHarnessConsoleForEachWrappedRow(self.privateText[self.privateStart:], size.columns, func(at int, line string) {
		if len(visible) < layout.transcriptRows {
			visible = append(visible, line)
		} else {
			next = min(next, at+self.privateStart)
		}
	})
	layout.placeTranscript(visible)
	if next < len(self.privateText) {
		layout.rows[len(layout.rows)-1] = urHarnessConsoleClip("Page Down to review · Page Up to restart · Esc return", max(0, size.columns-1))
	}
	self.review.next.Store(int64(next))
	return layout
}
