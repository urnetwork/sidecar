//go:build !ios_extension

// What an app's approval page draws of a request beside its text (owner decision 1161): every sentence of the render as
// a note, by its id, so that the page says it in the person's language. The text alone, ApprovalRender.Text(), is
// English and holds the same: the page keeps it closed under "Full text", and nothing a person should know stands only
// there.
//
// A value nothing changes. Safe for concurrent use. On every leg but the ios_extension legs, as the render is.

package sidecar

import (
	"reflect"
	"slices"
)

// One request as a page draws it.
type ApprovalPage struct {
	// Why this device takes no approval of it: said where Approve would be, one the app does not know as well. Empty
	// where the render showed it whole.
	Reasons []*ApprovalNote `json:"reasons,omitempty"`
	// What the person should notice, above the buttons.
	Warnings []*ApprovalNote `json:"warnings,omitempty"`
}

// The page of a render. Two of its sentences that say the same in an app, with one id about one line and one value,
// are one note there.
func (self *ApprovalRender) Page() *ApprovalPage {
	page := &ApprovalPage{Reasons: approvalPageNotes(self.reasons())}
	if self.Compute != nil {
		page.Warnings = approvalPageNotes(slices.Concat(self.Compute.Exposures, self.Compute.Flags))
	}
	return page
}

// The notes, each once by what an app says of it.
func approvalPageNotes(notes []*ApprovalNote) []*ApprovalNote {
	shown := []*ApprovalNote{}
	for _, note := range notes {
		if !slices.ContainsFunc(shown, func(held *ApprovalNote) bool {
			return held.Id == note.Id && held.Event == note.Event && held.Field == note.Field && reflect.DeepEqual(held.Values, note.Values)
		}) {
			shown = append(shown, note)
		}
	}
	return shown
}

// Why the device takes no approval of the action, each a note whose English sentence ends in Text's "so it takes no
// approval here".
func (self *ApprovalRender) reasons() []*ApprovalNote {
	if self.Compute != nil {
		reasons := slices.Clone(self.Compute.Withheld)
		if self.NameUnread {
			reasons = append(reasons, approvalNoteSaying(ApprovalNoteRequestName, approvalRenderNameUnread))
		}
		return reasons
	}
	reasons := []*ApprovalNote{}
	if self.Sealed && !self.Opened {
		reasons = append(reasons, approvalNoteSaying(ApprovalNoteRequestSealed, approvalRenderSealedUnread))
	}
	if self.NameUnread {
		reasons = append(reasons, approvalNoteSaying(ApprovalNoteRequestName, approvalRenderNameUnread))
	}
	if self.Unshown {
		reasons = append(reasons, approvalNoteSaying(ApprovalNoteRequestNewer, approvalRenderUnshownField))
	}
	return reasons
}
