//go:build !ios_extension

// What an app's approval page draws of a request beside its text (owner decision 1161): every sentence of the render as
// a note, by its id, so that the page says it in the person's language. The text alone, ApprovalRender.Text(), is
// English and holds the same: an app draws it beside the page unless Worded says that the page holds all of it.
//
// A value nothing changes. Safe for concurrent use. On every leg but the ios_extension legs, as the render is.

package sidecar

import (
	"reflect"
	"slices"
	"strings"
)

// One request as a page draws it.
type ApprovalPage struct {
	// What the request is about in a few words, for a list of several: a record's name, an address, the first recipients.
	// Content, never ours, and not cut; empty for a kind with no such thing.
	Subject string `json:"subject,omitempty"`
	// Why this device takes no approval of it: said where Approve would be, one the app does not know as well. Empty
	// where the render showed it whole.
	Reasons []*ApprovalNote `json:"reasons,omitempty"`
	// What the person can do on a device that takes no yes to it, as a computer whose unlock approves nothing that lasts
	// (owner decision 1151): said in place of Approve there, and nowhere else. Nil where nothing but another device helps.
	Instead *ApprovalNote `json:"instead,omitempty"`
	// What the person should notice, above the buttons.
	Warnings []*ApprovalNote `json:"warnings,omitempty"`
	// What approving does, a sentence each, under the request's name (approval_meaning.go).
	Meanings []*ApprovalNote `json:"meanings,omitempty"`
	// What the request holds, a line each (approval_lines.go).
	Lines []*ApprovalLine `json:"lines,omitempty"`
	// The page says all the text does, by id, as far as the core that made it knows: a kind whose fields have their forms.
	// An app asks its own core's Worded, since it may have no words for an id yet.
	Finished bool `json:"finished,omitempty"`
	// The events stand on a calendar write's cards beside the page, not in Lines.
	Cards bool `json:"cards,omitempty"`
	// The request is a template, for up to so many acts; 0 for a template of version 1, which names no number.
	Template bool   `json:"template,omitempty"`
	Uses     uint32 `json:"uses,omitempty"`
}

// The page of a render. Two of its sentences that say the same in an app, with one id about one line and one value,
// are one note there.
func (self *ApprovalRender) Page() *ApprovalPage {
	warnings := self.asked()
	if self.Compute != nil {
		warnings = slices.Concat(self.Compute.Exposures, self.Compute.Flags, warnings)
		if self.Compute.Auto != nil {
			warnings = append(warnings, self.Compute.Auto.Notes...)
		}
	}
	if self.Earlier != nil {
		// before all others: approving may do it a second time
		warnings = slices.Insert(warnings, 0, self.Earlier.note(self.KindName))
	}
	return &ApprovalPage{
		Subject:  self.subject(),
		Reasons:  approvalPageNotes(self.reasons()),
		Instead:  self.instead(),
		Warnings: approvalPageNotes(warnings),
		Meanings: self.Meanings,
		Lines:    self.pageLines(),
		Finished: self.finished(),
		Cards:    self.Kind == SidecarActionCalendarWrite,
		Template: self.Template,
		Uses:     self.Uses,
	}
}

// See ApprovalPage.Instead. A repository that isn't on the person's list they can put there themselves, and the request
// is then withdrawn. One that is there already asks for this session or run alone, which no setting answers.
//
// The unlock of a person's computer approves nothing that lasts and that an agent asked for (owner decision 1472). What the
// person changes themselves is no agent's ask, so that way is there on their only computer too, with no key of theirs.
func (self *ApprovalRender) instead() *ApprovalNote {
	switch self.Kind {
	case SidecarActionAgentConfigWrite, SidecarActionAgentConfigDelete:
		return approvalNoteSaying(ApprovalNoteInsteadRulesFile, "Another device can approve this, or change the file yourself.")
	case SidecarActionComputeBudgetRaise:
		return approvalNoteSaying(ApprovalNoteInsteadBudget, "Another device can approve this, or raise the budget yourself in a terminal: ur compute budget raise.")
	case SidecarActionRepositoryCreate:
		return approvalNoteSaying(ApprovalNoteInsteadRepository, "Another device can approve this, or make the repository yourself in a terminal: ur repo create.")
	}
	if self.Kind == SidecarActionGitRepositoryUse && len(self.Meanings) != 0 && self.Meanings[0].Id == ApprovalNoteDoesGitList {
		return approvalNoteSaying(ApprovalNoteInsteadGitList, "Another device can approve this, or add the repository yourself in Settings.")
	}
	return nil
}

// The lines that say what a kind's request is about, by their names, the first the request has.
var approvalSubjectLines = map[SidecarActionKind][]string{
	SidecarActionPublish:                {"host"},
	SidecarActionMail:                   {"recipients", "alias"},
	SidecarActionAliasCreate:            {"alias"},
	SidecarActionAliasDelete:            {"alias"},
	SidecarActionMailTlsUnauthenticated: {"host"},
	SidecarActionMailUnsubscribe:        {"host"},
	SidecarActionDnsSet:                 {"dns_name"},
	SidecarActionDnsDelete:              {"dns_name"},
	SidecarActionAgentConfigWrite:       {"path"},
	SidecarActionAgentConfigDelete:      {"path"},
	SidecarActionRestore:                {"restore_paths"},
	SidecarActionFetchUnlistedUrl:       {"host"},
	SidecarActionTaintedSend:            {"task.session", "enclave.name", "send.target_agent"},
	SidecarActionServiceWrite:           {"service_call.label"},
	SidecarActionEnclaveCreate:          {"sealed_detail.name"},
	SidecarActionEnclaveEgressDirect:    {"enclave.name"},
	SidecarActionEnclaveDelete:          {"enclave.name"},
	SidecarActionGitRepositoryUse:       {"repository.name"},
	SidecarActionGitPush:                {"push.repository"},
	SidecarActionAssistantUse:           {"assistant.name"},
	SidecarActionGivenFolderChange:      {"file.path"},
	SidecarActionRepositoryCreate:       {"repository.name"},
	SidecarActionProgramShare:           {"share.name"},
	SidecarActionProgramSchedule:        {"schedule.name"},
	SidecarActionThreadsFinish:          {"items[0].repository"},
	SidecarActionListen:                 {"socket_name"},
}

// What the request is about. Only text stands for it, never an id: a request about nothing a person knows by name has
// none.
func (self *ApprovalRender) subject() string {
	for _, name := range approvalSubjectLines[self.Kind] {
		for _, line := range self.Lines {
			texts := []string{}
			for _, value := range line.Values {
				if line.Name == name && value.Kind == ApprovalValueContent && value.Text != "" {
					texts = append(texts, value.Text)
				}
			}
			if len(texts) != 0 {
				return strings.Join(texts, ", ")
			}
		}
	}
	return ""
}

// What the request itself warns of, whatever it asks for: its risk, and that what asks had read content from outside,
// by the request or by its entry's header.
func (self *ApprovalRender) asked() []*ApprovalNote {
	notes := []*ApprovalNote{}
	if self.Risk == SidecarRiskHigh {
		notes = append(notes, approvalNoteSaying(ApprovalNoteRequestHighRisk, "high risk"))
	}
	if self.Tainted {
		notes = append(notes, approvalNoteSaying(ApprovalNoteRequestReadOutside, "the run read untrusted data"))
	}
	if self.Flagged {
		notes = append(notes, approvalNoteSaying(ApprovalNoteRequestReadOutside, "its entry is flagged"))
	}
	return notes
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

// Whether a disclosure's line is all that keeps this device from taking an approval. It asked for the policy that carries
// the line as it rendered (approval_compute_disclosure.go), so the request read again once that is here takes one.
func (self *ApprovalRender) AwaitsDisclosure() bool {
	reasons := self.reasons()
	return len(reasons) != 0 && !slices.ContainsFunc(reasons, func(reason *ApprovalNote) bool { return reason.Id != ApprovalNoteDisclosureMissing })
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
