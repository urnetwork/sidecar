//go:build !ios_extension && !sidecar_http

// The mail-summary card (DESIGN-COMPUTE §7.6, §23.4's A summary and Seen rows, §23.11's Events; R-MAILCAL-8,
// D-MAILCAL-8; MAILCAL-M13-10):
//
//	mail_summary   once a prompt whose tools read mail ends with the agent's answer: each message its mail_list and
//	               mail_read results named, by id with its sender, subject, time, labels and trust as the daemon listed
//	               them (a message only read has no labels, which a read leaves out); the ids the closing assistant
//	               message cites, which the skill writes as mail_list names them (§23.4), each other message marked not
//	               in the summary; and that message's text. It goes out after the closing message and before agent_end,
//	               only for a run that ended (not one aborted, failed, paused or cut at max_turns) and only from this
//	               Harness's own built-in mail tools' results, never from a tool or a model naming a message
//	mark read      HarnessMailMarkRead: the person's "Mark these read", the seen flag on the cited messages alone, written
//	               where the caller writes flags as the person's own act: the daemon's mail.flags, a Confirm method
//	               refused under a harness (cli's daemon_mail.go), from ur harness, which asks on the terminal; the app
//	               marks the card's cited ids through SidecarMail.MarkSeen, the same flag. No tool reaches it: no Harness
//	               or MCP tool writes a mail flag (Q-MAILCAL-3, Q-MAILCAL-4), and it refuses a call that is not the
//	               person's confirmed act
//
// The card carries no snippet and no text of any message. Sender and subject are the mail's own words, untrusted where
// the message is, which the app and the terminal show as such. Nothing here is recorded: the run's record keeps the
// closing message as it keeps any, and each mail result by its reference (harness_mail_reference.go).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The card's type (§23.11's Events).
const HarnessEventMailSummary HarnessEventType = "mail_summary"

var (
	// Mark these read without the person's confirmed act.
	ErrHarnessMailMarkReadUnconfirmed = errors.New("mail: marking read is the person's own act")
	// A summary that cites no message: there is nothing to mark.
	ErrHarnessMailMarkReadNothing = errors.New("mail: the summary cites no message")
	// A mail_summary event whose members do not read.
	errHarnessMailSummaryInvalid = errors.New("mail: a summary card that does not read")
)

// One message of a summary card.
type HarnessMailSummaryMessage struct {
	Id         string   `json:"id"`
	Sender     string   `json:"sender"`
	Subject    string   `json:"subject"`
	TimeMillis uint64   `json:"time_millis"`
	Labels     []string `json:"labels"`
	Trust      string   `json:"trust"`
	// The closing message cites it; false lists it as not in the summary.
	Cited bool `json:"cited"`
}

// A summary card's members (see the file header).
type HarnessMailSummary struct {
	Messages []*HarnessMailSummaryMessage `json:"messages"`
	// The ids the summary cites, in the order read: what Mark these read covers.
	Cited []string `json:"cited"`
	// The assistant message that closes the turn.
	Text string `json:"text"`
}

// The card's summary, or nil for another type or members that do not read.
func (self *HarnessEvent) MailSummary() *HarnessMailSummary {
	if self == nil || self.Type != HarnessEventMailSummary {
		return nil
	}
	summary := &HarnessMailSummary{}
	if !self.Decode("messages", &summary.Messages) || !self.Decode("cited", &summary.Cited) || !self.Decode("text", &summary.Text) {
		return nil
	}
	return summary
}

// The card of what newMessages, one prompt's, read and the message that closed it; nil where its tools read no mail or
// it closed with no answer (see the file header).
func (self *harnessAgent) mailSummaryOf(newMessages []*HarnessPiMessage) *HarnessEvent {
	if len(newMessages) == 0 {
		return nil
	}
	closing := newMessages[len(newMessages)-1]
	if closing.Role() != HarnessPiRoleAssistant || closing.Text() == "" || 0 < len(closing.ToolCalls()) {
		return nil
	}
	summary := &HarnessMailSummary{Messages: []*HarnessMailSummaryMessage{}, Cited: []string{}, Text: closing.Text()}
	idMessages := map[string]*HarnessMailSummaryMessage{}
	for _, message := range newMessages {
		if message.Role() != HarnessPiRoleToolResult || message.IsError() {
			continue
		}
		name := message.ToolName()
		if name != HarnessToolMailList && name != HarnessToolMailRead {
			continue
		}
		// this Harness's own built-in mail tool, never a tool of another source under the name
		tool, spec, ok := self.harness.tools.Tool(name, self.profile)
		if _, mail := tool.(*harnessMailTool); !ok || spec == nil || !spec.BuiltIn || !mail {
			continue
		}
		details := &harnessMailDetails{}
		if err := json.Unmarshal(message.Details(), details); err != nil || details.Kind != name {
			continue
		}
		for _, listed := range details.Messages {
			if listed == nil || listed.Id == "" {
				continue
			}
			if known := idMessages[listed.Id]; known != nil {
				// a list's labels where a read came first, which names none
				if len(known.Labels) == 0 && 0 < len(listed.Labels) {
					known.Labels = append([]string{}, listed.Labels...)
				}
				continue
			}
			read := &HarnessMailSummaryMessage{Id: listed.Id, Sender: listed.From, Subject: listed.Subject, TimeMillis: listed.TimeMillis,
				Labels: append([]string{}, listed.Labels...), Trust: listed.Trust}
			idMessages[listed.Id] = read
			summary.Messages = append(summary.Messages, read)
		}
	}
	if len(summary.Messages) == 0 {
		return nil
	}
	for _, read := range summary.Messages {
		if strings.Contains(summary.Text, read.Id) {
			read.Cited = true
			summary.Cited = append(summary.Cited, read.Id)
		}
	}
	event := NewHarnessEvent(HarnessEventMailSummary)
	if event.SetField("messages", summary.Messages) != nil || event.SetField("cited", summary.Cited) != nil ||
		event.SetField("text", summary.Text) != nil {
		return nil
	}
	return event
}

// The person's "Mark these read" for summary (see the file header): the seen flag on its cited messages, and on no
// other, through setFlags, as the person's act where confirmed; refused unconfirmed, for a summary citing nothing, and
// for a cited id out of shape, with nothing written.
func HarnessMailMarkRead(ctx context.Context, summary *HarnessMailSummary, confirmed bool,
	setFlags func(ctx context.Context, refs []MailMessageRef, flags *MailInboxFlags) error) error {
	if !confirmed {
		return ErrHarnessMailMarkReadUnconfirmed
	}
	if summary == nil || len(summary.Cited) == 0 {
		return ErrHarnessMailMarkReadNothing
	}
	refs := make([]MailMessageRef, 0, len(summary.Cited))
	for _, id := range summary.Cited {
		ref, err := ParseMailMessageRef(id)
		if err != nil {
			return err
		}
		refs = append(refs, ref)
	}
	seen := true
	return setFlags(ctx, refs, &MailInboxFlags{Seen: &seen})
}

// The card as terminal lines: how many messages were read and cited, each by sender and subject, those not cited as not
// in the summary. The closing message's text is the message bubble's, shown before it.
func renderHarnessMailSummary(event *HarnessEvent) ([]string, error) {
	summary := event.MailSummary()
	if summary == nil {
		return nil, errHarnessMailSummaryInvalid
	}
	lines := []string{fmt.Sprintf("Mail summary: %d messages read, %d in the summary", len(summary.Messages), len(summary.Cited))}
	for _, message := range summary.Messages {
		mark := "  in the summary: "
		if !message.Cited {
			mark = "  not in the summary: "
		}
		lines = append(lines, mark+message.Sender+": "+message.Subject)
	}
	return lines, nil
}

// Installs the card in the Harness's event registry.
func init() {
	RegisterHarnessEventType(HarnessEventMailSummary, renderHarnessMailSummary)
}
