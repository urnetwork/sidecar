//go:build !ios_extension && !sidecar_http

// Mail kept as references in session entries (DESIGN-COMPUTE §23.11's Records, §24.9; D-MAILCAL-8; MAILCAL-M13-08):
// the record keeps a mail tool's call and, for the messages it returned, a reference, never the text, which stays in
// the mailbox; a rebuild re-renders the text from the mailbox and checks it against the hash the journal kept, so the
// call stays exact while the message stands, and after DESIGN §15.7's erasure the node reads as erased.
//
//	reference  HarnessMailReference: the reference a mail tool's result carries in its details (harness_mail.go's
//	           mail_reference), as the journal's SessionMailReference, which the recorder hands the journal
//	           (harness_record.go); a mail tool's result that carries none, an error among them, is given an empty one,
//	           so the journal keeps no message's text, and its re-render reads unverifiable. A call's request_sha256 is
//	           of the text it carried, put back in the recorded item (harnessMailRecordedItem), so it stays exact while
//	           the message stands
//	re-render  HarnessMailRerender, the journal's SessionMailRestorer: a mail_read's message read again at the call's
//	           start and max_chars and rendered as the call rendered it, its sign-in withholding as the call applied
//	           it; an erased message answers ErrSessionMailErased. A listing is not re-rendered, its marks having changed
//	           since, so it reads unverifiable. No rebuild is given it yet, so a mail node reads unverifiable there, with
//	           no alarm; a rebuild is to check a call against the current release's renderers alone, a reference naming
//	           no version of what it renders by (QD-1631, which supersedes QD-1619)
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// A reference that names no single message, or a listing's: it is not re-rendered.
var errHarnessMailNotRerendered = errors.New("mail: only one message's read is re-rendered from the mailbox")

// The reference a mail tool's journaled result carries (see the file header), nil for a node of any other tool. A mail
// tool's result that carries none is given an empty one naming no message.
func HarnessMailReference(node *HarnessJournalNode) *SessionMailReference {
	if node == nil || node.Tool == nil || !sessionMailTool(node.Tool.Name) || !node.Tool.BuiltIn {
		return nil
	}
	reference := &SessionMailReference{MessageIds: []string{}}
	if node.Entry == nil || node.Entry.Message() == nil {
		return reference
	}
	details := &harnessMailDetails{}
	if err := json.Unmarshal(node.Entry.Message().Details(), details); err != nil || details.MailReference == nil {
		return reference
	}
	kept := details.MailReference
	if repoBytes, err := hex.DecodeString(kept.RepoId); err == nil && len(repoBytes) == len(Id{}) {
		reference.RepoId = Id(repoBytes)
	}
	reference.MessageIds = append(reference.MessageIds, kept.MessageIds...)
	reference.Start, reference.MaxChars, reference.SignInWithheld = kept.Start, kept.MaxChars, kept.SignInWithheld
	return reference
}

// A journaled node's recorded item as a call's request_sha256 reads it: item, but a mail tool's result, kept by its
// reference, with the text the call carries put back as its content, as a rebuild puts back what it re-renders. A node
// read back from the record carries its reference in the text's place, and so does its recorded item.
func harnessMailRecordedItem(node *HarnessJournalNode, item []byte) ([]byte, error) {
	if HarnessMailReference(node) == nil || node.Entry == nil {
		return item, nil
	}
	entry, err := node.Entry.Json()
	if err != nil {
		return nil, err
	}
	live, err := sessionItemDecode(entry)
	if err != nil {
		return nil, err
	}
	recorded, err := sessionItemDecode(item)
	if err != nil {
		return nil, err
	}
	liveResult, recordedResult := sessionToolResultObject(live), sessionToolResultObject(recorded)
	if liveResult == nil || recordedResult == nil {
		return item, nil
	}
	recordedResult["content"] = []any{map[string]any{"type": "text", "text": sessionResultText(liveResult)}}
	return sessionCanonical(recorded)
}

// The re-render of a mail tool's result from the mailbox (see the file header's re-render row).
type HarnessMailRerender struct {
	tools *HarnessMailTools
}

var _ SessionMailRestorer = (*HarnessMailRerender)(nil)

// The re-render over tools.
func NewHarnessMailRerender(tools *HarnessMailTools) *HarnessMailRerender {
	return &HarnessMailRerender{tools: tools}
}

// See SessionMailRestorer: the text the call read, ErrSessionMailErased where its message is gone.
func (self *HarnessMailRerender) Restore(ctx context.Context, reference *SessionMailReference) (string, error) {
	if reference == nil || len(reference.MessageIds) != 1 || reference.MaxChars <= 0 {
		return "", errHarnessMailNotRerendered
	}
	month, messageId, err := harnessMailParseId(reference.MessageIds[0])
	if err != nil {
		return "", errHarnessMailNotRerendered
	}
	client, err := self.tools.mail()
	if err != nil {
		return "", err
	}
	withhold := func(ctx context.Context) bool { return reference.SignInWithheld }
	out, untrusted, _, err := self.tools.renderAs(ctx, client, month, messageId, reference.Start, reference.MaxChars, withhold)
	if errors.Is(err, ErrMailViewEntryAbsent) || errors.Is(err, ErrEvsPathAbsent) {
		return "", ErrSessionMailErased
	}
	if err != nil {
		return "", err
	}
	if out.Repo != reference.RepoId.String() {
		// the id now names a message of another repo: not the one the call read
		return "", errHarnessMailNotRerendered
	}
	result, err := harnessMailResult(out, untrusted, &harnessMailDetails{Kind: HarnessToolMailRead})
	if err != nil {
		return "", err
	}
	return result.Text, nil
}
