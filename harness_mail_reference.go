//go:build !ios_extension && !sidecar_http

// Mail kept as references in session entries (DESIGN-COMPUTE §23.11's Records, §24.9; D-MAILCAL-8; MAILCAL-M13-08), as
// the owner's S-REACH-6 has it (QD-1631): the record keeps a mail tool's call and, for the messages it returned, a
// reference with the SHA-256 of the text the model read, never the text, which stays in the mailbox. A call's
// request_sha256 holds that hash in the text's place, so a rebuild checks the call without the mailbox, and nothing
// re-renders the text: no renderer of mail is kept, frozen or versioned, for a rebuild.
//
//	reference  HarnessMailReference: the reference a mail tool's result carries in its details (harness_mail.go's
//	           mail_reference), as the journal's SessionMailReference, which the recorder hands the journal
//	           (harness_record.go); a mail tool's result that carries none, an error among them, is given an empty one,
//	           so the journal keeps no message's text. A call that carried the text reads inexact, the record holding
//	           the reference in its place (harness_record.go's exact)
//	presence   HarnessMailPresence, the journal's SessionMailPresence: whether each message a reference names still
//	           stands where the mail tools list and read it (MailClient.messageRepo), a read's or a listing's alike, so a
//	           rebuild reads a node erased once DESIGN §15.7's erasure took one; it keeps and shows no message's text.
//	           Erased is said of what was erased alone: a message that waits in a read-only mailbox stands, and one in a
//	           part of its month that does not read here, a group's this device lost say, is unknown. ur harness show
//	           gives its rebuild the Sidecar's (session_daemon_show.go)
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
)

// A reference whose message id names no message of the mailbox's, or one of another repo than the reference's.
var errHarnessMailNotTheMessage = errors.New("mail: the reference names no message of its mailbox")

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

// Whether the messages a mail reference names still stand (see the file header's presence row).
type HarnessMailPresence struct {
	tools *HarnessMailTools

	stateLock sync.Mutex
	// what the receiver this device reads its mail through answered once it was found away, nil for none
	away error
}

var _ SessionMailPresence = (*HarnessMailPresence)(nil)

// The presence check over tools' mailbox, for one rebuild: each further mail node of its path would wait anew on a
// receiver found away, and is answered as the first was.
func NewHarnessMailPresence(tools *HarnessMailTools) *HarnessMailPresence {
	return &HarnessMailPresence{tools: tools}
}

// See SessionMailPresence: nil where each message the reference names stands in its repo, a reference naming none
// among them; ErrSessionMailErased where the mailbox holds one no longer; any other error where that is not known.
func (self *HarnessMailPresence) Stands(ctx context.Context, reference *SessionMailReference) error {
	if reference == nil || len(reference.MessageIds) == 0 {
		return nil
	}
	client, err := self.tools.mail()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	away := self.away
	self.stateLock.Unlock()
	if away != nil {
		return away
	}
	for _, id := range reference.MessageIds {
		month, messageId, err := harnessMailParseId(id)
		if err != nil {
			return errHarnessMailNotTheMessage
		}
		repoId, err := client.messageRepo(ctx, month, messageId, reference.RepoId)
		switch {
		case errors.Is(err, errMailViewMonthPart):
			return err
		case errors.Is(err, ErrMailViewEntryAbsent) || errors.Is(err, ErrEvsPathAbsent):
			return ErrSessionMailErased
		case err != nil:
			if errors.Is(err, errMailReceiverAway) {
				self.stateLock.Lock()
				self.away = err
				self.stateLock.Unlock()
			}
			return err
		case !self.tools.names(reference, repoId):
			// the id now names a message of another repo: not the one the call read
			return errHarnessMailNotTheMessage
		}
	}
	return nil
}

// Whether reference can name a message that stands in repoId. A read's names the message's own repo. A listing's names the
// mailbox it was listed in, whichever group's repo a message of it is in, and none where the device read another's mailbox
// (a paired receiver's) under no id of its own.
func (self *HarnessMailTools) names(reference *SessionMailReference, repoId Id) bool {
	if reference.RepoId == repoId || reference.RepoId == (Id{}) {
		return true
	}
	mailboxId, err := self.mailboxId()
	return err == nil && reference.RepoId == mailboxId
}
