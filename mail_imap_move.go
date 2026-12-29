//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension

// MOVE (RFC 6851) and COPY in a session (QD-1477): the selected folder's messages into another through
// MailImapStore.Transfer, whose header's move row says what each makes of f/. Archive is the folder that needs them, an
// \Archive mailbox (RFC 6154) a client archives into and moves back out of, and a client that has MOVE deletes by it
// into Trash.
//
//	order     MOVE writes COPYUID, then go-imap's poll after the command writes an EXPUNGE for each message that left
//	          the folder, the moved ones among them, before the tagged OK, as RFC 6851 §3.3 orders them; COPY's poll
//	          does the same for a message a COPY into Archive took out of INBOX, since a message is in its folders by
//	          its flags and so is never in both
//	copyuid   COPYUID names each message the destination lists after, with the UID it took there, where those UIDs
//	          rise with the source's, since a UID set is sorted and pairs its members in order; otherwise the answer
//	          names none, which RFC 4315 and RFC 6851 §4.3 allow
//	fallback  a client without MOVE moves by COPY, then STORE \Deleted, then EXPUNGE: by UID, the COPY into Archive's
//	          EXPUNGE has already taken the message out of the folder, so the \Deleted names nothing and the message
//	          stays archived; by sequence number pipelined past the COPY, the numbers are the client's to keep, as
//	          RFC 9051 §5.5 says of every command that can expunge
//	refused   under EXAMINE, since both change the selected folder's messages; and whatever the store refuses
//
// Both hold commandLock throughout, as every command does (mail_imap_session.go).

package sidecar

import (
	"errors"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
)

// What a refused MOVE or COPY answers.
var errMailImapMoveRefused = &imap.Error{
	Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeCannot,
	Text: "Messages move into INBOX, Archive or Trash, and are copied into Archive alone; nothing leaves Sent or Spam but into Trash",
}

var _ imapserver.SessionMove = (*mailImapSession)(nil)

// See imapserver.SessionMove and the file header.
func (self *mailImapSession) Move(w *imapserver.MoveWriter, numSet imap.NumSet, dest string) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	data, err := self.transferWithLock(numSet, dest, true)
	if err != nil {
		return err
	}
	if data == nil {
		return nil
	}
	return w.WriteCopyData(data)
}

// The selected folder's messages of numSet into dest, moved or copied, and COPYUID's data, nil where it names none.
func (self *mailImapSession) transferWithLock(numSet imap.NumSet, dest string, move bool) (*imap.CopyData, error) {
	if self.snapshot == nil {
		return nil, errMailImapNoFolder
	}
	if self.readOnly {
		return nil, errMailImapReadOnly
	}
	_, messages := self.selectedWithLock(numSet)
	store, err := self.mailboxWithLock()
	if err != nil {
		return nil, err
	}
	ctx, done := self.server.commandContext()
	defer done()
	destination, err := store.Transfer(ctx, self.snapshot.Folder, dest, messages, move)
	if errors.Is(err, ErrMailImapMoveRefused) {
		return nil, errMailImapMoveRefused
	}
	if err != nil {
		return nil, mailImapError(err)
	}
	return mailImapCopyData(messages, destination), nil
}

// COPYUID's data for messages, in the source's UID order, as destination lists them: nil where destination is nil,
// none of them is in it, or their UIDs there do not rise with their own (the file header's copyuid row).
func mailImapCopyData(messages []*MailImapMessage, destination *MailImapSnapshot) *imap.CopyData {
	if destination == nil {
		return nil
	}
	destinationUids := map[MailImapKey]uint32{}
	for _, message := range destination.Messages {
		destinationUids[message.Key] = message.Uid
	}
	data := &imap.CopyData{UIDValidity: destination.Validity}
	last := uint32(0)
	for _, message := range messages {
		uid, ok := destinationUids[message.Key]
		if !ok {
			// passed over, as no longer where the client saw it
			continue
		}
		if uid <= last {
			return nil
		}
		last = uid
		data.SourceUIDs.AddNum(imap.UID(message.Uid))
		data.DestUIDs.AddNum(imap.UID(uid))
	}
	if len(data.SourceUIDs) == 0 {
		return nil
	}
	return data
}
