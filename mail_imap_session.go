//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension

// One IMAP session (MAIL-M8-07): go-imap's imapserver.Session on the MailImapStore of the network whose credential
// its LOGIN matched, keeping the selected folder's snapshot as the client last saw it, so its sequence numbers hold
// between commands. Poll and Idle read the folder again and tell the client what moved: EXPUNGE for each message
// gone, highest first, EXISTS for new ones, FETCH FLAGS for flags changed.
//
//	refused   CREATE, DELETE, RENAME and APPEND: folders follow the mailbox and its labels, and mail enters only by
//	          deposit (§15.7). STORE under EXAMINE, which go-imap leaves to the session. MOVE and COPY only as
//	          mail_imap_move.go makes them: into INBOX, Archive or Trash, and COPY into Archive alone (QD-1477)
//	flags     \Seen, \Flagged and \Deleted, as MailImapStore keeps them; a FETCH of BODY[] sets \Seen as RFC 9051
//	          §6.4.5 says, BODY.PEEK[] and EXAMINE never
//	erased    a message whose keys are gone answers no byte of its body (§2.18): FETCH leaves it out, never a copy
//	replaced  a credential made anew ends the session of the one before: BYE at its next command, at once in IDLE, and
//	          before the next body of a FETCH under way (MailLocalSignIn)
//	fetch     a message's bytes come in a blob and every item is made from it at offsets (mail_imap_fetch.go), so no
//	          FETCH holds a message whole (R-EVS-14, owner decision 815). The next few are read as one is written
//
// Safe for concurrent use, which go-imap needs: it drives a session from one goroutine, but when a client ends IDLE
// with anything but DONE, or the connection drops, it moves on without waiting for the session's Idle to return, so
// IDLE's poll can meet the next command or Close. Commands hold commandLock throughout; IDLE's poll holds it only to
// read the session and to apply what it read, never across the read, and applies nothing once its IDLE has stopped
// or the snapshot it read against was replaced. A command that changes the snapshot replaces it, never edits it.

package sidecar

import (
	"context"
	"errors"
	"math"
	"net"
	"slices"
	"sync"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
)

// What a refused command answers.
var (
	errMailImapNotSupported = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeCannot, Text: "Folders follow the mailbox; mail arrives only by deposit"}
	errMailImapNoFolder     = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeNonExistent, Text: "No such folder"}
	errMailImapUnavailable  = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeUnavailable, Text: "The mailbox cannot be read now"}
	errMailImapSomeUnread   = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeUnavailable, Text: "Some of the messages cannot be read now, try again"}
	errMailImapFlagRefused  = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeCannot, Text: "Only \\Seen, \\Flagged and \\Deleted are kept, and nothing here erases"}
	errMailImapReadOnly     = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeCannot, Text: "The folder was opened read-only"}
	errMailImapReplaced     = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeAuthenticationFailed, Text: "The mail credential was replaced; sign in with the new one"}
)

// The flags every folder offers and keeps.
var mailImapFlags = []imap.Flag{imap.FlagSeen, imap.FlagFlagged, imap.FlagDeleted}

// One connection's session: see the file header.
type mailImapSession struct {
	server *MailImapServer
	conn   *imapserver.Conn
	// held across each command, and by IDLE's poll while it reads the session and applies what it read, so neither
	// meets the other halfway; a lock of its own, never stateLock, since a command holds it across its store calls
	commandLock sync.Mutex
	// the account LOGIN matched, what it keeps of the login, and its store once built; nil before
	account *MailImapAccount
	signIn  *MailLocalSignIn
	store   *MailImapStore
	// what the person is told of the app's TLS while the session lasts, nil for nothing (mail_app_tls.go)
	appTold *mailAppKey
	// the selected folder's snapshot as the client last saw it; nil when none is selected
	snapshot *MailImapSnapshot
	// the folder was opened with EXAMINE
	readOnly bool
}

// A session for conn on server.
func newMailImapSession(server *MailImapServer, conn *imapserver.Conn) *mailImapSession {
	return &mailImapSession{server: server, conn: conn}
}

// See imapserver.Session: called once, at the connection's end.
func (self *mailImapSession) Close() error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	self.snapshot = nil
	self.server.sessionClosed()
	return nil
}

// LOGIN against every account's credential, a refusal's cost waited before it answers.
func (self *mailImapSession) Login(username string, password string) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	ctx, done := self.server.commandContext()
	defer done()
	var conn net.Conn
	if self.conn != nil {
		conn = self.conn.NetConn()
	}
	accounts := self.server.accounts()
	credentials := make([]*MailLocalCredential, len(accounts))
	for index, account := range accounts {
		credentials[index] = account.Credential
	}
	index := self.server.login.Check(ctx, mailImapClient(conn), username, password, credentials)
	if index < 0 {
		return imapserver.ErrAuthFailed
	}
	self.appTold = self.server.apps.signedIn(DaemonLocalImap, accounts[index].NetworkId, conn)
	self.account = accounts[index]
	self.signIn = newMailLocalSignIn(credentials[index], username, password)
	return nil
}

// Nil while the credential LOGIN took stands, the app told of as still connected. Once another replaced it the
// connection ends with BYE, and the command that asked reads and changes nothing.
func (self *mailImapSession) standsWithLock() error {
	if self.signIn == nil || !self.signIn.Replaced() {
		self.server.apps.stillSignedIn(self.appTold)
		return nil
	}
	if self.conn != nil {
		self.conn.Bye(errMailImapReplaced.Text)
	}
	return errMailImapReplaced
}

// The account's store, built at its first use, for a session whose credential stands.
func (self *mailImapSession) mailboxWithLock() (*MailImapStore, error) {
	if err := self.standsWithLock(); err != nil {
		return nil, err
	}
	if self.store != nil {
		return self.store, nil
	}
	if self.account == nil || self.account.Store == nil {
		return nil, errMailImapUnavailable
	}
	store, err := self.account.Store()
	if err != nil {
		return nil, errMailImapUnavailable
	}
	self.store = store
	return store, nil
}

// A store error as the client reads it.
func mailImapError(err error) error {
	var imapErr *imap.Error
	switch {
	case errors.As(err, &imapErr):
		return err
	case errors.Is(err, ErrMailImapFolderAbsent):
		return errMailImapNoFolder
	case errors.Is(err, ErrMailImapFlagRefused):
		return errMailImapFlagRefused
	}
	return errMailImapUnavailable
}

// The folder as the mailbox stands now.
func (self *mailImapSession) readWithLock(folder string) (*MailImapSnapshot, error) {
	store, err := self.mailboxWithLock()
	if err != nil {
		return nil, err
	}
	ctx, done := self.server.commandContext()
	defer done()
	snapshot, err := store.Select(ctx, folder)
	if err != nil {
		return nil, mailImapError(err)
	}
	return snapshot, nil
}

// See imapserver.Session.
func (self *mailImapSession) Select(mailbox string, options *imap.SelectOptions) (*imap.SelectData, error) {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	snapshot, err := self.readWithLock(mailbox)
	if err != nil {
		return nil, err
	}
	self.snapshot = snapshot
	self.readOnly = options != nil && options.ReadOnly
	return &imap.SelectData{
		Flags:          mailImapFlags,
		PermanentFlags: mailImapFlags,
		NumMessages:    uint32(len(snapshot.Messages)),
		UIDNext:        imap.UID(snapshot.Next),
		UIDValidity:    snapshot.Validity,
	}, nil
}

// See imapserver.Session.
func (self *mailImapSession) Create(mailbox string, options *imap.CreateOptions) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return errMailImapNotSupported
}

// See imapserver.Session.
func (self *mailImapSession) Delete(mailbox string) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return errMailImapNotSupported
}

// See imapserver.Session.
func (self *mailImapSession) Rename(mailbox string, newName string, options *imap.RenameOptions) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return errMailImapNotSupported
}

// Every folder counts as subscribed, so a subscription changes nothing.
func (self *mailImapSession) Subscribe(mailbox string) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return nil
}

// See Subscribe.
func (self *mailImapSession) Unsubscribe(mailbox string) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return nil
}

// See imapserver.Session.
func (self *mailImapSession) List(w *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	if len(patterns) == 0 {
		// RFC 9051 §6.3.9: an empty pattern asks only for the delimiter
		return w.WriteList(&imap.ListData{Attrs: []imap.MailboxAttr{imap.MailboxAttrNoSelect}, Delim: MailImapDelimiter})
	}
	store, err := self.mailboxWithLock()
	if err != nil {
		return err
	}
	ctx, done := self.server.commandContext()
	defer done()
	folders, err := store.Folders(ctx)
	if err != nil {
		return mailImapError(err)
	}
	for _, folder := range folders {
		if !slices.ContainsFunc(patterns, func(pattern string) bool {
			return imapserver.MatchList(folder.Name, MailImapDelimiter, ref, pattern)
		}) {
			continue
		}
		data := &imap.ListData{Delim: MailImapDelimiter, Mailbox: folder.Name}
		if folder.SpecialUse != "" {
			data.Attrs = append(data.Attrs, imap.MailboxAttr(folder.SpecialUse))
		}
		if err := w.WriteList(data); err != nil {
			return err
		}
	}
	return nil
}

// See imapserver.Session.
func (self *mailImapSession) Status(mailbox string, options *imap.StatusOptions) (*imap.StatusData, error) {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	snapshot, err := self.readWithLock(mailbox)
	if err != nil {
		return nil, err
	}
	count := uint32(len(snapshot.Messages))
	unseen := uint32(0)
	deleted := uint32(0)
	size := int64(0)
	for _, message := range snapshot.Messages {
		if message.Flags == nil || !message.Flags.Seen {
			unseen += 1
		}
		if slices.Contains(message.ImapFlags(), MailImapFlagDeleted) {
			deleted += 1
		}
		size += int64(message.Size())
	}
	// go-imap writes each item the client named without looking whether the session gave it, so every one it reads is
	// given: Thunderbird names RECENT, and \Recent is a flag no folder here keeps
	recent := uint32(0)
	return &imap.StatusData{
		Mailbox:        snapshot.Folder,
		NumMessages:    &count,
		NumRecent:      &recent,
		UIDNext:        imap.UID(snapshot.Next),
		UIDValidity:    snapshot.Validity,
		NumUnseen:      &unseen,
		NumDeleted:     &deleted,
		Size:           &size,
		DeletedStorage: new(int64),
	}, nil
}

// See imapserver.Session.
func (self *mailImapSession) Append(mailbox string, r imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return nil, errMailImapNotSupported
}

// Reads the selected folder again and writes what moved since the client last saw it: what go-imap calls after each
// command, on the command's goroutine.
func (self *mailImapSession) Poll(w *imapserver.UpdateWriter, allowExpunge bool) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	// a NOOP with no folder selected learns of it here
	if err := self.standsWithLock(); err != nil {
		return err
	}
	if self.snapshot == nil {
		return nil
	}
	next, err := self.readWithLock(self.snapshot.Folder)
	if err != nil {
		return err
	}
	return self.applyWithLock(w, next, allowExpunge)
}

// Writes what moved between the snapshot the client last saw and next, the folder read again, and keeps next as the
// client's. With allowExpunge false a message gone stays in the snapshot until a poll may expunge it. A folder whose
// UIDs were reset ends the connection with BYE, since the client must select it again under the new UIDVALIDITY.
func (self *mailImapSession) applyWithLock(w *imapserver.UpdateWriter, next *MailImapSnapshot, allowExpunge bool) error {
	if next == self.snapshot {
		return nil
	}
	if next.Validity != self.snapshot.Validity {
		if self.conn != nil {
			self.conn.Bye("The folder's UIDs were reset; select it again")
		}
		return errMailImapUnavailable
	}
	nextByUid := map[uint32]*MailImapMessage{}
	for _, message := range next.Messages {
		nextByUid[message.Uid] = message
	}
	kept := []*MailImapMessage{}
	gone := []uint32{}
	for index, message := range self.snapshot.Messages {
		if _, ok := nextByUid[message.Uid]; ok || !allowExpunge {
			kept = append(kept, message)
			continue
		}
		gone = append(gone, uint32(index+1))
	}
	// highest first, so each sequence number is the client's at the moment it reads it
	for i := len(gone) - 1; 0 <= i; i -= 1 {
		if err := w.WriteExpunge(gone[i]); err != nil {
			return err
		}
	}
	lastUid := uint32(0)
	if 0 < len(self.snapshot.Messages) {
		lastUid = self.snapshot.Messages[len(self.snapshot.Messages)-1].Uid
	}
	for index, message := range kept {
		current, ok := nextByUid[message.Uid]
		if !ok {
			continue
		}
		if !slices.Equal(current.ImapFlags(), message.ImapFlags()) {
			if err := w.WriteMessageFlags(uint32(index+1), imap.UID(current.Uid), mailImapFlagList(current)); err != nil {
				return err
			}
		}
		kept[index] = current
	}
	added := 0
	for _, message := range next.Messages {
		if lastUid < message.Uid {
			kept = append(kept, message)
			added += 1
		}
	}
	if 0 < added {
		if err := w.WriteNumMessages(uint32(len(kept))); err != nil {
			return err
		}
	}
	if slices.Equal(kept, next.Messages) {
		// the store's own, which it gives again while the mailbox stands
		self.snapshot = next
		return nil
	}
	self.snapshot = &MailImapSnapshot{Folder: next.Folder, Validity: next.Validity, Next: next.Next, Messages: kept}
	return nil
}

// Polls, then waits for the mailbox's hint, a change through the store, a credential made anew, or IdlePollInterval, and
// polls again, until stop. Each wait subscribes just before the poll it follows, so a change between the two wakes it. No poll starts
// once the server has ended, a hint, a change or a timer taken as it ended included, so nothing more is written to the
// client past the end, and an ended server asks the clock for nothing.
func (self *mailImapSession) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	// select takes any of its ready cases at random: a case taken as the server ended reads as the end
	for self.server.ctx.Err() == nil {
		select {
		case <-stop:
			// go-imap may have moved on already, so a stopped IDLE polls no more
			return nil
		default:
		}
		revised, hinted, installed, err := self.idlePoll(w, stop)
		if err != nil {
			return err
		}
		if self.server.ctx.Err() != nil {
			// a server that ended as the poll ran asks the clock for nothing
			return nil
		}
		select {
		case <-stop:
			return nil
		case <-self.server.ctx.Done():
		case <-revised:
		case <-hinted:
		case <-installed:
		case <-self.server.clock.After(self.server.settings.IdlePollInterval):
		}
	}
	return nil
}

// One of IDLE's polls: the session read under commandLock, the folder read without it, and what moved applied under it
// again only while stop is open and the snapshot is the one read against, so a command or Close that ran meanwhile
// wins and the poll applies nothing. Answers the channels the next wait takes, subscribed before the read.
func (self *mailImapSession) idlePoll(w *imapserver.UpdateWriter, stop <-chan struct{}) (chan struct{}, chan struct{}, chan struct{}, error) {
	var revised chan struct{}
	var hinted chan struct{}
	var installed chan struct{}
	var snapshot *MailImapSnapshot
	var store *MailImapStore
	ended := func() error {
		self.commandLock.Lock()
		defer self.commandLock.Unlock()
		select {
		case <-stop:
			// the next command, or Close, has the connection now
			return nil
		default:
		}
		if self.signIn != nil {
			installed = self.signIn.Installed()
		}
		if err := self.standsWithLock(); err != nil {
			return err
		}
		if self.store != nil {
			_, revised = self.store.Revision()
		}
		if self.account != nil && self.account.Hints != nil {
			_, hinted = self.account.Hints()
		}
		snapshot = self.snapshot
		if snapshot != nil {
			store, _ = self.mailboxWithLock()
		}
		return nil
	}()
	if ended != nil {
		return revised, hinted, installed, ended
	}
	if snapshot == nil || store == nil {
		return revised, hinted, installed, nil
	}
	ctx, done := self.server.commandContext()
	next, err := store.Select(ctx, snapshot.Folder)
	done()
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	select {
	case <-stop:
		return revised, hinted, installed, nil
	default:
	}
	if self.snapshot != snapshot {
		return revised, hinted, installed, nil
	}
	if err != nil {
		return revised, hinted, installed, mailImapError(err)
	}
	return revised, hinted, installed, self.applyWithLock(w, next, true)
}

// See imapserver.Session.
func (self *mailImapSession) Unselect() error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	self.snapshot = nil
	self.readOnly = false
	return nil
}

// \Deleted already moved each message it was set on to Trash (MailImapStore.SetFlags), so EXPUNGE reads the folder
// again and expunges what left it, of uids alone for UID EXPUNGE.
func (self *mailImapSession) Expunge(w *imapserver.ExpungeWriter, uids *imap.UIDSet) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	if self.snapshot == nil {
		return nil
	}
	next, err := self.readWithLock(self.snapshot.Folder)
	if err != nil {
		return err
	}
	if next.Validity != self.snapshot.Validity {
		if self.conn != nil {
			self.conn.Bye("The folder's UIDs were reset; select it again")
		}
		return errMailImapUnavailable
	}
	present := map[uint32]bool{}
	for _, message := range next.Messages {
		present[message.Uid] = true
	}
	kept := []*MailImapMessage{}
	for index := len(self.snapshot.Messages) - 1; 0 <= index; index -= 1 {
		message := self.snapshot.Messages[index]
		if !present[message.Uid] && (uids == nil || uids.Contains(imap.UID(message.Uid))) {
			if err := w.WriteExpunge(uint32(index + 1)); err != nil {
				return err
			}
			continue
		}
		kept = append(kept, message)
	}
	slices.Reverse(kept)
	self.snapshot = &MailImapSnapshot{Folder: self.snapshot.Folder, Validity: self.snapshot.Validity, Next: next.Next, Messages: kept}
	return nil
}

// The messages of numSet in the snapshot, with their sequence numbers, "*" resolved against it as RFC 9051 §9 says:
// the last sequence number, or the last message's UID.
func (self *mailImapSession) selectedWithLock(numSet imap.NumSet) ([]uint32, []*MailImapMessage) {
	seqNums := []uint32{}
	messages := []*MailImapMessage{}
	if self.snapshot == nil || numSet == nil || imap.IsSearchRes(numSet) {
		// no SEARCHRES is offered, so "$" names nothing
		return seqNums, messages
	}
	count := uint32(len(self.snapshot.Messages))
	lastUid := uint32(0)
	if 0 < count {
		lastUid = self.snapshot.Messages[count-1].Uid
	}
	resolve := func(start uint32, stop uint32, max uint32) (uint32, uint32) {
		dynamic := false
		if start == 0 {
			start, dynamic = max, true
		}
		if stop == 0 {
			stop, dynamic = max, true
		}
		if dynamic && stop < start {
			start, stop = stop, start
		}
		return start, stop
	}
	for index, message := range self.snapshot.Messages {
		seqNum := uint32(index + 1)
		taken := false
		switch set := numSet.(type) {
		case imap.SeqSet:
			for _, r := range set {
				start, stop := resolve(r.Start, r.Stop, count)
				taken = taken || (start <= seqNum && seqNum <= stop)
			}
		case imap.UIDSet:
			for _, r := range set {
				start, stop := resolve(uint32(r.Start), uint32(r.Stop), lastUid)
				taken = taken || (start <= message.Uid && message.Uid <= stop)
			}
		}
		if taken {
			seqNums = append(seqNums, seqNum)
			messages = append(messages, message)
		}
	}
	return seqNums, messages
}

// The message's IMAP flags as go-imap's.
func mailImapFlagList(message *MailImapMessage) []imap.Flag {
	flags := []imap.Flag{}
	for _, flag := range message.ImapFlags() {
		flags = append(flags, imap.Flag(flag))
	}
	return flags
}

// Sets \Seen on the messages a FETCH of BODY[] reads, in one push, and answers them with the flag set; nil when the
// folder is read-only or every one is seen already.
func (self *mailImapSession) markSeenWithLock(messages []*MailImapMessage, options *imap.FetchOptions) (map[uint32]*MailImapMessage, error) {
	if self.readOnly || !slices.ContainsFunc(options.BodySection, func(section *imap.FetchItemBodySection) bool { return !section.Peek }) {
		return nil, nil
	}
	unseen := []*MailImapMessage{}
	for _, message := range messages {
		if message.Flags == nil || !message.Flags.Seen {
			unseen = append(unseen, message)
		}
	}
	if len(unseen) == 0 {
		return nil, nil
	}
	store, err := self.mailboxWithLock()
	if err != nil {
		return nil, err
	}
	ctx, done := self.server.commandContext()
	defer done()
	if err := store.SetFlags(ctx, self.snapshot.Folder, unseen, []*MailImapFlagChange{{Flag: MailImapFlagSeen, Set: true}}); err != nil {
		return nil, mailImapError(err)
	}
	seen := map[uint32]*MailImapMessage{}
	for _, message := range unseen {
		flags := &MailFlags{}
		if message.Flags != nil {
			copied := *message.Flags
			flags = &copied
		}
		flags.Seen = true
		copied := *message
		copied.Flags = flags
		seen[message.Uid] = &copied
	}
	return seen, nil
}

// See imapserver.Session. A message whose bytes cannot be read, its keys gone among the reasons, is left out of the
// answer rather than answered from anything kept (§2.18). Where it is lost for good the answer ends OK, so no program
// asks for it for ever (mailImapBodyLost); where a later read may give it the answer ends NO after the messages that
// were read, since a program takes one an OK leaves out as gone (RFC 9051 §6.4.5).
func (self *mailImapSession) Fetch(w *imapserver.FetchWriter, numSet imap.NumSet, options *imap.FetchOptions) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	if err := self.standsWithLock(); err != nil {
		return err
	}
	seqNums, messages := self.selectedWithLock(numSet)
	if len(messages) == 0 {
		return nil
	}
	seen, err := self.markSeenWithLock(messages, options)
	if err != nil {
		return err
	}
	if 0 < len(seen) {
		// a new snapshot, never an edit of the one an IDLE poll may hold
		kept := slices.Clone(self.snapshot.Messages)
		for index, message := range messages {
			if changed := seen[message.Uid]; changed != nil {
				kept[seqNums[index]-1] = changed
			}
		}
		self.snapshot = &MailImapSnapshot{Folder: self.snapshot.Folder, Validity: self.snapshot.Validity, Next: self.snapshot.Next, Messages: kept}
	}
	needBody := options.Envelope || options.BodyStructure != nil || 0 < len(options.BodySection)
	var bodies *mailImapBodies
	if needBody {
		store, err := self.mailboxWithLock()
		if err != nil {
			return err
		}
		bodies = newMailImapBodies(self.server, store, messages)
		defer bodies.Close()
	}
	unread := false
	for index, message := range messages {
		if changed := seen[message.Uid]; changed != nil {
			message = changed
		}
		var raw *Blob
		if needBody {
			// a credential made anew ends the answer here
			if err := self.standsWithLock(); err != nil {
				return err
			}
			var err error
			if raw, err = bodies.Take(index); err != nil {
				unread = unread || !mailImapBodyLost(message.Key.RepoId != bodies.store.mailboxId, err)
				continue
			}
		}
		err := self.fetchMessage(w, seqNums[index], message, raw, options, seen[message.Uid] != nil)
		if raw != nil {
			raw.Close()
		}
		if err != nil {
			return err
		}
	}
	if unread {
		return errMailImapSomeUnread
	}
	return nil
}

// Whether err, a body's, stands however often the message is asked for: it was purged, removed or its key erased, it is
// past the bound, what is stored of it is no message's bytes, or it is a group's whose repo this device reads no more.
// Any other error, a store away, an object the store misses for now or a key still on its way, may be gone at the next
// read.
func mailImapBodyLost(ofGroup bool, err error) bool {
	for _, lost := range []error{
		ErrMailImapMessagePurged, ErrMailStoreTooLarge, ErrEvsPathAbsent, ErrEvsErased,
		ErrEvsSealInvalid, ErrEvsRecordInvalid, ErrEvsSegmentInvalid, ErrEvsEntryRefused,
	} {
		if errors.Is(err, lost) {
			return true
		}
	}
	return ofGroup && evsScopeRefused(err)
}

// The bodies one FETCH answers, small ones read together and a few reads ahead of the one it writes
// (MailImapServerSettings.FetchAheadCount, FetchTogetherCount). For the one goroutine that answers.
type mailImapBodies struct {
	server   *MailImapServer
	store    *MailImapStore
	messages []*MailImapMessage
	ctx      context.Context
	cancel   context.CancelFunc
	reads    sync.WaitGroup
	// the reads begun whose messages are not all taken yet, in the messages' order, the messages of theirs not taken yet,
	// and the bytes these messages' entries say they hold
	pending      []*mailImapBodyRead
	pendingCount int
	pendingBytes int64
	// what reads the small ones, from the first such read on, and the last such read begun, which the next one follows
	together *mailImapTogether
	last     *mailImapBodyRead
}

// One read, and what it leaves for each of its messages not taken yet.
type mailImapBodyRead struct {
	messages []*MailImapMessage
	done     chan struct{}
	raws     []*Blob
	errs     []error
}

// Reads the bodies of messages in order, until close or the server's end.
func newMailImapBodies(server *MailImapServer, store *MailImapStore, messages []*MailImapMessage) *mailImapBodies {
	ctx, cancel := context.WithCancel(server.ctx)
	return &mailImapBodies{server: server, store: store, messages: messages, ctx: ctx, cancel: cancel}
}

// The body of the message at index, which the caller closes: index rises by one at each call.
func (self *mailImapBodies) Take(index int) (*Blob, error) {
	for next := index + self.pendingCount; next < len(self.messages); next = index + self.pendingCount {
		messages, byteCount := self.next(next)
		if index < next && (self.server.settings.FetchAheadCount <= len(self.pending) || self.server.settings.FetchAheadByteCount-self.pendingBytes < byteCount) {
			break
		}
		self.begin(messages, byteCount)
	}
	read := self.pending[0]
	<-read.done
	raw, err := read.raws[0], read.errs[0]
	self.pendingCount -= 1
	self.pendingBytes -= mailImapBodyByteCount(read.messages[0])
	read.messages, read.raws, read.errs = read.messages[1:], read.raws[1:], read.errs[1:]
	if len(read.messages) == 0 {
		self.pending = self.pending[1:]
	}
	return raw, err
}

// The messages from index on that one read takes, and their bytes: the first, and where it is small the small ones
// right after it.
func (self *mailImapBodies) next(index int) ([]*MailImapMessage, int64) {
	settings := self.server.settings
	count, byteCount := 1, mailImapBodyByteCount(self.messages[index])
	if byteCount <= settings.FetchTogetherByteCount && self.store.readsTogether() {
		for ; count < settings.FetchTogetherCount && index+count < len(self.messages); count += 1 {
			more := mailImapBodyByteCount(self.messages[index+count])
			if settings.FetchTogetherByteCount < more {
				break
			}
			byteCount += more
		}
	}
	return self.messages[index : index+count], byteCount
}

// A message's size, held to what a byte count can say.
func mailImapBodyByteCount(message *MailImapMessage) int64 {
	return int64(min(message.Size(), math.MaxInt64))
}

// Starts one read of messages, a group of small ones after the group before it, since those share one reader.
func (self *mailImapBodies) begin(messages []*MailImapMessage, byteCount int64) {
	read := &mailImapBodyRead{messages: messages, done: make(chan struct{})}
	self.pending = append(self.pending, read)
	self.pendingCount += len(messages)
	self.pendingBytes += byteCount
	var before *mailImapBodyRead
	if 1 < len(messages) {
		if self.together == nil {
			self.together = self.store.together()
		}
		before, self.last = self.last, read
	}
	self.reads.Go(func() {
		defer close(read.done)
		if before != nil {
			<-before.done
		}
		ctx, done := self.server.commandContextOf(self.ctx)
		defer done()
		if len(messages) == 1 {
			raw, err := self.store.Body(ctx, messages[0])
			read.raws, read.errs = []*Blob{raw}, []error{err}
			return
		}
		read.raws, read.errs = self.together.bodies(ctx, messages)
	})
}

// Ends the reads no one took and closes what they read.
func (self *mailImapBodies) Close() {
	self.cancel()
	self.reads.Wait()
	for _, read := range self.pending {
		for _, raw := range read.raws {
			if raw != nil {
				raw.Close()
			}
		}
	}
	self.pending, self.pendingCount, self.pendingBytes = nil, 0, 0
	if self.together != nil {
		self.together.together.close()
	}
}

// One message's FETCH response: its bytes, where the items ask for them, read from raw at offsets, never held whole
// (mail_imap_fetch.go; owner decision 815).
func (self *mailImapSession) fetchMessage(w *imapserver.FetchWriter, seqNum uint32, message *MailImapMessage, raw *Blob, options *imap.FetchOptions, flagsChanged bool) error {
	response := w.CreateMessage(seqNum)
	if options.UID {
		response.WriteUID(imap.UID(message.Uid))
	}
	if options.Flags || flagsChanged {
		response.WriteFlags(mailImapFlagList(message))
	}
	if options.InternalDate {
		response.WriteInternalDate(message.InternalDate())
	}
	if options.RFC822Size {
		response.WriteRFC822Size(int64(message.Size()))
	}
	if options.Envelope {
		if envelope, ok := mailImapEnvelope(raw); ok {
			response.WriteEnvelope(envelope)
		}
	}
	if options.BodyStructure != nil {
		response.WriteBodyStructure(mailImapBodyStructure(raw, self.server.settings))
	}
	for _, section := range options.BodySection {
		if err := mailImapFetchSection(response, raw, section); err != nil {
			return err
		}
	}
	return response.Close()
}

// STORE as f/ ops: +FLAGS sets, -FLAGS clears, FLAGS sets what it names and clears the rest the store keeps. Refused
// under EXAMINE.
func (self *mailImapSession) Store(w *imapserver.FetchWriter, numSet imap.NumSet, flags *imap.StoreFlags, options *imap.StoreOptions) error {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	if self.snapshot == nil {
		return errMailImapNoFolder
	}
	if self.readOnly {
		return errMailImapReadOnly
	}
	seqNums, messages := self.selectedWithLock(numSet)
	changes := []*MailImapFlagChange{}
	named := map[string]bool{}
	for _, flag := range flags.Flags {
		named[string(flag)] = true
		switch flags.Op {
		case imap.StoreFlagsAdd, imap.StoreFlagsSet:
			changes = append(changes, &MailImapFlagChange{Flag: string(flag), Set: true})
		case imap.StoreFlagsDel:
			changes = append(changes, &MailImapFlagChange{Flag: string(flag), Set: false})
		}
	}
	if flags.Op == imap.StoreFlagsSet {
		for _, flag := range []string{MailImapFlagSeen, MailImapFlagFlagged} {
			if !named[flag] {
				changes = append(changes, &MailImapFlagChange{Flag: flag, Set: false})
			}
		}
	}
	store, err := self.mailboxWithLock()
	if err != nil {
		return err
	}
	ctx, done := self.server.commandContext()
	defer done()
	if err := store.SetFlags(ctx, self.snapshot.Folder, messages, changes); err != nil {
		return mailImapError(err)
	}
	if flags.Silent {
		return nil
	}
	// the flags as the folder now reads them
	next, err := store.Select(ctx, self.snapshot.Folder)
	if err != nil {
		return mailImapError(err)
	}
	nextByUid := map[uint32]*MailImapMessage{}
	for _, message := range next.Messages {
		nextByUid[message.Uid] = message
	}
	// the client is told these flags now, so no poll tells it them again: a new snapshot, never an edit of the one an
	// IDLE poll may hold
	kept := slices.Clone(self.snapshot.Messages)
	self.snapshot = &MailImapSnapshot{Folder: self.snapshot.Folder, Validity: self.snapshot.Validity, Next: self.snapshot.Next, Messages: kept}
	for index, message := range messages {
		current, ok := nextByUid[message.Uid]
		if !ok {
			// it left the folder, a \Deleted outside Trash among the reasons: the next poll expunges it
			continue
		}
		kept[seqNums[index]-1] = current
		response := w.CreateMessage(seqNums[index])
		response.WriteUID(imap.UID(current.Uid))
		response.WriteFlags(mailImapFlagList(current))
		if err := response.Close(); err != nil {
			return err
		}
	}
	return nil
}

// See imapserver.Session: into Archive, which archives the messages, and refused anywhere else (mail_imap_move.go).
func (self *mailImapSession) Copy(numSet imap.NumSet, dest string) (*imap.CopyData, error) {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	return self.transferWithLock(numSet, dest, false)
}
