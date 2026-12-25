//go:build !sidecar_http && !ios_extension

// The member's sends and what became of each at every recipient domain (§15.7's or/, §15.10's step 4, §18.5's Mail
// status with QD-1749 and QD-1750, DESIGN-UI.md's B1, B12 and B14; NOTICE-12's Sent copy and Outbox; I-13). It keeps
// nothing of its own: a send is what the mailbox holds of it already, its copy in Sent and its or/ record.
//
//	sent      ListSends: the Sent folder's copies, newest first, a page at a time. Each names its send by its own
//	          Message-ID (MailOutboxMessageId) and carries the outcomes or/ holds for it now, each recipient domain's.
//	          Mail to the network's own addresses alone, and a send past or/'s 30 days, have none to show, and say so
//	          by an empty state
//	open      with Open, the sends still on their way or needing the person alone, for B1's row and the Outbox, whether
//	          or not this mailbox keeps a copy: every or/ record with such an outcome, every o/ entry no host has
//	          started, this device's own sends its queue still holds and those whose change the mailbox's holder
//	          refused (mail_send_copy_refused.go). A failed send whose copy the person moved to
//	          Trash is seen to and leaves this list, so the row need not stand for or/'s 30 days; one still on its way
//	          stays, since moving a copy stops nothing. While the mailbox's holder is away a send this device queued
//	          is told without its copy where the cache holds none
//	state     needs_attention where any domain's outcome is too_large, refused, tls_refused or failed, else on_its_way
//	          where any is queued or deferred, else sent; unread where the send's record could not be read now, which
//	          claims neither delivery nor failure
//	reads     the send watch's last read (mail_send_result.go) tells which record names which send, so a page reads
//	          again only the records it shows and the ones written since: a shard's names and a record at a time, and
//	          only a page's sends are held (R-EVS-14)
//
// A device paired with the network's mail receiver lists the receiver's (mail_remote_server.go). Drafts are kept by no
// device and are no part of this list. Nothing here logs an address, a domain or a send's id.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Where a listed send stands (the file header's state row). Format values: apps read them.
const (
	// It did not go to some domain, and will not on its own.
	MailSendStateAttention = "needs_attention"
	// Some domain's MX has not taken it yet, and it is tried without the person.
	MailSendStateOnItsWay = "on_its_way"
	// Every domain's MX took it.
	MailSendStateSent = "sent"
	// Its record could not be read now.
	MailSendStateUnread = "unread"
)

// What ListSends takes.
type MailSendListArgs struct {
	// The sends on their way or needing the person alone, in one answer with no cursor.
	Open bool
	// Sends after this one in the Sent folder's order; nil starts at the newest. Never with Open.
	After *MailListCursor
	// At most this many; non-positive, or past the settings' bound, takes the bound.
	Limit int
}

// One send as a list shows it.
type MailSendEntry struct {
	// What SendResult takes; nil for a copy whose Message-ID names no internet send.
	SendId *Id `json:"send_id,omitempty"`
	// MailSendState...; "" where the mailbox keeps no outcome of it.
	State string `json:"state,omitempty"`
	// Its copy's time, else its newest outcome's, ms since the epoch; 0 for neither.
	TimeMillis uint64 `json:"time_millis"`
	// Its copy in Sent; nil for an open send the mailbox keeps no copy of, or whose copy lies past the scan.
	Message *MailInboxMessage `json:"message,omitempty"`
	// An outcome a recipient domain, in the order each first appears among the recipients.
	Domains []*SmtpDomainOutcome `json:"domains"`
}

// One page as ListSends answers it.
type MailSendPage struct {
	Sends []*MailSendEntry `json:"sends"`
	// What the next page takes as its cursor; "" after the last, and always with Open.
	NextCursor string `json:"next_cursor,omitempty"`
	// With Open: more sends are open than one answer holds, the newest kept.
	More bool `json:"more,omitempty"`
	// Something could not be read now, as while the mail's holder is away: an open list may lack a send, an entry in
	// state unread is one, and a page may lack a send whose copy still waits on this device, which Open tells of.
	Untold bool `json:"untold,omitempty"`
	// Records passed over in the months the page read, never shown (MailView).
	Unreadable int `json:"unreadable"`
}

// Ends a walk of or/ once it found every send it looked for.
var errMailSendWalkDone = errors.New("mail: every send was found")

// See the file header. ErrMailClientInvalid for a cursor beside Open, ErrMailNoMailbox for a device with no mailbox.
func (self *MailClient) ListSends(ctx context.Context, args *MailSendListArgs) (*MailSendPage, error) {
	if args == nil {
		args = &MailSendListArgs{}
	}
	if args.Open && args.After != nil {
		return nil, fmt.Errorf("%w: the open sends come in one answer", ErrMailClientInvalid)
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	var page *MailSendPage
	switch {
	case remote != nil:
		page, err = remote.listSends(ctx, args)
	case args.Open:
		page, err = self.listOpenSends(ctx, args)
	default:
		page, err = self.listSentSends(ctx, args)
	}
	if err != nil {
		return nil, err
	}
	self.nameSendsDayLimit(ctx, page)
	return page, nil
}

// Names the daily limit that holds a deferred domain back (smtp_day_limit.go), read once for the page.
func (self *MailClient) nameSendsDayLimit(ctx context.Context, page *MailSendPage) {
	results := make([]*SmtpSendResult, len(page.Sends))
	for index, send := range page.Sends {
		results[index] = &SmtpSendResult{Domains: send.Domains}
	}
	self.nameDayLimit(ctx, results...)
	for index, send := range page.Sends {
		send.Domains = results[index].Domains
	}
}

// How many sends one answer holds at most: what was asked within the settings' bound.
func mailSendListLimit(asked int, most int) int {
	if asked <= 0 || most < asked {
		return most
	}
	return asked
}

// The file header's sent row.
func (self *MailClient) listSentSends(ctx context.Context, args *MailSendListArgs) (*MailSendPage, error) {
	mailbox, memberDeviceKey, err := self.sendMailbox()
	if err != nil {
		return nil, err
	}
	view, err := self.view()
	if err != nil {
		return nil, err
	}
	settings := self.inboxSettings().sendListSettings()
	limit := mailSendListLimit(args.Limit, settings.PageEntryMaxCount)
	listed, err := view.List(ctx, &MailListArgs{Folder: MailFolderSent, After: args.After, Limit: limit})
	if err != nil {
		return nil, err
	}
	page := &MailSendPage{Sends: []*MailSendEntry{}, Unreadable: listed.Unreadable}
	if listed.Next != nil {
		page.NextCursor = MailListCursorText(listed.Next)
	}
	messageOf := self.sendMessages(ctx)
	wanted := map[Id]bool{}
	for _, entry := range listed.Entries {
		message := messageOf(entry)
		send := &MailSendEntry{SendId: message.SendId, TimeMillis: message.TimeMillis, Message: message, Domains: []*SmtpDomainOutcome{}}
		if send.SendId != nil {
			wanted[*send.SendId] = true
		}
		page.Sends = append(page.Sends, send)
	}
	found, untold, err := self.sendOutcomes(ctx, mailbox, memberDeviceKey, wanted)
	if err != nil {
		return nil, err
	}
	page.Untold = untold
	if args.After == nil && !page.Untold {
		if page.Untold, err = self.sentCopyWaits(wanted); err != nil {
			return nil, err
		}
	}
	for _, send := range page.Sends {
		if send.SendId == nil {
			continue
		}
		if result := found[*send.SendId]; result != nil {
			send.Domains, send.State = result.Domains, mailSendStateOf(result.Domains)
		} else if untold {
			send.State = MailSendStateUnread
		}
	}
	return page, nil
}

// The file header's open row.
func (self *MailClient) listOpenSends(ctx context.Context, args *MailSendListArgs) (*MailSendPage, error) {
	mailbox, memberDeviceKey, err := self.sendMailbox()
	if err != nil {
		return nil, err
	}
	settings := self.inboxSettings().sendListSettings()
	limit := mailSendListLimit(args.Limit, settings.OpenEntryMaxCount)
	found, untold, err := self.sendOutcomes(ctx, mailbox, memberDeviceKey, nil)
	if err != nil {
		return nil, err
	}
	page := &MailSendPage{Sends: []*MailSendEntry{}, Untold: untold}
	open := map[Id]*MailSendEntry{}
	for sendId, result := range found {
		state := mailSendStateOf(result.Domains)
		if !mailSendStateIsOpen(state) {
			continue
		}
		send := &MailSendEntry{SendId: &sendId, State: state, Domains: result.Domains}
		for _, outcome := range result.Domains {
			if !outcome.UpdateTime.IsZero() {
				send.TimeMillis = max(send.TimeMillis, uint64(max(outcome.UpdateTime.UnixMilli(), 0)))
			}
		}
		open[sendId] = send
	}
	if err := self.findSendCopies(ctx, open, page, settings.CopyScanMaxCount); err != nil {
		return nil, err
	}
	for _, send := range open {
		page.Sends = append(page.Sends, send)
	}
	slices.SortFunc(page.Sends, func(a *MailSendEntry, b *MailSendEntry) int {
		return -cmp.Or(cmp.Compare(a.TimeMillis, b.TimeMillis), mailIdCompare(*a.SendId, *b.SendId))
	})
	if limit < len(page.Sends) {
		page.Sends, page.More = page.Sends[:limit], true
	}
	return page, nil
}

// Gives each open send its copy, from the newest scanMaxCount entries of Sent and, for those not there, of Trash,
// where a failed send's copy takes the send out of open: the person has seen to it.
func (self *MailClient) findSendCopies(ctx context.Context, open map[Id]*MailSendEntry, page *MailSendPage, scanMaxCount int) error {
	missing := map[Id]bool{}
	for sendId := range open {
		missing[sendId] = true
	}
	if len(missing) == 0 {
		return nil
	}
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return err
	}
	messageOf := self.sendMessages(ctx)
	for _, folder := range []MailFolder{MailFolderSent, MailFolderTrash} {
		scan := &MailListArgs{Folder: folder, Limit: self.inboxSettings().ScanPageEntryCount}
		for scanned := 0; scanned < scanMaxCount && 0 < len(missing); {
			listed, err := view.List(ctx, scan)
			if SmtpMailboxHolderAway(err) {
				// the sends are told without their copies, which are on the holder
				page.Untold = true
				return nil
			}
			if err != nil {
				return err
			}
			page.Unreadable += listed.Unreadable
			for _, entry := range listed.Entries {
				message := messageOf(entry)
				if message.SendId == nil || !missing[*message.SendId] {
					continue
				}
				delete(missing, *message.SendId)
				send := open[*message.SendId]
				if message.Trash && send.State == MailSendStateAttention {
					delete(open, *message.SendId)
					continue
				}
				send.Message, send.TimeMillis = message, message.TimeMillis
			}
			scanned += len(listed.Entries)
			if listed.Next == nil {
				break
			}
			scan.After = listed.Next
		}
	}
	return nil
}

// Whether a send's copy still waits in this device's own queue and is not among listed: while the mailbox's holder is
// away the Sent folder's cached list lacks it, and only the open list tells of the send.
func (self *MailClient) sentCopyWaits(listed map[Id]bool) (bool, error) {
	files, err := self.store.List(mailSentChangePrefix)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(files, func(file SidecarStoreEntry) bool {
		sendId, ok := mailSentChangeSendId(file.Name)
		return ok && !listed[sendId]
	}), nil
}

// The send whose waiting copy the store keeps under name.
func mailSentChangeSendId(name string) (Id, bool) {
	text, _, _ := strings.Cut(strings.TrimPrefix(name, mailSentChangePrefix), "/")
	sendId, err := ParseId(text)
	return sendId, err == nil
}

// What turns a listed copy into the message an app shows, a burner's naming its category's current label (B14).
func (self *MailClient) sendMessages(ctx context.Context) func(entry *MailViewEntry) *MailInboxMessage {
	root, kinds := self.inboxRoot(), self.inboxAddressKinds(ctx)
	categories, err := self.BurnerCategories(ctx)
	if err != nil {
		// a chain that cannot be read leaves each message its own label, as ListSelected does
		categories = map[string]string{}
	}
	return func(entry *MailViewEntry) *MailInboxMessage {
		message := mailInboxMessageOf(entry, root, kinds)
		if message.BurnerLabel != "" {
			message.CategoryLabel = mailBurnerCategoryOf(categories, message.BurnerLabel)
		}
		return message
	}
}

// Where a send with outcomes stands (the file header's state row); "" for none. An outcome this version does not know
// is no delivery it can claim, so the send stays on its way.
func mailSendStateOf(outcomes []*SmtpDomainOutcome) string {
	state := ""
	for _, outcome := range outcomes {
		switch outcome.Outcome {
		case SmtpOutcomeTooLarge, SmtpOutcomeRefused, SmtpOutcomeTlsRefused, SmtpOutcomeFailed:
			return MailSendStateAttention
		case SmtpOutcomeSent:
			if state == "" {
				state = MailSendStateSent
			}
		default:
			state = MailSendStateOnItsWay
		}
	}
	return state
}

// Whether a send in state is on its way or needs the person.
func mailSendStateIsOpen(state string) bool {
	return state == MailSendStateAttention || state == MailSendStateOnItsWay
}

// The outcomes now of the sends wanted names, or with nil of every open one, by send id: this device's queued sends
// first, then or/, then the o/ entries no record names, as SendResult finds one (mail_send_result.go). untold where
// something could not be read, so an absent send claims nothing.
func (self *MailClient) sendOutcomes(ctx context.Context, mailbox *mailSmtpMailbox, memberDeviceKey func(sidecarId Id) []byte, wanted map[Id]bool) (map[Id]*SmtpSendResult, bool, error) {
	found := map[Id]*SmtpSendResult{}
	untold := false
	looks := func(sendId Id) bool {
		return sendId != (Id{}) && found[sendId] == nil && (wanted == nil || wanted[sendId])
	}
	keep := func(sendId Id, result *SmtpSendResult) {
		if wanted != nil || mailSendStateIsOpen(mailSendStateOf(result.Domains)) {
			found[sendId] = result
		}
	}
	// whether every send looked for is found, which a walk for the open ones never knows
	complete := func() bool {
		return wanted != nil && len(wanted) <= len(found)
	}
	if complete() {
		return found, false, nil
	}
	// a read that failed leaves the answer untold, unless the call itself ended
	unread := func() error {
		untold = true
		return ctx.Err()
	}

	sendIds, err := self.pendingSendIds()
	if err != nil {
		return nil, false, err
	}
	for _, sendId := range sendIds {
		if !looks(sendId) {
			continue
		}
		result, err := self.pendingSentResult(ctx, mailbox, sendId)
		if err != nil {
			if err := unread(); err != nil {
				return nil, false, err
			}
		} else if result != nil {
			keep(sendId, result)
		}
	}

	if complete() {
		return found, untold, nil
	}
	// the entries before the records, so one a host finishes between the two reads is seen in its record
	outboxKeys, err := mailbox.ListOutbox(ctx)
	if SmtpMailboxHolderAway(err) {
		// what this device queued itself is told, and the rest is not
		return found, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	// the entries a record does not answer for
	unrecorded := map[string]bool{}
	for _, effectKey := range outboxKeys {
		unrecorded[string(effectKey)] = true
	}
	err = self.eachSendRecord(ctx, mailbox, func(effectKey []byte, last *mailSendWatchRecord) error {
		if complete() {
			return errMailSendWalkDone
		}
		if last != nil && (!looks(last.SendId) || wanted == nil && !last.open()) {
			// the last read names another send in it, or one delivered
			delete(unrecorded, string(effectKey))
			return nil
		}
		sendId, outcomes, err := mailbox.ReadSendOutcomes(ctx, effectKey)
		switch {
		case errors.Is(err, ErrSmtpMailboxNotFound):
			return nil
		case err != nil:
			// its entry, if one stands, would only read as queued
			delete(unrecorded, string(effectKey))
			return unread()
		case sendId == (Id{}):
			// an older writer's: its entry may name the send
			return nil
		}
		delete(unrecorded, string(effectKey))
		if looks(sendId) {
			keep(sendId, &SmtpSendResult{EffectKey: slices.Clone(effectKey), Domains: outcomes})
		}
		return nil
	})
	switch {
	case errors.Is(err, errMailSendWalkDone):
		return found, untold, nil
	case SmtpMailboxHolderAway(err):
		return found, true, nil
	case err != nil:
		return nil, false, err
	}
	for _, effectKey := range outboxKeys {
		if complete() {
			break
		}
		if !unrecorded[string(effectKey)] {
			continue
		}
		message, err := self.outboxSend(ctx, mailbox, memberDeviceKey, effectKey)
		if err == nil && message != nil && looks(message.SendId) {
			var result *SmtpSendResult
			if result, err = outboxSendResult(ctx, mailbox, effectKey, message); err == nil {
				keep(message.SendId, result)
			}
		}
		if err != nil {
			if err := unread(); err != nil {
				return nil, false, err
			}
		}
	}
	return found, untold, nil
}

// Each name of or/ in order with what the send watch's last read holds under it, nil for a record written since, one
// that names no send, or with no last read: both read forward together, a shard's names at a time.
func (self *MailClient) eachSendRecord(ctx context.Context, mailbox *mailSmtpMailbox, visit func(effectKey []byte, last *mailSendWatchRecord) error) error {
	var run *mailSendWatchRun
	if name := self.sendWatchState().lastReadName(); name != "" {
		var err error
		if run, err = openMailSendWatchRun(self.store, name); err != nil && !errors.Is(err, errMailSendWatchRunLost) {
			return err
		}
	}
	defer run.close()
	lastKey, lastRecord, lastOk := "", (*mailSendWatchRecord)(nil), run != nil
	advance := func() error {
		if !lastOk {
			return nil
		}
		var err error
		lastKey, lastRecord, lastOk, err = run.next()
		if errors.Is(err, errMailSendWatchRunLost) {
			// what is left of it names nothing, so every record from here on is read
			lastOk = false
			return nil
		}
		return err
	}
	if err := advance(); err != nil {
		return err
	}
	return mailbox.eachSharded(ctx, mailOutcomeFamily, mailEffectKeyByteCount, func(shard string, effectKeys [][]byte) error {
		for _, effectKey := range effectKeys {
			key := shard + "/" + mailBinaryName(effectKey)
			for lastOk && lastKey < key {
				if err := advance(); err != nil {
					return err
				}
			}
			var last *mailSendWatchRecord
			if lastOk && lastKey == key {
				last = lastRecord
			}
			if err := visit(effectKey, last); err != nil {
				return err
			}
		}
		return nil
	})
}

// Whether the record's send was on its way or needed the person when the watch read it. A delivered send stays
// delivered, so one that was not open is not read again for the open list.
func (self *mailSendWatchRecord) open() bool {
	outcomes := make([]*SmtpDomainOutcome, 0, len(self.Outcomes))
	for _, outcome := range self.Outcomes {
		outcomes = append(outcomes, &SmtpDomainOutcome{Outcome: SmtpOutcomeKind(outcome.Outcome)})
	}
	return mailSendStateIsOpen(mailSendStateOf(outcomes))
}

// Remote mail's sends request (mail_remote_wire.go), here beside MailSendListArgs, which the page Worker's leg lacks.
type mailRemoteSendsRequest struct {
	Open  bool              `json:"open,omitempty"`
	After *mailRemoteCursor `json:"after,omitempty"`
	Limit int               `json:"limit,omitempty"`
}

// The list args the request names.
func (self *mailRemoteSendsRequest) args() *MailSendListArgs {
	return &MailSendListArgs{Open: self.Open, After: self.After.cursor(), Limit: self.Limit}
}

// One page as ListSends answers it, through the receiver and asked uncached: an outcome is told as it stands, or not
// at all.
func (self *mailRemoteCall) listSends(ctx context.Context, args *MailSendListArgs) (*MailSendPage, error) {
	request, err := mailRemoteJson(&mailRemoteSendsRequest{Open: args.Open, After: mailRemoteCursorOf(args.After), Limit: args.Limit})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallSends, request)
	if err != nil {
		return nil, err
	}
	page := &MailSendPage{}
	if err := mailRemoteReplyInto(reply, page); err != nil {
		return nil, err
	}
	if page.Sends == nil {
		page.Sends = []*MailSendEntry{}
	}
	for _, send := range page.Sends {
		if send == nil || slices.Contains(send.Domains, nil) {
			return nil, fmt.Errorf("%w: an empty send", ErrMailRemoteRefused)
		}
		if send.Domains == nil {
			send.Domains = []*SmtpDomainOutcome{}
		}
	}
	return page, nil
}
