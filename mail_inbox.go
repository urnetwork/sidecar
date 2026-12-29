//go:build !sidecar_http && !ios_extension

// The apps' inbox calls on MailClient beside mail_read.go's (§15.7, §15.9, §18.5; R-MAIL-13, R-MAIL-16, I-11;
// DESIGN-UI.md's B1, B3, B4, B12, B14 and B20; UI-HANDOFF.md section 5.4's sdk-mail-read): what the sdk's Burner inbox
// and ur daemon's methods for a remote-mode app share, so both backends answer the same JSON, whose shapes are these
// types. Every value is what ingest sealed (D-MAIL-14): nothing here labels, scores or looks anything up.
//
//	select   ListSelected: one page of a folder of the messages a selection takes, some addresses, some burners'
//	         labels (a category is every name at its burner's <blabel>.<net>.<root>, and at each label its rotations
//	         left it, each message naming the category's current label, B14), or every inbox and group
//	         the member includes in All inboxes (QD-1727), with categories always excluded (Q-UI-7).
//	         Read through until a page's worth or SelectScanMaxCount entries, as ListAddress reads, so a mailbox
//	         of other mail costs a bounded read. Each message is a
//	         MailInboxMessage: where it landed, its receiver label (validated, opportunistic, member-signed), its
//	         trust, its sign-in code, its flags and, for spam, why: the person's verdict, a failed DMARC check, or
//	         the filter's score
//	read     ReadMessage: MailClient.Read's message as MailInboxRead, with the label's stated basis and the address a
//	         reply goes out from. It carries the text alone, never an HTML part, so no remote image loads (Q-UI-21)
//	unread   Unread: the unread messages of the Inbox folder by address, a burner's by its category's current
//	         label, and every inbox's and group's included in All inboxes, from the newest UnreadScanMaxCount, with
//	         whether the scan read them all, so a count past it reads as at least what it says
//	archive  the archive label (QD-1477, MAIL-FORMAT.md): the word archive names MailView's Archive folder. An archived
//	         message leaves the Inbox folder, and so Unread's counts, and each message names it as archived.
//	         SetMessageFlags' Archive sets the label, B12's Archive button, or clears it, its undo, which brings the
//	         message back to the Inbox folder
//	flags    SetMessageFlags: a person's changes to messages' seen, flagged and trash flags, their archive label and
//	         their spam verdict, as f/ ops in the member's own mailbox, where §15.7 keeps a member's flags on a group
//	         message too, clocked past every op this device holds of their months, so the act wins over each it saw. A
//	         verdict that changes is then taught to the mailbox's s/model once, by this device that wrote it
//	         (MailSpamScorer.Teach); a teach that fails leaves the verdict standing and is counted, the filter missing
//	         that one. This device's running ingestor scores with the s/model it read until it is made again, as after
//	         another device's teach
//
// On a Community device whose store holds no mail repos, select, read, unread and flags are the receiver's through
// remote mail where this device is paired with it, and MAIL_ON_RECEIVER where it is not (mail_remote.go; §15.4,
// D-MAIL-19). A selection is then the receiver's own: its categories and its member's All inboxes.
//
// No MCP tool or hook flags mail (Q-MAILCAL-4): ur daemon's method for the flags is a Confirm one, whose confirmation
// a same-user process can still forge, owner decision 47's disclosed residual. Nothing here logs an address, a subject
// or a code (I-13), and no credential leaves (I-7). On the legs that run the mail component.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A person's spam verdicts as SetMessageFlags takes them and MailInboxMessage names them. Format values: apps read them.
const (
	MailInboxVerdictSpam    = "spam"
	MailInboxVerdictNotSpam = "not_spam"
	// Clears the person's verdict, so the filter's score decides again.
	MailInboxVerdictNone = "none"
)

// Why a message is in Spam. Format values: apps read them.
const (
	// The person marked it spam.
	MailInboxSpamReasonVerdict = "verdict"
	// Its sender's DMARC check failed (§15.9: a DMARC reject files it as spam).
	MailInboxSpamReasonSenderCheck = "sender_check"
	// The mailbox's filter and its rules scored it at or past the threshold.
	MailInboxSpamReasonFilter = "filter"
	// The model that the person chose said so: MailInboxMessage.SpamModel (mail_spam_choice.go).
	MailInboxSpamReasonModel = "model"
)

// The folders' words as the apps' and the daemon's calls name them (MailFolder). Format values: apps send them.
const (
	MailFolderWordInbox = "inbox"
	MailFolderWordSent  = "sent"
	MailFolderWordSpam  = "spam"
	MailFolderWordTrash = "trash"
	MailFolderWordAll   = "all"
	// A label's folder, the label named beside it.
	MailFolderWordLabel = "label"
	// The Archive folder, DESIGN-UI.md's B4, B14 and B20: the archive label's (QD-1477).
	MailFolderWordArchive = "archive"
)

// The folder a word names, "" taking the Inbox folder; ErrMailClientInvalid for a word none names, a label folder
// with no label, or a label beside any other folder.
func ParseMailFolder(word string, label string) (MailFolder, error) {
	folder := MailFolderInbox
	switch word {
	case "", MailFolderWordInbox:
	case MailFolderWordSent:
		folder = MailFolderSent
	case MailFolderWordSpam:
		folder = MailFolderSpam
	case MailFolderWordTrash:
		folder = MailFolderTrash
	case MailFolderWordAll:
		folder = MailFolderAll
	case MailFolderWordLabel:
		folder = MailFolderLabel
	case MailFolderWordArchive:
		folder = MailFolderArchive
	default:
		return 0, fmt.Errorf("%w: a folder is inbox, sent, spam, trash, archive, all or label", ErrMailClientInvalid)
	}
	if (folder == MailFolderLabel) != (label != "") {
		return 0, fmt.Errorf("%w: a label folder names its label, and no other does", ErrMailClientInvalid)
	}
	return folder, nil
}

// A list's place as a next cursor names it: <time ms>.<message id>, as mail_list's.
func MailListCursorText(cursor *MailListCursor) string {
	return strconv.FormatUint(cursor.Time, 10) + "." + cursor.Id.String()
}

// The place a next cursor names; ErrMailClientInvalid for anything else.
func ParseMailListCursor(text string) (*MailListCursor, error) {
	timeText, idText, ok := strings.Cut(text, ".")
	if !ok {
		return nil, fmt.Errorf("%w: a cursor is one a page named", ErrMailClientInvalid)
	}
	timeMillis, err := strconv.ParseUint(timeText, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: a cursor is one a page named", ErrMailClientInvalid)
	}
	messageId, err := ParseId(idText)
	if err != nil {
		return nil, fmt.Errorf("%w: a cursor is one a page named", ErrMailClientInvalid)
	}
	return &MailListCursor{Time: timeMillis, Id: messageId}, nil
}

// What ListSelected takes of the mailbox's messages beside its folder. Empty takes every message, as List does.
type MailInboxSelect struct {
	// Messages that landed at these addresses, any case.
	Addresses []string
	// Messages that landed at any name of these burners: their categories (B14). A label is a burner's word-number
	// label.
	BurnerLabels []string
	// The member's All inboxes selection, with categories always excluded (Q-UI-7, QD-1727).
	// Takes neither of the two above.
	Inboxes bool
}

// One message as the apps' lists show it.
type MailInboxMessage struct {
	// <yyyymm>/<message id>: what ReadMessage and SetMessageFlags take.
	Id string `json:"id"`
	// The repo it is in: the member's mailbox, or a group's.
	RepoId Id `json:"repo_id"`
	// Where it landed: the address its repo took it for, as its IndexEntry holds it.
	Address string `json:"address"`
	// What that address is: admin, id, group, agent or bounce, as mailcfg's record names it; burner or
	// reverse_alias for one of a burner's names; "" where neither tells.
	AddressKind string `json:"address_kind,omitempty"`
	// The burner's label, for a message at one of its names: the category it landed in.
	BurnerLabel string `json:"burner_label,omitempty"`
	// That category's current label, where it has been rotated since (§15.9's Rotation, B14): the label a category's
	// list and unread count go by. ListSelected sets it for a burner's message; equal to BurnerLabel where the label
	// is still current.
	CategoryLabel string `json:"category_label,omitempty"`
	// The sealed receive time, ms since the epoch.
	TimeMillis uint64 `json:"time_millis"`
	// One for the messages of a conversation, in hex (MailParsed.ThreadKey).
	ThreadKey string `json:"thread_key,omitempty"`
	From      string `json:"from"`
	Subject   string `json:"subject"`
	// The text's start, at most 200 bytes.
	Snippet         string `json:"snippet"`
	ByteCount       uint64 `json:"byte_count"`
	AttachmentCount int    `json:"attachment_count"`
	Seen            bool   `json:"seen"`
	Flagged         bool   `json:"flagged"`
	Trash           bool   `json:"trash"`
	// The archive label (QD-1477): in the Archive folder, unless trash or spam take precedence.
	Archived bool `json:"archived"`
	// The labels set: sent, spam, not-spam, archive and the person's own, sorted.
	Labels []string `json:"labels"`
	// The person's report of it as spam was sent, to URnetwork's spam controls or its sender's provider (B20,
	// mail_spam_report.go).
	Reported bool `json:"reported,omitempty"`
	Spam     bool `json:"spam"`
	// Why it is spam (MailInboxSpamReason...), "" for a message that is not.
	SpamReason string `json:"spam_reason,omitempty"`
	// The model that said it is spam, by its name in the catalog, for the reason model alone.
	SpamModel string `json:"spam_model,omitempty"`
	// spam_score, parts per thousand: how sure the filter was.
	SpamScore uint32 `json:"spam_score"`
	// The person's verdict, spam or not_spam, "" for none.
	Verdict string `json:"verdict,omitempty"`
	// member or untrusted (R-MAIL-10): outside mail is untrusted.
	Trust string `json:"trust"`
	// The receiver's label (§15.5): validated, opportunistic or member-signed, "no label" for a sent copy's.
	TlsLabel string `json:"tls_label"`
	// A sign-in code ingest found in it, "" for none.
	Code string `json:"code,omitempty"`
	// A sent copy's send, which SendResult takes: what became of it at each recipient domain (B12). nil for received
	// mail, and for a copy that names no internet send (mail_send_list.go).
	SendId *Id `json:"send_id,omitempty"`
	// It has arrived and waits in a mailbox a plan's end made read-only, to be filed once the network pays or the mail
	// moves (MailInboxPage.Waiting, mail_grace_list.go): read as any other, and no flag of it can be set yet.
	Waiting bool `json:"waiting,omitempty"`
}

// One page as ListSelected answers it.
type MailInboxPage struct {
	Messages []*MailInboxMessage `json:"messages"`
	// On the first page alone, mail that has arrived and is in no folder yet, newest first: in a downgrade's grace the
	// mailbox takes no writes until the network pays or its mail moves (mail_grace.go). What the folder and the
	// selection would show of it once it is written, at most the page's limit. Beside the page's messages, whose
	// limit and cursor don't count it. Each says who sent it, its subject and its size, and nothing of its text: no
	// snippet and no code, which ReadMessage gives.
	Waiting []*MailInboxMessage `json:"waiting,omitempty"`
	// More mail waits than Waiting shows.
	WaitingMore bool `json:"waiting_more,omitempty"`
	// What the next page takes as its cursor; "" after the last.
	NextCursor string `json:"next_cursor,omitempty"`
	// Records, references and ops passed over in the months the pages read, never shown (MailView).
	Unreadable int `json:"unreadable"`
}

// One header field of a read message, one line.
type MailInboxHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// One attachment of a read message: what it is and where it is, never its bytes.
type MailInboxAttachment struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	ByteCount uint64 `json:"byte_count"`
	// ur://mail/<repo>/<yyyymm>/<message>/<index>.
	Link string `json:"link"`
}

// One message as ReadMessage answers it (B12).
type MailInboxRead struct {
	MailInboxMessage
	// From, Sender, Reply-To, To, Cc, Subject, Date, Message-ID, In-Reply-To, References and
	// Authentication-Results, in that order, each one line (MailClient.Read).
	Headers []*MailInboxHeader `json:"headers"`
	// A list field was present. Unsubscribe still validates the message independently at the tap.
	ListMail bool `json:"list_mail,omitempty"`
	// The first text part's text, decoded: no HTML part, so no remote content.
	Text        string                 `json:"text"`
	Attachments []*MailInboxAttachment `json:"attachments"`
	// The words shown beside the label (§15.5): its basis, never a claim of path confidentiality.
	TlsStatement string `json:"tls_statement"`
	// The address a reply goes out from: the one it landed at, where that is one of the network's addresses or a
	// burner's name, a rotated category's at its current label (§15.9's Rotation); "" for none. Whether this device
	// may send as it is the send's to check (§15.10).
	ReplyFrom string `json:"reply_from,omitempty"`
}

// One address's unread count.
type MailInboxUnreadAddress struct {
	Address string `json:"address"`
	// As MailInboxMessage.AddressKind.
	Kind   string `json:"kind,omitempty"`
	Unread int    `json:"unread"`
}

// One burner's unread count: its category's (B1).
type MailInboxUnreadBurner struct {
	Label  string `json:"label"`
	Unread int    `json:"unread"`
}

// The unread messages of the Inbox folder, as Unread counts them.
type MailInboxUnread struct {
	// The origin of this read on the local daemon (QD-1995). True for a live read,
	// false for the sealed offline cache and absent on older daemons and on the paired wire.
	Fresh *bool `json:"fresh,omitempty"`
	// Each address but a burner's with unread mail, by address; one with none is not listed.
	Addresses []*MailInboxUnreadAddress `json:"addresses"`
	// Each burner with unread mail, by label.
	Burners []*MailInboxUnreadBurner `json:"burners"`
	// Unread mail in the member's All inboxes selection (Q-UI-7, QD-1727).
	Inboxes int `json:"inboxes"`
	// Whether the scan read every message of the folder; false once UnreadScanMaxCount cut it, each count then the
	// unread among the newest it read.
	Complete bool `json:"complete"`
	// The newest message of the folder, which tells new mail; "" with none.
	NewestId         string `json:"newest_id,omitempty"`
	NewestTimeMillis uint64 `json:"newest_time_millis,omitempty"`
}

// What SetMessageFlags changes of each message it names; nil keeps what a message holds.
type MailInboxFlags struct {
	fromBlock bool
	Seen      *bool `json:"seen,omitempty"`
	Flagged   *bool `json:"flagged,omitempty"`
	// Into Trash, or out of it.
	Trash *bool `json:"trash,omitempty"`
	// Into the Archive folder, setting the archive label, or back out of it to the Inbox folder (QD-1477).
	Archive *bool `json:"archive,omitempty"`
	// spam or not_spam sets the person's verdict, none clears it; "" keeps it.
	Verdict string `json:"verdict,omitempty"`
}

// What SetMessageFlags did beside its ops.
type MailInboxFlagsResult struct {
	// The changed verdicts taught to s/model.
	Taught int `json:"taught"`
	// The changed verdicts whose teach failed: each stands, and the filter misses it.
	TeachFailed int `json:"teach_failed,omitempty"`
}

// The inbox calls' settings, the default where none is set.
func (self *MailClient) inboxSettings() *MailInboxSettings {
	if self.settings.Inbox == nil {
		return DefaultMailInboxSettings()
	}
	return self.settings.Inbox
}

// The network's root as the binding's row names it, "" where none is bound.
func (self *MailClient) inboxRoot() string {
	return self.inboxNetwork().Root
}

// The network's address labels, zero until bound.
func (self *MailClient) inboxNetwork() NetworkLabelRow {
	binding, _, err := self.bound()
	if err != nil || binding.Network == nil {
		return NetworkLabelRow{}
	}
	return binding.Network()
}

// mailcfg's kind of each address it holds, by its lowercase address: empty where mailcfg cannot be read, so a message
// then names no kind but a burner's, which the grammar tells.
func (self *MailClient) inboxAddressKinds(ctx context.Context) map[string]string {
	kinds := map[string]string{}
	lookups, err := self.Aliases(ctx)
	if err != nil {
		return kinds
	}
	for _, lookup := range lookups {
		kinds[strings.ToLower(lookup.Address)] = mailInboxKindWord(lookup.Kind)
	}
	return kinds
}

// The word an address kind takes: admin, id, group, agent, burner or bounce.
func mailInboxKindWord(kind protocol.MailAddressKind) string {
	switch kind {
	case protocol.MailAddressKind_MAIL_ADDRESS_ADMIN:
		return "admin"
	case protocol.MailAddressKind_MAIL_ADDRESS_ID:
		return "id"
	case protocol.MailAddressKind_MAIL_ADDRESS_GROUP:
		return "group"
	case protocol.MailAddressKind_MAIL_ADDRESS_AGENT:
		return "agent"
	case protocol.MailAddressKind_MAIL_ADDRESS_BURNER:
		return "burner"
	case protocol.MailAddressKind_MAIL_ADDRESS_BOUNCE:
		return "bounce"
	}
	return ""
}

// The burner whose name address is, and whether it is the burner's reverse alias: by §15.8's grammar under root, or,
// where root is not known, by its domain's first label taking the word-number form, which only a burner's label takes
// (§12.7 refuses it to every DNS owner and client name). "" for an address at no burner.
func mailInboxBurnerOf(root string, address string) (string, bool) {
	if root != "" {
		recipient, err := ParseMailRecipient(root, address)
		if err != nil {
			return "", false
		}
		switch recipient.Kind {
		case MailAddressKindBurner:
			return recipient.BurnerLabel, false
		case MailAddressKindReverseAlias:
			return recipient.BurnerLabel, true
		}
		return "", false
	}
	localPart, domain, ok := strings.Cut(strings.ToLower(address), "@")
	if !ok {
		return "", false
	}
	first, _, _ := strings.Cut(domain, ".")
	if !IsWordNumberDnsLabel(first) {
		return "", false
	}
	return first, strings.HasPrefix(localPart, mailReverseAliasPrefix)
}

// One message of a list as the apps show it. root and kinds tell where it landed.
func mailInboxMessageOf(viewEntry *MailViewEntry, root string, kinds map[string]string) *MailInboxMessage {
	entry := viewEntry.Entry
	flags := viewEntry.Flags
	if flags == nil {
		flags = &MailFlags{}
	}
	message := &MailInboxMessage{
		ThreadKey:       hex.EncodeToString(entry.GetThreadKey()),
		Id:              MailMessageRef{Month: MailYearMonthOf(entry.GetTime()), Id: mailEntryId(entry)}.String(),
		RepoId:          viewEntry.RepoId,
		Address:         entry.GetAddress(),
		TimeMillis:      entry.GetTime(),
		From:            entry.GetFrom(),
		Subject:         entry.GetSubject(),
		Snippet:         entry.GetSnippet(),
		ByteCount:       entry.GetSize(),
		AttachmentCount: len(entry.GetAttachments()),
		Seen:            flags.Seen,
		Flagged:         flags.Flagged,
		Trash:           flags.Trash,
		Archived:        flags.HasLabel(MailLabelArchive),
		Labels:          mailInboxLabels(flags),
		Reported:        flags.HasLabel(MailLabelReported) || flags.HasLabel(MailLabelReportedProvider),
		Spam:            viewEntry.Spam,
		SpamScore:       entry.GetSpamScore(),
		Trust:           string(MailTrustMember),
		TlsLabel:        mailLabelName(entry.GetTlsLabel()),
		Code:            entry.GetOneTimeCode(),
		Waiting:         viewEntry.Waiting,
	}
	if flags.HasLabel(MailLabelSent) {
		if sendId, ok := mailOutboxSendIdOfMessageId(entry.GetMessageId()); ok {
			message.SendId = &sendId
		}
	}
	if label, reverseAlias := mailInboxBurnerOf(root, entry.GetAddress()); label != "" {
		message.BurnerLabel = label
		message.AddressKind = string(MailAddressKindBurner)
		if reverseAlias {
			message.AddressKind = string(MailAddressKindReverseAlias)
		}
	} else {
		message.AddressKind = kinds[strings.ToLower(entry.GetAddress())]
	}
	if MailEntryUntrusted(entry) {
		message.Trust = string(MailTrustUntrusted)
	}
	switch {
	case flags.VerdictSpam:
		message.Verdict = MailInboxVerdictSpam
	case flags.VerdictNotSpam:
		message.Verdict = MailInboxVerdictNotSpam
	}
	if viewEntry.Spam {
		switch {
		case flags.VerdictSpam:
			message.SpamReason = MailInboxSpamReasonVerdict
		case flags.SpamModel != "":
			message.SpamReason, message.SpamModel = MailInboxSpamReasonModel, flags.SpamModel
		case entry.GetAuthResults().GetDmarc() == protocol.DmarcVerdict_DMARC_FAIL:
			message.SpamReason = MailInboxSpamReasonSenderCheck
		default:
			message.SpamReason = MailInboxSpamReasonFilter
		}
	}
	return message
}

// The labels a message's reader is shown: every one set but the reports' own, which Reported says, and the spam model's,
// which SpamModel does.
func mailInboxLabels(flags *MailFlags) []string {
	labels := []string{}
	for _, label := range flags.Labels {
		if label != MailLabelReported && label != MailLabelReportedProvider && !mailLabelOfSpamModel(label) {
			labels = append(labels, label)
		}
	}
	return labels
}

// One page of a folder of the messages selection takes (the file header's select row): args' folder, label, cursor
// and limit, the page's next cursor resuming where the scan stopped.
func (self *MailClient) ListSelected(ctx context.Context, selection *MailInboxSelect, args *MailListArgs) (*MailInboxPage, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.listSelected(ctx, selection, args)
	}
	if selection == nil {
		selection = &MailInboxSelect{}
	}
	if selection.Inboxes && (0 < len(selection.Addresses) || 0 < len(selection.BurnerLabels)) {
		return nil, fmt.Errorf("%w: All inboxes names no address or burner", ErrMailClientInvalid)
	}
	addresses := map[string]bool{}
	for _, address := range selection.Addresses {
		if address == "" {
			return nil, fmt.Errorf("%w: an empty address", ErrMailClientInvalid)
		}
		addresses[strings.ToLower(address)] = true
	}
	labels := map[string]bool{}
	for _, label := range selection.BurnerLabels {
		if !IsWordNumberDnsLabel(label) {
			return nil, fmt.Errorf("%w: a burner's label is its word-number label", ErrMailClientInvalid)
		}
		labels[label] = true
	}
	// a category is every label it has had (B14): a label selects its whole chain, and each message names its
	// category's current label. A chain that cannot be read selects the labels named alone
	categories, err := self.BurnerCategories(ctx)
	if err != nil {
		categories = map[string]string{}
	}
	if 0 < len(labels) {
		selected := map[string]bool{}
		for label := range labels {
			selected[mailBurnerCategoryOf(categories, label)] = true
		}
		for label, category := range categories {
			if selected[category] {
				labels[label] = true
			}
		}
	}
	view, err := self.view()
	if err != nil {
		return nil, err
	}
	var preferences map[string]*MailInboxPreference
	if selection.Inboxes {
		preferences, err = self.InboxSettings(ctx)
		if err != nil {
			return nil, err
		}
	}
	settings := self.inboxSettings()
	network := self.inboxNetwork()
	root := network.Root
	kinds := self.inboxAddressKinds(ctx)
	scan := &MailListArgs{Limit: settings.ScanPageEntryCount}
	limit := self.settings.Store.PageEntryCount
	if args != nil {
		scan.Folder, scan.Label, scan.After = args.Folder, args.Label, args.After
		if 0 < args.Limit {
			limit = args.Limit
		}
	}
	limit = max(1, limit)
	// whether a list message's address is one the selection takes
	selects := func(entry *protocol.IndexEntry) bool {
		if selection.Inboxes {
			label, _ := mailInboxBurnerOf(root, entry.GetAddress())
			return label == "" && mailInboxInAllInboxes(preferences, entry.GetAddress(), network)
		}
		if len(addresses) == 0 && len(labels) == 0 {
			return true
		}
		address := strings.ToLower(entry.GetAddress())
		if addresses[address] {
			return true
		}
		if len(labels) == 0 {
			return false
		}
		label, _ := mailInboxBurnerOf(root, address)
		return label != "" && labels[label]
	}
	messageOf := func(entry *MailViewEntry) *MailInboxMessage {
		message := mailInboxMessageOf(entry, root, kinds)
		if message.BurnerLabel != "" {
			message.CategoryLabel = mailBurnerCategoryOf(categories, message.BurnerLabel)
		}
		return message
	}
	page := &MailInboxPage{Messages: []*MailInboxMessage{}}
	if scan.After == nil {
		var waiting []*MailViewEntry
		waiting, page.WaitingMore = self.waitingEntries(ctx, scan)
		for _, entry := range waiting {
			if !selects(entry.Entry) {
				continue
			}
			if limit <= len(page.Waiting) {
				page.WaitingMore = true
				break
			}
			message := messageOf(entry)
			// nothing of its text in a list before the mailbox takes it in
			message.Snippet, message.Code = "", ""
			page.Waiting = append(page.Waiting, message)
		}
	}
	scanned := 0
	for {
		listed, err := view.List(ctx, scan)
		if err != nil {
			return nil, err
		}
		page.Unreadable += listed.Unreadable
		for index, entry := range listed.Entries {
			scanned += 1
			if selects(entry.Entry) {
				page.Messages = append(page.Messages, messageOf(entry))
			}
			if limit <= len(page.Messages) || settings.SelectScanMaxCount <= scanned {
				// the page's last entry with none after it ends the list here
				if index+1 < len(listed.Entries) || listed.Next != nil {
					page.NextCursor = MailListCursorText(&MailListCursor{Time: entry.Entry.GetTime(), Id: mailEntryId(entry.Entry)})
				}
				return page, nil
			}
		}
		if listed.Next == nil {
			return page, nil
		}
		scan.After = listed.Next
	}
}

// One message as the apps read it (the file header's read row).
func (self *MailClient) ReadMessage(ctx context.Context, ref MailMessageRef) (*MailInboxRead, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.readInboxMessage(ctx, ref)
	}
	read, err := self.Read(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
	if err != nil {
		return nil, err
	}
	root := self.inboxRoot()
	message := mailInboxMessageOf(&MailViewEntry{RepoId: read.RepoId, Entry: read.Entry, Flags: read.Flags, Spam: read.Spam, Waiting: read.Waiting}, root, self.inboxAddressKinds(ctx))
	result := &MailInboxRead{
		MailInboxMessage: *message,
		Headers:          []*MailInboxHeader{},
		ListMail:         read.listMail,
		Text:             read.Text,
		Attachments:      []*MailInboxAttachment{},
		TlsStatement:     read.LabelStatement,
	}
	for _, header := range read.Headers {
		result.Headers = append(result.Headers, &MailInboxHeader{Name: header.Name, Value: header.Value})
	}
	for _, attachment := range read.Attachments {
		result.Attachments = append(result.Attachments, &MailInboxAttachment{
			Index: attachment.Index, Name: attachment.Name, Type: attachment.Type, ByteCount: attachment.ByteCount, Link: attachment.Link,
		})
	}
	switch message.AddressKind {
	case "admin", "id", "group", "agent", string(MailAddressKindBurner):
		result.ReplyFrom = read.Entry.GetAddress()
	}
	if message.BurnerLabel != "" {
		categories, err := self.BurnerCategories(ctx)
		if err != nil {
			categories = map[string]string{}
		}
		result.CategoryLabel = mailBurnerCategoryOf(categories, message.BurnerLabel)
		if result.ReplyFrom != "" && result.CategoryLabel != message.BurnerLabel {
			// a reply goes out from the category's current address, keeping the name (§15.9's Rotation)
			result.ReplyFrom = mailBurnerAddressAt(result.ReplyFrom, message.BurnerLabel, result.CategoryLabel)
		}
	}
	return result, nil
}

// A view of the member's mailbox of its own, which holds nothing past the call that builds it, so a scan or a flag
// write leaves the kept view's months to the lists that page them; hlc, nil for none, observes every op it reads.
func (self *MailClient) inboxView(hlc *MailHlc) (*MailView, Id, mailClientParts, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, Id{}, nil, err
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, Id{}, nil, err
	}
	view := NewMailView(&MailViewArgs{
		MailboxId: mailboxId,
		Mailbox:   mailListedStore(parts.store(mailboxId)),
		Groups: func(ctx context.Context, repoId Id) (mailStore, error) {
			return mailListedStore(parts.store(repoId)), nil
		},
		Hlc:      hlc,
		PassAway: true,
		Settings: self.settings.Store,
	})
	return view, mailboxId, parts, nil
}

// The unread messages of the Inbox folder (the file header's unread row).
func (self *MailClient) Unread(ctx context.Context) (*MailInboxUnread, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.unread(ctx)
	}
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return nil, err
	}
	preferences, err := self.InboxSettings(ctx)
	if err != nil {
		return nil, err
	}
	settings := self.inboxSettings()
	network := self.inboxNetwork()
	root := network.Root
	kinds := self.inboxAddressKinds(ctx)
	categories, err := self.BurnerCategories(ctx)
	if err != nil {
		categories = map[string]string{}
	}
	addressCounts := map[string]int{}
	addressSpellings := map[string]string{}
	burnerCounts := map[string]int{}
	fresh := true
	result := &MailInboxUnread{Fresh: &fresh, Addresses: []*MailInboxUnreadAddress{}, Burners: []*MailInboxUnreadBurner{}, Complete: true}
	// the Inbox folder newest first, until its end or the scan's bound
	scan := func() error {
		args := &MailListArgs{Folder: MailFolderInbox, Limit: settings.ScanPageEntryCount}
		scanned := 0
		for {
			listed, err := view.List(ctx, args)
			if err != nil {
				return err
			}
			for index, entry := range listed.Entries {
				if scanned == 0 {
					result.NewestId = MailMessageRef{Month: MailYearMonthOf(entry.Entry.GetTime()), Id: mailEntryId(entry.Entry)}.String()
					result.NewestTimeMillis = entry.Entry.GetTime()
				}
				scanned += 1
				if entry.Flags == nil || !entry.Flags.Seen {
					if label, _ := mailInboxBurnerOf(root, entry.Entry.GetAddress()); label != "" {
						// counted under its category's current label, every address it has had included (B14)
						burnerCounts[mailBurnerCategoryOf(categories, label)] += 1
					} else {
						address := strings.ToLower(entry.Entry.GetAddress())
						if _, ok := addressSpellings[address]; !ok {
							addressSpellings[address] = entry.Entry.GetAddress()
						}
						addressCounts[address] += 1
						if mailInboxInAllInboxes(preferences, address, network) {
							result.Inboxes += 1
						}
					}
				}
				if settings.UnreadScanMaxCount <= scanned {
					result.Complete = index+1 == len(listed.Entries) && listed.Next == nil
					return nil
				}
			}
			if listed.Next == nil {
				return nil
			}
			args.After = listed.Next
		}
	}
	if err := scan(); err != nil {
		return nil, err
	}
	for _, address := range slices.Sorted(maps.Keys(addressCounts)) {
		result.Addresses = append(result.Addresses, &MailInboxUnreadAddress{Address: addressSpellings[address], Kind: kinds[address], Unread: addressCounts[address]})
	}
	for _, label := range slices.Sorted(maps.Keys(burnerCounts)) {
		result.Burners = append(result.Burners, &MailInboxUnreadBurner{Label: label, Unread: burnerCounts[label]})
	}
	return result, nil
}

// A person's changes to messages' flags (the file header's flags row): every message named must stand in this
// device's view of the member's mail, or nothing is written.
func (self *MailClient) SetMessageFlags(ctx context.Context, refs []MailMessageRef, flags *MailInboxFlags) (*MailInboxFlagsResult, error) {
	settings := self.inboxSettings()
	if flags == nil || (flags.Seen == nil && flags.Flagged == nil && flags.Trash == nil && flags.Archive == nil && flags.Verdict == "") {
		return nil, fmt.Errorf("%w: no flag to change", ErrMailClientInvalid)
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.setFlags(ctx, refs, flags)
	}
	// the spam class the verdict sets: none for none, and for "", which keeps the verdict
	after := MailSpamClassNone
	switch flags.Verdict {
	case "", MailInboxVerdictNone:
	case MailInboxVerdictSpam:
		after = MailSpamClassSpam
	case MailInboxVerdictNotSpam:
		after = MailSpamClassNotSpam
	default:
		return nil, fmt.Errorf("%w: a verdict is spam, not_spam or none", ErrMailClientInvalid)
	}
	if len(refs) == 0 || settings.FlagMessageMaxCount < len(refs) || (flags.Verdict != "" && settings.VerdictMessageMaxCount < len(refs)) {
		return nil, fmt.Errorf("%w: a change names 1 to %d messages, %d with a verdict", ErrMailClientInvalid, settings.FlagMessageMaxCount, settings.VerdictMessageMaxCount)
	}
	// a message named twice changes, and teaches, once
	unique := make([]MailMessageRef, 0, len(refs))
	for _, ref := range refs {
		if !slices.Contains(unique, ref) {
			unique = append(unique, ref)
		}
	}
	refs = unique
	// one clock for the act, past every op the view reads of the months it names, and the writer's tails after it
	flagRepoId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	hlc := NewMailHlc(self.flagClock(flagRepoId))
	view, mailboxId, parts, err := self.inboxView(hlc)
	if err != nil {
		return nil, err
	}
	entries := make([]*MailViewEntry, 0, len(refs))
	for _, ref := range refs {
		entry, err := view.Entry(ctx, ref.Month, ref.Id)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	changes := []*MailFlagChange{}
	months := []MailYearMonth{}
	for _, ref := range refs {
		change := func(kind protocol.MailFlagKind, set bool, label string) {
			changes = append(changes, &MailFlagChange{Month: ref.Month, MessageId: ref.Id, Kind: kind, Set: set, Label: label})
		}
		if flags.Seen != nil {
			change(protocol.MailFlagKind_MAIL_FLAG_SEEN, *flags.Seen, "")
		}
		if flags.Flagged != nil {
			change(protocol.MailFlagKind_MAIL_FLAG_FLAGGED, *flags.Flagged, "")
		}
		if flags.Trash != nil {
			change(protocol.MailFlagKind_MAIL_FLAG_TRASH, *flags.Trash, "")
		}
		if flags.Archive != nil {
			change(protocol.MailFlagKind_MAIL_FLAG_LABEL, *flags.Archive, MailLabelArchive)
		}
		if flags.Verdict != "" {
			// one verdict label set and the other cleared, or both cleared, so Labels names at most one
			change(protocol.MailFlagKind_MAIL_FLAG_LABEL, after == MailSpamClassSpam, MailLabelSpam)
			change(protocol.MailFlagKind_MAIL_FLAG_LABEL, after == MailSpamClassNotSpam, MailLabelNotSpam)
		}
		if !slices.Contains(months, ref.Month) {
			months = append(months, ref.Month)
		}
	}
	writer := NewMailFlagWriter(parts.store(mailboxId), hlc, self.sidecarId, self.settings.Store)
	testHookBarrier("mail.inbox.flags.before", "")
	_, err = writer.Apply(ctx, changes)
	testHookBarrier("mail.inbox.flags.after", "")
	if err != nil {
		return nil, err
	}
	for _, month := range months {
		self.invalidateMonth(mailboxId, month)
	}
	self.noteBlockMoves(mailboxId, entries, flags)
	result := &MailInboxFlagsResult{}
	if flags.Verdict == "" {
		return result, nil
	}
	spamSettings := self.settings.Ingest.Spam
	if spamSettings == nil {
		spamSettings = DefaultMailSpamSettings()
	}
	scorer := NewMailSpamScorer(parts.store(mailboxId), spamSettings)
	// one message's verdict change, the message read from the repo it is in
	teach := func(ref MailMessageRef, repoId Id, before MailSpamClass) error {
		raw, _, err := parts.store(repoId).Read(ctx, MailMessagePath(ref.Month, ref.Id), self.settings.ReadMaxByteCount)
		if err != nil {
			return err
		}
		parsed, err := MailParseMessage(bytes.NewReader(raw), self.settings.Ingest.Parse)
		if err != nil {
			return err
		}
		return scorer.Teach(ctx, parsed, before, after)
	}
	for index, entry := range entries {
		before := MailSpamClassOf(entry.Flags)
		if before == after {
			continue
		}
		if err := teach(refs[index], entry.RepoId, before); err != nil {
			// a store's or a parse's error, which names no address, subject or byte of the message (I-13)
			self.log.Warningf("[mail]a verdict was not taught to the filter: %v", err)
			result.TeachFailed += 1
			continue
		}
		result.Taught += 1
	}
	return result, nil
}

// Remote mail's list_selected request (mail_remote_wire.go), here beside MailInboxSelect, which the page Worker's leg
// lacks: list's, its address unused, and the selection.
type mailRemoteListSelectedRequest struct {
	mailRemoteListRequest
	Addresses    []string `json:"addresses,omitempty"`
	BurnerLabels []string `json:"burner_labels,omitempty"`
	Inboxes      bool     `json:"inboxes,omitempty"`
}

// The selection the request names.
func (self *mailRemoteListSelectedRequest) selection() *MailInboxSelect {
	return &MailInboxSelect{Addresses: self.Addresses, BurnerLabels: self.BurnerLabels, Inboxes: self.Inboxes}
}

// One page as ListSelected answers it, through the receiver, kept as each page this device reads is.
func (self *mailRemoteCall) listSelected(ctx context.Context, selection *MailInboxSelect, args *MailListArgs) (*MailInboxPage, error) {
	request := &mailRemoteListSelectedRequest{mailRemoteListRequest: *mailRemoteListRequestOf("", args)}
	if selection != nil {
		request.Addresses, request.BurnerLabels, request.Inboxes = selection.Addresses, selection.BurnerLabels, selection.Inboxes
	}
	reply, err := self.read(ctx, MailRemoteCallListSelected, request, "")
	if err != nil {
		return nil, err
	}
	page := &MailInboxPage{}
	if err := mailRemoteReplyInto(reply, page); err != nil {
		return nil, err
	}
	if slices.Contains(page.Messages, nil) {
		return nil, fmt.Errorf("%w: an empty message", ErrMailRemoteRefused)
	}
	if page.Messages == nil {
		page.Messages = []*MailInboxMessage{}
	}
	return page, nil
}

// One message as ReadMessage answers it, through the receiver: its JSON, the text from the body.
func (self *mailRemoteCall) readInboxMessage(ctx context.Context, ref MailMessageRef) (*MailInboxRead, error) {
	reply, err := self.read(ctx, MailRemoteCallReadMessage, &mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id}, ref.String())
	if err != nil {
		return nil, err
	}
	defer reply.Close()
	read := &MailInboxRead{}
	if err := mailRemoteUnjsonReply(reply.Json, read); err != nil {
		return nil, err
	}
	text, err := mailRemoteBodyText(reply, self.client.settings.ReadMaxByteCount)
	if err != nil {
		return nil, err
	}
	read.Text = text
	return read, nil
}

// The Inbox folder's unread counts, through the receiver.
func (self *mailRemoteCall) unread(ctx context.Context) (*MailInboxUnread, error) {
	reply, fresh, err := self.readWithFreshness(ctx, MailRemoteCallUnread, struct{}{}, "")
	if err != nil {
		return nil, err
	}
	unread := &MailInboxUnread{}
	if err := mailRemoteReplyInto(reply, unread); err != nil {
		return nil, err
	}
	// Only this reader knows whether its call reached the receiver.
	unread.Fresh = &fresh
	return unread, nil
}

// Remote mail's flags request (mail_remote_wire.go), here beside MailInboxFlags, which the page Worker's leg lacks.
type mailRemoteFlagsRequest struct {
	Refs  []*mailRemoteMessageRequest `json:"refs"`
	Flags *MailInboxFlags             `json:"flags"`
}

// A person's flag changes, through the receiver: an act, never cached or queued, after which the cache drops those
// messages' reads beside its views.
func (self *mailRemoteCall) setFlags(ctx context.Context, refs []MailMessageRef, flags *MailInboxFlags) (*MailInboxFlagsResult, error) {
	request := &mailRemoteFlagsRequest{Refs: []*mailRemoteMessageRequest{}, Flags: flags}
	messages := []string{}
	for _, ref := range refs {
		request.Refs = append(request.Refs, &mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id})
		messages = append(messages, ref.String())
	}
	reply, err := self.act(ctx, MailRemoteCallFlags, request)
	if cache := self.client.remoteCache(); cache != nil && err == nil {
		cache.DropMessages(messages)
	}
	if err != nil {
		return nil, err
	}
	result := &MailInboxFlagsResult{}
	if err := mailRemoteReplyInto(reply, result); err != nil {
		return nil, err
	}
	return result, nil
}
