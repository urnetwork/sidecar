//go:build !sidecar_http && !ios_extension

// The mail of a takeout: Mail/<address>/<folder>/<time> <subject> <id>.eml for each message that the person's own mailbox
// shows, as it was received, attachments and all, and three tables. What a mailbox shows is asked of the view that the app
// and IMAP read (mail_view.go), so what was erased isn't there, and a group's mail is there for those who are in it.
//
//	order      newest first, first what isn't in Trash, then Trash, then drafts
//	elsewhere  a device whose mail another one of the person's keeps has none of it here, which the index says
//	drafts     those of this device, which are kept nowhere else (takeout_drafts.go), wherever the mail is
//	tables     messages.csv, addresses.csv and, from the vault, the logins' own (takeout_logins.go)

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The messages of one page of the view.
	takeoutMailPageCount = 256
	// The most of a subject that a file's name has.
	takeoutMailSubjectCount = 60
	// Larger than any message that is taken.
	takeoutMailByteCount = 1 << 30
)

// The mail's part of a takeout.
type takeoutMailSection struct {
	sidecar *Sidecar
}

// Says that this section is the mail.
func (self *takeoutMailSection) partKind() TakeoutPartKind {
	return TakeoutPartMail
}

// The person's mail on this device. present is false where they have none; elsewhere is true where another device keeps it.
func (self *Sidecar) takeoutMail(ctx context.Context) (mail *MailClient, present bool, elsewhere bool, err error) {
	if mail, err = self.Mail(); err != nil {
		return nil, false, false, errTakeoutAway
	}
	_, err = mail.mailboxId()
	switch {
	case errors.Is(err, ErrMailNoMailbox):
		return nil, false, false, nil
	case errors.Is(err, ErrMailUnbound):
		return nil, false, false, errTakeoutAway
	case err != nil:
		return nil, false, false, err
	}
	remote, err := mail.remoteFor(ctx)
	var receiver *MailOnReceiverError
	if remote != nil || errors.As(err, &receiver) {
		return mail, true, true, nil
	}
	return mail, true, false, err
}

// Visits every message that the person's mailbox shows, the tables beside them and the drafts.
func (self *takeoutMailSection) walk(ctx context.Context, walk takeoutWalk) error {
	mail, present, elsewhere, err := self.sidecar.takeoutMail(ctx)
	if err != nil || !present {
		return err
	}
	if err := walk.visit(takeoutPartReadme(TakeoutPartMail)); err != nil {
		return err
	}
	if elsewhere {
		walk.leave(TakeoutLeftMailElsewhere, 1)
		return takeoutDrafts(ctx, mail, walk)
	}
	view, err := mail.view()
	if err != nil {
		return err
	}
	sum, count, unreadable := sha256.New(), int64(0), 0
	if err := takeoutMailEach(ctx, view, &unreadable, func(folder MailFolder, entry *MailViewEntry) error {
		takeoutMailSum(sum, folder, entry)
		count += 1
		return walk.visit(takeoutMailItem(view, folder, entry))
	}); err != nil {
		return err
	}
	if 0 < unreadable {
		walk.missing("", "messages that don't open on this device", int64(unreadable), errors.New("their records can't be read"))
	}
	if err := takeoutDrafts(ctx, mail, walk); err != nil {
		return err
	}
	if err := walk.visit(&takeoutItem{
		key: takeoutKey(TakeoutPartMail, "2/messages"), name: takeoutPartFolder(TakeoutPartMail) + "/messages.csv",
		stamp: fmt.Sprintf("%x", sum.Sum(nil)[:16]), byteCount: 256 * count, aside: true, table: true,
		write: func(ctx context.Context, out io.Writer) error { return takeoutMailTable(ctx, view, out) },
	}); err != nil {
		return err
	}
	return self.addresses(ctx, mail, walk)
}

// Each message of the mailbox: see the file header's order.
func takeoutMailEach(ctx context.Context, view *MailView, unreadable *int, visit func(folder MailFolder, entry *MailViewEntry) error) error {
	for _, folder := range []MailFolder{MailFolderAll, MailFolderTrash} {
		args := &MailListArgs{Folder: folder, Limit: takeoutMailPageCount}
		for {
			page, err := view.List(ctx, args)
			if err != nil {
				return err
			}
			// every page of a month says all of the month's
			*unreadable = max(*unreadable, page.Unreadable)
			for _, entry := range page.Entries {
				if err := visit(takeoutMailFolder(view, folder, entry), entry); err != nil {
					return err
				}
			}
			if page.Next == nil {
				break
			}
			args.After = page.Next
		}
	}
	return nil
}

// The one folder that a message's file is in: the app's own rule, trash and spam before the others.
func takeoutMailFolder(view *MailView, listed MailFolder, entry *MailViewEntry) MailFolder {
	if listed == MailFolderTrash {
		return MailFolderTrash
	}
	flags := entry.Flags
	if flags == nil {
		flags = &MailFlags{}
	}
	for _, folder := range []MailFolder{MailFolderSpam, MailFolderSent, MailFolderArchive} {
		if mailFolderHolds(&MailListArgs{Folder: folder}, flags, entry.Spam) {
			return folder
		}
	}
	return MailFolderInbox
}

// The name of a mail folder in the copy, Inbox for any other.
func takeoutMailFolderName(folder MailFolder) string {
	switch folder {
	case MailFolderTrash:
		return "Trash"
	case MailFolderSpam:
		return "Spam"
	case MailFolderSent:
		return "Sent"
	case MailFolderArchive:
		return "Archive"
	}
	return "Inbox"
}

// The file of a message. Its id is in the name, so no two are alike, and its folder too: one that was moved is copied anew.
func takeoutMailName(folder MailFolder, entry *protocol.IndexEntry) string {
	at := time.UnixMilli(int64(entry.GetTime())).UTC()
	id := entry.GetId()
	name := at.Format("2006-01-02 15.04")
	if text := takeoutMailSubject(entry.GetSubject()); text != "" {
		name += " " + text
	}
	name += " " + fmt.Sprintf("%x", id[max(0, len(id)-5):]) + ".eml"
	return takeoutPartFolder(TakeoutPartMail) + "/" + takeoutMailAddressFolder(entry.GetAddress()) + "/" + takeoutMailFolderName(folder) + "/" + takeoutNamePart(name)
}

// What a file's name has of a subject.
func takeoutMailSubject(subject string) string {
	chars := []rune(promptLine(subject))
	return strings.Trim(takeoutPlainName(string(chars[:min(len(chars), takeoutMailSubjectCount)])), " .")
}

// The folder of an address.
func takeoutMailAddressFolder(address string) string {
	return takeoutNamePart(takeoutPlainName(cmp.Or(promptLine(address), "no address")))
}

// A text as a part of a file's name, without what no name can have. What index.csv or a table says in full needs no mark.
func takeoutPlainName(text string) string {
	return strings.Map(func(char rune) rune {
		if strings.ContainsRune(`<>:"/\|?*`, char) {
			return '_'
		}
		return char
	}, text)
}

// One message as a thing in the copy, keyed so that the newest come first and trash after everything else.
func takeoutMailItem(view *MailView, folder MailFolder, entry *MailViewEntry) *takeoutItem {
	at, id := entry.Entry.GetTime(), entry.Entry.GetId()
	below := "0"
	if folder == MailFolderTrash {
		below = "1"
	}
	inverted := make([]byte, len(id))
	for index := range id {
		inverted[index] = ^id[index]
	}
	return &takeoutItem{
		key:  takeoutKey(TakeoutPartMail, fmt.Sprintf("%s/%016x%x", below, math.MaxUint64-at, inverted)),
		name: takeoutMailName(folder, entry.Entry), stamp: "1", byteCount: int64(entry.Entry.GetSize()), time: time.UnixMilli(int64(at)),
		write: func(ctx context.Context, out io.Writer) error { return takeoutMailWrite(ctx, view, entry, out) },
	}
}

// Writes the message as it was received. The view is asked first: it says what was erased since the list.
func takeoutMailWrite(ctx context.Context, view *MailView, entry *MailViewEntry, out io.Writer) error {
	month, id := MailYearMonthOf(entry.Entry.GetTime()), recordIdOf(entry.Entry.GetId())
	if entry.Waiting {
		// it isn't in the mailbox yet, which a network that is only read can't take in
		return errors.New("it waits to be filed: it can be copied once the network can be written")
	}
	if _, err := view.Entry(ctx, month, id); errors.Is(err, ErrMailViewEntryAbsent) {
		return errTakeoutGone
	} else if err != nil {
		return err
	}
	store, err := view.takeoutStore(ctx, entry.RepoId)
	if err != nil {
		return err
	}
	raw, _, err := store.ReadBlob(ctx, MailMessagePath(month, id), takeoutMailByteCount)
	if err != nil {
		return err
	}
	defer raw.Close()
	reader := raw.Reader()
	defer reader.Close()
	_, err = io.Copy(out, reader)
	return err
}

// The store of the mailbox, or of the group whose mail the mailbox refers to.
func (self *MailView) takeoutStore(ctx context.Context, repoId Id) (mailStore, error) {
	if repoId == self.args.MailboxId || self.args.Groups == nil {
		return self.args.Mailbox, nil
	}
	return self.args.Groups(ctx, repoId)
}

// What a change of messages.csv changes.
func takeoutMailSum(sum hash.Hash, folder MailFolder, entry *MailViewEntry) {
	flags := entry.Flags
	if flags == nil {
		flags = &MailFlags{}
	}
	fmt.Fprintf(sum, "%x %d %t %t %q\n", entry.Entry.GetId(), folder, flags.Seen, flags.Flagged, flags.Labels)
}

// messages.csv: a line for each message.
func takeoutMailTable(ctx context.Context, view *MailView, out io.Writer) error {
	table := newTakeoutTable(out, "file", "address", "folder", "time", "from", "subject", "labels", "read", "starred", "bytes")
	unreadable := 0
	if err := takeoutMailEach(ctx, view, &unreadable, func(folder MailFolder, entry *MailViewEntry) error {
		flags := entry.Flags
		if flags == nil {
			flags = &MailFlags{}
		}
		labels := slices.DeleteFunc(slices.Clone(flags.Labels), func(label string) bool { return label == MailLabelSent || label == MailLabelArchive })
		row := entry.Entry
		return table.write(
			strings.TrimPrefix(takeoutMailName(folder, row), takeoutPartFolder(TakeoutPartMail)+"/"), takeoutTableText(row.GetAddress()), takeoutMailFolderName(folder),
			time.UnixMilli(int64(row.GetTime())).UTC().Format(time.RFC3339), takeoutTableText(row.GetFrom()), takeoutTableText(row.GetSubject()),
			takeoutTableText(strings.Join(labels, ", ")), strconv.FormatBool(flags.Seen), strconv.FormatBool(flags.Flagged), strconv.FormatUint(row.GetSize(), 10),
		)
	}); err != nil {
		return err
	}
	return table.flush()
}

// addresses.csv: the person's own addresses with the category each stands for, and the groups they are in. A Team's other
// groups are named as left out.
func (self *takeoutMailSection) addresses(ctx context.Context, mail *MailClient, walk takeoutWalk) error {
	memberId, _, _, err := self.sidecar.takeoutRole()
	if err != nil {
		return err
	}
	mailboxId, err := mail.mailboxId()
	if err != nil {
		return err
	}
	burners, err := mail.Burners(ctx)
	if err != nil {
		return err
	}
	aliases, err := mail.Aliases(ctx)
	if err != nil {
		return err
	}
	groups, err := mail.Groups(ctx)
	if err != nil {
		return err
	}
	current := mailBurnerCategories(burners)
	rows := [][]string{}
	for _, burner := range burners {
		if burner.MailboxRepoId != mailboxId {
			continue
		}
		state := strings.ToLower(strings.TrimPrefix(burner.State.String(), "MAIL_BURNER_"))
		created := ""
		if burner.CreatedMillis != 0 {
			created = time.UnixMilli(int64(burner.CreatedMillis)).UTC().Format(time.RFC3339)
		}
		category := ""
		if label := current[burner.Label]; label != burner.Label {
			category = label
		}
		rows = append(rows, []string{burner.Label, "burner", state, takeoutTableText(burner.Name), category, created})
	}
	for _, alias := range aliases {
		if alias.MailboxRepoId == mailboxId && alias.BurnerLabel == "" {
			rows = append(rows, []string{takeoutTableText(alias.Address), "address", "", "", "", ""})
		}
	}
	for _, group := range groups {
		if slices.Contains(group.MemberIds, memberId) {
			rows = append(rows, []string{takeoutTableText(group.Address), "group", "", "", "", ""})
		} else {
			walk.leaveNamed(TakeoutLeftGroups, group.Address)
		}
	}
	slices.SortFunc(rows, func(a []string, b []string) int { return slices.Compare(a, b) })
	sum := sha256.New()
	for _, row := range rows {
		fmt.Fprintf(sum, "%q\n", row)
	}
	return walk.visit(&takeoutItem{
		key: takeoutKey(TakeoutPartMail, "3/addresses"), name: takeoutPartFolder(TakeoutPartMail) + "/addresses.csv",
		stamp: fmt.Sprintf("%x", sum.Sum(nil)[:16]), byteCount: int64(64 * (1 + len(rows))), aside: true, table: true,
		write: func(ctx context.Context, out io.Writer) error {
			table := newTakeoutTable(out, "address", "kind", "state", "name", "replaced by", "made")
			for _, row := range rows {
				if err := table.write(row...); err != nil {
					return err
				}
			}
			return table.flush()
		},
	})
}
