//go:build !sidecar_http && !ios_extension

// Mail and logins of an export or a takeout, into the person's own mailbox (storage_bring_back.go). An export's go by the
// mail merge (mail_merge.go), held to less than two storages' merge carries, since the copy is an old state of a mailbox
// that went on:
//
//	comes      messages, their flags and labels, each with its own clock, so a later change here wins, and logins that
//	           don't stand here
//	stays out  what decided something then and was taken back since maybe: who may write (rcpt/), where mail is forwarded
//	           (forward, ra/), what waited to be sent (o/) and how it went (or/), the inboxes' settings (s/) and the vault's
//	           own keys
//	erased     a message or a login that was erased here never comes with the others. By the person's own tick it comes as a
//	           new one, under an id of its own, since an erased id is refused for good
//
// A takeout's messages are files and a table that anybody could have written: each comes in labeled as mail whose way was
// not proven, whatever the table says of it, so an agent that reads it is tainted by it. Which are here already is told by
// the end of the id in the file's name.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The digits of a message's id at the end of its file's name in a takeout.
	storageBackMailTailCount = 10
	// 256 MiB: the largest table of a takeout that is read.
	storageBackTableMaxByteCount = 256 * 1024 * 1024
	// The most rows of a table, and flag changes written at once.
	storageBackTableMaxCount = 1024 * 1024
	storageBackFlagCount     = 256
)

// Some of a part couldn't come: too large for a mailbox, or not whole.
var errStorageBackLeft = errors.New("storage: some of it can't be taken in")

// The mailbox of the member this device is of.
type storageBackMailbox struct {
	repo   *EvsRepo
	store  *mailEvsStore
	erased *mailErasedView
	// logins that were erased, by path
	erasedPaths map[string]bool
	notes       []*EvsErasure
	flags       *MailFlagWriter
	into        *mailMergeEvsDestination
	// the names of the directories that were listed, by directory
	held map[string]map[string]bool
}

// This device's own mailbox to write into; ErrMailNoMailbox where it has none.
func (self *Sidecar) openStorageBackMailbox(ctx context.Context) (*storageBackMailbox, error) {
	client, identity := self.EvsClient(), self.currentIdentity()
	if client == nil || identity == nil {
		return nil, errStorageBackAway
	}
	mail, err := self.Mail()
	if err != nil {
		return nil, err
	}
	mailboxId, err := mail.mailboxId()
	if err != nil {
		return nil, err
	}
	if err := storageMergeMailRights(client, mailboxId, AclEvsRead|AclEvsWrite); err != nil {
		return nil, err
	}
	settings := DefaultMailStoreSettings()
	mailbox := &storageBackMailbox{
		repo: client.Repo(mailboxId), erased: newMailErasedView(), erasedPaths: map[string]bool{}, held: map[string]map[string]bool{},
	}
	mailbox.store = newMailEvsStore(mailbox.repo, nil, settings)
	mailbox.flags = NewMailFlagWriter(mailbox.store, NewMailHlc(self.clock), identity.SidecarId, settings)
	if mailbox.notes, err = mailbox.erased.refresh(ctx, mailbox.store.Erasures); err != nil {
		return nil, err
	}
	mailbox.into = &mailMergeEvsDestination{
		repo: mailbox.repo, store: mailbox.store, settings: settings, mergeSettings: DefaultMailMergeSettings(), sidecarId: identity.SidecarId,
		// no waiting send comes
		sendsFor: func(signerId Id) bool { return false },
	}
	for _, erasure := range mailbox.notes {
		if erasure.Completion {
			continue
		}
		for _, erasedPath := range mailVaultErasedPaths(erasure.Note) {
			mailbox.erasedPaths[erasedPath] = true
		}
	}
	return mailbox, nil
}

// Whether a file stands at filePath.
func (self *storageBackMailbox) holds(ctx context.Context, filePath string) (bool, error) {
	directory, name := path.Split(filePath)
	directory = strings.TrimSuffix(directory, "/")
	names, ok := self.held[directory]
	if !ok {
		listed, err := self.store.List(ctx, directory)
		if err != nil && !storageBackAbsent(err) {
			return false, err
		}
		names = map[string]bool{}
		for _, listedName := range listed {
			names[listedName] = true
		}
		self.held[directory] = names
	}
	return names[name], nil
}

// A message under entry's row, unless it is here or was erased.
func (self *storageBackMailbox) deposit(ctx context.Context, entry *protocol.IndexEntry, content BlobSource) error {
	id, err := IdFromBytes(entry.GetId())
	if err != nil || entry.GetTime() == 0 {
		return errStorageBackLeft
	}
	if _, gone := self.erased.erased(id); gone {
		return nil
	}
	if held, err := self.holds(ctx, MailMessagePath(MailYearMonthOf(entry.GetTime()), id)); err != nil || held {
		return err
	}
	tail, err := mailMergeTrailer(entry)
	if err != nil {
		return err
	}
	if DefaultMailMergeSettings().DepositMaxByteCount < content.Size()+int64(len(tail)) {
		return errStorageBackLeft
	}
	return self.into.Deposit(ctx, BlobConcat(content, bytes.NewReader(tail)))
}

// An export's mailbox as the merge reads it: see the file header.
type storageBackMailSource struct {
	MailMergeSource
	into *storageBackMailbox
	// no message is read, since they are only counted
	dry bool
}

// The families that come.
var storageBackMailFamilies = []string{mailMessageFamily, mailIndexFamily, mailFlagFamily, mailVaultFamily}

// Whether an export's file is mail to be merged: the families that move, and of the vault only entries that weren't erased here.
func (self *storageBackMailSource) comes(filePath string) bool {
	family, rest, _ := strings.Cut(filePath, "/")
	if !slices.Contains(storageBackMailFamilies, family) {
		return false
	}
	if family == mailVaultFamily && strings.Contains(rest, "/") {
		_, isEntry := parseMailVaultPath(filePath)
		return isEntry && !self.into.erasedPaths[filePath]
	}
	return true
}

// Reads a file that is to be merged; any other counts as absent.
func (self *storageBackMailSource) Read(ctx context.Context, filePath string, maxByteCount int) ([]byte, uint64, error) {
	if !self.comes(filePath) {
		return nil, 0, ErrEvsPathAbsent
	}
	return self.MailMergeSource.Read(ctx, filePath, maxByteCount)
}

// Opens a file that is to be merged, giving a message as empty in a dry run, which only counts.
func (self *storageBackMailSource) ReadBlob(ctx context.Context, filePath string, maxByteCount int64) (*Blob, uint64, error) {
	if !self.comes(filePath) {
		return nil, 0, ErrEvsPathAbsent
	}
	if self.dry && strings.HasPrefix(filePath, mailMessageFamily+"/") {
		return BlobOf(nil), 0, nil
	}
	return self.MailMergeSource.ReadBlob(ctx, filePath, maxByteCount)
}

// Lists a directory that is to be merged, leaving out the vault entries that don't come.
func (self *storageBackMailSource) List(ctx context.Context, directory string) ([]string, error) {
	if !self.comes(directory) {
		return nil, ErrEvsPathAbsent
	}
	names, err := self.MailMergeSource.List(ctx, directory)
	if err != nil || !strings.HasPrefix(directory, mailVaultFamily+"/") {
		return names, err
	}
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !self.comes(directory + "/" + name) }), nil
}

// The export's own, and what was erased here since.
func (self *storageBackMailSource) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	erasures, err := self.MailMergeSource.Erasures(ctx, afterVersion)
	if err != nil {
		return nil, err
	}
	return append(slices.Clone(erasures), self.into.notes...), nil
}

// The mailbox as a merge's destination that is only counted against.
type storageBackMailCount struct {
	*mailMergeEvsDestination
	into      *storageBackMailbox
	count     int64
	byteCount int64
}

// The size is the row's: the message itself wasn't read.
func (self *storageBackMailCount) Deposit(ctx context.Context, plaintext BlobSource) error {
	self.count += 1
	length := [4]byte{}
	if _, err := plaintext.ReadAt(length[:], plaintext.Size()-int64(len(length))); err != nil && err != io.EOF {
		return err
	}
	trailer := make([]byte, min(int64(binary.BigEndian.Uint32(length[:])), plaintext.Size()-int64(len(length))))
	if _, err := plaintext.ReadAt(trailer, plaintext.Size()-int64(len(length)+len(trailer))); err != nil && err != io.EOF {
		return err
	}
	deposit := &protocol.MailDeposit{}
	if err := proto.Unmarshal(trailer, deposit); err != nil {
		return err
	}
	self.byteCount += int64(deposit.GetMerged().GetSize())
	return nil
}

// Counts a file that the merge would create, without writing it.
func (self *storageBackMailCount) Create(ctx context.Context, filePath string, content BlobSource) (bool, error) {
	held, err := self.into.holds(ctx, filePath)
	if err != nil || held {
		return false, err
	}
	self.count += 1
	self.byteCount += content.Size()
	return true, nil
}

// Does nothing: a count writes no flags.
func (self *storageBackMailCount) AppendFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	return 0, nil
}

// What of source isn't in the mailbox, and how much source has that isn't erased.
func (self *storageBackMailbox) count(ctx context.Context, source MailMergeSource) (*storageBackCount, error) {
	counted := &storageBackMailCount{mailMergeEvsDestination: self.into, into: self}
	result, err := MailMerge(ctx, &MailMergeArgs{
		Source: &storageBackMailSource{MailMergeSource: source, into: self, dry: true}, Destination: counted, LeaveBehind: true,
	})
	if err != nil {
		return nil, err
	}
	count := &storageBackCount{all: int64(result.Written + result.Kept), missing: counted.count, missingBytes: counted.byteCount}
	err = self.eachErased(ctx, source, func(entry *protocol.IndexEntry, vaultPath string) error {
		if entry != nil {
			held, err := self.holds(ctx, MailMessagePath(MailYearMonthOf(entry.GetTime()), storageBackNewId(entry.GetId())))
			if err != nil || held {
				return err
			}
			count.erasedByteCount += int64(entry.GetSize())
		} else if entryId, ok := parseMailVaultPath(vaultPath); ok {
			held, err := self.holds(ctx, MailVaultPath(storageBackNewId(entryId.Bytes())))
			if err != nil || held {
				return err
			}
		}
		count.erased += 1
		return nil
	})
	return count, err
}

// The id that something erased comes back under, the same at every try.
func storageBackNewId(id []byte) Id {
	sum := sha256.Sum256(append([]byte("ur storage back/"), id...))
	return Id(sum[:len(Id{})])
}

// Visits what source has and was erased in the mailbox since: a message's row, or a login's path.
func (self *storageBackMailbox) eachErased(ctx context.Context, source MailMergeSource, visit func(entry *protocol.IndexEntry, vaultPath string) error) error {
	before := newMailErasedView()
	if _, err := before.refresh(ctx, source.Erasures); err != nil {
		return err
	}
	months, err := source.List(ctx, mailIndexFamily)
	if err != nil && !storageBackAbsent(err) {
		return err
	}
	for _, name := range months {
		month, ok := ParseMailYearMonth(name)
		if !ok {
			continue
		}
		if err := mailMergeRows(ctx, source, month, func(entry *protocol.IndexEntry, id Id) error {
			_, wasErased := before.erased(id)
			if _, isErased := self.erased.erased(id); !isErased || wasErased {
				return ctx.Err()
			}
			return visit(entry, "")
		}); err != nil {
			return err
		}
	}
	return storageBackMailFiles(ctx, source, mailVaultFamily, func(filePath string) error {
		if !self.erasedPaths[filePath] {
			return ctx.Err()
		}
		return visit(nil, filePath)
	})
}

// Visits the path of every file under directory's own directories, one's names held at a time.
func storageBackMailFiles(ctx context.Context, source interface {
	List(ctx context.Context, directory string) ([]string, error)
}, directory string, visit func(filePath string) error) error {
	shards, err := source.List(ctx, directory)
	if err != nil && !storageBackAbsent(err) {
		return err
	}
	for _, shard := range shards {
		names, err := source.List(ctx, directory+"/"+shard)
		if err != nil && !storageBackAbsent(err) {
			return err
		}
		for _, name := range names {
			if err := visit(directory + "/" + shard + "/" + name); err != nil {
				return err
			}
		}
	}
	return nil
}

// The mailbox repo of an export, read.
func newStorageBackMailSource(repo *EvsRepo) MailMergeSource {
	store := newMailEvsStore(repo, nil, DefaultMailStoreSettings())
	store.vaultReader = mailVaultReaderMerge
	return &mailMergeEvsSource{mailEvsStore: store, deposits: &mailIngestEvsRepo{repo: repo}}
}

// Brings source's messages and logins that aren't erased. errStorageBackLeft where some can't come.
func (self *storageBackMailbox) bring(ctx context.Context, source MailMergeSource) error {
	result, err := MailMerge(ctx, &MailMergeArgs{
		Source: &storageBackMailSource{MailMergeSource: source, into: self}, Destination: self.into, LeaveBehind: true,
	})
	if err == nil && result.Behind != 0 {
		return errStorageBackLeft
	}
	return err
}

// Brings what was erased since, each as a new one that was read already.
func (self *storageBackMailbox) bringErased(ctx context.Context, source MailMergeSource) error {
	left := false
	changes := []*MailFlagChange{}
	err := self.eachErased(ctx, source, func(entry *protocol.IndexEntry, vaultPath string) error {
		if entry == nil {
			content, _, err := source.Read(ctx, vaultPath, DefaultMailMergeSettings().VaultEntryMaxByteCount)
			if mailMergeGone(err) || errors.Is(err, ErrMailStoreTooLarge) {
				left = true
				return nil
			}
			if err != nil {
				return err
			}
			login := &protocol.VaultEntry{}
			if proto.Unmarshal(content, login) != nil {
				left = true
				return nil
			}
			newId := storageBackNewId(login.GetEntryId())
			login.EntryId = newId.Bytes()
			if content, err = mailVaultEncode(login, DefaultMailVaultSettings()); err != nil {
				left = true
				return nil
			}
			if self.erasedPaths[MailVaultPath(newId)] {
				// it came back once and was erased again
				return nil
			}
			_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: MailVaultPath(newId), Content: content}})
			if mailStoreConflictOn(err, MailVaultPath(newId)) {
				return nil
			}
			return err
		}
		oldId, err := IdFromBytes(entry.GetId())
		if err != nil {
			return nil
		}
		month := MailYearMonthOf(entry.GetTime())
		message, _, err := source.ReadBlob(ctx, MailMessagePath(month, oldId), DefaultMailMergeSettings().DepositMaxByteCount)
		if mailMergeGone(err) || errors.Is(err, ErrMailStoreTooLarge) {
			left = true
			return nil
		}
		if err != nil {
			return err
		}
		defer message.Close()
		row := proto.CloneOf(entry)
		newId := storageBackNewId(entry.GetId())
		row.Id = newId.Bytes()
		if err := self.deposit(ctx, row, message); errors.Is(err, errStorageBackLeft) {
			left = true
			return nil
		} else if err != nil {
			return err
		}
		changes = append(changes, &MailFlagChange{Month: month, MessageId: newId, Kind: protocol.MailFlagKind_MAIL_FLAG_SEEN, Set: true})
		return nil
	})
	if err != nil {
		return err
	}
	if err := self.apply(ctx, changes); err != nil {
		return err
	}
	if left {
		return errStorageBackLeft
	}
	return nil
}

// Applies changes of message flags in pieces of a bounded size.
func (self *storageBackMailbox) apply(ctx context.Context, changes []*MailFlagChange) error {
	for chunk := range slices.Chunk(changes, storageBackFlagCount) {
		if _, err := self.flags.Apply(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

// One message of a takeout.
type storageBackMessage struct {
	file      string
	byteCount int64
	row       *protocol.IndexEntry
	labels    []string
	seen      bool
	starred   bool
	trashed   bool
}

// The messages under folder of a takeout, by its table where it has a line for them and by their names else, and how many
// files there are none, a draft among them.
func storageBackMessages(ctx context.Context, files StorageFolder, folder string, sizes map[string]int64) ([]*storageBackMessage, int64, error) {
	lines := map[string]map[string]string{}
	if err := storageBackTable(files, "Mail/messages.csv", func(line map[string]string) error {
		lines["Mail/"+line["file"]] = line
		return ctx.Err()
	}); err != nil && !errors.Is(err, errStorageBackNoTable) {
		return nil, 0, err
	}
	names, unknown := []string{}, int64(0)
	for name := range sizes {
		if strings.HasPrefix(name, folder+"/") && strings.HasSuffix(name, ".eml") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	messages := []*storageBackMessage{}
	for _, name := range names {
		parts := strings.Split(name, "/")
		if len(parts) != 4 || !slices.Contains([]string{"Inbox", "Sent", "Archive", "Spam", "Trash"}, parts[2]) {
			unknown += 1
			continue
		}
		base := strings.TrimSuffix(parts[3], ".eml")
		tail, tailErr := hex.DecodeString(base[max(0, len(base)-storageBackMailTailCount):])
		at, err := time.Parse("2006-01-02 15.04", base[:min(len(base), len("2006-01-02 15.04"))])
		line := lines[name]
		if line != nil {
			if exact, exactErr := time.Parse(time.RFC3339, line["time"]); exactErr == nil {
				at, err = exact, nil
			}
		}
		if err != nil || at.UnixMilli() <= 0 || tailErr != nil || len(tail) != storageBackMailTailCount/2 {
			// a file the person put there themselves, or renamed: a later look couldn't tell it from another
			unknown += 1
			continue
		}
		message := &storageBackMessage{file: name, byteCount: sizes[name], seen: true, row: &protocol.IndexEntry{
			Id: slices.Concat(make([]byte, len(Id{})-len(tail)), tail), Address: parts[1], Time: uint64(at.UnixMilli()), Size: uint64(sizes[name]),
			// nothing here proves how it came
			TlsLabel: protocol.MailTlsLabel_MAIL_TLS_OPPORTUNISTIC, AuthResults: &protocol.MailAuthResults{EvidenceUnavailable: true},
		}}
		if line != nil {
			message.row.Address = storageBackTableText(line["address"])
			message.row.From, message.row.Subject = storageBackTableText(line["from"]), storageBackTableText(line["subject"])
			message.seen, message.starred = line["read"] != "false", line["starred"] == "true"
			for label := range strings.SplitSeq(storageBackTableText(line["labels"]), ",") {
				if label = strings.TrimSpace(label); label != "" {
					message.labels = append(message.labels, label)
				}
			}
		}
		switch parts[2] {
		case "Sent":
			message.labels = append(message.labels, MailLabelSent)
		case "Archive":
			message.labels = append(message.labels, MailLabelArchive)
		case "Spam":
			message.labels = append(message.labels, MailLabelSpam)
		case "Trash":
			message.trashed = true
		}
		messages = append(messages, message)
	}
	return messages, unknown, nil
}

// Visits the messages that aren't here, erased saying which were erased.
func (self *storageBackMailbox) eachMessage(ctx context.Context, messages []*storageBackMessage, visit func(message *storageBackMessage, state storageBackFileState) error) error {
	tails := map[string]bool{}
	months := map[MailYearMonth]bool{}
	erasedTails := map[string]bool{}
	self.erased.stateLock.Lock()
	for id := range self.erased.messageErasureIds {
		erasedTails[hex.EncodeToString(id[len(id)-storageBackMailTailCount/2:])] = true
	}
	self.erased.stateLock.Unlock()
	for _, message := range messages {
		month := MailYearMonthOf(message.row.GetTime())
		if !months[month] {
			months[month] = true
			if err := storageBackMailFiles(ctx, self.store, mailMessageFamily+"/"+month.String(), func(filePath string) error {
				if id, ok := parseMailVaultEntryName(path.Base(filePath)); ok {
					tails[hex.EncodeToString(id[len(id)-storageBackMailTailCount/2:])] = true
				}
				return ctx.Err()
			}); err != nil {
				return err
			}
		}
		tail := hex.EncodeToString(message.row.GetId()[len(Id{})-storageBackMailTailCount/2:])
		state := storageBackFileMissing
		switch {
		case tails[tail]:
			state = storageBackFileSame
		case erasedTails[tail]:
			state = storageBackFileErased
		}
		if err := visit(message, state); err != nil {
			return err
		}
	}
	return nil
}

// Brings the messages that stand as state, and their flags.
func (self *storageBackMailbox) bringMessages(ctx context.Context, files StorageFolder, messages []*storageBackMessage, state storageBackFileState, store SidecarStore, told func(byteCount int64)) error {
	left := false
	changes := []*MailFlagChange{}
	err := self.eachMessage(ctx, messages, func(message *storageBackMessage, held storageBackFileState) error {
		if held != state {
			return nil
		}
		if DefaultMailMergeSettings().DepositMaxByteCount < message.byteCount {
			left = true
			return nil
		}
		blob, sum, err := storageBackFolderBlob(ctx, files, message.file, store)
		if err != nil {
			return err
		}
		defer blob.Close()
		row := proto.CloneOf(message.row)
		// its own end, which tells it at the next look, and else what it holds; an erased one comes under another
		copy(row.Id, sum[:len(Id{})-storageBackMailTailCount/2])
		if state == storageBackFileErased {
			newId := storageBackNewId(row.GetId())
			row.Id = newId.Bytes()
		}
		id, err := IdFromBytes(row.GetId())
		if err != nil {
			return err
		}
		if err := self.deposit(ctx, row, blob); errors.Is(err, errStorageBackLeft) {
			left = true
			return nil
		} else if err != nil {
			return err
		}
		told(message.byteCount)
		change := func(kind protocol.MailFlagKind, label string) {
			if mailFlagKeyValid(kind, label) {
				changes = append(changes, &MailFlagChange{Month: MailYearMonthOf(row.GetTime()), MessageId: id, Kind: kind, Set: true, Label: label})
			}
		}
		if message.seen {
			change(protocol.MailFlagKind_MAIL_FLAG_SEEN, "")
		}
		if message.starred {
			change(protocol.MailFlagKind_MAIL_FLAG_FLAGGED, "")
		}
		if message.trashed {
			change(protocol.MailFlagKind_MAIL_FLAG_TRASH, "")
		}
		for _, label := range message.labels {
			change(protocol.MailFlagKind_MAIL_FLAG_LABEL, label)
		}
		if storageBackFlagCount <= len(changes) {
			if err := self.apply(ctx, changes); err != nil {
				return err
			}
			changes = nil
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := self.apply(ctx, changes); err != nil {
		return err
	}
	if left {
		return errStorageBackLeft
	}
	return nil
}

// A takeout has no such table.
var errStorageBackNoTable = errors.New("storage: the takeout has no such table")

// Visits the lines of a table of a takeout, by its headers.
func storageBackTable(files StorageFolder, name string, visit func(line map[string]string) error) error {
	file, _, err := files.OpenFile(name)
	if err != nil {
		return fmt.Errorf("%w: %w", errStorageBackNoTable, err)
	}
	defer file.Close()
	reader := csv.NewReader(io.LimitReader(file, storageBackTableMaxByteCount))
	reader.FieldsPerRecord = -1
	headers, err := reader.Read()
	if err != nil {
		return fmt.Errorf("%w: a table that does not read: %w", ErrStorageExportInvalid, err)
	}
	for count := 0; ; count += 1 {
		fields, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: a table that does not read: %w", ErrStorageExportInvalid, err)
		}
		if storageBackTableMaxCount <= count {
			return fmt.Errorf("%w: a table of more than %d lines", ErrStorageExportInvalid, storageBackTableMaxCount)
		}
		line := map[string]string{}
		for index, field := range fields {
			if index < len(headers) {
				line[headers[index]] = field
			}
		}
		if err := visit(line); err != nil {
			return err
		}
	}
}

// A text that a takeout's table holds with a ' before it, so that no spreadsheet reads it as a formula.
func storageBackTableText(text string) string {
	if rest, quoted := strings.CutPrefix(text, "'"); quoted && rest != "" && strings.ContainsRune("=+-@\t\r", rune(rest[0])) {
		return rest
	}
	return text
}

// The logins of a takeout's table. A line that holds none is left out.
func storageBackLogins(files StorageFolder, name string) ([]*protocol.VaultEntry, error) {
	logins := []*protocol.VaultEntry{}
	err := storageBackTable(files, name, func(line map[string]string) error {
		login := &protocol.VaultEntry{
			Title: line["name"], Username: line["username"], Password: line["password"], Notes: line["note"], Address: line["address"],
			State: protocol.VaultEntryState_VAULT_ENTRY_LIVE, Totp: storageBackTotp(line["otpauth"]),
		}
		if line["url"] != "" {
			login.Urls = append(login.Urls, line["url"])
		}
		login.Urls = append(login.Urls, strings.FieldsFunc(line["other urls"], func(char rune) bool { return char == '\n' || char == '\r' })...)
		if line["earlier passwords"] != "" {
			login.PasswordHistory = strings.Split(line["earlier passwords"], "\n")
		}
		if login.Username != "" || login.Password != "" || login.Notes != "" || login.Totp != nil {
			logins = append(logins, login)
		}
		return nil
	})
	return logins, err
}

// The secret of one-time codes in an otpauth address, nil for none that is read.
func storageBackTotp(text string) *protocol.VaultTotp {
	parsed, err := url.Parse(text)
	if text == "" || err != nil || parsed.Scheme != "otpauth" || parsed.Host != "totp" {
		return nil
	}
	values := parsed.Query()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(strings.ToUpper(values.Get("secret")), "="))
	if err != nil || len(secret) == 0 {
		return nil
	}
	totp := &protocol.VaultTotp{Secret: secret, Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30}
	switch strings.ToUpper(values.Get("algorithm")) {
	case "SHA256":
		totp.Algorithm = protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA256
	case "SHA512":
		totp.Algorithm = protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA512
	}
	if digits, err := strconv.ParseUint(values.Get("digits"), 10, 32); err == nil {
		totp.Digits = uint32(digits)
	}
	if period, err := strconv.ParseUint(values.Get("period"), 10, 32); err == nil {
		totp.Period = uint32(period)
	}
	if mailTotpCheck(totp) != nil {
		return nil
	}
	return totp
}

// What tells a login from another: where, who and the password.
func storageBackLoginKey(login *protocol.VaultEntry) [sha256.Size]byte {
	hash := sha256.New()
	first := ""
	if 0 < len(login.GetUrls()) {
		first = login.GetUrls()[0]
	}
	for _, text := range []string{login.GetTitle(), first, login.GetUsername(), login.GetPassword()} {
		sum := sha256.Sum256([]byte(text))
		hash.Write(sum[:])
	}
	return [sha256.Size]byte(hash.Sum(nil))
}

// The logins that don't stand in the vault.
func (self *Sidecar) storageBackLoginsMissing(ctx context.Context, logins []*protocol.VaultEntry) ([]*protocol.VaultEntry, error) {
	mail, err := self.Mail()
	if err != nil {
		return nil, err
	}
	entries, err := mail.VaultEntries(ctx)
	if err != nil {
		return nil, err
	}
	held := map[[sha256.Size]byte]bool{}
	for _, entry := range entries {
		held[storageBackLoginKey(entry)] = true
	}
	missing := []*protocol.VaultEntry{}
	for _, login := range logins {
		key := storageBackLoginKey(login)
		if !held[key] {
			held[key] = true
			missing = append(missing, login)
		}
	}
	return missing, nil
}

// Puts the logins that don't stand in the vault, each as a new one.
func (self *Sidecar) bringStorageBackLogins(ctx context.Context, logins []*protocol.VaultEntry) error {
	missing, err := self.storageBackLoginsMissing(ctx, logins)
	if err != nil {
		return err
	}
	mailbox, err := self.openStorageBackMailbox(ctx)
	if err != nil {
		return err
	}
	settings, left := DefaultMailVaultSettings(), false
	for _, login := range missing {
		entry, err := mailVaultCheckedUpdate(login)
		if err != nil {
			left = true
			continue
		}
		// written whole, where a put would leave its earlier passwords out
		entryId := NewEvsRepoId()
		entry.EntryId = entryId.Bytes()
		entry.Created = uint64(max(1, self.clock.Now().UnixMilli()))
		entry.Updated = entry.Created
		if history := entry.GetPasswordHistory(); settings.PasswordHistoryMaxCount < len(history) {
			entry.PasswordHistory = history[len(history)-settings.PasswordHistoryMaxCount:]
		}
		content, err := mailVaultEncode(entry, settings)
		if err != nil {
			left = true
			continue
		}
		mailVaultHookSecrets(entry)
		if _, err := mailbox.store.Write(ctx, []*mailStoreWrite{{Path: MailVaultPath(entryId), Content: content}}); err != nil {
			return err
		}
	}
	if left {
		return errStorageBackLeft
	}
	return nil
}
