//go:build !sidecar_http && !ios_extension

// The files that explain a takeout: README.txt and index.csv beside the parts' folders, and a README.txt in each of those
// (takeoutPartReadme). README.txt says what there is, how it opens, and what isn't in the copy and why; index.csv has a
// line for each thing, with the name it has in Sidecar where the file has another. They are written last, from the journal,
// a line at a time. Plain English in every language, as the files that ur writes for programs are.

package sidecar

import (
	"cmp"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// What each part's folder says of itself.
var takeoutPartReadmes = map[TakeoutPartKind]string{
	TakeoutPartFiles: "Your files, a folder for each storage folder you have. Each file is as it was when it was copied, with its own time.\r\n" +
		"Older versions aren't here.\r\n" +
		"A link is a small text file that names what it points to.\r\n",
	TakeoutPartRepositories: "Your git repositories, one .bundle file each, with every branch, tag and commit.\r\n" +
		"To open one: git clone NAME.bundle\r\n" +
		"Large files that git LFS keeps are in NAME.lfs: copy what is in it into the clone's .git/lfs folder, then run git lfs checkout there.\r\n",
	TakeoutPartMail: "Your mail, a folder for each address and in it one for each mail folder. Each message is an .eml file, attachments and all, " +
		"which every mail program opens or imports.\r\n" +
		"messages.csv has your labels, stars and what was read. addresses.csv has your addresses.\r\n",
	TakeoutPartLogins: "Your saved logins. PASSWORDS ARE PLAIN TEXT HERE: whoever has this file can sign in as you.\r\n" +
		"logins.csv can be imported by password managers. Delete it once you've moved them.\r\n",
	TakeoutPartSessions: "Your sessions, two files each: one to read (.md) and one for programs (.jsonl), with what you, the agents and their tools said and did.\r\n",
	TakeoutPartPrograms: "Your programs, one .agentx file each. It is a ZIP file: rename it to .zip to look inside, or import it into Sidecar again.\r\n",
	TakeoutPartSettings: "What your agents remember about you (notes.txt), the instructions you gave them (instructions.txt) and the settings you made (settings.json).\r\n",
}

// The first thing of a part's folder. Its key is before every other of the part.
func takeoutPartReadme(kind TakeoutPartKind) *takeoutItem {
	text := takeoutPartReadmes[kind]
	return &takeoutItem{
		key: takeoutKey(kind, ""), name: takeoutPartFolder(kind) + "/" + takeoutReadmeName, stamp: "1", byteCount: int64(len(text)), aside: true,
		write: func(ctx context.Context, out io.Writer) error {
			_, err := io.WriteString(out, text)
			return err
		},
	}
}

// The key of a thing of a part, in the parts' order.
func takeoutKey(kind TakeoutPartKind, key string) string {
	for index, part := range takeoutParts {
		if part.kind == kind {
			return strconv.Itoa(index) + "/" + key
		}
	}
	return "9/" + key
}

func takeoutUnfinishedText(copied *TakeoutCopy) string {
	return "This copy isn't finished. Go on with it in Sidecar, in Account, Storage, or run ur takeout again for the same folder.\r\n" +
		"This file goes once the copy is whole.\r\n\r\nCopy " + copied.CopyId.String() + "\r\n"
}

// What README.txt says of each kind of thing that isn't there. %d is how many.
var takeoutLeftTexts = []struct {
	kind TakeoutLeftKind
	text string
}{
	{TakeoutLeftOldVersions, "Older versions of files: about %d. The copy has each file as it is now."},
	{TakeoutLeftDrafts, "Branches that single devices keep to themselves: %d. Publish them there first if you need their work."},
	{TakeoutLeftElsewhere, "Folders that this device can't open: %d."},
	{TakeoutLeftMailElsewhere, "Your mail. Another device of yours keeps it: take it out there too."},
	{TakeoutLeftCalendars, "Your calendars. Sidecar only has links to them, so export them where you keep them."},
	{TakeoutLeftPasskeys, "Passkeys: %d. They can't be copied. Add another way to sign in at those sites before you delete anything."},
	{TakeoutLeftLogins, "Saved logins: %d. You didn't ask for them."},
	{TakeoutLeftLoginsHere, "Saved logins: %d. This device couldn't ask for your unlock."},
	{TakeoutLeftTeam, "Folders and repositories of your Team that you can open: %d. They go into the copy of its Owner."},
	{TakeoutLeftMembers, "Folders and repositories that other members keep to themselves: %d."},
}

// A size as a person reads it.
func takeoutSizeText(byteCount int64) string {
	units := []string{"KB", "MB", "GB", "TB"}
	if byteCount < 1000 {
		return fmt.Sprintf("%d bytes", byteCount)
	}
	size, unit := float64(byteCount)/1000, 0
	for 1000 <= size && unit < len(units)-1 {
		size, unit = size/1000, unit+1
	}
	return fmt.Sprintf("%.1f %s", size, units[unit])
}

// Writes the files beside the parts, takes the mark of an unfinished copy away, and has the copy be whole.
func (self *takeoutCopying) finish(ctx context.Context) error {
	takeout := self.takeout
	state, err := takeout.kept()
	if err != nil {
		return err
	}
	fileCount, byteCount, unreadCount := int64(0), int64(0), int64(0)
	parts := map[TakeoutPartKind]*TakeoutPart{}
	unreads := append([]*takeoutUnread{}, self.unreads...)
	// each thing of the journal, and the part it is in
	each := func(visit func(kind TakeoutPartKind, entry *takeoutEntry) error) error {
		held, err := self.journal.read(0)
		if err != nil {
			return takeoutStoreError(err)
		}
		for {
			entry, err := held.next()
			if err != nil {
				return takeoutStoreError(err)
			}
			if entry == nil {
				return nil
			}
			indexText, _, _ := strings.Cut(entry.Key, "/")
			index, err := strconv.Atoi(indexText)
			if err != nil || len(takeoutParts) <= index || !entry.Done {
				continue
			}
			if err := visit(takeoutParts[index].kind, entry); err != nil {
				return err
			}
		}
	}
	written, err := takeoutWriteFile(ctx, self.folder, takeoutIndexName, time.Time{}, nil, func(ctx context.Context, out io.Writer) error {
		fileCount, byteCount, unreadCount = 0, 0, 0
		clear(parts)
		unreads = append(unreads[:0], self.unreads...)
		table := newTakeoutTable(out, "part", "file", "name in Sidecar", "bytes", "time", "ZIP file", "why it isn't in the copy")
		if err := each(func(kind TakeoutPartKind, entry *takeoutEntry) error {
			if entry.Unread != "" {
				unreadCount += 1
				unreads = append(unreads, &takeoutUnread{kind: kind, name: cmp.Or(entry.Original, entry.Name), reason: entry.Unread})
				return table.write(string(kind), "", takeoutTableText(cmp.Or(entry.Original, entry.Name)), "", "", "", entry.Unread)
			}
			part := parts[kind]
			if part == nil {
				part = &TakeoutPart{Kind: kind}
				parts[kind] = part
			}
			part.Count, part.ByteCount = part.Count+1, part.ByteCount+entry.ByteCount
			fileCount, byteCount = fileCount+1, byteCount+entry.ByteCount
			modified, archive := "", ""
			if entry.TimeMillis != 0 {
				modified = time.UnixMilli(entry.TimeMillis).UTC().Format(time.RFC3339)
			}
			if 0 < entry.Archive {
				archive = takeoutArchiveName(state.Copy.FolderName, entry.Archive)
			}
			return table.write(string(kind), takeoutTableText(entry.Name), takeoutTableText(entry.Original), strconv.FormatInt(entry.ByteCount, 10), modified, archive, "")
		}); err != nil {
			return err
		}
		for _, named := range self.counted.names {
			if err := table.write(string(named.kind), "", takeoutTableText(named.name), "", "", "", "left out: "+string(named.left)); err != nil {
				return err
			}
		}
		for _, unread := range self.unreads {
			unreadCount += 1
			if err := table.write(string(unread.kind), "", takeoutTableText(unread.name), "", "", "", unread.reason); err != nil {
				return err
			}
		}
		return table.flush()
	})
	if err != nil {
		return err
	}
	byteCount += written
	text := self.readmeText(state, parts, unreads)
	if written, err = takeoutWriteFile(ctx, self.folder, takeoutReadmeName, time.Time{}, nil, func(ctx context.Context, out io.Writer) error {
		_, err := io.WriteString(out, text)
		return err
	}); err != nil {
		return err
	}
	byteCount += written
	if state.ArchiveByteCount == 0 && self.folder.removes() {
		if err := takeoutRemoveFile(self.folder, takeoutUnfinishedName); err != nil {
			return err
		}
	}
	finished := &TakeoutFinished{
		CopyId: state.Copy.CopyId, PlaceName: state.Copy.PlaceName, ByteCount: byteCount, FileCount: fileCount, UnreadCount: unreadCount,
		EndedMillis: takeout.sidecar.clock.Now().UnixMilli(),
	}
	if state.Path != "" {
		finished.Path = filepath.Join(state.Path, state.Copy.FolderName)
	}
	if err := takeout.change(func(state *takeoutState) { *state = takeoutState{Finished: finished, Noted: state.Noted} }); err != nil {
		return err
	}
	return takeoutStoreError(self.journal.remove(func(run int) bool { return true }))
}

// How many things of a list README.txt names. index.csv has them all.
const takeoutReadmeListCount = 50

// README.txt: see the file header.
func (self *takeoutCopying) readmeText(state *takeoutState, parts map[TakeoutPartKind]*TakeoutPart, unreads []*takeoutUnread) string {
	text := strings.Builder{}
	line := func(format string, args ...any) { fmt.Fprintf(&text, format+"\r\n", args...) }
	line("A copy of what you have in Sidecar")
	line("")
	if network := promptLine(self.takeout.networkName()); network != "" {
		line("Network: %s", network)
	}
	line("Made from %s to %s", time.UnixMilli(state.Copy.BegunMillis).Format("2006-01-02 15:04 MST"), self.takeout.sidecar.clock.Now().Format("2006-01-02 15:04 MST"))
	line("Copy: %s", state.Copy.CopyId)
	line("")
	line("Everything here opens with ordinary programs, and NOTHING OF IT IS ENCRYPTED: whoever has it can read all of it.")
	if 0 < state.ArchiveByteCount {
		line("Unpack all ZIP files into the same folder. Each also opens by itself.")
	}
	line("index.csv has a line for each file, with its name in Sidecar where that is another one.")
	line("")
	line("WHAT IS HERE")
	unreadCounts := map[TakeoutPartKind]int64{}
	for _, unread := range unreads {
		unreadCounts[unread.kind] += 1
	}
	for _, unread := range self.unreads {
		// these were never counted
		unreadCounts[unread.kind] -= 1
	}
	for _, known := range takeoutParts {
		if part, counted := parts[known.kind], self.counted.parts[known.kind]; part != nil && counted != nil {
			line("  %s: %d, %s", known.folder, max(0, counted.Count-unreadCounts[known.kind]), takeoutSizeText(part.ByteCount))
		}
	}
	line("")
	line("WHAT ISN'T HERE")
	said := false
	for _, left := range takeoutLeftTexts {
		if count := self.counted.left[left.kind]; 0 < count {
			said = true
			if strings.Contains(left.text, "%d") {
				line("  "+left.text, count)
			} else {
				line("  " + left.text)
			}
		}
	}
	if 0 < len(unreads) {
		said = true
		line("  What couldn't be read: %d.", len(unreads))
		for _, unread := range unreads[:min(len(unreads), takeoutReadmeListCount)] {
			line("    %s: %s", promptLine(unread.name), promptLine(unread.reason))
		}
		if takeoutReadmeListCount < len(unreads) {
			line("    And more: see index.csv.")
		}
	}
	if !said {
		line("  Nothing was left out.")
	}
	return text.String()
}

// A CSV file that spreadsheets and password managers read: a line of headers, CRLF, UTF-8.
type takeoutTable struct {
	out *csv.Writer
}

func newTakeoutTable(out io.Writer, headers ...string) *takeoutTable {
	table := &takeoutTable{out: csv.NewWriter(out)}
	table.out.UseCRLF = true
	table.out.Write(headers)
	return table
}

func (self *takeoutTable) write(fields ...string) error {
	return self.out.Write(fields)
}

func (self *takeoutTable) flush() error {
	self.out.Flush()
	return self.out.Error()
}

// A text for a table that a spreadsheet opens: one that begins as a formula does gets a ' before it, since a sender of mail
// or another member may have written it.
func takeoutTableText(text string) string {
	if text != "" && strings.ContainsRune("=+-@\t\r", rune(text[0])) {
		return "'" + text
	}
	return text
}
