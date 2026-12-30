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
		"messages.csv has your labels, stars and what was read. addresses.csv has your addresses.\r\n" +
		"Drafts are the ones on the device that made this copy.\r\n",
	TakeoutPartLogins: "Your saved logins. PASSWORDS ARE PLAIN TEXT HERE: whoever has this file can sign in as you.\r\n" +
		"logins.csv can be imported by password managers. Delete it once you've moved them.\r\n",
	TakeoutPartSessions: "Your sessions, two files each: one to read (.md) and one for programs (.jsonl), with what you, the agents and their tools said and did.\r\n",
	TakeoutPartPrograms: "Your programs, one .agentx file each. It is a ZIP file: rename it to .zip to look inside, or import it into Sidecar again.\r\n" +
		"Keys and passwords in them were taken out. index.csv says from which.\r\n",
	TakeoutPartSettings: "What your agents remember about you (notes.txt), the instructions you gave them (instructions.txt) and the settings you made (settings.json).\r\n",
}

// The first thing of a part's folder. Its key is before every other of the part.
func takeoutPartReadme(kind TakeoutPartKind) *takeoutItem {
	text := takeoutPartReadmes[kind]
	return &takeoutItem{
		key: takeoutKey(kind, ""), name: takeoutPartFolder(kind) + "/" + takeoutReadmeName, stamp: "1", byteCount: int64(len(text)), aside: true,
		// with the tables of a part that has nothing else
		table: kind == TakeoutPartLogins || kind == TakeoutPartSettings,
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

// The note left in a copy that isn't whole yet, saying how to go on.
func takeoutUnfinishedText(copied *TakeoutCopy) string {
	return "This copy isn't finished. Go on with it in Sidecar, in Account, Storage, or run ur takeout again for the same folder.\r\n" +
		"This file goes once the copy is whole.\r\n\r\nCopy " + copied.CopyId.String() + "\r\n"
}

// What README.txt says of each kind of thing that isn't there. %d is how many.
var takeoutLeftTexts = []struct {
	kind TakeoutLeftKind
	text string
}{
	{kind: TakeoutLeftOldVersions, text: "Older versions of files: about %d. The copy has each file as it is now."},
	{kind: TakeoutLeftDrafts, text: "Branches that single devices keep to themselves: %d. Publish them there first if you need their work."},
	{kind: TakeoutLeftElsewhere, text: "Folders that this device can't open: %d."},
	{kind: TakeoutLeftMailElsewhere, text: "Your mail and saved logins. Another device of yours keeps them: take them out there too."},
	{kind: TakeoutLeftCalendars, text: "Your calendars. Sidecar only has links to them, so export them where you keep them."},
	{kind: TakeoutLeftPasskeys, text: "Passkeys: %d. They can't be copied. Add another way to sign in at those sites before you delete anything."},
	{kind: TakeoutLeftLogins, text: "Saved logins: %d. You didn't ask for them."},
	{kind: TakeoutLeftLoginsHere, text: "Saved logins: %d. Take them out on a device that can ask for your unlock. A browser can't."},
	{kind: TakeoutLeftTeam, text: "Folders and repositories of your Team that you can open: %d. They go into the copy of its Owner."},
	{kind: TakeoutLeftTeamClosed, text: "Folders and repositories of your Team that its Owner can't open: %d. They are in the copy of whoever made them, " +
		"who can also let the Owner open them."},
	{kind: TakeoutLeftGroups, text: "Mail of groups in your Team that you aren't in: %d. It goes into the copies of those who are."},
	{kind: TakeoutLeftMembers, text: "Folders and repositories that other members keep to themselves: %d."},
}

// What no copy has, in README.txt after the rest.
var takeoutNeverTexts = []string{
	"Keys, sign-ins to other services, and what you allowed agents, devices and other people.",
	"What agents keep for themselves in their own storage. What you and they said is in Sessions.",
	"Drafts of mail on your other devices. Each device keeps its own.",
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
	parts, notedCounts := map[TakeoutPartKind]*TakeoutPart{}, map[TakeoutPartKind]int64{}
	unreads := []*takeoutUnread{}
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
		clear(notedCounts)
		unreads = unreads[:0]
		table := newTakeoutTable(out, "part", "file", "name in Sidecar", "bytes", "time", "ZIP file", "what isn't in the copy, and why")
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
			if !entry.Aside {
				part.Count += max(1, entry.Holds)
			}
			if entry.Note != "" {
				notedCounts[kind] += 1
			}
			part.ByteCount += entry.ByteCount
			fileCount, byteCount = fileCount+1, byteCount+entry.ByteCount
			modified, archive := "", ""
			if entry.TimeMillis != 0 {
				modified = time.UnixMilli(entry.TimeMillis).UTC().Format(time.RFC3339)
			}
			if 0 < entry.Archive {
				archive = takeoutArchiveName(state.Copy.FolderName, entry.Archive)
			}
			return table.write(string(kind), takeoutTableText(entry.Name), takeoutTableText(entry.Original), strconv.FormatInt(entry.ByteCount, 10), modified, archive, takeoutTableText(entry.Note))
		}); err != nil {
			return err
		}
		for _, named := range self.counted.names {
			if err := table.write(string(named.kind), "", takeoutTableText(named.name), "", "", "", "left out: "+string(named.left)); err != nil {
				return err
			}
		}
		for _, unread := range self.counted.unreads {
			reason := unread.reason
			if unread.many {
				reason = "not all of it is here: " + reason
			} else {
				unreadCount += 1
				unreads = append(unreads, unread)
			}
			if err := table.write(string(unread.kind), "", takeoutTableText(cmp.Or(unread.name, takeoutPartFolder(unread.kind))), "", "", "", takeoutTableText(reason)); err != nil {
				return err
			}
		}
		return table.flush()
	})
	if err != nil {
		return err
	}
	byteCount += written
	missing := takeoutMissing(self.counted.unreads, state.Known, parts)
	text := self.readmeText(state, parts, notedCounts, missing, unreads)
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
		EndedMillis: takeout.sidecar.clock.Now().UnixMilli(), Missing: missing[:min(len(missing), takeoutReadmeListCount)], MissingCount: int64(len(missing)),
	}
	if state.Path != "" {
		finished.Path = filepath.Join(state.Path, state.Copy.FolderName)
	}
	if err := takeout.change(func(state *takeoutState) { *state = takeoutState{Finished: finished, Noted: state.Noted} }); err != nil {
		return err
	}
	return takeoutStoreError(self.journal.remove(func(run int) bool { return true }))
}

// How many things of a list README.txt and TakeoutFinished name. index.csv has them all.
const takeoutReadmeListCount = 50

// README.txt: see the file header.
func (self *takeoutCopying) readmeText(state *takeoutState, parts map[TakeoutPartKind]*TakeoutPart, notedCounts map[TakeoutPartKind]int64, missing []*TakeoutMissing, unreads []*takeoutUnread) string {
	text := strings.Builder{}
	line := func(format string, args ...any) { fmt.Fprintf(&text, format+"\r\n", args...) }
	// the first of a list, each by name
	list := func(names []string) {
		for _, name := range names[:min(len(names), takeoutReadmeListCount)] {
			line("    %s", promptLine(name))
		}
		if takeoutReadmeListCount < len(names) {
			line("    And more: see index.csv.")
		}
	}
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
	if 0 < len(missing) {
		line("THIS COPY ISN'T COMPLETE. Try again later, or on another device of yours. It couldn't read all of:")
		names := []string{}
		for _, one := range missing {
			name := takeoutPartFolder(one.PartKind)
			if one.Name != "" {
				name += ": " + one.Name
			}
			if 0 < one.Count {
				name += fmt.Sprintf(" (about %d missing", one.Count)
				if 0 < one.ByteCount {
					name += ", " + takeoutSizeText(one.ByteCount)
				}
				name += ")"
			}
			names = append(names, name)
		}
		list(names)
		line("")
	}
	line("WHAT IS HERE")
	for _, known := range takeoutParts {
		if part := parts[known.kind]; part != nil {
			line("  %s: %d, %s", known.folder, part.Count, takeoutSizeText(part.ByteCount))
		}
	}
	line("")
	line("WHAT ISN'T HERE")
	for _, left := range takeoutLeftTexts {
		if count := self.counted.left[left.kind]; 0 < count {
			if strings.Contains(left.text, "%d") {
				line("  "+left.text, count)
			} else {
				line("  " + left.text)
			}
			names := []string{}
			for _, named := range self.counted.names {
				if named.left == left.kind {
					names = append(names, named.name)
				}
			}
			list(names)
		}
	}
	if count := notedCounts[TakeoutPartPrograms]; 0 < count {
		line("  Keys, passwords or the history of %d programs. index.csv says what of each.", count)
	}
	if count := notedCounts[TakeoutPartMail]; 0 < count {
		line("  Files of %d drafts of mail that aren't on this device. index.csv names them.", count)
	}
	if 0 < len(unreads) {
		line("  What couldn't be read: %d.", len(unreads))
		names := []string{}
		for _, unread := range unreads {
			names = append(names, promptLine(unread.name)+": "+promptLine(unread.reason))
		}
		list(names)
	}
	if 0 < self.counted.keptCount {
		line("  %d things were copied before that and couldn't be compared again, so what was removed since may still be there.", self.counted.keptCount)
	}
	if 0 < state.Handed {
		line("  %d things were removed or changed after their ZIP file was saved, which may still have them. index.csv lists what counts.", state.Handed)
	}
	line("")
	line("WHAT NO COPY HAS")
	for _, never := range takeoutNeverTexts {
		line("  " + never)
	}
	return text.String()
}

// A CSV file that spreadsheets and password managers read: a line of headers, CRLF, UTF-8.
type takeoutTable struct {
	out *csv.Writer
}

// A CSV table with Windows' line ends, its header already written.
func newTakeoutTable(out io.Writer, headers ...string) *takeoutTable {
	table := &takeoutTable{out: csv.NewWriter(out)}
	table.out.UseCRLF = true
	table.out.Write(headers)
	return table
}

// Adds one line.
func (self *takeoutTable) write(fields ...string) error {
	return self.out.Write(fields)
}

// Writes out what is buffered and returns any error of the writing.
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
