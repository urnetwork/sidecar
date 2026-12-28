//go:build !ios_extension && !sidecar_http

// An editor displays unicode text with one newline form. The original
// bytes, including each individual line separator, stay with the session.
package sidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Why a file can only be read. The apps show these words as they are.
const (
	fileTooLargeReason    = "Too large to edit here"
	fileNotEditableReason = "Can't be edited here"
	fileNotUtf8Reason     = "Not UTF-8: can't be edited here"
)

// One policy for cards, edits, saves and draft recovery.
type FileEditorSettings struct {
	// What is known of files that aren't text, nil for nothing: every file is text then.
	Documents FileDocuments
	// Largest editable utf-8 file, including its byte order mark. Default 4 MiB.
	EditByteCount int
	// Maximum serialized draft, including two base64 versions and metadata. Default 48 MiB.
	DraftByteCount int
	// Largest file shown read-only. Default 16 MiB.
	ReadByteCount int
	// Encoded RPC line size shared with the session transport.
	SessionLineByteCount int
	// Raw bytes per part of an otherwise oversized read. Default 4 MiB.
	SessionChunkByteCount int
	// Maximum lines shown on one card. Default 5.
	PreviewLineCount int
	// Maximum unicode code points shown on one card. Default 400.
	PreviewCharCount int
	// Maximum suggested alternatives for an ambiguous request. Default 5.
	CardCount int
	// How many tiers of §39.7 the best match of a session's words leads the next by to show its card alone. Default 2.
	CardLeadTierCount int
	// Maximum interval between sealed draft checkpoints. Default 3 seconds.
	DraftInterval time.Duration
	// Interval between retries while a file store is unavailable. Default 1 minute.
	RetryInterval time.Duration
	// Longest wait for the person's edit to finish. Default 15 minutes.
	ParkTimeout time.Duration
	// Time to keep a dropped draft restorable. Default 30 days.
	RestoreDuration time.Duration
	// Largest diff to present at the next turn. Default 2 KiB.
	NoticeByteCount int
	// Most recent mounted file saves retained for prompt hooks. Default 4,096.
	NoticeFileCount int
	// Longest look into the person's vault for saves on their other devices, before a request of an agent that has read
	// a repo's file. Default 2 seconds.
	NoticeSyncTimeout time.Duration
	// Versions of a file looked through for such a save. Default 16.
	NoticeVersionCount int
	// Such saves an agent keeps while their file's store is away, past which only the newest of each file and device
	// stay. Default 256.
	NoticeWaitingSaveCount int
	// How long a name of the person's own editor a card shows.
	OpenInByteCount int
}

// The limits set by §39.14 to §39.17.
func DefaultFileEditorSettings() *FileEditorSettings {
	return &FileEditorSettings{EditByteCount: 4 * 1024 * 1024, DraftByteCount: 48 * 1024 * 1024, ReadByteCount: 16 * 1024 * 1024, SessionLineByteCount: DefaultHarnessSettings().RpcLineByteCount, SessionChunkByteCount: 4 * 1024 * 1024, PreviewLineCount: 5, PreviewCharCount: 400, CardCount: 5, CardLeadTierCount: 2, DraftInterval: 3 * time.Second, RetryInterval: time.Minute, ParkTimeout: 15 * time.Minute, RestoreDuration: 30 * 24 * time.Hour, NoticeByteCount: 2 * 1024, NoticeFileCount: 4096, NoticeSyncTimeout: 2 * time.Second, NoticeVersionCount: 16, NoticeWaitingSaveCount: 256, OpenInByteCount: 64}
}

// Only editable, valid utf-8 can be written back.
var ErrFileEditorReadOnly = errors.New("this file cannot be edited here")

// A byte-preserving projection of the version the editor opened.
type fileEditorText struct {
	text   string
	reason string
	// The media type of a file that is no text at all, such as an image, which only its card shows.
	kind string
	// Whether the editor can't take the bytes at all: no text, or text in another encoding.
	foreign bool
	mark    string
	endings []string
	newline string
	limit   int
}

// Decode a text version once. Never present raw binary in a card.
func fileEditorDecode(content []byte, settings *FileEditorSettings) *fileEditorText {
	out := &fileEditorText{limit: settings.EditByteCount, newline: "\n"}
	if len(content) > settings.ReadByteCount {
		out.reason = fileTooLargeReason
		return out
	}
	if len(content) > settings.EditByteCount {
		out.reason = fmt.Sprintf("Read only: past %d MiB", settings.EditByteCount/(1024*1024))
	}
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(content, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	case bytes.HasPrefix(content, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(content, []byte{0xef, 0xbb, 0xbf}):
		out.mark = string(content[:3])
		content = content[3:]
	}
	if order != nil {
		out.reason, out.foreign = fileNotUtf8Reason, true
		content = content[2:]
		if len(content)%2 != 0 {
			return out
		}
		units := make([]uint16, len(content)/2)
		for i := range units {
			units[i] = order.Uint16(content[2*i:])
		}
		content = []byte(string(utf16.Decode(units)))
	}
	if bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content) {
		out.reason, out.foreign = fileNotUtf8Reason, true
		// a kind known by its signature is no text in some other encoding
		if kind, _, _ := strings.Cut(http.DetectContentType(content), ";"); !strings.HasPrefix(kind, "text/") && kind != "application/octet-stream" {
			out.kind, out.reason = kind, fileNotEditableReason
		}
		return out
	}
	out.text, out.endings = fileEditorLines(string(content))
	if len(out.endings) > 0 {
		out.newline = out.endings[0]
	}
	return out
}

// Map each display newline to the exact bytes it replaced. Bare carriage
// returns are their own line endings too. A text whose every line ends in
// \n is its own display, with no endings to keep.
func fileEditorLines(text string) (string, []string) {
	returns := strings.Count(text, "\r")
	if returns == 0 {
		return text, nil
	}
	var normalized strings.Builder
	normalized.Grow(len(text))
	endings := make([]string, 0, returns+strings.Count(text, "\n")-strings.Count(text, "\r\n"))
	for {
		at := strings.IndexAny(text, "\r\n")
		if at < 0 {
			normalized.WriteString(text)
			return normalized.String(), endings
		}
		normalized.WriteString(text[:at])
		normalized.WriteByte('\n')
		size := 1
		if strings.HasPrefix(text[at:], "\r\n") {
			size = 2
		}
		endings = append(endings, text[at:at+size])
		text = text[at+size:]
	}
}

// Never split a utf-8 sequence or exceed the line limit.
func (self *fileEditorText) preview(settings *FileEditorSettings) string {
	lines, chars := 0, 0
	for at, r := range self.text {
		if chars >= settings.PreviewCharCount || lines >= settings.PreviewLineCount {
			return strings.TrimSuffix(self.text[:at], "\n")
		}
		if r == '\n' {
			lines++
		}
		chars++
	}
	return strings.TrimSuffix(self.text, "\n")
}

// An unchanged line follows its own separator across insertions and
// removals. Replacement lines inherit the separators of the changed range.
// Newly inserted lines use the first separator of the opened version.
func (self *fileEditorText) encode(text string) ([]byte, error) {
	if self.reason != "" || !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 || len(text) > self.limit {
		return nil, ErrFileEditorReadOnly
	}
	text, _ = fileEditorLines(text)
	result := make([]byte, 0, len(self.mark)+len(text)+len(self.endings))
	result = append(result, self.mark...)
	if len(self.endings) == 0 {
		// Every line of the opened version ends in \n, so there is no
		// separator to give back and no line to match.
		result = append(result, text...)
		if len(result) > self.limit {
			return nil, ErrFileEditorReadOnly
		}
		return result, nil
	}
	changes, _, lines := gitMyers([]byte(self.text), []byte(text), DefaultGitDiffSettings())
	next, old := 0, 0
	emit := func(until, matched int) {
		for next < until {
			raw, ended := bytes.CutSuffix(lines[next], []byte("\n"))
			result = append(result, raw...)
			inherited := next < matched
			if ended {
				ending := self.newline
				if inherited && old < len(self.endings) {
					ending = self.endings[old]
				}
				result = append(result, ending...)
			}
			next++
			if inherited {
				old++
			}
		}
	}
	for _, change := range changes {
		emit(change.Start2, change.Start2)
		old = change.Start1
		emit(change.Start2+change.Count2, change.Start2+min(change.Count1, change.Count2))
		old = change.Start1 + change.Count1
	}
	emit(len(lines), len(lines))
	if len(result) > self.limit {
		return nil, ErrFileEditorReadOnly
	}
	return result, nil
}

// A clean result needs an unchanged, unique line in each gap. Repeats
// can allow multiple plausible alignments even where git finds no conflict.
func fileEditorSeparated(regions []*gitMergeRegion, base, mine, theirs [][]byte) bool {
	if len(regions) < 2 {
		return true
	}
	counts := map[string][3]int{}
	for source, lines := range [][][]byte{base, mine, theirs} {
		for _, line := range lines {
			seen := counts[string(line)]
			seen[source]++
			counts[string(line)] = seen
		}
	}
	for index, region := range regions[1:] {
		prior := regions[index]
		found := false
		for _, line := range base[prior.base+prior.baseCount : region.base] {
			if counts[string(line)] == [3]int{1, 1, 1} {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Merge once against the original base. A gap without a reliable anchor
// becomes one explicit three-way choice covering the whole file.
func fileEditorMerge(base, mine, theirs []byte) *gitMergeTextResult {
	switch {
	case bytes.Equal(mine, theirs), bytes.Equal(theirs, base):
		return &gitMergeTextResult{Content: bytes.Clone(mine)}
	case bytes.Equal(mine, base):
		return &gitMergeTextResult{Content: bytes.Clone(theirs)}
	}
	settings := DefaultGitSettings()
	args := &gitMergeTextArgs{Base: base, Ours: mine, Theirs: theirs, BaseLabel: "Opened", OursLabel: "Mine", TheirsLabel: "Theirs", MarkerLength: settings.MergeMarkerLength, Settings: settings}
	original, ours, current := gitDiffRecords(base), gitDiffRecords(mine), gitDiffRecords(theirs)
	regions := gitMergeRegions(gitMergeLineChanges(original, ours, settings), gitMergeLineChanges(original, current, settings), ours, current)
	if !fileEditorSeparated(regions, original, ours, current) {
		regions = []*gitMergeRegion{{kind: gitMergeRegionConflict, baseCount: len(original), oursCount: len(ours), theirsCount: len(current)}}
	}
	return gitMergeAssemble(regions, original, ours, current, args)
}

// A manually resolved conflict cannot be saved with any marker left.
func fileEditorUnresolved(text string) bool {
	n := DefaultGitSettings().MergeMarkerLength
	for line := range strings.SplitSeq(text, "\n") {
		if line != "" && strings.ContainsRune("<|=>", rune(line[0])) && strings.HasPrefix(line, strings.Repeat(line[:1], n)) {
			return true
		}
	}
	return false
}
