//go:build !ios_extension && !sidecar_http

// The diff's text (DESIGN-COMPUTE §13.5's diff row; GIT-M13-04), each form as stock git prints it with no color, no
// pager and no terminal. Git's output formats, written here in this package's own terms:
//
//	hunks       the changes gathered into hunks, a change joining the hunk before it where at most twice the context
//	            lies between them; each hunk with up to its context on both sides and a header `@@ -a,b +c,d @@`
//	            whose count is left out where it is 1 and whose start is the line before where the count is 0, then
//	            the nearest line above the hunk in the old text, back to the last hunk's start, that opens with a
//	            letter, `_` or `$`, cut at FunctionByteCount with its trailing whitespace dropped, the last hunk's
//	            kept where none lies between them; a line with no LF is followed by `\ No newline at end of file`.
//	            With no context, the texts' common tail goes first in whole blocks, given back to the first LF in it,
//	            as git does
//	patch       `diff --git a/x b/y`, then a rename's similarity and names, the old and new modes, a new or deleted
//	            file's mode, and `index <old>..<new>` with the mode where both sides share it, then `--- a/x` and
//	            `+++ b/y` (or /dev/null) before the first hunk; a binary pair is `Binary files ... differ`; a file
//	            turned into a link, or a link into a file, is a deletion and a creation; a gitlink's side is its
//	            `Subproject commit <oid>` line
//	stat        ` name | count +++--`, names and graph fit to StatWidth columns (80, git's with no terminal), a
//	            rename `a => b` with the directories both names share outside braces, a binary file
//	            `Bin <old> -> <new> bytes`, then ` N files changed, N insertions(+), N deletions(-)`
//	names       --name-only the new path of each, --name-status its status letter (a rename's with its percent) and
//	            paths, tab separated
//
// Paths are quoted as git's core.quotePath does: a control byte, `"`, `\` or a byte past 0x7f in C style. Package
// functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// One line of a hunk, for the UI: its kind (" " context, "-" removed, "+" added), its text without its LF, and whether
// it had none.
type GitDiffLine struct {
	Kind      string `json:"kind"`
	Text      string `json:"text"`
	NoNewline bool   `json:"no_newline,omitempty"`
}

// One hunk: its ranges as its header prints them, the old text's function line above it, and its lines.
type GitDiffHunk struct {
	OldStart int           `json:"old_start"`
	OldCount int           `json:"old_count"`
	NewStart int           `json:"new_start"`
	NewCount int           `json:"new_count"`
	Function string        `json:"function,omitempty"`
	Lines    []GitDiffLine `json:"lines"`
}

// The hunks that turn one into two with context lines of context: see the file header's hunks row.
func gitDiffHunks(one []byte, two []byte, context int, settings *GitSettings) []*GitDiffHunk {
	if context <= 0 {
		context = 0
		one, two = gitDiffTrimCommonTail(one, two, settings.Diff.TrimBlockByteCount)
	}
	changes, oldLines, newLines := gitMyers(one, two, settings.Diff)
	asLine := func(kind string, raw []byte) GitDiffLine {
		text, ended := bytes.CutSuffix(raw, []byte("\n"))
		return GitDiffLine{Kind: kind, Text: string(text), NoNewline: !ended}
	}
	hunks := []*GitDiffHunk{}
	function := ""
	// where the last hunk's function search began, which the next search stops at
	searchedTo := -1
	for len(changes) != 0 {
		// this hunk's changes: each one at most twice the context past the one before it
		count := 1
		for count < len(changes) && changes[count].Start1-(changes[count-1].Start1+changes[count-1].Count1) <= 2*context {
			count += 1
		}
		group := changes[:count]
		changes = changes[count:]
		first, last := group[0], group[len(group)-1]
		oldFrom, newFrom := max(first.Start1-context, 0), max(first.Start2-context, 0)
		after := min(context, len(oldLines)-(last.Start1+last.Count1), len(newLines)-(last.Start2+last.Count2))
		oldTo, newTo := last.Start1+last.Count1+after, last.Start2+last.Count2+after
		for at := oldFrom - 1; at != searchedTo && 0 <= at; at -= 1 {
			if found, ok := gitDiffFunctionLine(oldLines[at], settings.Diff.FunctionByteCount); ok {
				function = found
				break
			}
		}
		searchedTo = oldFrom - 1
		hunk := &GitDiffHunk{OldStart: oldFrom + 1, OldCount: oldTo - oldFrom, NewStart: newFrom + 1, NewCount: newTo - newFrom, Function: function}
		// walk both texts together: context where neither changed, then each change's removals and additions
		oldAt, newAt := oldFrom, newFrom
		for _, change := range group {
			for ; newAt < change.Start2; oldAt, newAt = oldAt+1, newAt+1 {
				hunk.Lines = append(hunk.Lines, asLine(" ", newLines[newAt]))
			}
			for ; oldAt < change.Start1+change.Count1; oldAt += 1 {
				hunk.Lines = append(hunk.Lines, asLine("-", oldLines[oldAt]))
			}
			for ; newAt < change.Start2+change.Count2; newAt += 1 {
				hunk.Lines = append(hunk.Lines, asLine("+", newLines[newAt]))
			}
		}
		for ; newAt < newTo; newAt += 1 {
			hunk.Lines = append(hunk.Lines, asLine(" ", newLines[newAt]))
		}
		hunks = append(hunks, hunk)
	}
	return hunks
}

// The common tail of one and two, dropped in whole blocks of blockSize and given back up to and through the first LF
// in it, so the texts still end on whole lines; blockSize of 0 or less drops nothing.
func gitDiffTrimCommonTail(one []byte, two []byte, blockSize int) ([]byte, []byte) {
	if blockSize <= 0 {
		return one, two
	}
	dropped := 0
	for dropped+blockSize <= min(len(one), len(two)) {
		oneBlock := one[len(one)-dropped-blockSize : len(one)-dropped]
		twoBlock := two[len(two)-dropped-blockSize : len(two)-dropped]
		if !bytes.Equal(oneBlock, twoBlock) {
			break
		}
		dropped += blockSize
	}
	if dropped == 0 {
		return one, two
	}
	// give back the dropped tail's part up to and through its first LF
	tail := one[len(one)-dropped:]
	kept := len(tail)
	if at := bytes.IndexByte(tail, '\n'); 0 <= at {
		kept = at + 1
	}
	cut := dropped - kept
	return one[:len(one)-cut], two[:len(two)-cut]
}

// A function line, where line is one: it opens with a letter, `_` or `$`, and is cut at byteCount and its trailing
// whitespace dropped.
func gitDiffFunctionLine(line []byte, byteCount int) (string, bool) {
	if len(line) == 0 {
		return "", false
	}
	switch c := line[0]; {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', c == '_', c == '$':
	default:
		return "", false
	}
	if byteCount < len(line) {
		line = line[:byteCount]
	}
	return string(bytes.TrimRightFunc(line, func(r rune) bool { return r < utf8.RuneSelf && gitIsSpace(byte(r)) })), true
}

// Whether c is whitespace as git's own character classes read it: space, tab, LF and CR alone.
func gitIsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// A hunk's header line, cut to HunkHeaderByteCount with its LF.
func gitDiffHunkHeader(hunk *GitDiffHunk, settings *GitDiffSettings) string {
	side := func(start int, count int) string {
		switch count {
		case 0:
			return strconv.Itoa(start-1) + ",0"
		case 1:
			return strconv.Itoa(start)
		}
		return strconv.Itoa(start) + "," + strconv.Itoa(count)
	}
	header := "@@ -" + side(hunk.OldStart, hunk.OldCount) + " +" + side(hunk.NewStart, hunk.NewCount) + " @@"
	if hunk.Function == "" {
		return header
	}
	// the header's room: its bytes with the space before the function and the LF after it
	room := max(settings.HunkHeaderByteCount-len(header)-2, 0)
	function := hunk.Function
	if room < len(function) {
		function = function[:room]
	}
	return header + " " + function
}

// The hunk's lines as a patch prints them, `\ No newline at end of file` after one with no LF.
func gitDiffHunkLines(hunk *GitDiffHunk, settings *GitDiffSettings) []string {
	lines := []string{gitDiffHunkHeader(hunk, settings)}
	for _, line := range hunk.Lines {
		lines = append(lines, line.Kind+line.Text)
		if line.NoNewline {
			lines = append(lines, `\ No newline at end of file`)
		}
	}
	return lines
}

// A path as core.quotePath quotes it, in double quotes where it needs any: see the file header.
func gitQuotePath(path string) string {
	quoted, needed := gitQuoteBody(path)
	if !needed {
		return path
	}
	return `"` + quoted + `"`
}

// The body of a C-style quote, and whether any byte needed it.
func gitQuoteBody(path string) (string, bool) {
	escapes := map[byte]string{'\a': `\a`, '\b': `\b`, '\t': `\t`, '\n': `\n`, '\v': `\v`, '\f': `\f`, '\r': `\r`, '"': `\"`, '\\': `\\`}
	needed := false
	out := strings.Builder{}
	for i := 0; i < len(path); i += 1 {
		c := path[i]
		if escape, ok := escapes[c]; ok {
			out.WriteString(escape)
			needed = true
			continue
		}
		if c < 0x20 || c == 0x7f || 0x80 <= c {
			fmt.Fprintf(&out, `\%03o`, c)
			needed = true
			continue
		}
		out.WriteByte(c)
	}
	return out.String(), needed
}

// A prefix and a path quoted as one, where either needs quoting.
func gitQuoteTwo(prefix string, path string) string {
	prefixBody, prefixNeeded := gitQuoteBody(prefix)
	pathBody, pathNeeded := gitQuoteBody(path)
	if prefixNeeded || pathNeeded {
		return `"` + prefixBody + pathBody + `"`
	}
	return prefix + path
}

// An oid as an index line abbreviates it: at least AbbrevLength hex digits, more while another object the store holds
// shares them, so it stays unique; the zero oid at the least.
func gitDiffAbbrev(store *GitObjectStore, oid *EvsGitOid, settings *GitSettings) string {
	if oid == nil {
		return strings.Repeat("0", settings.Diff.AbbrevLength)
	}
	full := oid.String()
	length := settings.Diff.AbbrevLength
	if store == nil {
		return full[:length]
	}
	entries, err := store.fileSystem.ReadDir(gitObjectsDirectory + "/" + full[:2])
	if err != nil {
		return full[:length]
	}
	shares := func(length int) bool {
		for _, entry := range entries {
			other := full[:2] + entry.Name()
			if other != full && len(other) == len(full) && other[:length] == full[:length] {
				return true
			}
		}
		return false
	}
	for length < len(full) && shares(length) {
		length += 1
	}
	return full[:length]
}

// A file pair's patch: see the file header's patch row.
func gitDiffPatchLines(store *GitObjectStore, file *GitDiffFile, settings *GitSettings) []string {
	if file.Status == GitDiffTypeChanged {
		// a file turned into a link, or a link into a file: a deletion, then a creation, each of its own
		deleted, created := *file, *file
		deleted.Status, deleted.NewMode, deleted.NewOid, deleted.newContent = GitDiffDeleted, 0, nil, nil
		created.Status, created.OldMode, created.OldOid, created.oldContent = GitDiffAdded, 0, nil, nil
		deleted.Hunks, deleted.Binary = gitDiffFileHunks(&deleted, settings)
		created.Hunks, created.Binary = gitDiffFileHunks(&created, settings)
		return append(gitDiffPatchLines(store, &deleted, settings), gitDiffPatchLines(store, &created, settings)...)
	}
	oldName, newName := file.OldPath, file.NewPath
	if oldName == "" {
		oldName = newName
	}
	if newName == "" {
		newName = oldName
	}
	labelOld, labelNew := gitQuoteTwo("a/", oldName), gitQuoteTwo("b/", newName)
	lines := []string{"diff --git " + labelOld + " " + labelNew}
	meta := []string{}
	switch file.Status {
	case GitDiffRenamed:
		meta = append(meta, fmt.Sprintf("similarity index %d%%", file.Score*100/gitRenameMaxScore),
			"rename from "+gitQuotePath(file.OldPath), "rename to "+gitQuotePath(file.NewPath))
	case GitDiffCopied:
		meta = append(meta, fmt.Sprintf("similarity index %d%%", file.Score*100/gitRenameMaxScore),
			"copy from "+gitQuotePath(file.OldPath), "copy to "+gitQuotePath(file.NewPath))
	}
	if !gitOidEqual(file.OldOid, file.NewOid) {
		index := "index " + gitDiffAbbrev(store, file.OldOid, settings) + ".." + gitDiffAbbrev(store, file.NewOid, settings)
		if file.OldMode == file.NewMode {
			index += fmt.Sprintf(" %06o", file.OldMode)
		}
		meta = append(meta, index)
	}
	switch file.Status {
	case GitDiffAdded:
		lines = append(lines, fmt.Sprintf("new file mode %06o", file.NewMode))
		lines = append(lines, meta...)
		labelOld = "/dev/null"
	case GitDiffDeleted:
		lines = append(lines, fmt.Sprintf("deleted file mode %06o", file.OldMode))
		lines = append(lines, meta...)
		labelNew = "/dev/null"
	default:
		if file.OldMode != file.NewMode {
			lines = append(lines, fmt.Sprintf("old mode %06o", file.OldMode), fmt.Sprintf("new mode %06o", file.NewMode))
		}
		lines = append(lines, meta...)
	}
	switch {
	case file.Binary:
		if !gitOidEqual(file.OldOid, file.NewOid) {
			lines = append(lines, "Binary files "+labelOld+" and "+labelNew+" differ")
		}
	case 0 < len(file.Hunks):
		// a label holding a space ends with a tab, as git writes it for patch
		tab := func(label string) string {
			if strings.Contains(label, " ") {
				return label + "\t"
			}
			return label
		}
		lines = append(lines, "--- "+tab(labelOld), "+++ "+tab(labelNew))
		for _, hunk := range file.Hunks {
			lines = append(lines, gitDiffHunkLines(hunk, settings.Diff)...)
		}
	}
	return lines
}

// The patch of every pair.
func GitDiffPatch(store *GitObjectStore, files []*GitDiffFile, settings *GitSettings) []string {
	lines := []string{}
	for _, file := range files {
		lines = append(lines, gitDiffPatchLines(store, file, settings)...)
	}
	return lines
}

// --name-only: each pair's new path, a deletion's old.
func GitDiffNameOnly(files []*GitDiffFile) []string {
	lines := []string{}
	for _, file := range files {
		lines = append(lines, gitQuotePath(file.sortPath()))
	}
	return lines
}

// --name-status: each pair's status letter, a rename's with its score in percent, and its paths, tab separated.
func GitDiffNameStatus(files []*GitDiffFile) []string {
	lines := []string{}
	for _, file := range files {
		switch file.Status {
		case GitDiffRenamed, GitDiffCopied:
			lines = append(lines, fmt.Sprintf("%s%03d\t%s\t%s", file.Status, file.Score*100/gitRenameMaxScore, gitQuotePath(file.OldPath), gitQuotePath(file.NewPath)))
		default:
			lines = append(lines, string(file.Status)+"\t"+gitQuotePath(file.sortPath()))
		}
	}
	return lines
}

// A rename's name as --stat and commit's summary print it: `a => b`, with the leading directories both names share
// and the trailing part from a slash on that both share kept outside braces, `{a => b}`; quoted names side by side.
func gitDiffRenameName(a string, b string) string {
	_, aQuoted := gitQuoteBody(a)
	_, bQuoted := gitQuoteBody(b)
	if aQuoted || bQuoted {
		return gitQuotePath(a) + " => " + gitQuotePath(b)
	}
	// the shared leading directories: up to and through the last slash before the names first differ
	prefix := 0
	for i := 0; i < min(len(a), len(b)) && a[i] == b[i]; i += 1 {
		if a[i] == '/' {
			prefix = i + 1
		}
	}
	// the shared trailing part from a slash on, compared backward from each name's end (its end counting as equal),
	// reaching at most into the prefix's own slash
	suffix := 0
	floor := prefix
	if 0 < prefix {
		floor = prefix - 1
	}
	byteAt := func(name string, at int) int {
		if at == len(name) {
			return -1
		}
		return int(name[at])
	}
	for back := 0; floor <= len(a)-back && floor <= len(b)-back; back += 1 {
		c := byteAt(a, len(a)-back)
		if c != byteAt(b, len(b)-back) {
			break
		}
		if c == '/' {
			suffix = back
		}
	}
	middleA, middleB := max(len(a)-prefix-suffix, 0), max(len(b)-prefix-suffix, 0)
	if prefix+suffix == 0 {
		return a + " => " + b
	}
	return a[:prefix] + "{" + a[prefix:prefix+middleA] + " => " + b[prefix:prefix+middleB] + "}" + a[len(a)-suffix:]
}

// The --stat lines of files: see the file header's stat row.
func GitDiffStat(files []*GitDiffFile, settings *GitSettings) []string {
	type statRow struct {
		name    string
		added   int
		deleted int
		binary  bool
	}
	rows := []statRow{}
	nameWidth, changeMost, binaryWidth := 0, 0, 0
	for _, file := range files {
		name := gitQuotePath(file.sortPath())
		if file.Status == GitDiffRenamed || file.Status == GitDiffCopied {
			name = gitDiffRenameName(file.OldPath, file.NewPath)
		}
		row := statRow{name: name, added: file.Added, deleted: file.Deleted, binary: file.Binary}
		rows = append(rows, row)
		nameWidth = max(nameWidth, gitDisplayWidth(name))
		if row.binary {
			// "Bin X -> Y bytes" past the count column
			binaryWidth = max(binaryWidth, len("Bin  ->  bytes")+len(strconv.Itoa(row.added))+len(strconv.Itoa(row.deleted)))
			continue
		}
		changeMost = max(changeMost, row.added+row.deleted)
	}
	if len(rows) == 0 {
		return []string{}
	}
	// the count column holds the largest count, and "Bin" where any file is binary
	countWidth := len(strconv.Itoa(changeMost))
	if 0 < binaryWidth {
		countWidth = max(countWidth, len("Bin"))
	}
	// each line: " ", the name, " | ", the count, " ", the graph and one empty column; at least room for the name and
	// the graph's least columns together
	framing := len(" ") + len(" | ") + len(" ") + 1
	width := max(settings.Diff.StatWidth, settings.Diff.StatFitMinWidth+framing+countWidth)
	graphWidth := changeMost
	if changeMost+len(" ")+len("Bin") < binaryWidth {
		graphWidth = binaryWidth - len(" ") - len("Bin")
	}
	if width < nameWidth+framing+countWidth+graphWidth {
		// over the width: the graph gets at most three eighths of it, the name the rest, and a short name gives the
		// graph back what it leaves
		if graphMost := width*settings.Diff.StatGraphEighths/8 - countWidth - framing; graphMost < graphWidth {
			graphWidth = max(graphMost, settings.Diff.StatGraphMinWidth)
		}
		if width-countWidth-framing-graphWidth < nameWidth {
			nameWidth = width - countWidth - framing - graphWidth
		} else {
			graphWidth = width - countWidth - framing - nameWidth
		}
	}
	scaled := func(count int) int {
		if count == 0 || changeMost == 0 {
			return 0
		}
		return 1 + count*(graphWidth-1)/changeMost
	}
	lines := []string{}
	insertions, deletions := 0, 0
	for _, row := range rows {
		name, lead := row.name, ""
		room := nameWidth
		if room < gitDisplayWidth(name) {
			// too long: "..." and the name's end, from a slash where one remains
			lead = "..."
			room = max(room-len(lead), 0)
			for room < gitDisplayWidth(name) {
				_, size := utf8.DecodeRuneInString(name)
				name = name[size:]
			}
			if slash := strings.IndexByte(name, '/'); 0 <= slash {
				name = name[slash:]
			}
		}
		padded := lead + name + strings.Repeat(" ", max(room-gitDisplayWidth(name), 0))
		if row.binary {
			line := fmt.Sprintf(" %s | %*s", padded, countWidth, "Bin")
			if row.added != 0 || row.deleted != 0 {
				line += fmt.Sprintf(" %d -> %d bytes", row.deleted, row.added)
			}
			lines = append(lines, line)
			continue
		}
		plus, minus := row.added, row.deleted
		if graphWidth <= changeMost {
			// scaled together, so the bar keeps its length, a change of both kinds at least one of each
			total := scaled(plus + minus)
			if total < 2 && plus != 0 && minus != 0 {
				total = 2
			}
			if plus < minus {
				plus = scaled(plus)
				minus = total - plus
			} else {
				minus = scaled(minus)
				plus = total - minus
			}
		}
		graph := strings.Repeat("+", plus) + strings.Repeat("-", minus)
		if row.added+row.deleted != 0 {
			graph = " " + graph
		}
		lines = append(lines, fmt.Sprintf(" %s | %*d%s", padded, countWidth, row.added+row.deleted, graph))
		insertions += row.added
		deletions += row.deleted
	}
	return append(lines, gitDiffStatSummary(len(rows), insertions, deletions))
}

// The --stat summary line: the files, then the insertions where there are any or no deletions, then the deletions
// where there are any or no insertions.
func gitDiffStatSummary(files int, insertions int, deletions int) string {
	counted := func(count int, one string, many string) string {
		if count == 1 {
			return fmt.Sprintf(one, count)
		}
		return fmt.Sprintf(many, count)
	}
	if files == 0 {
		return " 0 files changed"
	}
	summary := counted(files, " %d file changed", " %d files changed")
	if insertions != 0 || deletions == 0 {
		summary += counted(insertions, ", %d insertion(+)", ", %d insertions(+)")
	}
	if deletions != 0 || insertions == 0 {
		summary += counted(deletions, ", %d deletion(-)", ", %d deletions(-)")
	}
	return summary
}

// The columns a name takes for the UTF-8 it holds: one a rune, a byte that is no rune's one too. A wide rune, which
// git counts as two, counts one here (incomplete).
func gitDisplayWidth(name string) int {
	return utf8.RuneCountInString(name)
}
