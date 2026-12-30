package urbash

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/bash"
)

// ur evs undo <path> --version n [--line k]: undoes what one version of a file did, or what it did at those lines, and keeps
// all that came since (DESIGN-COMPUTE §61.4).
//
//	lines that it took out     go back after the line that stood before them, or what became of that line, else before the
//	                           one that stood after them, and at the end if they stood there
//	lines that it changed      are what they were, if they are as it left them
//	lines that it added        go, if they are as it left them
//	anything else              nothing is done, and it shows the lines
//	--line                     a line by its number as that version left it, as an answer on a change shows it: 2, 2,5 or 2-5.
//	                           Of lines that became as many others, that one alone
//
// The change is the script's own, like that of any command: the file's newest version is written over, by the rules of
// whatever writes there.
func undoCommand(files *EvsFiles) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		undo, err := readUndo(call.Args)
		if err != nil {
			fmt.Fprintf(call.Stderr, "ur evs undo: %s\n", err)
			return bash.StatusUsage
		}
		if err := undo.run(ctx, call, files); err != nil {
			if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
				err = inner.Err
			}
			fmt.Fprintf(call.Stderr, "ur evs undo: %s: nothing was changed: %s\n", undo.name, err)
			return 1
		}
		return 0
	}
}

// ur and evs, whose undo is the one here. revert and restore mean one thing to one person and another to the next, so they
// change nothing and answer with both calls.
func withUndo(name string, inner bash.Command, undo bash.Command) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		words := call.Args
		if name == "ur" && 0 < len(words) && words[0] == "evs" {
			words = words[1:]
		} else if name == "ur" {
			words = nil
		}
		hasVersion := slices.ContainsFunc(words, func(word string) bool { return word == "--version" || strings.HasPrefix(word, "--version=") })
		if len(words) == 0 || words[0] != "undo" && !(hasVersion && (words[0] == "revert" || words[0] == "restore")) {
			return inner(ctx, call)
		}
		if words[0] == "undo" {
			undoCall := *call
			undoCall.Args = words[1:]
			return undo(ctx, &undoCall)
		}
		asked, err := readUndo(words[1:])
		if err != nil {
			asked = &undoArgs{name: "<path>"}
		}
		version, file := "<n>", asked.name
		if 0 < asked.version {
			version, file = strconv.FormatUint(asked.version, 10), shellWord(asked.name)
		}
		fmt.Fprintf(call.Stderr, "ur evs %s: nothing was changed, since it can mean two things.\n"+
			"To undo what version %s did and keep all that came since: ur evs undo %s --version %s\n"+
			"To have the whole file as it was at version %s again: ur evs read %s --version %s > %s\n", words[0], version, file, version, version, file, version, file)
		return bash.StatusUsage
	}
}

type undoArgs struct {
	name    string
	version uint64
	// The lines that it is about, as the version left them, from 1. None for all that it did.
	lines []int
}

const undoUsage = "usage: ur evs undo <path> --version <n> [--line <n>]"

// The longest range of lines that is taken as one.
const undoRangeCount = 10_000

// The lines of 2, 2,5 or 2-5, nil for what is none.
func readUndoLines(text string) []int {
	lines := []int{}
	for part := range strings.SplitSeq(text, ",") {
		first, last, isRange := strings.Cut(strings.TrimSpace(part), "-")
		from, err := strconv.Atoi(first)
		to := from
		if isRange && err == nil {
			to, err = strconv.Atoi(last)
		}
		if err != nil || from < 1 || to < from || undoRangeCount < to-from {
			return nil
		}
		for line := from; line <= to; line += 1 {
			lines = append(lines, line)
		}
	}
	return lines
}

func readUndo(words []string) (*undoArgs, error) {
	undo := &undoArgs{}
	for i := 0; i < len(words); i += 1 {
		number, isVersion := strings.CutPrefix(words[i], "--version=")
		which, isLine := strings.CutPrefix(words[i], "--line=")
		if (words[i] == "--line" || words[i] == "--lines") && i+1 < len(words) {
			i += 1
			which, isLine = words[i], true
		}
		if isLine {
			lines := readUndoLines(which)
			if lines == nil {
				return nil, errors.New(undoUsage)
			}
			undo.lines = append(undo.lines, lines...)
			continue
		}
		switch {
		case isVersion:
		case (words[i] == "--version" || words[i] == "-v") && i+1 < len(words):
			i += 1
			number, isVersion = words[i], true
		case strings.HasPrefix(words[i], "-") || undo.name != "":
			return nil, errors.New(undoUsage)
		default:
			undo.name = words[i]
		}
		if isVersion {
			version, err := strconv.ParseUint(strings.TrimPrefix(number, "v"), 10, 64)
			if err != nil || version == 0 || undo.version != 0 {
				return nil, errors.New(undoUsage)
			}
			undo.version = version
		}
	}
	switch {
	case undo.name == "":
		return nil, errors.New(undoUsage)
	case undo.version == 0:
		return nil, fmt.Errorf("which version's change? ur evs history %s says what each one changed. Then: ur evs undo %s --version <n>", shellWord(undo.name), shellWord(undo.name))
	}
	return undo, nil
}

func (self *undoArgs) run(ctx context.Context, call *bash.Call, files *EvsFiles) error {
	name := call.Path(evsName(self.name))
	self.name = name
	history := "ur evs history " + shellWord(name)
	place, kind, err := files.findAt(ctx, name)
	switch {
	case err != nil:
		return err
	case kind == kindFolder:
		return errors.New("it is a folder: name one file")
	case kind == kindNone:
		return fmt.Errorf("it isn't there now. What each version of it was: %s", history)
	case place.Repo.Git:
		return fmt.Errorf("it is in a Git repository, whose versions are git's: git -C %s log -- %s", shellWord("/evs/"+place.Repo.Name), shellWord(place.Path))
	}
	now, err := files.content(ctx, place)
	if err != nil {
		return err
	}
	after, err := files.old(ctx, place, self.version)
	if err != nil {
		return fmt.Errorf("there is no version %d of it to read: %s", self.version, history)
	}
	before, err := files.old(ctx, place, self.version-1)
	if err != nil {
		return fmt.Errorf("version %d made the file, or what stood before it can't be read: %s", self.version, history)
	}
	for _, content := range [][]byte{now, after, before} {
		if bytes.IndexByte(content, 0) != -1 || !utf8.Valid(content) {
			return fmt.Errorf("it isn't text. To have the whole file as it was at version %d again: ur evs read %s --version %d > %s", self.version-1, shellWord(name), self.version-1, shellWord(name))
		}
	}
	text, err := undone(ctx, string(before), string(after), string(now), self.version, self.lines)
	if err != nil {
		return fmt.Errorf("%w\nThe file as it was before version %d: ur evs read %s --version %d", err, self.version, shellWord(name), self.version-1)
	}
	file, err := call.Files.Open(ctx, name, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = io.WriteString(file, text)
	return cmp.Or(err, file.Close())
}

// A name as a script may write it: as a path, with /evs left out, or as the file's ur:// url without its network.
func evsName(name string) string {
	if rest, ok := strings.CutPrefix(name, "ur://"); ok {
		return "/evs/" + rest
	}
	return name
}

// A name as a script has to write it.
func shellWord(name string) string {
	isPlain := name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("/._-+:@%,", r)
	})
	if isPlain {
		return name
	}
	return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
}

// The file's name with what stands there, the whole name being under the root's /evs.
func (self *EvsFiles) findAt(ctx context.Context, name string) (*Place, placeKind, error) {
	inner, ok := strings.CutPrefix(name, "/evs/")
	if !ok {
		return nil, kindNone, errors.New("it isn't under /evs, and only a file there has versions")
	}
	return self.find(ctx, "open", inner)
}

// A version of a file, whole.
func (self *EvsFiles) old(ctx context.Context, place *Place, version uint64) ([]byte, error) {
	if version == 0 {
		return nil, fs.ErrNotExist
	}
	held := &heldContent{left: self.settings.HoldByteCount}
	if err := self.evs.ReadVersion(ctx, place, version, held); err != nil {
		return nil, err
	}
	return held.Bytes(), nil
}

// The lines of a text, without the end of the last one.
func undoLines(text string) []string {
	if text == "" {
		return []string{}
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// One thing to do with the lines that are there now: [from:to] of them become lines.
type undoEdit struct {
	from, to int
	lines    []string
}

// The parts of changes that are about lines of what they left, numbered from 1, all of them for none. A line of a change that
// put as many as it took stands for the one that was there.
func undoChangesAt(changes []bash.LineChange, lines []int) []bash.LineChange {
	if len(lines) == 0 {
		return changes
	}
	parts := []bash.LineChange{}
	for _, change := range changes {
		for at := change.FromB; at < change.ToB; at += 1 {
			if !slices.Contains(lines, at+1) {
				continue
			}
			if change.To-change.From != change.ToB-change.FromB {
				parts = append(parts, change)
				break
			}
			from := change.From + at - change.FromB
			parts = append(parts, bash.LineChange{From: from, To: from + 1, FromB: at, ToB: at + 1})
		}
	}
	return parts
}

// now without what a version did, which made after of before, at the lines that are given or at all of them. The error says why
// there is no such text, with the lines.
func undone(ctx context.Context, before string, after string, now string, version uint64, lines []int) (string, error) {
	if now == after && len(lines) == 0 {
		return before, nil
	}
	beforeLines, afterLines, nowLines := undoLines(before), undoLines(after), undoLines(now)
	changes := bash.LineChanges(ctx, beforeLines, afterLines)
	if len(changes) == 0 {
		return "", fmt.Errorf("version %d changed no line of it", version)
	}
	shown := []string{}
	for _, change := range changes {
		shown = append(shown, undoShown(beforeLines, afterLines, change))
	}
	if changes = undoChangesAt(changes, lines); len(changes) == 0 {
		return "", fmt.Errorf("version %d put nothing at that line. It changed these lines:\n%s", version, strings.Join(shown[:min(len(shown), undoLineCount)], "\n"))
	}
	at := newUndoPlaces(ctx, afterLines, nowLines)
	edits := []*undoEdit{}
	for _, change := range changes {
		taken, put := beforeLines[change.From:change.To], afterLines[change.FromB:change.ToB]
		if back := at.back(taken); 0 < len(back) {
			return "", undoneAlready(version, beforeLines, change, back)
		}
		if 0 < len(put) {
			from := at.now[change.FromB]
			for i := range put {
				if from < 0 || at.now[change.FromB+i] != from+i {
					return "", fmt.Errorf("what version %d put there was changed again since, or lines were added between. Version %d changed these lines:\n%s", version, version, undoShown(beforeLines, afterLines, change))
				}
			}
			edits = append(edits, &undoEdit{from: from, to: from + len(put), lines: taken})
			continue
		}
		place := at.place(change, taken, len(beforeLines))
		if place < 0 {
			return "", fmt.Errorf("the lines around what version %d took out are gone too, so its place isn't known. It took out:\n%s", version, undoShown(beforeLines, afterLines, change))
		}
		edits = append(edits, &undoEdit{from: place, to: place, lines: taken})
	}
	made, last := []string{}, 0
	// the last line ends as it does now, or as it did where that is the one that comes back
	isEnded := now == "" || strings.HasSuffix(now, "\n")
	for i, edit := range edits {
		if edit.from < last {
			return "", fmt.Errorf("the lines that version %d changed stand in another order now", version)
		}
		made = append(append(made, nowLines[last:edit.from]...), edit.lines...)
		if last = edit.to; last == len(nowLines) && changes[i].To == len(beforeLines) {
			isEnded = strings.HasSuffix(before, "\n")
		}
	}
	made = append(made, nowLines[last:]...)
	if len(made) == 0 {
		return "", nil
	}
	text := strings.Join(made, "\n")
	if isEnded {
		text += "\n"
	}
	return text, nil
}

// Where the lines that a version left stand now.
type undoPlaces struct {
	nowLines []string
	// For each line that the version left, its place now, -1 for one that is gone, and that of the line it became.
	now, became []int
	// The lines of now that weren't there then.
	isNew []bool
}

func newUndoPlaces(ctx context.Context, afterLines []string, nowLines []string) *undoPlaces {
	self := &undoPlaces{nowLines: nowLines, isNew: make([]bool, len(nowLines))}
	shift, next := 0, 0
	for _, change := range append(bash.LineChanges(ctx, afterLines, nowLines), bash.LineChange{From: len(afterLines), To: len(afterLines), FromB: len(nowLines), ToB: len(nowLines)}) {
		for ; next < change.From; next += 1 {
			self.now, self.became = append(self.now, next+shift), append(self.became, next+shift)
		}
		for ; next < change.To; next += 1 {
			became := -1
			if change.To-change.From == change.ToB-change.FromB {
				became = change.FromB + next - change.From
			}
			self.now, self.became = append(self.now, -1), append(self.became, became)
		}
		for i := change.FromB; i < change.ToB; i += 1 {
			self.isNew[i] = true
		}
		shift = change.ToB - change.To
	}
	return self
}

// Which lines that came in since are among those that were taken out, whatever list or heading they stand in.
func (self *undoPlaces) back(taken []string) []int {
	texts := map[string]bool{}
	for _, line := range taken {
		if text := unmarkedLine(line); text != "" {
			texts[text] = true
		}
	}
	places := []int{}
	for i, line := range self.nowLines {
		if self.isNew[i] && texts[unmarkedLine(line)] {
			places = append(places, i)
		}
	}
	return places
}

// Where lines that were only taken out go, -1 for nowhere. A part of its own, which begins with a blank line or a heading,
// goes below what was added to the lines before it since.
func (self *undoPlaces) place(change bash.LineChange, taken []string, beforeCount int) int {
	switch {
	case 0 < change.FromB && 0 <= self.became[change.FromB-1]:
		place := self.became[change.FromB-1] + 1
		if first := strings.TrimSpace(taken[0]); first == "" || strings.HasPrefix(first, "#") {
			for place < len(self.nowLines) && self.isNew[place] && strings.TrimSpace(self.nowLines[place]) != "" {
				place += 1
			}
		}
		return place
	case change.FromB < len(self.now) && 0 <= self.now[change.FromB]:
		return self.now[change.FromB]
	case change.To == beforeCount:
		return len(self.nowLines)
	case change.From == 0:
		return 0
	}
	return -1
}

// A line without the mark of a list, a heading or a quotation that it begins with, "" for one that has no letter or digit.
func unmarkedLine(line string) string {
	line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "#->*+| \t"))
	if !strings.ContainsFunc(line, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		return ""
	}
	return line
}

func undoneAlready(version uint64, beforeLines []string, change bash.LineChange, back []int) error {
	numbers := []string{}
	for _, at := range back {
		numbers = append(numbers, strconv.Itoa(at+1))
	}
	count := 0
	for _, line := range beforeLines[change.From:change.To] {
		if unmarkedLine(line) != "" {
			count += 1
		}
	}
	lines := "line " + numbers[0] + " is"
	if 1 < len(numbers) {
		lines = "lines " + strings.Join(numbers[:len(numbers)-1], ", ") + " and " + numbers[len(numbers)-1] + " are"
	}
	if count <= len(back) {
		return fmt.Errorf("what version %d took out is back already: %s from it", version, lines)
	}
	return fmt.Errorf("a part of what version %d took out is back already: %s from it, and the rest isn't. Undo the version that brought it first, or take it out. Version %d took out:\n%s",
		version, lines, version, undoShown(beforeLines, nil, change))
}

// How many lines of a change an answer shows, and how much of each.
const (
	undoLineCount  = 12
	undoLineLength = 120
)

// The lines of a change by their numbers, those that went before those that came.
func undoShown(beforeLines []string, afterLines []string, change bash.LineChange) string {
	shown := []string{}
	add := func(number int, sign string, line string) {
		if strings.TrimSpace(line) == "" {
			return
		}
		if undoLineLength < utf8.RuneCountInString(line) {
			line = string([]rune(line)[:undoLineLength]) + "…"
		}
		shown = append(shown, fmt.Sprintf("  %d %s %s", number+1, sign, strconv.Quote(line)))
	}
	for i := change.From; i < change.To; i += 1 {
		add(i, "-", beforeLines[i])
	}
	for i := change.FromB; i < change.ToB && afterLines != nil; i += 1 {
		add(i, "+", afterLines[i])
	}
	if undoLineCount < len(shown) {
		shown = append(shown[:undoLineCount-1], fmt.Sprintf("  and %d more lines", len(shown)-undoLineCount+1))
	}
	return strings.Join(shown, "\n")
}
