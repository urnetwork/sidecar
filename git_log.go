//go:build !ios_extension && !sidecar_http

// git log (DESIGN-COMPUTE §13.5's log row; R-GIT-3; GIT-M13-05): the commits a revision reaches, as stock git's
// revision walk and pretty formats print them:
//
//	order     newest committer date first, from the revision (HEAD by default): each commit shown once, its parents
//	          queued by date after every queued commit of the same date, as git's revision walk queues them
//	paths     with -- <path>..., a commit shown only where its tree differs from every parent's at those paths; one
//	          that matches a parent there follows that parent alone, as git's default history simplification does
//	-n        at most n commits shown
//	formats   medium by default (`commit`, `Merge:`, `Author:`, `Date:`, the message indented four columns, its
//	          opening blank lines skipped, its lines' trailing whitespace dropped and its tabs expanded), --oneline
//	          (abbrev and subject), --format with %H %h %s %an %ad %cr and %n and %%, each entry ended by a newline as
//	          tformat ends it; --stat each commit's diffstat against its first parent, a merge's left out
//	dates     %ad and the medium format's Date: in git's default form, in the commit's own zone; %cr relative to
//	          GitSettings.Clock, worded as git words a relative date, so a fake clock gives a fixed answer
//
// A placeholder past those answers its error rather than printing itself, so the git tool can say it is unsupported.
// A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A format placeholder the bundled git does not print.
var ErrGitLogFormat = errors.New("git: a log format placeholder ur git does not print")

// The cutoffs git's relative dates step at: seconds below 90, minutes below 90, hours
// below 36, days below 14, weeks below 70 days, months below 365 days, years and months below 1,825 days, years past
// them. Format values: parity with stock git holds at these alone.
type GitRelativeDateSettings struct {
	SecondsBelow    int64
	MinutesBelow    int64
	HoursBelow      int64
	DaysBelow       int64
	WeeksBelowDays  int64
	MonthsBelowDays int64
	YearsBelowDays  int64
}

// git's cutoffs.
func DefaultGitRelativeDateSettings() *GitRelativeDateSettings {
	return &GitRelativeDateSettings{
		SecondsBelow: 90, MinutesBelow: 90, HoursBelow: 36, DaysBelow: 14, WeeksBelowDays: 70, MonthsBelowDays: 365,
		YearsBelowDays: 1825,
	}
}

// What log is asked to show.
type GitLogArgs struct {
	// The revision walked from, HEAD where empty.
	Rev string
	// At most this many commits; 0 for every one.
	MaxCount int
	// Only commits that change these paths.
	Paths []string
	// The form: --oneline, a --format, or medium where neither is set; with --stat each commit's diffstat.
	OneLine bool
	Format  string
	Stat    bool
}

// One commit as log reads it.
type GitLogEntry struct {
	Oid     EvsGitOid
	Parents []EvsGitOid
	Commit  *EvsGitCommit
	Author  *EvsGitIdent
	// Committer's ident, which the order and %cr read.
	Committer *EvsGitIdent
	// The diff against its first parent where --stat asked for it.
	Diff *GitDiff
}

// The commits args asks for, in log's order: see the file header.
func (self *GitRepository) Log(ctx context.Context, args *GitLogArgs) ([]*GitLogEntry, error) {
	rev := args.Rev
	if rev == "" {
		rev = GitHeadRef
	}
	start, err := self.ResolveRev(ctx, rev)
	if err != nil {
		return nil, err
	}
	read := func(oid EvsGitOid) (*GitLogEntry, error) {
		view, err := self.objects.ReadCommit(ctx, oid)
		if err != nil {
			return nil, err
		}
		if view.Commit == nil {
			return nil, fmt.Errorf("%w: commit %s does not read strictly", ErrEvsGitObjectInvalid, oid)
		}
		author, err := EvsGitIdentDecode(view.Commit.Author)
		if err != nil {
			return nil, err
		}
		committer, err := EvsGitIdentDecode(view.Commit.Committer)
		if err != nil {
			return nil, err
		}
		return &GitLogEntry{Oid: oid, Parents: view.ParentOids, Commit: view.Commit, Author: author, Committer: committer}, nil
	}
	first, err := read(start)
	if err != nil {
		return nil, err
	}
	queue := []*GitLogEntry{first}
	seen := map[EvsGitOid]bool{start: true}
	shown := []*GitLogEntry{}
	for 0 < len(queue) && (args.MaxCount <= 0 || len(shown) < args.MaxCount) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry := queue[0]
		queue = queue[1:]
		parents := entry.Parents
		show := true
		if 0 < len(args.Paths) {
			same, err := self.sameAtPaths(ctx, entry, args.Paths)
			if err != nil {
				return nil, err
			}
			if 0 <= same {
				show = false
				parents = []EvsGitOid{entry.Parents[same]}
			} else if len(entry.Parents) == 0 {
				show, err = self.holdsPaths(ctx, entry.Commit.TreeOid, args.Paths)
				if err != nil {
					return nil, err
				}
			}
		}
		for _, parent := range parents {
			if seen[parent] {
				continue
			}
			seen[parent] = true
			next, err := read(parent)
			if err != nil {
				return nil, err
			}
			// after every queued commit of the same date or newer
			at := 0
			for at < len(queue) && next.Committer.TimeSeconds <= queue[at].Committer.TimeSeconds {
				at += 1
			}
			queue = append(queue[:at], append([]*GitLogEntry{next}, queue[at:]...)...)
		}
		if show {
			shown = append(shown, entry)
		}
	}
	if args.Stat {
		for _, entry := range shown {
			if 1 < len(entry.Parents) {
				continue
			}
			var from *EvsGitOid
			if len(entry.Parents) == 1 {
				if from, err = self.treeOfCommit(ctx, entry.Parents[0]); err != nil {
					return nil, err
				}
			}
			tree := entry.Commit.TreeOid
			if entry.Diff, err = self.DiffTrees(ctx, from, &tree, nil, -1, self.settings.RenameDiffLimit); err != nil {
				return nil, err
			}
		}
	}
	return shown, nil
}

// The first parent whose tree matches the commit's at paths, -1 for none.
func (self *GitRepository) sameAtPaths(ctx context.Context, entry *GitLogEntry, paths []string) (int, error) {
	tree := entry.Commit.TreeOid
	for index, parent := range entry.Parents {
		parentTree, err := self.treeOfCommit(ctx, parent)
		if err != nil {
			return 0, err
		}
		diff, err := self.diffPairsAt(ctx, parentTree, &tree, paths)
		if err != nil {
			return 0, err
		}
		if len(diff) == 0 {
			return index, nil
		}
	}
	return -1, nil
}

// Whether a root commit's tree holds anything at paths.
func (self *GitRepository) holdsPaths(ctx context.Context, tree EvsGitOid, paths []string) (bool, error) {
	pairs, err := self.diffPairsAt(ctx, nil, &tree, paths)
	return 0 < len(pairs), err
}

// The pairs two trees make at paths, no content read.
func (self *GitRepository) diffPairsAt(ctx context.Context, from *EvsGitOid, to *EvsGitOid, paths []string) ([]*GitDiffFile, error) {
	oldSides, err := self.diffTreeSides(ctx, from)
	if err != nil {
		return nil, err
	}
	newSides, err := self.diffTreeSides(ctx, to)
	if err != nil {
		return nil, err
	}
	return gitDiffPairs(oldSides, newSides, paths, 0), nil
}

// An ident's date in git's default form, in its own zone: `Thu Jan 1 00:00:00 2026 +0000`.
func gitDateNormal(ident *EvsGitIdent) string {
	return gitIdentTime(ident).Format("Mon Jan 2 15:04:05 2006") + " " + ident.TimeZone
}

// An ident's time in its own zone.
func gitIdentTime(ident *EvsGitIdent) time.Time {
	offset := 0
	if len(ident.TimeZone) == 5 {
		hours, hoursErr := strconv.Atoi(ident.TimeZone[1:3])
		minutes, minutesErr := strconv.Atoi(ident.TimeZone[3:5])
		if hoursErr == nil && minutesErr == nil {
			offset = hours*3600 + minutes*60
			if ident.TimeZone[0] == '-' {
				offset = -offset
			}
		}
	}
	return time.Unix(ident.TimeSeconds, 0).In(time.FixedZone(ident.TimeZone, offset))
}

// How long ago then was, as git words a relative date (see the file header's dates row): the age taken to ever
// larger units, each rounded to the nearest, and named in the first unit whose cutoff it is below.
func gitDateRelative(then int64, now int64, settings *GitRelativeDateSettings) string {
	if now < then {
		return "in the future"
	}
	counted := func(count int64, unit string) string {
		if count == 1 {
			return fmt.Sprintf("%d %s", count, unit)
		}
		return fmt.Sprintf("%d %ss", count, unit)
	}
	// seconds, then minutes and hours each rounded from the unit below, then days rounded from hours
	age := now - then
	steps := []struct {
		unit  string
		below int64
		per   int64
	}{
		{unit: "second", below: settings.SecondsBelow, per: 1},
		{unit: "minute", below: settings.MinutesBelow, per: 60},
		{unit: "hour", below: settings.HoursBelow, per: 60},
		{unit: "day", below: settings.DaysBelow, per: 24},
	}
	for _, step := range steps {
		age = (age + step.per/2) / step.per
		if age < step.below {
			return counted(age, step.unit) + " ago"
		}
	}
	// from here the age is in days: weeks and months rounded to the nearest, then years with their months
	days := age
	switch {
	case days < settings.WeeksBelowDays:
		return counted((days+3)/7, "week") + " ago"
	case days < settings.MonthsBelowDays:
		return counted((days+15)/30, "month") + " ago"
	case days < settings.YearsBelowDays:
		// months to the nearest, by a year of 365 days
		months := (days*12*2 + 365) / (365 * 2)
		if months%12 == 0 {
			return counted(months/12, "year") + " ago"
		}
		return counted(months/12, "year") + ", " + counted(months%12, "month") + " ago"
	}
	return counted((days+183)/365, "year") + " ago"
}

// A message's body as the medium format prints it: the blank lines that open it skipped, each line's trailing
// whitespace dropped and its tabs expanded to tabWidth columns, each indented four columns (a blank line between
// paragraphs too), and the blank lines that close it dropped.
func gitMessageBody(message []byte, tabWidth int) []string {
	lines := []string{}
	for _, line := range strings.Split(string(message), "\n") {
		line = strings.TrimRightFunc(line, func(r rune) bool { return r < utf8.RuneSelf && gitIsSpace(byte(r)) })
		if len(lines) == 0 && line == "" {
			continue
		}
		lines = append(lines, "    "+gitExpandTabs(line, tabWidth))
	}
	for 0 < len(lines) && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// line with each tab turned into the spaces up to the next multiple of tabWidth columns, a rune a column; from a
// byte that is no UTF-8, whose width git cannot tell, the rest is left as it is, as git leaves it. A wide rune, which
// git counts as two columns, counts one here (incomplete).
func gitExpandTabs(line string, tabWidth int) string {
	if tabWidth <= 0 || !strings.Contains(line, "\t") {
		return line
	}
	out := strings.Builder{}
	column := 0
	for at := 0; at < len(line); {
		r, size := utf8.DecodeRuneInString(line[at:])
		switch {
		case r == utf8.RuneError && size == 1:
			out.WriteString(line[at:])
			return out.String()
		case r == '\t':
			spaces := tabWidth - column%tabWidth
			out.WriteString(strings.Repeat(" ", spaces))
			column += spaces
		default:
			out.WriteString(line[at : at+size])
			column += 1
		}
		at += size
	}
	return out.String()
}

// The lines log prints for entries in args' form.
func (self *GitRepository) LogLines(entries []*GitLogEntry, args *GitLogArgs) ([]string, error) {
	lines := []string{}
	now := clockOrReal(self.settings.Clock).Now().Unix()
	for index, entry := range entries {
		oid := entry.Oid
		switch {
		case args.Format != "":
			line, err := self.formatEntry(entry, args.Format, now)
			if err != nil {
				return nil, err
			}
			lines = append(lines, strings.Split(line, "\n")...)
		case args.OneLine:
			lines = append(lines, gitDiffAbbrev(self.objects, &oid, self.settings)+" "+gitSubject(entry.Commit.Message))
		default:
			if 0 < index {
				lines = append(lines, "")
			}
			lines = append(lines, "commit "+oid.String())
			if 1 < len(entry.Parents) {
				merge := "Merge:"
				for _, parent := range entry.Parents {
					merge += " " + gitDiffAbbrev(self.objects, &parent, self.settings)
				}
				lines = append(lines, merge)
			}
			lines = append(lines, "Author: "+string(entry.Author.Name)+" <"+string(entry.Author.Email)+">",
				"Date:   "+gitDateNormal(entry.Author))
			// a message with no body leaves no blank line after the date, as git trims what it printed
			if body := gitMessageBody(entry.Commit.Message, self.settings.MessageTabWidth); len(body) != 0 {
				lines = append(append(lines, ""), body...)
			}
		}
		if args.Stat && entry.Diff != nil && 0 < len(entry.Diff.Files) {
			// a blank line before the stat but under --oneline, as git separates a commit's header from its diff
			if !args.OneLine {
				lines = append(lines, "")
			}
			lines = append(lines, GitDiffStat(entry.Diff.Files, self.settings)...)
		}
	}
	return lines, nil
}

// A --format entry: §13.5's placeholders, %n and %%.
func (self *GitRepository) formatEntry(entry *GitLogEntry, format string, now int64) (string, error) {
	out := strings.Builder{}
	oid := entry.Oid
	for at := 0; at < len(format); at += 1 {
		if format[at] != '%' {
			out.WriteByte(format[at])
			continue
		}
		at += 1
		if at == len(format) {
			return "", fmt.Errorf("%w: a lone %%", ErrGitLogFormat)
		}
		switch format[at] {
		case 'H':
			out.WriteString(oid.String())
		case 'h':
			out.WriteString(gitDiffAbbrev(self.objects, &oid, self.settings))
		case 's':
			out.WriteString(gitSubject(entry.Commit.Message))
		case 'n':
			out.WriteByte('\n')
		case '%':
			out.WriteByte('%')
		case 'a':
			if at+1 < len(format) && format[at+1] == 'n' {
				out.Write(entry.Author.Name)
			} else if at+1 < len(format) && format[at+1] == 'd' {
				out.WriteString(gitDateNormal(entry.Author))
			} else {
				return "", fmt.Errorf("%w: %%a%s", ErrGitLogFormat, format[at+1:min(at+2, len(format))])
			}
			at += 1
		case 'c':
			if at+1 < len(format) && format[at+1] == 'r' {
				out.WriteString(gitDateRelative(entry.Committer.TimeSeconds, now, self.settings.RelativeDate))
			} else {
				return "", fmt.Errorf("%w: %%c%s", ErrGitLogFormat, format[at+1:min(at+2, len(format))])
			}
			at += 1
		default:
			return "", fmt.Errorf("%w: %%%c", ErrGitLogFormat, format[at])
		}
	}
	return out.String(), nil
}
