//go:build !ios_extension && !sidecar_http

// One ranking and coverage contract for the agent, terminal and device (§39.7,
// §39.11). Every caller supplies its own authorized snapshot. Turns contain
// file identities, never an authority to reopen a path.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The limits of a find and the history it can project.
type FileFindSettings struct {
	// Results for a word query when no explicit count is set. Zero refuses.
	ResultCount int
	// Upper bound on the result list, including globs. Zero refuses.
	MaxResultCount int
	// Maximum paths a single ignored subtree contributes. Zero collapses it.
	IgnoredEntryCount int
	// Maximum bytes held from an ignore file, with a sentinel for truncation.
	IgnoreFileByteCount int64
	// Maximum visible text bytes a turn contributes. Zero omits the text.
	TurnByteCount int
	// Links per session node or tool call. Zero disables linking.
	LinkCount int
	// Links per sealed transcript chunk. Zero disables linking.
	TranscriptLinkCount int
	// Maximum bytes in a why excerpt, cut on a rune. Zero omits the excerpt.
	ExcerptByteCount int
	// Recency power from the re-access curve. Zero ignores age.
	RecencyPower float64
	// Time to coalesce events before refreshing an attached folder.
	FolderRefreshDelay time.Duration
	// Interval between full background rescans, also used if a watch failed.
	FolderRescanInterval time.Duration
	// Sealed names cache per network for phones and browsers. Zero disables it.
	MobileCacheByteCount int64
}

// The owner's limits for a new finder.
func DefaultFileFindSettings() *FileFindSettings {
	return &FileFindSettings{ResultCount: 20, MaxResultCount: 1000, IgnoredEntryCount: 10000, IgnoreFileByteCount: 64 * 1024, TurnByteCount: 16 * 1024, LinkCount: 256, TranscriptLinkCount: 1024, ExcerptByteCount: 120, RecencyPower: -0.68, FolderRefreshDelay: 250 * time.Millisecond, FolderRescanInterval: 10 * time.Minute, MobileCacheByteCount: 32 * 1024 * 1024}
}

// Pattern narrows the query. Untrusted inclusion is only available after
// the caller has tainted the run.
type FileFindArgs struct {
	Pattern    string `json:"pattern,omitempty"`
	Query      string `json:"query,omitempty"`
	Path       string `json:"path,omitempty"`
	Limit      int    `json:"limit,omitempty"`
	Everywhere bool   `json:"everywhere,omitempty"`
	Sort       string `json:"sort,omitempty"`
	Untrusted  string `json:"untrusted,omitempty"`
}

// Only the authorized display path crosses the boundary.
type FileFindMatch struct {
	Path           string `json:"path"`
	Kind           string `json:"kind"`
	Why            string `json:"why,omitempty"`
	ChangedSeconds int64  `json:"changed_seconds,omitempty"`
}

// Counts cover the whole query, not just the returned prefix.
type FileFindResult struct {
	Files     []*FileFindMatch `json:"files"`
	Remaining int              `json:"remaining,omitempty"`
	Withheld  int              `json:"withheld,omitempty"`
	Coverage  []string         `json:"coverage,omitempty"`
	Private   bool             `json:"private,omitempty"`
}

// A scored candidate and the ordering evidence, private to the finder.
type fileRank struct {
	match    *FileFindMatch
	nameTier int
	score    int
	link     int
	history  bool
	hidden   bool
	recency  float64
	private  bool
}

// Glob output uses the depth-first order of Pi's directory walk.
func filePathOrder(left, right string) int {
	for {
		a, restA, moreA := strings.Cut(left, "/")
		b, restB, moreB := strings.Cut(right, "/")
		if a != b {
			return cmp.Compare(a, b)
		}
		if !moreA || !moreB {
			return cmp.Compare(len(left), len(right))
		}
		left, right = restA, restB
	}
}

// Normalize once per query and once at insertion per path. The original case
// remains available to give camel case starts their boundary bonus.
func fileFold(text string) string {
	normalized, err := indexNormalize([]byte(text))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(normalized))
}

// Separators fold to spaces. Capture basename and stem boundaries before
// normalizing or an exact filename could rank below a folder prefix.
type fileNameText struct {
	full string
	base string
	stem string
}

// Preserve normalization's word matching across path components.
func fileFoldName(name string) fileNameText {
	base := path.Base(name)
	stem := strings.TrimSuffix(base, path.Ext(base))
	folded := fileFold(name)
	out := fileNameText{full: folded, base: folded}
	if base != name {
		out.base = fileFold(base)
	}
	out.stem = out.base
	if stem != "" && stem != base {
		out.stem = fileFold(stem)
	}
	return out
}

// Exact path, basename or stem, prefix, word starts, substring and subsequence.
func fileNameRank(name string, normalized fileNameText, query string, words []string) (int, int) {
	if query == "" {
		return 0, 0
	}
	folded, base := normalized.full, normalized.base
	tier := 0
	switch {
	case folded == query:
		tier = 6
	case base == query || normalized.stem == query:
		tier = 5
	case strings.HasPrefix(base, query):
		tier = 4
	default:
		segments := strings.FieldsFunc(folded, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		matches := true
		for _, word := range words {
			if !slices.ContainsFunc(segments, func(segment string) bool { return strings.HasPrefix(segment, word) }) {
				matches = false
				break
			}
		}
		if matches {
			tier = 3
		} else if strings.Contains(folded, query) {
			tier = 2
		}
	}
	needle := []rune(strings.Join(words, ""))
	if len(needle) == 0 {
		return 0, 0
	}
	at, score, previous := 0, 0, -1
	var last rune
	for i, r := range folded {
		if r == needle[at] {
			score += 16
			switch {
			case i == 0 || last == '/' || i <= len(name) && name[i-1] == '/':
				score += 10
			case strings.ContainsRune("._- ", last):
				score += 8
			case i < len(name) && 'A' <= name[i] && name[i] <= 'Z':
				score += 6
			}
			if previous == i {
				score += 5
			} else if previous >= 0 {
				score -= i - previous
			}
			at++
			previous = i + len(string(r))
			if at == len(needle) {
				tier = max(tier, 1)
				break
			}
		}
		last = r
	}
	if tier == 0 {
		return 0, 0
	}
	if strings.Contains(base, query) {
		score += 20
	}
	return tier, score
}

// One held path and its presentation. Identity is independent of spelling.
type fileCandidate struct {
	scope    fileScope
	relative string
	file     *FileName
	folded   fileNameText
	digest   []byte
	info     fs.FileInfo
}

// A time phrase narrows history, never a ref's name listing.
func fileDateRange(query string, now time.Time) (string, int64, int64) {
	year, month, day := now.Date()
	midnight := time.Date(year, month, day, 0, 0, 0, 0, now.Location())
	words := strings.Fields(query)
	for i := range words {
		var start, end time.Time
		count := 1
		switch {
		case words[i] == "yesterday":
			start, end = midnight.AddDate(0, 0, -1), midnight
		case words[i] == "last" && i+1 < len(words) && words[i+1] == "week":
			end = midnight.AddDate(0, 0, -(int(midnight.Weekday())+6)%7)
			start = end.AddDate(0, 0, -7)
			count = 2
		case words[i] == "on" && i+2 < len(words):
			parsed, err := time.ParseInLocation("Jan 2 2006", fmt.Sprintf("%s %s %d", words[i+1], words[i+2], year), now.Location())
			if err != nil {
				continue
			}
			if parsed.After(now) {
				parsed = parsed.AddDate(-1, 0, 0)
			}
			start, end = parsed, parsed.AddDate(0, 0, 1)
			count = 3
		default:
			continue
		}
		return strings.Join(slices.Delete(words, i, i+count), " "), start.Unix(), end.Unix()
	}
	return query, 0, 0
}

// Never retain or rank the link's old path. A denied, deleted or replaced file
// is missing from candidates and so cannot affect the result or its counts.
func findFileNames(ctx context.Context, args FileFindArgs, settings *FileFindSettings, now time.Time, candidates []*fileCandidate, turns []*fileTurn, allowUntrusted bool) (*FileFindResult, error) {
	if settings == nil || settings.ResultCount <= 0 || settings.MaxResultCount <= 0 || args.Limit < 0 ||
		(args.Sort != "" && args.Sort != "rank" && args.Sort != "time") ||
		(args.Untrusted != "" && args.Untrusted != "include" && args.Untrusted != "exclude" && args.Untrusted != "withhold") ||
		(args.Untrusted == "include" && !allowUntrusted) ||
		(args.Pattern == "" && strings.TrimSpace(args.Query) == "") {
		return nil, errors.New("find needs a pattern or query and valid search options")
	}
	limit := args.Limit
	glob := args.Pattern
	patternOnly := strings.TrimSpace(args.Query) == ""
	if limit == 0 {
		limit = settings.ResultCount
		if patternOnly {
			limit = settings.MaxResultCount
		}
	}
	limit = min(limit, settings.MaxResultCount)
	if strings.Contains(glob, "/") && !strings.HasPrefix(glob, "/") && !strings.HasPrefix(glob, "**/") {
		glob = "**/" + glob
	}
	query, start, end := fileDateRange(fileFold(args.Query), now)
	words := strings.Fields(query)
	byId := map[fileIdentity]*fileRank{}
	withheld := map[fileIdentity]bool{}
	for _, turn := range turns {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if patternOnly || end != 0 && (turn.seconds < start || turn.seconds >= end) {
			continue
		}
		user := fileFold(turn.user)
		text := user + " " + fileFold(turn.agent)
		if !slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(text, word) }) {
			for _, link := range turn.links {
				id, ok := fileLinkIdentity(link)
				if !ok {
					continue
				}
				if turn.tainted && args.Untrusted != "include" {
					withheld[id] = true
					continue
				}
				strength := 1
				if link.Kind == 3 || link.Kind == 4 {
					strength = 2
				}
				if link.Who == 1 && (link.Kind == 1 || link.Kind == 7) {
					strength = 3
				}
				excerpt := turn.agent
				if !slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(user, word) }) {
					strength += 4
					excerpt = turn.user
				}
				if held := byId[id]; held != nil && (held.link > strength || held.link == strength && held.match.ChangedSeconds >= turn.seconds) {
					continue
				}
				line := indexCutUtf8(strings.Join(strings.Fields(excerpt), " "), max(0, settings.ExcerptByteCount))
				date := time.Unix(turn.seconds, 0).In(now.Location()).Format("Jan 2")
				why := fmt.Sprintf("mentioned in %q on %s", line, date)
				switch {
				case link.Who == 1 && link.Kind == 7:
					why = fmt.Sprintf("you opened it on %s", date)
				case link.Who == 1 && link.Kind == 1:
					why = fmt.Sprintf("you called it %q on %s", line, date)
				case link.Kind == 3 || link.Kind == 4:
					why = fmt.Sprintf("written on %s during %q", date, line)
				}
				byId[id] = &fileRank{match: &FileFindMatch{Why: why, ChangedSeconds: turn.seconds}, link: strength, history: true, private: turn.private}
			}
		}
	}
	compare := func(a, b *fileRank) int {
		if args.Sort == "time" {
			if order := cmp.Compare(b.match.ChangedSeconds, a.match.ChangedSeconds); order != 0 {
				return order
			}
		}
		if patternOnly {
			return filePathOrder(a.match.Path, b.match.Path)
		}
		if a.hidden != b.hidden {
			if a.hidden {
				return 1
			}
			return -1
		}
		bothA, bothB := a.history && a.nameTier != 0, b.history && b.nameTier != 0
		if bothA != bothB {
			if bothA {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.nameTier, a.nameTier), cmp.Compare(b.score, a.score), cmp.Compare(len(a.match.Path), len(b.match.Path)), cmp.Compare(b.recency, a.recency), cmp.Compare(b.link, a.link), cmp.Compare(a.match.Path, b.match.Path))
	}
	ranked := []*fileRank{}
	out := &FileFindResult{Files: []*FileFindMatch{}}
	count := 0
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		file := candidate.file
		name := file.Path
		relative := candidate.relative
		if relative == "" {
			relative = name
		}
		if glob != "" && !harnessGlobMatch(glob, relative) {
			continue
		}
		tier, score := fileNameRank(name, candidate.folded, query, words)
		key := fileIdentity{scope: candidate.scope, id: file.FileId}
		history := byId[key]
		if !patternOnly && tier == 0 && history == nil {
			if withheld[key] {
				out.Withheld++
			}
			continue
		}
		if (file.Tainted || file.Outside) && args.Untrusted != "include" {
			out.Withheld++
			continue
		}
		match := &FileFindMatch{Path: name, Kind: file.Kind, ChangedSeconds: file.ChangedSeconds}
		rank := &fileRank{match: match, nameTier: tier, score: score, hidden: file.Hidden || file.Ignored}
		if history != nil {
			rank.history, rank.link, rank.private = true, history.link, history.private
			match.Why = history.match.Why
		} else if !patternOnly {
			match.Why = "name: " + path.Base(name)
		}
		days := max(0, now.Sub(time.Unix(file.ChangedSeconds, 0)).Hours()/24)
		rank.recency = math.Pow(1+days, settings.RecencyPower)
		count++
		at, _ := slices.BinarySearchFunc(ranked, rank, compare)
		if at < limit {
			ranked = slices.Insert(ranked, at, rank)
			ranked = ranked[:min(limit, len(ranked))]
		}
	}
	for _, rank := range ranked {
		out.Files = append(out.Files, rank.match)
		out.Private = out.Private || rank.private
	}
	out.Remaining = count - len(out.Files)
	return out, nil
}
