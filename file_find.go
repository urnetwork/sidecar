//go:build !ios_extension && !sidecar_http

// One ranking and coverage contract for the agent, terminal and device (§39.7,
// §39.11). Every caller supplies its own authorized snapshot. Turns contain
// file identities, never an authority to reopen a path.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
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
	// Longest look into the mail for one search.
	MailTimeout time.Duration
	// Files of one name past which an email that uses the name is about none of them.
	MailFileCount int
	// How long the names read for a person's typing answer further letters.
	TypedNamesTimeout time.Duration
	// Farthest a recorded write may be from a file's change and still be the one that made it.
	ChangeWindow time.Duration
	// Names a file had before that a find still knows, the newest first. Zero forgets a name once it changes.
	FormerNameCount int
	// Changed names a find lays out on their own before it lays out the whole folder again.
	ChangedNameCount int
	// Names one worker passes over before it takes the next. Zero passes over all of them on one.
	PassNameCount int
	// How long a message waits for the names of a repo it writes out. Zero links none that no tool has read.
	MentionTimeout time.Duration
	// How long a find waits for a sync of the person's record under way before it answers without their history. Zero
	// waits for none.
	HistoryTimeout time.Duration
	// How many times a find ranks while the record changes under it, once at least.
	HistoryTryCount int
	// Session text a device holds for its finds, as stored, the newest first. Zero looks only in the sessions opened on it.
	HistoryByteCount int64
	// Names a first scan indexes between two reports of how far it is. Zero reports none.
	ProgressNameCount int
}

// The owner's limits for a new finder.
func DefaultFileFindSettings() *FileFindSettings {
	return &FileFindSettings{ResultCount: 20, MaxResultCount: 1000, IgnoredEntryCount: 10000, IgnoreFileByteCount: 64 * 1024, TurnByteCount: 16 * 1024, LinkCount: 256, TranscriptLinkCount: 1024, ExcerptByteCount: 120, RecencyPower: -0.68, FolderRefreshDelay: 250 * time.Millisecond, FolderRescanInterval: 10 * time.Minute, MailTimeout: 5 * time.Second, MailFileCount: 3, TypedNamesTimeout: 30 * time.Second, ChangeWindow: 2 * time.Minute, FormerNameCount: 4, ChangedNameCount: 1024, PassNameCount: 4 * 1024, ProgressNameCount: 256, MentionTimeout: 5 * time.Second, HistoryTimeout: 2 * time.Second, HistoryTryCount: 4, HistoryByteCount: 32 * 1024 * 1024}
}

// A find without words or a pattern, or with an option it does not know.
var errFileFindOptions = errors.New("find needs a pattern or query and valid search options")

// Pattern narrows the query. Untrusted inclusion is only available after
// the caller has tainted the run.
type FileFindArgs struct {
	Pattern string `json:"pattern,omitempty"`
	Query   string `json:"query,omitempty"`
	Path    string `json:"path,omitempty"`
	// A repository of the network, which path is then inside of. Taken and not declared (harnessToolTaken).
	Repo       string `json:"repo,omitempty"`
	Limit      int    `json:"limit,omitempty"`
	Everywhere bool   `json:"everywhere,omitempty"`
	Sort       string `json:"sort,omitempty"`
	Untrusted  string `json:"untrusted,omitempty"`
	// Set by the caller alone, never by a request (file_find_mail.go).
	Mail FileFindMail `json:"-"`
	// Search more: also fetch the names this device put away. A device's own choice, never an agent's argument.
	More bool `json:"-"`
	// Say what is near where nothing is found: for a model's call, and for a person at a terminal (file_find_near.go).
	Near bool `json:"-"`
	// The folder a person searches from, whose own names come first within a
	// tier. Only their terminal says so, never an agent or an external harness.
	from string
	// The results name a repo's files as the tools do, which only their terminal asks for: the apps know them by address.
	places bool
	// The path named the network's files (FileFindInPlaces).
	network bool
}

// Only the authorized display path crosses the boundary.
type FileFindMatch struct {
	Path           string `json:"path"`
	Kind           string `json:"kind"`
	Why            string `json:"why,omitempty"`
	ChangedSeconds int64  `json:"changed_seconds,omitempty"`
	// The email it was found by, nil where it matched another way.
	Mail *FileFindMailMatch `json:"mail,omitempty"`
	// A hidden or an ignored file, which follows every other match but a stranger's email.
	Folded bool `json:"folded,omitempty"`
	// What the person's own cards show of it, and the authority it opens under.
	candidate *fileCandidate
	scope     fileScope
}

// Counts cover the whole query, not just the returned prefix.
type FileFindResult struct {
	Files []*FileFindMatch `json:"files"`
	// Files that only deleted mail found, and how many there are in all. Neither is in Files or Remaining.
	Deleted      []*FileFindMatch `json:"deleted,omitempty"`
	DeletedCount int              `json:"deleted_count,omitempty"`

	Remaining int `json:"remaining,omitempty"`
	// Of all the matches, those that are hidden and those that an ignore file names.
	Hidden   int      `json:"hidden,omitempty"`
	Ignored  int      `json:"ignored,omitempty"`
	Withheld int      `json:"withheld,omitempty"`
	Coverage []string `json:"coverage,omitempty"`
	// The repos among it whose names this device put away, nil for none.
	Away    *FileReposAway `json:"away,omitempty"`
	Private bool           `json:"private,omitempty"`
	Near    string         `json:"near,omitempty"`
	// For a run's count of its finds: the first result's name tier, and whether a link from history served a result.
	tier   uint32
	linked bool
	// How many tiers the first result's name is ahead of the next result, or of no match at all where it is alone.
	lead int
}

// The matches as a person or an agent reads them, one a line with why it matched. The hidden and ignored ones stand
// last, below their count.
func (self *FileFindResult) Lines() []string {
	lines := []string{}
	folded := false
	for _, match := range self.Files {
		line := match.Path
		if match.Kind == "folder" {
			line += "/"
		}
		if match.Why != "" {
			line += " — " + match.Why
		}
		if match.Folded {
			if !folded {
				lines = append(lines, self.foldedCount())
			}
			folded = true
			line = "  " + line
		}
		lines = append(lines, line)
	}
	return lines
}

// "1 hidden", "3 ignored" or both.
func (self *FileFindResult) foldedCount() string {
	counts := []string{}
	if 0 < self.Hidden {
		counts = append(counts, fileCount(self.Hidden)+" hidden")
	}
	if 0 < self.Ignored {
		counts = append(counts, fileCount(self.Ignored)+" ignored")
	}
	return strings.Join(counts, ", ")
}

// A count as people read it, 40,000 for 40000.
func fileCount(count int) string {
	digits := strconv.Itoa(count)
	for at := len(digits) - 3; 0 < at; at -= 3 {
		digits = digits[:at] + "," + digits[at:]
	}
	return digits
}

// Where a match stands before any of its ranking counts: the visible files, then the large ignored folders, then the
// hidden and ignored files.
const (
	fileFoldNone = iota
	fileFoldFolder
	fileFoldHidden
)

// The tier a history match ranks as beside the name tiers. Words the person used for a file are worth as much as the
// same words in its name. An agent's words for it are worth a substring.
const (
	fileTierPerson = 3
	fileTierAgent  = 2
)

// A scored candidate and the ordering evidence, private to the finder. A find ranks hundreds of thousands of names to
// list 20, so nothing is made for a name until the list shows it: listed joins its path and says why it is there.
type fileRank struct {
	// what the path starts with, and the rest of it
	prefix  string
	name    string
	kind    string
	changed int64
	// the last change or use, whichever is later
	last     int64
	fold     int
	nameTier int
	tier     int
	score    int
	link     int
	history  bool
	own      bool
	used     int64
	opened   int64
	private  bool
	// what a turn says of the file, the name it had, or the large ignored folder that stands for it
	why     string
	renamed string
	folder  *fileIgnoredFolder
	// the email it was found by alone, nil for a file that matched another way
	mail *fileMailMatch
	// the held name, and the authority it opens under
	row   *fileCandidate
	scope fileScope
}

// Under a name and a session, and a stranger's under everything.
func (self *fileRank) mailRank() int {
	if self.mail == nil {
		return 0
	}
	return self.mail.rank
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
	if folded, ok := fileFoldAscii(text); ok {
		return folded
	}
	normalized, err := indexNormalize([]byte(text))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(normalized))
}

// Normalizer 1 on ASCII alone, where its steps come to lower case and one space for each run that is neither a letter
// nor a digit. Nearly every path is ASCII, and a folder's first scan folds each of its names.
func fileFoldAscii(text string) (string, bool) {
	folded := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		switch at := text[i]; {
		case utf8.RuneSelf <= at:
			return "", false
		case 'A' <= at && at <= 'Z':
			folded = append(folded, at+'a'-'A')
		case 'a' <= at && at <= 'z' || '0' <= at && at <= '9':
			folded = append(folded, at)
		case 0 < len(folded) && folded[len(folded)-1] != ' ':
			folded = append(folded, ' ')
		}
	}
	if 0 < len(folded) && folded[len(folded)-1] == ' ' {
		folded = folded[:len(folded)-1]
	}
	return string(folded), true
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
	// One string holds all three where they are parts of each other, as they are in nearly every name.
	if strings.HasSuffix(out.full, out.base) {
		out.base = out.full[len(out.full)-len(out.base):]
	}
	if strings.HasPrefix(out.base, out.stem) {
		out.stem = out.base[:len(out.stem)]
	}
	return out
}

// The words of a query, folded once for every name it is compared with.
type fileQuery struct {
	text   string
	words  []string
	needle []rune
	// the needle where it is all ASCII, else empty
	plain string
	mask  uint64
	// the needle's bytes, and the words where there is more than one, those that the fewest names hold first
	letters []byte
	rare    [][]byte
}

// An empty text matches no name.
func newFileQuery(text string) *fileQuery {
	words := strings.Fields(text)
	joined := strings.Join(words, "")
	query := &fileQuery{text: strings.Join(words, " "), words: words, needle: []rune(joined), mask: fileNameMask(joined), letters: []byte(joined)}
	if len(query.needle) == len(joined) {
		query.plain = joined
	}
	if 1 < len(words) {
		for _, word := range words {
			query.rare = append(query.rare, []byte(word))
		}
		slices.SortStableFunc(query.rare, func(a, b []byte) int {
			if number := bytes.ContainsAny(a, "0123456789"); number != bytes.ContainsAny(b, "0123456789") {
				if number {
					return -1
				}
				return 1
			}
			return cmp.Compare(len(b), len(a))
		})
	}
	return query
}

// Whether a name of this text can match. Every tier needs the letters in their order, but for words that each start a
// part, which stand in any order. It holds back no name that matches, and nearly every name that does not.
func (self *fileQuery) possible(text []byte) bool {
	if self.rare != nil && !slices.ContainsFunc(self.rare, func(word []byte) bool { return !bytes.Contains(text, word) }) {
		return true
	}
	if len(self.letters) == 0 {
		return false
	}
	at := 0
	for _, letter := range text {
		if letter == self.letters[at] {
			at++
			if at == len(self.letters) {
				return true
			}
		}
	}
	return false
}

// A word people put around a description, which neither a name nor a turn is found by.
func fileLittleWord(word string) bool {
	switch word {
	case "a", "an", "the", "my", "our", "your", "his", "her", "their", "its", "this", "that", "these", "those",
		"of", "for", "from", "to", "in", "on", "at", "by", "with", "about", "and", "or", "i", "we", "me", "us":
		return true
	}
	return false
}

// The words that describe, or all of them where every one is little.
func fileDescribingWords(words []string) []string {
	kept := slices.DeleteFunc(slices.Clone(words), fileLittleWord)
	if len(kept) == 0 {
		return words
	}
	return kept
}

// Whether word starts folded or follows one of its spaces.
func fileWordStarts(folded, word string) bool {
	for at := 0; at < len(folded); {
		next := strings.Index(folded[at:], word)
		if next < 0 {
			return false
		}
		next += at
		before, _ := utf8.DecodeLastRuneInString(folded[:next])
		if next == 0 || !unicode.IsLetter(before) && !unicode.IsDigit(before) {
			return true
		}
		at = next + 1
	}
	return false
}

// fzf's path scheme over one folded name. False where the characters are not all there in order.
func fileNameScore(name, folded string, needle []rune) (int, bool) {
	at, score, previous := 0, 0, -1
	aligned := len(name) == len(folded)
	var last rune
	for i, r := range folded {
		if r == needle[at] {
			score += 16
			switch {
			case i == 0 || aligned && name[i-1] == '/':
				score += 10
			case last == ' ':
				score += 8
			case aligned && 'A' <= name[i] && name[i] <= 'Z':
				score += 6
			}
			if previous == i {
				score += 5
			} else if previous >= 0 {
				score -= i - previous
			}
			at++
			previous = i + utf8.RuneLen(r)
			if at == len(needle) {
				return score, true
			}
		}
		last = r
	}
	return 0, false
}

// The same for a needle that is all ASCII, whose letters are single bytes of any name.
func fileNameScorePlain(name, folded, needle string) (int, bool) {
	at, score, previous := 0, 0, -1
	aligned := len(name) == len(folded)
	for i := 0; i < len(folded); i++ {
		if folded[i] != needle[at] {
			continue
		}
		score += 16
		switch {
		case i == 0 || aligned && name[i-1] == '/':
			score += 10
		case folded[i-1] == ' ':
			score += 8
		case aligned && 'A' <= name[i] && name[i] <= 'Z':
			score += 6
		}
		if previous == i {
			score += 5
		} else if previous >= 0 {
			score -= i - previous
		}
		at++
		previous = i + 1
		if at == len(needle) {
			return score, true
		}
	}
	return 0, false
}

// The score of a name for the query, by either.
func (self *fileQuery) score(name, folded string) (int, bool) {
	if self.plain != "" {
		return fileNameScorePlain(name, folded, self.plain)
	}
	return fileNameScore(name, folded, self.needle)
}

// Exact path, basename or stem, prefix, word starts, substring and subsequence.
// From a prefix up the folders say nothing more about the match, so the name alone
// is scored, and equal names tie for what follows the score to decide.
func fileNameRank(name string, normalized fileNameText, query *fileQuery) (int, int) {
	if len(query.needle) == 0 {
		return 0, 0
	}
	folded, base := normalized.full, normalized.base
	tier := 0
	switch {
	case folded == query.text:
		tier = 6
	case base == query.text || normalized.stem == query.text:
		tier = 5
	case strings.HasPrefix(base, query.text):
		tier = 4
	case !slices.ContainsFunc(query.words, func(word string) bool { return !fileWordStarts(folded, word) }):
		tier = 3
	case strings.Contains(folded, query.text):
		tier = 2
	}
	score, inBase := query.score(path.Base(name), base)
	if inBase {
		score += 20
		tier = max(tier, 1)
	}
	if tier < 4 || !inBase {
		if whole, ok := query.score(name, folded); ok {
			tier = max(tier, 1)
			if !inBase || score < whole {
				score = whole
			}
		}
	}
	return tier, score
}

// One held path. Identity is independent of spelling.
type fileCandidate struct {
	scope  fileScope
	file   *FileName
	folded fileNameText
	digest []byte
	info   fs.FileInfo
	// The repo it was read from, nil for a file on a disk.
	repo *FileFindRepo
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

// What the caller of a find may use besides the names.
type fileFindAccess struct {
	turns []*fileTurn
	// The run took the untrusted mark before the find, or the person asked.
	untrusted bool
	// The person's own search. Only then does private history order what it did not find.
	person bool
	// The names of these sets that the caller's mail is about (matchFileMail), which adds a reason and never a file.
	mail fileMailFound
}

// The last time a session or its person opened, read or wrote a file.
type fileUse struct {
	seconds int64
	opened  int64
}

// One find in progress. The passes share it, and none of them changes it.
type fileFinder struct {
	args        FileFindArgs
	settings    *FileFindSettings
	now         time.Time
	glob        string
	patternOnly bool
	limit       int
	queries     []*fileQuery
	words       []string
	person      bool
	history     map[fileIdentity]*fileRank
	withheld    map[fileIdentity]bool
	former      map[fileIdentity][]string
	formerFrom  map[fileIdentity]bool
	uses        map[fileIdentity]*fileUse
	mail        fileMailFound
	// One bit for each print of a file a turn linked.
	tags [1024]uint64
}

// What one pass found. The counts cover every name it passed over, and the ranks only the best.
type fileFindPart struct {
	ranks    []*fileRank
	count    int
	withheld int
	hidden   int
	ignored  int
	folders  map[*fileIgnoredFolder]*fileRank
	// what only deleted mail found, apart from the ranks and their count
	deleted      []*fileRank
	deletedCount int
	// a name was withheld for what the person's mail says of it
	private bool
}

// A stretch of one layout's rows for one worker.
type fileFindPass struct {
	set      *fileNameSet
	queries  []*fileQuery
	layout   *fileNamesLayout
	from, to int
	// what the first worker to end it found
	ended atomic.Pointer[fileFindEnd]
}

// A pass that ended, with an error where the find was given up.
type fileFindEnd struct {
	part *fileFindPart
	err  error
}

// The day a turn began, as a person says it.
func fileDay(seconds int64, now time.Time) string {
	at := time.Unix(seconds, 0).In(now.Location())
	year, month, day := now.Date()
	midnight := time.Date(year, month, day, 0, 0, 0, 0, now.Location())
	switch {
	case !at.Before(midnight):
		return "today"
	case !at.Before(midnight.AddDate(0, 0, -1)):
		return "yesterday"
	case at.Year() != year:
		return "on " + at.Format("Jan 2, 2006")
	}
	return "on " + at.Format("Jan 2")
}

// The shortest stretch of text that holds every word, in the text's own spelling, with the "the" or "my" before it.
func filePhrase(text string, words []string, byteCount int) string {
	if byteCount <= 0 {
		return ""
	}
	tokens := strings.Fields(text)
	if len(words) == 0 {
		return indexCutUtf8(strings.Join(tokens, " "), byteCount)
	}
	folded := make([]string, len(tokens))
	for i, token := range tokens {
		folded[i] = fileFold(token)
	}
	from, to := 0, len(tokens)
	last := map[string]int{}
	for i, token := range folded {
		for _, word := range words {
			if strings.Contains(token, word) {
				last[word] = i
			}
		}
		if len(last) == len(words) {
			first := i
			for _, at := range last {
				first = min(first, at)
			}
			if i+1-first < to-from {
				from, to = first, i+1
			}
		}
	}
	if 0 < from && from < len(tokens) {
		switch folded[from-1] {
		case "a", "an", "the", "my", "our", "your", "his", "her", "their", "its", "this", "that", "these", "those":
			from--
		}
	}
	return indexCutUtf8(strings.Trim(strings.Join(tokens[from:to], " "), ".,;:!?\"'()[]{}"), byteCount)
}

// Why a turn's link gives a file, in one line.
func (self *fileFinder) turnWhy(turn *fileTurn, link *protocol.FileLink, asked bool) string {
	day := fileDay(turn.seconds, self.now)
	in := ""
	if turn.session != "" {
		in = ", in " + turn.session
	}
	agent := turn.session
	if agent == "" {
		agent = "an agent"
	}
	limit := self.settings.ExcerptByteCount
	if link.Who == 1 && link.Kind == 7 {
		return "you opened it " + day + in
	}
	if asked && (link.Who == 1 || link.Kind == 3 || link.Kind == 4) {
		return fmt.Sprintf("you called it %q %s%s", filePhrase(turn.user, self.words, limit), day, in)
	}
	act := ""
	switch link.Kind {
	case 2:
		act = "read"
	case 3, 4:
		act = "wrote"
	case 5:
		act = "moved"
	}
	if act != "" && turn.user != "" {
		words := self.words
		if !asked {
			// The words are the agent's own, so quote how the person's request began.
			words = nil
		}
		return fmt.Sprintf("%s %s it %s when you asked for %q", agent, act, day, filePhrase(turn.user, words, limit))
	}
	if act != "" {
		return fmt.Sprintf("%s %s it %s", agent, act, day)
	}
	return fmt.Sprintf("mentioned in %q %s%s", filePhrase(turn.agent, self.words, limit), day, in)
}

// Lets the passes stop at the files a turn linked.
func (self *fileFinder) mark(id Id) {
	tag := fileNameTag(id)
	self.tags[tag>>6] |= 1 << (tag & 63)
}

// Whether a turn may have linked the file of this print.
func (self *fileFinder) marked(tag uint16) bool {
	return self.tags[tag>>6]&(1<<(tag&63)) != 0
}

// Folds the turns into what they say of each file: the ones whose words match, the names files had, and when each
// was last used. A turn of a tainted run is counted and gives nothing else.
func (self *fileFinder) take(ctx context.Context, turns []*fileTurn, start, end int64) error {
	self.history, self.withheld = map[fileIdentity]*fileRank{}, map[fileIdentity]bool{}
	self.former, self.formerFrom = map[fileIdentity][]string{}, map[fileIdentity]bool{}
	self.uses = map[fileIdentity]*fileUse{}
	if self.patternOnly {
		return nil
	}
	missing := func(text string) bool {
		return slices.ContainsFunc(self.words, func(word string) bool { return !strings.Contains(text, word) })
	}
	for _, turn := range turns {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(turn.links) == 0 {
			continue
		}
		user := fileFold(turn.user)
		asked := 0 < len(self.words) && !missing(user)
		matched := (end == 0 || start <= turn.seconds && turn.seconds < end) &&
			(asked || len(self.words) == 0 && end != 0 || 0 < len(self.words) && !missing(user+" "+fileFold(turn.agent)))
		untrusted := turn.tainted && self.args.Untrusted != "include"
		for _, link := range turn.links {
			id, ok := fileLinkIdentity(link)
			if !ok {
				continue
			}
			if untrusted {
				if matched {
					self.withheld[id] = true
					self.mark(id.id)
				}
				continue
			}
			self.mark(id.id)
			names := []string{link.Path}
			if link.Kind == 5 {
				// A move's link points at the new name and is written as the old one.
				names = append(names, link.Written)
			}
			for _, name := range names {
				if !indexNameAllowed(name) || slices.Contains(self.former[id], name) {
					continue
				}
				self.former[id] = append(self.former[id], name)
				self.formerFrom[id] = self.formerFrom[id] || turn.private
			}
			if (self.person || !turn.private) && (link.Kind == 2 || link.Kind == 3 || link.Kind == 4 || link.Kind == 7) {
				use := self.uses[id]
				if use == nil {
					use = &fileUse{}
					self.uses[id] = use
				}
				use.seconds = max(use.seconds, turn.seconds)
				if link.Who == 1 && link.Kind == 7 {
					use.opened = max(use.opened, turn.seconds)
				}
			}
			if !matched {
				continue
			}
			strength := 1
			if link.Kind == 3 || link.Kind == 4 {
				strength = 2
			}
			if link.Who == 1 && (link.Kind == 1 || link.Kind == 7) {
				strength = 3
			}
			tier := fileTierAgent
			if asked {
				strength += 4
				tier = fileTierPerson
			}
			if held := self.history[id]; held != nil && (held.link > strength || held.link == strength && held.changed >= turn.seconds) {
				continue
			}
			self.history[id] = &fileRank{why: self.turnWhy(turn, link, asked), changed: turn.seconds, link: strength, tier: tier, history: true, private: turn.private}
		}
	}
	return nil
}

// The order of two matches. A file found by its name and by history comes first. Then come the tier, the folder or
// repo the search is made from, the score, the last use, the shorter path, the last change and the strongest link.
// Nothing counts how often a file was used. A file that only an email found is under all of these, the better email
// first, and one that only a stranger's email found is under every other match, whatever the order asked for.
func (self *fileFinder) order(a, b *fileRank) int {
	if self.patternOnly {
		if self.args.Sort == "time" && a.changed != b.changed {
			return cmp.Compare(b.changed, a.changed)
		}
		return filePathOrder(a.prefix+a.name, b.prefix+b.name)
	}
	if order := cmp.Compare(max(fileMailKnown, a.mailRank()), max(fileMailKnown, b.mailRank())); order != 0 {
		return order
	}
	if a.fold != b.fold {
		return cmp.Compare(a.fold, b.fold)
	}
	if self.args.Sort == "time" && a.changed != b.changed {
		return cmp.Compare(b.changed, a.changed)
	}
	if order := cmp.Compare(a.mailRank(), b.mailRank()); order != 0 {
		return order
	}
	if a.mail != nil {
		if order := a.mail.compare(b.mail); order != 0 {
			return order
		}
	}
	first := func(a bool) int {
		if a {
			return -1
		}
		return 1
	}
	if both := a.history && a.nameTier != 0; both != (b.history && b.nameTier != 0) {
		return first(both)
	}
	if a.tier != b.tier {
		return cmp.Compare(b.tier, a.tier)
	}
	if a.own != b.own {
		return first(a.own)
	}
	if a.score != b.score {
		return cmp.Compare(b.score, a.score)
	}
	if a.used != b.used {
		return cmp.Compare(b.used, a.used)
	}
	if order := cmp.Compare(len(a.prefix)+len(a.name), len(b.prefix)+len(b.name)); order != 0 {
		return order
	}
	if a.last != b.last {
		if order := cmp.Compare(self.recency(b.last), self.recency(a.last)); order != 0 {
			return order
		}
	}
	if a.link != b.link {
		return cmp.Compare(b.link, a.link)
	}
	if a.prefix == b.prefix {
		return strings.Compare(a.name, b.name)
	}
	return strings.Compare(a.prefix+a.name, b.prefix+b.name)
}

// What a last change or use of that time is worth now.
func (self *fileFinder) recency(last int64) float64 {
	return math.Pow(1+max(0, self.now.Sub(time.Unix(last, 0)).Hours()/24), self.settings.RecencyPower)
}

// Keeps a copy of rank where it is among the best the caller asked for.
func (self *fileFinder) keep(ranks []*fileRank, rank *fileRank) []*fileRank {
	if self.limit <= len(ranks) && self.order(ranks[len(ranks)-1], rank) <= 0 {
		return ranks
	}
	kept := *rank
	at, _ := slices.BinarySearchFunc(ranks, &kept, self.order)
	ranks = slices.Insert(ranks, at, &kept)
	return ranks[:min(self.limit, len(ranks))]
}

// The match as the list shows it.
func (self *fileFinder) listed(rank *fileRank) *FileFindMatch {
	match := &FileFindMatch{Path: rank.prefix + rank.name, Kind: rank.kind, ChangedSeconds: rank.changed, Folded: rank.fold == fileFoldHidden, candidate: rank.row, scope: rank.scope}
	switch {
	case self.patternOnly:
	case rank.folder != nil:
		match.Why = "ignored folder, " + fileCount(rank.folder.fileCount) + " files, its own name indexed"
	case rank.renamed != "":
		match.Why = "renamed from " + rank.renamed
	case rank.history:
		match.Why = rank.why
	case rank.mail != nil:
		match.Why, match.Mail = rank.mail.why, rank.mail.match
	default:
		match.Why = "name: " + path.Base(rank.name)
		if rank.opened != 0 {
			match.Why += ", you opened it " + fileDay(rank.opened, self.now)
		}
	}
	return match
}

// The best tier any form of the query gives a name.
func fileQueryRank(name string, folded fileNameText, queries []*fileQuery) (int, int) {
	tier, score := 0, 0
	for _, query := range queries {
		if nextTier, nextScore := fileNameRank(name, folded, query); tier < nextTier || tier == nextTier && score < nextScore {
			tier, score = nextTier, nextScore
		}
	}
	return tier, score
}

// A former name as a line shows it: the name alone where only that changed, else its path.
func fileFormerName(former, name string) string {
	if path.Dir(former) == path.Dir(name) {
		return path.Base(former)
	}
	return former
}

// Passes over a stretch of rows. The masks and the text beside them decide for nearly every name.
func (self *fileFinder) pass(ctx context.Context, pass *fileFindPass, part *fileFindPart) error {
	layout := pass.layout
	for at := pass.from; at < pass.to; at++ {
		if at&4095 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		possible := self.patternOnly || self.marked(layout.tags[at])
		for _, query := range pass.queries {
			possible = possible || layout.masks[at]&query.mask == query.mask && query.possible(layout.text(at))
		}
		if possible {
			self.consider(pass, at, part)
		}
	}
	return nil
}

// What a find knows of one name before it is a match.
type fileEvidence struct {
	tier    int
	score   int
	renamed string
	history *fileRank
	use     *fileUse
	private bool
}

// The name now, the names it had, and what the sessions said of the file.
func (self *fileFinder) evidence(pass *fileFindPass, at int, name string, folded fileNameText) fileEvidence {
	file := pass.layout.rows[at].file
	var out fileEvidence
	out.tier, out.score = fileQueryRank(name, folded, pass.queries)
	formers := file.Former
	if self.marked(pass.layout.tags[at]) {
		key := fileIdentity{scope: pass.set.scope, id: file.FileId}
		out.history, out.use = self.history[key], self.uses[key]
		formers = append(slices.Clone(formers), self.former[key]...)
		out.private = out.history != nil && out.history.private
	}
	for place, former := range formers {
		if former == file.Path {
			continue
		}
		if tier, score := fileQueryRank(former, fileFoldName(former), pass.queries); out.tier < tier {
			out.tier, out.score, out.renamed = tier, score, fileFormerName(former, file.Path)
			if len(file.Former) <= place && self.formerFrom[fileIdentity{scope: pass.set.scope, id: file.FileId}] {
				out.private = true
			}
		}
	}
	return out
}

// Ranks one name. A denied, deleted or replaced file is in no set, and so cannot affect the result or its counts.
func (self *fileFinder) consider(pass *fileFindPass, at int, part *fileFindPart) {
	set, row := pass.set, pass.layout.rows[at]
	file, folded := row.file, row.folded
	if pass.layout == set.layouts[0] && set.changed[file.Path] {
		return
	}
	name, below := set.relative(file.Path)
	if !below || self.glob != "" && !harnessGlobMatch(self.glob, name) {
		return
	}
	if set.under != "" && !self.patternOnly {
		folded = fileFoldName(name)
	}
	var folder *fileIgnoredFolder
	if place := pass.layout.inside[at]; 0 <= place && !set.opens(pass.layout.folders[place].row.file.Path) {
		folder = pass.layout.folders[place]
	}
	var found fileEvidence
	var mail *fileMailMatch
	if self.patternOnly {
		if folder != nil && folder.row.file.Path != file.Path {
			return
		}
	} else {
		found = self.evidence(pass, at, name, folded)
		if found.tier == 0 && found.history == nil {
			mail = self.mail[row]
			if mail == nil || mail.withheld {
				if (mail != nil || self.withheld[fileIdentity{scope: set.scope, id: file.FileId}]) && (set.deny == nil || !set.deny(set.prefix+name)) {
					part.withheld++
					// how many there are is something the mail says, too
					part.private = part.private || mail != nil
				}
				return
			}
		}
	}
	if set.deny != nil && set.deny(set.prefix+name) {
		return
	}
	if (file.Tainted || file.Outside) && self.args.Untrusted != "include" {
		part.withheld++
		part.private = part.private || mail != nil
		return
	}
	rank := fileRank{prefix: set.prefix, name: name, kind: file.Kind, changed: file.ChangedSeconds, last: file.ChangedSeconds,
		own: set.own, nameTier: found.tier, tier: found.tier, score: found.score, private: found.private || mail != nil, renamed: found.renamed,
		mail: mail, row: row, scope: set.scope}
	if found.use != nil {
		rank.used, rank.opened = found.use.seconds, found.use.opened
		rank.last = max(rank.last, found.use.seconds)
	}
	if history := found.history; history != nil {
		rank.history, rank.link, rank.tier, rank.why = true, history.link, max(rank.tier, history.tier), history.why
	}
	if !self.patternOnly && folder != nil && found.history == nil && mail == nil {
		shown, ok := set.relative(folder.row.file.Path)
		if !ok {
			return
		}
		// Any match in the folder stands for the folder, once. Its own name is what is indexed.
		rank.fold, rank.folder = fileFoldFolder, folder
		rank.name, rank.kind, rank.changed, rank.row = shown, "folder", folder.row.file.ChangedSeconds, folder.row
		part.folder(self, &rank)
		return
	}
	hidden := !self.patternOnly && (file.Hidden || file.Ignored)
	if hidden {
		rank.fold = fileFoldHidden
	}
	if rank.mailRank() == fileMailDeleted {
		part.deletedCount++
		part.deleted = self.keep(part.deleted, &rank)
		return
	}
	if hidden {
		if file.Hidden {
			part.hidden++
		} else {
			part.ignored++
		}
	}
	part.count++
	part.ranks = self.keep(part.ranks, &rank)
}

// Keeps the best match found in or as a large ignored folder, which is listed once however many there are.
func (self *fileFindPart) folder(finder *fileFinder, rank *fileRank) {
	if self.folders == nil {
		self.folders = map[*fileIgnoredFolder]*fileRank{}
	}
	if held := self.folders[rank.folder]; held == nil || finder.order(rank, held) < 0 {
		kept := *rank
		self.folders[rank.folder] = &kept
	}
}

// The queries for a set. A person can write out a file's whole path, which starts with the set's own.
func (self *fileFinder) setQueries(set *fileNameSet) []*fileQuery {
	prefix := fileFold(set.prefix)
	if prefix == "" {
		return self.queries
	}
	queries := []*fileQuery{}
	for _, query := range self.queries {
		if inside, ok := strings.CutPrefix(query.text, prefix+" "); ok {
			query = newFileQuery(inside)
		}
		queries = append(queries, query)
	}
	return queries
}

// Passes over every set on as many workers as there are processors, and answers one list. The time follows the
// matches: a name whose characters cannot make the query costs one comparison. On a busy device a worker can lose its
// processor for far longer than a find may take, or not have one yet. So no find waits for a worker: once every pass is
// taken, the caller itself makes those that have not ended.
func (self *fileFinder) run(ctx context.Context, sets []*fileNameSet) (*fileFindPart, error) {
	passes := []*fileFindPass{}
	for _, set := range sets {
		queries := self.setQueries(set)
		for _, layout := range set.layouts {
			step := self.settings.PassNameCount
			if step <= 0 {
				step = max(1, len(layout.rows))
			}
			for from := 0; from < len(layout.rows); from += step {
				passes = append(passes, &fileFindPass{set: set, queries: queries, layout: layout, from: from, to: min(from+step, len(layout.rows))})
			}
		}
	}
	end := func(pass *fileFindPass) error {
		part := &fileFindPart{}
		err := self.pass(ctx, pass, part)
		pass.ended.CompareAndSwap(nil, &fileFindEnd{part: part, err: err})
		return err
	}
	var next atomic.Int64
	work := func() {
		for {
			at := int(next.Add(1)) - 1
			if len(passes) <= at || end(passes[at]) != nil {
				return
			}
		}
	}
	for range min(runtime.GOMAXPROCS(0), len(passes)) - 1 {
		go work()
	}
	work()
	all := &fileFindPart{}
	for _, pass := range passes {
		if pass.ended.Load() == nil {
			end(pass)
		}
		ended := pass.ended.Load()
		if ended.err != nil {
			return nil, ended.err
		}
		part := ended.part
		all.count += part.count
		all.withheld += part.withheld
		all.hidden += part.hidden
		all.ignored += part.ignored
		all.deletedCount += part.deletedCount
		all.private = all.private || part.private
		for _, rank := range part.ranks {
			all.ranks = self.keep(all.ranks, rank)
		}
		for _, rank := range part.deleted {
			all.deleted = self.keep(all.deleted, rank)
		}
		for _, rank := range part.folders {
			all.folder(self, rank)
		}
	}
	for _, rank := range all.folders {
		all.count++
		all.ranks = self.keep(all.ranks, rank)
	}
	return all, ctx.Err()
}

// One ranked list over every set of names and what the sessions said of them (§39.11).
func findFileNames(ctx context.Context, args FileFindArgs, settings *FileFindSettings, now time.Time, sets []*fileNameSet, access *fileFindAccess) (*FileFindResult, error) {
	switch {
	case args.Limit < 0:
		return nil, refusalOfMember(errFileFindOptions, "limit", "1 or more")
	case args.Sort != "" && args.Sort != "rank" && args.Sort != "time":
		return nil, refusalOfMember(errFileFindOptions, "sort", "rank or time")
	case args.Untrusted != "" && args.Untrusted != "include" && args.Untrusted != "exclude" && args.Untrusted != "withhold":
		return nil, refusalOfMember(errFileFindOptions, "untrusted", "exclude or include")
	case args.Pattern == "" && strings.TrimSpace(args.Query) == "":
		return nil, refusalSaying(errFileFindOptions, "a search of names needs a pattern, as *.md, or a query, words of the name")
	case settings == nil || settings.ResultCount <= 0 || settings.MaxResultCount <= 0 || args.Untrusted == "include" && !access.untrusted:
		return nil, errFileFindOptions
	}
	finder := &fileFinder{args: args, settings: settings, now: now, glob: args.Pattern, limit: args.Limit,
		patternOnly: strings.TrimSpace(args.Query) == "", person: access.person}
	if finder.limit == 0 {
		finder.limit = settings.ResultCount
		if finder.patternOnly {
			finder.limit = settings.MaxResultCount
		}
	}
	finder.limit = min(finder.limit, settings.MaxResultCount)
	if strings.Contains(finder.glob, "/") && !strings.HasPrefix(finder.glob, "/") && !strings.HasPrefix(finder.glob, "**/") {
		finder.glob = "**/" + finder.glob
	}
	text, start, end := fileDateRange(fileFold(args.Query), now)
	whole := newFileQuery(text)
	finder.words = fileDescribingWords(whole.words)
	finder.queries = []*fileQuery{whole}
	if len(finder.words) != len(whole.words) {
		finder.queries = append(finder.queries, newFileQuery(strings.Join(finder.words, " ")))
	}
	if err := finder.take(ctx, access.turns, start, end); err != nil {
		return nil, err
	}
	finder.mail = access.mail
	for row := range finder.mail {
		finder.mark(row.file.FileId)
	}
	found, err := finder.run(ctx, sets)
	if err != nil {
		return nil, err
	}
	out := &FileFindResult{Files: []*FileFindMatch{}, Hidden: found.hidden, Ignored: found.ignored, Withheld: found.withheld, DeletedCount: found.deletedCount, Private: found.private}
	for index, rank := range found.ranks {
		switch index {
		case 0:
			out.tier, out.lead = uint32(rank.nameTier), rank.nameTier
		case 1:
			out.lead -= rank.tier
		}
		out.linked = out.linked || rank.history
		out.Files = append(out.Files, finder.listed(rank))
		out.Private = out.Private || rank.private
	}
	for _, rank := range found.deleted {
		out.Deleted = append(out.Deleted, finder.listed(rank))
		out.Private = true
	}
	out.Remaining = found.count - len(out.Files)
	return out, nil
}
