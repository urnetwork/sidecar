//go:build !ios_extension

// The flags of ripgrep's a search over refs takes past the ones agents use most (DESIGN-COMPUTE §§32.4 and 32.9): how
// each is read, with ripgrep's own words for a value it refuses.

package sidecar

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The order files are searched in.
type rgArgsSort uint8

const (
	rgArgsSortPath rgArgsSort = iota
	rgArgsSortModified
	rgArgsSortCreated
)

// The lines of a file as patterns, which stand after the patterns given before it.
type rgArgsPatternFile struct {
	path  string
	after int
}

// One --type-add's definition, or the name a --type-clear empties.
type rgArgsTypeChange struct {
	definition string
	clear      bool
	name       string
}

// What the flags past the most used ones ask for. Its zero value asks for nothing.
type rgArgsMore struct {
	// the pattern

	PatternFiles    []rgArgsPatternFile
	LineRegexp      bool
	MultilineDotAll bool
	NoUnicode       bool
	// A line ends in CR LF, or in LF alone.
	Crlf bool
	// A line ends in NUL.
	NullData       bool
	StopOnNonmatch bool
	// A binary file is searched as text, or to its first match as a named one is.
	Text   bool
	Binary bool
	// The encoding of a file with no byte-order mark: empty and "auto" for UTF-8, "none" to read the mark as text too.
	Encoding string

	// the files

	IgnoreCaseGlobs      []string
	GlobsIgnoreCase      bool
	MaxDepth             *uint64
	MaxFileByteCount     *uint64
	NoIgnoreDot          bool
	NoIgnoreParent       bool
	NoIgnoreVcs          bool
	NoIgnoreFiles        bool
	NoRequireGit         bool
	FollowLinks          bool
	IgnoreFiles          []string
	IgnoreFileIgnoreCase bool
	TypeChanges          []rgArgsTypeChange
	ListTypes            bool
	// How often -u was given: no ignore files, hidden files too, binary files too.
	UnrestrictedCount int

	// the output

	ContextSeparator      *string
	NoContextSeparator    bool
	FieldContextSeparator *string
	FieldMatchSeparator   *string
	Heading               bool
	MaxColumnCount        uint64
	MaxColumnsPreview     bool
	// A NUL ends each path, in place of what follows it.
	Null          bool
	PathSeparator string
	Passthru      bool
	Quiet         bool
	Replace       *string
	Sort          rgArgsSort
	SortReverse   bool
	Trim          bool
	Vimgrep       bool
	IncludeZero   bool
	Stats         bool
	// -q beside --json, which leaves the summary's object alone.
	quietJson bool
}

// The spellings of those flags. A flag that only turns another off is here too where the two change nothing else.
var rgArgsMoreFlags = []rgArgsFlag{
	{short: "-f", long: "--file", value: "PATTERNFILE"},
	{short: "-x", long: "--line-regexp"},
	{long: "--multiline-dotall"},
	{long: "--no-unicode"},
	{long: "--crlf"},
	{long: "--null-data"},
	{long: "--stop-on-nonmatch"},
	{short: "-a", long: "--text"},
	{long: "--binary"},
	{short: "-E", long: "--encoding", value: "ENCODING"},
	{long: "--iglob", value: "GLOB"},
	{long: "--glob-case-insensitive"},
	{short: "-d", long: "--max-depth", value: "NUM"},
	{long: "--max-filesize", value: "NUM+SUFFIX?"},
	{long: "--no-ignore-dot"},
	{long: "--no-ignore-exclude"},
	{long: "--no-ignore-files"},
	{long: "--no-ignore-global"},
	{long: "--no-ignore-parent"},
	{long: "--no-ignore-vcs"},
	{long: "--ignore-file", value: "PATH"},
	{long: "--ignore-file-case-insensitive"},
	{long: "--no-require-git"},
	{short: "-L", long: "--follow"},
	{long: "--type-add", value: "TYPESPEC"},
	{long: "--type-clear", value: "TYPE"},
	{long: "--type-list"},
	{short: "-u", long: "--unrestricted"},
	{long: "--context-separator", value: "SEPARATOR"},
	{long: "--no-context-separator"},
	{long: "--field-context-separator", value: "SEPARATOR"},
	{long: "--field-match-separator", value: "SEPARATOR"},
	{long: "--heading"},
	{short: "-M", long: "--max-columns", value: "NUM"},
	{long: "--max-columns-preview"},
	{short: "-0", long: "--null"},
	{long: "--path-separator", value: "SEPARATOR"},
	{long: "--passthru"},
	{short: "-p", long: "--pretty"},
	{short: "-q", long: "--quiet"},
	{short: "-r", long: "--replace", value: "REPLACEMENT"},
	{long: "--sortr", value: "SORTBY"},
	{long: "--trim"},
	{long: "--vimgrep"},
	{long: "--include-zero"},
	{long: "--stats"},
}

// Adds these flags, by both their names, to the ones a search over refs takes.
func init() {
	for _, flag := range rgArgsMoreFlags {
		rgEvsOutputFlags[flag.long] = flag
		if flag.short != "" {
			rgEvsOutputFlags[flag.short] = flag
		}
	}
}

// Reads one of those flags; false for a flag that is none of them.
func (self *rgArgsParser) applyMore(flag rgArgsFlag, name string, value string) (bool, error) {
	args := &self.args
	invalidValue := func(reason string) (bool, error) {
		return true, &rgArgsError{Flag: name, message: fmt.Sprintf("rg: error parsing flag %s: %s", name, reason)}
	}
	switch flag.long {
	case "--file":
		if value == "-" {
			return invalidValue("standard input is unavailable")
		}
		args.PatternFiles = append(args.PatternFiles, rgArgsPatternFile{path: value, after: len(args.Patterns)})
	case "--line-regexp":
		args.LineRegexp, args.WordRegexp = true, false
	case "--multiline-dotall":
		args.MultilineDotAll = true
	case "--no-unicode":
		args.NoUnicode = true
	case "--crlf":
		args.Crlf, args.NullData = true, false
	case "--null-data":
		args.Crlf, args.NullData = false, true
	case "--stop-on-nonmatch":
		args.StopOnNonmatch, args.Multiline = true, false
	case "--text":
		args.Text, args.Binary = true, false
	case "--binary":
		args.Text, args.Binary = false, true
	case "--encoding":
		if _, err := rgEncodingOf(value); err != nil {
			return invalidValue(err.Error())
		}
		args.Encoding = value
	case "--iglob":
		args.IgnoreCaseGlobs = append(args.IgnoreCaseGlobs, value)
	case "--glob-case-insensitive":
		args.GlobsIgnoreCase = true
	case "--max-depth", "--max-columns":
		count, reason := rgArgsParseCount(value)
		if reason != "" {
			return invalidValue("value is not a valid number: " + reason)
		}
		if flag.long == "--max-depth" {
			args.MaxDepth = &count
		} else {
			args.MaxColumnCount = count
		}
	case "--max-filesize":
		count, ok := rgArgsParseReadSize(value)
		if !ok && (value == "" || strings.Trim(strings.TrimRight(value, "KMG"), "0") != "") {
			return invalidValue(fmt.Sprintf("invalid size: invalid format for size '%s', which should be a non-empty sequence of digits followed by an optional 'K', 'M' or 'G' suffix", value))
		}
		args.MaxFileByteCount = &count
	case "--no-ignore-dot":
		args.NoIgnoreDot = true
	case "--no-ignore-parent":
		args.NoIgnoreParent = true
	case "--no-ignore-vcs":
		args.NoIgnoreVcs = true
	case "--no-ignore-files":
		args.NoIgnoreFiles = true
	case "--no-ignore-exclude", "--no-ignore-global":
		// a search over refs reads neither file
	case "--ignore-file":
		args.IgnoreFiles = append(args.IgnoreFiles, value)
	case "--ignore-file-case-insensitive":
		args.IgnoreFileIgnoreCase = true
	case "--follow":
		args.FollowLinks = true
	case "--no-require-git":
		args.NoRequireGit = true
	case "--type-add":
		args.TypeChanges = append(args.TypeChanges, rgArgsTypeChange{definition: value})
	case "--type-clear":
		args.TypeChanges = append(args.TypeChanges, rgArgsTypeChange{clear: true, name: value})
	case "--type-list":
		args.ListTypes = true
	case "--unrestricted":
		args.UnrestrictedCount += 1
		switch args.UnrestrictedCount {
		case 1:
			args.NoIgnore = true
		case 2:
			args.Hidden = true
		case 3:
			args.Text, args.Binary = false, true
		default:
			return invalidValue("flag can only be repeated up to 3 times")
		}
	case "--context-separator":
		separator := rgArgsUnescape(value)
		args.ContextSeparator, args.NoContextSeparator = &separator, false
	case "--no-context-separator":
		args.NoContextSeparator = true
	case "--field-context-separator":
		separator := rgArgsUnescape(value)
		args.FieldContextSeparator = &separator
	case "--field-match-separator":
		separator := rgArgsUnescape(value)
		args.FieldMatchSeparator = &separator
	case "--heading":
		args.Heading = true
	case "--max-columns-preview":
		args.MaxColumnsPreview = true
	case "--null":
		args.Null = true
	case "--path-separator":
		separator := rgArgsUnescape(value)
		if 1 < len(separator) {
			return invalidValue(fmt.Sprintf("A path separator must be exactly one byte, but the given separator is %d bytes: %s\n"+
				"In some shells on Windows '/' is automatically expanded. Use '//' instead.", len(separator), value))
		}
		args.PathSeparator = separator
	case "--passthru":
		args.Passthru = true
		self.contextLineCount, self.hasBeforeContext, self.hasAfterContext = 0, false, false
		args.BeforeContextLineCount, args.AfterContextLineCount = 0, 0
	case "--pretty":
		// no color, which a tool's text has none of
		args.Heading, args.LineNumber, self.noLineNumber = true, true, false
	case "--quiet":
		args.Quiet = true
	case "--replace":
		args.Replace = &value
	case "--sort", "--sortr":
		args.SortReverse = flag.long == "--sortr" && value != "none"
		switch value {
		case "none", "path":
			args.Sort = rgArgsSortPath
		case "modified":
			args.Sort = rgArgsSortModified
		case "created":
			args.Sort = rgArgsSortCreated
		case "accessed":
			// evs keeps no reader's time
			return true, rgArgsRefuseFlag(name, value)
		default:
			return invalidValue(fmt.Sprintf("choice '%s' is unrecognized", value))
		}
	case "--trim":
		args.Trim = true
	case "--vimgrep":
		args.Vimgrep = true
	case "--include-zero":
		args.IncludeZero = true
	case "--stats":
		args.Stats = true
	default:
		return false, nil
	}
	return true, nil
}

// Settles what the flags together ask for, once all are read.
func (self *rgArgsParser) settleMore() {
	args := &self.args
	if args.Vimgrep {
		args.Heading = false
		args.Column = true
		args.LineNumber = !self.noLineNumber
		args.WithFilename = !args.NoFilename
	}
	if args.Passthru {
		args.BeforeContextLineCount, args.AfterContextLineCount = 0, 0
	}
	if args.Quiet {
		// one match settles the status, unless the counts are asked for too
		switch args.Mode {
		case rgArgsModeJson:
			args.quietJson, args.Stats = true, true
			args.Mode = rgArgsModeFilesWithMatches
		case rgArgsModeLines, rgArgsModeCount:
			args.Mode = rgArgsModeFilesWithMatches
		}
	}
}

// Whether the output needs the printer that knows every flag (rg_print_text.go), which also checks a line for hidden
// values before it prints a part of one, as -o does. The others print whole lines and keep the one the search has had,
// which holds less of a line at a time.
func (self *rgArgs) needsTextPrinter() bool {
	return self.Mode == rgArgsModeLines && (self.Column || self.ByteOffset && self.Multiline || self.Crlf || self.NullData || self.ContextSeparator != nil || self.NoContextSeparator ||
		self.FieldContextSeparator != nil || self.FieldMatchSeparator != nil || self.Heading || self.MaxColumnCount != 0 || self.Null ||
		self.PathSeparator != "" || self.OnlyMatching || self.Passthru || self.Replace != nil || self.Trim || self.Vimgrep || self.Stats)
}

// Whether every file must be read, since the output tells of more than the lines that match, or the index read the
// files' text in another encoding than this search does.
func (self *rgArgs) readsEveryFile() bool {
	return self.Passthru || self.Stats || self.Encoding != "" && self.Encoding != "auto"
}

// Whether the walk itself must read the ignore files, since the names index knows only what all of them together leave out.
func (self *rgArgs) choosesIgnores() bool {
	return !self.NoIgnore && (self.NoIgnoreDot || self.NoIgnoreVcs || self.NoIgnoreParent || self.NoRequireGit || self.IgnoreFileIgnoreCase)
}

// Whether the files are searched in another order than the walk finds them in.
func (self *rgArgs) sortsFiles() bool {
	return self.Sort != rgArgsSortPath || self.SortReverse
}

// What ends a line of output.
func (self *rgArgs) lineTerminator() string {
	switch {
	case self.NullData:
		return "\x00"
	case self.Crlf:
		return "\r\n"
	}
	return "\n"
}

// A path as --path-separator asks for it.
func (self *rgArgs) shownPath(path string) string {
	if self.PathSeparator == "" {
		return path
	}
	return strings.ReplaceAll(path, "/", self.PathSeparator)
}

// Reads the escapes a separator may hold: \n, \r, \t, \0, \\ and \xNN. Anything else stands as it is.
func rgArgsUnescape(text string) string {
	unescaped := []byte{}
	for index := 0; index < len(text); {
		if text[index] == '\\' && index+1 < len(text) {
			plain, width := byte(0), 2
			switch text[index+1] {
			case 'n':
				plain = '\n'
			case 'r':
				plain = '\r'
			case 't':
				plain = '\t'
			case '0':
			case '\\':
				plain = '\\'
			case 'x':
				width = 0
				if index+4 <= len(text) {
					if value, err := strconv.ParseUint(text[index+2:index+4], 16, 8); err == nil {
						plain, width = byte(value), 4
					}
				}
			default:
				width = 0
			}
			if width != 0 {
				unescaped = append(unescaped, plain)
				index += width
				continue
			}
		}
		_, width := utf8.DecodeRuneInString(text[index:])
		unescaped = append(unescaped, text[index:index+width]...)
		index += width
	}
	return string(unescaped)
}

// The file types with the changes of --type-add and --type-clear, by name.
func rgTypeGlobs(changes []rgArgsTypeChange) (map[string][]string, error) {
	definitions, err := rgDefaultTypeDefinitions()
	if err != nil {
		return nil, err
	}
	globs := map[string][]string{}
	for _, definition := range definitions {
		for _, name := range definition.Names {
			globs[name] = definition.Globs
		}
	}
	invalid := fmt.Errorf("invalid definition (format is type:glob, e.g., html:*.html)")
	for _, change := range changes {
		if change.clear {
			delete(globs, change.name)
			continue
		}
		parts := strings.Split(change.definition, ":")
		name := parts[0]
		if name == "" || name == "all" || strings.ContainsFunc(name, func(r rune) bool {
			return !('0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || 0x7f < r && rgUnicodeIsWord(r))
		}) {
			return nil, invalid
		}
		switch {
		case len(parts) == 2 && parts[1] != "":
			globs[name] = append(slices.Clone(globs[name]), parts[1])
		case len(parts) == 3 && parts[1] == "include" && parts[2] != "":
			for _, included := range strings.Split(parts[2], ",") {
				if _, ok := globs[included]; !ok {
					return nil, invalid
				}
				globs[name] = append(slices.Clone(globs[name]), globs[included]...)
			}
		default:
			return nil, invalid
		}
	}
	return globs, nil
}

// What --type-list prints.
func rgTypeListText(globs map[string][]string) string {
	text := strings.Builder{}
	for _, name := range slices.Sorted(maps.Keys(globs)) {
		text.WriteString(name + ": " + strings.Join(slices.Sorted(slices.Values(globs[name])), ", ") + "\n")
	}
	return text.String()
}
