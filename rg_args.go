//go:build !ios_extension

// The bundled rg's M11 argument parser (DESIGN-COMPUTE §§32.4 and 32.9). It consumes the words after rg
// and leaves path resolution, pattern compilation, and search to their callers.

package sidecar

import (
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The work allowed while parsing argv, before a search can open any resources.
type rgArgsSettings struct {
	MaxArgCount     int
	MaxArgByteCount int
	// The patterns the files of -f may hold, all together (§32.4).
	MaxFilePatternCount int
}

// Accepts command lines up to these bounds on every leg.
func defaultRgArgsSettings() rgArgsSettings {
	return rgArgsSettings{
		MaxArgCount:         4096,
		MaxArgByteCount:     1024 * 1024,
		MaxFilePatternCount: 100,
	}
}

// Which case rule applies to every pattern.
type rgArgsCase uint8

const (
	rgArgsCaseSensitive rgArgsCase = iota
	rgArgsCaseInsensitive
	rgArgsCaseSmart
)

// Which results the command requests. The last mode option determines the mode.
type rgArgsMode uint8

const (
	rgArgsModeLines rgArgsMode = iota
	rgArgsModeCount
	rgArgsModeFilesWithMatches
	rgArgsModeFilesWithoutMatch
	rgArgsModeFiles
	// Whole lines as one JSON object each, which only a search over refs prints.
	rgArgsModeJson
)

// A file-type selection or exclusion, with the name still to be resolved.
type rgArgsTypeFilter struct {
	Name    string
	Exclude bool
}

// The search request. A missing path list leaves selection of the default root to the caller.
type rgArgs struct {
	Patterns    []string
	Paths       []string
	Globs       []string
	TypeFilters []rgArgsTypeFilter
	Case        rgArgsCase
	Mode        rgArgsMode

	FixedStrings bool
	WordRegexp   bool
	InvertMatch  bool
	Multiline    bool
	// A nil count is unrestricted by -m. An explicit zero searches nothing.
	MaxCount *uint64

	BeforeContextLineCount uint64
	AfterContextLineCount  uint64
	LineNumber             bool
	Column                 bool
	ByteOffset             bool
	WithFilename           bool
	NoFilename             bool
	OnlyMatching           bool
	Hidden                 bool
	NoIgnore               bool

	// A nonzero value requests a device read budget, which the search must check against its own limit.
	MaxReadByteCount uint64
	// Requests untrusted results. Search must persist taint before reading them.
	IncludeUntrusted bool

	rgArgsMore
}

// A successful display request has no search request and exits with status zero.
type rgArgsDisplay uint8

const (
	rgArgsDisplayNone rgArgsDisplay = iota
	rgArgsDisplayShortHelp
	rgArgsDisplayLongHelp
	rgArgsDisplayVersion
)

const rgArgsReferenceVersion = "15.2.0"

// An argv diagnostic distinguishes invalid use, an unsupported option and the two deferred option groups.
type rgArgsErrorKind uint8

const (
	rgArgsErrorUsage rgArgsErrorKind = iota
	rgArgsErrorUnsupported
	rgArgsErrorDeferred
	rgArgsErrorDeferredNoOp
)

// A diagnostic for stderr, before matching or opening any files.
type rgArgsError struct {
	Kind    rgArgsErrorKind
	Flag    string
	message string
}

// The diagnostic text without its final newline.
func (self *rgArgsError) Error() string {
	return self.message
}

// A parse failure has ripgrep's usage-error exit status.
func (self *rgArgsError) ExitCode() int {
	return 2
}

// The flag spellings for the M11 surface.
type rgArgsFlag struct {
	short string
	long  string
	value string
}

var rgArgsFlags = []rgArgsFlag{
	{short: "-e", long: "--regexp", value: "PATTERN"},
	{short: "-F", long: "--fixed-strings"},
	{short: "-i", long: "--ignore-case"},
	{short: "-S", long: "--smart-case"},
	{short: "-w", long: "--word-regexp"},
	{short: "-v", long: "--invert-match"},
	{short: "-m", long: "--max-count", value: "NUM"},
	{short: "-U", long: "--multiline"},
	{short: "-g", long: "--glob", value: "GLOB"},
	{short: "-t", long: "--type", value: "TYPE"},
	{short: "-T", long: "--type-not", value: "TYPE"},
	{short: "-A", long: "--after-context", value: "NUM"},
	{short: "-B", long: "--before-context", value: "NUM"},
	{short: "-C", long: "--context", value: "NUM"},
	{short: "-n", long: "--line-number"},
	{short: "-o", long: "--only-matching"},
	{short: "-l", long: "--files-with-matches"},
	{short: "-c", long: "--count"},
	{long: "--files"},
	{long: "--files-without-match"},
	{short: "-.", long: "--hidden"},
	{long: "--no-ignore"},
	{long: "--ur-max-read", value: "SIZE"},
	{long: "--ur-untrusted", value: "include"},
	{short: "-h", long: "--help"},
	{short: "-V", long: "--version"},
}

var rgArgsFlagByName = func() map[string]rgArgsFlag {
	flags := make(map[string]rgArgsFlag, 2*len(rgArgsFlags))
	for _, flag := range rgArgsFlags {
		if flag.short != "" {
			flags[flag.short] = flag
		}
		flags[flag.long] = flag
	}
	return flags
}()

// The EVS command serves these pipe formats in addition to the
// staged workspace grammar, with §32.4's accepted no-ops and the forms that name what its output already is. Reuse the same argv scanner for clusters,
// option values, literal patterns and the end-of-options delimiter.
var rgEvsOutputFlags = map[string]rgArgsFlag{
	"--column":        {long: "--column"},
	"-b":              {short: "-b", long: "--byte-offset"},
	"--byte-offset":   {short: "-b", long: "--byte-offset"},
	"-H":              {short: "-H", long: "--with-filename"},
	"--with-filename": {short: "-H", long: "--with-filename"},
	"-I":              {short: "-I", long: "--no-filename"},
	"--no-filename":   {short: "-I", long: "--no-filename"},
	"--count-matches": {long: "--count-matches"},
	"--json":          {long: "--json"},

	"-s":               {short: "-s", long: "--case-sensitive"},
	"--case-sensitive": {short: "-s", long: "--case-sensitive"},
	"-N":               {short: "-N", long: "--no-line-number"},
	"--no-line-number": {short: "-N", long: "--no-line-number"},
	"--no-heading":     {long: "--no-heading"},
	"--color":          {long: "--color", value: "never"},
	"--sort":           {long: "--sort", value: "SORTBY"},
	"--engine":         {long: "--engine", value: "default"},

	"-j":                   {short: "-j", long: "--threads", value: "NUM"},
	"--threads":            {short: "-j", long: "--threads", value: "NUM"},
	"--mmap":               {long: "--mmap"},
	"--no-mmap":            {long: "--no-mmap"},
	"--line-buffered":      {long: "--line-buffered"},
	"--block-buffered":     {long: "--block-buffered"},
	"--no-config":          {long: "--no-config"},
	"--no-messages":        {long: "--no-messages"},
	"--no-ignore-messages": {long: "--no-ignore-messages"},
	"--one-file-system":    {long: "--one-file-system"},
	"--dfa-size-limit":     {long: "--dfa-size-limit", value: "SIZE"},
	"--regex-size-limit":   {long: "--regex-size-limit", value: "SIZE"},
}

// The short and long option forms in unsupported-option diagnostics.
func (self rgArgsFlag) usage() string {
	usage := self.long
	if self.value != "" {
		usage += "=" + self.value
	}
	if self.short != "" {
		usage = self.short + ", " + usage
	}
	return usage
}

// The help bodies come from the verified ripgrep 15.2.0 release, filtered to the M11 flags.
// See third_party/ripgrep-help/URNETWORK.md for the archive and capture checksums.
//
//go:embed rg_help_short.txt
var rgArgsShortHelp string

//go:embed rg_help_long.txt
var rgArgsLongHelp string

// Formats a display request with the caller's release.
func (self rgArgsDisplay) text(release string) string {
	version := "ripgrep " + rgArgsReferenceVersion + " (ur rg " + release + ")\n"
	switch self {
	case rgArgsDisplayShortHelp:
		return version + rgArgsShortHelp
	case rgArgsDisplayLongHelp:
		return version + rgArgsLongHelp
	case rgArgsDisplayVersion:
		return version
	default:
		return ""
	}
}

// Retains the M13a and compatibility-only entries in §32.4 without enabling them in M11.
// The value matters for options that also have explicitly refused forms.
func rgArgsFlagAvailability(name string, value string) rgArgsErrorKind {
	switch name {
	case "-j", "--threads", "--mmap", "--no-mmap", "--line-buffered", "--block-buffered", "--no-config",
		"--no-messages", "--no-ignore-messages", "--one-file-system", "--dfa-size-limit", "--regex-size-limit":
		return rgArgsErrorDeferredNoOp
	case "-f", "--file", "-s", "--case-sensitive", "-x", "--line-regexp", "--multiline-dotall", "--no-unicode",
		"--crlf", "--null-data", "--stop-on-nonmatch", "-a", "--text", "--binary", "-E", "--encoding",
		"--iglob", "--glob-case-insensitive", "-d", "--max-depth", "--max-filesize", "--no-ignore-dot",
		"--no-ignore-exclude", "--no-ignore-files", "--no-ignore-global", "--no-ignore-parent", "--no-ignore-vcs",
		"--ignore-file", "--ignore-file-case-insensitive", "--no-require-git", "--type-add", "--type-clear",
		"--type-list", "-u", "--unrestricted", "-L", "--follow", "-b", "--byte-offset", "--column",
		"--context-separator", "--field-context-separator", "--field-match-separator", "--heading", "--no-heading",
		"-N", "--no-line-number", "-M", "--max-columns", "--max-columns-preview", "-0", "--null", "--path-separator",
		"--passthru", "-p", "--pretty", "-q", "--quiet", "-r", "--replace", "--trim", "--vimgrep", "-H",
		"--with-filename", "-I", "--no-filename", "--include-zero", "--count-matches", "--json", "--stats":
		return rgArgsErrorDeferred
	case "--engine":
		if value == "default" {
			return rgArgsErrorDeferred
		}
	case "--color":
		if value == "never" {
			return rgArgsErrorDeferred
		}
	case "--sort", "--sortr":
		switch value {
		case "none", "path", "modified", "created":
			return rgArgsErrorDeferred
		}
	}
	return rgArgsErrorUnsupported
}

// An unsupported flag names the active alternatives, never the operands it would have consumed.
func rgArgsRefuseFlag(name string, value string) *rgArgsError {
	displayName := name
	if strings.ContainsFunc(name, unicode.IsControl) {
		displayName = strconv.Quote(name)
	}
	var text strings.Builder
	fmt.Fprintf(&text, "not supported by ur rg: %s; supported: PATTERN, --", displayName)
	for _, flag := range rgArgsFlags {
		text.WriteString(", ")
		text.WriteString(flag.usage())
	}
	return &rgArgsError{Kind: rgArgsFlagAvailability(name, value), Flag: name, message: text.String()}
}

// A refused flag of a search over ur:// paths, with every flag that one takes.
func rgEvsRefusal(name string) string {
	text := strings.Builder{}
	text.WriteString(rgArgsRefuseFlag(name, "").message)
	for _, flag := range rgEvsFlagList() {
		text.WriteString(", ")
		text.WriteString(flag.usage())
	}
	return text.String()
}

// The flags of a search over ur:// paths past the ones every search takes, each once, by its long name.
func rgEvsFlagList() []rgArgsFlag {
	flags := []rgArgsFlag{}
	for _, name := range slices.Sorted(maps.Keys(rgEvsOutputFlags)) {
		if flag := rgEvsOutputFlags[name]; flag.long == name {
			flags = append(flags, flag)
		}
	}
	return flags
}

// The same flags as lines of a help text.
func rgEvsHelp() string {
	text := strings.Builder{}
	for _, flag := range rgEvsFlagList() {
		text.WriteString("  " + flag.usage() + "\n")
	}
	return text.String()
}

// Reads ripgrep's unsigned decimal counts, including a leading plus and the full 64-bit range.
func rgArgsParseCount(value string) (uint64, string) {
	if value == "" {
		return 0, "cannot parse integer from empty string"
	}
	count, err := strconv.ParseUint(strings.TrimPrefix(value, "+"), 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		return 0, "number too large to fit in target type"
	}
	if err != nil {
		return 0, "invalid digit found in string"
	}
	return count, ""
}

// Reads a positive byte count with ripgrep's binary K, M and G suffixes.
func rgArgsParseReadSize(value string) (uint64, bool) {
	multiplier := uint64(1)
	switch {
	case strings.HasSuffix(value, "K"):
		value, multiplier = strings.TrimSuffix(value, "K"), 1024
	case strings.HasSuffix(value, "M"):
		value, multiplier = strings.TrimSuffix(value, "M"), 1024*1024
	case strings.HasSuffix(value, "G"):
		value, multiplier = strings.TrimSuffix(value, "G"), 1024*1024*1024
	}
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil || number == 0 || math.MaxUint64/multiplier < number {
		return 0, false
	}
	return number * multiplier, true
}

// Accumulates the selected options before the mode determines how to read positionals.
type rgArgsParser struct {
	args             rgArgs
	display          rgArgsDisplay
	contextLineCount uint64
	hasBeforeContext bool
	hasAfterContext  bool
	countMatches     bool
	// -N was given last, which a --column does not undo.
	noLineNumber bool
}

// Applies a supported flag. The original spelling is retained for diagnostics and help length.
func (self *rgArgsParser) apply(flag rgArgsFlag, name string, value string) error {
	invalidValue := func(reason string) error {
		return &rgArgsError{Flag: name, message: fmt.Sprintf("rg: error parsing flag %s: %s", name, reason)}
	}
	if flag.value != "" && !utf8.ValidString(value) {
		return invalidValue("value is not valid UTF-8")
	}
	if taken, err := self.applyMore(flag, name, value); taken {
		return err
	}
	switch flag.long {
	case "--regexp":
		self.args.Patterns = append(self.args.Patterns, value)
	case "--fixed-strings":
		self.args.FixedStrings = true
	case "--ignore-case":
		self.args.Case = rgArgsCaseInsensitive
	case "--smart-case":
		self.args.Case = rgArgsCaseSmart
	case "--word-regexp":
		self.args.WordRegexp, self.args.LineRegexp = true, false
	case "--invert-match":
		self.args.InvertMatch = true
	case "--multiline":
		self.args.Multiline, self.args.StopOnNonmatch = true, false
	case "--glob":
		self.args.Globs = append(self.args.Globs, value)
	case "--type", "--type-not":
		self.args.TypeFilters = append(self.args.TypeFilters, rgArgsTypeFilter{Name: value, Exclude: flag.long == "--type-not"})
	case "--max-count", "--after-context", "--before-context", "--context":
		count, reason := rgArgsParseCount(value)
		if reason != "" {
			return invalidValue("value is not a valid number: " + reason)
		}
		if flag.long != "--max-count" {
			self.args.Passthru = false
		}
		switch flag.long {
		case "--max-count":
			self.args.MaxCount = &count
		case "--after-context":
			self.args.AfterContextLineCount = count
			self.hasAfterContext = true
		case "--before-context":
			self.args.BeforeContextLineCount = count
			self.hasBeforeContext = true
		case "--context":
			self.contextLineCount = count
		}
	case "--column":
		self.args.Column = true
	case "--byte-offset":
		self.args.ByteOffset = true
	case "--with-filename", "--no-filename":
		self.args.WithFilename = flag.long == "--with-filename"
		self.args.NoFilename = !self.args.WithFilename
	case "--line-number", "--no-line-number":
		self.noLineNumber = flag.long == "--no-line-number"
		self.args.LineNumber = !self.noLineNumber
	case "--case-sensitive":
		self.args.Case = rgArgsCaseSensitive
	case "--color", "--engine":
		if value != flag.value {
			return rgArgsRefuseFlag(name, value)
		}
	case "--threads":
		if _, reason := rgArgsParseCount(value); reason != "" {
			return invalidValue("value is not a valid number: " + reason)
		}
	case "--dfa-size-limit", "--regex-size-limit":
		// 0 is a size to ripgrep
		if _, ok := rgArgsParseReadSize(value); !ok && strings.Trim(value, "0") != "" {
			return invalidValue("invalid size")
		}
	case "--no-heading":
		self.args.Heading = false
	case "--mmap", "--no-mmap", "--line-buffered", "--block-buffered", "--no-config", "--no-messages",
		"--no-ignore-messages", "--one-file-system":
	case "--only-matching":
		self.args.OnlyMatching = true
	case "--files":
		self.args.Mode = rgArgsModeFiles
	case "--files-with-matches":
		self.args.Mode = rgArgsModeFilesWithMatches
	case "--files-without-match":
		self.args.Mode = rgArgsModeFilesWithoutMatch
	case "--json":
		self.args.Mode = rgArgsModeJson
	case "--count", "--count-matches":
		self.args.Mode = rgArgsModeCount
		self.countMatches = flag.long == "--count-matches"
	case "--hidden":
		self.args.Hidden = true
	case "--no-ignore":
		self.args.NoIgnore = true
	case "--ur-max-read":
		count, ok := rgArgsParseReadSize(value)
		if !ok {
			return invalidValue("expected a positive byte count with an optional K, M or G suffix")
		}
		self.args.MaxReadByteCount = count
	case "--ur-untrusted":
		if value != "include" {
			return invalidValue("expected include")
		}
		self.args.IncludeUntrusted = true
	case "--help":
		self.display = rgArgsDisplayLongHelp
		if name == "-h" {
			self.display = rgArgsDisplayShortHelp
		}
	case "--version":
		self.display = rgArgsDisplayVersion
	default:
		return rgArgsRefuseFlag(name, value)
	}
	return nil
}

// Parses ripgrep's exact option names, long values and short clusters. Each success produces
// either a request or a display. A usage error or refusal produces neither.
func rgParseArgs(argv []string, settings rgArgsSettings) (*rgArgs, rgArgsDisplay, error) {
	return rgParseOperandArgs(argv, settings, false)
}

// The full command preflights EVS output flags, then checks the actual
// operands before granting them to a workspace or an EVS search.
func rgParseOperandArgs(argv []string, settings rgArgsSettings, evsOutput bool) (*rgArgs, rgArgsDisplay, error) {
	if settings.MaxArgCount < len(argv) {
		return nil, rgArgsDisplayNone, &rgArgsError{message: fmt.Sprintf("rg: too many arguments (maximum %d)", settings.MaxArgCount)}
	}
	remaining := settings.MaxArgByteCount
	for _, arg := range argv {
		if remaining < len(arg) {
			return nil, rgArgsDisplayNone, &rgArgsError{message: fmt.Sprintf("rg: arguments exceed %d bytes", settings.MaxArgByteCount)}
		}
		remaining -= len(arg)
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, rgArgsDisplayNone, &rgArgsError{message: "rg: an argument contains a null byte"}
		}
	}

	var parser rgArgsParser
	var positionals []string
	index := 0
	lookup := func(name string) (rgArgsFlag, bool) {
		flag, found := rgArgsFlagByName[name]
		if !found && evsOutput {
			flag, found = rgEvsOutputFlags[name]
		}
		return flag, found
	}
	takeFlag := func(name string, flag rgArgsFlag, found bool, value string, attached bool) error {
		if !found {
			if !attached && index+1 < len(argv) {
				value = argv[index+1]
			}
			return rgArgsRefuseFlag(name, value)
		}
		if flag.value == "" && attached {
			message := fmt.Sprintf("rg: invalid CLI arguments: unexpected argument for option '%s': %q", name, value)
			return &rgArgsError{Flag: name, message: message}
		}
		if flag.value != "" && !attached {
			if len(argv) <= index+1 {
				message := fmt.Sprintf("rg: missing value for flag %s: missing argument for option '%s'", name, name)
				return &rgArgsError{Flag: name, message: message}
			}
			index++
			value = argv[index]
		}
		return parser.apply(flag, name, value)
	}

arguments:
	for ; index < len(argv); index++ {
		arg := argv[index]
		switch {
		case arg == "--":
			positionals = append(positionals, argv[index+1:]...)
			break arguments
		case strings.HasPrefix(arg, "--"):
			name, value, attached := strings.Cut(arg, "=")
			flag, found := lookup(name)
			if err := takeFlag(name, flag, found, value, attached); err != nil {
				return nil, rgArgsDisplayNone, err
			}
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			positionals = append(positionals, arg)
		default:
			cluster := arg[1:]
			for cluster != "" {
				letter, size := utf8.DecodeRuneInString(cluster)
				name := "-" + string(letter)
				cluster = cluster[size:]
				flag, found := lookup(name)
				value, attached := strings.CutPrefix(cluster, "=")
				if attached || flag.value != "" && cluster != "" {
					cluster, attached = "", true
				}
				if err := takeFlag(name, flag, found, value, attached); err != nil {
					return nil, rgArgsDisplayNone, err
				}
			}
		}
	}

	if parser.display != rgArgsDisplayNone {
		return nil, parser.display, nil
	}
	parser.args.LineNumber = parser.args.LineNumber || parser.args.Column && !parser.noLineNumber
	if parser.args.Mode == rgArgsModeFiles || parser.args.ListTypes {
		parser.args.Patterns, parser.args.PatternFiles = nil, nil
	} else if len(parser.args.Patterns) == 0 && len(parser.args.PatternFiles) == 0 {
		if len(positionals) == 0 {
			return nil, rgArgsDisplayNone, &rgArgsError{message: "rg: ripgrep requires at least one pattern to execute a search"}
		}
		pattern := positionals[0]
		if !utf8.ValidString(pattern) {
			return nil, rgArgsDisplayNone, &rgArgsError{message: "rg: pattern given is not valid UTF-8"}
		}
		parser.args.Patterns = []string{pattern}
		positionals = positionals[1:]
	}
	if len(positionals) != 0 {
		parser.args.Paths = positionals
	}
	if !parser.hasBeforeContext {
		parser.args.BeforeContextLineCount = parser.contextLineCount
	}
	if !parser.hasAfterContext {
		parser.args.AfterContextLineCount = parser.contextLineCount
	}
	parser.settleMore()
	if parser.args.Mode == rgArgsModeJson {
		// each object holds whole lines and names their matches, whatever -o asks, and their numbers unless -N does not
		parser.args.LineNumber = !parser.noLineNumber
		parser.args.OnlyMatching = false
	}
	if parser.args.Mode == rgArgsModeCount && parser.countMatches {
		// The existing -co reducer counts occurrences for positive
		// selections and physical lines for inverted matching.
		parser.args.OnlyMatching = true
	}
	return &parser.args, rgArgsDisplayNone, nil
}
