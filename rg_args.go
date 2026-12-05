//go:build !ios_extension

// The bundled rg's M11 argument parser (DESIGN-COMPUTE §§32.4 and 32.9). It consumes the words after rg
// and leaves path resolution, pattern compilation, and search to their callers.

package sidecar

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The work allowed while parsing argv, before a search can open any resources.
type rgArgsSettings struct {
	MaxArgCount     int
	MaxArgByteCount int
}

// Accepts command lines up to these bounds on every leg.
func defaultRgArgsSettings() rgArgsSettings {
	return rgArgsSettings{
		MaxArgCount:     4096,
		MaxArgByteCount: 1024 * 1024,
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
	OnlyMatching           bool
	Hidden                 bool
	NoIgnore               bool

	// A nonzero value requests a device read budget, which the search must check against its own limit.
	MaxReadByteCount uint64
	// Requests untrusted results. Search must persist taint before reading them.
	IncludeUntrusted bool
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

// The flag spellings and help for the M11 surface.
type rgArgsFlag struct {
	short   string
	long    string
	value   string
	summary string
	detail  string
}

var rgArgsFlags = []rgArgsFlag{
	{short: "-e", long: "--regexp", value: "PATTERN", summary: "A pattern to search for.", detail: "Repeat this option to search for any of the patterns. All positional arguments then specify paths."},
	{short: "-F", long: "--fixed-strings", summary: "Treat all patterns as literals.", detail: "Regular expression metacharacters are treated as ordinary characters."},
	{short: "-i", long: "--ignore-case", summary: "Case insensitive search.", detail: "Ignore case when matching all patterns. This overrides --smart-case."},
	{short: "-S", long: "--smart-case", summary: "Smart case search.", detail: "Search case insensitively when the pattern contains a literal and none of its literals are uppercase. This overrides --ignore-case."},
	{short: "-w", long: "--word-regexp", summary: "Show matches surrounded by word boundaries."},
	{short: "-v", long: "--invert-match", summary: "Invert matching.", detail: "Print lines that do not match the given patterns."},
	{short: "-m", long: "--max-count", value: "NUM", summary: "Limit the number of matching lines.", detail: "Apply the limit per file. A limit of zero searches nothing."},
	{short: "-U", long: "--multiline", summary: "Enable searching across multiple lines."},
	{short: "-g", long: "--glob", value: "GLOB", summary: "Include or exclude file paths.", detail: "Use a leading ! to exclude paths. When multiple globs match, the last one wins."},
	{short: "-t", long: "--type", value: "TYPE", summary: "Only search files matching TYPE."},
	{short: "-T", long: "--type-not", value: "TYPE", summary: "Do not search files matching TYPE."},
	{short: "-A", long: "--after-context", value: "NUM", summary: "Show NUM lines after each match.", detail: "This overrides the trailing context set by --context, regardless of option order."},
	{short: "-B", long: "--before-context", value: "NUM", summary: "Show NUM lines before each match.", detail: "This overrides the leading context set by --context, regardless of option order."},
	{short: "-C", long: "--context", value: "NUM", summary: "Show NUM lines before and after each match."},
	{short: "-n", long: "--line-number", summary: "Show line numbers."},
	{short: "-o", long: "--only-matching", summary: "Print only matched parts of a line."},
	{short: "-l", long: "--files-with-matches", summary: "Print the paths with at least one match."},
	{short: "-c", long: "--count", summary: "Show count of matching lines for each file."},
	{long: "--files", summary: "Print each file that would be searched.", detail: "Treat every positional argument as a path and list files without searching their contents."},
	{long: "--files-without-match", summary: "Print the paths that contain zero matches."},
	{short: "-.", long: "--hidden", summary: "Search hidden files and directories."},
	{long: "--no-ignore", summary: "Don't use ignore files."},
	{long: "--ur-max-read", value: "SIZE", summary: "Raise the device's read limit.", detail: "Use bytes or an uppercase K, M or G suffix. The maximum is four times the device's default."},
	{long: "--ur-untrusted", value: "include", summary: "Show matches from untrusted files after tainting the run."},
	{short: "-h", long: "--help", summary: "Show help output."},
	{short: "-V", long: "--version", summary: "Print ripgrep's version."},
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

// The short and long option forms in help and in unsupported-option diagnostics.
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

// Formats display requests with the caller's release and the same flag table the parser accepts.
func (self rgArgsDisplay) text(release string) string {
	if self == rgArgsDisplayNone {
		return ""
	}
	version := "ripgrep " + rgArgsReferenceVersion + " (ur rg " + release + ")\n"
	if self == rgArgsDisplayVersion {
		return version
	}
	var text strings.Builder
	text.WriteString(version)
	text.WriteString("\nSearch workspace and EVS files for lines matching a pattern.\n\n" +
		"USAGE:\n" +
		"  rg [OPTIONS] PATTERN [PATH ...]\n" +
		"  rg [OPTIONS] -e PATTERN ... [PATH ...]\n" +
		"  rg [OPTIONS] --files [PATH ...]\n\n")
	if self == rgArgsDisplayLongHelp {
		text.WriteString("POSITIONAL ARGUMENTS:\n" +
			"  <PATTERN>   A regular expression used for searching.\n" +
			"  <PATH>...   A file or directory to search. With no path, search the workspace root.\n" +
			"  Use -- to end option parsing, or -e for a pattern beginning with a dash.\n\n")
	}
	text.WriteString("OPTIONS:\n")
	for _, flag := range rgArgsFlags {
		fmt.Fprintf(&text, "  %-31s %s\n", flag.usage(), flag.summary)
		if self == rgArgsDisplayLongHelp && flag.detail != "" {
			fmt.Fprintf(&text, "    %s\n", flag.detail)
		}
	}
	return text.String()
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
}

// Applies a supported flag. The original spelling is retained for diagnostics and help length.
func (self *rgArgsParser) apply(flag rgArgsFlag, name string, value string) error {
	invalidValue := func(reason string) error {
		return &rgArgsError{Flag: name, message: fmt.Sprintf("rg: error parsing flag %s: %s", name, reason)}
	}
	if flag.value != "" && !utf8.ValidString(value) {
		return invalidValue("value is not valid UTF-8")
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
		self.args.WordRegexp = true
	case "--invert-match":
		self.args.InvertMatch = true
	case "--multiline":
		self.args.Multiline = true
	case "--glob":
		self.args.Globs = append(self.args.Globs, value)
	case "--type", "--type-not":
		self.args.TypeFilters = append(self.args.TypeFilters, rgArgsTypeFilter{Name: value, Exclude: flag.long == "--type-not"})
	case "--max-count", "--after-context", "--before-context", "--context":
		count, reason := rgArgsParseCount(value)
		if reason != "" {
			return invalidValue("value is not a valid number: " + reason)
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
	case "--line-number":
		self.args.LineNumber = true
	case "--only-matching":
		self.args.OnlyMatching = true
	case "--files":
		self.args.Mode = rgArgsModeFiles
	case "--files-with-matches":
		self.args.Mode = rgArgsModeFilesWithMatches
	case "--files-without-match":
		self.args.Mode = rgArgsModeFilesWithoutMatch
	case "--count":
		self.args.Mode = rgArgsModeCount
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
			flag, found := rgArgsFlagByName[name]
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
				flag, found := rgArgsFlagByName[name]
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
	if parser.args.Mode == rgArgsModeFiles {
		parser.args.Patterns = nil
	} else if len(parser.args.Patterns) == 0 {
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
	return &parser.args, rgArgsDisplayNone, nil
}
