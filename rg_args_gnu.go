//go:build !ios_extension

// The Harness grep alias's argv grammar from DESIGN-COMPUTE §32.4. Parsing keeps
// pattern and search operands unresolved. The Harness adapter owns Pi objects and file access.

package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The grep alias's own bounds (QD-702). GNU grep's format limits default to the values of the GNU grep 3.12 build the
// fixtures were verified against; the pattern-file bound is the Harness's own.
type rgGnuSettings struct {
	// Patterns read from every -f operand of one call, together.
	MaxFilePatternCount int
	// GNU's RE_DUP_MAX: the largest count at either end of an interval.
	MaxIntervalCount int
	// gnulib's CHARCLASS_NAME_MAX: the longest class name in a path glob's bracket expression.
	MaxClassNameByteCount int
	// GNU fills an ordinary file's buffer in reads of at least this many bytes, rounded up to the page size.
	MinFillByteCount int
}

// GNU grep 3.12's limits on the verified build, and the Harness's pattern-file bound.
func defaultRgGnuSettings() rgGnuSettings {
	return rgGnuSettings{
		MaxFilePatternCount:   100,
		MaxIntervalCount:      32767,
		MaxClassNameByteCount: 14,
		MinFillByteCount:      96 * 1024,
	}
}

// Identifies the source of patterns without opening a file.
type rgGnuPatternSourceKind uint8

const (
	rgGnuPatternText rgGnuPatternSourceKind = iota
	rgGnuPatternFile
)

// One positional pattern, -e argument, or -f operand in command-line order.
type rgGnuPatternSource struct {
	Kind  rgGnuPatternSourceKind
	Value string
}

// The requested directory traversal. File authority and link checks belong to the walker.
type rgGnuRecursion uint8

const (
	rgGnuFilesOnly rgGnuRecursion = iota
	rgGnuRecursive
	rgGnuDereferenceRecursive
	rgGnuSkipDirectories
)

// Whether output names files automatically or applies an explicit -h or -H.
type rgGnuFilenameMode uint8

const (
	rgGnuFilenameAuto rgGnuFilenameMode = iota
	rgGnuFilenameOmit
	rgGnuFilenameShow
)

// The requested binary-file treatment, with Claude's skip behavior as the default.
type rgGnuBinaryMode uint8

const (
	rgGnuBinarySkip rgGnuBinaryMode = iota
	rgGnuBinaryText
)

// The file or directory filter requested by an option.
type rgGnuPathFilterKind uint8

const (
	rgGnuIncludeFile rgGnuPathFilterKind = iota
	rgGnuExcludeFile
	rgGnuExcludeDirectory
)

// One ordered GNU filter. The walker applies it to the appropriate relative paths or names.
type rgGnuPathFilter struct {
	Kind rgGnuPathFilterKind
	Glob string
}

// The GNU command's common search request, ordered unresolved pattern sources, and output controls.
// The adapter can fill rgArgs.Patterns after it has read every -f operand in place.
type rgGnuArgs struct {
	rgArgs
	PatternSources []rgGnuPatternSource
	PatternMode    rgGnuPatternMode
	PathFilters    []rgGnuPathFilter
	Recursion      rgGnuRecursion
	Filename       rgGnuFilenameMode
	Binary         rgGnuBinaryMode
	WholeLine      bool
	Quiet          bool
	NoMessages     bool
	ByteOffset     bool
	NullData       bool
	NullFilename   bool
}

// The listed GNU options, their long spellings, and the shared §32.4 read and trust options.
var rgGnuArgsFlags = []rgArgsFlag{
	{short: "-G", long: "--basic-regexp"},
	{short: "-E", long: "--extended-regexp"},
	{short: "-F", long: "--fixed-regexp"},
	{short: "-F", long: "--fixed-strings"},
	{short: "-P", long: "--perl-regexp"},
	{short: "-r", long: "--recursive"},
	{short: "-d", long: "--directories", value: "ACTION"},
	{short: "-R", long: "--dereference-recursive"},
	{short: "-i", long: "--ignore-case"},
	{long: "--no-ignore-case"},
	{short: "-w", long: "--word-regexp"},
	{short: "-x", long: "--line-regexp"},
	{short: "-v", long: "--invert-match"},
	{short: "-c", long: "--count"},
	{short: "-l", long: "--files-with-matches"},
	{short: "-L", long: "--files-without-match"},
	{short: "-o", long: "--only-matching"},
	{short: "-q", long: "--quiet"},
	{short: "-q", long: "--silent"},
	{short: "-s", long: "--no-messages"},
	{short: "-n", long: "--line-number"},
	{short: "-h", long: "--no-filename"},
	{short: "-H", long: "--with-filename"},
	{short: "-b", long: "--byte-offset"},
	{short: "-A", long: "--after-context", value: "NUM"},
	{short: "-B", long: "--before-context", value: "NUM"},
	{short: "-C", long: "--context", value: "NUM"},
	{short: "-e", long: "--regexp", value: "PATTERN"},
	{short: "-f", long: "--file", value: "FILE"},
	{short: "-m", long: "--max-count", value: "NUM"},
	{short: "-a", long: "--text"},
	{short: "-I"},
	{short: "-z", long: "--null-data"},
	{short: "-Z", long: "--null"},
	{long: "--include", value: "GLOB"},
	{long: "--exclude", value: "GLOB"},
	{long: "--exclude-dir", value: "GLOB"},
	{long: "--color", value: "WHEN"},
	{long: "--colour", value: "WHEN"},
	{long: "--ur-max-read", value: "SIZE"},
	{long: "--ur-untrusted", value: "include"},
}

// Indexes exact spellings within the tool's supported surface.
var rgGnuArgsFlagByName = func() map[string]rgArgsFlag {
	flags := make(map[string]rgArgsFlag, 2*len(rgGnuArgsFlags))
	for _, flag := range rgGnuArgsFlags {
		if flag.short != "" {
			flags[flag.short] = flag
		}
		if flag.long != "" {
			flags[flag.long] = flag
		}
	}
	// GNU's historical short spelling applies the same case option.
	flags["-y"] = flags["-i"]
	return flags
}()

// GNU grep 3.12 long names participate in abbreviation even where the tool cannot apply them.
// The Sidecar read and trust extensions use the exact-spelling index alone.
var rgGnuLongOptionNames = func() []string {
	names := []string{
		"--binary",
		"--binary-files",
		"--devices",
		"--exclude-from",
		"--group-separator",
		"--help",
		"--initial-tab",
		"--label",
		"--line-buffered",
		"--no-group-separator",
		"--version",
	}
	for _, flag := range rgGnuArgsFlags {
		if flag.long != "" && !strings.HasPrefix(flag.long, "--ur-") {
			names = append(names, flag.long)
		}
	}
	return names
}()

// Returns the common action for equivalent spellings.
func rgGnuFlagAction(flag rgArgsFlag) string {
	if flag.short != "" {
		return flag.short
	}
	if flag.long == "--colour" {
		return "--color"
	}
	return flag.long
}

// Resolves getopt_long exact matches first, then accepts prefixes whose
// candidates have the same action and argument handling.
func rgGnuResolveLongFlag(name string) (rgArgsFlag, error) {
	if flag, exact := rgGnuArgsFlagByName[name]; exact {
		return flag, nil
	}
	var matches []string
	for _, candidate := range rgGnuLongOptionNames {
		if candidate == name {
			// This exact GNU name is outside the supported option set.
			return rgArgsFlag{}, nil
		}
		if strings.HasPrefix(candidate, name) {
			matches = append(matches, candidate)
		}
	}
	if len(matches) == 0 {
		return rgArgsFlag{}, nil
	}
	first := rgGnuArgsFlagByName[matches[0]]
	for _, match := range matches[1:] {
		flag := rgGnuArgsFlagByName[match]
		if first == (rgArgsFlag{}) || flag == (rgArgsFlag{}) ||
			rgGnuFlagAction(flag) != rgGnuFlagAction(first) || (flag.value == "") != (first.value == "") {
			return rgArgsFlag{}, &rgArgsError{
				Flag:    name,
				message: fmt.Sprintf("grep: option %q is ambiguous (%s)", name, strings.Join(matches, ", ")),
			}
		}
	}
	return first, nil
}

// Holds directional context, the explicit pattern choice, and the link policy during option processing.
type rgGnuArgsParser struct {
	args                rgGnuArgs
	explicitPatternMode bool
	dereferenceLinks    bool
	contextLineCount    uint64
	hasBeforeContext    bool
	hasAfterContext     bool
}

// Reads argv in getopt option order, retaining non-options in their original order until
// pattern options determine their role. An explicit path is required for every search.
func rgParseGnuArgs(argv []string, settings rgArgsSettings) (*rgGnuArgs, error) {
	if len(argv) > settings.MaxArgCount {
		return nil, &rgArgsError{message: fmt.Sprintf("grep: too many arguments (maximum %d)", settings.MaxArgCount)}
	}
	remaining := settings.MaxArgByteCount
	for _, arg := range argv {
		if len(arg) > remaining {
			return nil, &rgArgsError{message: fmt.Sprintf("grep: arguments exceed %d bytes", settings.MaxArgByteCount)}
		}
		remaining -= len(arg)
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, &rgArgsError{message: "grep: an argument contains a null byte"}
		}
	}

	var parser rgGnuArgsParser
	parser.args.Hidden = true
	var positionals []string
	index := 0
	takeOption := func(flag rgArgsFlag, name, value string, attached bool) error {
		if flag == (rgArgsFlag{}) {
			return rgGnuRefuseOption(name, "option is outside the grep tool's supported set")
		}
		if rgGnuFlagAction(flag) == "--color" {
			// GNU long options with optional values take them only after an equals sign.
			return parser.apply(flag, name, value)
		}
		if flag.value == "" && attached {
			return &rgArgsError{Flag: name, message: fmt.Sprintf("grep: option %q does not take a value", name)}
		}
		if flag.value != "" && !attached {
			if index+1 == len(argv) {
				return &rgArgsError{Flag: name, message: fmt.Sprintf("grep: option %q needs a value", name)}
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
			flag, err := rgGnuResolveLongFlag(name)
			if err != nil {
				return nil, err
			}
			if err := takeOption(flag, name, value, attached); err != nil {
				return nil, err
			}
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			positionals = append(positionals, arg)
		default:
			cluster := arg[1:]
			for cluster != "" {
				_, width := utf8.DecodeRuneInString(cluster)
				name := "-" + cluster[:width]
				cluster = cluster[width:]
				flag := rgGnuArgsFlagByName[name]
				attached := flag.value != "" && cluster != ""
				value := ""
				if attached {
					value, cluster = cluster, ""
				}
				if err := takeOption(flag, name, value, attached); err != nil {
					return nil, err
				}
			}
		}
	}

	return parser.finish(positionals)
}

// Applies one option while preserving the order of pattern sources and include/exclude filters.
func (self *rgGnuArgsParser) apply(flag rgArgsFlag, name, value string) error {
	option := rgGnuFlagAction(flag)
	args := &self.args
	switch option {
	case "-G", "-E", "-F":
		mode := rgGnuBasic
		switch option {
		case "-E":
			mode = rgGnuExtended
		case "-F":
			mode = rgGnuFixed
		}
		if self.explicitPatternMode && args.PatternMode != mode {
			return &rgArgsError{Flag: name, message: "grep: conflicting pattern modes"}
		}
		self.explicitPatternMode = true
		args.PatternMode, args.FixedStrings = mode, mode == rgGnuFixed
	case "-P":
		return rgGnuRefuseOption(name, "Perl-compatible regular expressions are unavailable")
	case "-r":
		args.Recursion = rgGnuRecursive
	case "-R":
		self.dereferenceLinks = true
		args.Recursion = rgGnuRecursive
	case "-d":
		return self.directories(value)
	case "-i":
		args.Case = rgArgsCaseInsensitive
	case "--no-ignore-case":
		args.Case = rgArgsCaseSensitive
	case "-w":
		args.WordRegexp = true
	case "-x":
		args.WholeLine = true
	case "-v":
		args.InvertMatch = true
	case "-c":
		if args.Mode == rgArgsModeLines {
			args.Mode = rgArgsModeCount
		}
	case "-l":
		args.Mode = rgArgsModeFilesWithMatches
	case "-L":
		args.Mode = rgArgsModeFilesWithoutMatch
	case "-o":
		args.OnlyMatching = true
	case "-q":
		args.Quiet = true
	case "-s":
		args.NoMessages = true
	case "-n":
		args.LineNumber = true
	case "-h":
		args.Filename = rgGnuFilenameOmit
	case "-H":
		args.Filename = rgGnuFilenameShow
	case "-b":
		args.ByteOffset = true
	case "-A", "-B", "-C", "-m":
		return self.count(option, name, value)
	case "-e":
		args.PatternSources = append(args.PatternSources, rgGnuPatternSource{Kind: rgGnuPatternText, Value: value})
	case "-f":
		switch value {
		case "":
			return &rgArgsError{Flag: name, message: "grep: provide a pattern file path"}
		case "-":
			return &rgArgsError{Flag: name, message: "grep: standard input is unavailable; provide a pattern file path"}
		}
		args.PatternSources = append(args.PatternSources, rgGnuPatternSource{Kind: rgGnuPatternFile, Value: value})
	case "-a":
		args.Binary = rgGnuBinaryText
	case "-I":
		args.Binary = rgGnuBinarySkip
	case "-z":
		args.NullData = true
	case "-Z":
		args.NullFilename = true
	case "--include":
		args.PathFilters = append(args.PathFilters, rgGnuPathFilter{Kind: rgGnuIncludeFile, Glob: value})
	case "--exclude":
		args.PathFilters = append(args.PathFilters, rgGnuPathFilter{Kind: rgGnuExcludeFile, Glob: value})
	case "--exclude-dir":
		args.PathFilters = append(args.PathFilters, rgGnuPathFilter{Kind: rgGnuExcludeDirectory, Glob: value})
	case "--color":
		const never = "never"
		if len(value) != len(never) || !strings.EqualFold(value, never) {
			return rgGnuRefuseOption(name, "the supported color setting is --color=never")
		}
	case "--ur-max-read":
		count, ok := rgArgsParseReadSize(value)
		if !ok {
			return &rgArgsError{Flag: name, message: "grep: --ur-max-read needs a positive byte count with an optional K, M or G suffix"}
		}
		args.MaxReadByteCount = count
	case "--ur-untrusted":
		if value != "include" {
			return &rgArgsError{Flag: name, message: "grep: --ur-untrusted expects include"}
		}
		args.IncludeUntrusted = true
	default:
		return rgGnuRefuseOption(name, "option is outside the grep tool's supported set")
	}
	return nil
}

// Records the directory action after resolving a case-sensitive GNU argument abbreviation.
func (self *rgGnuArgsParser) directories(value string) error {
	var mode rgGnuRecursion
	matched := false
	for _, action := range []struct {
		name string
		mode rgGnuRecursion
	}{
		{name: "read", mode: rgGnuFilesOnly},
		{name: "recurse", mode: rgGnuRecursive},
		{name: "skip", mode: rgGnuSkipDirectories},
	} {
		if strings.HasPrefix(action.name, value) {
			if matched {
				return &rgGnuDirectoryValueError{value: value, ambiguous: true}
			}
			mode, matched = action.mode, true
		}
	}
	if !matched {
		return &rgGnuDirectoryValueError{value: value}
	}
	self.args.Recursion = mode
	return nil
}

// GNU's argument matcher exits with status one for a supplied invalid action.
type rgGnuDirectoryValueError struct {
	value     string
	ambiguous bool
}

// Quotes the input and names the supported directory actions.
func (self *rgGnuDirectoryValueError) Error() string {
	reason := "invalid"
	if self.ambiguous {
		reason = "ambiguous"
	}
	return fmt.Sprintf("grep: %s argument %q for --directories, expected read, recurse or skip", reason, self.value)
}

// A refusal names the option without echoing unchecked control characters.
func rgGnuRefuseOption(name, reason string) *rgArgsError {
	return &rgArgsError{Kind: rgArgsErrorUnsupported, Flag: name, message: fmt.Sprintf("grep: %q: %s", name, reason)}
}

// GNU counts are signed decimal at the option boundary. Positive overflow
// saturates, and -1 denotes an unrestricted match count.
func (self *rgGnuArgsParser) count(option, name, value string) error {
	number := strings.TrimLeft(value, " \t\r\n\v\f")
	digitStart := 0
	if strings.HasPrefix(number, "+") || strings.HasPrefix(number, "-") {
		digitStart++
	}
	if len(number) == digitStart || rgGnuDigitsEnd(number, digitStart) != len(number) {
		return &rgArgsError{Flag: name, message: fmt.Sprintf("grep: invalid count for %s", name)}
	}
	signed, _ := strconv.ParseInt(number, 10, 64)
	if option == "-m" && signed == -1 {
		self.args.MaxCount = nil
		return nil
	}
	if signed < 0 {
		return &rgArgsError{Flag: name, message: fmt.Sprintf("grep: invalid count for %s", name)}
	}
	count := uint64(signed)
	switch option {
	case "-A":
		self.args.AfterContextLineCount, self.hasAfterContext = count, true
	case "-B":
		self.args.BeforeContextLineCount, self.hasBeforeContext = count, true
	case "-C":
		self.contextLineCount = count
	case "-m":
		self.args.MaxCount = &count
	}
	return nil
}

// Resolves positional roles and defaults without opening paths or compiling patterns.
func (self *rgGnuArgsParser) finish(positionals []string) (*rgGnuArgs, error) {
	args := &self.args
	if len(args.PatternSources) == 0 {
		if len(positionals) == 0 {
			return nil, &rgArgsError{message: "grep: provide a pattern and a path to search"}
		}
		args.PatternSources = append(args.PatternSources, rgGnuPatternSource{Kind: rgGnuPatternText, Value: positionals[0]})
		positionals = positionals[1:]
	}
	if len(positionals) == 0 {
		return nil, &rgArgsError{message: "grep: provide a path to search"}
	}
	for _, path := range positionals {
		switch path {
		case "":
			return nil, &rgArgsError{message: "grep: provide a path to search"}
		case "-":
			return nil, &rgArgsError{message: "grep: standard input is unavailable; provide a path to search"}
		}
	}
	args.Paths = positionals
	// A later -d can change the directory action. Only -R changes which links recursion follows.
	if args.Recursion == rgGnuRecursive && self.dereferenceLinks {
		args.Recursion = rgGnuDereferenceRecursive
	}
	if !self.hasBeforeContext {
		args.BeforeContextLineCount = self.contextLineCount
	}
	if !self.hasAfterContext {
		args.AfterContextLineCount = self.contextLineCount
	}
	if args.Quiet {
		// Quiet takes precedence over both file listing and count output.
		args.Mode = rgArgsModeLines
	}
	return args, nil
}
