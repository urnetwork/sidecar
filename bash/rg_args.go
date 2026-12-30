package bash

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	textunicode "golang.org/x/text/encoding/unicode"
)

// ripgrep's options: a name, others after /, a letter after a comma, = for one with a value, and after ! what turns it
// off, with a letter of its own.
const rgFlagNames = `after-context,A= auto-hybrid-regex!no-auto-hybrid-regex before-context,B= binary!no-binary block-buffered!no-block-buffered
byte-offset,b!no-byte-offset case-sensitive,s color= colors= column!no-column context,C= context-separator=!no-context-separator count,c count-matches
crlf!no-crlf debug dfa-size-limit= encoding,E=!no-encoding engine= field-context-separator= field-match-separator= file,f= files files-with-matches,l
files-without-match fixed-strings,F!no-fixed-strings follow,L!no-follow generate= glob,g= glob-case-insensitive!no-glob-case-insensitive
heading!no-heading help,h hidden,.!no-hidden hostname-bin= hyperlink-format= iglob= ignore-case,i ignore-file=
ignore-file-case-insensitive!no-ignore-file-case-insensitive include-zero!no-include-zero invert-match,v!no-invert-match json!no-json
line-buffered!no-line-buffered line-number,n!no-line-number,N line-regexp,x max-columns,M= max-columns-preview!no-max-columns-preview max-count,m=
max-depth/maxdepth,d= max-filesize= mmap!no-mmap multiline,U!no-multiline multiline-dotall!no-multiline-dotall no-config no-ignore!ignore
no-ignore-dot!ignore-dot no-ignore-exclude!ignore-exclude no-ignore-files!ignore-files no-ignore-global!ignore-global
no-ignore-messages!ignore-messages no-ignore-parent!ignore-parent no-ignore-vcs!ignore-vcs no-messages!messages no-require-git!require-git
no-unicode!unicode null,0 null-data one-file-system!no-one-file-system only-matching,o path-separator= passthru/passthrough pcre2,P!no-pcre2
pcre2-version no-pcre2-unicode!pcre2-unicode pre=!no-pre pre-glob= pretty,p quiet,q regex-size-limit= regexp,e= replace,r= search-zip,z!no-search-zip
smart-case,S sort= sortr= sort-files!no-sort-files stats!no-stats stop-on-nonmatch text,a!no-text threads,j= trace trim!no-trim type,t= type-not,T=
type-add= type-clear= type-list unrestricted,u version,V vimgrep with-filename,H no-filename,I word-regexp,w`

type rgFlag struct {
	name  string
	takes bool
	// It is written as what turns the option off.
	off bool
}

// The options by what is typed: --name or -letter.
var rgFlags = sync.OnceValue(func() map[string]rgFlag {
	flags := map[string]rgFlag{}
	for word := range strings.FieldsSeq(rgFlagNames) {
		on, off, _ := strings.Cut(word, "!")
		on, takes := strings.CutSuffix(on, "=")
		names, letter, _ := strings.Cut(on, ",")
		name, _, _ := strings.Cut(names, "/")
		for one := range strings.SplitSeq(names, "/") {
			flags["--"+one] = rgFlag{name: name, takes: takes}
		}
		flags["-"+letter] = rgFlag{name: name, takes: takes}
		if off != "" {
			names, letter, _ := strings.Cut(off, ",")
			flags["--"+names] = rgFlag{name: name, off: true}
			flags["-"+letter] = rgFlag{name: name, off: true}
		}
	}
	delete(flags, "-")
	return flags
})

// One option of an rg call, with the words it was given by.
type rgGiven struct {
	rgFlag
	typed, value string
}

// The options and the operands of an rg call, by ripgrep's own rules: a long name stands whole, and a value may be joined
// to a letter by =.
func parseRgWords(words []string) (given []rgGiven, operands []string, err error) {
	flags := rgFlags()
	for i := 0; i < len(words); i++ {
		word := words[i]
		switch {
		case word == "--":
			return given, append(operands, words[i+1:]...), nil
		case strings.HasPrefix(word, "--"):
			name, value, joined := strings.Cut(word, "=")
			flag, ok := flags[name]
			switch {
			case !ok:
				return nil, nil, fmt.Errorf("unrecognized flag %s", name)
			case joined && !flag.takes:
				return nil, nil, fmt.Errorf("invalid CLI arguments: unexpected argument for option '%s': %q", name, value)
			case flag.takes && !joined:
				if i += 1; i == len(words) {
					return nil, nil, fmt.Errorf("missing value for flag %s: missing argument for option '%s'", name, name)
				}
				value = words[i]
			}
			given = append(given, rgGiven{rgFlag: flag, typed: name, value: value})
		case 1 < len(word) && word[0] == '-':
			for rest := word[1:]; rest != ""; {
				letter := "-" + string([]rune(rest)[:1])
				rest = rest[len(letter)-1:]
				flag, ok := flags[letter]
				if !ok {
					return nil, nil, fmt.Errorf("unrecognized flag %s", letter)
				}
				one := rgGiven{rgFlag: flag, typed: letter}
				if value, joined := strings.CutPrefix(rest, "="); joined && !flag.takes {
					return nil, nil, fmt.Errorf("invalid CLI arguments: unexpected argument for option '%s': %q", letter, value)
				}
				if flag.takes {
					if one.value = strings.TrimPrefix(rest, "="); rest == "" {
						if i += 1; i == len(words) {
							return nil, nil, fmt.Errorf("missing value for flag %s: missing argument for option '%s'", letter, letter)
						}
						one.value = words[i]
					}
					rest = ""
				}
				given = append(given, one)
			}
		default:
			operands = append(operands, word)
		}
	}
	return given, operands, nil
}

// What an rg call does.
type rgMode int

const (
	rgLines rgMode = iota
	rgCount
	rgCountMatches
	rgNames
	rgNamesWithout
	rgJson
	// Those that search nothing.
	rgListFiles
	rgListTypes
	rgHelp
	rgVersion
	rgPcreVersion
)

type rgArgs struct {
	mode rgMode
	// Patterns, and the files of -f among them.
	patterns []rgGiven
	paths    []string

	// The option for upper and lower case that came last, "" for none.
	caseMode     string
	fixed        bool
	words, whole bool
	inverts      bool
	// PCRE2's patterns, or those where Rust's can't be read.
	pcre, hybrid bool
	multiline    bool
	dotAll       bool
	noUnicode    bool
	// Lines end with a carriage return too, or with a zero byte.
	crlf, nullData bool
	// The most lines of a file, below 0 for all.
	mostCount       int64
	stopsOnNonmatch bool

	// What is searched: files that ripgrep passes by, unless they are asked for.
	hidden, follow, noRequireGit                                          bool
	noDotIgnore, noGitIgnore, noGitExclude, noExtraIgnore, noParentIgnore bool
	// Ignore files are read without regard to case, or their mistakes aren't said, or no error of a file is.
	foldsIgnore, hidesIgnore, hidesErrors bool
	// How deep a walk goes and how large a file may be, below 0 for no end.
	depth              int
	mostSize           int64
	globs, foldedGlobs []string
	foldsGlobs         bool
	ignoreFiles        []string
	types              []rgGiven
	unrestricted       int
	sort               string
	reversed           bool
	threads            int
	encoding           string
	decoder            encoding.Encoding
	zipped             bool
	preprocessor       string
	preprocessed       []string
	// Binary files: "" as usual, "text" or "binary".
	binary string
	// Whether files are read as ones that are mapped into memory: "always", "never", or "" as ripgrep decides.
	mapped string

	// Lines before and after, and those of -C, which the first two take the place of.
	before, after, around int
	setsBefore, setsAfter bool
	// All lines are printed.
	passes bool

	// Those that ripgrep decides by itself where they are nil.
	heading, lineNumber, column, withName *bool

	byteOffset, only, trim, quiet, stats, zeros bool
	// A line for each match, a zero byte after each name.
	eachMatch, null bool
	// The most bytes of a line that is printed, and whether a longer one shows its beginning.
	mostColumns int
	preview     bool

	separator, fieldMatch, fieldContext, pathSeparator string
	noSeparator                                        bool
	replacement                                        *string

	colored bool
	looks   map[string]*rgLook
}

// How a part of a line looks in color.
type rgLook struct {
	bold, underline, intense bool
	front, back              string
}

func parseRgSize(text string) (int64, error) {
	digits := strings.TrimRight(text, "KMG")
	value, err := strconv.ParseInt(digits, 10, 64)
	if !isDigits(digits) || 1 < len(text)-len(digits) || err != nil {
		return 0, fmt.Errorf("invalid size: invalid format for size '%s', which should be a non-empty sequence of digits followed by an optional 'K', 'M' or 'G' suffix", text)
	}
	return value << map[string]int{"": 0, "K": 10, "M": 20, "G": 30}[text[len(digits):]], nil
}

// Reads what a separator is written as, with \n, \t and \x41.
func rgUnescaped(text string) string {
	out := strings.Builder{}
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' || at+1 == len(text) {
			out.WriteByte(text[at])
			continue
		}
		at += 1
		if text[at] == 'x' && at+2 < len(text) {
			if value, err := strconv.ParseUint(text[at+1:at+3], 16, 8); err == nil {
				out.WriteByte(byte(value))
				at += 2
				continue
			}
		}
		if found := strings.IndexByte(`nrt0\`, text[at]); 0 <= found {
			out.WriteByte("\n\r\t\x00\\"[found])
			continue
		}
		out.WriteString(text[at-1 : at+1])
	}
	return out.String()
}

func (self *Call) rgArgs() (*rgArgs, error) {
	given, operands, err := parseRgWords(self.Args)
	if err != nil {
		return nil, err
	}
	args := &rgArgs{mostCount: -1, depth: -1, mostSize: -1, separator: "--", fieldMatch: ":", fieldContext: "-", paths: operands,
		looks: map[string]*rgLook{"path": {front: "magenta"}, "line": {front: "green"}, "column": {}, "match": {front: "red", bold: true}}}
	special, listing := rgLines, false
	for _, one := range given {
		on := !one.off
		// the search that a flag asks for takes the place of the one before, but not of a listing
		search := func(mode rgMode) {
			if !listing {
				args.mode = mode
			}
		}
		number := func(most uint64) (value uint64) {
			value, numberErr := strconv.ParseUint(one.value, 10, 64)
			if one.value == "" {
				err = fmt.Errorf("error parsing flag %s: value is not a valid number: cannot parse integer from empty string", one.typed)
			} else if numberErr != nil && !errors.Is(numberErr, strconv.ErrRange) {
				err = fmt.Errorf("error parsing flag %s: value is not a valid number: invalid digit found in string", one.typed)
			}
			return min(value, most)
		}
		// as boundedCount's
		const many = 1 << 30
		choice := func(names ...string) {
			if !slices.Contains(names, one.value) {
				err = fmt.Errorf("error parsing flag %s: choice '%s' is unrecognized", one.typed, one.value)
			}
		}
		refuse := func() { err = fmt.Errorf("%s isn't supported here", one.typed) }
		switch one.name {
		case "after-context":
			args.after, args.setsAfter, args.passes = int(number(many)), true, false
		case "before-context":
			args.before, args.setsBefore, args.passes = int(number(many)), true, false
		case "context":
			args.around, args.passes = int(number(many)), false
		case "passthru":
			args.passes, args.around, args.before, args.after, args.setsBefore, args.setsAfter = true, 0, 0, 0, false, false
		case "auto-hybrid-regex":
			args.hybrid, args.pcre = on, false
		case "pcre2":
			args.pcre, args.hybrid = on, false
		case "engine":
			switch one.value {
			case "default", "pcre2", "auto":
				args.pcre, args.hybrid = one.value == "pcre2", one.value == "auto"
			default:
				err = fmt.Errorf("error parsing flag %s: unrecognized regex engine '%s'", one.typed, one.value)
			}
		case "binary", "text":
			if args.binary = one.name; !on {
				args.binary = ""
			}
		case "byte-offset":
			args.byteOffset = on
		case "case-sensitive", "ignore-case", "smart-case":
			args.caseMode = one.name
		case "color":
			choice("never", "auto", "always", "ansi")
			args.colored = one.value == "always" || one.value == "ansi"
		case "colors":
			err = args.look(one.value)
			if err != nil {
				err = fmt.Errorf("error parsing flag %s: %w", one.typed, err)
			}
		case "column":
			args.column = &on
		case "context-separator":
			args.separator, args.noSeparator = rgUnescaped(one.value), !on
		case "count":
			search(rgCount)
		case "count-matches":
			search(rgCountMatches)
		case "files-with-matches":
			search(rgNames)
		case "files-without-match":
			search(rgNamesWithout)
		case "json":
			if on {
				search(rgJson)
			} else if args.mode == rgJson {
				args.mode = rgLines
			}
		case "files":
			args.mode, listing = rgListFiles, true
		case "type-list":
			args.mode, listing = rgListTypes, true
		case "crlf":
			if args.crlf = on; on {
				args.nullData = false
			}
		case "null-data":
			args.nullData, args.crlf = true, false
		case "debug", "trace", "generate":
			if one.name == "generate" {
				choice("man", "complete-bash", "complete-zsh", "complete-fish", "complete-powershell")
			}
			if err == nil {
				refuse()
			}
		case "dfa-size-limit", "regex-size-limit":
			if _, sizeErr := parseRgSize(one.value); sizeErr != nil {
				err = fmt.Errorf("error parsing flag %s: %w", one.typed, sizeErr)
			}
		case "max-filesize":
			var sizeErr error
			if args.mostSize, sizeErr = parseRgSize(one.value); sizeErr != nil {
				err = fmt.Errorf("error parsing flag %s: %w", one.typed, sizeErr)
			}
		case "encoding":
			args.encoding = one.value
			var labelErr error
			if args.decoder, labelErr = rgDecoder(one.value); labelErr != nil {
				err = fmt.Errorf("error parsing flag %s: %w", one.typed, labelErr)
			}
		case "field-context-separator":
			args.fieldContext = rgUnescaped(one.value)
		case "field-match-separator":
			args.fieldMatch = rgUnescaped(one.value)
		case "file", "regexp":
			args.patterns = append(args.patterns, one)
		case "fixed-strings":
			args.fixed = on
		case "follow":
			args.follow = on
		case "glob":
			args.globs = append(args.globs, one.value)
		case "iglob":
			args.foldedGlobs = append(args.foldedGlobs, one.value)
		case "glob-case-insensitive":
			args.foldsGlobs = on
		case "heading":
			args.heading = &on
		case "help":
			special = rgHelp
		case "version":
			special = rgVersion
		case "pcre2-version":
			special = rgPcreVersion
		case "hidden":
			args.hidden = on
		case "hyperlink-format":
			known := []string{"default", "file", "grep+", "kitty", "macvim", "none", "textmate", "vscode", "vscode-insiders", "vscodium"}
			if !slices.Contains(known, one.value) && !strings.Contains(one.value, "{path}") && one.value != "" {
				err = fmt.Errorf("error parsing flag %s: invalid hyperlink format: at least a {path} variable is required in a hyperlink format, or otherwise use a valid alias: %s", one.typed, strings.Join(known, ", "))
			}
		case "ignore-file":
			args.ignoreFiles = append(args.ignoreFiles, one.value)
		case "ignore-file-case-insensitive":
			args.foldsIgnore = on
		case "include-zero":
			args.zeros = on
		case "invert-match":
			args.inverts = on
		case "line-number":
			args.lineNumber = &on
		case "line-regexp":
			args.whole, args.words = true, false
		case "word-regexp":
			args.words, args.whole = true, false
		case "max-columns":
			args.mostColumns = int(number(many))
		case "max-columns-preview":
			args.preview = on
		case "max-count":
			args.mostCount = int64(number(1 << 62))
		case "max-depth":
			args.depth = int(number(many))
		case "mmap":
			if args.mapped = "always"; !on {
				args.mapped = "never"
			}
		case "multiline":
			args.multiline = on
		case "multiline-dotall":
			args.dotAll = on
		case "no-ignore":
			args.noDotIgnore, args.noGitExclude, args.noParentIgnore, args.noGitIgnore = on, on, on, on
		case "no-ignore-dot":
			args.noDotIgnore = on
		case "no-ignore-exclude":
			args.noGitExclude = on
		case "no-ignore-files":
			args.noExtraIgnore = on
		case "no-ignore-messages":
			args.hidesIgnore = on
		case "no-ignore-parent":
			args.noParentIgnore = on
		case "no-ignore-vcs":
			args.noGitIgnore = on
		case "no-messages":
			args.hidesErrors = on
		case "no-require-git":
			args.noRequireGit = on
		case "no-unicode", "no-pcre2-unicode":
			args.noUnicode = on
		case "null":
			args.null = true
		case "only-matching":
			args.only = true
		case "path-separator":
			switch args.pathSeparator = rgUnescaped(one.value); {
			case 1 < len(args.pathSeparator):
				err = fmt.Errorf("error parsing flag %s: A path separator must be exactly one byte, but the given separator is %d bytes: %s\nIn some shells on Windows '/' is automatically expanded. Use '//' instead.",
					one.typed, len(args.pathSeparator), one.value)
			}
		case "pre":
			if args.preprocessor = one.value; !on {
				args.preprocessor = ""
			}
		case "pre-glob":
			args.preprocessed = append(args.preprocessed, one.value)
		case "pretty":
			yes := true
			args.colored, args.heading, args.lineNumber = true, &yes, &yes
		case "quiet":
			args.quiet = true
		case "replace":
			args.replacement = &one.value
		case "search-zip":
			args.zipped = on
		case "sort", "sortr":
			choice("none", "path", "modified", "accessed", "created")
			args.sort, args.reversed = one.value, one.name == "sortr"
			if what := map[string]string{"accessed": "last accessed", "created": "creation time"}[one.value]; what != "" {
				err = fmt.Errorf("sorting by %s isn't supported: %s time is not available for the filesystem", what, map[string]string{"accessed": "access", "created": "creation"}[one.value])
			}
		case "sort-files":
			if args.sort, args.reversed = "path", false; !on {
				args.sort = ""
			}
		case "stats":
			args.stats = on
		case "stop-on-nonmatch":
			args.stopsOnNonmatch = true
		case "threads":
			args.threads = int(number(many))
		case "trim":
			args.trim = on
		case "type", "type-not", "type-add", "type-clear":
			args.types = append(args.types, one)
		case "unrestricted":
			switch args.unrestricted += 1; args.unrestricted {
			case 1:
				args.noDotIgnore, args.noGitExclude, args.noParentIgnore, args.noGitIgnore = true, true, true, true
			case 2:
				args.hidden = true
			case 3:
				args.binary = "binary"
			default:
				err = fmt.Errorf("error parsing flag %s: flag can only be repeated up to 3 times", one.typed)
			}
		case "vimgrep":
			args.eachMatch = true
		case "with-filename":
			args.withName = &on
		case "no-filename":
			off := false
			args.withName = &off
		}
		if err != nil {
			return nil, err
		}
	}
	if args.sort == "none" {
		args.sort = ""
	}
	if special != rgLines {
		args.mode = special
		return args, nil
	}
	if args.patterns == nil && !listing {
		if len(args.paths) == 0 {
			return nil, errors.New("ripgrep requires at least one pattern to execute a search")
		}
		args.patterns = []rgGiven{{rgFlag: rgFlag{name: "regexp"}, value: args.paths[0]}}
		args.paths = args.paths[1:]
	}
	if args.mode == rgCount && args.only {
		args.mode = rgCountMatches
	}
	if args.mode == rgCountMatches && args.inverts {
		args.mode = rgCount
	}
	if !args.setsBefore {
		args.before = args.around
	}
	if !args.setsAfter {
		args.after = args.around
	}
	return args, nil
}

// The encoding that a label of the web names, nil for the one that a file's first bytes tell.
func rgDecoder(label string) (encoding.Encoding, error) {
	switch label {
	case "", "auto", "none":
		return nil, nil
	}
	named, err := htmlindex.Get(label)
	if err != nil {
		return nil, errors.New("grep config error: unknown encoding: " + label)
	}
	switch name, _ := htmlindex.Name(named); name {
	case "utf-16le":
		return textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM), nil
	case "utf-16be":
		return textunicode.UTF16(textunicode.BigEndian, textunicode.UseBOM), nil
	}
	return named, nil
}

var rgColorCodes = map[string][2]string{"black": {"30", "8"}, "blue": {"34", "12"}, "green": {"32", "10"}, "red": {"31", "9"}, "cyan": {"36", "14"}, "magenta": {"35", "13"},
	"yellow": {"33", "11"}, "white": {"37", "15"}}

// Takes one of --colors, as match:fg:blue.
func (self *rgArgs) look(spec string) error {
	const parts = "(path|line|column|match):(fg|bg|style):(value)"
	malformed := fmt.Errorf("invalid color spec format: '%s'. Valid format is '%s'.", spec, parts)
	pieces := strings.Split(spec, ":")
	if len(pieces) < 2 || 3 < len(pieces) {
		return malformed
	}
	look := self.looks[strings.ToLower(pieces[0])]
	if look == nil {
		return fmt.Errorf("unrecognized output type '%s'. Choose from: path, line, column, match.", pieces[0])
	}
	kind := strings.ToLower(pieces[1])
	if kind == "none" && len(pieces) == 2 {
		*look = rgLook{}
		return nil
	}
	if kind != "fg" && kind != "bg" && kind != "style" {
		return fmt.Errorf("unrecognized spec type '%s'. Choose from: fg, bg, style, none.", pieces[1])
	}
	if len(pieces) != 3 {
		return malformed
	}
	value := strings.ToLower(pieces[2])
	if kind == "style" {
		switch value {
		case "bold", "nobold":
			look.bold = value == "bold"
		case "intense", "nointense":
			look.intense = value == "intense"
		case "underline", "nounderline":
			look.underline = value == "underline"
		default:
			return fmt.Errorf("unrecognized style attribute '%s'. Choose from: nobold, bold, nointense, intense, nounderline, underline.", pieces[2])
		}
		return nil
	}
	if _, ok := rgColorCodes[value]; !ok {
		numbers := strings.Split(value, ",")
		codes := []string{}
		for _, number := range numbers {
			code, err := strconv.ParseUint(number, 0, 8)
			if err != nil {
				if 1 < len(numbers) || strings.IndexFunc(value, unicode.IsDigit) == 0 {
					return fmt.Errorf("unrecognized RGB color triple, should be '[0-255],[0-255],[0-255]' (or a hex triple), but is '%s'", pieces[2])
				}
				return fmt.Errorf("unrecognized color name '%s'. Choose from: black, blue, green, red, cyan, magenta, yellow, white", pieces[2])
			}
			codes = append(codes, strconv.FormatUint(code, 10))
		}
		value = strings.Join(codes, ";")
	}
	if kind == "fg" {
		look.front = value
	} else {
		look.back = value
	}
	return nil
}

// The kinds of files with what --type-add and --type-clear make of them.
func (self *rgArgs) typeGlobs() (map[string][]string, error) {
	types := maps.Clone(rgTypes())
	for _, one := range self.types {
		if one.name == "type-clear" {
			delete(types, one.value)
		}
		if one.name != "type-add" {
			continue
		}
		malformed := errors.New("invalid definition (format is type:glob, e.g., html:*.html)")
		parts := strings.Split(one.value, ":")
		name := parts[0]
		isName := name != "" && name != "all" && strings.IndexFunc(name, func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }) < 0
		switch {
		case !isName || len(parts) < 2 || 3 < len(parts):
			return nil, malformed
		case len(parts) == 2:
			if parts[1] == "" {
				return nil, malformed
			}
			types[name] = append(slices.Clone(types[name]), parts[1])
		case parts[1] != "include":
			return nil, malformed
		default:
			for other := range strings.SplitSeq(parts[2], ",") {
				if types[other] == nil {
					return nil, malformed
				}
				types[name] = append(slices.Clone(types[name]), types[other]...)
			}
		}
	}
	return types, nil
}

// The rules of -t and -T.
func (self *rgArgs) typeRules() (rules []rgTypeRule, picks bool, err error) {
	types, err := self.typeGlobs()
	if err != nil {
		return nil, false, err
	}
	for _, one := range self.types {
		if one.name != "type" && one.name != "type-not" {
			continue
		}
		globs := types[one.value]
		if one.value == "all" {
			for _, name := range slices.Sorted(maps.Keys(types)) {
				globs = append(globs, types[name]...)
			}
		}
		if globs == nil {
			return nil, false, fmt.Errorf("unrecognized file type: %s", one.value)
		}
		rule := rgTypeRule{picked: one.name == "type"}
		picks = picks || rule.picked
		for _, glob := range globs {
			pattern, err := rgGlob(glob, false)
			if err != nil {
				return nil, false, fmt.Errorf("error parsing glob '%s': %w", glob, err)
			}
			rule.patterns = append(rule.patterns, pattern)
		}
		rules = append(rules, rule)
	}
	return rules, picks, nil
}
