package bash

import (
	"context"
	"path"
	"strings"
	"unicode"
)

// ripgrep's rg over a script's files and pipes, by this package's grep: its patterns, its options that both have, folders
// searched by themselves, hidden and binary files passed by, and its output as a pipe gets it. An option that grep has no
// like of is refused by its name. It reads no .gitignore. A caller with an index of its files gives an rg of its own for
// those (RgIsOf).
func init() {
	grepCommands["rg"] = Rg
}

var rgOptions = optionSpec{usage: 2, short: "e:f:ivwxcloqsSnNHILaFPUzuh.A:B:C:m:g:t:T:M:j:r:E:p0", long: map[string]string{
	"regexp=": "e", "file=": "f", "ignore-case": "i", "invert-match": "v", "word-regexp": "w", "line-regexp": "x", "count": "c", "count-matches": "count-matches",
	"files-with-matches": "l", "files-without-match": "without", "only-matching": "o", "quiet": "q", "case-sensitive": "s", "smart-case": "S", "line-number": "n",
	"no-line-number": "N", "with-filename": "H", "no-filename": "I", "follow": "L", "text": "a", "fixed-strings": "F", "pcre2": "P", "multiline": "U", "search-zip": "z",
	"unrestricted": "u", "hidden": ".", "after-context=": "A", "before-context=": "B", "context=": "C", "max-count=": "m", "glob=": "g", "type=": "t", "type-not=": "T",
	"max-columns=": "M", "threads=": "j", "replace=": "r", "encoding=": "E", "pretty": "p", "null": "0", "color=": "color", "colors=": "color", "no-heading": "ignored",
	"heading": "ignored", "no-ignore": "ignored", "no-ignore-vcs": "ignored", "sort=": "ignored", "no-messages": "messages", "trim": "trim", "json": "json", "files": "files",
	"column": "column", "vimgrep": "vimgrep", "byte-offset": "b", "stats": "stats", "passthru": "passthru", "no-config": "ignored", "line-buffered": "ignored"}}

// What rg's options are to grep, where both have the same.
var rgAsGrep = map[string]string{
	"i": "-i", "v": "-v", "w": "-w", "x": "-x", "c": "-c", "l": "-l", "without": "-L", "o": "-o", "q": "-q", "n": "-n", "H": "-H", "I": "-h", "a": "-a", "0": "-Z", "b": "-b",
	"A": "-A", "B": "-B", "C": "-C", "m": "-m", "f": "-f", "messages": "-s",
}

// Taken and without a meaning here: a terminal's looks, and files that this rg doesn't pass by.
var rgWithout = []string{"N", "s", "S", "P", "u", ".", "M", "j", "p", "color", "ignored", "F", "L", "g", "t", "T", "e"}

// The endings of the kinds of files that people name most, by rg's names for them.
var rgTypes = map[string][]string{
	"c": {"*.c", "*.h"}, "cpp": {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.h"}, "css": {"*.css", "*.scss"}, "go": {"*.go"}, "html": {"*.html", "*.htm"},
	"java": {"*.java"}, "js": {"*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue"}, "json": {"*.json"}, "kotlin": {"*.kt", "*.kts"}, "md": {"*.md", "*.markdown", "*.mdx"},
	"markdown": {"*.md", "*.markdown", "*.mdx"}, "py": {"*.py", "*.pyi"}, "python": {"*.py", "*.pyi"}, "ruby": {"*.rb"}, "rust": {"*.rs"}, "sh": {"*.sh", "*.bash", "*.zsh"},
	"sql": {"*.sql"}, "swift": {"*.swift"}, "toml": {"*.toml"}, "ts": {"*.ts", "*.tsx", "*.mts", "*.cts"}, "txt": {"*.txt"}, "xml": {"*.xml"}, "yaml": {"*.yaml", "*.yml"},
}

// The names of rg's options as they are typed.
func rgOptionName(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// The patterns and the paths of an rg call.
func rgOperands(parsed *options) (patterns []string, paths []string) {
	paths = parsed.operands
	for _, given := range parsed.given {
		if given.name == "e" {
			patterns = append(patterns, given.value)
		}
	}
	if patterns == nil && !parsed.has("f") && !parsed.has("files") && 0 < len(paths) {
		patterns, paths = paths[:1], paths[1:]
	}
	return patterns, paths
}

// Whether all that an rg call searches is below a folder: a caller's own rg may then answer it. A call that doesn't read is
// for that one to refuse.
func RgIsOf(call *Call, folder string) bool {
	parsed, err := parseOptions(call.Args, rgOptions)
	if err != nil {
		return true
	}
	_, paths := rgOperands(parsed)
	if len(paths) == 0 {
		if call.HasInput() {
			return false
		}
		paths = []string{"."}
	}
	for _, name := range paths {
		if strings.Contains(name, "://") {
			continue
		}
		if full := call.Path(name); name == "-" || full != folder && !strings.HasPrefix(full, folder+"/") {
			return false
		}
	}
	return true
}

func Rg(ctx context.Context, call *Call) int {
	parsed, status := call.options(rgOptions)
	if parsed == nil {
		return status
	}
	if parsed.has("h") {
		call.Fail("grep --help has the options that this rg takes")
		return 2
	}
	patterns, paths := rgOperands(parsed)
	if len(patterns) == 0 && !parsed.has("f") {
		call.Fail("the pattern is missing")
		return 2
	}
	args := []string{"-P"}
	if parsed.has("F") {
		args = []string{"-F"}
	}
	for _, given := range parsed.given {
		if as, ok := rgAsGrep[given.name]; ok {
			args = append(args, as)
			if given.value != "" {
				args[len(args)-1] += given.value
			}
			continue
		}
		without := false
		for _, name := range rgWithout {
			without = without || name == given.name
		}
		if !without {
			call.Fail("%s isn't here for a pipe or a file outside of the network; grep has its own", rgOptionName(given.name))
			return 2
		}
	}
	if parsed.has("S") && !parsed.has("i", "s") && strings.IndexFunc(strings.Join(patterns, ""), unicode.IsUpper) < 0 {
		args = append(args, "-i")
	}
	for _, pattern := range patterns {
		args = append(args, "-e"+pattern)
	}
	if len(paths) == 0 && !call.HasInput() {
		paths = []string{"."}
	}
	if 0 < len(paths) {
		args = append(args, "-r", "-I")
		if parsed.has("L") {
			args[len(args)-2] = "-R"
		}
		if !parsed.has(".") && !hasTwice(parsed, "u") {
			args = append(args, "--exclude-dir=.*", "--exclude=.*")
		} else {
			args = append(args, "--exclude-dir=.git")
		}
		globs, status := rgGlobs(call, parsed)
		if status != 0 {
			return status
		}
		args = append(args, globs...)
	}
	named, folders := parsed.has("H", "I"), false
	for _, name := range paths {
		info, err := call.Files.Stat(ctx, call.Path(name))
		if folders = folders || err == nil && info.IsDir(); err == nil && name == "." && len(paths) == 1 {
			// as rg says a file's name where no folder was named
			paths = nil
			break
		}
	}
	if 1 == len(paths) && !folders && !named {
		// one file by its name, whose lines come without it
		args = append(args, "-h")
	}
	args = append(append(args, "--"), paths...)
	inner := *call
	inner.Args = args
	return grepAs(regexPerl)(ctx, &inner)
}

func hasTwice(parsed *options, name string) bool {
	count := 0
	for _, given := range parsed.given {
		if given.name == name {
			count += 1
		}
	}
	return 2 <= count
}

// What -g and -t say of files' names, as grep's options.
func rgGlobs(call *Call, parsed *options) (args []string, status int) {
	for _, given := range parsed.given {
		switch given.name {
		case "g":
			option, glob := "--include=", given.value
			if inner, ok := strings.CutPrefix(glob, "!"); ok {
				option, glob = "--exclude=", inner
				if folder, ok := strings.CutSuffix(strings.TrimSuffix(glob, "/**"), "/"); ok || strings.HasSuffix(given.value, "/**") {
					option, glob = "--exclude-dir=", folder
				}
			}
			args = append(args, option+path.Base(glob))
		case "t", "T":
			globs, ok := rgTypes[given.value]
			if !ok {
				call.Fail("unrecognized file type: %s", given.value)
				return nil, 2
			}
			option := "--include="
			if given.name == "T" {
				option = "--exclude="
			}
			for _, glob := range globs {
				args = append(args, option+glob)
			}
		}
	}
	return args, 0
}
