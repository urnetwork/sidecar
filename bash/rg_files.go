package bash

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The kinds of files that rg -t knows, as ripgrep 14's --type-list prints them.
//
//go:embed rg_types.txt
var rgTypeList string

var rgTypes = sync.OnceValue(func() map[string][]string {
	types := map[string][]string{}
	for line := range strings.Lines(rgTypeList) {
		name, globs, _ := strings.Cut(strings.TrimSpace(line), ": ")
		types[name] = strings.Split(globs, ", ")
	}
	return types
})

// One rule of an ignore file, of -g or of a kind of files.
type rgRule struct {
	pattern *regexp.Regexp
	// It begins with !, which takes back what others say.
	negated    bool
	folderOnly bool
}

// The rules of one file. The last that matches holds.
type rgRules []rgRule

type rgAnswer int

const (
	rgNothing rgAnswer = iota
	rgIgnored
	rgWanted
)

func (self rgRules) answer(name string, folder bool) rgAnswer {
	text := byteText(name)
	for _, rule := range slices.Backward(self) {
		if rule.folderOnly && !folder || !rule.pattern.MatchString(text) {
			continue
		}
		if rule.negated {
			return rgWanted
		}
		return rgIgnored
	}
	return rgNothing
}

// Each byte of a name as a character of its own, as ripgrep's globs take them.
func byteText(name string) string {
	if strings.IndexFunc(name, func(c rune) bool { return utf8.RuneSelf <= c }) < 0 {
		return name
	}
	out := strings.Builder{}
	for _, c := range []byte(name) {
		out.WriteRune(rune(c))
	}
	return out.String()
}

// Reads a line of an ignore file or of -g. ok is false for one that says nothing.
func parseRgRule(line string, ignoreCase bool) (rule rgRule, ok bool, err error) {
	if strings.HasPrefix(line, "#") {
		return rule, false, nil
	}
	if !strings.HasSuffix(line, `\ `) {
		line = strings.TrimRightFunc(line, unicode.IsSpace)
	}
	if line == "" {
		return rule, false, nil
	}
	glob, negated := strings.CutPrefix(line, "!")
	glob, rooted := strings.CutPrefix(glob, "/")
	glob, folderOnly := strings.CutSuffix(glob, "/")
	if folderOnly {
		glob = strings.TrimSuffix(glob, `\`)
	}
	if !rooted && !strings.Contains(glob, "/") && glob != "**" {
		glob = "**/" + glob
	}
	switch {
	case strings.HasSuffix(glob, "/**"):
		glob += "/*"
	case glob == "**/":
		// nothing at all, which every name ends with
		glob = "**"
	}
	rule = rgRule{negated: negated, folderOnly: folderOnly}
	if rule.pattern, err = rgGlob(glob, ignoreCase); err != nil {
		return rule, false, fmt.Errorf("error parsing glob '%s': %w", line, err)
	}
	return rule, true, nil
}

// A glob as ripgrep reads it: * and ? stop at a slash, ** goes over folders, and {a,b} is any of some.
func rgGlob(glob string, ignoreCase bool) (*regexp.Regexp, error) {
	out := strings.Builder{}
	if out.WriteString(`(?s)^`); ignoreCase {
		out.WriteString(`(?i)`)
	}
	literal := func(text string) { out.WriteString(regexp.QuoteMeta(byteText(text))) }
	depth := 0
	for at := 0; at < len(glob); {
		switch c := glob[at]; c {
		case '*':
			if !strings.HasPrefix(glob[at:], "**") {
				out.WriteString(`[^/]*`)
				at += 1
				continue
			}
			begins := at == 0 || glob[at-1] == '/' || 0 < depth && strings.IndexByte("{,", glob[at-1]) >= 0
			rest := glob[at+2:]
			switch {
			case begins && strings.HasPrefix(rest, "/"):
				if at == 0 {
					out.WriteString(`(?:/?|.*/)`)
				} else {
					// the slash before is written already
					out.WriteString(`(?:|.*/)`)
				}
				at += 3
			case begins && rest == "":
				out.WriteString(`.*`)
				at += 2
			default:
				out.WriteString(`[^/]*`)
				at += 2
			}
			continue
		case '?':
			out.WriteString(`[^/]`)
		case '[':
			text, size, err := rgGlobClass(glob[at:])
			if err != nil {
				return nil, err
			}
			out.WriteString(text)
			at += size
			continue
		case '{':
			out.WriteString("(?:")
			depth += 1
		case ',':
			if depth == 0 {
				literal(",")
			} else {
				out.WriteByte('|')
			}
		case '}':
			if depth == 0 {
				literal("}")
			} else {
				out.WriteByte(')')
				depth -= 1
			}
		case '\\':
			if at += 1; at == len(glob) {
				return nil, errors.New(`dangling '\'`)
			}
			literal(glob[at : at+1])
		default:
			literal(glob[at : at+1])
		}
		at += 1
	}
	if 0 < depth {
		return nil, errors.New("unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)")
	}
	out.WriteByte('$')
	return regexp.Compile(out.String())
}

func rgGlobClass(glob string) (text string, size int, err error) {
	out := strings.Builder{}
	out.WriteByte('[')
	at := 1
	if strings.HasPrefix(glob[at:], "!") || strings.HasPrefix(glob[at:], "^") {
		out.WriteByte('^')
		at += 1
	}
	for first := true; ; first = false {
		if at == len(glob) {
			return "", 0, errors.New("unclosed character class; missing ']'")
		}
		from, width := utf8.DecodeRuneInString(glob[at:])
		if from == ']' && !first {
			break
		}
		at += width
		to := from
		if rest := glob[at:]; strings.HasPrefix(rest, "-") && 1 < len(rest) && rest[1] != ']' {
			to, width = utf8.DecodeRuneInString(rest[1:])
			at += 1 + width
			if to < from {
				return "", 0, fmt.Errorf("invalid range; '%c' > '%c'", from, to)
			}
		}
		fmt.Fprintf(&out, `\x{%x}-\x{%x}`, from, to)
	}
	out.WriteByte(']')
	return out.String(), at + 1, nil
}

// The kinds of ignore files, the first of which holds against those after it.
const (
	rgOwnIgnore = iota
	rgPlainIgnore
	rgGitIgnore
	rgGitExclude
	rgIgnoreKinds
)

// What the ignore files of a folder say, and those of the folders above it.
type rgFolder struct {
	above *rgFolder
	name  string
	// It is the root of a git repository.
	git   bool
	rules [rgIgnoreKinds]rgRules
	// The walk doesn't begin here or above, but further below.
	outside bool
}

// Finds the files that a search is of.
type rgWalker struct {
	call *Call
	args *rgArgs
	// What -g and its like say, the rules of --ignore-file, and those of -t and -T.
	globs, extra rgRules
	types        []rgTypeRule
	picksTypes   bool
	visit        func(file *rgFile) bool
	// Errors are said of a walk in order otherwise than of one that ripgrep does with many threads.
	ordered bool
	fail    func(format string, values ...any)
	// Says what is no failure.
	warn func(format string, values ...any)
}

type rgTypeRule struct {
	patterns []*regexp.Regexp
	picked   bool
}

type rgFile struct {
	// As it is printed.
	name string
	info fs.FileInfo
	// It is given by its name, and not found.
	given bool
}

// An error in ripgrep's words, with the number that Linux has for it.
func rgErrorText(err error) string {
	text, number := errorText(err), 0
	switch {
	case errors.Is(err, fs.ErrNotExist):
		number = 2
	case errors.Is(err, fs.ErrPermission):
		number = 13
	case errors.Is(err, ErrNotDirectory):
		number = 20
	case errors.Is(err, ErrIsDirectory):
		number = 21
	case text == "Too many levels of symbolic links":
		number = 40
	default:
		return text
	}
	return fmt.Sprintf("%s (os error %d)", text, number)
}

func (self *rgWalker) failFile(name string, err error) {
	if self.ordered {
		self.fail("%s: IO error for operation on %s: %s", name, name, rgErrorText(err))
		return
	}
	self.fail("%s: %s", name, rgErrorText(err))
}

func (self *rgWalker) readRules(ctx context.Context, name string, shown string) rgRules {
	content, err := self.call.scriptFile(ctx, name)
	if err != nil {
		return nil
	}
	rules := rgRules{}
	number := 0
	for line := range strings.Lines(content) {
		if number += 1; number == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		rule, ok, err := parseRgRule(strings.TrimRight(line, "\r\n"), self.args.foldsIgnore)
		if err != nil {
			if !self.args.hidesIgnore {
				self.warn("%s: line %d: %s", shown, number, err)
			}
			continue
		}
		if ok {
			rules = append(rules, rule)
		}
	}
	return rules
}

// The rules of a folder, by its whole name and as it is printed.
func (self *rgWalker) folder(ctx context.Context, above *rgFolder, name string, shown string) *rgFolder {
	folder := &rgFolder{above: above, name: name}
	read := func(kind int, file string) {
		folder.rules[kind] = self.readRules(ctx, path.Join(name, file), joinName(shown, file))
	}
	if !self.args.noDotIgnore {
		read(rgOwnIgnore, ".rgignore")
		read(rgPlainIgnore, ".ignore")
	}
	if !self.args.noGitIgnore {
		_, err := self.call.Files.Stat(ctx, path.Join(name, ".git"))
		folder.git = err == nil
		read(rgGitIgnore, ".gitignore")
		if !self.args.noGitExclude && folder.git {
			read(rgGitExclude, ".git/info/exclude")
		}
	}
	return folder
}

// The rules of all folders above one that a walk begins at.
func (self *rgWalker) above(ctx context.Context, name string) *rgFolder {
	names := []string{}
	for name != "/" {
		name = path.Dir(name)
		names = append(names, name)
	}
	folder := (*rgFolder)(nil)
	for _, name := range slices.Backward(names) {
		if self.args.noParentIgnore {
			_, err := self.call.Files.Stat(ctx, path.Join(name, ".git"))
			folder = &rgFolder{above: folder, name: name, git: err == nil && !self.args.noGitIgnore}
		} else {
			folder = self.folder(ctx, folder, name, name)
		}
		folder.outside = true
	}
	return folder
}

// What the ignore files say of a file, by its whole name.
func (self *rgFolder) answer(full string, isFolder bool, needsGit bool) rgAnswer {
	answers := [rgIgnoreKinds]rgAnswer{}
	inGit := !needsGit
	for folder := self; folder != nil; folder = folder.above {
		inGit = inGit || folder.git
	}
	ended := false
	for folder := self; folder != nil; folder = folder.above {
		for kind, rules := range folder.rules {
			if answers[kind] != rgNothing || (kind == rgGitIgnore || kind == rgGitExclude) && (!inGit || ended) {
				continue
			}
			answers[kind] = rules.answer(strings.TrimPrefix(strings.TrimPrefix(full, folder.name), "/"), isFolder)
		}
		// what is above a repository says nothing of its files
		ended = ended || folder.git
	}
	for _, answer := range answers {
		if answer != rgNothing {
			return answer
		}
	}
	return rgNothing
}

// Whether a file is left out: by -g, by the ignore files, by its kind, or as a hidden one.
func (self *rgWalker) isOut(folder *rgFolder, shown string, full string, isFolder bool) bool {
	if 0 < len(self.globs) {
		name := strings.TrimPrefix(shown, "./")
		if path.IsAbs(name) {
			name = strings.TrimPrefix(name, strings.TrimSuffix(self.call.Dir, "/")+"/")
		}
		// a glob names what is wanted, and one with ! what isn't
		switch self.globs.answer(name, isFolder) {
		case rgIgnored:
			return false
		case rgWanted:
			return true
		}
		if !isFolder && slices.ContainsFunc(self.globs, func(rule rgRule) bool { return !rule.negated }) {
			return true
		}
	}
	answer := folder.answer(full, isFolder, !self.args.noRequireGit)
	if answer == rgNothing && 0 < len(self.extra) {
		answer = self.extra.answer(strings.TrimPrefix(strings.TrimPrefix(full, self.call.Dir), "/"), isFolder)
	}
	if answer == rgIgnored {
		return true
	}
	if !isFolder && 0 < len(self.types) {
		base := byteText(path.Base(full))
		picked := self.picksTypes
		for _, rule := range slices.Backward(self.types) {
			if slices.ContainsFunc(rule.patterns, func(one *regexp.Regexp) bool { return one.MatchString(base) }) {
				if !rule.picked {
					return true
				}
				answer, picked = rgWanted, false
				break
			}
		}
		if picked {
			return true
		}
	}
	return !self.args.hidden && answer != rgWanted && strings.HasPrefix(path.Base(full), ".")
}

// Walks a name of the command line. shown is what is printed before the names in it.
func (self *rgWalker) walk(ctx context.Context, name string, shown string) bool {
	info, err := self.call.Files.Stat(ctx, self.call.Path(name))
	switch {
	case name == "":
		err = fs.ErrNotExist
	case err == nil && strings.HasSuffix(name, "/") && !info.IsDir():
		err = ErrNotDirectory
	}
	if err != nil {
		self.failFile(name, err)
		return true
	}
	if !info.IsDir() {
		return self.visit(&rgFile{name: name, info: info, given: true})
	}
	if self.args.depth == 0 {
		return true
	}
	full := self.call.Path(name)
	folder := self.folder(ctx, self.above(ctx, full), full, name)
	return self.inside(ctx, folder, full, shown, 1, []string{self.call.realName(ctx, full)}, []string{name})
}

// Walks a folder. reals are the folders that lead to it with their links followed, and names as they are printed.
func (self *rgWalker) inside(ctx context.Context, folder *rgFolder, full string, shown string, depth int, reals []string, names []string) bool {
	entries, err := self.call.Files.ReadDir(ctx, full)
	if err != nil {
		self.failFile(names[len(names)-1], err)
		return true
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return false
		}
		info, err := entry.Info()
		if err == nil && isGenerated(info) {
			continue
		}
		name, inner := joinName(shown, entry.Name()), path.Join(full, entry.Name())
		if shown == "" {
			name = entry.Name()
		}
		if err != nil {
			self.failFile(name, err)
			continue
		}
		linked := info.Mode()&fs.ModeSymlink != 0
		if linked {
			if !self.args.follow {
				continue
			}
			if info, err = self.call.Files.Stat(ctx, inner); err != nil {
				self.failFile(name, err)
				continue
			}
		}
		if self.isOut(folder, name, inner, info.IsDir()) {
			continue
		}
		if !info.IsDir() {
			if 0 <= self.args.mostSize && self.args.mostSize < info.Size() {
				continue
			}
			if !self.visit(&rgFile{name: name, info: info}) {
				return false
			}
			continue
		}
		if 0 <= self.args.depth && self.args.depth <= depth || self.call.Settings.WalkDepth <= depth {
			continue
		}
		real := inner
		if self.args.follow {
			real = self.call.realName(ctx, inner)
		}
		if at := slices.Index(reals, real); linked && 0 <= at {
			self.fail("File system loop found: %s points to an ancestor %s", name, names[at])
			continue
		}
		if !self.inside(ctx, self.folder(ctx, folder, inner, name), inner, name, depth+1, append(slices.Clone(reals), real), append(slices.Clone(names), name)) {
			return false
		}
	}
	return true
}
