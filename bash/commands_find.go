package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// find and xargs. In init, since both run other commands.
var findCommands = map[string]Command{}

func init() {
	findCommands["find"] = find
	findCommands["xargs"] = xargs
}

// A file as find's tests see it.
type found struct {
	name  string
	info  fs.FileInfo
	depth int
	start string
}

type findTest func(ctx context.Context, file *found) bool

type finder struct {
	call               *Call
	words              []string
	least, most        int
	depthFirst, follow bool
	// Links of the command line alone are followed.
	followStarts bool
	// -depth was asked for, and not only what -delete needs.
	asksDepth, deletes, prunes bool
	acts                       bool
	// How -regex is written, by -regextype's name for it.
	regexType string
	// The globs that names have to fit, and whether any did.
	nameGlobs   []string
	nameMatched bool
	// The last test that takes a pattern, for the word on one that the shell has spread.
	patternWord string
	pruned      bool
	quit        bool
	status      int
	// The start of the day that -daystart counts from, zero for now.
	now time.Time
	// Files that -exec ... + has gathered, by the words of its command.
	batches []*findBatch
	// Files that -fprint and its like write, by their names.
	nameFiles map[string]*bufio.Writer
	closers   []func() error
	// Answers to -ok.
	answers *bufio.Reader
}

type findBatch struct {
	words []string
	names []string
	// Where the command runs, for -execdir, "" for where the script is.
	folder string
}

func find(ctx context.Context, call *Call) int {
	finder := &finder{call: call, most: call.Settings.WalkDepth, now: call.now(), regexType: "findutils-default", nameFiles: map[string]*bufio.Writer{}}
	words := call.Args
options:
	for 0 < len(words) {
		switch words[0] {
		case "-L", "-H", "-P":
			finder.follow, finder.followStarts = words[0] == "-L", words[0] == "-H"
		case "--":
			words = words[1:]
			break options
		case "--help", "-help", "--version", "-version":
			return call.about(&options{given: []option{{name: strings.TrimLeft(words[0], "-")}}}, optionSpec{long: map[string]string{"help": "help", "version": "version"}},
				"Usage: find [-H] [-L] [-P] [path...] [expression]\n\n"+strings.Join(findWords(), " "), "findutils 4.10.0")
		default:
			break options
		}
		words = words[1:]
	}
	starts := []string{}
	for 0 < len(words) && !(1 < len(words[0]) && words[0][0] == '-') && !slices.Contains([]string{"(", ")", "!"}, words[0]) {
		starts = append(starts, words[0])
		words = words[1:]
	}
	if len(starts) == 0 {
		starts = []string{"."}
	}
	defer finder.close()
	finder.words = words
	test, err := finder.expression(ctx)
	if err != nil {
		call.Fail("%s", err)
		return 1
	}
	// a folder that no name could have made fit wasn't looked for
	at := slices.Index(words, "-type")
	filesOnly := 0 <= at && at+1 < len(words) && words[at+1] == "f" && !slices.ContainsFunc(words, func(word string) bool { return slices.Contains([]string{"-o", "-or", "!", "-not", ","}, word) })
	var watched *watchedSearch
	if 0 < len(finder.nameGlobs) {
		watched = call.watchSearch(&Search{Patterns: finder.nameGlobs, Names: true, Places: starts})
		defer func() { watched.end(false) }()
	}
	for _, start := range starts {
		visit := func(name string, info fs.FileInfo, depth int) {
			if depth < finder.least || finder.most < depth || finder.quit {
				return
			}
			if !filesOnly || info == nil || !info.IsDir() {
				watched.entry(name, info)
			}
			file := &found{name: name, info: info, depth: depth, start: start}
			fits := test(ctx, file)
			if fits || finder.nameMatched {
				watched.end(true)
			}
			if fits && !finder.acts {
				call.print("%s\n", name)
			}
		}
		finder.walk(ctx, start, 0, nil, visit)
	}
	for _, batch := range finder.batches {
		finder.runBatch(ctx, batch)
	}
	if ctx.Err() != nil {
		return 1
	}
	return finder.status
}

func (self *finder) close() {
	for _, close := range self.closers {
		if err := close(); err != nil {
			self.status = self.call.Fail("%s", errorText(err))
		}
	}
}

// The whole expression, with what may stand in it only once it is there.
func (self *finder) expression(ctx context.Context) (findTest, error) {
	if len(self.words) == 0 {
		return func(context.Context, *found) bool { return true }, nil
	}
	test, err := self.either(ctx)
	switch {
	case err != nil:
		return nil, err
	case self.next() == ")":
		return nil, errors.New("you have too many ')'")
	case 0 < len(self.words):
		return nil, errors.New(self.strayWord(self.words[0]))
	case self.deletes && self.prunes && !self.asksDepth:
		return nil, errors.New("The -delete action automatically turns on -depth, but -prune does nothing when -depth is in effect.  If you want to carry on anyway, just explicitly use the -depth option.")
	}
	return test, nil
}

// What to say of a word that is no test, as a file's name behind them is.
func (self *finder) strayWord(word string) string {
	text := fmt.Sprintf("paths must precede expression: `%s'", word)
	if _, err := self.call.Files.Lstat(context.Background(), self.call.Path(word)); err == nil && self.patternWord != "" {
		text += fmt.Sprintf("\n%s: possible unquoted pattern after predicate `%s'?", self.call.Name, self.patternWord)
	}
	return text
}

// What a name says of a file, a link followed where it is asked for.
func (self *finder) info(ctx context.Context, name string, follow bool) (fs.FileInfo, error) {
	if name == "" {
		return nil, fs.ErrNotExist
	}
	info, err := self.call.Files.Lstat(ctx, self.call.Path(name))
	if err != nil {
		return nil, err
	}
	slash := strings.HasSuffix(name, "/")
	if (follow || slash) && info.Mode()&fs.ModeSymlink != 0 {
		if target, targetErr := self.call.Files.Stat(ctx, self.call.Path(name)); targetErr == nil {
			info = target
		} else if slash {
			return nil, targetErr
		}
	}
	if slash && !info.IsDir() {
		return nil, ErrNotDirectory
	}
	return info, nil
}

// Walks a name and all below it. above are the folders that lead to it, by their own names.
func (self *finder) walk(ctx context.Context, name string, depth int, above []string, visit func(name string, info fs.FileInfo, depth int)) {
	if ctx.Err() != nil || self.quit {
		return
	}
	info, err := self.info(ctx, name, self.follow || self.followStarts && depth == 0)
	if err != nil {
		self.status = self.call.Fail("%s: %s", quoteOperand(name), errorText(err))
		return
	}
	if self.follow && info.IsDir() {
		// a link may lead to a folder that the walk is in
		whole := self.call.realName(ctx, name)
		if at := slices.Index(above, whole); 0 <= at {
			self.status = self.call.Fail("File system loop detected; %s is part of the same file system loop as %s.", quoteOperand(name), quoteOperand(above[at]))
			return
		}
		above = append(slices.Clone(above), whole)
	}
	self.pruned = false
	if !self.depthFirst {
		visit(name, info, depth)
	}
	if info.IsDir() && !(self.pruned && !self.depthFirst) && depth < self.most {
		entries, err := self.call.Files.ReadDir(ctx, self.call.Path(name))
		if err != nil {
			self.status = self.call.Fail("%s: %s", quoteOperand(name), errorText(err))
		}
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && isGenerated(info) {
				continue
			}
			self.walk(ctx, joinName(name, entry.Name()), depth+1, above, visit)
		}
	}
	if self.depthFirst && !self.quit {
		visit(name, info, depth)
	}
}

// A name with every link on its way followed, as far as there is one.
func (self *Call) realName(ctx context.Context, name string) string {
	full := self.Path(name)
	for range self.Settings.LinkCount {
		again := false
		for at := 1; at <= len(full) && !again; at++ {
			if at < len(full) && full[at] != '/' {
				continue
			}
			target, err := self.Files.Readlink(ctx, full[:at])
			if err != nil {
				continue
			}
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(full[:at]), target)
			}
			full, again = path.Join(target, full[at:]), true
		}
		if !again {
			break
		}
	}
	return full
}

func (self *finder) next() string {
	if len(self.words) == 0 {
		return ""
	}
	return self.words[0]
}

// a -o b, and a , b.
func (self *finder) either(ctx context.Context) (findTest, error) {
	left, err := self.both(ctx)
	for err == nil && (self.next() == "-o" || self.next() == "-or" || self.next() == ",") {
		word := self.next()
		self.words = self.words[1:]
		if len(self.words) == 0 {
			return nil, fmt.Errorf("expected an expression after %s", quoteOperand(word))
		}
		var right findTest
		if right, err = self.both(ctx); err != nil {
			break
		}
		first := left
		left = func(ctx context.Context, file *found) bool {
			if word == "," {
				first(ctx, file)
				return right(ctx, file)
			}
			return first(ctx, file) || right(ctx, file)
		}
	}
	return left, err
}

func (self *finder) both(ctx context.Context) (findTest, error) {
	switch word := self.next(); word {
	case "-o", "-or", "-a", "-and", ",":
		return nil, fmt.Errorf("invalid expression; you have used a binary operator %s with nothing before it.", quoteOperand(word))
	}
	left, err := self.one(ctx)
	for err == nil && 0 < len(self.words) && !slices.Contains([]string{"-o", "-or", ",", ")"}, self.next()) {
		if word := self.next(); word == "-a" || word == "-and" {
			if self.words = self.words[1:]; len(self.words) == 0 {
				return nil, fmt.Errorf("expected an expression after %s", quoteOperand(word))
			}
		}
		var right findTest
		if right, err = self.one(ctx); err != nil {
			break
		}
		first := left
		left = func(ctx context.Context, file *found) bool { return first(ctx, file) && right(ctx, file) }
	}
	return left, err
}

// A number as find's tests take it: +n more, -n less, n as many.
func findNumber(text string) (compare func(value int64) bool, err error) {
	digits := strings.TrimLeft(text, "+-")
	wanted, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(text, "+"):
		return func(value int64) bool { return wanted < value }, nil
	case strings.HasPrefix(text, "-"):
		return func(value int64) bool { return value < wanted }, nil
	}
	return func(value int64) bool { return value == wanted }, nil
}

func (self *finder) one(ctx context.Context) (findTest, error) {
	call, word := self.call, self.words[0]
	self.words = self.words[1:]
	take := func() (string, error) {
		if len(self.words) == 0 {
			return "", fmt.Errorf("missing argument to `%s'", word)
		}
		value := self.words[0]
		self.words = self.words[1:]
		return value, nil
	}
	always := func(act func()) (findTest, error) {
		act()
		return func(context.Context, *found) bool { return true }, nil
	}
	switch word {
	case "(":
		if len(self.words) == 0 {
			return nil, errors.New("invalid expression; expected to find a ')' but didn't see one. Perhaps you need an extra predicate after '('")
		}
		if self.next() == ")" {
			return nil, errors.New("invalid expression; empty parentheses are not allowed.")
		}
		test, err := self.either(ctx)
		if err != nil {
			return nil, err
		}
		if self.next() != ")" {
			if 0 < len(self.words) {
				return nil, errors.New(self.strayWord(self.words[0]))
			}
			return nil, errors.New("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
		}
		self.words = self.words[1:]
		return test, nil
	case ")":
		return nil, errors.New("you have too many ')'")
	case "!", "-not":
		if len(self.words) == 0 {
			return nil, fmt.Errorf("expected an expression after %s", quoteOperand(word))
		}
		test, err := self.one(ctx)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, file *found) bool { return !test(ctx, file) }, nil
	case "-depth", "-d":
		return always(func() { self.depthFirst, self.asksDepth = true, true })
	case "-xdev", "-mount", "-noleaf", "-warn", "-nowarn", "-ignore_readdir_race", "-noignore_readdir_race":
		return always(func() {})
	case "-follow":
		return always(func() { self.follow = true })
	case "-daystart":
		return always(func() {
			today := self.now.In(call.zone())
			self.now = time.Date(today.Year(), today.Month(), today.Day()+1, 0, 0, 0, 0, call.zone())
		})
	case "-true":
		return always(func() {})
	case "-false":
		return func(context.Context, *found) bool { return false }, nil
	case "-prune":
		self.prunes = true
		return func(context.Context, *found) bool { self.pruned = true; return true }, nil
	case "-quit":
		self.acts = true
		return func(context.Context, *found) bool { self.quit = true; return true }, nil
	case "-print", "-print0", "-ls":
		self.acts = true
		return func(ctx context.Context, file *found) bool {
			fmt.Fprint(call.Stdout, self.shown(ctx, word, file))
			return true
		}, nil
	case "-delete":
		self.acts, self.depthFirst, self.deletes = true, true, true
		return func(ctx context.Context, file *found) bool {
			if file.name == "." {
				return true
			}
			if err := call.Files.Remove(ctx, call.Path(file.name)); err != nil {
				self.status = call.Fail("cannot delete %s: %s", quoteOperand(file.name), errorText(err))
				return false
			}
			return true
		}, nil
	case "-empty":
		return func(ctx context.Context, file *found) bool {
			if file.info.IsDir() {
				entries, err := call.Files.ReadDir(ctx, call.Path(file.name))
				return err == nil && len(entries) == 0
			}
			return file.info.Mode().IsRegular() && file.info.Size() == 0
		}, nil
	case "-readable", "-writable", "-executable":
		bits := map[string]fs.FileMode{"-readable": 0o444, "-writable": 0o222, "-executable": 0o111}[word]
		return func(_ context.Context, file *found) bool { return file.info.Mode().Perm()&bits != 0 }, nil
	case "-exec", "-execdir", "-ok", "-okdir":
		return self.runs(word)
	case "-nouser", "-nogroup":
		return func(context.Context, *found) bool { return false }, nil
	}
	if !strings.HasPrefix(word, "-") || word == "-" {
		return nil, errors.New(self.strayWord(word))
	}
	if newer, ok := strings.CutPrefix(word, "-newer"); ok && len(newer) == 2 {
		for i, letter := range newer {
			if !strings.ContainsRune([]string{"aBcm", "aBcmt"}[i], letter) {
				return nil, fmt.Errorf("invalid predicate `%s'", word)
			}
			if letter == 'B' {
				return nil, fmt.Errorf("This system does not provide a way to find the birth time of a file.\n%s: invalid predicate `%s'", call.Name, word)
			}
		}
	} else if !slices.Contains(findValues, word) {
		return nil, fmt.Errorf("unknown predicate `%s'", word)
	}
	value, err := take()
	if err != nil {
		return nil, err
	}
	newerThan := func(name string) (findTest, error) {
		info, err := self.info(ctx, name, true)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", quoteOperand(name), errorText(err))
		}
		return func(_ context.Context, file *found) bool { return file.info.ModTime().After(info.ModTime()) }, nil
	}
	number := func(convert func(file *found) int64) (findTest, error) {
		compare, err := findNumber(value)
		if err != nil {
			return nil, fmt.Errorf("invalid argument `%s' to `%s'", value, word)
		}
		return func(_ context.Context, file *found) bool { return compare(convert(file)) }, nil
	}
	glob := func(pattern string, folds bool, part func(file *found) string) (findTest, error) {
		self.patternWord = word
		if folds {
			pattern = strings.ToLower(pattern)
		}
		matcher, err := globPattern(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid argument `%s' to `%s'", value, word)
		}
		return func(_ context.Context, file *found) bool {
			text := part(file)
			if folds {
				text = strings.ToLower(text)
			}
			return matcher.MatchString(text)
		}, nil
	}
	// a test of names, whose glob and whose finds are noted
	named := func(test findTest, err error) (findTest, error) {
		if err != nil {
			return nil, err
		}
		self.nameGlobs = append(self.nameGlobs, value)
		return func(ctx context.Context, file *found) bool {
			fits := test(ctx, file)
			self.nameMatched = self.nameMatched || fits
			return fits
		}, nil
	}
	now := self.now
	switch word {
	case "-maxdepth", "-mindepth":
		depth, err := strconv.Atoi(value)
		if err != nil || depth < 0 {
			return nil, fmt.Errorf("Expected a positive decimal integer argument to %s, but got %s", word, quoteOperand(value))
		}
		return always(func() {
			if word == "-maxdepth" {
				self.most = min(depth, self.most)
			} else {
				self.least = depth
			}
		})
	case "-name", "-iname":
		return named(glob(value, word == "-iname", func(file *found) string { return path.Base(file.name) }))
	case "-links", "-inum", "-uid", "-gid":
		compare, err := findNumber(value)
		if err != nil {
			return nil, fmt.Errorf("non-numeric argument to %s: %s", word, quoteOperand(value))
		}
		return func(ctx context.Context, file *found) bool {
			switch word {
			case "-links":
				return compare(self.linkCount(ctx, file))
			case "-inum":
				return compare(self.number(ctx, file))
			}
			return compare(1000)
		}, nil
	case "-samefile":
		info, err := self.info(ctx, value, self.follow)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", quoteOperand(value), errorText(err))
		}
		same := self.place(ctx, value, info)
		return func(ctx context.Context, file *found) bool { return self.place(ctx, file.name, file.info) == same }, nil
	case "-fprint", "-fprint0", "-fls", "-fprintf":
		layout := ""
		if word == "-fprintf" {
			if len(self.words) == 0 {
				return nil, fmt.Errorf("missing argument to `%s'", word)
			}
			layout, self.words = self.words[0], self.words[1:]
			if err := self.checkLayout(layout); err != nil {
				return nil, err
			}
		}
		out, err := self.output(ctx, value)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", quoteOperand(value), errorText(err))
		}
		self.acts = true
		return func(ctx context.Context, file *found) bool {
			if word == "-fprintf" {
				fmt.Fprint(out, self.layout(ctx, layout, file))
			} else {
				fmt.Fprint(out, self.shown(ctx, "-"+word[2:], file))
			}
			return true
		}, nil
	case "-path", "-wholename", "-ipath", "-iwholename":
		return named(glob(value, strings.HasPrefix(word, "-i"), func(file *found) string { return file.name }))
	case "-lname", "-ilname":
		return glob(value, word == "-ilname", func(file *found) string {
			target, _ := call.Files.Readlink(ctx, call.Path(file.name))
			return target
		})
	case "-regextype":
		if !slices.Contains(findRegexTypes, value) {
			quoted := []string{}
			for _, one := range findRegexTypes {
				quoted = append(quoted, quoteOperand(one))
			}
			return nil, fmt.Errorf("Unknown regular expression type %s; valid types are %s.", quoteOperand(value), strings.Join(quoted, ", "))
		}
		return always(func() { self.regexType = value })
	case "-regex", "-iregex":
		args := regexArgs{ignoreCase: word == "-iregex", whole: true, bytes: !call.unicode(), ctx: ctx, settings: call.Settings}
		switch self.regexType {
		case "findutils-default", "emacs":
			args.kind, args.without = regexEmacs, "classes"
		case "gnu-awk", "posix-egrep", "egrep", "posix-extended":
			args.kind = regexExtended
		case "posix-awk":
			args.kind, args.without = regexExtended, "letters"
		case "awk":
			args.kind, args.without = regexExtended, "letters intervals"
		case "posix-minimal-basic":
			args.kind, args.without = regexBasic, "repeats"
		}
		compiled, err := args.compile(value)
		if err != nil {
			return nil, fmt.Errorf("failed to compile regular expression %s: %s", quoteOperand(value), err)
		}
		if hasDigitLetter(value) {
			call.hint(`\d is no digit in find: it stood for the letter d here. Write [0-9]`)
		}
		return func(_ context.Context, file *found) bool { return compiled.MatchString(file.name) }, nil
	case "-type", "-xtype":
		kinds := strings.Split(value, ",")
		for i, kind := range kinds {
			switch {
			case value == "":
				return nil, fmt.Errorf("Arguments to %s should contain at least one letter", word)
			case kind == "" && i == len(kinds)-1:
				return nil, fmt.Errorf("Last file type in list argument to %s is missing, i.e., list is ending on: ','", word)
			case kind == "" || strings.IndexByte("bcdDpfls", kind[0]) < 0:
				return nil, fmt.Errorf("Unknown argument to %s: %s", word, value[strings.Index(value, kind):][:min(1, len(kind))])
			case 1 < len(kind):
				return nil, fmt.Errorf("Must separate multiple arguments to %s using: ','", word)
			}
		}
		return func(ctx context.Context, file *found) bool {
			kind := kindLetter(file.info)
			if word == "-xtype" {
				kind = self.otherKind(ctx, file)
			}
			return slices.Contains(kinds, kind)
		}, nil
	case "-size":
		digits, unit := value, int64(512)
		if value == "" {
			return nil, errors.New("invalid null argument to -size")
		}
		if last := value[len(value)-1]; last < '0' || '9' < last {
			at := strings.IndexByte("bcwkMG", last)
			if at < 0 {
				return nil, fmt.Errorf("invalid -size type `%c'", last)
			}
			unit = []int64{512, 1, 2, 1024, 1024 * 1024, 1024 * 1024 * 1024}[at]
			digits = value[:len(value)-1]
		}
		compare, err := findNumber(digits)
		if err != nil {
			return nil, fmt.Errorf("Invalid argument `%s' to -size", value)
		}
		return func(_ context.Context, file *found) bool { return compare((sizeOf(file.info) + unit - 1) / unit) }, nil
	case "-mtime", "-atime", "-ctime":
		return number(func(file *found) int64 { return int64(now.Sub(file.info.ModTime()) / (24 * time.Hour)) })
	case "-mmin", "-amin", "-cmin":
		return number(func(file *found) int64 {
			return int64((now.Sub(file.info.ModTime()) + time.Minute - 1) / time.Minute)
		})
	case "-newer", "-anewer", "-cnewer":
		return newerThan(value)
	case "-perm":
		return self.mode(value)
	case "-user", "-group":
		if value != call.shell.user && !isDigits(value) {
			return nil, fmt.Errorf("invalid %s name or %s argument to %s: %s", word[1:], map[string]string{"-user": "UID", "-group": "GID"}[word], word, quoteOperand(value))
		}
		return func(context.Context, *found) bool { return value == call.shell.user || value == "1000" }, nil
	case "-printf":
		if err := self.checkLayout(value); err != nil {
			return nil, err
		}
		self.acts = true
		return func(ctx context.Context, file *found) bool {
			call.print("%s", self.layout(ctx, value, file))
			return true
		}, nil
	}
	if !strings.HasSuffix(word, "t") {
		return newerThan(value)
	}
	at, err := parseDate(value, now, call.zone())
	if err != nil {
		return nil, fmt.Errorf("I cannot figure out how to interpret %s as a date or time", quoteOperand(value))
	}
	return func(_ context.Context, file *found) bool { return file.info.ModTime().After(at) }, nil
}

// A file's kind by find's letter.
func kindLetter(info fs.FileInfo) string {
	return strings.Replace(modeText(info.Mode())[:1], "-", "f", 1)
}

// What -xtype says: the kind of what a link leads to, or of the link itself where links are followed.
func (self *finder) otherKind(ctx context.Context, file *found) string {
	ask := self.call.Files.Stat
	if self.follow {
		ask = self.call.Files.Lstat
	}
	info, err := ask(ctx, self.call.Path(file.name))
	if err != nil {
		return "l"
	}
	return kindLetter(info)
}

// The one place that a file has, by which two names of it are the same.
func (self *finder) place(ctx context.Context, name string, info fs.FileInfo) string {
	if info.Mode()&fs.ModeSymlink != 0 {
		return joinName(self.call.realName(ctx, path.Dir(self.call.Path(name))), path.Base(name))
	}
	return self.call.realName(ctx, name)
}

// A number that a file keeps while it has its name, since these files have none of their own.
func (self *finder) number(ctx context.Context, file *found) int64 {
	const bits = 48
	hash := fnv.New64a()
	hash.Write([]byte(self.place(ctx, file.name, file.info)))
	return int64(hash.Sum64() & (1<<bits - 1))
}

// How many names a file has: one, and for a folder also those from inside it.
func (self *finder) linkCount(ctx context.Context, file *found) int64 {
	count := int64(1)
	if file.info.IsDir() {
		entries, _ := self.call.Files.ReadDir(ctx, self.call.Path(file.name))
		count += 1
		for _, entry := range entries {
			if entry.IsDir() {
				count += 1
			}
		}
	}
	return count
}

// The file that -fprint and its like write to, made at once whether anything is found or not.
func (self *finder) output(ctx context.Context, name string) (*bufio.Writer, error) {
	full := self.call.Path(name)
	if out := self.nameFiles[full]; out != nil {
		return out, nil
	}
	file, err := self.call.openStream(ctx, name, writeNew)
	if err != nil {
		return nil, err
	}
	out := bufio.NewWriter(file)
	self.nameFiles[full] = out
	self.closers = append(self.closers, func() error { return errors.Join(out.Flush(), file.Close()) })
	return out, nil
}

// -perm's test: a mode as it is, all of its bits with -, or any with /.
func (self *finder) mode(value string) (findTest, error) {
	digits, kind := value, byte(0)
	if value != "" && (value[0] == '-' || value[0] == '/') {
		digits, kind = value[1:], value[0]
	}
	mode, err := strconv.ParseUint(digits, 8, 12)
	if err != nil {
		var ok bool
		if mode, ok = symbolicMode(digits); !ok {
			return nil, fmt.Errorf("invalid mode %s", quoteOperand(value))
		}
	}
	return func(_ context.Context, file *found) bool {
		bits := uint64(file.info.Mode().Perm())
		switch kind {
		case '-':
			return bits&mode == mode
		case '/':
			return mode == 0 || bits&mode != 0
		}
		return bits == mode
	}, nil
}

// The bits that chmod's letters give a file that has none, as u=rw,go+r.
func symbolicMode(text string) (mode uint64, ok bool) {
	for part := range strings.SplitSeq(text, ",") {
		at := strings.IndexAny(part, "=+-")
		if at < 0 || strings.Trim(part[:at], "ugoa") != "" {
			return 0, false
		}
		who := uint64(0)
		for _, letter := range part[:at] {
			who |= map[rune]uint64{'u': 0o700, 'g': 0o070, 'o': 0o007, 'a': 0o777}[letter]
		}
		if at == 0 {
			who = 0o777
		}
		for rest := part[at:]; rest != ""; {
			sign, bits := rest[0], uint64(0)
			end := strings.IndexAny(rest[1:], "=+-") + 1
			if end == 0 {
				end = len(rest)
			}
			for _, letter := range rest[1:end] {
				bit, known := map[rune]uint64{'r': 0o444, 'w': 0o222, 'x': 0o111, 'X': 0, 's': 0, 't': 0}[letter]
				if !known {
					return 0, false
				}
				bits |= bit
			}
			switch sign {
			case '=':
				mode = mode&^who | bits&who
			case '+':
				mode |= bits & who
			case '-':
				mode &^= bits & who
			}
			rest = rest[end:]
		}
	}
	return mode, true
}

// The kinds of -regex, in the order GNU's names them.
var findRegexTypes = []string{"findutils-default", "ed", "emacs", "gnu-awk", "grep", "posix-awk", "awk", "posix-basic", "posix-egrep", "egrep", "posix-extended", "posix-minimal-basic", "sed"}

// The tests that take a value, for the word on one that lacks it.
var findValues = []string{"-maxdepth", "-mindepth", "-name", "-iname", "-path", "-wholename", "-ipath", "-iwholename", "-lname", "-ilname", "-regextype", "-regex", "-iregex",
	"-type", "-xtype", "-size", "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin", "-newer", "-anewer", "-cnewer", "-perm", "-user", "-group", "-uid", "-gid", "-printf", "-links", "-inum",
	"-samefile", "-fprint", "-fprint0", "-fprintf", "-fls"}

// Every word of an expression, for --help.
func findWords() []string {
	return append([]string{"( EXPR )", "! EXPR", "-not", "-a", "-and", "-o", "-or", ",", "-depth", "-daystart", "-follow", "-mount", "-xdev", "-true", "-false", "-empty", "-readable", "-writable",
		"-executable", "-newerXY", "-prune", "-quit", "-print", "-print0", "-ls", "-delete", "-exec", "-execdir", "-ok", "-okdir"}, findValues...)
}

// -exec words ; for each file, or -exec words {} + for as many at once as there are.
func (self *finder) runs(word string) (findTest, error) {
	inFolder, asks := strings.HasSuffix(word, "dir"), strings.HasPrefix(word, "-ok")
	end := -1
	for i, one := range self.words {
		if one == ";" || one == "+" && 0 < i && self.words[i-1] == "{}" && !asks {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, fmt.Errorf("missing argument to `%s'", word)
	}
	words, gathers := self.words[:end], self.words[end] == "+"
	if len(words) == 0 {
		return nil, fmt.Errorf("invalid argument `;' to `%s'", word)
	}
	self.words = self.words[end+1:]
	self.acts = true
	if gathers {
		words = words[:len(words)-1]
		if slices.ContainsFunc(words, func(one string) bool { return strings.Contains(one, "{}") }) {
			return nil, fmt.Errorf("Only one instance of {} is supported with %s ... +", word)
		}
		// the files of a folder go together, though others are found between them
		batches := map[string]*findBatch{}
		return func(ctx context.Context, file *found) bool {
			name, folder := file.name, ""
			if inFolder {
				name, folder = "./"+path.Base(file.name), path.Dir(self.call.Path(file.name))
			}
			batch := batches[folder]
			if batch == nil {
				batch = &findBatch{words: words, folder: folder}
				batches[folder], self.batches = batch, append(self.batches, batch)
			}
			if self.call.Settings.ArgumentByteCount < commandSize(batch.names)+len(name) {
				self.runBatch(ctx, batch)
			}
			batch.names = append(batch.names, name)
			return true
		}, nil
	}
	return func(ctx context.Context, file *found) bool {
		name, folder := file.name, ""
		if inFolder {
			folder = path.Dir(self.call.Path(file.name))
			name = "./" + path.Base(file.name)
		}
		args := []string{}
		for _, one := range words {
			args = append(args, strings.ReplaceAll(one, "{}", name))
		}
		if asks && !self.agrees(args[0], file.name) {
			return false
		}
		return self.call.run(ctx, args, func(call *Call) { self.within(call, folder, asks) }) == 0
	}, nil
}

// Asks a person whether to run a command, as -ok does.
func (self *finder) agrees(command string, name string) bool {
	fmt.Fprintf(self.call.Stderr, "< %s ... %s > ? ", command, name)
	if self.answers == nil {
		self.answers = bufio.NewReader(self.call.Stdin)
	}
	line, _ := self.answers.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return strings.HasPrefix(line, "y")
}

func (self *finder) within(call *Call, folder string, asks bool) {
	call.quotesName = true
	if folder != "" {
		call.Dir = folder
	}
	if asks {
		call.Stdin = nameDevices["null"]()
	}
}

// How many bytes the words of a command take.
func commandSize(words []string) int {
	size := 0
	for _, word := range words {
		size += len(word) + 1
	}
	return size
}

func (self *finder) runBatch(ctx context.Context, batch *findBatch) {
	if len(batch.names) == 0 {
		return
	}
	args := append(slices.Clone(batch.words), batch.names...)
	batch.names = nil
	if self.call.run(ctx, args, func(call *Call) { self.within(call, batch.folder, false) }) != 0 {
		self.status = 1
	}
}

// What -print, -print0 and -ls write of a file.
func (self *finder) shown(ctx context.Context, word string, file *found) string {
	switch word {
	case "-print":
		return file.name + "\n"
	case "-print0":
		return file.name + "\x00"
	}
	name := file.name
	if target, err := self.call.Files.Readlink(ctx, self.call.Path(file.name)); err == nil && file.info.Mode()&fs.ModeSymlink != 0 {
		name += " -> " + target
	}
	changed, layout := file.info.ModTime().In(self.call.zone()), "Jan _2 15:04"
	if age := self.call.now().Sub(changed); age < 0 || 180*24*time.Hour < age {
		layout = "Jan _2  2006"
	}
	return fmt.Sprintf("%9d %6d %s %3d %-8s %-8s %8d %s %s\n", self.number(ctx, file), blockCount(file.info), modeText(file.info.Mode()), self.linkCount(ctx, file), self.call.shell.user, self.call.shell.user,
		sizeOf(file.info), changed.Format(layout), name)
}

// Says what a layout asks for that there isn't, once before the first file.
func (self *finder) checkLayout(layout string) error {
	for i := 0; i < len(layout); i++ {
		switch layout[i] {
		case '\\':
			if i += 1; i < len(layout) && strings.IndexByte(`abcfnrtv\01234567`, layout[i]) < 0 {
				self.call.Fail("warning: unrecognized escape `\\%c'", layout[i])
			}
		case '%':
			end := i + 1
			for end < len(layout) && strings.IndexByte("-+ #0123456789.", layout[end]) >= 0 {
				end += 1
			}
			if end == len(layout) {
				return errors.New("error: % at end of format string")
			}
			letter := layout[end]
			switch {
			case strings.IndexByte("ACT", letter) >= 0 && end+1 == len(layout):
				self.call.Fail("warning: format directive `%%%c' should be followed by another character", letter)
			case strings.IndexByte("ACT", letter) >= 0:
				end += 1
			case strings.IndexByte("%abcdDfFgGhHiklmMnpPsStuUyY", letter) < 0:
				self.call.Fail("warning: unrecognized format directive `%%%c'", letter)
			}
			i = end
		}
	}
	return nil
}

// -printf's layout for one file.
func (self *finder) layout(ctx context.Context, layout string, file *found) string {
	out := strings.Builder{}
	changed := file.info.ModTime().In(self.call.zone())
	for i := 0; i < len(layout); i++ {
		if layout[i] == '\\' && i+1 < len(layout) && layout[i+1] == 'c' {
			// nothing more is written
			break
		}
		if layout[i] == '\\' {
			end := i + 1
			for end < len(layout) && end < i+4 && '0' <= layout[end] && layout[end] <= '7' {
				end += 1
			}
			end = min(len(layout), max(end, i+2))
			out.WriteString(unescape(layout[i:end]))
			i = end - 1
			continue
		}
		if layout[i] != '%' || i+1 == len(layout) || i+2 == len(layout) && strings.IndexByte("ACT", layout[i+1]) >= 0 {
			out.WriteByte(layout[i])
			continue
		}
		end := i + 1
		for end < len(layout)-1 && strings.IndexByte("-+ #0123456789.", layout[end]) >= 0 {
			end += 1
		}
		flags, letter := layout[i+1:end], layout[end]
		value := ""
		switch letter {
		case '%':
			value = "%"
		case 'p':
			value = file.name
		case 'P':
			value = strings.TrimPrefix(strings.TrimPrefix(file.name, file.start), "/")
		case 'f':
			value = path.Base(file.name)
		case 'h':
			if value = "."; strings.Contains(file.name, "/") {
				value = file.name[:strings.LastIndexByte(file.name, '/')]
			}
		case 'H':
			value = file.start
		case 's':
			value = strconv.FormatInt(sizeOf(file.info), 10)
		case 'k':
			value = strconv.FormatInt(blockCount(file.info), 10)
		case 'b':
			value = strconv.FormatInt(blockCount(file.info)*2, 10)
		case 'd':
			value = strconv.Itoa(file.depth)
		case 'y':
			value = kindLetter(file.info)
		case 'Y':
			value = "N"
			if info, err := self.call.Files.Stat(ctx, self.call.Path(file.name)); err == nil {
				value = kindLetter(info)
			}
		case 'n':
			value = strconv.FormatInt(self.linkCount(ctx, file), 10)
		case 'i':
			value = strconv.FormatInt(self.number(ctx, file), 10)
		case 'D':
			value = "1"
		case 'F':
			value = "evs"
		case 'S':
			value = "1"
		case 'm':
			value = strconv.FormatInt(int64(file.info.Mode().Perm()), 8)
		case 'M':
			value = modeText(file.info.Mode())
		case 'l':
			if file.info.Mode()&fs.ModeSymlink != 0 {
				value, _ = self.call.Files.Readlink(ctx, self.call.Path(file.name))
			}
		case 'u', 'g':
			value = self.call.shell.user
		case 'U', 'G':
			value = "1000"
		case 't', 'a', 'c':
			value = changed.Format("Mon Jan _2 15:04:05.000000000") + "0" + changed.Format(" 2006")
		case 'T', 'A', 'C':
			if end+1 < len(layout) {
				end += 1
				switch layout[end] {
				case '@':
					value = fmt.Sprintf("%d.%010d", changed.Unix(), int64(changed.Nanosecond())*10)
				case '+':
					value = changed.Format("2006-01-02+15:04:05.000000000") + "0"
				case 'S':
					value = changed.Format("05.000000000") + "0"
				case 'T', 'X':
					value = changed.Format("15:04:05.000000000") + "0"
				default:
					value = formatDate("%"+layout[end:end+1], changed)
				}
			}
		default:
			value = "%" + string(letter)
		}
		// zeros are for numbers, and GNU's writes these as texts
		flags = strings.TrimLeft(strings.ReplaceAll(flags, " ", ""), "0+#")
		fmt.Fprintf(&out, "%"+flags+"s", value)
		i = end
	}
	return out.String()
}
