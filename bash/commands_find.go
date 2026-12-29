package bash

import (
	"context"
	"errors"
	"fmt"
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
	acts               bool
	// -regex takes an extended expression.
	extended bool
	pruned   bool
	quit     bool
	status   int
	// Files that -exec ... + has gathered, by the words of its command.
	batches []*findBatch
}

type findBatch struct {
	words []string
	names []string
}

func find(ctx context.Context, call *Call) int {
	finder := &finder{call: call, most: call.Settings.WalkDepth}
	words := call.Args
	for 0 < len(words) && (words[0] == "-L" || words[0] == "-H" || words[0] == "-P") {
		finder.follow = words[0] == "-L"
		words = words[1:]
	}
	starts := []string{}
	for 0 < len(words) && !strings.HasPrefix(words[0], "-") && words[0] != "(" && words[0] != "!" {
		starts = append(starts, words[0])
		words = words[1:]
	}
	if len(starts) == 0 {
		starts = []string{"."}
	}
	finder.words = words
	test, err := finder.either(ctx)
	if err == nil && 0 < len(finder.words) {
		err = fmt.Errorf("paths must precede expression: `%s'", finder.words[0])
	}
	if err != nil {
		return call.Fail("%s", err)
	}
	for _, start := range starts {
		visit := func(name string, info fs.FileInfo, depth int) {
			if depth < finder.least || finder.most < depth || finder.quit {
				return
			}
			file := &found{name: name, info: info, depth: depth, start: start}
			if test(ctx, file) && !finder.acts {
				call.print("%s\n", name)
			}
		}
		finder.walk(ctx, start, 0, visit)
	}
	for _, batch := range finder.batches {
		finder.runBatch(ctx, batch)
	}
	if ctx.Err() != nil {
		return 1
	}
	return finder.status
}

func (self *finder) walk(ctx context.Context, name string, depth int, visit func(name string, info fs.FileInfo, depth int)) {
	if ctx.Err() != nil || self.quit {
		return
	}
	info, err := self.call.Files.Lstat(ctx, self.call.Path(name))
	if err == nil && self.follow {
		if target, targetErr := self.call.Files.Stat(ctx, self.call.Path(name)); targetErr == nil {
			info = target
		}
	}
	if err != nil {
		self.status = self.call.Fail("%s: %s", quoteOperand(name), errorText(err))
		return
	}
	self.pruned = false
	if !self.depthFirst {
		visit(name, info, depth)
	}
	if info.IsDir() && !self.pruned && depth < self.most {
		entries, err := self.call.Files.ReadDir(ctx, self.call.Path(name))
		if err != nil {
			self.status = self.call.Fail("%s: %s", quoteOperand(name), errorText(err))
		}
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && isGenerated(info) {
				continue
			}
			self.walk(ctx, joinName(name, entry.Name()), depth+1, visit)
		}
	}
	if self.depthFirst {
		visit(name, info, depth)
	}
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
		list := self.next() == ","
		self.words = self.words[1:]
		var right findTest
		if right, err = self.both(ctx); err != nil {
			break
		}
		first := left
		left = func(ctx context.Context, file *found) bool {
			if list {
				first(ctx, file)
				return right(ctx, file)
			}
			return first(ctx, file) || right(ctx, file)
		}
	}
	return left, err
}

func (self *finder) both(ctx context.Context) (findTest, error) {
	left := findTest(func(context.Context, *found) bool { return true })
	for 0 < len(self.words) && !slices.Contains([]string{"-o", "-or", ",", ")"}, self.next()) {
		if self.next() == "-a" || self.next() == "-and" {
			self.words = self.words[1:]
			continue
		}
		right, err := self.one(ctx)
		if err != nil {
			return nil, err
		}
		first := left
		left = func(ctx context.Context, file *found) bool { return first(ctx, file) && right(ctx, file) }
	}
	return left, nil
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
		test, err := self.either(ctx)
		if err != nil {
			return nil, err
		}
		if self.next() != ")" {
			return nil, errors.New("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
		}
		self.words = self.words[1:]
		return test, nil
	case "!", "-not":
		if len(self.words) == 0 {
			return nil, fmt.Errorf("expected an expression after `%s'", word)
		}
		test, err := self.one(ctx)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, file *found) bool { return !test(ctx, file) }, nil
	case "-depth", "-d":
		return always(func() { self.depthFirst = true })
	case "-xdev", "-mount", "-noleaf", "-follow", "-warn", "-nowarn", "-ignore_readdir_race":
		return always(func() { self.follow = self.follow || word == "-follow" })
	case "-true":
		return always(func() {})
	case "-false":
		return func(context.Context, *found) bool { return false }, nil
	case "-prune":
		return func(context.Context, *found) bool { self.pruned = true; return true }, nil
	case "-quit":
		self.acts = true
		return func(context.Context, *found) bool { self.quit = true; return true }, nil
	case "-print", "-print0", "-ls":
		self.acts = true
		return func(ctx context.Context, file *found) bool {
			switch word {
			case "-print":
				call.print("%s\n", file.name)
			case "-print0":
				call.print("%s\x00", file.name)
			default:
				call.print("%9d %6d %s   1 %-8s %-8s %8d %s %s\n", 0, blockCount(file.info), modeText(file.info.Mode()), call.shell.user, call.shell.user,
					sizeOf(file.info), file.info.ModTime().In(call.zone()).Format("Jan _2 15:04"), file.name)
			}
			return true
		}, nil
	case "-delete":
		self.acts, self.depthFirst = true, true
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
	value, err := take()
	if err != nil {
		if !strings.HasPrefix(word, "-") {
			return nil, fmt.Errorf("paths must precede expression: `%s'", word)
		}
		if !slices.Contains(findValues, word) {
			return nil, fmt.Errorf("unknown predicate `%s'", word)
		}
		return nil, err
	}
	number := func(convert func(file *found) int64) (findTest, error) {
		compare, err := findNumber(value)
		if err != nil {
			return nil, fmt.Errorf("invalid argument `%s' to `%s'", value, word)
		}
		return func(_ context.Context, file *found) bool { return compare(convert(file)) }, nil
	}
	glob := func(pattern string, folds bool, part func(file *found) string) (findTest, error) {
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
	now := call.now()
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
		return glob(value, word == "-iname", func(file *found) string { return path.Base(file.name) })
	case "-path", "-wholename", "-ipath", "-iwholename":
		return glob(value, strings.HasPrefix(word, "-i"), func(file *found) string { return file.name })
	case "-lname", "-ilname":
		return glob(value, word == "-ilname", func(file *found) string {
			target, _ := call.Files.Readlink(ctx, call.Path(file.name))
			return target
		})
	case "-regextype":
		return always(func() {
			self.extended = strings.Contains(value, "extended") || strings.Contains(value, "egrep") || strings.Contains(value, "awk")
		})
	case "-regex", "-iregex":
		compiled, err := compileRegex(`^\(`+value+`\)$`, regexBasic, word == "-iregex", false)
		if self.extended {
			compiled, err = compileRegex(`^(`+value+`)$`, regexExtended, word == "-iregex", false)
		}
		if err != nil {
			return nil, err
		}
		return func(_ context.Context, file *found) bool { return compiled.MatchString(file.name) }, nil
	case "-type", "-xtype":
		kinds := strings.Split(value, ",")
		for _, kind := range kinds {
			if len(kind) != 1 || strings.IndexByte("bcdpfls", kind[0]) < 0 {
				return nil, fmt.Errorf("Unknown argument to %s: %s", word, value)
			}
		}
		return func(ctx context.Context, file *found) bool {
			info := file.info
			if target, err := call.Files.Stat(ctx, call.Path(file.name)); word == "-xtype" && err == nil {
				info = target
			}
			return slices.Contains(kinds, strings.Replace(modeText(info.Mode())[:1], "-", "f", 1))
		}, nil
	case "-size":
		unit := int64(512)
		if at := strings.IndexByte("bcwkMG", value[len(value)-1]); 0 <= at {
			unit = []int64{512, 1, 2, 1024, 1024 * 1024, 1024 * 1024 * 1024}[at]
			value = value[:len(value)-1]
		}
		return number(func(file *found) int64 { return (sizeOf(file.info) + unit - 1) / unit })
	case "-mtime", "-atime", "-ctime":
		return number(func(file *found) int64 { return int64(now.Sub(file.info.ModTime()) / (24 * time.Hour)) })
	case "-mmin", "-amin", "-cmin":
		return number(func(file *found) int64 {
			return int64((now.Sub(file.info.ModTime()) + time.Minute - 1) / time.Minute)
		})
	case "-newer", "-anewer", "-cnewer":
		info, err := call.Files.Stat(ctx, call.Path(value))
		if err != nil {
			return nil, fmt.Errorf("%s: %s", quoteOperand(value), errorText(err))
		}
		return func(_ context.Context, file *found) bool { return file.info.ModTime().After(info.ModTime()) }, nil
	case "-newermt":
		at, err := parseDate(value, now, call.zone())
		if err != nil {
			return nil, fmt.Errorf("I cannot figure out how to interpret %s as a date or time", quoteOperand(value))
		}
		return func(_ context.Context, file *found) bool { return file.info.ModTime().After(at) }, nil
	case "-perm":
		mode, err := strconv.ParseUint(strings.TrimLeft(value, "-/"), 8, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid mode %s", quoteOperand(value))
		}
		return func(_ context.Context, file *found) bool {
			bits := uint64(file.info.Mode().Perm())
			switch value[0] {
			case '-':
				return bits&mode == mode
			case '/':
				return mode == 0 || bits&mode != 0
			}
			return bits == mode
		}, nil
	case "-user", "-group":
		return func(context.Context, *found) bool { return value == call.shell.user || value == "1000" }, nil
	case "-printf":
		self.acts = true
		return func(ctx context.Context, file *found) bool {
			call.print("%s", self.layout(ctx, value, file))
			return true
		}, nil
	}
	return nil, fmt.Errorf("unknown predicate `%s'", word)
}

// The tests that take a value, for the word on one that lacks it.
var findValues = []string{"-maxdepth", "-mindepth", "-name", "-iname", "-path", "-wholename", "-ipath", "-iwholename", "-lname", "-ilname", "-regextype", "-regex", "-iregex",
	"-type", "-xtype", "-size", "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin", "-newer", "-anewer", "-cnewer", "-newermt", "-perm", "-user", "-group", "-printf"}

// -exec words ; for each file, or -exec words {} + for as many at once as there are.
func (self *finder) runs(word string) (findTest, error) {
	end := slices.IndexFunc(self.words, func(word string) bool { return word == ";" })
	if plus := slices.Index(self.words, "+"); 0 < plus && self.words[plus-1] == "{}" && (end < 0 || plus < end) {
		words := self.words[:plus-1]
		self.words = self.words[plus+1:]
		self.acts = true
		batch := &findBatch{words: words}
		self.batches = append(self.batches, batch)
		return func(_ context.Context, file *found) bool {
			batch.names = append(batch.names, file.name)
			return true
		}, nil
	}
	if end < 0 {
		return nil, fmt.Errorf("missing argument to `%s'", word)
	}
	words := self.words[:end]
	self.words = self.words[end+1:]
	self.acts = true
	if len(words) == 0 {
		return nil, fmt.Errorf("invalid argument `;' to `%s'", word)
	}
	return func(ctx context.Context, file *found) bool {
		name, folder := file.name, ""
		if strings.HasSuffix(word, "dir") {
			folder = path.Dir(self.call.Path(file.name))
			name = "./" + path.Base(file.name)
		}
		args := []string{}
		for _, one := range words {
			args = append(args, strings.ReplaceAll(one, "{}", name))
		}
		return self.call.run(ctx, args, func(call *Call) {
			if folder != "" {
				call.Dir = folder
			}
		}) == 0
	}, nil
}

func (self *finder) runBatch(ctx context.Context, batch *findBatch) {
	if 0 < len(batch.names) && self.call.run(ctx, append(slices.Clone(batch.words), batch.names...), nil) != 0 {
		self.status = 1
	}
}

// -printf's layout for one file.
func (self *finder) layout(ctx context.Context, layout string, file *found) string {
	out := strings.Builder{}
	changed := file.info.ModTime().In(self.call.zone())
	for i := 0; i < len(layout); i++ {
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
		if layout[i] != '%' || i+1 == len(layout) {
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
			value = strings.Replace(modeText(file.info.Mode())[:1], "-", "f", 1)
		case 'm':
			value = strconv.FormatInt(int64(file.info.Mode().Perm()), 8)
		case 'M':
			value = modeText(file.info.Mode())
		case 'l':
			value, _ = self.call.Files.Readlink(ctx, self.call.Path(file.name))
		case 'u', 'g':
			value = self.call.shell.user
		case 'U', 'G':
			value = "1000"
		case 't', 'a', 'c':
			value = changed.Format("Mon Jan _2 15:04:05.0000000000 2006")
		case 'T', 'A', 'C':
			if end+1 < len(layout) {
				end += 1
				switch layout[end] {
				case '@':
					value = fmt.Sprintf("%d.%010d", changed.Unix(), int64(changed.Nanosecond())*10)
				case '+':
					value = changed.Format("2006-01-02+15:04:05.0000000000")
				case 'S':
					value = changed.Format("05.0000000000")
				case 'T':
					value = changed.Format("15:04:05.0000000000")
				default:
					value = formatDate("%"+layout[end:end+1], changed)
				}
			}
		default:
			value = "%" + string(letter)
		}
		fmt.Fprintf(&out, "%"+flags+"s", value)
		i = end
	}
	return out.String()
}

func xargs(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{inOrder: true, short: "0a:d:E:e::I:i::L:l::n:oP:prs:tx", long: map[string]string{"null": "0", "arg-file=": "a", "delimiter=": "d",
		"eof?": "e", "replace?": "i", "max-lines?": "l", "max-args=": "n", "interactive": "", "no-run-if-empty": "r", "max-chars=": "s", "verbose": "t", "exit": "x", "max-procs=": "P", "open-tty": ""}})
	if parsed == nil {
		return status
	}
	number := func(name string) (int, bool) {
		value, err := strconv.Atoi(parsed.value(name, "0"))
		if err != nil || parsed.has(name) && value < 1 && name != "P" {
			call.Fail("invalid number \"%s\" for -%s option", parsed.value(name, ""), name)
			return 0, false
		}
		return value, true
	}
	most, ok := number("n")
	mostLines, okLines := number("L")
	if !ok || !okLines {
		return 1
	}
	reader, err := call.openInput(ctx, parsed.value("a", "-"))
	if err != nil {
		return call.Fail("Cannot open input file %s: %s", quoteOperand(parsed.value("a", "")), errorText(err))
	}
	content, err := call.hold(reader)
	reader.Close()
	if err != nil {
		return call.Fail("%s", errorText(err))
	}
	place := ""
	switch parsed.last("I", "i") {
	case "I":
		place = parsed.value("I", "")
	case "i":
		place = parsed.value("i", "")
		if place == "" {
			place = "{}"
		}
	}
	// each line's words, so that -L can count lines
	lines := [][]string{}
	switch {
	case parsed.has("0", "d"):
		end := byte(0)
		if delimiter := unescape(parsed.value("d", "")); parsed.last("0", "d") == "d" {
			if len(delimiter) != 1 {
				return call.Fail("Invalid input delimiter specification %s: the delimiter must be either a single character or an escape sequence starting with \\.", parsed.value("d", ""))
			}
			end = delimiter[0]
		}
		items, _ := splitLines(content, end)
		for _, item := range items {
			lines = append(lines, []string{string(item)})
		}
	case place != "":
		items, _ := splitLines(content, '\n')
		for _, item := range items {
			if text := strings.TrimLeft(string(item), " \t"); text != "" {
				words, err := inputWords("\"" + strings.ReplaceAll(text, "\"", "") + "\"")
				if err != nil {
					return call.Fail("%s", err)
				}
				lines = append(lines, []string{strings.Join(words, " ")})
			}
		}
	default:
		if lines, err = inputLines(string(content)); err != nil {
			return call.Fail("%s", err)
		}
	}
	command := parsed.operands
	if len(command) == 0 {
		command = []string{"echo"}
	}
	result := 0
	run := func(args []string) bool {
		if parsed.has("t") {
			fmt.Fprintln(call.Stderr, strings.Join(args, " "))
		}
		// a command's standard input is empty, as GNU's gives it /dev/null
		status := call.run(ctx, args, func(call *Call) { call.Stdin = nameDevices["null"]() })
		switch {
		case status == StatusNotFound || status == StatusCannotRun:
			result = status
			return false
		case status == 255:
			fmt.Fprintf(call.Stderr, "xargs: %s: exited with status 255; aborting\n", args[0])
			result = StatusLimit
			return false
		case status != 0:
			result = 123
		}
		return ctx.Err() == nil
	}
	if place != "" {
		for _, line := range lines {
			args := []string{}
			for _, word := range command {
				args = append(args, strings.ReplaceAll(word, place, line[0]))
			}
			if !run(args) {
				break
			}
		}
		return result
	}
	batch, lineCount, byteCount, ran := slices.Clone(command), 0, 0, false
	begin := len(command)
	flush := func() bool {
		ran = true
		args := batch
		batch, lineCount, byteCount = slices.Clone(command), 0, 0
		return run(args)
	}
	for _, line := range lines {
		for _, word := range line {
			batch = append(batch, word)
			byteCount += len(word) + 1
			if 0 < most && len(batch)-begin == most || call.Settings.ArgumentByteCount <= byteCount {
				if !flush() {
					return result
				}
			}
		}
		if lineCount += 1; 0 < mostLines && lineCount == mostLines && begin < len(batch) {
			if !flush() {
				return result
			}
		}
	}
	if begin < len(batch) || !ran && !parsed.has("r") {
		flush()
	}
	return result
}

// Words of xargs' input by line, with its quotes and backslashes.
func inputLines(content string) ([][]string, error) {
	lines := [][]string{}
	for _, line := range strings.Split(content, "\n") {
		words, err := inputWords(line)
		if err != nil {
			return nil, err
		}
		if 0 < len(words) {
			lines = append(lines, words)
		}
	}
	return lines, nil
}

func inputWords(line string) ([]string, error) {
	words, word, open := []string{}, strings.Builder{}, false
	for at := 0; at < len(line); at++ {
		switch c := line[at]; c {
		case ' ', '\t':
			if open {
				words = append(words, word.String())
				word.Reset()
				open = false
			}
		case '\'', '"':
			end := strings.IndexByte(line[at+1:], c)
			if end < 0 {
				return nil, fmt.Errorf("unmatched %s quote; by default quotes are special to xargs unless you use the -0 option", map[byte]string{'\'': "single", '"': "double"}[c])
			}
			word.WriteString(line[at+1 : at+1+end])
			at += end + 1
			open = true
		case '\\':
			if at+1 < len(line) {
				at += 1
				word.WriteByte(line[at])
				open = true
			}
		default:
			word.WriteByte(c)
			open = true
		}
	}
	if open {
		words = append(words, word.String())
	}
	return words, nil
}
