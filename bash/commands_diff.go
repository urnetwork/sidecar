package bash

import (
	"bufio"
	"bytes"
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

// How diff writes what it finds.
type diffStyle int

const (
	diffUnset diffStyle = iota
	diffNormal
	diffContext
	diffUnified
	diffEd
	diffForwardEd
	diffRcs
	diffSideBySide
	// One file from two, as -D and the formats write it.
	diffMerged
)

var diffOptions = optionSpec{usage: 2, short: "0123456789abBcC:dD:eEfF:hHiI:lL:nNpPqrsS:tTuU:vwW:x:X:yZ",
	order: "binary brief changed-group-format color context ed exclude exclude-from expand-tabs forward-ed from-file help horizon-lines ifdef ignore-all-space ignore-blank-lines ignore-case ignore-file-name-case ignore-matching-lines ignore-space-change ignore-tab-expansion ignore-trailing-space inhibit-hunk-merge initial-tab label left-column line-format minimal new-file new-group-format new-line-format no-dereference no-ignore-file-name-case normal old-group-format old-line-format paginate palette rcs recursive report-identical-files sdiff-merge-assist show-c-function show-function-line side-by-side speed-large-files starting-file strip-trailing-cr suppress-blank-empty suppress-common-lines tabsize text to-file unchanged-group-format unchanged-line-format unidirectional-new-file unified version width",
	long: map[string]string{"brief": "q", "changed-group-format=": "changed-group", "color?": "color", "context?": "C", "ed": "e", "exclude=": "x", "exclude-from=": "X", "expand-tabs": "t", "forward-ed": "f",
		"from-file=": "from", "help": "help", "horizon-lines=": "horizon", "ifdef=": "D", "ignore-all-space": "w", "ignore-blank-lines": "B", "ignore-case": "i", "ignore-file-name-case": "",
		"ignore-matching-lines=": "I", "ignore-space-change": "b", "ignore-tab-expansion": "E", "ignore-trailing-space": "Z", "initial-tab": "T", "label=": "L", "left-column": "left",
		"line-format=": "line", "minimal": "d", "new-file": "N", "new-group-format=": "new-group", "new-line-format=": "new-line", "no-dereference": "links", "no-ignore-file-name-case": "H",
		"normal": "normal", "old-group-format=": "old-group", "old-line-format=": "old-line", "paginate": "l", "palette=": "", "rcs": "n", "recursive": "r", "report-identical-files": "s",
		"show-c-function": "p", "show-function-line=": "F", "side-by-side": "y", "speed-large-files": "H", "starting-file=": "S", "strip-trailing-cr": "cr", "suppress-blank-empty": "blank",
		"suppress-common-lines": "common", "tabsize=": "tabs", "text": "a", "to-file=": "to", "unchanged-group-format=": "unchanged-group", "unchanged-line-format=": "unchanged-line",
		"unidirectional-new-file": "P", "unified?": "U", "version": "v", "width=": "W"}}

type differ struct {
	call   *Call
	ctx    context.Context
	parsed *options
	style  diffStyle
	// The lines around a change, how wide a tab is, and how wide both sides together.
	context, tabSize, width int
	colored                 bool
	labels                  []string
	// What says which function a change is in, and which lines don't count.
	function, passes *regex
	excluded         []*regex
	groups, lines    map[string]string
	out              *bufio.Writer
	// With -l, what goes through pr, a pair of files at a time.
	paged *bytes.Buffer
}

// Two files as they are compared.
type diffPair struct {
	sides   [2]*compared
	names   [2]string
	changes []change
	// The last line that names a function, and up to where it was looked for.
	functionLine, functionEnd int
}

func diff(ctx context.Context, call *Call) int {
	self := &differ{call: call, ctx: ctx, context: -1, tabSize: 8, width: 130, groups: map[string]string{}, lines: map[string]string{}, out: bufio.NewWriter(call.Stdout)}
	usage := func(text string) int {
		call.Fail("%s", text)
		call.Fail("Try '%s --help' for more information.", call.Name)
		return 2
	}
	args, digits := call.Args, ""
	parsed, err := parseOptions(args, diffOptions)
	if err != nil {
		return usage(err.Error())
	}
	if parsed.has("help", "v") {
		return call.about(parsed, diffOptions, "Usage: diff [OPTION]... FILES\nCompare FILES line by line.", "diffutils 3.10")
	}
	self.parsed = parsed
	conflict := false
	set := func(style diffStyle) {
		conflict = conflict || self.style != diffUnset && self.style != style
		self.style = style
	}
	number := func(text string, what string, least int) (int, error) {
		value, err := strconv.Atoi(text)
		if err != nil && !errors.Is(err, strconv.ErrRange) || value < least {
			return 0, fmt.Errorf("invalid %s '%s'", what, text)
		}
		return value, nil
	}
	for _, given := range parsed.given {
		var err error
		value := 0
		switch given.name {
		case "u", "U", "c", "C":
			if given.name == "u" || given.name == "U" {
				set(diffUnified)
			} else {
				set(diffContext)
			}
			if value = 3; given.value != "" {
				value, err = number(given.value, "context length", 0)
			}
			self.context = max(self.context, value)
		case "normal":
			set(diffNormal)
		case "e":
			set(diffEd)
		case "f":
			set(diffForwardEd)
		case "n":
			set(diffRcs)
		case "y":
			set(diffSideBySide)
		case "D":
			set(diffMerged)
			name := given.value
			for kind, text := range map[string]string{"unchanged": "%=", "old": "#ifndef @\n%<#endif /* ! @ */\n", "new": "#ifdef @\n%>#endif /* @ */\n", "changed": "#ifndef @\n%<#else /* @ */\n%>#endif /* @ */\n"} {
				self.groups[kind] = strings.ReplaceAll(text, "@", strings.ReplaceAll(name, "%", "%%"))
			}
		case "old-group", "new-group", "changed-group", "unchanged-group":
			set(diffMerged)
			self.groups[strings.TrimSuffix(given.name, "-group")] = given.value
		case "old-line", "new-line", "unchanged-line":
			set(diffMerged)
			self.lines[strings.TrimSuffix(given.name, "-line")] = given.value
		case "line":
			set(diffMerged)
			for _, kind := range []string{"old", "new", "unchanged"} {
				self.lines[kind] = given.value
			}
		case "L":
			if self.labels = append(self.labels, given.value); 2 < len(self.labels) {
				call.Fail("too many file label options")
				return 2
			}
		case "W":
			self.width, err = number(given.value, "width", 1)
		case "tabs":
			self.tabSize, err = number(given.value, "tabsize", 1)
		case "horizon":
			_, err = number(given.value, "horizon length", 0)
		case "color":
			switch given.value {
			case "always":
				self.colored = true
			case "", "auto", "never":
				self.colored = false
			default:
				err = fmt.Errorf("invalid color '%s'", given.value)
			}
		case "F", "p", "I":
			pattern := given.value
			if given.name == "p" {
				pattern = "^[[:alpha:]$_]"
			}
			compiled, patternErr := call.compileRegex(ctx, pattern, regexBasic, given.name == "I" && parsed.has("i"), false)
			if patternErr != nil {
				call.Fail("%s: %s", pattern, patternErr)
				return 2
			}
			if given.name == "I" {
				self.passes = joinRegexes(self.passes, compiled)
			} else {
				self.function = joinRegexes(self.function, compiled)
			}
		case "x":
			compiled, patternErr := globRegex(given.value)
			if patternErr == nil {
				self.excluded = append(self.excluded, compiled)
			}
		case "X":
			content, readErr := call.scriptFile(ctx, given.value)
			if readErr != nil {
				call.Fail("%s: %s", given.value, errorText(readErr))
				return 2
			}
			for line := range strings.SplitSeq(strings.TrimSuffix(content, "\n"), "\n") {
				if compiled, patternErr := globRegex(line); patternErr == nil {
					self.excluded = append(self.excluded, compiled)
				}
			}
		default:
			if isDigits(given.name) {
				digits += given.name
			}
		}
		if err != nil {
			return usage(err.Error())
		}
	}
	if conflict {
		return usage("conflicting output style options")
	}
	if self.style == diffUnset {
		if self.style = diffNormal; parsed.has("p") {
			self.style, self.context = diffContext, 3
		}
	}
	if digits != "" {
		self.context, _ = strconv.Atoi(digits)
	}
	self.context = max(0, self.context)
	if parsed.has("l") {
		self.paged = &bytes.Buffer{}
	}
	if self.style == diffMerged {
		self.setFormats()
	}
	defer self.out.Flush()
	from, to, names := parsed.value("from", ""), parsed.value("to", ""), parsed.operands
	switch {
	case parsed.has("from") && parsed.has("to"):
		call.Fail("--from-file and --to-file both specified")
		return 2
	case parsed.has("from") || parsed.has("to"):
		status := 0
		for _, name := range names {
			pair := [2]string{name, to}
			if parsed.has("from") {
				pair = [2]string{from, name}
			}
			status = max(status, self.compare(pair[0], pair[1]))
		}
		return status
	case len(names) < 2:
		return usage("missing operand after " + quoteOperand(append([]string{call.Name}, args...)[len(args)]))
	case 2 < len(names):
		return usage("extra operand " + quoteOperand(names[2]))
	}
	return self.compare(names[0], names[1])
}

// Two patterns as one that either matches.
func joinRegexes(x *regex, y *regex) *regex {
	if x == nil {
		return y
	}
	either := *x
	either.either = append(slices.Clone(x.either), y)
	return &either
}

// The formats that a merged file is written by, where one that isn't given goes by the others.
func (self *differ) setFormats() {
	changed, changes := self.groups["changed"]
	for kind, text := range map[string]string{"unchanged": "%=", "old": "%<", "new": "%>"} {
		if _, ok := self.groups[kind]; ok {
			continue
		}
		if self.groups[kind] = text; changes && kind != "unchanged" {
			self.groups[kind] = changed
		}
	}
	if !changes {
		self.groups["changed"] = self.groups["old"] + self.groups["new"]
	}
	for _, kind := range []string{"old", "new", "unchanged"} {
		if _, ok := self.lines[kind]; !ok {
			self.lines[kind] = "%l\n"
		}
	}
}

func (self *differ) say(name string, err error) int {
	self.out.Flush()
	self.call.Fail("%s: %s", name, errorText(err))
	return 2
}

// What a name leads to, or the link itself with --no-dereference.
func (self *differ) info(name string) (fs.FileInfo, error) {
	if name == "-" {
		return nil, nil
	}
	if strings.HasPrefix(name, deviceFolder+"/") {
		return nil, nil
	}
	ask := self.call.Files.Stat
	if self.parsed.has("links") {
		ask = self.call.Files.Lstat
	}
	info, err := ask(self.ctx, self.call.Path(name))
	if err == nil && strings.HasSuffix(name, "/") && !info.IsDir() {
		return nil, ErrNotDirectory
	}
	return info, err
}

// Compares two names of the command line, a file with its like in a folder.
func (self *differ) compare(x string, y string) int {
	one, oneErr := self.info(x)
	two, twoErr := self.info(y)
	switch {
	case oneErr == nil && twoErr == nil && isFolder(one) != isFolder(two):
		file, folder := &x, y
		if isFolder(one) {
			file, folder = &y, x
		}
		if *file == "-" {
			self.call.Fail("cannot compare '-' to a directory")
			return 2
		}
		inner := joinName(folder, baseName(*file))
		if isFolder(one) {
			x = inner
			one, oneErr = self.info(x)
		} else {
			y = inner
			two, twoErr = self.info(y)
		}
	}
	return self.names(x, y, [2]fs.FileInfo{one, two}, [2]error{oneErr, twoErr}, "")
}

// Compares two names that are the same in two folders, or are given together. below is the name in the folders, "" for
// one of the command line.
func (self *differ) names(x string, y string, infos [2]fs.FileInfo, errs [2]error, below string) int {
	names := [2]string{x, y}
	missing := [2]bool{}
	for i, err := range errs {
		if err == nil {
			continue
		}
		stands := self.parsed.has("N") || i == 0 && self.parsed.has("P")
		if missing[i] = stands && errors.Is(err, fs.ErrNotExist) && errs[1-i] == nil; missing[i] {
			errs[i] = nil
		}
	}
	status := 0
	for i, err := range errs {
		if err != nil {
			status = self.say(names[i], err)
		}
	}
	if status != 0 {
		return status
	}
	folders := [2]bool{isFolder(infos[0]) || missing[0] && isFolder(infos[1]), isFolder(infos[1]) || missing[1] && isFolder(infos[0])}
	switch {
	case folders[0] && folders[1]:
		if below != "" && !self.parsed.has("r") {
			fmt.Fprintf(self.out, "Common subdirectories: %s and %s\n", x, y)
			return 0
		}
		return self.folders(x, y, missing)
	case folders[0] != folders[1] || isLink(infos[0]) != isLink(infos[1]):
		fmt.Fprintf(self.out, "File %s is a %s while file %s is a %s\n", x, kindName(infos[0]), y, kindName(infos[1]))
		return 1
	case isLink(infos[0]):
		one, _ := self.call.Files.Readlink(self.ctx, self.call.Path(x))
		two, _ := self.call.Files.Readlink(self.ctx, self.call.Path(y))
		if one == two {
			return 0
		}
		fmt.Fprintf(self.out, "Symbolic links %s and %s differ\n", x, y)
		return 1
	}
	return self.files(names, infos, missing, below != "")
}

func isLink(info fs.FileInfo) bool { return info != nil && info.Mode()&fs.ModeSymlink != 0 }

// What a file is, in GNU's words.
func kindName(info fs.FileInfo) string {
	switch {
	case info == nil:
		return "fifo"
	case info.IsDir():
		return "directory"
	case isLink(info):
		return "symbolic link"
	case info.Mode().IsRegular() && info.Size() == 0:
		return "regular empty file"
	case info.Mode().IsRegular():
		return "regular file"
	}
	return "character special file"
}

func (self *differ) folders(x string, y string, missing [2]bool) int {
	folders := [2]string{x, y}
	if x == y && !self.parsed.has("s", "N") || self.call.realName(self.ctx, x) == self.call.realName(self.ctx, y) && !self.parsed.has("s") {
		// one folder, which can't differ from itself
		return 0
	}
	entries := map[string][2]fs.DirEntry{}
	for side, folder := range folders {
		if missing[side] {
			continue
		}
		all, err := self.call.Files.ReadDir(self.ctx, self.call.Path(folder))
		if err != nil {
			return self.say(folder, err)
		}
		for _, entry := range all {
			if info, err := entry.Info(); err == nil && isGenerated(info) {
				continue
			}
			if slices.ContainsFunc(self.excluded, func(one *regex) bool { return one.MatchString(entry.Name()) }) || entry.Name() < self.parsed.value("S", "") {
				continue
			}
			pair := entries[entry.Name()]
			pair[side] = entry
			entries[entry.Name()] = pair
		}
	}
	sorted := []string{}
	for name := range entries {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted)
	status := 0
	for _, name := range sorted {
		if self.ctx.Err() != nil {
			return 2
		}
		pair := entries[name]
		one, two := joinName(x, name), joinName(y, name)
		if pair[0] == nil && !self.parsed.has("N", "P") || pair[1] == nil && !self.parsed.has("N") {
			side := x
			if pair[0] == nil {
				side = y
			}
			fmt.Fprintf(self.out, "Only in %s: %s\n", side, name)
			status = max(status, 1)
			continue
		}
		infos, errs := [2]fs.FileInfo{}, [2]error{}
		for i, full := range []string{one, two} {
			if infos[i], errs[i] = nil, error(fs.ErrNotExist); pair[i] != nil {
				infos[i], errs[i] = self.info(full)
			}
		}
		if pair[0] != nil && pair[1] != nil || errs[0] == nil || errs[1] == nil {
			status = max(status, self.names(one, two, infos, errs, name))
		}
	}
	return status
}

// Compares two files. named says that they were found in folders, so that each pair is announced.
func (self *differ) files(names [2]string, infos [2]fs.FileInfo, missing [2]bool, named bool) int {
	pair := &diffPair{names: names, functionLine: -1}
	if names[0] == names[1] || infos[0] != nil && infos[1] != nil && self.call.realName(self.ctx, names[0]) == self.call.realName(self.ctx, names[1]) {
		if self.isQuietOfSame() {
			return self.same(names)
		}
	}
	status := 0
	for i, name := range names {
		if i == 1 && name == names[0] {
			// one input, which can be read once
			pair.sides[1] = pair.sides[0]
			break
		}
		if missing[i] {
			pair.sides[i] = &compared{name: name, ended: true}
			continue
		}
		side, err := self.call.compared(self.ctx, name)
		if err != nil {
			status = self.say(name, err)
			continue
		}
		pair.sides[i] = side
	}
	if status != 0 {
		return status
	}
	x, y := pair.sides[0], pair.sides[1]
	isSame := bytes.Equal(x.content, y.content)
	const sniffed = 32 * 1024
	binary := func(content []byte) bool { return bytes.IndexByte(content[:min(len(content), sniffed)], 0) >= 0 }
	switch {
	case isSame && self.isQuietOfSame():
		return self.same(names)
	case !isSame && !self.parsed.has("a") && (binary(x.content) || binary(y.content)):
		if self.parsed.has("q") {
			fmt.Fprintf(self.out, "Files %s and %s differ\n", names[0], names[1])
		} else {
			fmt.Fprintf(self.out, "Binary files %s and %s differ\n", names[0], names[1])
		}
		return 1
	}
	if self.parsed.has("cr") {
		for _, side := range pair.sides {
			side.lines = slices.Clone(side.lines)
			for i, line := range side.lines {
				side.lines[i] = strings.TrimSuffix(line, "\r")
			}
		}
	}
	keys := [2][]string{}
	for i, side := range pair.sides {
		for at, line := range side.lines {
			key := self.key(line)
			if at == len(side.lines)-1 && !side.ended && !self.parsed.has("b", "w", "Z") {
				// a last line without its end isn't the same line
				key += "\x00"
			}
			keys[i] = append(keys[i], key)
		}
	}
	ahead, behind := sameEnds(x, y)
	pair.changes = changesBetween(self.ctx, keys[0], keys[1], ahead, behind, self.context, self.call.Settings.DifferenceCost, self.parsed.has("d"))
	differs := false
	for i, one := range pair.changes {
		pair.changes[i].ignored = self.isIgnored(pair, one)
		differs = differs || !pair.changes[i].ignored
	}
	if !differs {
		if self.isQuietOfSame() {
			return self.same(names)
		}
	} else if self.parsed.has("q") {
		fmt.Fprintf(self.out, "Files %s and %s differ\n", names[0], names[1])
		return 1
	}
	if self.paged != nil && differs {
		self.out.Flush()
		self.out.Reset(self.paged)
		defer self.turnPages(names)
	} else if named && differs {
		self.announce(names)
	}
	result := 0
	if differs {
		result = 1
	}
	return max(result, self.write(pair))
}

// Writes what was found of two files as pr's pages, under the line that a folder's pairs are announced by.
func (self *differ) turnPages(names [2]string) {
	self.out.Flush()
	page := bytes.NewReader(slices.Clone(self.paged.Bytes()))
	self.paged.Reset()
	self.call.run(self.ctx, []string{"pr", "-h", self.title(names)}, func(call *Call) { call.Stdin = page })
	self.out.Reset(self.call.Stdout)
}

// Whether nothing is written of files that are the same.
func (self *differ) isQuietOfSame() bool {
	return self.style != diffMerged && (self.style != diffSideBySide || self.parsed.has("common")) || self.parsed.has("q")
}

func (self *differ) same(names [2]string) int {
	if self.parsed.has("s") {
		fmt.Fprintf(self.out, "Files %s and %s are identical\n", names[0], names[1])
	}
	return 0
}

func (self *differ) announce(names [2]string) { self.colorLine("1", self.title(names)) }

// What says which files come, with the options as they were given.
func (self *differ) title(names [2]string) string {
	words := []string{"diff"}
	for i, word := range self.call.Args {
		if word == "--" {
			words = append(words, word)
			break
		}
		if 1 < len(word) && word[0] == '-' || 0 < i && takesNext(self.call.Args[:i], diffOptions) {
			words = append(words, self.call.quoteName(word))
		}
	}
	for i, name := range names {
		if i < len(self.labels) {
			name = self.labels[i]
		}
		words = append(words, headerName(name))
	}
	return strings.Join(words, " ")
}

// How many whole lines are the same bytes at the start and, past those, at the end of two files.
func sameEnds(x *compared, y *compared) (ahead int, behind int) {
	isSame := func(i int, j int) bool {
		return x.lines[i] == y.lines[j] && (i < len(x.lines)-1 || x.ended) == (j < len(y.lines)-1 || y.ended)
	}
	for ahead < len(x.lines) && ahead < len(y.lines) && isSame(ahead, ahead) {
		ahead += 1
	}
	for behind < len(x.lines)-ahead && behind < len(y.lines)-ahead && isSame(len(x.lines)-1-behind, len(y.lines)-1-behind) {
		behind += 1
	}
	return ahead, behind
}

// Whether a change is of lines alone that -B and -I pass by.
func (self *differ) isIgnored(pair *diffPair, one change) bool {
	blanks := self.parsed.has("B")
	if !blanks && self.passes == nil {
		return false
	}
	counts := func(line string) bool {
		if blanks {
			switch {
			case line == "", self.parsed.has("b", "w", "Z") && strings.TrimSpace(line) == "":
				return false
			}
		}
		return self.passes == nil || !self.passes.MatchString(line)
	}
	return !slices.ContainsFunc(pair.sides[0].lines[one.from:one.to], counts) && !slices.ContainsFunc(pair.sides[1].lines[one.fromB:one.toB], counts)
}

// A line as it is compared.
func (self *differ) key(line string) string {
	if self.parsed.has("i") {
		line = strings.ToLower(line)
	}
	const blanks = " \t\v\f\r"
	switch {
	case self.parsed.has("w"):
		return strings.Join(strings.Fields(line), "")
	case self.parsed.has("b"):
		fields := strings.Join(strings.Fields(line), " ")
		if line != "" && strings.IndexByte(blanks, line[0]) >= 0 && fields != "" {
			fields = " " + fields
		}
		return fields
	}
	if self.parsed.has("E") {
		line = self.untabbed(line)
	}
	if self.parsed.has("Z") {
		line = strings.TrimRight(line, blanks)
	}
	return line
}

// A line with spaces for its tabs.
func (self *differ) untabbed(line string) string {
	if strings.IndexByte(line, '\t') < 0 {
		return line
	}
	out, column := strings.Builder{}, 0
	for _, c := range []byte(line) {
		switch c {
		case '\t':
			spaces := self.tabSize - column%self.tabSize
			out.WriteString(strings.Repeat(" ", spaces))
			column += spaces
			continue
		case '\b':
			column = max(0, column-1)
		case '\r':
			column = 0
		default:
			column += 1
		}
		out.WriteByte(c)
	}
	return out.String()
}

func (self *differ) color(look string) {
	if self.colored && look != "" {
		self.out.WriteString("\x1b[" + look + "m")
	}
}

func (self *differ) colorLine(look string, text string) {
	self.color(look)
	self.out.WriteString(text)
	if look != "" {
		self.color("0")
	}
	self.out.WriteByte('\n')
}

const (
	diffHeaderLook = "1"
	diffPlaceLook  = "36"
	diffOldLook    = "31"
	diffNewLook    = "32"
)

// Writes a line after its mark, and says where it has no end.
func (self *differ) line(mark string, side *compared, at int, look string) {
	text := side.lines[at]
	if self.parsed.has("t") {
		text = self.untabbed(text)
	}
	if self.parsed.has("blank") && text == "" {
		mark = strings.TrimRight(mark, " \t")
	}
	self.colorLine(look, mark+text)
	if at == len(side.lines)-1 && !side.ended {
		self.out.WriteString("\\ No newline at end of file\n")
	}
}

// A mark with what stands between it and the line.
func (self *differ) mark(sign string) string {
	switch {
	case self.style == diffUnified && self.parsed.has("T"):
		if sign == " " {
			return "\t"
		}
		return sign + "\t"
	case self.style == diffUnified:
		return sign
	case self.parsed.has("T"):
		return sign + "\t"
	}
	return sign + " "
}

// Writes the changes in the style that was asked for. It answers 2 where that can't say all of them.
func (self *differ) write(pair *diffPair) int {
	counted := slices.DeleteFunc(slices.Clone(pair.changes), func(one change) bool { return one.ignored })
	switch self.style {
	case diffNormal:
		self.normal(pair, counted)
	case diffUnified, diffContext:
		self.around(pair)
	case diffRcs:
		for _, one := range counted {
			if one.from < one.to {
				fmt.Fprintf(self.out, "d%d %d\n", one.from+1, one.to-one.from)
			}
			if one.fromB < one.toB {
				fmt.Fprintf(self.out, "a%d %d\n", one.to, one.toB-one.fromB)
				self.raw(pair.sides[1], one.fromB, one.toB)
			}
		}
	case diffEd, diffForwardEd:
		return self.ed(pair, counted)
	case diffSideBySide:
		self.sideBySide(pair, counted)
	case diffMerged:
		self.merged(pair, counted)
	}
	return 0
}

// Lines as they are.
func (self *differ) raw(side *compared, from int, to int) {
	for i := from; i < to; i++ {
		self.out.WriteString(side.lines[i])
		if i < len(side.lines)-1 || side.ended {
			self.out.WriteByte('\n')
		}
	}
}

func lineSpan(from int, to int, between string) string {
	if to-from <= 1 {
		return strconv.Itoa(to)
	}
	return strconv.Itoa(from+1) + between + strconv.Itoa(to)
}

// The letter that says what a change is.
func (self change) letter() string {
	switch {
	case self.from == self.to:
		return "a"
	case self.fromB == self.toB:
		return "d"
	}
	return "c"
}

func (self *differ) normal(pair *diffPair, changes []change) {
	for _, one := range changes {
		letter := one.letter()
		self.colorLine(diffPlaceLook, lineSpan(one.from, one.to, ",")+letter+lineSpan(one.fromB, one.toB, ","))
		for i := one.from; i < one.to; i++ {
			self.line(self.mark("<"), pair.sides[0], i, diffOldLook)
		}
		if letter == "c" {
			self.out.WriteString("---\n")
		}
		for i := one.fromB; i < one.toB; i++ {
			self.line(self.mark(">"), pair.sides[1], i, diffNewLook)
		}
	}
}

// A script for ed, which takes the last change first so that the numbers of the others stay right.
func (self *differ) ed(pair *diffPair, changes []change) int {
	forward := self.style == diffForwardEd
	if !forward {
		slices.Reverse(changes)
	}
	for _, one := range changes {
		letter := one.letter()
		if forward {
			fmt.Fprintf(self.out, "%s%s\n", letter, lineSpan(one.from, one.to, " "))
		} else {
			fmt.Fprintf(self.out, "%s%s\n", lineSpan(one.from, one.to, ","), letter)
		}
		if letter == "d" {
			continue
		}
		open := true
		for i := one.fromB; i < one.toB; i++ {
			if !open {
				self.out.WriteString("a\n")
				open = true
			}
			line := pair.sides[1].lines[i]
			if !forward && line == "." {
				// a dot alone would end the text
				self.out.WriteString("..\n.\ns/.//\n")
				open = false
				continue
			}
			self.out.WriteString(line + "\n")
		}
		if open {
			self.out.WriteString(".\n")
		}
	}
	status := 0
	for i, side := range pair.sides {
		if !side.ended && 0 < len(side.lines) {
			self.out.Flush()
			self.call.Fail("%s: No newline at end of file\n", pair.names[i])
			status = 2
		}
	}
	return status
}

// A file's name in a header, between quotes where it has what would end it.
func headerName(name string) string {
	if strings.IndexFunc(name, func(c rune) bool { return c <= ' ' || c == '"' || c == '\\' }) < 0 {
		return name
	}
	out := strings.Builder{}
	for _, c := range []byte(name) {
		switch at := strings.IndexByte("\a\b\t\n\v\f\r\"\\", c); {
		case 0 <= at:
			out.WriteString(`\` + `abtnvfr"\`[at:at+1])
		case c < ' ':
			fmt.Fprintf(&out, `\%03o`, c)
		default:
			out.WriteByte(c)
		}
	}
	return `"` + out.String() + `"`
}

// The -u and -c forms: changes with lines around them, those that are near in one part.
func (self *differ) around(pair *diffPair) {
	unified := self.style == diffUnified
	header := func() {
		for i, side := range pair.sides {
			mark := map[bool][2]string{true: {"---", "+++"}, false: {"***", "---"}}[unified][i]
			if i < len(self.labels) {
				self.colorLine(diffHeaderLook, mark+" "+self.labels[i])
				continue
			}
			changed := time.Unix(0, 0)
			if side.info != nil {
				changed = side.info.ModTime()
			} else if side.name == "-" || strings.HasPrefix(side.name, deviceFolder+"/") {
				changed = self.call.now()
			}
			layout := "2006-01-02 15:04:05.000000000 -0700"
			if !unified {
				layout = "Mon Jan _2 15:04:05 2006"
			}
			self.colorLine(diffHeaderLook, mark+" "+headerName(pair.names[i])+"\t"+changed.In(self.call.zone()).Format(layout))
		}
	}
	headed := false
	for begin := 0; begin < len(pair.changes); {
		// two changes are in one part where their lines around them meet. One that doesn't count is so only near by
		end := begin + 1
		for end < len(pair.changes) {
			last, next := pair.changes[end-1], pair.changes[end]
			nearest := 2*self.context + 1
			if last.ignored || next.ignored {
				nearest = self.context
			}
			if nearest <= next.from-last.to {
				break
			}
			end += 1
		}
		group := pair.changes[begin:end]
		if begin = end; !slices.ContainsFunc(group, func(one change) bool { return !one.ignored }) {
			continue
		}
		if !headed {
			header()
			headed = true
		}
		if unified {
			self.unifiedPart(pair, group)
		} else {
			self.contextPart(pair, group)
		}
	}
}

// The part of both files that a group of changes shows.
func (self *differ) span(pair *diffPair, group []change) (from int, to int, fromB int, toB int) {
	first, last := group[0], group[len(group)-1]
	return max(0, first.from-self.context), min(len(pair.sides[0].lines), last.to+self.context), max(0, first.fromB-self.context), min(len(pair.sides[1].lines), last.toB+self.context)
}

// The function that a part is in: the last line before it that names one, " " before it.
func (self *differ) functionOf(pair *diffPair, from int) string {
	if self.function == nil {
		return ""
	}
	for i := from - 1; pair.functionEnd <= i; i-- {
		if self.function.MatchString(pair.sides[0].lines[i]) {
			pair.functionLine = i
			break
		}
	}
	if pair.functionEnd = from; pair.functionLine < 0 {
		return ""
	}
	const most = 40
	text := strings.TrimLeft(pair.sides[0].lines[pair.functionLine], " \t\v\f\r")
	return " " + strings.TrimRight(text[:min(len(text), most)], " \t\v\f\r")
}

func (self *differ) unifiedPart(pair *diffPair, group []change) {
	from, to, fromB, toB := self.span(pair, group)
	span := func(from int, to int) string {
		switch to - from {
		case 0:
			return fmt.Sprintf("%d,0", from)
		case 1:
			return strconv.Itoa(from + 1)
		}
		return fmt.Sprintf("%d,%d", from+1, to-from)
	}
	self.color(diffPlaceLook)
	fmt.Fprintf(self.out, "@@ -%s +%s @@", span(from, to), span(fromB, toB))
	self.color("0")
	fmt.Fprintf(self.out, "%s\n", self.functionOf(pair, from))
	at := from
	for _, one := range group {
		for ; at < one.from; at++ {
			self.line(self.mark(" "), pair.sides[0], at, "")
		}
		for ; at < one.to; at++ {
			self.line(self.mark("-"), pair.sides[0], at, diffOldLook)
		}
		for i := one.fromB; i < one.toB; i++ {
			self.line(self.mark("+"), pair.sides[1], i, diffNewLook)
		}
	}
	for ; at < to; at++ {
		self.line(self.mark(" "), pair.sides[0], at, "")
	}
}

func (self *differ) contextPart(pair *diffPair, group []change) {
	from, to, fromB, toB := self.span(pair, group)
	fmt.Fprintf(self.out, "***************%s\n", self.functionOf(pair, from))
	takes := slices.ContainsFunc(group, func(one change) bool { return one.from < one.to })
	adds := slices.ContainsFunc(group, func(one change) bool { return one.fromB < one.toB })
	self.colorLine(diffPlaceLook, "*** "+lineSpan(from, to, ",")+" ****")
	if takes {
		at := from
		for _, one := range group {
			for ; at < one.from; at++ {
				self.line(self.mark(" "), pair.sides[0], at, diffOldLook)
			}
			mark := "-"
			if one.fromB < one.toB {
				mark = "!"
			}
			for ; at < one.to; at++ {
				self.line(self.mark(mark), pair.sides[0], at, diffOldLook)
			}
		}
		for ; at < to; at++ {
			self.line(self.mark(" "), pair.sides[0], at, diffOldLook)
		}
	}
	self.colorLine(diffPlaceLook, "--- "+lineSpan(fromB, toB, ",")+" ----")
	if adds {
		at := fromB
		for _, one := range group {
			for ; at < one.fromB; at++ {
				self.line(self.mark(" "), pair.sides[1], at, diffNewLook)
			}
			mark := "+"
			if one.from < one.to {
				mark = "!"
			}
			for ; at < one.toB; at++ {
				self.line(self.mark(mark), pair.sides[1], at, diffNewLook)
			}
		}
		for ; at < toB; at++ {
			self.line(self.mark(" "), pair.sides[1], at, diffNewLook)
		}
	}
}

// Two files beside each other.
type diffColumns struct {
	*differ
	// How wide each half is, and where the second begins.
	half, second int
}

func (self *differ) sideBySide(pair *diffPair, changes []change) {
	const gutter = 3
	tab := self.tabSize
	if self.parsed.has("t") {
		tab = 1
	}
	offset := self.width>>1 + (tab+gutter)>>1 + self.width&(tab+gutter)&1
	offset -= offset % tab
	columns := &diffColumns{differ: self}
	if gutter < offset && offset < self.width {
		columns.half = min(offset-gutter, self.width-offset)
	}
	if columns.second = offset; columns.half == 0 {
		columns.second = self.width
	}
	i, j := 0, 0
	common := func(to int, toB int) {
		for ; (i < to || j < toB) && !self.parsed.has("common"); i, j = i+1, j+1 {
			switch {
			case to <= i:
				columns.write(nil, -1, ")", pair.sides[1], j)
			case self.parsed.has("left") || toB <= j:
				columns.write(pair.sides[0], i, "(", nil, -1)
			default:
				columns.write(pair.sides[0], i, " ", pair.sides[1], j)
			}
		}
		i, j = to, toB
	}
	for _, one := range changes {
		common(one.from, one.fromB)
		for ; i < one.to && j < one.toB; i, j = i+1, j+1 {
			columns.write(pair.sides[0], i, "|", pair.sides[1], j)
		}
		for ; j < one.toB; j++ {
			self.color(diffNewLook)
			columns.write(nil, -1, ">", pair.sides[1], j)
			self.color("0")
		}
		for ; i < one.to; i++ {
			self.color(diffOldLook)
			columns.write(pair.sides[0], i, "<", nil, -1)
			self.color("0")
		}
	}
	common(len(pair.sides[0].lines), len(pair.sides[1].lines))
}

func (self *diffColumns) write(left *compared, i int, sign string, right *compared, j int) {
	column, ends := 0, false
	hasEnd := func(side *compared, at int) bool { return at < len(side.lines)-1 || side.ended }
	if left != nil {
		ends = hasEnd(left, i)
		column = self.part(left.lines[i], 0)
	}
	if sign != " " {
		column = self.to(column, (self.half+self.second-1)/2) + 1
		if sign == "|" && ends != hasEnd(right, j) {
			if sign = `\`; ends {
				sign = "/"
			}
		}
		self.out.WriteString(sign)
	}
	if right != nil {
		ends = ends || hasEnd(right, j)
		if right.lines[j] != "" {
			column = self.to(column, self.second)
			self.part(right.lines[j], column)
		}
	}
	if ends {
		self.out.WriteByte('\n')
	}
}

// Fills up from one column to another, with tabs where it may.
func (self *diffColumns) to(from int, to int) int {
	if !self.parsed.has("t") {
		for tab := from + self.tabSize - from%self.tabSize; tab <= to; tab += self.tabSize {
			self.out.WriteByte('\t')
			from = tab
		}
	}
	if from < to {
		self.out.WriteString(strings.Repeat(" ", to-from))
	}
	return max(from, to)
}

// Writes as much of a line as a half holds, and answers the column it ends at. in is where the line would be with all of
// it written, and out where what is written ends.
func (self *diffColumns) part(line string, indent int) int {
	in, out := 0, 0
	inUnicode := self.call.unicode()
	for at := 0; at < len(line); {
		c, size := regexCharacterAt(line, at, inUnicode)
		text := line[at : at+size]
		at += size
		switch {
		case c == '\t':
			spaces := self.tabSize - in%self.tabSize
			if in == out {
				stop := out + spaces
				if self.parsed.has("t") {
					stop = min(stop, self.half)
					self.out.WriteString(strings.Repeat(" ", max(0, stop-out)))
					out = max(out, stop)
				} else if stop < self.half {
					self.out.WriteString("\t")
					out = stop
				}
			}
			in += spaces
		case c == '\r':
			self.out.WriteString("\r")
			self.to(0, indent)
			in, out = 0, 0
		case c == '\b':
			if in == 0 {
				continue
			}
			if in -= 1; in < self.half {
				if out <= in {
					self.out.WriteString(strings.Repeat(" ", in-out))
				} else {
					self.out.WriteString("\b")
				}
				out = in
			}
		case c < ' ' && 0 <= c || c == 0x7f || !inUnicode && 0x80 <= c:
			if in < self.half {
				self.out.WriteString(text)
			}
		default:
			width := 1
			if inUnicode {
				width = columnCount(c)
			}
			if in += width; in <= self.half {
				out = in
				self.out.WriteString(text)
			}
		}
	}
	return out
}

// How many columns of a terminal a character takes.
func columnCount(c rune) int {
	switch {
	case 0x300 <= c && c < 0x370, 0x200b <= c && c <= 0x200f, 0xfe00 <= c && c <= 0xfe0f:
		return 0
	case 0x1100 <= c && c <= 0x115f, 0x2e80 <= c && c <= 0xa4cf, 0xac00 <= c && c <= 0xd7a3, 0xf900 <= c && c <= 0xfaff, 0xfe30 <= c && c <= 0xfe6f, 0xff00 <= c && c <= 0xff60,
		0xffe0 <= c && c <= 0xffe6, 0x1f300 <= c && c <= 0x1f64f, 0x1f900 <= c && c <= 0x1f9ff, 0x20000 <= c && c <= 0x3fffd:
		return 2
	}
	return 1
}

// One file from two, each group of lines by its format.
func (self *differ) merged(pair *diffPair, changes []change) {
	i, j := 0, 0
	for _, one := range changes {
		if i < one.from || j < one.fromB {
			self.group(pair, "unchanged", change{from: i, to: one.from, fromB: j, toB: one.fromB})
		}
		self.group(pair, map[string]string{"a": "new", "d": "old", "c": "changed"}[one.letter()], one)
		i, j = one.to, one.toB
	}
	if i < len(pair.sides[0].lines) || j < len(pair.sides[1].lines) {
		self.group(pair, "unchanged", change{from: i, to: len(pair.sides[0].lines), fromB: j, toB: len(pair.sides[1].lines)})
	}
}

func (self *differ) group(pair *diffPair, kind string, one change) {
	self.format(pair, self.groups[kind], one)
}

// The number that a letter of a group's format means: of the old file in small letters, of the new one in large.
func (self change) number(letter byte) (int, bool) {
	from, to := self.from, self.to
	if 'A' <= letter && letter <= 'Z' {
		from, to = self.fromB, self.toB
	}
	switch letter | 0x20 {
	case 'e':
		return from, true
	case 'f':
		return from + 1, true
	case 'l':
		return to, true
	case 'm':
		return to + 1, true
	case 'n':
		return to - from, true
	}
	return 0, false
}

func (self *differ) format(pair *diffPair, format string, one change) {
	lines := func(kind string, side int, from int, to int) {
		for i := from; i < to; i++ {
			self.lineFormat(self.lines[kind], pair.sides[side], i)
		}
	}
	for at := 0; at < len(format); {
		if format[at] != '%' {
			self.out.WriteByte(format[at])
			at += 1
			continue
		}
		rest := format[at+1:]
		switch {
		case strings.HasPrefix(rest, "<"):
			lines("old", 0, one.from, one.to)
			at += 2
		case strings.HasPrefix(rest, ">"):
			lines("new", 1, one.fromB, one.toB)
			at += 2
		case strings.HasPrefix(rest, "="):
			lines("unchanged", 0, one.from, one.to)
			at += 2
		case strings.HasPrefix(rest, "("):
			taken, size := one.condition(rest)
			if size == 0 {
				self.out.WriteByte('%')
				at += 1
				continue
			}
			self.format(pair, taken, one)
			at += 1 + size
		default:
			text, size := formatPart(rest, one.number)
			if size == 0 {
				text = "%"
			}
			self.out.WriteString(text)
			at += 1 + size
		}
	}
}

// What a group's condition (a=b?then:else) comes to, and how long it is, 0 for one that isn't whole.
func (self change) condition(text string) (taken string, size int) {
	value := func(text string) (int, bool) {
		if len(text) == 1 {
			if number, ok := self.number(text[0]); ok {
				return number, true
			}
		}
		number, err := strconv.Atoi(text)
		return number, err == nil
	}
	left, rest, ok := strings.Cut(text[1:], "=")
	right, rest, okRight := strings.Cut(rest, "?")
	x, okX := value(left)
	y, okY := value(right)
	if !ok || !okRight || !okX || !okY {
		return "", 0
	}
	parts, depth, from := []string{}, 0, 0
	for i := 0; i < len(rest) && len(parts) < 2; i++ {
		switch {
		case rest[i] == '%' && i+1 < len(rest):
			if i += 1; rest[i] == '(' {
				depth += 1
			}
		case rest[i] == ')' && 0 < depth:
			depth -= 1
		case rest[i] == ':' && depth == 0 && len(parts) == 0, rest[i] == ')' && depth == 0:
			parts, from = append(parts, rest[from:i]), i+1
			if rest[i] == ')' && len(parts) == 1 {
				parts = append(parts, "")
			}
		}
	}
	if len(parts) < 2 {
		return "", 0
	}
	if taken = parts[1]; x == y {
		taken = parts[0]
	}
	return taken, len(text) - len(rest) + from
}

// Writes a line by its format.
func (self *differ) lineFormat(format string, side *compared, at int) {
	for i := 0; i < len(format); {
		if format[i] != '%' {
			self.out.WriteByte(format[i])
			i += 1
			continue
		}
		rest := format[i+1:]
		switch {
		case strings.HasPrefix(rest, "L"), strings.HasPrefix(rest, "l"):
			text := side.lines[at]
			if self.parsed.has("t") {
				text = self.untabbed(text)
			}
			if self.out.WriteString(text); rest[0] == 'L' && (at < len(side.lines)-1 || side.ended) {
				self.out.WriteByte('\n')
			}
			i += 2
		default:
			text, size := formatPart(rest, func(letter byte) (int, bool) { return at + 1, letter == 'n' })
			if size == 0 {
				text = "%"
			}
			self.out.WriteString(text)
			i += 1 + size
		}
	}
}

// What both kinds of formats have after a %: a number, a character or a % itself. size is 0 for none of those.
func formatPart(text string, number func(letter byte) (int, bool)) (part string, size int) {
	if strings.HasPrefix(text, "%") {
		return "%", 1
	}
	if strings.HasPrefix(text, "c'") {
		inner, _, ok := strings.Cut(text[2:], "'")
		switch {
		case !ok || inner == "":
			return "", 0
		case inner[0] == '\\':
			value, err := strconv.ParseUint(inner[1:], 8, 8)
			if err != nil {
				return "", 0
			}
			return string([]byte{byte(value)}), len(inner) + 3
		case len(inner) == 1:
			return inner, 4
		}
		return "", 0
	}
	end := 0
	for end < len(text) && strings.IndexByte("-'0123456789.", text[end]) >= 0 {
		end += 1
	}
	if len(text) < end+2 || strings.IndexByte("doxX", text[end]) < 0 {
		return "", 0
	}
	value, ok := number(text[end+1])
	if !ok {
		return "", 0
	}
	return fmt.Sprintf("%"+strings.ReplaceAll(text[:end], "'", "")+text[end:end+1], value), end + 2
}

// The last part of a name, for commands that name what they make after what they read.
func baseName(name string) string { return path.Base(path.Clean(name)) }
