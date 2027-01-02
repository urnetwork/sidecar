package bash

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What files are and what they take: stat, du and df, in the steps of GNU's.

const (
	// The forms stat has of its own.
	statLayout = "  File: %N\n  Size: %-10s\tBlocks: %-10b IO Block: %-6o %F\nDevice: %Hd,%Ld\tInode: %-10i  Links: %h\nAccess: (%04a/%10.10A)  Uid: (%5u/%8U)   Gid: (%5g/%8G)\n" +
		"Access: %x\nModify: %y\nChange: %z\n Birth: %w\n"
	terseStatLayout  = "%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o\n"
	spaceLayout      = "  File: \"%n\"\n    ID: %-8i Namelen: %-7l Type: %T\nBlock size: %-10s Fundamental block size: %S\nBlocks: Total: %-10b Free: %-10f Available: %a\nInodes: Total: %-10c Free: %d\n"
	terseSpaceLayout = "%n %i %l %t %s %S %b %f %a %c %d\n"
	timeLayoutFull   = "2006-01-02 15:04:05.000000000 -0700"
)

func statFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "c:fLt", order: "dereference file-system format printf terse cached",
		long: map[string]string{"format=": "c", "printf=": "printf", "dereference": "L", "file-system": "f", "terse": "t", "cached=": "cached"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	layout, isOwn := statLayout, true
	switch {
	case parsed.last("c", "printf") == "c":
		layout, isOwn = parsed.value("c", "")+"\n", false
	case parsed.has("printf"):
		layout, isOwn = call.statEscapes(parsed.value("printf", "")), false
	case parsed.has("f") && parsed.has("t"):
		layout = terseSpaceLayout
	case parsed.has("f"):
		layout = spaceLayout
	case parsed.has("t"):
		layout = terseStatLayout
	}
	for _, name := range parsed.operands {
		if name == "-" && parsed.has("f") {
			status = call.Fail("using %s to denote standard input does not work in file system mode", call.quoteFile(name))
			continue
		}
		info, err := call.lookAtInput(ctx, name, parsed.has("L") || parsed.has("f"))
		if err != nil {
			if parsed.has("f") {
				status = call.Fail("cannot read file system information for %s: %s", call.quoteFile(name), errorText(err))
			} else {
				status = call.Fail("cannot statx %s: %s", call.quoteFile(name), errorText(err))
			}
			continue
		}
		field := call.statField(ctx, name, info, parsed.has("L"), isOwn)
		if parsed.has("f") {
			if field = call.spaceField(ctx, name); field == nil {
				status = call.Fail("cannot read file system information for %s: these files don't tell what they may hold", call.quoteFile(name))
				continue
			}
		}
		text, wrong := statText(layout, field)
		if call.print("%s", text); wrong != "" {
			return call.Fail("'%s': invalid directive", wrong)
		}
	}
	return status
}

// What look says, and for "-" what the standard input is: the file that a redirection gave, or a pipe.
func (self *Call) lookAtInput(ctx context.Context, name string, follow bool) (fs.FileInfo, error) {
	if name != "-" {
		return self.look(ctx, name, follow)
	}
	if full := self.inputFileName(); full != "" {
		return self.Files.Stat(ctx, full)
	}
	return &Info{EntryName: name, FileMode: fs.ModeNamedPipe | 0o600}, nil
}

// What stat's --printf writes for a backslash and what follows it.
func (self *Call) statEscapes(text string) string {
	out := strings.Builder{}
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' {
			out.WriteByte(text[at])
			continue
		}
		at += 1
		if at == len(text) {
			self.Fail("warning: backslash at end of format")
			out.WriteByte('\\')
			break
		}
		digits, base := "01234567", 8
		start, end := at, at+3
		if text[at] == 'x' {
			digits, base, start, end = "0123456789abcdefABCDEF", 16, at+1, at+3
		}
		stop := start
		for stop < min(end, len(text)) && strings.IndexByte(digits, text[stop]) >= 0 {
			stop += 1
		}
		if start < stop {
			value, _ := strconv.ParseUint(text[start:stop], base, 16)
			out.WriteByte(byte(value))
			at = stop - 1
			continue
		}
		if known := strings.IndexByte("abefnrtv", text[at]); 0 <= known {
			out.WriteByte("\a\b\x1b\f\n\r\t\v"[known])
			continue
		}
		if text[at] != '\\' && text[at] != '"' {
			self.Fail("warning: unrecognized escape '\\%c'", text[at])
		}
		out.WriteByte(text[at])
	}
	return out.String()
}

// One field of a stat form: its letter, and the letter before it for one half of a device's number.
type statLetter struct {
	letter, half byte
	alternate    bool
	// The digits after the point, -1 for none given and -2 for a point alone.
	precision int
}

// Fills a layout in. wrong is the first field that says how wide it is and no more, where the text ends.
func statText(layout string, field func(asked statLetter) string) (filled string, wrong string) {
	text := strings.Builder{}
	for i := 0; i < len(layout); i++ {
		if layout[i] != '%' {
			text.WriteByte(layout[i])
			continue
		}
		end := i + 1
		for end < len(layout) && strings.IndexByte("-+ #0'I", layout[end]) >= 0 {
			end += 1
		}
		flags := layout[i+1 : end]
		start := end
		for end < len(layout) && '0' <= layout[end] && layout[end] <= '9' {
			end += 1
		}
		width, _ := strconv.Atoi(layout[start:end])
		asked := statLetter{alternate: strings.Contains(flags, "#"), precision: -1}
		if end < len(layout) && layout[end] == '.' {
			end += 1
			start = end
			for end < len(layout) && '0' <= layout[end] && layout[end] <= '9' {
				end += 1
			}
			asked.precision = -2
			if value, err := strconv.Atoi(layout[start:end]); err == nil {
				asked.precision = value
			}
		}
		if end+1 < len(layout) && (layout[end] == 'H' || layout[end] == 'L') && (layout[end+1] == 'd' || layout[end+1] == 'r') {
			asked.half = layout[end]
			end += 1
		}
		if end == len(layout) || layout[end] == '\n' && end == len(layout)-1 {
			if end != i+1 {
				return text.String(), layout[i:end]
			}
			// a percent sign at the end is itself
			text.WriteByte('%')
			continue
		}
		if layout[end] == '%' && end != i+1 {
			return text.String(), layout[i : end+1]
		}
		asked.letter = layout[end]
		i = end
		if asked.letter == '%' {
			text.WriteByte('%')
			continue
		}
		value := field(asked)
		isNumber := strings.IndexByte("abBdDfghiosStTuWXYZcl", asked.letter) >= 0
		if value == "?" {
			// a letter that means nothing
			width = 0
		}
		if cut := max(0, asked.precision); !isNumber && asked.precision != -1 && cut < len(value) {
			value = value[:cut]
		}
		if isNumber && isDigits(value) && len(value) < asked.precision {
			value = strings.Repeat("0", asked.precision-len(value)) + value
		}
		if strings.Contains(flags, "+") && strings.IndexByte("WXYZ", asked.letter) >= 0 {
			value = "+" + value
		}
		switch missing := strings.Repeat(" ", max(0, width-len(value))); {
		case strings.Contains(flags, "-"):
			text.WriteString(value + missing)
		case strings.Contains(flags, "0") && isNumber:
			text.WriteString(strings.Repeat("0", len(missing)) + value)
		default:
			text.WriteString(missing + value)
		}
	}
	return text.String(), ""
}

// What stat says of a file. followed is set where a link was gone through, and isOwn for a form of stat's own, which has
// quotes only around a name that needs them.
func (self *Call) statField(ctx context.Context, name string, info fs.FileInfo, followed bool, isOwn bool) func(asked statLetter) string {
	changed := info.ModTime()
	kind := map[fs.FileMode]uint32{0: 0o100000, fs.ModeDir: 0o040000, fs.ModeSymlink: 0o120000, fs.ModeNamedPipe: 0o010000, fs.ModeDevice | fs.ModeCharDevice: 0o020000}[info.Mode().Type()]
	quote := self.quoteFile
	if isOwn {
		quote = func(name string) string {
			text, _ := quotedAs("shell-escape", name, "", self.isByteLocale())
			return text
		}
	}
	return func(asked statLetter) string {
		switch asked.letter {
		case 'n':
			return name
		case 'N':
			if link, err := self.Files.Readlink(ctx, self.Path(name)); err == nil && !followed && info.Mode()&fs.ModeSymlink != 0 {
				return quote(name) + " -> " + quote(link)
			}
			return quote(name)
		case 's':
			return strconv.FormatInt(sizeOf(info), 10)
		case 'b':
			return strconv.FormatInt(blockCount(info)*2, 10)
		case 'B':
			return "512"
		case 'o':
			return strconv.Itoa(blockByteCount)
		case 'F':
			return kindText(info.Mode(), info.Size())
		case 'a':
			text := strconv.FormatUint(uint64(modeNumber(info.Mode())), 8)
			if asked.alternate && text != "0" {
				text = "0" + text
			}
			return text
		case 'A':
			return modeText(info.Mode())
		case 'f':
			text := strconv.FormatUint(uint64(kind|modeNumber(info.Mode())), 16)
			if asked.alternate {
				text = "0x" + text
			}
			return text
		case 'h':
			return strconv.Itoa(nameCount(info))
		case 'i':
			return strconv.FormatUint(self.fileNumber(ctx, name, info), 10)
		case 'm':
			return self.mountOf(ctx, name)
		case 'U', 'G':
			return self.shell.user
		case 'u', 'g':
			return ownNumber
		case 'Y', 'X', 'Z':
			text := strconv.FormatInt(changed.Unix(), 10)
			if asked.precision == -1 || asked.precision == 0 {
				return text
			}
			fraction := fmt.Sprintf("%09d", changed.Nanosecond())
			if asked.precision == -2 {
				return text + "." + fraction
			}
			return text + "." + (fraction + strings.Repeat("0", asked.precision))[:asked.precision]
		case 'y', 'x', 'z':
			return changed.In(self.zone()).Format(timeLayoutFull)
		case 'W', 'd', 'D', 't', 'T', 'r', 'R':
			return "0"
		case 'w':
			// when a file was made isn't known
			return "-"
		case 'C':
			return "?"
		}
		return "?"
	}
}

// What stat -f says of the files around a name, nil where they don't tell.
func (self *Call) spaceField(ctx context.Context, name string) func(asked statLetter) string {
	files, ok := self.Files.(DiskFiles)
	if !ok {
		return nil
	}
	total, free, err := files.Space(ctx, self.Path(name))
	if err != nil {
		return nil
	}
	return func(asked statLetter) string {
		switch asked.letter {
		case 'n':
			return name
		case 'l':
			return strconv.Itoa(nameByteCount)
		case 'T':
			return strings.Trim(self.mountOf(ctx, name), "/")
		case 's', 'S':
			return strconv.Itoa(blockByteCount)
		case 'b':
			return strconv.FormatInt(total/blockByteCount, 10)
		case 'f', 'a':
			return strconv.FormatInt(free/blockByteCount, 10)
		case 'i', 't', 'c', 'd':
			return "0"
		}
		return "?"
	}
}

// Files that are several, each at a folder of its own.
type mountedFiles interface {
	mount(ctx context.Context, name string) string
	mounts() []string
}

func (self *Call) mounted() mountedFiles {
	files := self.Files
	if devices, ok := files.(*deviceFiles); ok {
		files = devices.Files
	}
	tree, _ := files.(mountedFiles)
	return tree
}

// The folder that a name's files are mounted at.
func (self *Call) mountOf(ctx context.Context, name string) string {
	if tree := self.mounted(); tree != nil {
		return tree.mount(ctx, self.Path(name))
	}
	return "/"
}

// What du is asked for.
type usage struct {
	call                                           *Call
	all, apparent, inodes, everyName, alone, total bool
	deepest                                        int
	follow                                         followKind
	excluded                                       []string
	form                                           *sizeForm
	threshold                                      int64
	timeLayout                                     string
	end                                            string
	// Each file is counted once, and where several words are given each folder too.
	seen   map[any]bool
	notes  bool
	status int
}

// What a file or a folder with all below it takes.
type used struct {
	byteCount, fileCount int64
	changed              time.Time
}

func (self *used) add(other *used) {
	self.byteCount += other.byteCount
	self.fileCount += other.fileCount
	if self.changed.Before(other.changed) {
		self.changed = other.changed
	}
}

func diskUsage(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "0abd:chHklmst:xB:DLPSX:",
		order: "all apparent-size block-size bytes count-links dereference dereference-args exclude exclude-from files0-from human-readable inodes si max-depth null no-dereference one-file-system separate-dirs summarize total threshold time time-style",
		long: map[string]string{"all": "a", "apparent-size": "apparent", "block-size=": "block-size", "bytes": "b", "count-links": "l", "dereference": "L", "dereference-args": "D", "exclude=": "exclude",
			"exclude-from=": "X", "files0-from=": "files", "human-readable": "h", "inodes": "inodes", "si": "si", "max-depth=": "d", "null": "0", "no-dereference": "P", "one-file-system": "x",
			"separate-dirs": "S", "summarize": "s", "total": "c", "threshold=": "t", "time?": "time", "time-style=": "style"}})
	if parsed == nil {
		return status
	}
	uses := &usage{call: call, all: parsed.has("a"), apparent: parsed.has("apparent"), inodes: parsed.has("inodes"), everyName: parsed.has("l"), alone: parsed.has("S"), total: parsed.has("c"),
		deepest: call.Settings.WalkDepth, form: &sizeForm{unit: 1024}, end: "\n", seen: map[any]bool{}}
	if text := cmp.Or(call.Env("DU_BLOCK_SIZE"), call.Env("BLOCK_SIZE"), call.Env("BLOCKSIZE")); text != "" {
		if size, err := parseSize(text); err == nil && 0 < size {
			uses.form = &sizeForm{unit: size}
		}
	}
	isDepthSet := false
	for _, given := range parsed.given {
		switch given.name {
		case "0":
			uses.end = "\x00"
		case "b":
			uses.apparent, uses.form = true, &sizeForm{unit: 1}
		case "h":
			uses.form = &sizeForm{human: 1024}
		case "si":
			uses.form = &sizeForm{human: 1000}
		case "k":
			uses.form = &sizeForm{unit: 1024}
		case "m":
			uses.form = &sizeForm{unit: 1024 * 1024}
		case "B", "block-size":
			option := "-B"
			if given.name != "B" {
				option = "--block-size"
			}
			if uses.form = call.blockSize(option, given.value); uses.form == nil {
				return 1
			}
		case "d":
			depth, err := strconv.Atoi(given.value)
			if err != nil {
				return call.Fail("invalid maximum depth %s", call.quoteWord(given.value))
			}
			uses.deepest, isDepthSet = depth, true
		case "D", "H":
			uses.follow = followWords
		case "L":
			uses.follow = followAll
		case "P":
			uses.follow = followNone
		case "exclude":
			uses.excluded = append(uses.excluded, given.value)
		case "X":
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				return call.Fail("%s: %s", call.quoteName(given.value), errorText(err))
			}
			for line := range strings.SplitSeq(content, "\n") {
				if line != "" {
					uses.excluded = append(uses.excluded, line)
				}
			}
		case "t":
			text, isLess := strings.CutPrefix(given.value, "-")
			value, err := parseSize(text)
			if err != nil {
				name := "-t"
				if strings.HasPrefix(call.Args[given.word], "--") {
					name = "--threshold"
				}
				return call.Fail("invalid %s argument %s", name, call.quoteWord(given.value))
			}
			if isLess && value == 0 {
				return call.Fail("invalid --threshold argument '-0'")
			}
			if uses.threshold = value; isLess {
				uses.threshold = -value
			}
		case "time":
			if given.value != "" {
				if _, ok := call.chosen("--time", given.value, "atime, access, use", "ctime, status"); !ok {
					return 1
				}
			}
			uses.timeLayout = cmp.Or(uses.timeLayout, "%Y-%m-%d %H:%M")
		case "style":
			switch style := given.value; {
			case strings.HasPrefix(style, "+"):
				uses.timeLayout = style[1:]
			case style == "full-iso":
				uses.timeLayout = "%Y-%m-%d %H:%M:%S.%N %z"
			case style == "iso":
				uses.timeLayout = "%Y-%m-%d"
			case style != "long-iso":
				call.Fail("invalid argument %s for 'time style'", call.quoteWord(style))
				fmt.Fprint(call.Stderr, "Valid arguments are:\n  - 'full-iso'\n  - 'long-iso'\n  - 'iso'\n")
				return 1
			}
		}
	}
	if !parsed.has("time") {
		uses.timeLayout = ""
	}
	if parsed.has("s") {
		if uses.all {
			return call.Fail("cannot both summarize and show all entries")
		}
		if isDepthSet && uses.deepest != 0 {
			return call.Fail("warning: summarizing conflicts with --max-depth=%d", uses.deepest)
		}
		if isDepthSet {
			call.Fail("warning: summarizing is the same as using --max-depth=0")
		}
		uses.deepest = 0
	}
	if uses.inodes {
		if uses.apparent {
			call.Fail("warning: options --apparent-size and -b are ineffective with --inodes")
		}
		if uses.form.human == 0 {
			uses.form = &sizeForm{unit: 1}
		}
	}
	names := parsed.operands
	if parsed.has("files") {
		if 0 < len(names) {
			call.Fail("extra operand %s", call.quoteFile(names[0]))
			fmt.Fprintln(call.Stderr, "file operands cannot be combined with --files0-from")
			return 1
		}
		content, err := call.scriptFile(ctx, parsed.value("files", ""))
		if err != nil {
			return call.Fail("cannot open %s for reading: %s", call.quoteFile(parsed.value("files", "")), errorText(err))
		}
		if content != "" {
			names = strings.Split(strings.TrimSuffix(content, "\x00"), "\x00")
		}
	} else if len(names) == 0 {
		names = []string{"."}
	}
	uses.notes = 1 < len(names) || uses.follow == followAll
	total := &used{}
	for _, name := range names {
		if name == "" {
			uses.status = call.Fail("invalid zero-length file name")
			continue
		}
		if sum := uses.count(ctx, name, 0, nil); sum != nil {
			total.add(sum)
		}
	}
	if uses.total {
		uses.put(total, "total")
	}
	return uses.status
}

func (self *usage) isExcluded(name string) bool {
	return slices.ContainsFunc(self.excluded, func(pattern string) bool { return matchesTail(pattern, name) })
}

// Whether a pattern fits a name from the beginning of one of its parts on, or a folder around it.
func matchesTail(pattern string, name string) bool {
	matcher, err := globPattern(pattern)
	if err != nil {
		return false
	}
	for rest := name; ; {
		if matcher.MatchString(rest) {
			return true
		}
		_, after, ok := strings.Cut(rest, "/")
		if !ok {
			return false
		}
		rest = after
	}
}

func (self *usage) put(sum *used, name string) {
	size := sum.byteCount
	if self.inodes {
		size = sum.fileCount
	}
	if self.threshold < 0 && -self.threshold < size || 0 <= self.threshold && size < self.threshold {
		return
	}
	text := self.form.text(size)
	if self.timeLayout != "" {
		text += "\t" + formatDate(self.timeLayout, sum.changed.In(self.call.zone()))
	}
	self.call.print("%s\t%s%s", text, name, self.end)
}

// Counts a name and all below it. nil for what isn't counted.
func (self *usage) count(ctx context.Context, name string, depth int, above []any) *used {
	call := self.call
	if ctx.Err() != nil {
		return nil
	}
	info, err := call.look(ctx, name, self.follow == followAll || depth == 0 && self.follow == followWords)
	if err != nil {
		self.status = call.Fail("cannot access %s: %s", call.quoteFile(name), errorText(err))
		return nil
	}
	if self.isExcluded(name) {
		return nil
	}
	file := call.fileOf(ctx, name, info)
	if slices.Contains(above, file) {
		return nil
	}
	if !self.everyName && (self.notes || !info.IsDir() && 1 < nameCount(info)) {
		if self.seen[file] {
			return nil
		}
		self.seen[file] = true
	}
	sum := &used{byteCount: blockCount(info) * 1024, fileCount: 1, changed: info.ModTime()}
	if self.apparent {
		if sum.byteCount = info.Size(); info.IsDir() {
			sum.byteCount = 0
		}
	}
	if !info.IsDir() {
		if self.all && depth <= self.deepest || depth == 0 {
			self.put(sum, name)
		}
		return sum
	}
	entries, err := call.Files.ReadDir(ctx, call.Path(name))
	if err != nil {
		self.status = call.Fail("cannot read directory %s: %s", call.quoteFile(name), errorText(err))
	}
	shown := *sum
	if call.Settings.WalkDepth <= depth {
		entries = nil
	}
	for _, entry := range entries {
		if entryInfo, err := entry.Info(); err == nil && isGenerated(entryInfo) {
			continue
		}
		below := self.count(ctx, joinName(name, entry.Name()), depth+1, append(above, file))
		if below == nil {
			continue
		}
		if sum.add(below); !self.alone || !entry.IsDir() {
			shown.add(below)
		}
	}
	if depth <= self.deepest || depth == 0 {
		self.put(&shown, name)
	}
	return sum
}

// One column of df.
type spaceColumn struct {
	name  string
	title string
	width int
	left  bool
}

var spaceColumns = []spaceColumn{{name: "source", title: "Filesystem", width: 14, left: true}, {name: "fstype", title: "Type", width: 4, left: true}, {name: "itotal", title: "Inodes", width: 5},
	{name: "iused", title: "IUsed", width: 5}, {name: "iavail", title: "IFree", width: 5}, {name: "ipcent", title: "IUse%", width: 4}, {name: "size", title: "blocks", width: 5}, {name: "used", title: "Used", width: 5},
	{name: "avail", title: "Available", width: 5}, {name: "pcent", title: "Use%", width: 4}, {name: "file", title: "File", left: true}, {name: "target", title: "Mounted on", left: true}}

func freeSpace(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "aB:iF:hHklmPTt:vx:",
		order: "all block-size inodes human-readable si local output portability print-type sync no-sync total type exclude-type",
		long: map[string]string{"all": "a", "block-size=": "block-size", "inodes": "i", "human-readable": "h", "si": "H", "local": "l", "output?": "output", "portability": "P", "print-type": "T",
			"sync": "v", "no-sync": "v", "total": "total", "type=": "t", "exclude-type=": "x"}})
	if parsed == nil {
		return status
	}
	form, sizeTitle, availTitle := &sizeForm{unit: 1024}, "1K-blocks", "Available"
	types, excluded := []string{}, []string{}
	for _, given := range parsed.given {
		switch given.name {
		case "h", "H":
			form = &sizeForm{human: 1024}
			if given.name == "H" {
				form = &sizeForm{human: 1000}
			}
			sizeTitle, availTitle = "Size", "Avail"
		case "k":
			form, sizeTitle, availTitle = &sizeForm{unit: 1024}, "1K-blocks", "Available"
		case "m":
			form, sizeTitle, availTitle = &sizeForm{unit: 1024 * 1024}, "1M-blocks", "Available"
		case "B", "block-size":
			option := "-B"
			if given.name != "B" {
				option = "--block-size"
			}
			if form = call.blockSize(option, given.value); form == nil {
				return 1
			}
			if sizeTitle, availTitle = blockTitle(form)+"-blocks", "Available"; form.human != 0 {
				sizeTitle, availTitle = "Size", "Avail"
			}
		case "t", "F":
			types = append(types, given.value)
		case "x":
			excluded = append(excluded, given.value)
		}
	}
	for _, kind := range types {
		if slices.Contains(excluded, kind) {
			return call.Fail("file system type %s both selected and excluded", call.quoteWord(kind))
		}
	}
	wanted := []string{"source", "size", "used", "avail", "pcent", "target"}
	switch {
	case parsed.has("output"):
		for _, other := range []string{"i", "P", "T"} {
			if parsed.has(other) {
				return call.Fail("options -%s and --output are mutually exclusive", other)
			}
		}
		wanted = nil
		for _, given := range parsed.given {
			if given.name != "output" || given.value == "" {
				continue
			}
			for field := range strings.SplitSeq(given.value, ",") {
				if !slices.ContainsFunc(spaceColumns, func(column spaceColumn) bool { return column.name == field }) {
					return call.Fail("option --output: field %s unknown", call.quoteWord(field))
				}
				if slices.Contains(wanted, field) {
					return call.Fail("option --output: field %s used more than once", call.quoteWord(field))
				}
				wanted = append(wanted, field)
			}
		}
		if wanted == nil {
			for _, column := range spaceColumns {
				wanted = append(wanted, column.name)
			}
		}
		availTitle = "Avail"
	case parsed.has("i"):
		wanted = []string{"source", "itotal", "iused", "iavail", "ipcent", "target"}
	}
	if parsed.has("T") {
		wanted = slices.Insert(wanted, 1, "fstype")
	}
	pcentTitle := "Use%"
	if parsed.has("P") {
		pcentTitle = "Capacity"
		if form.human == 0 {
			sizeTitle = strconv.FormatInt(form.unit, 10) + "-blocks"
		}
	}
	// each word's mount, or every one
	type asked struct{ file, mount string }
	rows := []asked{}
	for _, name := range parsed.operands {
		if _, err := call.look(ctx, name, true); err != nil {
			status = call.Fail("%s: %s", call.quoteName(name), errorText(err))
			continue
		}
		rows = append(rows, asked{file: name, mount: call.mountOf(ctx, name)})
	}
	if len(parsed.operands) == 0 {
		mounts := []string{"/"}
		if tree := call.mounted(); tree != nil {
			mounts = tree.mounts()
		}
		for _, mount := range mounts {
			rows = append(rows, asked{file: "-", mount: mount})
		}
	}
	kindOf := func(mount string) string { return cmp.Or(strings.Trim(mount, "/"), "ur") }
	rows = slices.DeleteFunc(rows, func(row asked) bool {
		return 0 < len(types) && !slices.Contains(types, kindOf(row.mount)) || slices.Contains(excluded, kindOf(row.mount))
	})
	if len(rows) == 0 {
		if status == 0 {
			status = call.Fail("no file systems processed")
		}
		return status
	}
	table := [][]string{{}}
	columns := []spaceColumn{}
	for _, field := range wanted {
		column := spaceColumns[slices.IndexFunc(spaceColumns, func(column spaceColumn) bool { return column.name == field })]
		title := map[string]string{"size": sizeTitle, "avail": availTitle, "pcent": pcentTitle}[field]
		columns, table[0] = append(columns, column), append(table[0], cmp.Or(title, column.title))
	}
	sums, isKnown := [2]int64{}, false
	put := func(source string, kind string, file string, target string, total int64, free int64, known bool) {
		row := []string{}
		for _, field := range wanted {
			text := "-"
			switch {
			case field == "source":
				text = source
			case field == "fstype":
				text = kind
			case field == "file":
				text = file
			case field == "target":
				text = target
			case !known:
			case field == "size":
				text = form.text(total)
			case field == "used":
				text = form.text(total - free)
			case field == "avail":
				text = form.text(free)
			case field == "pcent" && 0 < total:
				text = strconv.FormatInt((100*(total-free)+total-1)/total, 10) + "%"
			}
			row = append(row, text)
		}
		table = append(table, row)
	}
	for _, row := range rows {
		total, free, err := int64(0), int64(0), error(ErrUnsupported)
		if files, ok := call.Files.(DiskFiles); ok {
			total, free, err = files.Space(ctx, row.mount)
		}
		if err == nil {
			sums[0], sums[1], isKnown = sums[0]+total, sums[1]+free, true
		}
		// how much a repository may still hold isn't the script's to know, and a line says so
		put(kindOf(row.mount), kindOf(row.mount), row.file, row.mount, total, free, err == nil)
	}
	if parsed.has("total") {
		put("total", "-", "-", "-", sums[0], sums[1], isKnown)
	}
	for _, row := range table {
		line := strings.Builder{}
		for i, text := range row {
			width := columns[i].width
			for _, other := range table {
				width = max(width, len(other[i]))
			}
			if 0 < i {
				line.WriteByte(' ')
			}
			switch {
			case i == len(row)-1 && columns[i].left:
				line.WriteString(text)
			case columns[i].left:
				line.WriteString(text + strings.Repeat(" ", width-len(text)))
			default:
				line.WriteString(strings.Repeat(" ", width-len(text)) + text)
			}
		}
		call.print("%s\n", line.String())
	}
	return status
}

// A unit as df's title has it: 1K, 1M or 1000B.
func blockTitle(form *sizeForm) string {
	for i, unit := range []int64{1 << 60, 1 << 50, 1 << 40, 1 << 30, 1 << 20, 1 << 10} {
		if form.unit%unit == 0 && form.unit != 0 {
			return strconv.FormatInt(form.unit/unit, 10) + "EPTGMK"[i:i+1]
		}
	}
	if form.unit%1000 == 0 {
		return strings.Replace(humanSize(form.unit, 1000), ".0", "", 1) + "B"
	}
	return strconv.FormatInt(form.unit, 10) + "B"
}

// The core sync, for a caller whose own saves what was held too.
func Sync(ctx context.Context, call *Call) int { return syncFiles(ctx, call) }

// Whether each word that sync is given is a file it can open. All that a command writes here is saved as it ends.
func syncFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "df", order: "data file-system", long: map[string]string{"data": "d", "file-system": "f"}})
	if parsed == nil {
		return status
	}
	switch {
	case parsed.has("d") && parsed.has("f"):
		return call.Fail("cannot specify both --data and --file-system")
	case parsed.has("d") && len(parsed.operands) == 0:
		return call.Fail("--data needs at least one argument")
	}
	for _, name := range parsed.operands {
		info, err := call.look(ctx, name, true)
		if err == nil && info.IsDir() {
			_, err = call.Files.ReadDir(ctx, call.Path(name))
		}
		if err != nil {
			status = call.Fail("error opening %s: %s", call.quoteFile(name), errorText(err))
		}
	}
	return status
}
