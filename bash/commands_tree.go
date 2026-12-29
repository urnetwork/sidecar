package bash

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"
)

// tree, as Steve Baker's 2.2 draws it.

const treeUsage = `usage: tree [-acdfghilnpqrstuvxACDFJQNSUX] [-L level [-R]] [-H [-]baseHREF]
	[-T title] [-o filename] [-P pattern] [-I pattern] [--gitignore]
	[--gitfile[=]file] [--matchdirs] [--metafirst] [--ignore-case]
	[--nolinks] [--hintro[=]file] [--houtro[=]file] [--inodes] [--device]
	[--sort[=]name] [--dirsfirst] [--filesfirst] [--filelimit[=]#] [--si]
	[--du] [--prune] [--charset[=]X] [--timefmt[=]format] [--fromfile]
	[--fromtabfile] [--fflinks] [--info] [--infofile[=]file] [--noreport]
	[--hyperlink] [--scheme[=]schema] [--authority[=]host] [--opt-toggle]
	[--version] [--help] [--] [directory ...]
`

// One entry of a tree, with what is below it.
type treeNode struct {
	name string
	// Its path as tree says it.
	whole  string
	info   fs.FileInfo
	link   string
	linked fs.FileInfo
	// A folder that is opened, what it holds, and why it wasn't.
	opens   bool
	entries []*treeNode
	problem string
	// With --du, the sizes of all below it too.
	size int64
	// It is of a list of names, with those below it.
	isListed bool
	listed   []*treeNode
	// A folder that --matchdirs shows all the files of.
	isWanted bool
}

func (self *treeNode) isFolder() bool {
	return self.info != nil && self.info.IsDir() || self.linked != nil && self.linked.IsDir()
}

type treeDrawer struct {
	call   *Call
	parsed *options
	out    *bufio.Writer
	// The pieces the lines are drawn with.
	branch, last, passing string
	byteLocale            bool
	deepest               int
	limit                 int
	sortsBy               string
	wanted, unwanted      []string
	human                 float64
	timeLayout            string
	folderCount           int
	fileCount             int
	byteCount             int64
}

func (self *Call) treeOptions(spec optionSpec) *options {
	parsed, err := parseOptions(self.Args, spec)
	if err == nil {
		return parsed
	}
	text := err.Error()
	if letter, ok := strings.CutPrefix(text, "option requires an argument -- "); ok {
		self.Fail("Missing argument to -%s option.", strings.Trim(letter, "'"))
		return nil
	}
	if name, ok := strings.CutPrefix(text, "unrecognized option "); ok {
		text = "Invalid argument `" + strings.Trim(name, "'") + "'."
	} else if letter, ok := strings.CutPrefix(text, "invalid option -- "); ok {
		text = "Invalid argument -`" + strings.Trim(letter, "'") + "'."
	} else {
		self.Fail("%s", text)
		return nil
	}
	self.Fail("%s", text)
	fmt.Fprint(self.Stderr, treeUsage)
	return nil
}

func tree(ctx context.Context, call *Call) int {
	parsed := call.treeOptions(optionSpec{short: "acdfghilnpqrstuvxACDFJQNSUXL:P:I:o:H:T:R",
		long: map[string]string{"noreport": "quiet", "dirsfirst": "folders", "filesfirst": "files", "prune": "prune", "charset=": "charset", "sort=": "sort", "filelimit=": "limit", "timefmt=": "timefmt",
			"du": "du", "si": "si", "inodes": "inodes", "device": "device", "matchdirs": "matchdirs", "ignore-case": "ignore-case", "nolinks": "nolinks", "metafirst": "metafirst", "gitignore": "",
			"gitfile=": "", "fromfile": "fromfile", "fromtabfile": "", "info": "", "infofile=": "", "hintro=": "", "houtro=": "", "hyperlink": "", "fflinks": ""}})
	if parsed == nil {
		return 1
	}
	if parsed.has("H") {
		return call.Fail("a tree isn't drawn as a page here; -J and -X give it to a program")
	}
	draws := &treeDrawer{call: call, parsed: parsed, byteLocale: call.isByteLocale(), sortsBy: "name", branch: "|-- ", last: "`-- ", passing: "|   ", deepest: call.Settings.WalkDepth, timeLayout: parsed.value("timefmt", "")}
	charset := strings.ToLower(parsed.value("charset", ""))
	if charset == "utf-8" || charset == "utf8" || charset == "" && !draws.byteLocale {
		draws.branch, draws.last, draws.passing = "├── ", "└── ", "│\u00a0\u00a0 "
	}
	if parsed.has("L") {
		level, err := strconv.Atoi(parsed.value("L", ""))
		if err != nil || level < 1 {
			return call.Fail("Invalid level, must be greater than 0.")
		}
		draws.deepest = min(level, draws.deepest)
	}
	draws.limit, _ = strconv.Atoi(parsed.value("limit", "0"))
	for _, given := range parsed.given {
		switch given.name {
		case "t":
			draws.sortsBy = "mtime"
		case "c":
			draws.sortsBy = "ctime"
		case "v":
			draws.sortsBy = "version"
		case "U":
			draws.sortsBy = "none"
		case "sort":
			if !slices.Contains([]string{"name", "version", "size", "mtime", "ctime", "none"}, given.value) {
				fmt.Fprintf(call.Stderr, "tree: Sort type '%s' not valid, should be one of: ", given.value)
				call.print("name,version,size,mtime,ctime,none\n")
				return 1
			}
			draws.sortsBy = given.value
		case "P":
			draws.wanted = append(draws.wanted, given.value)
		case "I":
			draws.unwanted = append(draws.unwanted, given.value)
		case "h":
			draws.human = 1024
		case "si":
			draws.human = 1000
		}
	}
	target := io.Writer(call.Stdout)
	if name := parsed.value("o", ""); parsed.has("o") {
		file, err := call.openStream(ctx, name, writeNew)
		if err != nil {
			return call.Fail("invalid filename '%s'", name)
		}
		defer file.Close()
		target = file
	}
	draws.out = bufio.NewWriter(target)
	defer draws.out.Flush()
	names, status := parsed.operands, 0
	if len(names) == 0 {
		names = []string{"."}
	}
	tops := []*treeNode{}
	for _, name := range names {
		top := (*treeNode)(nil)
		if parsed.has("fromfile") {
			top = draws.topOfList(ctx, name)
		} else {
			top = draws.top(ctx, name)
		}
		if top.info == nil {
			status = 2
		}
		tops = append(tops, top)
	}
	switch {
	case parsed.has("J"):
		draws.writeJson(tops)
	case parsed.has("X"):
		draws.writeXml(tops)
	default:
		draws.write(tops)
	}
	return status
}

func (self *treeDrawer) top(ctx context.Context, name string) *treeNode {
	call := self.call
	top := &treeNode{name: name, whole: name}
	info, err := call.look(ctx, name, false)
	if err != nil {
		top.problem = "error opening dir"
		return top
	}
	if top.info = info; info.Mode()&fs.ModeSymlink != 0 {
		top.linked, _ = call.look(ctx, name, true)
	}
	self.open(ctx, top, 1, nil)
	if top.problem == "" && top.entries != nil || strings.Contains(top.problem, "exceeds") {
		self.folderCount += 1
	} else if top.problem != "" {
		self.fileCount += 1
	}
	return top
}

// The names that a list has, a file's or standard input's, as if they were files: --fromfile.
func (self *treeDrawer) topOfList(ctx context.Context, name string) *treeNode {
	call := self.call
	folder := func(name string, whole string) *treeNode {
		return &treeNode{name: name, whole: whole, info: &Info{EntryName: name, FileMode: fs.ModeDir}, isListed: true}
	}
	top := folder(name, name)
	reader := io.NopCloser(call.Stdin)
	if name != "." {
		file, err := call.openStream(ctx, name, readOnly)
		if err != nil {
			return &treeNode{name: name, whole: name, problem: "error opening dir"}
		}
		reader = file
	}
	content, err := call.hold(reader)
	reader.Close()
	if err != nil {
		call.Fail("%s", errorText(err))
		return &treeNode{name: name, whole: name, problem: "error opening dir"}
	}
	wholeNodes := map[string]*treeNode{}
	for line := range strings.Lines(string(content)) {
		if ctx.Err() != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		at := top
		parts := slices.DeleteFunc(strings.Split(line, "/"), func(part string) bool { return part == "" })
		for i, part := range parts {
			whole := at.whole + "/" + part
			node := wholeNodes[whole]
			if node == nil {
				node = folder(part, whole)
				node.info = &Info{EntryName: part}
				wholeNodes[whole] = node
				at.listed = append(at.listed, node)
			}
			if i < len(parts)-1 || strings.HasSuffix(line, "/") {
				node.info = &Info{EntryName: part, FileMode: fs.ModeDir}
			}
			at = node
		}
	}
	self.open(ctx, top, 1, nil)
	self.folderCount += 1
	return top
}

// The entries of a folder that may be drawn, before any is left out.
func (self *treeDrawer) entries(ctx context.Context, node *treeNode) ([]*treeNode, error) {
	call := self.call
	if node.isListed {
		return node.listed, nil
	}
	entries, err := call.Files.ReadDir(ctx, call.Path(node.whole))
	if err != nil {
		return nil, err
	}
	children := []*treeNode{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(entry.Name(), ".") && !self.parsed.has("a") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		child := &treeNode{name: entry.Name(), whole: joinName(node.whole, entry.Name()), info: info}
		if child.size = info.Size(); info.IsDir() {
			child.size = sizeOf(info)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			child.link, _ = call.Files.Readlink(ctx, call.Path(child.whole))
			child.linked, _ = call.look(ctx, child.whole, true)
		}
		children = append(children, child)
	}
	return children, nil
}

func (self *treeDrawer) open(ctx context.Context, node *treeNode, depth int, above []any) {
	call, parsed := self.call, self.parsed
	node.opens = true
	if !node.isListed {
		node.size = sizeOf(node.info)
	}
	children, err := self.entries(ctx, node)
	if err != nil {
		node.problem = "error opening dir"
		return
	}
	if folder, err := call.look(ctx, node.whole, true); err == nil && !node.isListed {
		above = append(above, call.fileOf(ctx, node.whole, folder))
	}
	for _, child := range children {
		if ctx.Err() != nil {
			return
		}
		isFolder := child.info.IsDir() || parsed.has("l") && child.isFolder()
		if parsed.has("d") && !isFolder {
			continue
		}
		child.isWanted = isFolder && parsed.has("matchdirs") && self.matches(self.wanted, child, isFolder)
		// tree leaves nothing out of a list's first names
		isKept := node.isListed && depth == 1
		if !isKept && (node.isListed && strings.HasPrefix(child.name, ".") && !parsed.has("a") || self.matches(self.unwanted, child, isFolder) ||
			0 < len(self.wanted) && !isFolder && !node.isWanted && !self.matches(self.wanted, child, isFolder)) {
			continue
		}
		node.entries = append(node.entries, child)
	}
	if 0 < self.limit && self.limit < len(node.entries) {
		node.problem = fmt.Sprintf("%d entries exceeds filelimit, not opening dir", len(node.entries))
		node.entries = nil
		return
	}
	self.order(node.entries)
	for _, child := range node.entries {
		if !(child.info.IsDir() || parsed.has("l") && child.isFolder()) || self.deepest <= depth {
			continue
		}
		if child.link != "" && slices.Contains(above, call.fileOf(ctx, child.whole, child.linked)) {
			child.problem = "recursive, not followed"
			continue
		}
		self.open(ctx, child, depth+1, above)
	}
	if parsed.has("prune") && !(node.isListed && depth == 1) {
		node.entries = slices.DeleteFunc(node.entries, func(child *treeNode) bool { return child.opens && len(child.entries) == 0 && child.problem == "" })
	}
	for _, child := range node.entries {
		if child.isFolder() {
			self.folderCount += 1
		} else {
			self.fileCount += 1
		}
		if parsed.has("du") {
			node.size += child.size
		}
	}
}

// Whether one of some patterns, with a bar between those that may stand for each other, fits a name. One with a slash at
// its end is for folders.
func (self *treeDrawer) matches(patterns []string, node *treeNode, isFolder bool) bool {
	for _, pattern := range patterns {
		for one := range strings.SplitSeq(pattern, "|") {
			one, foldersOnly := strings.CutSuffix(one, "/")
			if foldersOnly && !isFolder {
				continue
			}
			name := node.name
			if strings.Contains(one, "/") {
				name = node.whole
				one = "*" + strings.TrimPrefix(one, "*")
			}
			if self.parsed.has("ignore-case") {
				one, name = strings.ToLower(one), strings.ToLower(name)
			}
			if matcher, err := globPattern(one); err == nil && matcher.MatchString(name) {
				return true
			}
		}
	}
	return false
}

func (self *treeDrawer) order(nodes []*treeNode) {
	if self.sortsBy == "none" {
		return
	}
	slices.SortStableFunc(nodes, func(a *treeNode, b *treeNode) int {
		if (self.parsed.has("folders") || self.parsed.has("files")) && a.isFolder() != b.isFolder() {
			if a.isFolder() == self.parsed.has("folders") {
				return -1
			}
			return 1
		}
		order := 0
		switch self.sortsBy {
		case "mtime", "ctime":
			order = a.info.ModTime().Compare(b.info.ModTime())
		case "size":
			order = cmp.Compare(b.size, a.size)
		case "version":
			order = compareVersions(a.name, b.name)
		}
		if order = cmp.Or(order, strings.Compare(a.name, b.name)); self.parsed.has("r") {
			return -order
		}
		return order
	})
}

// What stands in brackets before a name.
func (self *treeDrawer) details(node *treeNode) []string {
	parsed, call, texts := self.parsed, self.call, []string{}
	if node.info == nil {
		return nil
	}
	if parsed.has("inodes") {
		texts = append(texts, fmt.Sprintf("%7d", call.fileNumber(context.Background(), node.whole, node.info)))
	}
	if parsed.has("device") {
		texts = append(texts, fmt.Sprintf("%3d", 0))
	}
	if parsed.has("p") {
		texts = append(texts, modeText(node.info.Mode()))
	}
	for _, option := range []string{"u", "g"} {
		if parsed.has(option) {
			texts = append(texts, fmt.Sprintf("%-8.32s", call.shell.user))
		}
	}
	if parsed.has("s", "h", "si", "du") {
		texts = append(texts, self.sizeText(node.size))
	}
	if parsed.has("D", "timefmt") {
		texts = append(texts, self.timeText(node.info.ModTime()))
	}
	return texts
}

func (self *treeDrawer) timeText(changed time.Time) string {
	layout := self.timeLayout
	if layout == "" {
		layout = "%b %e %H:%M"
		if now := self.call.now(); now.Before(changed) || changed.Add(6*30*24*time.Hour).Before(now) {
			layout = "%b %e  %Y"
		}
	}
	return formatDate(layout, changed.In(self.call.zone()))
}

func (self *treeDrawer) sizeText(size int64) string {
	if self.human == 0 {
		return fmt.Sprintf("%11d", size)
	}
	value, unit := float64(size), 0
	for ; self.human <= value; unit++ {
		value /= self.human
	}
	switch {
	case unit == 0:
		return fmt.Sprintf("%4d", size)
	case 10 <= value:
		return fmt.Sprintf("%3.0f%c", value, "BKMGTPE"[unit])
	}
	return fmt.Sprintf("%3.1f%c", value, "BKMGTPE"[unit])
}

func (self *treeDrawer) nameText(name string) string {
	quote := ""
	if self.parsed.has("Q") {
		quote = `"`
	}
	if self.parsed.has("N") {
		return quote + name + quote
	}
	out := strings.Builder{}
	eachLetter(name, self.byteLocale, func(letter string, printable bool) {
		switch {
		case !printable && self.parsed.has("q"):
			out.WriteByte('?')
		case !printable:
			out.WriteString(escaped(letter))
		case self.byteLocale && (letter == `\` || letter == `"` && quote != "" || letter == " " && quote == ""):
			out.WriteString(`\` + letter)
		default:
			out.WriteString(letter)
		}
	})
	return quote + out.String() + quote
}

func (self *treeDrawer) mark(info fs.FileInfo) string {
	if info == nil || !self.parsed.has("F") {
		return ""
	}
	switch mode := info.Mode(); {
	case mode.IsDir():
		return "/"
	case mode&fs.ModeNamedPipe != 0:
		return "|"
	case mode.IsRegular() && mode&0o111 != 0:
		return "*"
	}
	return ""
}

func (self *treeDrawer) line(node *treeNode, isTop bool) string {
	name := node.name
	if self.parsed.has("f") {
		name = node.whole
	}
	line := ""
	if details := self.details(node); 0 < len(details) {
		line = "[" + strings.Join(details, " ") + "]  "
	}
	line += self.nameText(name)
	if node.link != "" {
		line += " -> " + self.nameText(node.link)
		line += self.mark(node.linked)
	} else if !isTop || !strings.HasSuffix(name, "/") {
		line += self.mark(node.info)
	}
	if node.problem != "" {
		line += "  [" + node.problem + "]"
	}
	return line
}

func (self *treeDrawer) write(tops []*treeNode) {
	parsed := self.parsed
	var below func(node *treeNode, before string)
	below = func(node *treeNode, before string) {
		for i, child := range node.entries {
			branch, next := self.branch, self.passing
			if i == len(node.entries)-1 {
				branch, next = self.last, "    "
			}
			if parsed.has("i") {
				branch, next = "", ""
			}
			self.out.WriteString(before + branch + self.line(child, false) + "\n")
			below(child, before+next)
		}
	}
	for _, top := range tops {
		self.byteCount += top.size
		self.out.WriteString(self.line(top, true) + "\n")
		below(top, "")
	}
	if parsed.has("quiet") {
		return
	}
	self.out.WriteString("\n")
	if parsed.has("du") {
		words := " bytes"
		if self.human != 0 {
			words = ""
		}
		self.out.WriteString(" " + self.sizeText(self.byteCount) + words + " used in ")
	}
	plural := func(count int, one string, many string) string {
		if count == 1 {
			return "1 " + one
		}
		return strconv.Itoa(count) + " " + many
	}
	self.out.WriteString(plural(self.folderCount, "directory", "directories"))
	if !parsed.has("d") {
		self.out.WriteString(", " + plural(self.fileCount, "file", "files"))
	}
	self.out.WriteString("\n")
}

func treeKind(node *treeNode) string {
	switch mode := node.info.Mode(); {
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeSymlink != 0:
		return "link"
	case mode&fs.ModeNamedPipe != 0:
		return "fifo"
	}
	return "file"
}

func (self *treeDrawer) shownName(node *treeNode) string {
	if self.parsed.has("f") {
		return node.whole
	}
	return node.name
}

// The details as names and values, for a program.
func (self *treeDrawer) fields(node *treeNode) [][2]string {
	parsed, fields := self.parsed, [][2]string{}
	if parsed.has("p") {
		fields = append(fields, [2]string{"mode", fmt.Sprintf("%04o", modeNumber(node.info.Mode()))}, [2]string{"prot", modeText(node.info.Mode())})
	}
	if parsed.has("u") {
		fields = append(fields, [2]string{"user", self.call.shell.user})
	}
	if parsed.has("g") {
		fields = append(fields, [2]string{"group", self.call.shell.user})
	}
	if parsed.has("s", "h", "si", "du") {
		size := strconv.FormatInt(node.size, 10)
		if self.human != 0 {
			size = strings.TrimSpace(self.sizeText(node.size))
		}
		fields = append(fields, [2]string{"size", size})
	}
	if parsed.has("D", "timefmt") {
		fields = append(fields, [2]string{"time", self.timeText(node.info.ModTime())})
	}
	return fields
}

func jsonText(text string) string {
	encoded := &strings.Builder{}
	encoder := json.NewEncoder(encoded)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(text)
	return strings.TrimSuffix(encoded.String(), "\n")
}

func (self *treeDrawer) writeJson(tops []*treeNode) {
	var write func(node *treeNode, depth int, isLast bool)
	write = func(node *treeNode, depth int, isLast bool) {
		before := strings.Repeat("  ", depth)
		if node.info == nil {
			fmt.Fprintf(self.out, "%s{\"type\":\"directory\",\"name\":%s,\"contents\":[\n%s  {\"error\": %s}\n%s]}", before, jsonText(node.name), before, jsonText(strings.TrimPrefix(node.problem, "error ")), before)
			return
		}
		fmt.Fprintf(self.out, "%s{\"type\":\"%s\",\"name\":%s", before, treeKind(node), jsonText(self.shownName(node)))
		if node.link != "" {
			fmt.Fprintf(self.out, ",\"target\":%s", jsonText(node.link))
		}
		for _, field := range self.fields(node) {
			value := jsonText(field[1])
			if field[0] == "size" && isDigits(field[1]) {
				value = field[1]
			}
			fmt.Fprintf(self.out, ",\"%s\":%s", field[0], value)
		}
		switch {
		case node.problem != "":
			fmt.Fprintf(self.out, ",\"contents\":[{\"error\": %s}]", jsonText(strings.TrimPrefix(node.problem, "error ")))
		case 0 < len(node.entries):
			self.out.WriteString(",\"contents\":[\n")
			for i, child := range node.entries {
				write(child, depth+1, i == len(node.entries)-1)
			}
			self.out.WriteString(before + "]")
		case node.info.IsDir() && node.opens && depth == 1:
			self.out.WriteString(",\"contents\":[]")
		}
		self.out.WriteString("}")
		if depth == 1 {
			return
		}
		if !isLast {
			self.out.WriteString(",")
		}
		self.out.WriteString("\n")
	}
	self.out.WriteString("[\n")
	for i, top := range tops {
		if 0 < i {
			self.out.WriteString(",\n")
		}
		write(top, 1, true)
	}
	if !self.parsed.has("quiet") {
		self.out.WriteString("\n,\n  {\"type\":\"report\"")
		if self.parsed.has("du") {
			fmt.Fprintf(self.out, ",\"size\":%d", tops[0].size)
		}
		fmt.Fprintf(self.out, ",\"directories\":%d", self.folderCount)
		if !self.parsed.has("d") {
			fmt.Fprintf(self.out, ",\"files\":%d", self.fileCount)
		}
		self.out.WriteString("}")
	}
	self.out.WriteString("\n]\n")
}

func xmlText(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(text)
}

func (self *treeDrawer) writeXml(tops []*treeNode) {
	var write func(node *treeNode, depth int)
	write = func(node *treeNode, depth int) {
		before, kind := strings.Repeat("  ", depth), "directory"
		if node.info != nil {
			kind = treeKind(node)
		}
		fmt.Fprintf(self.out, "%s<%s name=\"%s\"", before, kind, xmlText(self.shownName(node)))
		if node.link != "" {
			fmt.Fprintf(self.out, " target=\"%s\"", xmlText(node.link))
		}
		if node.info != nil {
			for _, field := range self.fields(node) {
				fmt.Fprintf(self.out, " %s=\"%s\"", field[0], xmlText(field[1]))
			}
		}
		self.out.WriteString(">")
		switch {
		case node.problem != "":
			fmt.Fprintf(self.out, "<error>%s</error>", node.problem)
		case 0 < len(node.entries):
			self.out.WriteString("\n")
			for _, child := range node.entries {
				write(child, depth+1)
			}
			self.out.WriteString(before)
		}
		fmt.Fprintf(self.out, "</%s>\n", kind)
	}
	self.out.WriteString("<?xml version=\"1.0\"?>\n<tree>\n")
	for _, top := range tops {
		write(top, 1)
	}
	if !self.parsed.has("quiet") {
		self.out.WriteString("  <report>\n")
		if self.parsed.has("du") {
			fmt.Fprintf(self.out, "    <size>%d</size>\n", tops[0].size)
		}
		fmt.Fprintf(self.out, "    <directories>%d</directories>\n", self.folderCount)
		if !self.parsed.has("d") {
			fmt.Fprintf(self.out, "    <files>%d</files>\n", self.fileCount)
		}
		self.out.WriteString("  </report>\n")
	}
	self.out.WriteString("</tree>\n")
}
