package bash

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ls, dir and vdir, in the steps of GNU's ls.c.

// The ways ls sets its names out.
const (
	listLines   = "single-column"
	listLong    = "long"
	listCommas  = "commas"
	listDown    = "vertical"
	listAcross  = "horizontal"
	minColumns  = 3
	monthsAgo   = 31556952 / 2 * time.Second
	defaultTabs = 8
)

type lister struct {
	call *Call
	out  *bufio.Writer
	// How long ago "recent" ends.
	now time.Time
	// Nil until a time is shown: asking for the network's zone may print a note.
	zone *time.Location

	form       string
	style      string
	titleStyle string
	byteLocale bool
	masks      bool
	end        string
	width      int
	tab        int

	all, almost            bool
	skipped, hidden        []string
	itself                 bool
	follows                bool
	sortsBy                string
	reversed, foldersFirst bool
	recursive              bool
	// Which marks stand after a name: none, slash, file-type or classify.
	marks string

	owner, group, author, numbers bool
	inode, blocks, scontext       bool
	sizes, blockSizes             *sizeForm
	recentLayout, oldLayout       string

	colors    *listColors
	hyperlink bool

	begun  bool
	titled bool
	status int
}

type listed struct {
	name string
	// Its path as the call has it.
	path string
	// nil for one that is there by its name and nothing more.
	info fs.FileInfo
	link string
	// What the link leads to, nil for no link and for one that leads nowhere.
	linked fs.FileInfo
	// The name as it is written, and whether quotes stand around it.
	text   string
	quoted bool
}

func (self *listed) isFolder() bool { return self.info != nil && self.info.IsDir() }
func (self *listed) isLink() bool {
	return self.info != nil && self.info.Mode()&fs.ModeSymlink != 0
}
func (self *listed) size() int64 {
	if self.info == nil {
		return 0
	}
	return sizeOf(self.info)
}

func (self *listed) blockBytes() int64 {
	if self.info == nil {
		return 0
	}
	return blockCount(self.info) * 1024
}

// On the person's terminal, names stand in columns and those with spaces between quotes, as GNU's ls has it.
func listFolder(ctx context.Context, call *Call) int {
	if call.shell.columns != nil && call.IsTerminal(1) {
		return call.list(ctx, listDown, "shell-escape")
	}
	return call.list(ctx, listLines, "literal")
}

func listColumns(ctx context.Context, call *Call) int { return call.list(ctx, listDown, "escape") }

func listLongFolder(ctx context.Context, call *Call) int { return call.list(ctx, listLong, "escape") }

func (self *Call) list(ctx context.Context, form string, style string) int {
	parsed, status := self.options(optionSpec{usage: 2, short: "abcdfghiklmnopqrstuvw:xABCDFGHI:LNQRST:UXZ1",
		order: "all escape directory dired full-time group-directories-first human-readable inode kibibytes numeric-uid-gid no-group hide-control-chars reverse size width almost-all ignore-backups classify file-type si dereference-command-line dereference-command-line-symlink-to-dir hide ignore indicator-style dereference literal quote-name quoting-style recursive format show-control-chars sort tabsize time time-style zero color hyperlink block-size context author",
		long: map[string]string{"all": "a", "escape": "b", "directory": "d", "dired": "", "full-time": "full", "group-directories-first": "folders", "human-readable": "h", "inode": "i", "kibibytes": "k",
			"numeric-uid-gid": "n", "no-group": "G", "hide-control-chars": "q", "reverse": "r", "size": "s", "width=": "w", "almost-all": "A", "ignore-backups": "B", "classify?": "classify",
			"file-type": "file-type", "si": "si", "dereference-command-line": "H", "dereference-command-line-symlink-to-dir": "H", "hide=": "hide", "ignore=": "I", "indicator-style=": "indicator",
			"dereference": "L", "literal": "N", "quote-name": "Q", "quoting-style=": "quoting", "recursive": "R", "format=": "format", "show-control-chars": "show", "sort=": "sort", "tabsize=": "T",
			"time=": "time", "time-style=": "style", "zero": "zero", "color?": "color", "hyperlink?": "hyperlink", "block-size=": "block-size", "context": "Z", "author": "author"}})
	if parsed == nil {
		return status
	}
	lists := &lister{call: self, now: self.now(), form: form, style: style, byteLocale: self.isByteLocale(), end: "\n", width: 80, tab: defaultTabs, marks: "none",
		owner: true, group: true, sizes: &sizeForm{unit: 1}, blockSizes: &sizeForm{unit: 1024}, titled: true}
	followsLinks, ok := lists.read(parsed)
	if !ok {
		return max(1, lists.status)
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"."}
	}
	lists.out = bufio.NewWriter(self.Stdout)
	defer lists.out.Flush()
	rows, folders := []*listed{}, []*listed{}
	for _, name := range names {
		row := lists.row(ctx, name, name, followsLinks, true)
		if row != nil {
			rows = append(rows, row)
		}
	}
	lists.order(rows)
	lists.quote(rows)
	files := []*listed{}
	for _, row := range rows {
		if row.isFolder() && !lists.itself {
			folders = append(folders, row)
		} else {
			files = append(files, row)
		}
	}
	if 0 < len(files) {
		lists.write(ctx, files, rows)
		if 0 < len(folders) {
			lists.out.WriteString("\n")
		}
	} else if len(names) <= 1 && len(folders) == 1 {
		lists.titled = false
	}
	for _, folder := range folders {
		lists.folder(ctx, folder.name, true, 0)
		lists.titled = true
	}
	return lists.status
}

// What the call's own links do: none is gone through, those that lead to a folder are, or all are.
type linkFollow int

const (
	linksStay linkFollow = iota
	linksToFolders
	linksGo
)

// Reads the options, the last of those that take each other's place winning.
func (self *lister) read(parsed *options) (follows linkFollow, ok bool) {
	call := self.call
	form, sortsBy, style, timeStyle, isTimed := "", "", "", call.Env("TIME_STYLE"), false
	isFollowSet, colored := false, "never"
	for _, given := range parsed.given {
		switch given.name {
		case "a":
			self.all, self.almost = true, false
		case "A":
			self.all, self.almost = false, true
		case "f":
			self.all, self.almost, sortsBy = true, false, "none"
		case "b":
			style = "escape"
		case "N":
			style = "literal"
		case "Q":
			style = "c"
		case "quoting":
			if style, ok = call.chosen("--quoting-style", given.value, quotingStyles...); !ok {
				return 0, false
			}
		case "q":
			self.masks = true
		case "show":
			self.masks = false
		case "c", "u":
			isTimed = true
		case "time":
			if _, ok := call.chosen("--time", given.value, "atime, access, use", "ctime, status", "mtime, modification", "birth, creation"); !ok {
				return 0, false
			}
			isTimed = true
		case "d":
			self.itself = true
		case "l":
			form = listLong
		case "g":
			form, self.owner = listLong, false
		case "o":
			form, self.group = listLong, false
		case "n":
			form, self.numbers = listLong, true
		case "full":
			form, timeStyle = listLong, "full-iso"
		case "m":
			form = listCommas
		case "C":
			form = listDown
		case "x":
			form = listAcross
		case "1":
			// nothing after -l
			if form != listLong {
				form = listLines
			}
		case "format":
			choice, ok := call.chosen("--format", given.value, "verbose, long", "commas", "horizontal, across", "vertical", "single-column")
			if !ok {
				return 0, false
			}
			if form = choice; choice == "verbose" {
				form = listLong
			}
		case "G":
			self.group = false
		case "author":
			self.author = true
		case "h":
			self.sizes, self.blockSizes = &sizeForm{human: 1024}, &sizeForm{human: 1024}
		case "si":
			self.sizes, self.blockSizes = &sizeForm{human: 1000}, &sizeForm{human: 1000}
		case "k":
			if self.blockSizes.human == 0 && !parsed.has("block-size") {
				self.blockSizes = &sizeForm{unit: 1024}
			}
		case "block-size":
			form := call.blockSize("--block-size", given.value)
			if form == nil {
				self.status = 2
				return 0, false
			}
			self.sizes, self.blockSizes = form, form
		case "i":
			self.inode = true
		case "s":
			self.blocks = true
		case "Z":
			self.scontext = true
		case "B":
			self.skipped = append(self.skipped, "*~", ".*~")
		case "I":
			self.skipped = append(self.skipped, given.value)
		case "hide":
			self.hidden = append(self.hidden, given.value)
		case "r":
			self.reversed = true
		case "R":
			self.recursive = true
		case "folders":
			self.foldersFirst = true
		case "S":
			sortsBy = "size"
		case "t":
			sortsBy = "time"
		case "v":
			sortsBy = "version"
		case "X":
			sortsBy = "extension"
		case "U":
			sortsBy = "none"
		case "sort":
			if sortsBy, ok = call.chosen("--sort", given.value, "none", "size", "time", "version", "extension", "name", "width"); !ok {
				return 0, false
			}
		case "F", "classify":
			choice := "always"
			if given.value != "" {
				if choice, ok = call.chosen("--classify", given.value, "always, yes, force", "never, no, none", "auto, tty, if-tty"); !ok {
					return 0, false
				}
			}
			if choice == "always" {
				self.marks = "classify"
			}
		case "p":
			self.marks = "slash"
		case "file-type":
			self.marks = "file-type"
		case "indicator":
			if self.marks, ok = call.chosen("--indicator-style", given.value, "none", "slash", "file-type", "classify"); !ok {
				return 0, false
			}
		case "H":
			follows, isFollowSet = linksGo, true
		case "L":
			follows, isFollowSet, self.follows = linksGo, true, true
		case "w":
			width, err := strconv.Atoi(given.value)
			if err != nil || width < 0 {
				call.Fail("invalid line width: %s", call.quoteWord(given.value))
				self.status = 2
				return 0, false
			}
			self.width = width
		case "T":
			tab, err := strconv.Atoi(given.value)
			if err != nil || tab < 0 {
				call.Fail("invalid tab size: %s", call.quoteWord(given.value))
				self.status = 2
				return 0, false
			}
			self.tab = tab
		case "style":
			timeStyle = given.value
		case "color":
			if colored = "always"; given.value != "" {
				if colored, ok = call.chosen("--color", given.value, "always, yes, force", "never, no, none", "auto, tty, if-tty"); !ok {
					return 0, false
				}
			}
		case "hyperlink":
			choice := "always"
			if given.value != "" {
				if choice, ok = call.chosen("--hyperlink", given.value, "always, yes, force", "never, no, none", "auto, tty, if-tty"); !ok {
					return 0, false
				}
			}
			self.hyperlink = choice == "always"
		case "zero":
			self.end, style, colored = "\x00", "literal", "never"
			if form != listLong {
				form = listLines
			}
		}
	}
	if !parsed.has("w") {
		if columns, err := strconv.Atoi(call.Env("COLUMNS")); err == nil && 0 <= columns {
			self.width = columns
		} else if call.shell.columns != nil && call.IsTerminal(1) {
			self.width = call.shell.columns()
		}
	}
	self.form = cmp.Or(form, self.form)
	if style == "" && slices.Contains(quotingStyles, call.Env("QUOTING_STYLE")) {
		style = call.Env("QUOTING_STYLE")
	}
	self.style = cmp.Or(style, self.style)
	if self.titleStyle = self.style; self.style == "literal" {
		self.titleStyle = ""
	}
	if self.sortsBy = cmp.Or(sortsBy, "name"); sortsBy == "" && isTimed && self.form != listLong {
		self.sortsBy = "time"
	}
	if self.form == listLong && !self.readTimeStyle(timeStyle) {
		return 0, false
	}
	if !isFollowSet {
		follows = linksToFolders
		if self.itself || self.marks == "classify" || self.form == listLong {
			follows = linksStay
		}
	}
	if colored == "always" {
		self.colors = newListColors(call)
	}
	return follows, true
}

func (self *lister) readTimeStyle(style string) bool {
	self.recentLayout, self.oldLayout = "%b %e %H:%M", "%b %e  %Y"
	style, isPosix := strings.CutPrefix(style, "posix-")
	if style == "" || isPosix && self.byteLocale {
		return true
	}
	if layout, ok := strings.CutPrefix(style, "+"); ok {
		old, recent, two := strings.Cut(layout, "\n")
		if self.oldLayout, self.recentLayout = old, old; two {
			self.recentLayout = recent
		}
		return true
	}
	matches := []string{}
	for _, name := range []string{"full-iso", "long-iso", "iso", "locale"} {
		if strings.HasPrefix(name, style) {
			matches = append(matches, name)
		}
	}
	if len(matches) != 1 {
		self.call.Fail("invalid argument %s for 'time style'", self.call.quoteWord(style))
		fmt.Fprint(self.call.Stderr, "Valid arguments are:\n  - [posix-]full-iso\n  - [posix-]long-iso\n  - [posix-]iso\n  - [posix-]locale\n  - +FORMAT (e.g., +%H:%M) for a 'date'-style format\n")
		self.status = 2
		return false
	}
	switch matches[0] {
	case "full-iso":
		self.recentLayout = "%Y-%m-%d %H:%M:%S.%N %z"
		self.oldLayout = self.recentLayout
	case "long-iso":
		self.recentLayout = "%Y-%m-%d %H:%M"
		self.oldLayout = self.recentLayout
	case "iso":
		self.recentLayout, self.oldLayout = "%m-%d %H:%M", "%Y-%m-%d "
	}
	return true
}

// How a count of bytes is written: in units of one size, or with the largest unit that fits.
type sizeForm struct {
	// 1024 or 1000 for a size a person reads, 0 for one in units.
	human int64
	unit  int64
	// What stands after a count in units.
	suffix string
}

func (self *sizeForm) text(byteCount int64) string {
	if self.human != 0 {
		return humanSize(byteCount, float64(self.human))
	}
	return strconv.FormatInt((byteCount+self.unit-1)/self.unit, 10) + self.suffix
}

// A size of blocks as --block-size takes it, nil after a mistake, which it has said.
func (self *Call) blockSize(option string, text string) *sizeForm {
	given := text
	text = strings.TrimPrefix(text, "'")
	switch text {
	case "human-readable":
		return &sizeForm{human: 1024}
	case "si":
		return &sizeForm{human: 1000}
	}
	digits := text
	if text != "" && (text[0] < '0' || '9' < text[0]) {
		digits = "1" + text
	}
	unit, err := parseSize(digits)
	if err != nil || unit == 0 || strings.HasSuffix(text, "b") {
		what := "invalid"
		if digits == text && isDigits(text[:min(1, len(text))]) {
			if err == nil && unit != 0 {
				what = "invalid suffix in"
			} else if plain := strings.TrimLeft(text, "0123456789"); plain != "" && strings.IndexByte("KMGTPEkmgtpe", plain[0]) < 0 {
				what = "invalid suffix in"
			} else if plain != "" {
				self.Fail("%s argument %s too large", option, self.quoteWord(given))
				return nil
			}
		}
		self.Fail("%s %s argument %s", what, option, self.quoteWord(given))
		return nil
	}
	form := &sizeForm{unit: unit}
	if digits != text {
		if form.suffix = strings.ToUpper(text[:1]) + text[1:]; form.suffix == "KB" {
			form.suffix = "kB"
		}
	}
	return form
}

func (self *lister) fail(isWord bool, format string, values ...any) {
	// what was listed so far stands before it
	self.out.Flush()
	self.call.Fail(format, values...)
	if self.status = max(self.status, 1); isWord {
		self.status = 2
	}
}

// Looks at one name. nil for a word of the call that can't be.
func (self *lister) row(ctx context.Context, name string, whole string, follows linkFollow, isWord bool) *listed {
	call, row := self.call, &listed{name: name, path: whole}
	info, err := call.look(ctx, whole, follows != linksStay)
	if follows == linksToFolders && (err != nil || !info.IsDir()) {
		info, err = call.look(ctx, whole, false)
	}
	if err != nil {
		if isWord || self.needsInfo() {
			self.fail(isWord, "cannot access %s: %s", call.quoteFile(whole), errorText(err))
		}
		if isWord {
			return nil
		}
		if self.form != listLong {
			// its folder says what it is
			row.info, _ = call.look(ctx, whole, false)
		}
		return row
	}
	row.info = info
	self.withLink(ctx, row)
	return row
}

// Whether a listing says more of its files than their names.
func (self *lister) needsInfo() bool {
	return self.form == listLong || self.blocks || self.inode || self.scontext || self.recursive || self.foldersFirst || self.colors != nil || self.marks != "none" || self.sortsBy == "time" || self.sortsBy == "size"
}

func (self *lister) withLink(ctx context.Context, row *listed) {
	if !row.isLink() {
		return
	}
	row.link, _ = self.call.Files.Readlink(ctx, self.call.Path(row.path))
	if self.form == listLong || self.foldersFirst || self.colors != nil {
		if linked, err := self.call.Files.Stat(ctx, self.call.Path(row.path)); err == nil {
			row.linked = linked
		}
	}
}

func (self *lister) isSkipped(name string) bool {
	matches := func(patterns []string) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			// a dot in front is only met by one that is written
			if strings.HasPrefix(name, ".") && !strings.HasPrefix(pattern, ".") {
				return false
			}
			matcher, err := globPattern(pattern)
			return err == nil && matcher.MatchString(name)
		})
	}
	if !self.all && !self.almost && (strings.HasPrefix(name, ".") || matches(self.hidden)) {
		return true
	}
	return matches(self.skipped)
}

func (self *lister) folder(ctx context.Context, name string, isWord bool, depth int) {
	call := self.call
	entries, err := call.Files.ReadDir(ctx, call.Path(name))
	if err != nil {
		self.fail(isWord, "cannot open directory %s: %s", call.quoteFile(name), errorText(err))
		return
	}
	if self.recursive || self.titled {
		if self.begun {
			self.out.WriteString("\n")
		}
		self.begun = true
		title, _ := quotedAs(self.titleStyle, name, ":", self.byteLocale)
		if self.masks {
			title = shownName(title, self.byteLocale)
		}
		fmt.Fprintf(self.out, "%s:\n", title)
	}
	rows := []*listed{}
	if self.all {
		for _, own := range []string{".", ".."} {
			if !self.isSkipped(own) {
				rows = append(rows, self.row(ctx, own, joinName(name, own), linksStay, false))
			}
		}
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if self.isSkipped(entry.Name()) {
			continue
		}
		whole := joinName(name, entry.Name())
		if self.follows {
			rows = append(rows, self.row(ctx, entry.Name(), whole, linksGo, false))
			continue
		}
		info, err := entry.Info()
		if err != nil {
			self.fail(false, "cannot access %s: %s", call.quoteFile(whole), errorText(err))
		}
		row := &listed{name: entry.Name(), path: whole, info: info}
		self.withLink(ctx, row)
		rows = append(rows, row)
	}
	self.order(rows)
	self.quote(rows)
	if self.form == listLong || self.blocks {
		byteCount := int64(0)
		for _, row := range rows {
			byteCount += row.blockBytes()
		}
		fmt.Fprintf(self.out, "total %s%s", self.blockSizes.text(byteCount), self.end)
	}
	if 0 < len(rows) {
		self.write(ctx, rows, rows)
	}
	if !self.recursive {
		return
	}
	for _, row := range rows {
		if !row.isFolder() || row.name == "." || row.name == ".." {
			continue
		}
		if call.Settings.WalkDepth <= depth {
			self.fail(false, "%s: not listing already-listed directory", call.quoteName(row.path))
			continue
		}
		self.folder(ctx, row.path, false, depth+1)
	}
}

func (self *lister) quote(rows []*listed) {
	for _, row := range rows {
		row.text, row.quoted = quotedAs(self.style, row.name, "", self.byteLocale)
		if self.masks {
			row.text = shownName(row.text, self.byteLocale)
		}
	}
}

func (self *lister) order(rows []*listed) {
	if self.sortsBy == "none" {
		return
	}
	slices.SortStableFunc(rows, func(a *listed, b *listed) int {
		if self.foldersFirst {
			x, y := a.isFolder() || a.linked != nil && a.linked.IsDir(), b.isFolder() || b.linked != nil && b.linked.IsDir()
			if x != y {
				if x {
					return -1
				}
				return 1
			}
		}
		order := 0
		switch self.sortsBy {
		case "size":
			order = cmp.Compare(b.size(), a.size())
		case "time":
			if a.info != nil && b.info != nil {
				order = b.info.ModTime().Compare(a.info.ModTime())
			}
		case "version":
			order = compareVersions(a.name, b.name)
		case "extension":
			order = strings.Compare(path.Ext(a.name), path.Ext(b.name))
		case "width":
			order = cmp.Compare(textWidth(a.name, self.byteLocale), textWidth(b.name, self.byteLocale))
		}
		if order = cmp.Or(order, strings.Compare(a.name, b.name)); self.reversed {
			return -order
		}
		return order
	})
}

// The mark after a name that says what it is.
func (self *lister) mark(info fs.FileInfo) string {
	if info == nil || self.marks == "none" {
		return ""
	}
	mode := info.Mode()
	switch {
	case mode.IsDir():
		return "/"
	case self.marks == "slash":
		return ""
	case mode&fs.ModeSymlink != 0:
		return "@"
	case mode&fs.ModeNamedPipe != 0:
		return "|"
	case self.marks == "classify" && mode.IsRegular() && mode&0o111 != 0:
		return "*"
	}
	return ""
}

// The columns before the names, each as wide as the widest of the rows it is measured by.
type listWidths struct {
	inode, blocks, names, owner, group, size int
	// Whether some name has quotes, so that the others are moved by one.
	quoted bool
}

func (self *lister) measure(ctx context.Context, rows []*listed) *listWidths {
	widths := &listWidths{owner: len(self.person()), group: len(self.person())}
	for _, row := range rows {
		if self.inode {
			widths.inode = max(widths.inode, len(self.inodeText(ctx, row)))
		}
		if self.blocks {
			widths.blocks = max(widths.blocks, len(self.blockSizes.text(row.blockBytes())))
		}
		if self.form == listLong && row.info != nil {
			widths.names = max(widths.names, len(strconv.Itoa(nameCount(row.info))))
			widths.size = max(widths.size, len(self.sizes.text(row.size())))
		}
		widths.quoted = widths.quoted || row.quoted
	}
	if !strings.HasPrefix(self.style, "shell") && self.style != "c-maybe" || self.form != listLong && !(self.width != 0 && (self.form == listDown || self.form == listAcross)) {
		widths.quoted = false
	}
	return widths
}

func (self *lister) person() string {
	if self.numbers {
		return ownNumber
	}
	return self.call.shell.user
}

func (self *lister) inodeText(ctx context.Context, row *listed) string {
	if row.info == nil {
		return "?"
	}
	return strconv.FormatUint(self.call.fileNumber(ctx, row.path, row.info), 10)
}

func (self *lister) write(ctx context.Context, rows []*listed, measured []*listed) {
	widths := self.measure(ctx, measured)
	switch {
	case self.form == listLong:
		for _, row := range rows {
			self.writeLong(ctx, row, widths)
		}
	case self.form == listLines:
		for _, row := range rows {
			self.writeName(ctx, row, widths, 0)
			self.out.WriteString(self.end)
		}
	case self.form == listCommas:
		self.writeSeparated(ctx, rows, widths, ",")
	case self.width == 0:
		self.writeSeparated(ctx, rows, widths, " ")
	default:
		self.writeColumns(ctx, rows, widths)
	}
}

func (self *lister) writeSeparated(ctx context.Context, rows []*listed, widths *listWidths, separator string) {
	at := 0
	for i, row := range rows {
		length := 0
		if self.width != 0 {
			length = self.nameWidth(ctx, row, widths)
		}
		if 0 < i {
			after := " "
			if self.width == 0 || at+length+2 < self.width {
				at += 2
			} else {
				at, after = 0, self.end
			}
			self.out.WriteString(separator + after)
		}
		self.writeName(ctx, row, widths, at)
		at += length
	}
	self.out.WriteString(self.end)
}

// How many columns a name takes with what stands before and after it.
func (self *lister) nameWidth(ctx context.Context, row *listed, widths *listWidths) int {
	width := textWidth(row.text, self.byteLocale) + len(self.mark(row.info))
	if widths.quoted && !row.quoted {
		width += 1
	}
	if self.inode {
		width += max(len(self.inodeText(ctx, row)), self.fieldWidth(widths.inode)) + 1
	}
	if self.blocks {
		width += max(len(self.blockSizes.text(row.blockBytes())), self.fieldWidth(widths.blocks)) + 1
	}
	if self.scontext {
		width += 2
	}
	return width
}

func (self *lister) fieldWidth(width int) int {
	if self.form == listCommas {
		return 0
	}
	return width
}

func (self *lister) writeName(ctx context.Context, row *listed, widths *listWidths, at int) {
	if self.inode {
		fmt.Fprintf(self.out, "%*s ", self.fieldWidth(widths.inode), self.inodeText(ctx, row))
	}
	if self.blocks {
		fmt.Fprintf(self.out, "%*s ", self.fieldWidth(widths.blocks), self.blockSizes.text(row.blockBytes()))
	}
	if self.scontext {
		self.out.WriteString("? ")
	}
	self.writeText(ctx, row, widths, at)
	self.out.WriteString(self.mark(row.info))
}

func (self *lister) writeText(ctx context.Context, row *listed, widths *listWidths, at int) {
	if widths.quoted && !row.quoted {
		self.out.WriteString(" ")
	}
	text := row.text
	if self.hyperlink {
		if resolved, err := self.call.resolve(ctx, row.path, 2); err == nil {
			text = "\x1b]8;;file://" + self.call.shell.host + resolved + "\a" + text + "\x1b]8;;\a"
		}
	}
	color := self.colors.of(row.name, row.info, row.isLink() && row.linked == nil, row.linked)
	if color == "" {
		self.out.WriteString(text)
		return
	}
	self.colors.begin(self)
	self.out.WriteString("\x1b[" + color + "m" + text + "\x1b[0m")
	if width := textWidth(row.text, self.byteLocale); self.width != 0 && at/self.width != (at+width-1)/self.width {
		self.out.WriteString("\x1b[K")
	}
}

func (self *lister) writeLong(ctx context.Context, row *listed, widths *listWidths) {
	if self.inode {
		fmt.Fprintf(self.out, "%*s ", widths.inode, self.inodeText(ctx, row))
	}
	if self.blocks {
		fmt.Fprintf(self.out, "%*s ", widths.blocks, self.blockSizes.text(row.blockBytes()))
	}
	mode, names, person, size, when := "?????????? ", "?", self.person(), "?", "?"
	if row.info != nil {
		if self.zone == nil {
			self.zone = self.call.zone()
		}
		changed := row.info.ModTime().In(self.zone)
		layout := self.oldLayout
		if self.now.Add(-monthsAgo).Before(changed) && !self.now.Before(changed) {
			layout = self.recentLayout
		}
		mode, names, size, when = modeText(row.info.Mode())+" ", strconv.Itoa(nameCount(row.info)), self.sizes.text(row.size()), formatDate(layout, changed)
	} else {
		person = "?"
	}
	fmt.Fprintf(self.out, "%s%*s ", mode, widths.names, names)
	for _, shown := range []bool{self.owner, self.group} {
		if shown {
			fmt.Fprintf(self.out, "%-*s ", widths.owner, person)
		}
	}
	if self.author {
		fmt.Fprintf(self.out, "%-*s ", widths.owner, person)
	}
	if self.scontext {
		self.out.WriteString("? ")
	}
	fmt.Fprintf(self.out, "%*s %s ", widths.size, size, when)
	self.writeText(ctx, row, widths, 0)
	if !row.isLink() {
		self.out.WriteString(self.mark(row.info) + self.end)
		return
	}
	if row.link != "" {
		text, _ := quotedAs(self.style, row.link, "", self.byteLocale)
		if self.masks {
			text = shownName(text, self.byteLocale)
		}
		if color := self.colors.of(row.link, row.linked, row.linked == nil, nil); color != "" {
			self.colors.begin(self)
			text = "\x1b[" + color + "m" + text + "\x1b[0m"
		}
		self.out.WriteString(" -> " + text + self.mark(row.linked))
	}
	self.out.WriteString(self.end)
}

// Sets names out in as many columns as the line has room for.
func (self *lister) writeColumns(ctx context.Context, rows []*listed, widths *listWidths) {
	lengths := []int{}
	for _, row := range rows {
		lengths = append(lengths, self.nameWidth(ctx, row, widths))
	}
	most := self.width / minColumns
	if self.width%minColumns != 0 {
		most += 1
	}
	if most <= 0 || len(rows) <= most {
		most = len(rows)
	}
	columnWidths := []int{}
	count := most
	for ; 1 <= count; count-- {
		columnWidths = slices.Repeat([]int{minColumns}, count)
		lineWidth, fits := count*minColumns, true
		down := (len(rows) + count - 1) / count
		for i, length := range lengths {
			column := i % count
			if self.form == listDown {
				column = i / down
			}
			if column != count-1 {
				length += 2
			}
			if wider := length - columnWidths[column]; 0 < wider {
				lineWidth += wider
				columnWidths[column] = length
				fits = fits && lineWidth < self.width
			}
		}
		if fits || count == 1 {
			break
		}
	}
	down := (len(rows) + count - 1) / count
	if self.form == listDown {
		for line := range down {
			at := 0
			for column, i := 0, line; ; column, i = column+1, i+down {
				self.writeName(ctx, rows[i], widths, at)
				if len(rows) <= i+down {
					break
				}
				self.indent(at+lengths[i], at+columnWidths[column])
				at += columnWidths[column]
			}
			self.out.WriteString(self.end)
		}
		return
	}
	at := 0
	for i, row := range rows {
		if column := i % count; 0 < i && column == 0 {
			self.out.WriteString(self.end)
			at = 0
		} else if 0 < i {
			self.indent(at+lengths[i-1], at+columnWidths[column-1])
			at += columnWidths[column-1]
		}
		self.writeName(ctx, row, widths, at)
	}
	self.out.WriteString(self.end)
}

// Goes from one column to another, with tabs where they reach.
func (self *lister) indent(from int, to int) {
	for from < to {
		if self.tab != 0 && (from+1)/self.tab < to/self.tab {
			self.out.WriteByte('\t')
			from += self.tab - from%self.tab
		} else {
			self.out.WriteByte(' ')
			from += 1
		}
	}
}

// The colors of ls --color, as LS_COLORS names them, or GNU's own.
type listColors struct {
	kinds    map[string]string
	suffixes [][2]string
	begun    bool
}

func newListColors(call *Call) *listColors {
	colors := &listColors{kinds: map[string]string{"di": "01;34", "ln": "01;36", "pi": "33", "so": "01;35", "bd": "01;33", "cd": "01;33", "ex": "01;32", "su": "37;41", "sg": "30;43", "st": "37;44",
		"ow": "34;42", "tw": "30;42"}}
	text := call.Env("LS_COLORS")
	if text == "" {
		terminal := call.Env("TERM")
		known := slices.ContainsFunc([]string{"xterm", "screen", "tmux", "rxvt", "linux", "vt100", "vt220", "ansi", "color", "cygwin", "cons", "dtterm", "eterm", "gnome", "konsole", "kterm", "putty", "st", "alacritty", "foot"},
			func(name string) bool { return strings.Contains(terminal, name) })
		if call.Env("COLORTERM") == "" && !known {
			return nil
		}
		return colors
	}
	for part := range strings.SplitSeq(text, ":") {
		name, color, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if suffix, isSuffix := strings.CutPrefix(name, "*"); isSuffix {
			colors.suffixes = append(colors.suffixes, [2]string{suffix, color})
		} else {
			colors.kinds[name] = color
		}
	}
	return colors
}

// The color of a name, "" for none. isLost is set for a link that leads nowhere.
func (self *listColors) of(name string, info fs.FileInfo, isLost bool, linked fs.FileInfo) string {
	if self == nil {
		return ""
	}
	kind := func(name string) string {
		if color := self.kinds[name]; strings.Trim(color, "0") != "" {
			return color
		}
		return ""
	}
	if info == nil {
		return cmp.Or(kind("mi"), kind("or"))
	}
	mode := info.Mode()
	switch {
	case mode&fs.ModeSymlink != 0:
		if isLost && kind("or") != "" {
			return kind("or")
		}
		if self.kinds["ln"] == "target" && linked != nil {
			return self.of(name, linked, false, nil)
		}
		return kind("ln")
	case mode.IsDir():
		switch {
		case mode&fs.ModeSticky != 0 && mode&0o002 != 0:
			return cmp.Or(kind("tw"), kind("di"))
		case mode&0o002 != 0:
			return cmp.Or(kind("ow"), kind("di"))
		case mode&fs.ModeSticky != 0:
			return cmp.Or(kind("st"), kind("di"))
		}
		return kind("di")
	case mode&fs.ModeNamedPipe != 0:
		return kind("pi")
	case mode&fs.ModeCharDevice != 0:
		return kind("cd")
	case mode&fs.ModeSetuid != 0 && kind("su") != "":
		return kind("su")
	case mode&fs.ModeSetgid != 0 && kind("sg") != "":
		return kind("sg")
	case mode&0o111 != 0 && kind("ex") != "":
		return kind("ex")
	}
	// the last one that fits
	for _, suffix := range slices.Backward(self.suffixes) {
		if strings.HasSuffix(strings.ToLower(name), strings.ToLower(suffix[0])) {
			return strings.Trim(suffix[1], " ")
		}
	}
	return kind("fi")
}

// The first color of a listing has a plain one before it.
func (self *listColors) begin(lists *lister) {
	if !self.begun {
		self.begun = true
		lists.out.WriteString("\x1b[0m")
	}
}
