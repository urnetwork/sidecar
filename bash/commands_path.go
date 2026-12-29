package bash

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Commands that look at names and folders: ls, stat, find, tree, du, realpath, readlink, basename, dirname, pathchk,
// mktemp and which.
var pathCommands = map[string]Command{
	"ls":  listFolder,
	"dir": listFolder,
	"vdir": func(ctx context.Context, call *Call) int {
		call.Args = append([]string{"-l"}, call.Args...)
		return listFolder(ctx, call)
	},
	"stat":     statFiles,
	"tree":     tree,
	"du":       diskUsage,
	"realpath": realpath,
	"readlink": readlink,
	"basename": basename,
	"dirname":  dirname,
	"pathchk":  pathchk,
	"mktemp":   mktemp,
	"which":    which,
}

func basename(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "as:z", inOrder: true, long: map[string]string{"multiple": "a", "suffix=": "s", "zero": "z"}})
	if parsed == nil {
		return status
	}
	names, suffix := parsed.operands, parsed.value("s", "")
	if len(names) == 0 {
		return call.Fail("missing operand")
	}
	if !parsed.has("a", "s") {
		if 2 < len(names) {
			return call.Fail("extra operand %s", quoteOperand(names[2]))
		}
		if len(names) == 2 {
			names, suffix = names[:1], names[1]
		}
	}
	end := "\n"
	if parsed.has("z") {
		end = "\x00"
	}
	for _, name := range names {
		base := path.Base(name)
		if name == "" {
			base = ""
		}
		if base != suffix {
			base = strings.TrimSuffix(base, suffix)
		}
		if call.print("%s%s", base, end) != 0 {
			return 1
		}
	}
	return 0
}

func dirname(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "z", long: map[string]string{"zero": "z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	end := "\n"
	if parsed.has("z") {
		end = "\x00"
	}
	for _, name := range parsed.operands {
		// as it was typed, without cleaning: dirname a//b is a
		folder := strings.TrimRight(name, "/")
		if at := strings.LastIndexByte(folder, '/'); 0 <= at {
			folder = strings.TrimRight(folder[:at], "/")
			if folder == "" {
				folder = "/"
			}
		} else if folder == "" && name != "" {
			folder = "/"
		} else {
			folder = "."
		}
		call.print("%s%s", folder, end)
	}
	return 0
}

func pathchk(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "pP", long: map[string]string{"portability": "p"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	for _, name := range parsed.operands {
		if name == "" {
			status = call.Fail("'': No such file or directory")
		}
		for _, part := range strings.Split(name, "/") {
			if parsed.has("P") && strings.HasPrefix(part, "-") {
				status = call.Fail("leading '-' in a component of file name %s", quoteOperand(name))
			}
			if at := strings.IndexFunc(part, func(c rune) bool {
				return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune("._-", c))
			}); parsed.has("p") && 0 <= at {
				status = call.Fail("nonportable character '%c' in file name %s", []rune(part[at:])[0], quoteOperand(name))
			}
		}
	}
	return status
}

// Where a script is told that commands are.
const commandFolder = "/usr/bin"

// Debian's which: a script, whose options are read by the shell.
func which(ctx context.Context, call *Call) int {
	words, all, silent := call.Args, false, false
	for 0 < len(words) && 1 < len(words[0]) && words[0][0] == '-' {
		word := words[0]
		words = words[1:]
		if word == "--" {
			break
		}
		for _, letter := range word[1:] {
			switch letter {
			case 'a':
				all = true
			case 's':
				silent = true
			default:
				fmt.Fprintf(call.Stderr, "Illegal option -%c\n", letter)
				call.print("Usage: %s/which [-as] args\n", commandFolder)
				return StatusUsage
			}
		}
	}
	status := 0
	if len(words) == 0 {
		return 1
	}
	for _, name := range words {
		places := []string{}
		if !strings.Contains(name, "/") {
			places = call.shell.placesOnPath(ctx, call, name)
		} else if isCommandFolder(path.Dir(name)) && call.shell.commands[commandName(name)] != nil {
			places = []string{name}
		}
		if len(places) == 0 {
			status = 1
			continue
		}
		if !all {
			places = places[:1]
		}
		for _, place := range places {
			if !silent {
				call.print("%s\n", place)
			}
		}
	}
	return status
}

// Follows a name to what it leads to, every link on the way with it. missing says how much of it may not be there:
// 0 nothing, 1 the last part, 2 any.
func (self *Call) resolve(ctx context.Context, name string, missing int) (string, error) {
	rest, resolved := strings.Split(strings.Trim(self.Path(name), "/"), "/"), "/"
	if path.IsAbs(name) {
		rest = strings.Split(name, "/")
	} else {
		rest = strings.Split(self.Dir+"/"+name, "/")
	}
	rest = slices.DeleteFunc(rest, func(part string) bool { return part == "" || part == "." })
	for links := 0; 0 < len(rest); {
		part := rest[0]
		rest = rest[1:]
		if part == ".." {
			resolved = path.Dir(resolved)
			continue
		}
		next := path.Join(resolved, part)
		info, err := self.Files.Lstat(ctx, next)
		if err != nil {
			if missing == 2 || missing == 1 && len(rest) == 0 && errors.Is(err, fs.ErrNotExist) {
				resolved = next
				continue
			}
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			if 0 < len(rest) && !info.IsDir() && missing != 2 {
				return "", ErrNotDirectory
			}
			resolved = next
			continue
		}
		if links++; self.Settings.LinkCount < links {
			return "", ErrLinkLoop
		}
		target, err := self.Files.Readlink(ctx, next)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			resolved = "/"
		}
		parts := slices.DeleteFunc(strings.Split(target, "/"), func(part string) bool { return part == "" || part == "." })
		rest = append(parts, rest...)
	}
	return resolved, nil
}

func realpath(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "eLmPqsz", long: map[string]string{"canonicalize-existing": "e", "canonicalize-missing": "m", "logical": "L",
		"physical": "P", "quiet": "q", "strip": "s", "no-symlinks": "s", "zero": "z", "relative-to=": "to", "relative-base=": "base"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	missing := map[string]int{"e": 0, "m": 2, "": 1}[parsed.last("e", "m")]
	resolve := func(name string) (string, error) {
		if parsed.has("s") {
			return call.Path(name), nil
		}
		return call.resolve(ctx, name, missing)
	}
	end := "\n"
	if parsed.has("z") {
		end = "\x00"
	}
	for _, name := range parsed.operands {
		resolved, err := resolve(name)
		if err == nil && parsed.has("to") {
			var base string
			if base, err = resolve(parsed.value("to", "")); err == nil {
				resolved = relativeName(base, resolved)
			}
		}
		if err != nil {
			status = 1
			if !parsed.has("q") {
				call.FailFile(name, err)
			}
			continue
		}
		call.print("%s%s", resolved, end)
	}
	return status
}

func readlink(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "efmnqsvz", long: map[string]string{"canonicalize": "f", "canonicalize-existing": "e",
		"canonicalize-missing": "m", "no-newline": "n", "quiet": "q", "silent": "s", "verbose": "v", "zero": "z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	end := "\n"
	if parsed.has("z") {
		end = "\x00"
	}
	if parsed.has("n") && len(parsed.operands) == 1 {
		end = ""
	}
	for _, name := range parsed.operands {
		var target string
		var err error
		if mode := parsed.last("e", "f", "m"); mode != "" {
			target, err = call.resolve(ctx, name, map[string]int{"e": 0, "f": 1, "m": 2}[mode])
		} else {
			target, err = call.Files.Readlink(ctx, call.Path(name))
		}
		if err != nil {
			status = 1
			if parsed.has("v") {
				call.FailFile(name, err)
			}
			continue
		}
		call.print("%s%s", target, end)
	}
	return status
}

func mktemp(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "dp:qtu", long: map[string]string{"directory": "d", "tmpdir?": "p", "quiet": "q", "dry-run": "u", "suffix=": "suffix"}})
	if parsed == nil {
		return status
	}
	template := "tmp.XXXXXXXXXX"
	if 0 < len(parsed.operands) {
		template = parsed.operands[0]
	}
	if 1 < len(parsed.operands) {
		return call.Fail("too many templates")
	}
	template += parsed.value("suffix", "")
	last := strings.LastIndexByte(template, 'X')
	first := last
	for 0 < first && template[first-1] == 'X' {
		first -= 1
	}
	if last < 0 || last-first < 2 {
		return call.Fail("too few X's in template %s", quoteOperand(template))
	}
	folder := ""
	if len(parsed.operands) == 0 || parsed.has("p", "t") {
		folder = cmp.Or(parsed.value("p", ""), call.Env("TMPDIR"), "/tmp") + "/"
	}
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	for range call.Settings.NameAttemptCount {
		drawn := make([]byte, last-first+1)
		_, _ = rand.Read(drawn)
		for i, c := range drawn {
			drawn[i] = letters[int(c)%len(letters)]
		}
		name := folder + template[:first] + string(drawn) + template[last+1:]
		var err error
		switch {
		case parsed.has("u"):
			if _, err = call.Files.Lstat(ctx, call.Path(name)); err == nil {
				continue
			}
			err = nil
		case parsed.has("d"):
			err = call.Files.Mkdir(ctx, call.Path(name))
		default:
			var file File
			if file, err = call.Files.Open(ctx, call.Path(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL); err == nil {
				err = file.Close()
			}
		}
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			if parsed.has("q") {
				return 1
			}
			return call.Fail("failed to create %s via template %s: %s", map[bool]string{true: "directory", false: "file"}[parsed.has("d")], quoteOperand(folder+template), errorText(err))
		}
		return call.print("%s\n", name)
	}
	return call.Fail("failed to create file via template %s: File exists", quoteOperand(folder+template))
}

// A mode as ls -l writes it.
func modeText(mode fs.FileMode) string {
	kind := byte('-')
	switch {
	case mode.IsDir():
		kind = 'd'
	case mode&fs.ModeSymlink != 0:
		kind = 'l'
	case mode&fs.ModeCharDevice != 0:
		kind = 'c'
	case mode&fs.ModeNamedPipe != 0:
		kind = 'p'
	}
	text := []byte{kind}
	for shift := 8; 0 <= shift; shift-- {
		if mode.Perm()&(1<<shift) == 0 {
			text = append(text, '-')
		} else {
			text = append(text, "xwr"[shift%3])
		}
	}
	return string(text)
}

// A size as ls -h and du -h write it, rounded up.
func humanSize(size int64, base float64) string {
	value, unit := float64(size), ""
	for _, next := range []string{"K", "M", "G", "T", "P", "E"} {
		if value < base {
			break
		}
		value /= base
		unit = next
	}
	if unit != "" && base == 1000 && unit == "K" {
		unit = "k"
	}
	up := func(value float64) float64 {
		if whole := float64(int64(value)); whole < value {
			return whole + 1
		}
		return value
	}
	if unit == "" {
		return strconv.FormatInt(size, 10)
	}
	if tenths := up(value * 10); tenths < 100 {
		return strconv.FormatFloat(tenths/10, 'f', 1, 64) + unit
	}
	return strconv.FormatInt(int64(up(value)), 10) + unit
}

// Options of ls that say how it orders and writes.
type lister struct {
	call                          *Call
	parsed                        *options
	all, almost, long, human, one bool
}

type listed struct {
	name string
	info fs.FileInfo
	link string
}

func listFolder(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 2, short: "1aAbBcCdFghHiI:kLlmnNopqQrRsStT:uUvw:xXZ", long: map[string]string{"all": "a", "almost-all": "A",
		"directory": "d", "classify?": "F", "human-readable": "h", "si": "si", "reverse": "r", "recursive": "R", "size": "s", "color?": "color", "dereference": "L",
		"group-directories-first": "folders", "sort=": "sort", "time-style=": "style", "full-time": "full", "ignore=": "I", "ignore-backups": "B", "inode": "i",
		"no-group": "G", "numeric-uid-gid": "n", "width=": "w", "format=": "format", "time=": "time", "file-type": "p", "indicator-style=": "", "quote-name": "Q", "literal": "N"}})
	if parsed == nil {
		return status
	}
	lists := &lister{call: call, parsed: parsed, all: parsed.has("a", "f"), almost: parsed.has("A"), long: parsed.has("l", "g", "o", "n", "full"), human: parsed.has("h")}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"."}
	}
	files, folders := []listed{}, []listed{}
	for _, name := range names {
		ask := call.Files.Stat
		if (lists.long || parsed.has("d", "F")) && !parsed.has("H", "L") {
			ask = call.Files.Lstat
		}
		info, err := ask(ctx, call.Path(name))
		if err != nil && errors.Is(err, fs.ErrNotExist) {
			info, err = call.Files.Lstat(ctx, call.Path(name))
		}
		if err != nil {
			call.Fail("cannot access %s: %s", quoteOperand(name), errorText(err))
			status = 2
			continue
		}
		one := listed{name: name, info: info}
		if info.IsDir() && !parsed.has("d") {
			folders = append(folders, one)
		} else {
			files = append(files, lists.withLink(ctx, name, one))
		}
	}
	lists.order(files)
	lists.order(folders)
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	lists.write(out, files)
	for i, folder := range folders {
		if i == 0 && 0 < len(files) {
			out.WriteByte('\n')
		}
		if 0 < i {
			out.WriteByte('\n')
		}
		status = max(status, lists.folder(ctx, out, folder.name, 1 < len(names) || parsed.has("R"), 0))
	}
	return status
}

func (self *lister) withLink(ctx context.Context, name string, one listed) listed {
	if one.info.Mode()&fs.ModeSymlink != 0 {
		one.link, _ = self.call.Files.Readlink(ctx, self.call.Path(name))
	}
	return one
}

func (self *lister) folder(ctx context.Context, out *bufio.Writer, name string, title bool, depth int) int {
	if title {
		fmt.Fprintf(out, "%s:\n", name)
	}
	entries, err := self.call.Files.ReadDir(ctx, self.call.Path(name))
	if err != nil {
		out.Flush()
		self.call.Fail("cannot open directory %s: %s", quoteOperand(name), errorText(err))
		if depth == 0 {
			return 2
		}
		return 1
	}
	rows := []listed{}
	if self.all {
		for _, own := range []string{".", ".."} {
			if info, err := self.call.Files.Stat(ctx, self.call.Path(joinName(name, own))); err == nil {
				rows = append(rows, listed{name: own, info: info})
			}
		}
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") && !self.all && !self.almost {
			continue
		}
		if self.parsed.has("B") && strings.HasSuffix(entry.Name(), "~") {
			continue
		}
		if slices.ContainsFunc(self.parsed.given, func(given option) bool {
			matched, _ := path.Match(given.value, entry.Name())
			return given.name == "I" && matched
		}) {
			continue
		}
		info, err := entry.Info()
		if err == nil && self.parsed.has("L") {
			if followed, err := self.call.Files.Stat(ctx, self.call.Path(joinName(name, entry.Name()))); err == nil {
				info = followed
			}
		}
		if err != nil {
			continue
		}
		rows = append(rows, self.withLink(ctx, joinName(name, entry.Name()), listed{name: entry.Name(), info: info}))
	}
	self.order(rows)
	if self.long || self.parsed.has("s") {
		blocks := int64(0)
		for _, row := range rows {
			blocks += blockCount(row.info)
		}
		if self.human {
			fmt.Fprintf(out, "total %s\n", humanSize(blocks*1024, 1024))
		} else {
			fmt.Fprintf(out, "total %d\n", blocks)
		}
	}
	self.write(out, rows)
	status := 0
	if self.parsed.has("R") {
		for _, row := range rows {
			if row.info.IsDir() && row.name != "." && row.name != ".." && depth < self.call.Settings.WalkDepth {
				out.WriteByte('\n')
				status = max(status, self.folder(ctx, out, joinName(name, row.name), true, depth+1))
			}
		}
	}
	return status
}

// What a file counts for: a folder as one block, whatever the files below say of it.
func sizeOf(info fs.FileInfo) int64 {
	if info.IsDir() {
		return folderByteCount
	}
	return info.Size()
}

const (
	blockByteCount  = 4 * 1024
	folderByteCount = blockByteCount
)

// Kilobytes a file takes on a disk of 4 KB blocks.
func blockCount(info fs.FileInfo) int64 {
	if info.IsDir() {
		return folderByteCount / 1024
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return 0
	}
	return (info.Size() + blockByteCount - 1) / blockByteCount * (blockByteCount / 1024)
}

func (self *lister) order(rows []listed) {
	if self.parsed.has("U", "f") {
		return
	}
	by := self.parsed.last("S", "t", "v", "X", "sort")
	if by == "sort" {
		by = map[string]string{"size": "S", "time": "t", "version": "v", "extension": "X", "none": "U"}[self.parsed.value("sort", "")]
	}
	slices.SortStableFunc(rows, func(a listed, b listed) int {
		if self.parsed.has("folders") && a.info.IsDir() != b.info.IsDir() {
			if a.info.IsDir() {
				return -1
			}
			return 1
		}
		order := 0
		switch by {
		case "U":
			return 0
		case "S":
			order = cmp.Compare(sizeOf(b.info), sizeOf(a.info))
		case "t":
			order = b.info.ModTime().Compare(a.info.ModTime())
		case "v":
			order = compareVersions(a.name, b.name)
		case "X":
			order = strings.Compare(path.Ext(a.name), path.Ext(b.name))
		}
		if order = cmp.Or(order, strings.Compare(a.name, b.name)); self.parsed.has("r") {
			return -order
		}
		return order
	})
}

func (self *lister) write(out *bufio.Writer, rows []listed) {
	if len(rows) == 0 {
		return
	}
	mark := func(row listed) string {
		if !self.parsed.has("F", "p") {
			return ""
		}
		switch {
		case row.info.IsDir():
			return "/"
		case !self.parsed.has("F"):
			return ""
		case row.info.Mode()&fs.ModeSymlink != 0 && !self.long:
			return "@"
		case row.info.Mode().IsRegular() && row.info.Mode().Perm()&0o111 != 0:
			return "*"
		}
		return ""
	}
	if !self.long {
		if self.parsed.has("m") {
			width, _ := strconv.Atoi(self.parsed.value("w", "80"))
			column := 0
			for i, row := range rows {
				word := row.name + mark(row)
				if i+1 < len(rows) {
					word += ","
				}
				if 0 < i {
					if width <= column+1+len(word) {
						out.WriteByte('\n')
						column = 0
					} else {
						out.WriteByte(' ')
						column += 1
					}
				}
				out.WriteString(word)
				column += len(word)
			}
			out.WriteByte('\n')
			return
		}
		for _, row := range rows {
			if self.parsed.has("s") {
				fmt.Fprintf(out, "%d ", blockCount(row.info))
			}
			name := row.name
			if self.parsed.has("Q") {
				name = strconv.Quote(name)
			}
			fmt.Fprintf(out, "%s%s\n", name, mark(row))
		}
		return
	}
	sizes, width := []string{}, 0
	for _, row := range rows {
		size := strconv.FormatInt(sizeOf(row.info), 10)
		if self.human {
			size = humanSize(sizeOf(row.info), 1024)
		}
		sizes = append(sizes, size)
		width = max(width, len(size))
	}
	zone, now := self.call.zone(), self.call.now()
	owner, group := self.call.shell.user, self.call.shell.user
	for i, row := range rows {
		changed := row.info.ModTime().In(zone)
		when := changed.Format("Jan _2 15:04")
		if changed.After(now) || changed.Before(now.AddDate(0, -6, 0)) {
			when = changed.Format("Jan _2  2006")
		}
		switch style := self.parsed.value("style", ""); {
		case self.parsed.has("full") || style == "full-iso":
			when = changed.Format("2006-01-02 15:04:05.000000000 -0700")
		case style == "long-iso":
			when = changed.Format("2006-01-02 15:04")
		case strings.HasPrefix(style, "+"):
			when = formatDate(style[1:], changed)
		}
		fmt.Fprintf(out, "%s 1", modeText(row.info.Mode()))
		if !self.parsed.has("g") {
			fmt.Fprintf(out, " %s", owner)
		}
		if !self.parsed.has("o", "G") {
			fmt.Fprintf(out, " %s", group)
		}
		fmt.Fprintf(out, " %*s %s %s%s", width, sizes[i], when, row.name, mark(row))
		if row.link != "" {
			fmt.Fprintf(out, " -> %s", row.link)
		}
		out.WriteByte('\n')
	}
}

func kindText(mode fs.FileMode, size int64) string {
	switch {
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeSymlink != 0:
		return "symbolic link"
	case mode&fs.ModeCharDevice != 0:
		return "character special file"
	case mode&fs.ModeNamedPipe != 0:
		return "fifo"
	case size == 0:
		return "regular empty file"
	}
	return "regular file"
}

func statFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "c:fLt", long: map[string]string{"format=": "c", "printf=": "printf", "dereference": "L", "file-system": "f", "terse": "t"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	if parsed.has("f") {
		return call.Fail("these files have no file system to tell of")
	}
	for _, name := range parsed.operands {
		ask := call.Files.Lstat
		if parsed.has("L") {
			ask = call.Files.Stat
		}
		info, err := ask(ctx, call.Path(name))
		if err != nil {
			status = call.Fail("cannot statx %s: %s", quoteOperand(name), errorText(err))
			continue
		}
		changed := info.ModTime().In(call.zone())
		field := func(letter byte) string {
			switch letter {
			case 'n':
				return name
			case 'N':
				if link, err := call.Files.Readlink(ctx, call.Path(name)); err == nil && !parsed.has("L") {
					return quoteOperand(name) + " -> " + quoteOperand(link)
				}
				return quoteOperand(name)
			case 's':
				return strconv.FormatInt(sizeOf(info), 10)
			case 'b':
				return strconv.FormatInt(blockCount(info)*2, 10)
			case 'B':
				return "512"
			case 'o':
				return "4096"
			case 'F':
				return kindText(info.Mode(), info.Size())
			case 'a':
				return strconv.FormatInt(int64(info.Mode().Perm()), 8)
			case 'A':
				return modeText(info.Mode())
			case 'h':
				return "1"
			case 'U', 'G':
				return call.shell.user
			case 'u', 'g':
				return "1000"
			case 'Y', 'X', 'Z':
				return strconv.FormatInt(changed.Unix(), 10)
			case 'y', 'x', 'z':
				return changed.Format("2006-01-02 15:04:05.000000000 -0700")
			case 'W':
				return "0"
			case 'w':
				return "-"
			case 'i', 'd':
				return "0"
			}
			return "?"
		}
		layout, end := parsed.value("c", ""), "\n"
		if parsed.last("c", "printf") == "printf" {
			layout, end = unescape(parsed.value("printf", "")), ""
		}
		if layout == "" {
			layout = "  File: %N\n  Size: %s\t\tBlocks: %b\t   IO Block: %o\t%F\nAccess: (0%a/%A)  Uid: (%u/%U)   Gid: (%g/%G)\nModify: %y"
		}
		text := strings.Builder{}
		for i := 0; i < len(layout); i++ {
			if layout[i] != '%' || i+1 == len(layout) {
				text.WriteByte(layout[i])
				continue
			}
			end := i + 1
			for end < len(layout)-1 && strings.IndexByte("-+ #0123456789.", layout[end]) >= 0 {
				end += 1
			}
			if layout[end] == '%' {
				text.WriteByte('%')
			} else {
				fmt.Fprintf(&text, "%"+layout[i+1:end]+"s", field(layout[end]))
			}
			i = end
		}
		call.print("%s%s", text.String(), end)
	}
	return status
}

func tree(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "adfFL:nP:I:iCr", long: map[string]string{"noreport": "quiet", "dirsfirst": "folders"}})
	if parsed == nil {
		return status
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"."}
	}
	deepest, err := strconv.Atoi(parsed.value("L", strconv.Itoa(call.Settings.WalkDepth)))
	if err != nil || deepest < 1 {
		return call.Fail("Invalid level, must be greater than 0.")
	}
	folderCount, fileCount := 0, 0
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	var below func(name string, prefix string, depth int)
	below = func(name string, prefix string, depth int) {
		entries, err := call.Files.ReadDir(ctx, call.Path(name))
		if err != nil {
			return
		}
		entries = slices.DeleteFunc(entries, func(entry fs.DirEntry) bool {
			if strings.HasPrefix(entry.Name(), ".") && !parsed.has("a") || parsed.has("d") && !entry.IsDir() {
				return true
			}
			hidden, _ := path.Match(parsed.value("I", ""), entry.Name())
			if hidden && parsed.has("I") {
				return true
			}
			wanted, _ := path.Match(parsed.value("P", "*"), entry.Name())
			return !entry.IsDir() && !wanted
		})
		if parsed.has("folders") {
			slices.SortStableFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int {
				return map[bool]int{true: 0, false: 1}[a.IsDir()] - map[bool]int{true: 0, false: 1}[b.IsDir()]
			})
		}
		for i, entry := range entries {
			branch, next := "├── ", "│   "
			if i == len(entries)-1 {
				branch, next = "└── ", "    "
			}
			full := joinName(name, entry.Name())
			shown := entry.Name()
			if parsed.has("f") {
				shown = full
			}
			if link, err := call.Files.Readlink(ctx, call.Path(full)); entry.Type()&fs.ModeSymlink != 0 && err == nil {
				shown += " -> " + link
			}
			if parsed.has("F") && entry.IsDir() {
				shown += "/"
			}
			fmt.Fprintf(out, "%s%s%s\n", prefix, branch, shown)
			if !entry.IsDir() {
				fileCount += 1
				continue
			}
			folderCount += 1
			if depth < deepest {
				below(full, prefix+next, depth+1)
			}
		}
	}
	for _, name := range names {
		info, err := call.Files.Stat(ctx, call.Path(name))
		if err != nil || !info.IsDir() {
			fmt.Fprintf(out, "%s  [error opening dir]\n", name)
			status = 2
			continue
		}
		fmt.Fprintf(out, "%s\n", name)
		folderCount += 1
		below(name, "", 1)
	}
	if !parsed.has("quiet") {
		plural := func(count int, one string, many string) string {
			if count == 1 {
				return "1 " + one
			}
			return strconv.Itoa(count) + " " + many
		}
		fmt.Fprintf(out, "\n%s", plural(folderCount, "directory", "directories"))
		if !parsed.has("d") {
			fmt.Fprintf(out, ", %s", plural(fileCount, "file", "files"))
		}
		out.WriteByte('\n')
	}
	return status
}

func diskUsage(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "abcd:hkmsSx0", long: map[string]string{"all": "a", "bytes": "b", "total": "c", "max-depth=": "d", "human-readable": "h",
		"summarize": "s", "apparent-size": "apparent", "null": "0", "exclude=": ""}})
	if parsed == nil {
		return status
	}
	deepest, err := strconv.Atoi(parsed.value("d", strconv.Itoa(call.Settings.WalkDepth)))
	if err != nil {
		return call.Fail("invalid maximum depth '%s'", parsed.value("d", ""))
	}
	if parsed.has("s") {
		deepest = 0
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"."}
	}
	plain := parsed.has("b", "apparent")
	size := func(info fs.FileInfo) int64 {
		if plain {
			return sizeOf(info)
		}
		return blockCount(info) * 1024
	}
	put := func(count int64, name string) {
		text := strconv.FormatInt((count+1023)/1024, 10)
		switch {
		case parsed.has("h"):
			text = humanSize(count, 1024)
		case parsed.has("b"):
			text = strconv.FormatInt(count, 10)
		case parsed.has("m"):
			text = strconv.FormatInt((count+1024*1024-1)/(1024*1024), 10)
		}
		call.print("%s\t%s%s", text, name, map[bool]string{true: "\x00", false: "\n"}[parsed.has("0")])
	}
	total := int64(0)
	for _, name := range names {
		depthSums := map[int]int64{}
		err := call.walk(ctx, name, false, func(name string, info fs.FileInfo, depth int) error {
			if info.IsDir() {
				depthSums[depth] = size(info)
				return nil
			}
			depthSums[depth-1] += size(info)
			if depth == 0 || parsed.has("a") && depth <= deepest {
				put(size(info), name)
			}
			if depth == 0 {
				total += size(info)
			}
			return nil
		}, func(name string, depth int) error {
			sum := depthSums[depth]
			if depth <= deepest {
				put(sum, name)
			}
			if depth == 0 {
				total += sum
			} else if !parsed.has("S") {
				depthSums[depth-1] += sum
			}
			return nil
		})
		status = max(status, call.failWalk(name, err, "cannot access %s"))
	}
	if parsed.has("c") {
		put(total, "total")
	}
	return status
}

// Writes a date as GNU's strftime does. Between % and the letter there may be _ - + 0 ^ or #, a width, and E or O.
func formatDate(layout string, at time.Time) string {
	text := strings.Builder{}
	for i := 0; i < len(layout); i++ {
		if layout[i] != '%' {
			text.WriteByte(layout[i])
			continue
		}
		start, end := i, i+1
		one := dateField{at: at, width: -1}
		for ; end < len(layout) && strings.IndexByte("_-+0^#", layout[end]) >= 0; end++ {
			switch layout[end] {
			case '^':
				one.upper = true
			case '#':
				one.swap = true
			default:
				one.pad = layout[end]
			}
		}
		for ; end < len(layout) && '0' <= layout[end] && layout[end] <= '9'; end++ {
			one.width = min(10*max(one.width, 0)+int(layout[end]-'0'), maxDateWidth)
		}
		modifier := byte(0)
		if end < len(layout) && (layout[end] == 'E' || layout[end] == 'O') {
			modifier = layout[end]
			end += 1
		}
		for ; end < len(layout) && layout[end] == ':'; end++ {
			one.colons += 1
		}
		ok := false
		if end < len(layout) {
			one.modifier = modifier
			ok = one.write(&text, layout[end])
		} else {
			end -= 1
		}
		if !ok {
			one.upper, one.swap = false, false
			one.word(&text, layout[start:end+1])
		}
		i = end
	}
	return text.String()
}

// No date is wider, however wide it is asked for.
const maxDateWidth = 1 << 12

// One field of a date's layout.
type dateField struct {
	at time.Time
	// _ - + or 0 after the %, or 0 for none
	pad byte
	// -1 for none
	width       int
	upper, swap bool
	modifier    byte
	colons      int
}

func (self *dateField) word(text *strings.Builder, word string) {
	if self.upper {
		word = strings.ToUpper(word)
	}
	if self.pad != '-' && len(word) < self.width {
		fill := " "
		if self.pad == '0' || self.pad == '+' {
			fill = "0"
		}
		text.WriteString(strings.Repeat(fill, self.width-len(word)))
	}
	text.WriteString(word)
}

// Writes a number of at least so many digits, padded with fill where nothing else is asked for. The sign counts as one.
func (self *dateField) number(text *strings.Builder, value int64, digits int, fill byte, signed bool) {
	sign := ""
	if value < 0 {
		sign, value = "-", -value
	} else if signed {
		sign = "+"
	}
	if self.pad != 0 {
		fill = self.pad
	}
	if fill == '+' {
		fill = '0'
	}
	shown, width := strconv.FormatInt(value, 10), max(self.width, digits)
	missing := max(0, width-len(sign)-len(shown))
	if fill == '-' {
		missing = 0
	}
	if fill == '_' || fill == ' ' {
		text.WriteString(strings.Repeat(" ", missing) + sign + shown)
		return
	}
	text.WriteString(sign + strings.Repeat("0", missing) + shown)
}

// Writes the field that the letter names, and answers false where there is none.
func (self *dateField) write(text *strings.Builder, letter byte) bool {
	at := self.at
	if self.colons != 0 && letter != 'z' || self.modifier == 'E' && strings.IndexByte("cCxXyYzsNZp", letter) < 0 || self.modifier == 'O' && strings.IndexByte("bBCdeHIkljmMSuUVwWyzsqpZN", letter) < 0 {
		return false
	}
	named := func(name string) bool {
		self.upper = self.upper || self.swap
		self.word(text, name)
		return true
	}
	number := func(value int, digits int) bool {
		self.number(text, int64(value), digits, '0', false)
		return true
	}
	inner := func(layout string) bool {
		self.word(text, formatDate(layout, at))
		return true
	}
	year := func(value int, digits int) bool {
		// a year longer than usual says so with a sign
		most := map[int]int{2: 99, 4: 9999}[digits]
		self.number(text, int64(value), digits, '0', self.pad == '+' && (most < value || digits < self.width))
		return true
	}
	isoYear, isoWeek := at.ISOWeek()
	yearDay, weekday, hour := at.YearDay()-1, int(at.Weekday()), (at.Hour()+11)%12+1
	switch letter {
	case '%', 'n', 't':
		if letter == '%' && (self.width != -1 || self.pad != 0 || self.upper || self.swap) {
			return false
		}
		self.word(text, map[byte]string{'%': "%", 'n': "\n", 't': "\t"}[letter])
		return true
	case 'a':
		return named(at.Format("Mon"))
	case 'A':
		return named(at.Format("Monday"))
	case 'b', 'h':
		return named(at.Format("Jan"))
	case 'B':
		return named(at.Format("January"))
	case 'c':
		return inner("%a %b %e %H:%M:%S %-Y")
	case 'C':
		return year(at.Year()/100, 2)
	case 'd':
		return number(at.Day(), 2)
	case 'D', 'x':
		return inner("%m/%d/%y")
	case 'e':
		self.number(text, int64(at.Day()), 2, ' ', false)
		return true
	case 'F':
		first := *self
		if first.pad == 0 && first.width < 0 {
			first.pad, first.width = '+', 4
		} else {
			first.width = max(0, first.width-6)
		}
		first.number(text, int64(at.Year()), first.width, '0', first.pad == '+' && (9999 < at.Year() || 4 < first.width))
		text.WriteString(formatDate("-%m-%d", at))
		return true
	case 'g':
		return number(isoYear%100, 2)
	case 'G':
		return year(isoYear, 4)
	case 'H':
		return number(at.Hour(), 2)
	case 'I':
		return number(hour, 2)
	case 'j':
		return number(yearDay+1, 3)
	case 'k':
		self.number(text, int64(at.Hour()), 2, ' ', false)
		return true
	case 'l':
		self.number(text, int64(hour), 2, ' ', false)
		return true
	case 'm':
		return number(int(at.Month()), 2)
	case 'M':
		return number(at.Minute(), 2)
	case 'N':
		width := self.width
		if width <= 0 {
			width = 9
		}
		digits := fmt.Sprintf("%09d", at.Nanosecond())
		digits = digits[:min(width, 9)]
		short := digits[:1] + strings.TrimRight(digits[1:], "0")
		switch self.pad {
		case '_':
			text.WriteString(short + strings.Repeat(" ", width-len(short)))
		default:
			text.WriteString(short + strings.Repeat("0", width-len(short)))
		}
		return true
	case 'p', 'P':
		name := at.Format("PM")
		if letter == 'P' || self.swap {
			name, self.upper = strings.ToLower(name), false
		}
		self.word(text, name)
		return true
	case 'q':
		return number((int(at.Month())+2)/3, 1)
	case 'r':
		return inner("%I:%M:%S %p")
	case 'R':
		return inner("%H:%M")
	case 's':
		self.number(text, at.Unix(), 1, '0', false)
		return true
	case 'S':
		return number(at.Second(), 2)
	case 'T', 'X':
		return inner("%H:%M:%S")
	case 'u':
		return number((weekday+6)%7+1, 1)
	case 'U':
		return number((yearDay+7-weekday)/7, 2)
	case 'V':
		return number(isoWeek, 2)
	case 'w':
		return number(weekday, 1)
	case 'W':
		return number((yearDay+7-(weekday+6)%7)/7, 2)
	case 'y':
		return number(at.Year()%100, 2)
	case 'Y':
		return year(at.Year(), 4)
	case 'z':
		return self.zone(text)
	case 'Z':
		name, _ := at.Zone()
		if self.swap {
			name, self.upper = strings.ToLower(name), false
		}
		self.word(text, name)
		return true
	}
	return false
}

// Writes the zone as numbers, with as many colons as %z has before its letter.
func (self *dateField) zone(text *strings.Builder) bool {
	_, offset := self.at.Zone()
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	shown := fmt.Sprintf("%02d%02d", offset/3600, offset/60%60)
	switch long := fmt.Sprintf("%02d:%02d:%02d", offset/3600, offset/60%60, offset%60); {
	case 3 < self.colons:
		return false
	case self.colons == 1:
		shown = long[:5]
	case self.colons == 2 || self.colons == 3 && offset%60 != 0:
		shown = long
	case self.colons == 3 && offset/60%60 != 0:
		shown = long[:5]
	case self.colons == 3:
		shown = long[:2]
	}
	// the zeros before it are the padding
	short, width := shown, len(shown)
	for 1 < len(short) && short[0] == '0' && short[1] != ':' {
		short = short[1:]
	}
	width = max(width, self.width-1)
	switch missing := strings.Repeat(" ", width-len(short)); self.pad {
	case '-':
		text.WriteString(sign + short)
	case '_':
		text.WriteString(missing + sign + short)
	default:
		text.WriteString(sign + strings.ReplaceAll(missing, " ", "0") + short)
	}
	return true
}
