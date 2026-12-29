package bash

import (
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
	"ls":       listFolder,
	"dir":      listColumns,
	"vdir":     listLongFolder,
	"stat":     statFiles,
	"tree":     tree,
	"du":       diskUsage,
	"realpath": realpath,
	"readlink": readlink,
	"basename": basename,
	"dirname":  dirname,
	"pathchk":  pathchk,
	"pwd":      printFolder,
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
	parsed, status := call.options(optionSpec{short: "pP", long: map[string]string{"portability": "portability"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	for _, name := range parsed.operands {
		if !call.checkName(ctx, name, parsed.has("p", "portability"), parsed.has("P", "portability")) {
			status = 1
		}
	}
	return status
}

// The longest name of a file and of one part of it that every POSIX system takes.
const (
	portableNameByteCount = 255
	portablePartByteCount = 14
)

func (self *Call) checkName(ctx context.Context, name string, portable bool, noDashes bool) bool {
	parts := strings.Split(name, "/")
	if noDashes && slices.ContainsFunc(parts, func(part string) bool { return strings.HasPrefix(part, "-") }) {
		self.Fail("leading '-' in a component of file name %s", self.quoteFile(name))
		return false
	}
	if (portable || noDashes) && name == "" {
		self.Fail("empty file name")
		return false
	}
	if !portable {
		// what there isn't yet may still be made
		if _, err := self.look(ctx, name, false); err != nil && (!errors.Is(err, fs.ErrNotExist) || name == "") {
			self.FailFile(name, err)
			return false
		}
		return true
	}
	odd := ""
	eachLetter(name, self.isByteLocale(), func(letter string, _ bool) {
		if c := letter[0]; odd == "" && !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.Contains("/._-", letter)) {
			odd = letter
		}
	})
	if odd != "" {
		self.Fail("non-portable character %s in file name %s", self.quoteWord(odd), self.quoteFile(name))
		return false
	}
	if portableNameByteCount < len(name) {
		self.Fail("limit %d exceeded by length %d of file name %s", portableNameByteCount, len(name), self.quoteFile(name))
		return false
	}
	for _, part := range parts {
		if portablePartByteCount < len(part) {
			self.Fail("limit %d exceeded by length %d of file name component %s", portablePartByteCount, len(part), self.quoteFile(part))
			return false
		}
	}
	return true
}

// The script's folder, as pwd says it: by its real name, or with -L by the way the script went there.
func printFolder(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "LP", long: map[string]string{"logical": "L", "physical": "P"}})
	if parsed == nil {
		return status
	}
	if 0 < len(parsed.operands) {
		call.Fail("ignoring non-option arguments")
	}
	return call.printFolder(ctx, parsed.last("L", "P") != "L")
}

func (self *Call) printFolder(ctx context.Context, physical bool) int {
	folder := self.Dir
	if physical {
		if resolved, err := self.resolve(ctx, ".", 0); err == nil {
			folder = resolved
		}
	}
	return self.print("%s\n", folder)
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
			if missing == 2 {
				// it leads nowhere, and is a name as any other
				resolved = next
				continue
			}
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
	if strings.HasSuffix(name, "/") && missing != 2 {
		// it means a folder
		if info, err := self.Files.Stat(ctx, resolved); err == nil && !info.IsDir() {
			return "", ErrNotDirectory
		}
	}
	return resolved, nil
}

func realpath(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "eELmPqsz", order: "canonicalize canonicalize-existing canonicalize-missing relative-to relative-base quiet strip no-symlinks zero logical physical",
		long: map[string]string{"canonicalize": "E", "canonicalize-existing": "e", "canonicalize-missing": "m", "logical": "L",
			"physical": "P", "quiet": "q", "strip": "s", "no-symlinks": "s", "zero": "z", "relative-to=": "to", "relative-base=": "base"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	missing := map[string]int{"e": 0, "m": 2, "E": 1, "": 1}[parsed.last("e", "m", "E")]
	resolve := func(name string) (string, error) {
		if name == "" {
			return "", fs.ErrNotExist
		}
		if parsed.last("L", "P", "s") == "P" || !parsed.has("L", "s") {
			return call.resolve(ctx, name, missing)
		}
		// each ".." goes back by the way the name came
		plain := path.Clean(name)
		if !path.IsAbs(name) {
			folder, err := call.resolve(ctx, ".", 0)
			if err != nil {
				return "", err
			}
			plain = path.Join(folder, name)
		}
		if parsed.has("s") {
			return plain, nil
		}
		return call.resolve(ctx, plain, missing)
	}
	below := func(folder string, name string) bool {
		return folder == name || strings.HasPrefix(name, strings.TrimSuffix(folder, "/")+"/")
	}
	to, base := "", ""
	for _, given := range []struct {
		option string
		folder *string
	}{{option: "to", folder: &to}, {option: "base", folder: &base}} {
		if !parsed.has(given.option) {
			continue
		}
		name := parsed.value(given.option, "")
		resolved, err := resolve(name)
		if err == nil && missing == 0 {
			if info, statErr := call.Files.Stat(ctx, resolved); statErr == nil && !info.IsDir() {
				err = ErrNotDirectory
			}
		}
		if err != nil {
			return call.FailFile(name, err)
		}
		*given.folder = resolved
	}
	if base != "" {
		if to == "" {
			to = base
		} else if !below(base, to) {
			// it would lead out of the one they are all below
			to = ""
		}
	}
	end := "\n"
	if parsed.has("z") {
		end = "\x00"
	}
	for _, name := range parsed.operands {
		resolved, err := resolve(name)
		if err != nil {
			if status = 1; !parsed.has("q") {
				call.FailFile(name, err)
			}
			continue
		}
		if to != "" && (base == "" || below(base, resolved)) {
			resolved = relativeName(to, resolved)
		}
		call.print("%s%s", resolved, end)
	}
	return status
}

func readlink(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "efmnqsvz", order: "canonicalize canonicalize-existing canonicalize-missing no-newline quiet silent verbose zero",
		long: map[string]string{"canonicalize": "f", "canonicalize-existing": "e",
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
	if parsed.has("n") {
		if 1 < len(parsed.operands) {
			call.Fail("ignoring --no-newline with multiple arguments")
		} else {
			end = ""
		}
	}
	for _, name := range parsed.operands {
		target, err := "", error(nil)
		if mode := parsed.last("e", "f", "m"); name == "" {
			err = fs.ErrNotExist
		} else if mode != "" {
			target, err = call.resolve(ctx, name, map[string]int{"e": 0, "f": 1, "m": 2}[mode])
		} else if _, err = call.look(ctx, name, false); err == nil {
			if err = fs.ErrInvalid; !strings.HasSuffix(name, "/") {
				target, err = call.Files.Readlink(ctx, call.Path(name))
			}
		}
		if err != nil {
			if status = 1; parsed.last("q", "s", "v") == "v" {
				call.FailFile(name, err)
			}
			continue
		}
		call.print("%s%s", target, end)
	}
	return status
}

func mktemp(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "dp:qtuV", order: "directory quiet dry-run suffix tmpdir", long: map[string]string{"directory": "d", "tmpdir?": "p", "quiet": "q", "dry-run": "u", "suffix=": "suffix"}})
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
	suffix := parsed.value("suffix", "")
	last := strings.LastIndexByte(template, 'X')
	if parsed.has("suffix") {
		if last < 0 || last != len(template)-1 {
			return call.Fail("with --suffix, template %s must end in X", call.quoteWord(template))
		}
	} else {
		template, suffix = template[:last+1], template[last+1:]
	}
	if strings.Contains(suffix, "/") && 0 <= last {
		return call.Fail("invalid suffix %s, contains directory separator", call.quoteWord(suffix))
	}
	first := last
	for 0 < first && template[first-1] == 'X' {
		first -= 1
	}
	if last < 0 || last-first < 2 {
		return call.Fail("too few X's in template %s", call.quoteWord(template+suffix))
	}
	folder := ""
	if len(parsed.operands) == 0 || parsed.has("p", "t") {
		folder = cmp.Or(parsed.value("p", ""), call.Env("TMPDIR"), "/tmp")
		if parsed.has("t") {
			if folder = cmp.Or(call.Env("TMPDIR"), parsed.value("p", ""), "/tmp"); strings.Contains(template, "/") {
				return call.Fail("invalid template, %s, contains directory separator", call.quoteWord(template))
			}
		} else if path.IsAbs(template) {
			return call.Fail("invalid template, %s; with --tmpdir, it may not be absolute", call.quoteWord(template))
		}
		folder = strings.TrimRight(folder, "/") + "/"
	}
	template += suffix
	what, mode := "file", fs.FileMode(0o600)
	if parsed.has("d") {
		what, mode = "directory", 0o700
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
			return call.Fail("failed to create %s via template %s: %s", what, call.quoteWord(folder+template), errorText(err))
		}
		if !parsed.has("u") {
			// nobody else's to read, where the files have modes
			_ = call.setModeOf(ctx, name, mode)
		}
		return call.print("%s\n", name)
	}
	return call.Fail("failed to create %s via template %s: File exists", what, call.quoteWord(folder+template))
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
	for _, special := range []struct {
		bit    fs.FileMode
		at     int
		letter byte
	}{{bit: fs.ModeSetuid, at: 3, letter: 's'}, {bit: fs.ModeSetgid, at: 6, letter: 's'}, {bit: fs.ModeSticky, at: 9, letter: 't'}} {
		if mode&special.bit == 0 {
			continue
		}
		if text[special.at] == '-' {
			// nobody may run it, which a capital says
			special.letter -= 'a' - 'A'
		}
		text[special.at] = special.letter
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
