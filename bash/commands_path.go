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

	shellFolderName: printShellFolder,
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

// bash's own pwd, by a name that no script means.
const shellFolderName = "shell pwd"

func printShellFolder(ctx context.Context, call *Call) int {
	physical := false
	for _, word := range call.Args {
		if word == "--" || !strings.HasPrefix(word, "-") || word == "-" {
			break
		}
		for _, letter := range word[1:] {
			if letter != 'L' && letter != 'P' {
				fmt.Fprintf(call.Stderr, "%s: pwd: -%c: invalid option\npwd: usage: pwd [-LP]\n", call.place, letter)
				return StatusUsage
			}
			physical = letter == 'P'
		}
	}
	return call.printFolder(ctx, physical)
}

// Where a script is told that commands are.
const commandFolder = "/usr/bin"

func which(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "as"})
	if parsed == nil {
		return status
	}
	for _, name := range parsed.operands {
		if call.shell.commands[commandName(name)] == nil {
			status = 1
			continue
		}
		call.print("%s/%s\n", commandFolder, path.Base(name))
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

// A date by strftime's letters, as date + and ls --time-style=+ write it.
func formatDate(layout string, at time.Time) string {
	text := strings.Builder{}
	for i := 0; i < len(layout); i++ {
		if layout[i] != '%' || i+1 == len(layout) {
			text.WriteByte(layout[i])
			continue
		}
		i += 1
		pad := byte(0)
		for i+1 < len(layout) && strings.IndexByte("-_0^#", layout[i]) >= 0 {
			pad = layout[i]
			i += 1
		}
		colons := 0
		for layout[i] == ':' && i+1 < len(layout) {
			colons += 1
			i += 1
		}
		digits := i
		for i+1 < len(layout) && '0' <= layout[i] && layout[i] <= '9' {
			i += 1
		}
		width, _ := strconv.Atoi(layout[digits:i])
		number := func(value int, count int, fill byte) string {
			switch pad {
			case '-':
				return strconv.Itoa(value)
			case '_':
				fill = ' '
			case '0':
				fill = '0'
			}
			digits := strconv.Itoa(value)
			return strings.Repeat(string(fill), max(0, max(count, width)-len(digits))) + digits
		}
		zoneText := func(colon int) string {
			_, offset := at.Zone()
			sign := "+"
			if offset < 0 {
				sign, offset = "-", -offset
			}
			hours, minutes, seconds := offset/3600, offset/60%60, offset%60
			switch colon {
			case 0:
				return fmt.Sprintf("%s%02d%02d", sign, hours, minutes)
			case 1:
				return fmt.Sprintf("%s%02d:%02d", sign, hours, minutes)
			}
			return fmt.Sprintf("%s%02d:%02d:%02d", sign, hours, minutes, seconds)
		}
		isoYear, isoWeek := at.ISOWeek()
		yearDay, weekday := at.YearDay()-1, int(at.Weekday())
		var part string
		switch layout[i] {
		case '%':
			part = "%"
		case 'n':
			part = "\n"
		case 't':
			part = "\t"
		case 'a':
			part = at.Format("Mon")
		case 'A':
			part = at.Format("Monday")
		case 'b', 'h':
			part = at.Format("Jan")
		case 'B':
			part = at.Format("January")
		case 'c':
			part = at.Format("Mon Jan _2 15:04:05 2006")
		case 'C':
			part = number(at.Year()/100, 2, '0')
		case 'd':
			part = number(at.Day(), 2, '0')
		case 'D', 'x':
			part = at.Format("01/02/06")
		case 'e':
			part = number(at.Day(), 2, ' ')
		case 'F':
			part = at.Format("2006-01-02")
		case 'g':
			part = number(isoYear%100, 2, '0')
		case 'G':
			part = number(isoYear, 4, '0')
		case 'H':
			part = number(at.Hour(), 2, '0')
		case 'I':
			part = number((at.Hour()+11)%12+1, 2, '0')
		case 'j':
			part = number(yearDay+1, 3, '0')
		case 'k':
			part = number(at.Hour(), 2, ' ')
		case 'l':
			part = number((at.Hour()+11)%12+1, 2, ' ')
		case 'm':
			part = number(int(at.Month()), 2, '0')
		case 'M':
			part = number(at.Minute(), 2, '0')
		case 'N':
			part = fmt.Sprintf("%09d", at.Nanosecond())
			if 0 < width && width < 9 {
				part = part[:width]
			}
		case 'p':
			part = at.Format("PM")
		case 'P':
			part = at.Format("pm")
		case 'q':
			part = strconv.Itoa((int(at.Month()) + 2) / 3)
		case 'r':
			part = at.Format("03:04:05 PM")
		case 'R':
			part = at.Format("15:04")
		case 's':
			part = strconv.FormatInt(at.Unix(), 10)
		case 'S':
			part = number(at.Second(), 2, '0')
		case 'T', 'X':
			part = at.Format("15:04:05")
		case 'u':
			part = strconv.Itoa((weekday+6)%7 + 1)
		case 'U':
			part = number((yearDay+7-weekday)/7, 2, '0')
		case 'V':
			part = number(isoWeek, 2, '0')
		case 'w':
			part = strconv.Itoa(weekday)
		case 'W':
			part = number((yearDay+7-(weekday+6)%7)/7, 2, '0')
		case 'y':
			part = number(at.Year()%100, 2, '0')
		case 'Y':
			part = number(at.Year(), 1, '0')
		case 'z':
			part = zoneText(colons)
		case 'Z':
			part = at.Format("MST")
		default:
			part = "%" + layout[i:i+1]
		}
		if pad == '^' {
			part = strings.ToUpper(part)
		}
		text.WriteString(part)
	}
	return text.String()
}
