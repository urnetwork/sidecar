package bash

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// tar, in the steps of GNU tar 1.35.

const (
	tarBlockByteCount  = 512
	tarBlockCount      = 20
	tarRecordByteCount = tarBlockCount * tarBlockByteCount
	// A mistake in how tar is called, and one that ends it.
	tarStatusUsage = 64
	tarStatusFatal = 2
	// How wide the owner, the group and the size of a long line are together at least.
	tarOwnerWidth = 19
	// The largest records that -b may ask for, in blocks.
	tarMostBlocks = 1 << 16
	tarVersions   = ".git .gitignore .gitattributes .gitmodules CVS RCS SCCS .svn .hg .hgignore .hgtags .bzr .bzrignore .bzrtags .arch-ids {arch} =RELEASE-ID =meta-update =update _darcs .cvsignore"
)

type tarWord struct {
	name string
	// The folder it is looked for in, or put into.
	folder string
	// Why that folder can't be gone to.
	folderErr error
	// What stood before it: --exclude and --no-recursion are for the words after them.
	excluded    []*tarPattern
	noRecursion bool
	found       bool
}

type tarCall struct {
	call  *Call
	given []option
	words []*tarWord
	// The folder that -C has gone to last.
	folder    string
	folderErr error
	// Options that are for the words after them, and have none.
	idle []string
	// A file named words with -T, though it may have had none.
	hasLists bool

	mode                       string
	archive                    string
	packing                    string
	verbose                    int
	strip                      int
	excluded                   []*tarPattern
	changes                    []func(name string) string
	owner, group               *tarPerson
	steps                      []modeStep
	changed                    time.Time
	topFolder                  string
	mask                       uint32
	numeric, wildcards, noWild bool
	noRecursion, absolute      bool
	anchored, ignoreCase       bool
	blockCount                 int

	width   int
	status  int
	removed map[string]bool
	// Folders whose time and mode are set once nothing more is put in them, and links that may lead anywhere.
	folders []*tarLater
	links   []*tarLater
	made    map[string]bool
	linked  map[any]string
}

type tarPerson struct {
	name   string
	number int
}

type tarLater struct {
	place  string
	header *tar.Header
	// The name it is said by.
	said string
}

func (self *tarCall) has(names ...string) bool {
	return slices.ContainsFunc(self.given, func(given option) bool { return slices.Contains(names, given.name) })
}

func (self *tarCall) countOf(name string) int {
	return len(slices.DeleteFunc(slices.Clone(self.given), func(given option) bool { return given.name != name }))
}

func (self *tarCall) value(name string, otherwise string) string {
	return (&options{given: self.given}).value(name, otherwise)
}

// Says what went wrong, and answers the status of a tar that ends there.
func (self *tarCall) fatal(format string, values ...any) int {
	self.call.Fail(format, values...)
	self.call.Fail("Error is not recoverable: exiting now")
	return tarStatusFatal
}

func (self *tarCall) fail(format string, values ...any) {
	self.call.Fail(format, values...)
	self.status = tarStatusFatal
}

func (self *tarCall) usage(status int, format string, values ...any) int {
	self.call.Fail(format, values...)
	return status
}

// A name as tar says it: what can't be seen as C writes it.
func (self *tarCall) said(name string) string {
	return escapedName(name, "", self.call.isByteLocale())
}

var tarSpec = optionSpec{short: "Aab:BcC:df:F:g:GhH:iI:jJkK:lL:mMnN:oOpPrRsSt" + "T:uUvV:wWxX:zZ", inOrder: true,
	long: map[string]string{"create": "c", "extract": "x", "get": "x", "list": "t", "append": "r", "update": "u", "diff": "d", "compare": "d", "delete": "delete", "catenate": "", "concatenate": "", "test-label": "",
		"gzip": "z", "gunzip": "z", "ungzip": "z", "bzip2": "j", "xz": "J", "lzma": "lzma", "zstd": "zstd", "lzip": "lzma", "lzop": "lzma", "compress": "Z", "use-compress-program=": "I", "auto-compress": "a", "no-auto-compress": "no-auto",
		"file=": "f", "verbose": "v", "directory=": "C", "to-stdout": "O", "keep-old-files": "k", "skip-old-files": "skip", "keep-newer-files": "newer-kept", "overwrite": "overwrite", "overwrite-dir": "overwrite", "unlink-first": "U",
		"recursive-unlink": "U", "keep-directory-symlink": "keep-link", "no-overwrite-dir": "o", "exclude=": "exclude", "exclude-from=": "X", "exclude-vcs": "exclude-vcs", "exclude-backups": "exclude-backups", "exclude-vcs-ignores": "",
		"files-from=": "T", "null": "null", "no-null": "no-null", "verbatim-files-from": "verbatim", "no-verbatim-files-from": "o", "strip-components=": "strip", "transform=": "transform", "xform=": "transform",
		"show-transformed-names": "show", "show-stored-names": "show", "dereference": "h", "hard-dereference": "hard", "touch": "m", "no-same-owner": "o", "same-owner": "o", "no-same-permissions": "no-modes", "preserve-permissions": "p", "same-permissions": "p",
		"absolute-names": "P", "owner=": "owner", "group=": "group", "mode=": "mode", "mtime=": "mtime", "clamp-mtime": "clamp", "sort=": "sort", "numeric-owner": "numeric", "wildcards": "wildcards", "no-wildcards": "no-wildcards",
		"wildcards-match-slash": "o", "no-wildcards-match-slash": "o", "anchored": "anchored", "no-anchored": "no-anchored", "ignore-case": "ignore-case", "no-ignore-case": "no-ignore-case", "no-recursion": "no-recursion", "recursion": "recursion",
		"one-file-system": "l", "one-top-level?": "top", "remove-files": "remove", "format=": "H", "posix": "posix", "old-archive": "V7", "portability": "V7", "totals?": "totals", "full-time": "full", "utc": "utc",
		"newer=": "N", "after-date=": "N", "newer-mtime=": "N", "blocking-factor=": "b", "record-size=": "b", "ignore-zeros": "i", "ignore-failed-read": "ignore-read", "warning=": "o", "checkpoint?": "o", "checkpoint-action=": "o",
		"quoting-style=": "o", "quote-chars=": "o", "check-links": "l", "sparse": "S", "seek": "n", "no-seek": "n", "delay-directory-restore": "o", "no-delay-directory-restore": "o", "atime-preserve?": "o", "acls": "o", "no-acls": "o",
		"xattrs": "o", "no-xattrs": "o", "selinux": "o", "no-selinux": "o", "force-local": "o", "no-check-device": "o", "check-device": "o", "pax-option=": "o", "occurrence?": "o", "level=": "o", "label=": "",
		"listed-incremental=": "", "incremental": "", "multi-volume": "", "starting-file=": "", "to-command=": "", "interactive": "", "confirmation": "", "verify": "", "index-file=": ""}}

func tarFiles(ctx context.Context, call *Call) int {
	self := &tarCall{call: call, folder: call.Dir, width: tarOwnerWidth, archive: "-", blockCount: tarBlockCount, removed: map[string]bool{}, made: map[string]bool{}, linked: map[any]string{}}
	self.mask, _ = call.mask()
	args := call.Args
	// the first word may be letters without a dash, whose values follow it
	if 0 < len(args) && args[0] != "" && args[0][0] != '-' {
		letters, rest, words := args[0], args[1:], []string{}
		for at := range letters {
			letter := letters[at : at+1]
			words = append(words, "-"+letter)
			if place := strings.Index(tarSpec.short, letter); 0 <= place && letter != ":" && strings.HasPrefix(tarSpec.short[place+1:], ":") {
				if len(rest) == 0 {
					return self.usage(tarStatusFatal, "Old option '%s' requires an argument.", letter)
				}
				words[len(words)-1] += rest[0]
				if rest[0] == "" {
					words = append(words, "")
				}
				rest = rest[1:]
			}
		}
		args = append(words, rest...)
	}
	if status := self.read(ctx, args); status != 0 {
		return status
	}
	switch self.mode {
	case "c":
		if len(self.words) == 0 && !self.hasLists {
			return self.usage(tarStatusFatal, "Cowardly refusing to create an empty archive")
		}
		return self.create(ctx, nil)
	case "r", "u", "delete":
		return self.change(ctx)
	}
	return self.readArchive(ctx)
}

// Reads the options with the names between them, in their order: -C is for the names after it.
func (self *tarCall) read(ctx context.Context, args []string) int {
	call := self.call
	isZeros, isVerbatim := false, false
	addWord := func(name string) {
		self.words = append(self.words, &tarWord{name: name, folder: self.folder, folderErr: self.folderErr, excluded: slices.Clip(self.excluded), noRecursion: self.noRecursion})
		self.idle = nil
	}
	var noted func(given option) int
	noted = func(given option) int {
		self.given = append(self.given, given)
		if name, ok := tarIdleNames[given.name]; ok {
			if 1 < len(name) && name[1] != '-' || given.name == "exclude" || given.name == "X" {
				name += " '" + self.said(given.value) + "'"
			}
			self.idle = append(self.idle, name)
		}
		switch given.name {
		case "c", "x", "t", "r", "u", "d", "delete":
			if self.mode != "" && self.mode != given.name {
				return self.usage(tarStatusFatal, "You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option")
			}
			self.mode = given.name
		case "A", "G", "M", "g", "K", "L", "V", "w", "W", "F", "I":
			return self.usage(tarStatusFatal, "option '-%s' isn't supported here", given.name)
		case "v":
			self.verbose += 1
		case "f":
			if self.countOf("f") == 2 {
				return self.usage(tarStatusFatal, "Multiple archive files require '-M' option")
			}
			self.archive = given.value
		case "z", "j", "J", "Z", "lzma", "zstd":
			self.packing = given.name
		case "null":
			isZeros = true
		case "no-null":
			isZeros = false
		case "verbatim":
			isVerbatim = true
		case "C":
			folder := given.value
			if !path.IsAbs(folder) {
				folder = path.Join(self.folder, folder)
			}
			info, err := call.Files.Stat(ctx, folder)
			if err == nil && !info.IsDir() {
				err = ErrNotDirectory
			}
			if err != nil && self.folderErr == nil {
				self.folderErr = pathError("open", given.value, err)
			}
			if resolved, err := call.resolve(ctx, folder, 0); err == nil {
				folder = resolved
			}
			self.folder = folder
		case "T":
			self.hasLists, self.idle = true, nil
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				return self.fatal("%s: Cannot stat: %s", self.said(given.value), errorText(err))
			}
			end := "\n"
			if isZeros {
				end = "\x00"
			}
			for _, line := range strings.Split(strings.TrimSuffix(content, end), end) {
				if folder, ok := strings.CutPrefix(line, "-C"); ok && !isVerbatim && !isZeros {
					if status := noted(option{name: "C", value: strings.TrimSpace(folder)}); status != 0 {
						return status
					}
				} else if line != "" {
					addWord(line)
				}
			}
		case "X":
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				return self.fatal("%s: %s", self.said(given.value), errorText(err))
			}
			for line := range strings.SplitSeq(content, "\n") {
				if line != "" {
					self.exclude(line)
				}
			}
		case "exclude":
			self.exclude(given.value)
		case "exclude-vcs":
			self.exclude(strings.Fields(tarVersions)...)
		case "exclude-backups":
			self.exclude(".#*", "*~", "#*#")
		case "strip":
			count, err := strconv.Atoi(given.value)
			if err != nil || count < 0 {
				return self.usage(tarStatusFatal, "%s: Invalid number of elements", self.said(given.value))
			}
			self.strip = count
		case "transform":
			change, err := nameChange(given.value)
			if err != nil {
				return self.usage(tarStatusFatal, "%s", err)
			}
			self.changes = append(self.changes, change)
		case "owner", "group":
			person := &tarPerson{number: 1000}
			name, number, hasNumber := strings.Cut(given.value, ":")
			if isDigits(name) && !hasNumber {
				name, number, hasNumber = "", name, true
			}
			if person.name = name; name == "root" {
				person.number = 0
			}
			if hasNumber {
				value, err := strconv.Atoi(number)
				if err != nil {
					return self.fatal("%s: Invalid %s ID", number, given.name)
				}
				if person.number = value; person.name == "" {
					// the only two that have a name here
					person.name = map[int]string{0: "root", 1000: self.call.shell.user}[value]
				}
			}
			if given.name == "owner" {
				self.owner = person
			} else {
				self.group = person
			}
		case "mode":
			steps, ok := parseMode(given.value)
			if !ok {
				return self.fatal("Invalid mode given on option")
			}
			self.steps = steps
		case "mtime":
			if strings.HasPrefix(given.value, "/") || strings.HasPrefix(given.value, ".") {
				info, err := call.look(ctx, given.value, true)
				if err != nil {
					return self.fatal("%s: Cannot stat: %s", self.said(given.value), errorText(err))
				}
				self.changed = info.ModTime()
				break
			}
			changed, err := parseDate(given.value, call.now(), call.zone())
			if err != nil {
				call.Fail("Substituting %s for unknown date format %s", call.now().In(call.zone()).Format("2006-01-02 15:04:05"), call.quoteWord(given.value))
				changed = call.now()
			}
			self.changed = changed
		case "b":
			count, err := strconv.Atoi(given.value)
			if err != nil || count < 1 || tarMostBlocks < count {
				return self.usage(tarStatusFatal, "%s: Invalid blocking factor", self.said(given.value))
			}
			self.blockCount = count
		case "numeric":
			self.numeric = true
		case "anchored":
			self.anchored = true
		case "no-anchored":
			self.anchored = false
		case "wildcards":
			self.wildcards, self.noWild = true, false
		case "no-wildcards":
			self.wildcards, self.noWild = false, true
		case "ignore-case":
			self.ignoreCase = true
		case "no-ignore-case":
			self.ignoreCase = false
		case "no-recursion":
			self.noRecursion = true
		case "recursion":
			self.noRecursion = false
		case "P":
			self.absolute = true
		case "top":
			if self.topFolder = given.value; given.value == "" {
				self.topFolder = "\x00"
			}
		}
		return 0
	}
	for 0 < len(args) {
		parsed, err := parseOptions(args, tarSpec)
		if err != nil {
			return self.usage(tarStatusUsage, "%s", err)
		}
		for _, given := range parsed.given {
			if status := noted(given); status != 0 {
				return status
			}
		}
		if len(parsed.operands) == 0 {
			break
		}
		if at := len(args) - len(parsed.operands); 0 < at && args[at-1] == "--" {
			for _, name := range parsed.operands {
				addWord(name)
			}
			break
		}
		addWord(parsed.operands[0])
		args = parsed.operands[1:]
	}
	if self.mode == "" {
		return self.usage(tarStatusFatal, "You must specify one of the '-Acdtrux', '--delete' or '--test-label' options")
	}
	if self.topFolder == "\x00" {
		self.topFolder = path.Base(self.archive)
		for _, suffix := range []string{".tar.gz", ".tgz", ".taz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz", ".txz", ".tar.zst", ".tar"} {
			if trimmed, ok := strings.CutSuffix(self.topFolder, suffix); ok && trimmed != "" {
				self.topFolder = trimmed
				break
			}
		}
	}
	switch self.packing {
	case "J", "lzma", "zstd", "Z":
		return self.fatal("only gzip's packed files, and bzip2's to read, are known here")
	}
	return 0
}

// The options that are for the words after them alone, by the names they are said with.
var tarIdleNames = map[string]string{"C": "-C", "exclude": "--exclude", "X": "--exclude-from", "exclude-vcs": "--exclude-vcs", "exclude-backups": "--exclude-backups", "no-recursion": "--no-recursion", "recursion": "--recursion",
	"wildcards": "--wildcards", "no-wildcards": "--no-wildcards", "ignore-case": "--ignore-case", "no-ignore-case": "--no-ignore-case", "anchored": "--anchored", "no-anchored": "--no-anchored"}

func (self *tarCall) failFolder(word *tarWord) error {
	self.fatal("%s: Cannot open: %s", self.said(errorPath(word.folderErr, "")), errorText(word.folderErr))
	return errSaid
}

// A change of names as --transform takes it: s/from/to/, several with a ; between them.
func nameChange(text string) (func(name string) string, error) {
	changes := []func(string) string{}
	for rest := text; rest != ""; {
		if len(rest) < 2 || rest[0] != 's' {
			return nil, errors.New("Invalid transform expression")
		}
		parts, at := []string{""}, 2
		for ; at < len(rest) && len(parts) < 3; at++ {
			switch {
			case rest[at] == '\\' && at+1 < len(rest):
				if rest[at+1] != rest[1] {
					parts[len(parts)-1] += `\`
				}
				at += 1
				parts[len(parts)-1] += rest[at : at+1]
			case rest[at] == rest[1]:
				parts = append(parts, "")
			default:
				parts[len(parts)-1] += rest[at : at+1]
			}
		}
		if len(parts) != 3 {
			return nil, errors.New("Invalid transform expression: missing third delimiter")
		}
		flags, next, _ := strings.Cut(rest[at:], ";")
		rest = next
		kind, first := regexBasic, 1
		if strings.Contains(flags, "x") {
			kind = regexExtended
		}
		if digits := strings.Trim(flags, "gixrshRSH"); digits != "" {
			value, err := strconv.Atoi(digits)
			if err != nil {
				return nil, fmt.Errorf("Unknown flag in transform expression: %s", digits)
			}
			first = value
		}
		matcher, err := compileRegex(parts[0], kind, strings.Contains(flags, "i"), false)
		if err != nil {
			return nil, fmt.Errorf("Invalid transform expression: %w", err)
		}
		to, all := parts[1], strings.Contains(flags, "g")
		changes = append(changes, func(name string) string {
			out, at := strings.Builder{}, 0
			for count := 1; at <= len(name); count++ {
				places := matcher.FindSubmatchIndex([]byte(name[at:]))
				if places == nil || 0 < at && strings.HasPrefix(parts[0], "^") {
					break
				}
				out.WriteString(name[at : at+places[0]])
				if whole := name[at+places[0] : at+places[1]]; count < first || first < count && !all {
					out.WriteString(whole)
				} else {
					for i := 0; i < len(to); i++ {
						group := -1
						if to[i] == '&' {
							group = 0
						} else if to[i] == '\\' && i+1 < len(to) {
							if i += 1; '0' <= to[i] && to[i] <= '9' {
								group = int(to[i] - '0')
							}
						}
						if group < 0 {
							out.WriteByte(to[i])
						} else if 2*group+1 < len(places) && 0 <= places[2*group] {
							out.WriteString(name[at+places[2*group] : at+places[2*group+1]])
						}
					}
				}
				if places[1] == places[0] {
					if at+places[1] < len(name) {
						out.WriteString(name[at+places[1] : at+places[1]+1])
					}
					at += 1
				}
				at += places[1]
			}
			if at < len(name) {
				out.WriteString(name[at:])
			}
			return out.String()
		})
	}
	return func(name string) string {
		for _, change := range changes {
			name = change(name)
		}
		return name
	}, nil
}

// What --exclude takes, with the way of matching that was set when it was given.
type tarPattern struct {
	// The pattern, or the name where wildcards are off.
	matcher *regexp.Regexp
	name    string
	// Only from the beginning of a name on.
	anchored, ignoreCase bool
}

func (self *tarCall) exclude(texts ...string) {
	for _, text := range texts {
		pattern := &tarPattern{name: text, anchored: self.anchored, ignoreCase: self.ignoreCase}
		if self.ignoreCase {
			pattern.name = strings.ToLower(text)
		}
		if !self.noWild {
			matcher, err := globPattern(pattern.name)
			if err != nil {
				continue
			}
			pattern.matcher = matcher
		}
		self.excluded = append(self.excluded, pattern)
	}
}

// Whether it fits a name: from the beginning of any of its parts on, and with all below it. One that ends with a slash
// fits nothing.
func (self *tarPattern) fits(name string) bool {
	if self.ignoreCase {
		name = strings.ToLower(name)
	}
	for end := len(name); 0 < end; end = strings.LastIndexByte(name[:end], '/') {
		for rest, more := name[:end], true; more; {
			if self.matcher != nil && self.matcher.MatchString(rest) || self.matcher == nil && self.name == rest {
				return true
			}
			if _, rest, more = strings.Cut(rest, "/"); self.anchored {
				break
			}
		}
	}
	return false
}

func isExcluded(name string, patterns []*tarPattern) bool {
	name = strings.TrimSuffix(name, "/")
	return slices.ContainsFunc(patterns, func(pattern *tarPattern) bool { return pattern.fits(name) })
}

// A name without what leads out of the folder it is put in, which it says once.
func (self *tarCall) safeName(name string, what string) string {
	if self.absolute {
		return name
	}
	cut := 0
	for cut < len(name) && name[cut] == '/' {
		cut += 1
	}
	for at := cut; at < len(name); {
		part, _, _ := strings.Cut(name[at:], "/")
		if at += len(part); part == ".." {
			for at < len(name) && name[at] == '/' {
				at += 1
			}
			cut = at
			continue
		}
		for at < len(name) && name[at] == '/' {
			at += 1
		}
	}
	if 0 < cut {
		if prefix := name[:cut]; !self.removed[prefix+what] {
			self.removed[prefix+what] = true
			self.call.Fail("Removing leading `%s' from %s", self.said(prefix), what)
		}
		name = name[cut:]
	}
	if name == "" {
		if !self.removed["."+what] {
			self.removed["."+what] = true
			self.call.Fail("Substituting `.' for empty member name")
		}
		return "."
	}
	return name
}

func (self *tarCall) line(header *tar.Header, name string) string {
	if self.verbose < 2 && self.mode != "t" || self.verbose == 0 {
		return self.said(name)
	}
	mode := modeText(header.FileInfo().Mode())
	owner := cmp.Or(header.Uname, strconv.Itoa(header.Uid)) + "/" + cmp.Or(header.Gname, strconv.Itoa(header.Gid))
	if self.numeric {
		owner = fmt.Sprintf("%d/%d", header.Uid, header.Gid)
	}
	zone, layout := self.call.zone(), "2006-01-02 15:04"
	if self.has("utc") {
		zone = time.UTC
	}
	if self.has("full") {
		if layout = "2006-01-02 15:04:05"; header.ModTime.Nanosecond() != 0 {
			layout += ".000000000"
		}
	}
	size, after := strconv.FormatInt(header.Size, 10), ""
	switch header.Typeflag {
	case tar.TypeLink:
		mode, size, after = "h"+mode[1:], "0", " link to "+self.said(header.Linkname)
	case tar.TypeSymlink:
		mode, size, after = "l"+mode[1:], "0", " -> "+self.said(header.Linkname)
	}
	self.width = max(self.width, len(owner)+1+len(size))
	return fmt.Sprintf("%s %s %*s %s %s%s", mode, owner, self.width-len(owner)-1, size, header.ModTime.In(zone).Format(layout), self.said(name), after)
}

func (self *tarCall) end() int {
	if self.status != 0 {
		self.call.Fail("Exiting with failure status due to previous errors")
	}
	return self.status
}

// Counts what is read, so that an entry's place in the archive is known.
type tarReader struct {
	reader io.Reader
	// Whole blocks alone are read, as from a tape.
	at    int64
	block []byte
	left  []byte
	err   error
}

func (self *tarReader) Read(data []byte) (int, error) {
	if len(self.left) == 0 {
		if self.err != nil {
			return 0, self.err
		}
		self.fill()
		if len(self.left) == 0 {
			return 0, self.err
		}
	}
	count := copy(data, self.left)
	self.left = self.left[count:]
	self.at += int64(count)
	return count, nil
}

func (self *tarReader) fill() {
	if self.block == nil {
		self.block = make([]byte, tarRecordByteCount)
	}
	count, err := io.ReadFull(self.reader, self.block)
	if self.left = self.block[:count/tarBlockByteCount*tarBlockByteCount]; err != nil {
		if self.err = err; err == io.ErrUnexpectedEOF {
			self.err = io.EOF
		}
	}
}

// Goes on to the next block that isn't empty. false if there is none.
func (self *tarReader) skipZeros() bool {
	for {
		for tarBlockByteCount <= len(self.left) {
			if !isZeros(self.left[:tarBlockByteCount]) {
				return true
			}
			self.left = self.left[tarBlockByteCount:]
			self.at += tarBlockByteCount
		}
		self.left = nil
		if self.err != nil {
			return false
		}
		self.fill()
	}
}

func isZeros(block []byte) bool {
	return !slices.ContainsFunc(block, func(c byte) bool { return c != 0 })
}

// An archive that is open to read.
type tarSource struct {
	reader *tarReader
	// Why gzip, which reads it first, went wrong.
	packedErr func() error
	close     func()
}

func (self *tarCall) open(ctx context.Context) (*tarSource, int) {
	call := self.call
	reader, err := call.openInput(ctx, self.archive)
	if err != nil {
		return nil, self.fatal("%s: Cannot open: %s", self.said(self.archive), errorText(err))
	}
	buffered := bufio.NewReader(reader)
	head, err := buffered.Peek(6)
	if err != nil && err != io.EOF {
		reader.Close()
		call.Fail("%s: Cannot read: %s", self.said(self.archive), errorText(err))
		return nil, self.fatal("At beginning of tape, quitting now")
	}
	packing := self.packing
	if kind := packedKind(head); packing == "" && kind != "" {
		if self.archive == "-" {
			reader.Close()
			return nil, self.fatal("Archive is compressed. Use %s option", map[string]string{"z": "-z", "j": "-j", "J": "-J", "zstd": "--zstd"}[kind])
		}
		packing = kind
	}
	source := &tarSource{packedErr: func() error { return nil }, close: func() { reader.Close() }}
	switch packing {
	case "":
		source.reader = &tarReader{reader: buffered}
	case "z":
		pipeReader, pipeWriter := io.Pipe()
		ended := make(chan error, 1)
		go func() {
			ended <- Guard(ctx, func() error {
				_, err := call.gunzip(ctx, buffered, pipeWriter, false)
				return err
			})
			pipeWriter.Close()
		}()
		source.reader = &tarReader{reader: pipeReader}
		source.packedErr = func() error {
			pipeReader.Close()
			err := <-ended
			ended <- err
			if err != nil && isPipeClosed(err) {
				return nil
			}
			return err
		}
		source.close = func() {
			_ = source.packedErr()
			reader.Close()
		}
	case "j":
		source.reader = &tarReader{reader: call.unpacked(bzip2.NewReader(buffered))}
	default:
		reader.Close()
		return nil, self.fatal("only gzip's packed files, and bzip2's to read, are known here")
	}
	return source, 0
}

// The option that a packed archive is unpacked with, "" for one that isn't packed.
func packedKind(head []byte) string {
	for mark, kind := range map[string]string{"\x1f\x8b": "z", "BZh": "j", "\xfd7zXZ": "J", "\x28\xb5\x2f\xfd": "zstd"} {
		if bytes.HasPrefix(head, []byte(mark)) {
			return kind
		}
	}
	return ""
}

// Calls visit with each entry of an archive. ended is set after one that is whole.
func (self *tarCall) each(ctx context.Context, source *tarSource, visit func(header *tar.Header, content io.Reader) error) (ended bool, status int) {
	reader, count := tar.NewReader(source.reader), 0
	sayPacked := func() bool {
		err := source.packedErr()
		if err != nil {
			fmt.Fprintf(self.call.Stderr, "\ngzip: stdin: %s\n", errorText(err))
		}
		return err != nil
	}
	for {
		if ctx.Err() != nil {
			return false, tarStatusFatal
		}
		header, err := reader.Next()
		switch {
		case err == nil:
		case err == io.EOF && self.has("i") && source.reader.skipZeros():
			// another archive follows this one
			reader = tar.NewReader(source.reader)
			continue
		case err == io.EOF && (0 < count || source.reader.at != 0):
			if sayPacked() {
				return false, self.fatal("Child returned status 1")
			}
			return true, 0
		case errors.Is(err, io.ErrUnexpectedEOF) && 0 < count:
			sayPacked()
			return false, self.fatal("Unexpected EOF in archive")
		default:
			if sayPacked() {
				return false, self.fatal("Child returned status 1")
			}
			if 0 < count {
				self.fail("Skipping to next header")
			} else {
				self.fail("This does not look like a tar archive")
			}
			return false, 0
		}
		if count += 1; header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if err := visit(header, reader); err != nil {
			if err == errSaid {
				return false, tarStatusFatal
			}
			if isPipeClosed(err) {
				return false, tarStatusFatal
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				sayPacked()
				self.call.Fail("Unexpected EOF in archive")
				return false, self.fatal("Unexpected EOF in archive")
			}
			self.fail("%s", errorText(err))
		}
	}
}

// The word that an entry was asked for by, nil for none. All are meant where the call names none.
func (self *tarCall) wordOf(name string) *tarWord {
	if len(self.words) == 0 {
		return &tarWord{folder: self.folder, folderErr: self.folderErr}
	}
	plain := strings.TrimSuffix(name, "/")
	var found *tarWord
	for _, word := range self.words {
		wanted := strings.TrimRight(word.name, "/")
		if plain == wanted || strings.HasPrefix(name, wanted+"/") || self.wildcards && matchesTail(wanted, plain) {
			word.found = true
			if found == nil {
				found = word
			}
		}
	}
	return found
}

// The name an entry has here: without the parts that are stripped, and changed as --transform says. "" for none.
func (self *tarCall) nameHere(name string) string {
	for _, change := range self.changes {
		name = change(name)
	}
	if 0 < self.strip {
		rest := strings.TrimLeft(name, "/")
		for range self.strip {
			_, after, ok := strings.Cut(rest, "/")
			if !ok {
				return ""
			}
			rest = strings.TrimLeft(after, "/")
		}
		name = rest
	}
	return name
}

func (self *tarCall) readArchive(ctx context.Context) int {
	call := self.call
	if !self.wildcards && !self.noWild && slices.ContainsFunc(self.words, func(word *tarWord) bool { return strings.ContainsAny(word.name, "*?[") }) {
		call.Fail("Pattern matching characters used in file names")
		call.Fail("Use --wildcards to enable pattern matching, or --no-wildcards to suppress this warning")
	}
	source, status := self.open(ctx)
	if source == nil {
		return status
	}
	defer source.close()
	said := call.Stdout
	if self.has("O") {
		said = call.Stderr
	}
	ended, status := self.each(ctx, source, func(header *tar.Header, content io.Reader) error {
		word := self.wordOf(header.Name)
		if word == nil || isExcluded(header.Name, self.excluded) {
			return nil
		}
		if word.folderErr != nil {
			return self.failFolder(word)
		}
		if self.mode == "t" {
			name := header.Name
			if self.has("show") {
				name = self.nameHere(name)
			}
			fmt.Fprintf(call.Stdout, "%s\n", self.line(header, name))
			return nil
		}
		if self.mode == "d" {
			return self.compare(ctx, header, content, word)
		}
		name := self.nameHere(header.Name)
		if name == "" {
			return nil
		}
		if 0 < self.verbose {
			shown := header.Name
			if self.has("show") {
				shown = name
			}
			fmt.Fprintf(said, "%s\n", self.line(header, shown))
		}
		if self.has("O") {
			if header.Typeflag != tar.TypeReg {
				return nil
			}
			_, err := io.Copy(struct{ io.Writer }{call.Stdout}, content)
			return err
		}
		return self.extract(ctx, header, content, name, word)
	})
	if status != 0 {
		return max(status, self.status)
	}
	self.finish(ctx)
	if ended || self.status == 0 {
		for _, word := range self.words {
			if !word.found {
				self.fail("%s: Not found in archive", self.said(word.name))
			}
		}
	}
	if self.mode == "d" && self.status == 1 {
		return 1
	}
	return self.end()
}

// Holds a file against its entry. What is other is said, and is a status of 1.
func (self *tarCall) compare(ctx context.Context, header *tar.Header, content io.Reader, word *tarWord) error {
	call := self.call
	if 0 < self.verbose {
		call.print("%s\n", self.line(header, header.Name))
	}
	differs := func(what string) {
		call.print("%s: %s\n", self.said(header.Name), what)
		self.status = max(self.status, 1)
	}
	place := path.Join(word.folder, header.Name)
	info, err := call.Files.Lstat(ctx, place)
	if err != nil {
		call.Fail("%s: Warning: Cannot stat: %s", self.said(header.Name), errorText(err))
		self.status = max(self.status, 1)
		return nil
	}
	if kind := header.FileInfo().Mode().Type(); header.Typeflag != tar.TypeLink && kind != info.Mode().Type() {
		differs("File type differs")
		return nil
	}
	if header.Typeflag == tar.TypeSymlink {
		if link, _ := call.Files.Readlink(ctx, place); link != header.Linkname {
			differs("Symlink differs")
		}
		return nil
	}
	if modeNumber(info.Mode()) != uint32(header.Mode)&0o7777 {
		differs("Mode differs")
	}
	if header.Typeflag != tar.TypeReg {
		return nil
	}
	if !info.ModTime().Truncate(time.Second).Equal(header.ModTime) {
		differs("Mod time differs")
	}
	if info.Size() != header.Size {
		differs("Size differs")
		return nil
	}
	file, err := call.Files.Open(ctx, place, readOnly)
	if err != nil {
		self.fail("%s: Cannot open: %s", self.said(header.Name), errorText(err))
		return nil
	}
	defer file.Close()
	x, y := make([]byte, call.Settings.CopyByteCount), make([]byte, call.Settings.CopyByteCount)
	for {
		count, err := io.ReadFull(content, x)
		if _, fileErr := io.ReadFull(file, y[:count]); fileErr != nil && 0 < count || !bytes.Equal(x[:count], y[:count]) {
			differs("Contents differ")
			return nil
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Puts one entry where it belongs. An entry's own trouble is said and noted, and an error is the archive's.
func (self *tarCall) extract(ctx context.Context, header *tar.Header, content io.Reader, name string, word *tarWord) error {
	call := self.call
	name = self.safeName(name, "member names")
	folder := word.folder
	if self.topFolder != "" {
		if first, _, _ := strings.Cut(strings.TrimPrefix(name, "./"), "/"); first != self.topFolder {
			name = joinName(self.topFolder, name)
		}
	}
	said := self.said(strings.TrimSuffix(name, "/"))
	place := path.Join(folder, name)
	if path.IsAbs(name) {
		place, folder = path.Clean(name), "/"
	}
	failOpen := func(err error) error {
		if header.Typeflag == tar.TypeDir {
			self.fail("%s: Cannot mkdir: %s", said, errorText(err))
			return nil
		}
		self.fail("%s: Cannot open: %s", said, errorText(err))
		return nil
	}
	if err := self.makeAround(ctx, folder, place); err != nil {
		return failOpen(err)
	}
	old, err := call.Files.Lstat(ctx, place)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failOpen(err)
	}
	if header.Typeflag == tar.TypeDir {
		if err == nil {
			if old.Mode()&fs.ModeSymlink != 0 && self.has("keep-link") {
				if target, err := call.Files.Stat(ctx, place); err == nil && target.IsDir() {
					return nil
				}
			}
			if old.IsDir() {
				self.folders = append(self.folders, &tarLater{place: place, header: header})
				return nil
			}
			if err := call.Files.Remove(ctx, place); err != nil {
				return failOpen(err)
			}
		}
		if err := call.Files.Mkdir(ctx, place); err != nil {
			self.fail("%s: Cannot mkdir: %s", said, errorText(err))
			return nil
		}
		self.folders = append(self.folders, &tarLater{place: place, header: header})
		return nil
	}
	if err == nil {
		switch {
		case self.has("skip"):
			return nil
		case self.has("k"):
			return failOpen(fs.ErrExist)
		case self.has("newer-kept") && !old.ModTime().Before(header.ModTime):
			call.Fail("Current '%s' is newer or same age", said)
			return nil
		}
		if old.IsDir() || header.Typeflag != tar.TypeReg || old.Mode()&fs.ModeSymlink != 0 || self.has("U") || 1 < nameCount(old) {
			// a link is taken away, and what it leads to left as it is
			if err := call.Files.Remove(ctx, place); err != nil {
				if errors.Is(err, ErrNotEmpty) {
					err = fs.ErrExist
				}
				return failOpen(err)
			}
		}
	}
	switch header.Typeflag {
	case tar.TypeSymlink:
		later := &tarLater{place: place, header: header, said: said}
		if path.IsAbs(header.Linkname) || slices.Contains(strings.Split(header.Linkname, "/"), "..") {
			// it may lead out of here, so that it is only made once nothing more can go through it
			self.links = append(self.links, later)
			return nil
		}
		self.makeLink(ctx, later)
		return nil
	case tar.TypeLink:
		source := self.safeName(self.nameHere(header.Linkname), "hard link targets")
		if !path.IsAbs(source) {
			source = path.Join(folder, source)
		}
		err := error(ErrUnsupported)
		if disk, ok := call.Files.(DiskFiles); ok {
			err = disk.Link(ctx, source, place)
		}
		if errors.Is(err, ErrUnsupported) {
			err = call.copyContent(ctx, source, place)
		}
		if err != nil {
			self.fail("%s: Cannot hard link to '%s': %s", said, self.said(header.Linkname), errorText(err))
		}
		return nil
	case tar.TypeReg:
	default:
		self.fail("%s: Cannot mknod: %s", said, errorText(ErrNotPermitted))
		return nil
	}
	file, err := call.Files.Open(ctx, place, writeNew)
	if err != nil {
		return failOpen(err)
	}
	_, copyErr := io.Copy(struct{ io.Writer }{file}, content)
	closeErr := file.Close()
	if errors.Is(copyErr, io.ErrUnexpectedEOF) {
		return copyErr
	}
	if err := errors.Join(copyErr, closeErr); err != nil {
		self.fail("%s: Cannot write: %s", said, errorText(err))
		return nil
	}
	self.setAttributes(ctx, place, header)
	return nil
}

func (self *tarCall) setAttributes(ctx context.Context, place string, header *tar.Header) {
	mode, plain := uint32(header.Mode)&0o7777, uint32(0o644)
	if header.Typeflag == tar.TypeDir {
		plain = 0o755
	}
	if !self.has("p") {
		mode = mode & 0o777 &^ self.mask
	}
	if mode != plain {
		_ = self.call.setModeOf(ctx, place, numberedMode(mode))
	}
	if !self.has("m") {
		_ = self.call.Files.SetTime(ctx, place, header.ModTime)
	}
}

// Makes the folders around a place that aren't there. None of them may be a link that the archive had.
func (self *tarCall) makeAround(ctx context.Context, folder string, place string) error {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(place, folder), "/"), "/")
	for at := range parts[:len(parts)-1] {
		if err := ctx.Err(); err != nil {
			return err
		}
		step := path.Join(folder, path.Join(parts[:at+1]...))
		if slices.ContainsFunc(self.links, func(link *tarLater) bool { return link.place == step }) {
			return ErrNotDirectory
		}
		info, err := self.call.Files.Stat(ctx, step)
		if errors.Is(err, fs.ErrNotExist) {
			err = self.call.Files.Mkdir(ctx, step)
		} else if err == nil && !info.IsDir() {
			err = ErrNotDirectory
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (self *tarCall) makeLink(ctx context.Context, link *tarLater) {
	if err := self.call.Files.Symlink(ctx, link.header.Linkname, link.place); err != nil {
		self.fail("%s: Cannot create symlink to '%s': %s", link.said, self.said(link.header.Linkname), errorText(err))
	} else if disk, ok := self.call.Files.(DiskFiles); ok && !self.has("m") {
		_ = disk.SetLinkTime(ctx, link.place, link.header.ModTime)
	}
}

func (self *tarCall) finish(ctx context.Context) {
	for _, link := range self.links {
		self.makeLink(ctx, link)
	}
	for _, folder := range slices.Backward(self.folders) {
		self.setAttributes(ctx, folder.place, folder.header)
	}
}

// Writes an archive. kept is what stands before the new entries, where some are added to one.
func (self *tarCall) create(ctx context.Context, kept []byte) int {
	call := self.call
	packing := self.packing
	if lower := strings.ToLower(self.archive); self.has("a") && packing == "" {
		for suffix, kind := range map[string]string{".gz": "z", ".tgz": "z", ".taz": "z", ".bz2": "j", ".tbz": "j", ".tbz2": "j", ".tz2": "j", ".xz": "J", ".txz": "J", ".zst": "zstd", ".tzst": "zstd"} {
			if strings.HasSuffix(lower, suffix) {
				packing = kind
			}
		}
	}
	if packing != "" && packing != "z" {
		return self.fatal("only gzip's packed files, and bzip2's to read, are known here")
	}
	out, file := call.Stdout, File(nil)
	listing := call.Stdout
	if self.archive != "-" {
		opened, err := call.openStream(ctx, self.archive, writeNew)
		if err != nil {
			return self.fatal("%s: Cannot open: %s", self.said(self.archive), errorText(err))
		}
		file, out = opened, opened
	} else {
		listing = call.Stderr
	}
	var written *countingWriter
	var packed chan error
	var plain *io.PipeWriter
	if packing == "z" {
		var reader *io.PipeReader
		reader, plain = io.Pipe()
		packed = make(chan error, 1)
		go func() {
			err := Guard(ctx, func() error {
				_, err := gzipTo(ctx, reader, out, defaultPackLevel, "", time.Time{})
				return err
			})
			reader.CloseWithError(cmp.Or(err, io.EOF))
			packed <- err
		}()
		written = &countingWriter{writer: plain}
	} else {
		written = &countingWriter{writer: out}
	}
	// whole records are written, so that an archive that comes to nothing is empty
	record := self.blockCount * tarBlockByteCount
	buffered := bufio.NewWriterSize(written, record)
	_, err := buffered.Write(kept)
	heads := &tarHeads{writer: buffered}
	writer := tar.NewWriter(heads)
	taken := []string{}
	for _, word := range self.words {
		if err != nil {
			break
		}
		if word.folderErr != nil {
			if err = self.failFolder(word); plain != nil {
				plain.Close()
				<-packed
			}
			if file != nil {
				file.Close()
			}
			return tarStatusFatal
		}
		err = self.add(ctx, writer, heads, word, word.name, listing, 0, &taken)
	}
	if err == nil {
		err = writer.Close()
	}
	if err == nil {
		if short := (written.byteCount + int64(buffered.Buffered())) % int64(record); short != 0 {
			_, err = io.CopyN(buffered, zeroReader{}, int64(record)-short)
		}
	}
	if err == nil {
		err = buffered.Flush()
	}
	if plain != nil {
		plain.Close()
		if packedErr := <-packed; packedErr != nil {
			err = packedErr
		}
	}
	if file != nil {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		if !isPipeClosed(err) {
			call.Fail("%s: Cannot write: %s", self.said(self.archive), errorText(err))
		}
		return tarStatusFatal
	}
	if self.mode == "c" && 0 < len(self.idle) {
		call.Fail("The following options were used after non-option arguments.  These options are positional and affect only arguments that follow them.  Please, rearrange them properly.")
		for _, name := range self.idle {
			self.fail("%s has no effect", name)
		}
	}
	if self.has("totals") {
		fmt.Fprintf(call.Stderr, "Total bytes written: %d (%s, ?/s)\n", written.byteCount, humanSize(written.byteCount, 1024)+"iB")
	}
	if self.has("remove") {
		for _, name := range slices.Backward(taken) {
			if err := call.Files.Remove(ctx, name); err != nil {
				self.fail("%s: Cannot unlink: %s", self.said(path.Base(name)), errorText(err))
			}
		}
	}
	return self.end()
}

type countingWriter struct {
	writer    io.Writer
	byteCount int64
}

func (self *countingWriter) Write(data []byte) (int, error) {
	count, err := self.writer.Write(data)
	self.byteCount += int64(count)
	return count, err
}

// Makes the heads of entries the ones that GNU's tar writes, byte for byte: only a device has numbers of one, and the
// entry that holds a long name is root's.
type tarHeads struct {
	writer io.Writer
	isHead bool
}

func (self *tarHeads) Write(data []byte) (int, error) {
	if !self.isHead {
		return self.writer.Write(data)
	}
	fixed := bytes.Clone(data)
	for block := fixed; tarBlockByteCount <= len(block); block = block[tarBlockByteCount:] {
		head := block[:tarBlockByteCount]
		if string(head[257:262]) != "ustar" {
			continue
		}
		switch head[156] {
		case tar.TypeChar, tar.TypeBlock:
			continue
		case tar.TypeGNULongName, tar.TypeGNULongLink:
			copy(head[100:], "0000644\x00")
			copy(head[265:], "root")
			copy(head[297:], "root")
		}
		clear(head[329:345])
		copy(head[148:], "        ")
		sum := 0
		for _, c := range head {
			sum += int(c)
		}
		copy(head[148:], fmt.Sprintf("%06o\x00 ", sum))
	}
	if _, err := self.writer.Write(fixed); err != nil {
		return 0, err
	}
	return len(data), nil
}

// Adds a file, or a folder with all below it. An error is the archive's.
func (self *tarCall) add(ctx context.Context, writer *tar.Writer, heads *tarHeads, word *tarWord, name string, listing io.Writer, depth int, taken *[]string) error {
	call := self.call
	if err := ctx.Err(); err != nil {
		return err
	}
	inner := *call
	inner.Dir, inner.startFolders = word.folder, nil
	if word.folder == call.Dir {
		inner.startFolders = call.startFolders
	}
	plain := strings.TrimRight(name, "/")
	if plain == "" && name != "" {
		plain = "/"
	}
	info, err := inner.look(ctx, plain, self.has("h"))
	if err != nil {
		self.fail("%s: Cannot stat: %s", self.said(name), errorText(err))
		return nil
	}
	if isExcluded(plain, word.excluded) {
		return nil
	}
	if self.archive != "-" && inner.entryPath(ctx, plain) == call.entryPath(ctx, self.archive) {
		call.Fail("%s: archive cannot contain itself; not dumped", self.said(name))
		return nil
	}
	if self.has("N") {
		since, err := parseDate(self.value("N", ""), call.now(), call.zone())
		if err == nil && !info.IsDir() && info.ModTime().Before(since) {
			return nil
		}
	}
	entries := []fs.DirEntry{}
	if info.IsDir() && (!word.noRecursion || !inner.isOwn(ctx, plain, info)) {
		if entries, err = inner.Files.ReadDir(ctx, inner.Path(plain)); err != nil {
			self.safeName(plain, "member names")
			self.fail("%s: Cannot open: %s", self.said(name), errorText(err))
			return nil
		}
	}
	stored := self.nameHere(plain)
	if info.IsDir() {
		stored = self.nameHere(plain + "/")
	}
	stored = self.safeName(stored, "member names")
	header := &tar.Header{Name: strings.TrimSuffix(stored, "/"), Mode: int64(modeNumber(info.Mode())), ModTime: info.ModTime().Truncate(time.Second), Uid: 1000, Gid: 1000, Uname: call.shell.user, Gname: call.shell.user, Format: tar.FormatGNU}
	switch self.value("H", "") {
	case "ustar", "v7", "oldgnu":
		header.Format = tar.FormatUSTAR
	case "posix", "pax":
		header.Format = tar.FormatPAX
	}
	if self.has("posix") {
		header.Format = tar.FormatPAX
	}
	if self.owner != nil {
		header.Uname, header.Uid = self.owner.name, self.owner.number
	}
	if self.group != nil {
		header.Gname, header.Gid = self.group.name, self.group.number
	}
	if self.numeric {
		header.Uname, header.Gname = "", ""
	}
	if self.steps != nil {
		header.Mode = int64(changedMode(uint32(header.Mode), self.steps, info.IsDir(), self.mask))
	}
	if !self.changed.IsZero() && (!self.has("clamp") || self.changed.Before(header.ModTime)) {
		header.ModTime = self.changed.Truncate(time.Second)
	}
	switch mode := info.Mode(); {
	case mode.IsDir():
		header.Typeflag, header.Name = tar.TypeDir, header.Name+"/"
	case mode&fs.ModeSymlink != 0:
		link, err := inner.Files.Readlink(ctx, inner.Path(plain))
		if err != nil {
			self.fail("%s: Cannot readlink: %s", self.said(name), errorText(err))
			return nil
		}
		header.Typeflag, header.Linkname = tar.TypeSymlink, link
	case !mode.IsRegular():
		return nil
	default:
		header.Typeflag, header.Size = tar.TypeReg, info.Size()
		if file := inner.fileOf(ctx, plain, info); 1 < nameCount(info) && !self.has("hard") {
			if earlier, ok := self.linked[file]; ok {
				header.Typeflag, header.Size, header.Linkname = tar.TypeLink, 0, earlier
			} else {
				self.linked[file] = header.Name
			}
		}
	}
	var reader io.ReadCloser
	if header.Typeflag == tar.TypeReg {
		if reader, err = inner.openStream(ctx, plain, readOnly); err != nil && self.has("ignore-read") {
			call.Fail("%s: Warning: Cannot open: %s", self.said(name), errorText(err))
			return nil
		} else if err != nil {
			self.fail("%s: Cannot open: %s", self.said(name), errorText(err))
			return nil
		}
		defer reader.Close()
	}
	if 0 < self.verbose {
		shown := name
		if info.IsDir() {
			shown = plain + "/"
		}
		if self.has("show") {
			shown = header.Name
		}
		fmt.Fprintf(listing, "%s\n", self.line(header, shown))
	}
	heads.isHead = true
	err = writer.WriteHeader(header)
	heads.isHead = false
	if errors.Is(err, tar.ErrHeader) || header.Format == tar.FormatUSTAR && err != nil && !isPipeClosed(err) && ctx.Err() == nil {
		self.fail("%s: file name is too long (cannot be split); not dumped", self.said(header.Name))
		return nil
	}
	if err != nil {
		return err
	}
	*taken = append(*taken, inner.entryPath(ctx, plain))
	if reader != nil {
		count, err := io.CopyN(writer, reader, header.Size)
		if err == io.EOF {
			// somebody made it shorter meanwhile, and the entry is as long as it said
			self.call.Fail("%s: File shrank by %d bytes; padding with zeros", self.said(name), header.Size-count)
			self.status = max(self.status, 1)
			_, err = io.CopyN(writer, zeroReader{}, header.Size-count)
		}
		return err
	}
	if word.noRecursion {
		return nil
	}
	if call.Settings.WalkDepth <= depth {
		self.fail("%s: Cannot open: too many folders deep", self.said(name))
		return nil
	}
	for _, entry := range entries {
		if entryInfo, err := entry.Info(); err == nil && isGenerated(entryInfo) {
			continue
		}
		if err := self.add(ctx, writer, heads, word, joinName(plain, entry.Name()), listing, depth+1, taken); err != nil {
			return err
		}
	}
	return nil
}

// Adds to an archive that is there, or takes entries out of it.
func (self *tarCall) change(ctx context.Context) int {
	call := self.call
	if self.packing != "" {
		return self.usage(tarStatusFatal, "Cannot update compressed archives")
	}
	kept, times := []byte{}, map[string]time.Time{}
	file, err := call.openInput(ctx, self.archive)
	if err != nil && (self.mode == "delete" || !errors.Is(err, fs.ErrNotExist)) {
		return self.fatal("%s: Cannot open: %s", self.said(self.archive), errorText(err))
	}
	if err == nil {
		content, err := call.hold(file)
		file.Close()
		if err != nil {
			return self.fatal("%s: Cannot read: %s", self.said(self.archive), errorText(err))
		}
		if packedKind(content) != "" {
			return self.fatal("Cannot update compressed archives")
		}
		source := &tarSource{reader: &tarReader{reader: bytes.NewReader(content)}, packedErr: func() error { return nil }}
		begin := int64(0)
		_, status := self.each(ctx, source, func(header *tar.Header, _ io.Reader) error {
			end := source.reader.at
			if header.Typeflag == tar.TypeReg {
				end += (header.Size + tarBlockByteCount - 1) / tarBlockByteCount * tarBlockByteCount
			}
			end = min(end, int64(len(content)))
			times[strings.TrimSuffix(header.Name, "/")] = header.ModTime
			if self.mode != "delete" || self.wordOf(header.Name) == nil {
				kept = append(kept, content[begin:end]...)
			}
			begin = end
			return nil
		})
		if status != 0 || self.status != 0 {
			return cmp.Or(status, self.end())
		}
	}
	if self.mode == "delete" {
		for _, word := range self.words {
			if !word.found {
				self.fail("%s: Not found in archive", self.said(word.name))
			}
		}
		self.words = nil
		return self.create(ctx, kept)
	}
	if self.mode == "u" {
		self.words = slices.DeleteFunc(self.words, func(word *tarWord) bool {
			name := strings.TrimRight(word.name, "/")
			info, err := call.Files.Lstat(ctx, path.Join(word.folder, name))
			old, ok := times[strings.TrimPrefix(name, "/")]
			return ok && err == nil && !info.IsDir() && !info.ModTime().Truncate(time.Second).After(old)
		})
	}
	return self.create(ctx, kept)
}
