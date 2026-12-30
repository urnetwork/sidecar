package bash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// zip, in the steps of Info-ZIP's zip 3.0. It says everything on standard output, its mistakes too.

const (
	zipStatusBroken  = 3
	zipStatusNothing = 12
	zipStatusOutput  = 15
	zipStatusUsage   = 16
	zipStatusUnread  = 18
)

type zipCall struct {
	call *Call
	// Where it says what it does: standard error where the archive goes to standard output.
	said    io.Writer
	options map[string]bool
	level   int
	archive string
	names   []string

	excluded, included []string
	comment            string
	status             int
	unread             int
	readSize           int64
	// What the new entries hold in memory.
	held       int64
	unreadSize int64
}

type zipFile struct {
	// The name it was given by, and the one it has in the archive.
	name   string
	stored string
	info   fs.FileInfo
}

const zipUsage = `Copyright (c) 1990-2008 Info-ZIP - Type 'zip "-L"' for software license.
Zip 3.0 (July 5th 2008). Usage:
zip [-options] [-b path] [-t mmddyyyy] [-n suffixes] [zipfile list] [-xi list]
  The default action is to add or replace zipfile entries from list, which
  can include the special name - to compress standard input.
  If zipfile and list are omitted, zip compresses stdin to stdout.
  -f   freshen: only changed files  -u   update: only changed or new files
  -d   delete entries in zipfile    -m   move into zipfile (delete OS files)
  -r   recurse into directories     -j   junk (don't record) directory names
  -0   store only                   -l   convert LF to CR LF (-ll CR LF to LF)
  -1   compress faster              -9   compress better
  -q   quiet operation              -v   verbose operation/print version info
  -c   add one-line comments        -z   add zipfile comment
  -@   read names from stdin        -o   make zipfile as old as latest entry
  -x   exclude the following names  -i   include only the following names
  -F   fix zipfile (-FF try harder) -D   do not add directory entries
  -A   adjust self-extracting exe   -J   junk zipfile prefix (unzipsfx)
  -T   test zipfile integrity       -X   eXclude eXtra file attributes
  -y   store symbolic links as the link instead of the referenced file
  -e   encrypt                      -n   don't compress these suffixes
  -h2  show more help
  
`

const zipVersion = `Copyright (c) 1990-2008 Info-ZIP - Type 'zip "-L"' for software license.
This is Zip 3.0 (July 5th 2008), by Info-ZIP.
Currently maintained by E. Gordon.  Please send bug reports to
the authors using the web page at www.info-zip.org; see README for details.
`

// The options with a letter more than one, and those that take a value, or several up to the next option.
var (
	zipLongOptions = map[string]string{"recurse-paths": "r", "quiet": "q", "junk-paths": "j", "exclude": "x", "include": "i", "delete": "d", "freshen": "f", "update": "u", "move": "m", "names-stdin": "@",
		"test": "T", "symlinks": "y", "verbose": "v", "archive-comment": "z", "show-files": "sf", "no-dir-entries": "D", "grow": "g", "no-extra": "X", "latest-time": "o", "store": "0", "compress-1": "1",
		"compress-9": "9", "filesync": "FS", "temp-path": "b", "compression-method": "Z", "suffixes": "n", "from-date": "t", "before-date": "tt", "help": "h", "encrypt": "e", "version": "version"}
	zipKnownOptions = "0 1 2 3 4 5 6 7 8 9 e h h2 r q j x i d f u m @ T y v z sf D g X o FS b Z n t tt"
	zipValueOptions = map[string]string{"b": "dir to use for temp archive", "Z": "compression method", "n": "suffixes to not compress: .gz:.zip", "t": "exclude before date", "tt": "include before date"}
)

func (self *zipCall) say(format string, values ...any) { fmt.Fprintf(self.said, format, values...) }

// Says why zip ends, and answers its status.
func (self *zipCall) end(status int, format string, values ...any) int {
	self.say("\nzip error: "+format+"\n", values...)
	return status
}

func zipFiles(ctx context.Context, call *Call) int {
	self := &zipCall{call: call, said: call.Stdout, options: map[string]bool{}, level: defaultPackLevel}
	if status := self.read(call.Args); status != 0 {
		return status
	}
	switch {
	case self.options["h"] || self.options["h2"]:
		return call.print("%s", zipUsage)
	case self.options["version"], self.options["v"] && len(call.Args) == 1:
		return call.print("%s", zipVersion)
	}
	return self.run(ctx)
}

func (self *zipCall) read(args []string) int {
	words, ended := []string{}, false
	unknown := func(kind string, name string) int {
		return self.end(zipStatusUsage, "Invalid command arguments (%s option '%s' not supported)", kind, name)
	}
	known := strings.Fields(zipKnownOptions)
	for at := 0; at < len(args); at++ {
		word := args[at]
		if ended || len(word) < 2 || word[0] != '-' {
			if words = append(words, word); word == "-" && len(words) == 1 {
				self.said = self.call.Stderr
			}
			continue
		}
		if word == "--" {
			ended = true
			continue
		}
		var note func(name string, value string, hasValue bool) int
		note = func(name string, value string, hasValue bool) int {
			self.options[name] = true
			switch {
			case len(name) == 1 && '0' <= name[0] && name[0] <= '9':
				self.level = int(name[0] - '0')
			case name == "x" || name == "i":
				list := []string{}
				if hasValue {
					list = append(list, value)
				}
				// every word up to the next option
				for !hasValue && at+1 < len(args) && !strings.HasPrefix(args[at+1], "-") && args[at+1] != "@" {
					at += 1
					list = append(list, args[at])
				}
				if at+1 < len(args) && args[at+1] == "@" {
					at += 1
				}
				if name == "x" {
					self.excluded = append(self.excluded, list...)
				} else {
					self.included = append(self.included, list...)
				}
			case zipValueOptions[name] != "" && !hasValue:
				if at+1 == len(args) {
					return self.end(zipStatusUsage, "Invalid command arguments (option '%s' (%s) requires a value)", name, zipValueOptions[name])
				}
				at += 1
				value = args[at]
				fallthrough
			case zipValueOptions[name] != "":
				if name == "t" || name == "tt" {
					self.options[name+" "+value] = true
				}
			}
			return 0
		}
		if name, ok := strings.CutPrefix(word, "--"); ok {
			name, value, hasValue := strings.Cut(name, "=")
			option := zipLongOptions[name]
			if option == "" {
				return unknown("long", name)
			}
			if status := note(option, value, hasValue); status != 0 {
				return status
			}
			continue
		}
		for rest := word[1:]; rest != ""; {
			name := rest[:1]
			if 1 < len(rest) && slices.Contains(known, rest[:2]) {
				name = rest[:2]
			}
			if !slices.Contains(known, name) {
				return unknown("short", name)
			}
			rest = rest[len(name):]
			value, hasValue := "", false
			if (zipValueOptions[name] != "" || name == "x" || name == "i") && rest != "" {
				value, hasValue, rest = rest, true, ""
			}
			if status := note(name, value, hasValue); status != 0 {
				return status
			}
		}
	}
	if len(words) == 0 {
		words = []string{"-"}
		self.said = self.call.Stderr
	}
	if self.archive, self.names = words[0], words[1:]; self.archive != "-" && !strings.Contains(path.Base(self.archive), ".") {
		self.archive += ".zip"
	}
	return 0
}

func (self *zipCall) run(ctx context.Context) int {
	call := self.call
	nothing := func() int { return self.end(zipStatusNothing, "Nothing to do! (%s)", self.archive) }
	old, isThere := &zipArchive{}, false
	if self.archive != "-" {
		file, err := call.openStream(ctx, self.archive, readOnly)
		if err == nil {
			content, err := call.hold(file)
			file.Close()
			if err != nil {
				self.say("zip I/O error: %s", errorText(err))
				return self.end(zipStatusOutput, "Could not open the archive (%s)", self.archive)
			}
			if isThere = 0 < len(content); isThere {
				if old, err = readZip(content); err != nil {
					self.say("\tzip warning: missing end signature--probably not a zip file (did you\n\tzip warning: remember to use binary mode when you transferred it?)\n" +
						"\tzip warning: (if you are trying to read a damaged archive try -F)\n")
					return self.end(zipStatusBroken, "Zip file structure invalid (%s)", self.archive)
				}
			}
		}
	}
	if self.options["@"] {
		for {
			line, ok := call.answerLine()
			if !ok {
				break
			}
			if line = strings.TrimSuffix(line, "\r"); line != "" {
				self.names = append(self.names, line)
			}
		}
	}
	if self.options["d"] {
		if !isThere {
			self.say("\tzip warning: %s not found or empty\n", self.archive)
			return nothing()
		}
		return self.delete(ctx, old)
	}
	if len(self.names) == 0 && self.archive == "-" && !self.options["r"] {
		self.names = []string{"-"}
	}
	if isLater := self.options["f"] || self.options["u"]; isLater && !isThere && self.archive != "-" {
		if self.say("\tzip warning: %s not found or empty\n", self.archive); len(self.names) == 0 {
			return zipStatusNothing
		}
	}
	if self.options["e"] {
		// a password is typed by a person
		return self.end(zipStatusUsage, "Invalid command arguments (stderr is not a tty)")
	}
	files, status := self.find(ctx)
	if status != 0 {
		return status
	}
	if self.options["sf"] {
		return self.show(files, old)
	}
	if len(self.names) == 0 && isThere && (self.options["T"] || self.options["z"] || self.options["o"]) {
		return self.finish(ctx, old, nil, self.options["z"] || self.options["o"])
	}
	if len(files) == 0 && !isThere || len(files) == 0 && len(self.names) == 0 || len(files) == 0 && !self.options["f"] && !self.options["u"] {
		return nothing()
	}
	nameEntries := map[string]*zipEntry{}
	for _, entry := range old.entries {
		nameEntries[entry.name] = entry
	}
	files = slices.DeleteFunc(files, func(file *zipFile) bool {
		entry := nameEntries[file.stored]
		switch {
		case self.options["f"]:
			return entry == nil || !entry.changed.Truncate(time.Second).Before(file.info.ModTime().Truncate(time.Second))
		case self.options["u"]:
			return entry != nil && !entry.changed.Truncate(time.Second).Before(file.info.ModTime().Truncate(time.Second))
		}
		return false
	})
	if len(files) == 0 {
		return zipStatusNothing
	}
	if self.archive != "-" && !isThere {
		if err := call.vacant(ctx, self.archive); err != nil && !errors.Is(err, fs.ErrExist) {
			return self.failOutput(err)
		}
	}
	storedFiles := map[string]*zipFile{}
	for _, file := range files {
		storedFiles[file.stored] = file
	}
	fresh, packed := &zipArchive{comment: old.comment}, []*zipFile{}
	add := func(file *zipFile, word string) error {
		entry, err := self.pack(ctx, file, word)
		if err == nil && entry != nil {
			fresh.entries, packed = append(fresh.entries, entry), append(packed, file)
		}
		return err
	}
	// what is there keeps its place
	for _, entry := range old.entries {
		file := storedFiles[entry.name]
		if file == nil {
			fresh.entries = append(fresh.entries, entry)
			continue
		}
		word := "updating"
		if self.options["f"] {
			word = "freshening"
		}
		if err := add(file, word); err != nil {
			return self.failOutput(err)
		}
		delete(storedFiles, entry.name)
	}
	for _, file := range files {
		if storedFiles[file.stored] == nil {
			continue
		}
		if err := add(file, "  adding"); err != nil {
			return self.failOutput(err)
		}
	}
	if 0 < self.unread && !self.options["q"] {
		self.say("\nzip warning: Not all files were readable\n  files/entries read:  %d (%d bytes)  skipped:  %d (%d bytes)\n", len(packed), self.readSize, self.unread, self.unreadSize)
	}
	if 0 < self.unread {
		self.status = zipStatusUnread
	}
	if len(fresh.entries) == 0 && !self.options["q"] {
		self.say("\tzip warning: zip file empty\n")
	}
	if self.options["v"] && !self.options["q"] {
		plain, size := int64(0), int64(0)
		for _, entry := range fresh.entries {
			plain, size = plain+int64(entry.plain), size+int64(len(entry.packed))
		}
		self.say("total bytes=%d, compressed=%d -> %d%% savings\n", plain, size, savedPercent(plain, size))
	}
	return self.finish(ctx, fresh, packed, true)
}

func (self *zipCall) failOutput(err error) int {
	self.say("zip I/O error: %s\nzip error: Could not create output file (%s)\n", errorText(err), self.archive)
	return zipStatusOutput
}

// Reads the new comment, writes the archive, tests it and takes the files away, as far as each is asked for.
func (self *zipCall) finish(ctx context.Context, archive *zipArchive, packed []*zipFile, writes bool) int {
	call := self.call
	if self.options["z"] {
		if !self.options["q"] {
			self.say("enter new zip file comment (end with .):\n")
		}
		lines := []string{}
		for {
			line, ok := call.answerLine()
			if !ok || line == "." {
				break
			}
			lines = append(lines, line)
		}
		archive.comment = strings.Join(lines, "\r\n")
	}
	if writes {
		content := archive.write()
		if self.archive == "-" {
			if _, err := call.Stdout.Write(content); err != nil {
				return zipStatusOutput
			}
		} else if err := call.writeFile(ctx, self.archive, content); err != nil {
			return self.failOutput(err)
		}
	}
	if self.options["T"] {
		for _, entry := range archive.entries {
			if sum, _, err := entry.unpack(ctx, io.Discard, call.Settings.UnpackByteCount); err != nil || sum != entry.sum {
				self.say("test of %s FAILED\n", self.archive)
				return self.end(8, "Zip file invalid, could not spawn unzip, or wrong unzip (original files unmodified)")
			}
		}
		if !self.options["q"] {
			self.say("test of %s OK\n", self.archive)
		}
	}
	if self.options["m"] {
		for _, file := range slices.Backward(packed) {
			if err := call.Files.Remove(ctx, call.Path(file.name)); err != nil && !errors.Is(err, ErrNotEmpty) {
				self.say("\tzip warning: error deleting %s\n", file.name)
			}
		}
	}
	return self.status
}

// The name that a file has in an archive.
func (self *zipCall) storedName(name string, isFolder bool) string {
	name = strings.TrimLeft(name, "/")
	for strings.HasPrefix(name, "./") {
		name = strings.TrimLeft(name[2:], "/")
	}
	if name = strings.TrimRight(name, "/"); self.options["j"] {
		name = name[strings.LastIndexByte(name, '/')+1:]
	}
	if name == "." || name == "" {
		return ""
	}
	if isFolder {
		return name + "/"
	}
	return name
}

func (self *zipCall) isLeftOut(stored string) bool {
	matches := func(patterns []string) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			matcher, err := globPattern(strings.TrimPrefix(pattern, "./"))
			return err == nil && matcher.MatchString(stored)
		})
	}
	return matches(self.excluded) || 0 < len(self.included) && !matches(self.included)
}

// The files that the names mean, each once. It has said what went wrong where the status isn't 0.
func (self *zipCall) find(ctx context.Context) (files []*zipFile, status int) {
	call := self.call
	storedFiles, own := map[string]*zipFile{}, ""
	if self.archive != "-" {
		own = call.entryPath(ctx, self.archive)
	}
	var err error
	var visit func(name string, depth int)
	visit = func(name string, depth int) {
		if ctx.Err() != nil || status != 0 {
			return
		}
		var info fs.FileInfo
		if name == "-" {
			info = &Info{EntryName: "-", FileMode: fs.ModeNamedPipe | 0o600, Changed: call.now()}
		} else if info, err = call.look(ctx, name, !self.options["y"]); err != nil {
			if depth == 0 {
				self.say("\tzip warning: name not matched: %s\n", name)
			}
			return
		}
		if name != "-" && call.entryPath(ctx, name) == own {
			if depth == 0 {
				self.say("\tzip warning: name not matched: %s\n", name)
			}
			return
		}
		stored := self.storedName(name, info.IsDir())
		if stored != "" && !(info.IsDir() && (self.options["D"] || self.options["j"])) && !self.isLeftOut(stored) {
			if earlier := storedFiles[stored]; earlier != nil && earlier.name != name {
				self.say("\tzip warning:   first full name: %s\n                      second full name: %s\n                     name in zip file repeated: %s\n", name, earlier.name, stored)
				if self.options["j"] {
					self.say("                     this may be a result of using -j\n")
				}
				status = self.end(zipStatusUsage, "Invalid command arguments (cannot repeat names in zip file)")
				return
			} else if earlier == nil {
				storedFiles[stored] = &zipFile{name: name, stored: stored, info: info}
				files = append(files, storedFiles[stored])
			}
		}
		if !info.IsDir() || !self.options["r"] || call.Settings.WalkDepth <= depth {
			return
		}
		entries, readErr := call.Files.ReadDir(ctx, call.Path(name))
		if readErr != nil {
			return
		}
		for _, entry := range entries {
			if entryInfo, err := entry.Info(); err == nil && isGenerated(entryInfo) {
				continue
			}
			visit(joinName(name, entry.Name()), depth+1)
		}
	}
	for _, name := range self.names {
		visit(name, 0)
	}
	return files, status
}

func (self *zipCall) pack(ctx context.Context, file *zipFile, word string) (*zipEntry, error) {
	call, content := self.call, []byte{}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch {
	case file.info.IsDir():
	case file.info.Mode()&fs.ModeSymlink != 0:
		link, err := call.Files.Readlink(ctx, call.Path(file.name))
		if err != nil {
			return nil, err
		}
		content = []byte(link)
	default:
		reader := io.NopCloser(call.Stdin)
		if file.name != "-" {
			opened, err := call.openStream(ctx, file.name, readOnly)
			if err != nil {
				if !self.options["q"] {
					self.say("%s: %s\n\tzip warning: could not open for reading: %s\n", word, file.stored, file.name)
				}
				fmt.Fprintf(call.Stderr, "zip warning: %s\n", errorText(err))
				self.unread += 1
				self.unreadSize += file.info.Size()
				return nil, nil
			}
			reader = opened
		}
		held, err := call.hold(reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		content = held
	}
	self.readSize += int64(len(content))
	entry, err := newZipEntry(ctx, file.stored, file.info, content, self.level, call.zone())
	if err != nil {
		return nil, err
	}
	if self.held += int64(len(entry.packed) + 2*len(entry.name) + len(entry.extra) + len(entry.central)); call.Settings.HoldByteCount < self.held {
		return nil, errHoldLimit
	}
	if self.options["X"] {
		entry.extra, entry.central = nil, nil
	}
	if self.options["q"] {
		return entry, nil
	}
	how, sizes := "stored", " "
	if entry.method == zipDeflated {
		how = "deflated"
	}
	if self.options["v"] {
		sizes = fmt.Sprintf("\t(in=%d) (out=%d) ", entry.plain, len(entry.packed))
	}
	self.say("%s: %s%s(%s %d%%)\n", word, file.stored, sizes, how, savedPercent(int64(entry.plain), int64(len(entry.packed))))
	return entry, nil
}

func (self *zipCall) delete(ctx context.Context, old *zipArchive) int {
	kept := &zipArchive{comment: old.comment}
	for _, entry := range old.entries {
		matches := slices.ContainsFunc(self.names, func(name string) bool {
			matcher, err := globPattern(name)
			return name == entry.name || err == nil && matcher.MatchString(entry.name)
		})
		if !matches || self.isLeftOut(entry.name) {
			kept.entries = append(kept.entries, entry)
			continue
		}
		if !self.options["q"] {
			self.say("deleting: %s\n", entry.name)
		}
	}
	if len(kept.entries) == len(old.entries) {
		return self.end(zipStatusNothing, "Nothing to do! (%s)", self.archive)
	}
	if len(kept.entries) == 0 {
		self.say("\tzip warning: zip file empty\n")
	}
	return self.finish(ctx, kept, nil, true)
}

// What -sf shows of what would be done, or of what there is.
func (self *zipCall) show(files []*zipFile, old *zipArchive) int {
	names, total := []string{}, int64(0)
	if len(self.names) == 0 {
		self.say("Archive contains:\n")
		for _, entry := range old.entries {
			names, total = append(names, entry.name), total+int64(entry.plain)
		}
	} else {
		self.say("Would Add/Update:\n")
		for _, file := range files {
			if names = append(names, file.stored); !file.info.IsDir() {
				total += file.info.Size()
			}
		}
	}
	for _, name := range names {
		self.say("  %s\n", name)
	}
	self.say("Total %d entries (%d bytes)\n", len(names), total)
	return 0
}

// unzip, in the steps of Info-ZIP's 6.00.

const (
	unzipStatusWarning = 1
	unzipStatusError   = 2
	unzipStatusNoZip   = 9
	unzipStatusUsage   = 10
	unzipStatusNoMatch = 11
	unzipStatusDisk    = 50
)

const zipInfoUsage = `ZipInfo 3.00 of 20 April 2009, by Greg Roelofs and the Info-ZIP group.

List name, date/time, attribute, size, compression method, etc., about files
in list (excluding those in xlist) contained in the specified .zip archive(s).
"file[.zip]" may be a wildcard name containing *, ?, [] (e.g., "[a-j]*.zip").

   usage:  zipinfo [-12smlvChMtTz] file[.zip] [list...] [-x xlist...]
      or:  unzip -Z [-12smlvChMtTz] file[.zip] [list...] [-x xlist...]

main listing-format options:             -s  short Unix "ls -l" format (def.)
  -1  filenames ONLY, one per line       -m  medium Unix "ls -l" format
  -2  just filenames but allow -h/-t/-z  -l  long Unix "ls -l" format
                                         -v  verbose, multi-page format
miscellaneous options:
  -h  print header line       -t  print totals for listed files or for all
  -z  print zipfile comment   -T  print file times in sortable decimal format
  -C  be case-insensitive     -M  page output through built-in "more"
  -x  exclude filenames that follow from listing
`

const unzipVersion = `UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP.

Latest sources and executables are at ftp://ftp.info-zip.org/pub/infozip/ ;
see ftp://ftp.info-zip.org/pub/infozip/UnZip.html for other sites.
`

const unzipUsage = `UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP.

Usage: unzip [-Z] [-opts[modifiers]] file[.zip] [list] [-x xlist] [-d exdir]
  Default action is to extract files in list, except those in xlist, to exdir;
  file[.zip] may be a wildcard.  -Z => ZipInfo mode ("unzip -Z" for usage).

  -p  extract files to pipe, no messages     -l  list files (short format)
  -f  freshen existing files, create none    -t  test compressed archive data
  -u  update files, create if necessary      -z  display archive comment only
  -v  list verbosely/show version info       -T  timestamp archive to latest
  -x  exclude files that follow (in xlist)   -d  extract files into exdir
modifiers:
  -n  never overwrite existing files         -q  quiet mode (-qq => quieter)
  -o  overwrite files WITHOUT prompting      -a  auto-convert any text files
  -j  junk paths (do not make directories)   -aa treat ALL files as text
  -U  use escapes for all non-ASCII Unicode  -UU ignore any Unicode fields
  -C  match filenames case-insensitively     -L  make (some) names lowercase
  -X  restore UID/GID info                   -V  retain VMS version numbers
  -K  keep setuid/setgid/tacky permissions   -M  pipe through "more" pager
See "unzip -hh" or unzip.txt for more help.  Examples:
  unzip data1 -x joe   => extract all files except joe from zipfile data1.zip
  unzip -p foo | more  => send contents of foo.zip via pipe into program more
  unzip -fo foo ReadMe => quietly replace existing ReadMe if archive file newer
`

type unzipCall struct {
	call *Call
	// How often each letter was given.
	letters  map[byte]int
	info     bool
	archive  string
	words    []string
	excluded []string
	folder   string
	hasDir   bool

	// What the person answered for all that are there already: 'A', 'N' or nothing yet.
	forAll byte
	left   int64
	links  []*unzipLink
	// Made folders, whose time and mode are set when all is in them.
	folders []*unzipFolder
	status  int
}

type unzipFolder struct {
	place string
	entry *zipEntry
}

type unzipLink struct{ place, shown, target string }

func unzipFiles(ctx context.Context, call *Call) int {
	self := &unzipCall{call: call, letters: map[byte]int{}, left: call.Settings.UnpackByteCount}
	if status, ok := self.read(call.Args); !ok {
		return status
	}
	names := []string{self.archive}
	isPattern := strings.ContainsAny(self.archive, "*?[")
	if isPattern {
		if found := self.matching(ctx); found != nil {
			names, isPattern = found, false
		}
	}
	done := 0
	for i, name := range names {
		if 0 < i {
			call.print("\n")
		}
		if self.archive = name; self.run(ctx) < unzipStatusNoZip {
			done += 1
		}
	}
	if isPattern && done == 0 {
		said := call.Stderr
		if self.info && self.isListing() {
			said = call.Stdout
		}
		fmt.Fprint(said, "\nNo zipfiles found.\n")
	}
	if 1 < len(names) {
		fmt.Fprintf(call.Stderr, "\n%d archives were successfully processed.\n", done)
	}
	return self.status
}

// Reads the options, which stand before the archive's name. After it come names, and only -x and -d are more than that.
func (self *unzipCall) read(args []string) (status int, ok bool) {
	call := self.call
	usage := func(text string) (int, bool) {
		if text != "" {
			fmt.Fprintln(call.Stderr, text)
			return unzipStatusUsage, false
		}
		if self.info {
			fmt.Fprint(call.Stderr, zipInfoUsage)
		} else {
			fmt.Fprint(call.Stderr, unzipUsage)
		}
		return unzipStatusUsage, false
	}
	noFolder := "error:  must specify directory to which to extract with -d option"
	at := 0
	for ; at < len(args) && 1 < len(args[at]) && args[at][0] == '-'; at++ {
		word := args[at]
		for i := 1; i < len(word); i++ {
			switch letter := word[i]; {
			case letter == 'Z':
				self.info = true
			case letter == 'd':
				if self.folder, self.hasDir = word[i+1:], true; self.folder == "" {
					if at += 1; at == len(args) {
						return usage(noFolder)
					}
					self.folder = args[at]
				}
				i = len(word)
			case letter == 'x' && !self.info, letter == '-':
			case self.info && strings.IndexByte("12smlhtTzCvM", letter) >= 0, !self.info && strings.IndexByte("pclfutzvnqoajULCXVKM:^WTDbh", letter) >= 0:
				self.letters[letter] += 1
			default:
				return usage("")
			}
		}
	}
	if at == len(args) {
		switch {
		case self.info:
			call.print("%s", zipInfoUsage)
		case 0 < self.letters['v']:
			call.print("%s", unzipVersion)
		case len(args) == 0 || 0 < self.letters['h']:
			call.print("%s", unzipUsage)
		default:
			return usage("")
		}
		return 0, false
	}
	if !self.info && 0 < self.letters['h'] {
		call.print("%s", unzipUsage)
		return 0, false
	}
	self.archive = args[at]
	words := args[at+1:]
	isList, isEnded := false, false
	for i := 0; i < len(words); i++ {
		word := words[i]
		if folder, ok := strings.CutPrefix(word, "-d"); ok && !self.hasDir && !self.info {
			// names may stand after it only where none stand before it
			isEnded = i != 0
			if self.folder, self.hasDir = folder, true; folder == "" {
				if i += 1; i == len(words) {
					return usage(noFolder)
				}
				self.folder = words[i]
			}
			continue
		}
		switch {
		case word == "-x" && !isList:
			isList, isEnded = true, false
		case isEnded:
		case isList:
			self.excluded = append(self.excluded, word)
		default:
			self.words = append(self.words, word)
		}
	}
	return 0, true
}

// The archives that a pattern means, nil for none.
func (self *unzipCall) matching(ctx context.Context) []string {
	call := self.call
	if _, err := call.look(ctx, self.archive, true); err == nil {
		return nil
	}
	folder, last := path.Split(self.archive)
	entries, err := call.Files.ReadDir(ctx, call.Path(folder+"."))
	if err != nil {
		return nil
	}
	matcher, err := globPattern(last)
	if err != nil {
		return nil
	}
	names := []string{}
	for _, entry := range entries {
		if matcher.MatchString(entry.Name()) && !entry.IsDir() {
			names = append(names, folder+entry.Name())
		}
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

func (self *unzipCall) note(status int) { self.status = max(self.status, status) }

func (self *unzipCall) wanted(name string) bool {
	matches := func(pattern string) bool {
		text := name
		if 0 < self.letters['C'] {
			pattern, text = strings.ToLower(pattern), strings.ToLower(name)
		}
		matcher, err := globPattern(pattern)
		return err == nil && matcher.MatchString(text)
	}
	return (len(self.words) == 0 || slices.ContainsFunc(self.words, matches)) && !slices.ContainsFunc(self.excluded, matches)
}

func (self *unzipCall) run(ctx context.Context) int {
	call := self.call
	isTest, isPipe := 0 < self.letters['t'] && !self.info, 0 < self.letters['p']
	quiet := self.letters['q']
	if isPipe {
		quiet = 2
	}
	// a test says everything in one place
	said := call.Stderr
	if isTest {
		said = call.Stdout
	}
	content, name, err := []byte(nil), "", error(nil)
	for _, suffix := range []string{"", ".zip", ".ZIP"} {
		var info fs.FileInfo
		if info, err = call.look(ctx, self.archive+suffix, true); err == nil && !info.IsDir() {
			name = self.archive + suffix
			break
		}
	}
	if name != "" && !strings.HasPrefix(call.Path(name), deviceFolder+"/") {
		var file File
		if file, err = call.openStream(ctx, name, readOnly); err == nil {
			content, err = call.hold(file)
			file.Close()
		}
	}
	program, isTold := "unzip", quiet == 0
	if self.info {
		program, isTold = "zipinfo", self.hasHead()
		if self.isListing() {
			said = call.Stdout
		}
	}
	if name == "" || err != nil {
		self.note(unzipStatusNoZip)
		if isPipe {
			return unzipStatusNoZip
		}
		fmt.Fprintf(said, program+":  cannot find or open %s, %s.zip or %s.ZIP.\n", self.archive, self.archive, self.archive)
		return unzipStatusNoZip
	}
	if isTold {
		call.print("Archive:  %s\n", name)
	}
	archive, err := readZip(content)
	if err != nil {
		if !isTold || self.info {
			fmt.Fprintf(said, "[%s]\n", name)
		}
		fmt.Fprint(said, "  End-of-central-directory signature not found.  Either this file is not\n  a zipfile, or it constitutes one disk of a multi-part archive.  In the\n"+
			"  latter case the central directory and zipfile comment will be found on\n  the last disk(s) of this archive.\n")
		if !isPipe {
			fmt.Fprintf(said, "%s:  cannot find zipfile directory in one of %s or\n%*s.zip, and cannot find %s.ZIP, period.\n", program, self.archive, len(program)+3+len(self.archive), self.archive, self.archive)
		}
		self.note(unzipStatusNoZip)
		return unzipStatusNoZip
	}
	status := self.status
	self.status = 0
	defer func() { self.status = max(status, self.status) }()
	unmatched := []string{}
	for _, word := range self.words {
		if !slices.ContainsFunc(archive.entries, func(entry *zipEntry) bool {
			return (&unzipCall{letters: self.letters, words: []string{word}}).wanted(entry.name)
		}) {
			unmatched = append(unmatched, word)
		}
	}
	sayUnmatched := func() {
		for _, word := range unmatched {
			fmt.Fprintf(call.Stderr, "caution: filename not matched:  %s\n", word)
		}
	}
	sayBefore := func() {
		if 0 < archive.before {
			fmt.Fprintf(said, "warning [%s]:  %d extra bytes at beginning or within zipfile\n  (attempting to process anyway)\n", name, archive.before)
			self.note(unzipStatusWarning)
		}
	}
	if self.info {
		if self.hasHead() {
			call.print("Zip file size: %d bytes, number of entries: %d\n", archive.size, len(archive.entries))
		}
		sayBefore()
		self.describe(archive)
		sayUnmatched()
		return self.status
	}
	sayBefore()
	if archive.comment != "" && (quiet == 0 || 0 < self.letters['z']) {
		call.print("%s\n", strings.ReplaceAll(archive.comment, "\r\n", "\n"))
	}
	if 0 < self.letters['z'] {
		return self.status
	}
	if len(archive.entries) == 0 {
		fmt.Fprintf(said, "warning [%s]:  zipfile is empty\n", name)
		self.note(unzipStatusWarning)
		return self.status
	}
	entries, found := []*zipEntry{}, false
	for _, entry := range archive.entries {
		if self.wanted(entry.name) {
			entries, found = append(entries, entry), true
		}
	}
	if 0 < self.letters['l'] || 0 < self.letters['v'] {
		self.list(entries, quiet)
		if !found && 0 < len(unmatched) {
			self.note(unzipStatusNoMatch)
		}
		return self.status
	}
	self.unpackAll(ctx, name, entries, isTest, isPipe, quiet)
	if sayUnmatched(); 0 < len(unmatched) {
		self.note(unzipStatusNoMatch)
	}
	return self.status
}

func plural(count int, word string) string {
	if count == 1 {
		return "1 " + word
	}
	return strconv.Itoa(count) + " " + word + "s"
}

func (self *unzipCall) list(entries []*zipEntry, quiet int) {
	call, long := self.call, 0 < self.letters['v']
	if quiet < 2 {
		if long {
			call.print(" Length   Method    Size  Cmpr    Date    Time   CRC-32   Name\n--------  ------  ------- ---- ---------- ----- --------  ----\n")
		} else {
			call.print("  Length      Date    Time    Name\n---------  ---------- -----   ----\n")
		}
	}
	plain, packed := int64(0), int64(0)
	for _, entry := range entries {
		size, packedSize := int64(entry.plain), int64(len(entry.packed))
		plain, packed = plain+size, packed+packedSize
		when, name := entry.changed.In(call.zone()).Format("2006-01-02 15:04"), self.shownName(entry.name)
		if long {
			call.print("%8d  %-6s %8d %3d%% %s %08x  %s\n", size, entry.methodName(false), packedSize, savedPercent(size, packedSize), when, entry.sum, name)
		} else {
			call.print("%9d  %s   %s\n", size, when, name)
		}
	}
	if 2 <= quiet {
		return
	}
	if long {
		call.print("--------          -------  ---                            -------\n%8d         %8d %3d%%                            %s\n", plain, packed, savedPercent(plain, packed), plural(len(entries), "file"))
	} else {
		call.print("---------                     -------\n%9d                     %s\n", plain, plural(len(entries), "file"))
	}
}

func (self *zipEntry) methodName(short bool) string {
	letter := "NXFS"[self.flags>>1&3 : self.flags>>1&3+1]
	switch {
	case self.method == zipStored && short:
		return "stor"
	case self.method == zipStored:
		return "Stored"
	case self.method == zipDeflated && short:
		if letter == "S" {
			letter = "F"
		}
		return "def" + letter
	case self.method == zipDeflated:
		if letter == "S" {
			letter = "F"
		}
		return "Defl:" + letter
	case short:
		return fmt.Sprintf("u%03d", self.method)
	}
	return fmt.Sprintf("Unk:%03d", self.method)
}

// A name as it is shown: what can't be seen as a question mark.
func (self *unzipCall) shownName(name string) string {
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return '?'
		}
		return c
	}, name)
}

// Whether zipinfo tells of each entry in a line of its own, and whether it begins with the archive's size.
func (self *unzipCall) isListing() bool {
	letters := self.letters
	return letters['1'] == 0 && letters['2'] == 0 && (0 < letters['s'] || 0 < letters['m'] || 0 < letters['l'] || 0 < len(self.words) || letters['h'] == 0 && letters['t'] == 0)
}

func (self *unzipCall) hasHead() bool {
	return self.letters['1'] == 0 && (0 < self.letters['h'] || self.isListing() && len(self.words) == 0)
}

// zipinfo, which unzip is with -Z.
func (self *unzipCall) describe(archive *zipArchive) {
	call, letters := self.call, self.letters
	entries := []*zipEntry{}
	for _, entry := range archive.entries {
		if self.wanted(entry.name) {
			entries = append(entries, entry)
		}
	}
	if len(entries) == 0 && 0 < len(self.words) {
		self.note(unzipStatusNoMatch)
	}
	if 0 < letters['v'] {
		call.Fail("-Zv isn't supported here; -Zl and -Zm tell the most")
		self.note(unzipStatusUsage)
		return
	}
	if 0 < letters['1'] || 0 < letters['2'] {
		for _, entry := range entries {
			call.print("%s\n", self.shownName(entry.name))
		}
		return
	}
	if 0 < letters['z'] && archive.comment != "" {
		call.print("%s\n", archive.comment)
	}
	plain, packed := int64(0), int64(0)
	for _, entry := range entries {
		size, packedSize := int64(entry.plain), int64(len(entry.packed))
		plain, packed = plain+size, packed+packedSize
		if !self.isListing() {
			continue
		}
		system, kind, extra := "fat", "b", "-"
		if entry.madeBy>>8 == 3 {
			system = "unx"
		}
		if entry.inner&1 != 0 {
			kind = "t"
		}
		if entry.flags&1 != 0 {
			kind = strings.ToUpper(kind)
		}
		switch {
		case 0 < len(entry.central) && entry.flags&8 != 0:
			extra = "X"
		case 0 < len(entry.central):
			extra = "x"
		case entry.flags&8 != 0:
			extra = "l"
		}
		middle := ""
		if 0 < letters['l'] {
			middle = fmt.Sprintf(" %8d", packedSize)
		} else if 0 < letters['m'] {
			middle = fmt.Sprintf(" %2d%%", savedPercent(size, packedSize))
		}
		layout := "06-Jan-02 15:04"
		if 0 < letters['T'] {
			layout = "20060102.150405"
		}
		call.print("%s  %d.%d %s %8d %s%s%s %s %s %s\n", modeText(entry.mode()), entry.madeBy&0xff/10, entry.madeBy&0xff%10, system, size, kind, extra, middle, entry.methodName(true),
			entry.changed.In(call.zone()).Format(layout), self.shownName(entry.name))
	}
	if 0 < letters['t'] || self.isListing() && len(self.words) == 0 {
		ratio := 0.0
		if plain != 0 {
			ratio = float64((2000*(plain-packed)/plain+1)/2) / 10
		}
		call.print("%s, %d bytes uncompressed, %d bytes compressed:  %.1f%%\n", plural(len(entries), "file"), plain, packed, ratio)
	}
}

func (self *unzipCall) unpackAll(ctx context.Context, archive string, entries []*zipEntry, isTest bool, isPipe bool, quiet int) {
	call, folder := self.call, self.folder
	if self.hasDir && !isTest && !isPipe && self.letters['c'] == 0 && 0 < len(entries) {
		info, err := call.look(ctx, folder, true)
		if err == nil && !info.IsDir() {
			err = fs.ErrExist
		} else if errors.Is(err, fs.ErrNotExist) {
			// the last part alone is made
			err = call.makeFolder(ctx, strings.TrimRight(folder, "/"))
		}
		if err != nil {
			fmt.Fprintf(call.Stderr, "checkdir:  cannot create extraction directory: %s\n           %s\n", folder, errorText(err))
			self.note(unzipStatusError)
			return
		}
	}
	isBroken := false
	for _, entry := range entries {
		if ctx.Err() != nil {
			self.note(unzipStatusNoZip)
			return
		}
		switch {
		case isTest:
			if !self.test(ctx, entry, quiet) {
				isBroken = true
			}
		case isPipe || 0 < self.letters['c']:
			self.print(ctx, entry, isPipe, quiet)
		default:
			if !self.extract(ctx, entry, folder, quiet) {
				return
			}
		}
	}
	if isTest && quiet < 2 {
		switch {
		case isBroken:
			call.print("At least one error was detected in %s.\n", archive)
		case 0 < len(self.words) || 0 < len(self.excluded):
			call.print("No errors detected in %s for the %s tested.\n", archive, plural(len(entries), "file"))
		default:
			call.print("No errors detected in compressed data of %s.\n", archive)
		}
	}
	for _, made := range slices.Backward(self.folders) {
		self.setAttributes(ctx, made.place, made.entry)
	}
	self.folders = nil
	if len(self.links) == 0 {
		return
	}
	// links are made last, so that nothing is put through one
	if quiet == 0 {
		call.print("finishing deferred symbolic links:\n")
	}
	for _, link := range self.links {
		if quiet == 0 {
			call.print("  %-22s -> %s\n", link.shown, link.target)
		}
		if err := call.Files.Symlink(ctx, link.target, call.Path(link.place)); err != nil {
			fmt.Fprintf(call.Stderr, "symlink error: %s\n", errorText(err))
			self.note(unzipStatusWarning)
		}
	}
	self.links = nil
}

func (self *unzipCall) test(ctx context.Context, entry *zipEntry, quiet int) bool {
	call := self.call
	sum, byteCount, err := entry.unpack(ctx, io.Discard, self.left)
	self.left -= byteCount
	line := fmt.Sprintf("    testing: %-22s  ", self.shownName(entry.name))
	switch {
	case err != nil:
		call.print("%s %s\n", line, errorText(err))
	case sum != entry.sum:
		call.print("%s bad CRC %08x  (should be %08x)\n", line, sum, entry.sum)
	default:
		if quiet == 0 {
			call.print("%s OK\n", line)
		}
		return true
	}
	self.note(unzipStatusError)
	return false
}

func (self *unzipCall) print(ctx context.Context, entry *zipEntry, isPipe bool, quiet int) {
	call := self.call
	if entry.isFolder() {
		return
	}
	if !isPipe && quiet == 0 {
		call.print("%s: %-22s  \n", entry.verb(), self.shownName(entry.name))
	}
	sum, byteCount, err := entry.unpack(ctx, struct{ io.Writer }{call.Stdout}, self.left)
	if self.left -= byteCount; err != nil && !isPipeClosed(err) {
		fmt.Fprintf(call.Stderr, "  error:  %s\n", errorText(err))
		self.note(unzipStatusError)
	} else if err == nil && sum != entry.sum {
		fmt.Fprintf(call.Stderr, " bad CRC %08x  (should be %08x)\n", sum, entry.sum)
		self.note(unzipStatusError)
	}
	if !isPipe && quiet == 0 {
		call.print("\n")
	}
}

func (self *zipEntry) verb() string {
	if self.method == zipStored {
		return " extracting"
	}
	return "  inflating"
}

// Puts one entry where it belongs. false ends the whole.
func (self *unzipCall) extract(ctx context.Context, entry *zipEntry, folder string, quiet int) bool {
	call, name := self.call, entry.name
	parts, isUp := []string{}, false
	for part := range strings.SplitSeq(strings.TrimSuffix(name, "/"), "/") {
		if part == ".." {
			isUp = true
		} else if part != "" && part != "." {
			parts = append(parts, strings.ReplaceAll(part, "\x00", "?"))
		}
	}
	if isUp {
		call.print("warning:  skipped \"../\" path component(s) in %s\n", self.shownName(name))
		self.note(unzipStatusWarning)
	}
	if strings.HasPrefix(name, "/") {
		call.print("warning:  stripped absolute path spec from %s\n", self.shownName(name))
		self.note(unzipStatusWarning)
	}
	if 0 < self.letters['j'] {
		if entry.isFolder() {
			return true
		}
		parts = parts[max(0, len(parts)-1):]
	}
	if len(parts) == 0 {
		return true
	}
	if 1 < self.letters['L'] || 0 < self.letters['L'] && entry.madeBy>>8 == 0 {
		for i, part := range parts {
			parts[i] = strings.ToLower(part)
		}
	}
	prefix := ""
	if folder != "" {
		prefix = strings.TrimSuffix(folder, "/") + "/"
	}
	place := prefix + strings.Join(parts, "/")
	failMake := func(what string, err error) bool {
		fmt.Fprintf(call.Stderr, "error:  cannot create %s\n        %s\n", self.shownName(what), errorText(err))
		self.note(unzipStatusError)
		return true
	}
	if err := call.unpackTo(ctx, call.Path(prefix+"."), strings.Join(parts, "/"), self.links); err != nil {
		fmt.Fprintf(call.Stderr, "checkdir error:  cannot create %s\n                 %s\n                 unable to process %s.\n", self.shownName(path.Dir(place)), errorText(err), self.shownName(name))
		self.note(unzipStatusError)
		return true
	}
	if entry.isFolder() {
		if info, err := call.Files.Stat(ctx, call.Path(place)); err == nil && info.IsDir() {
			return true
		}
		if self.letters['f'] != 0 {
			return true
		}
		if quiet == 0 {
			call.print("   creating: %s/\n", self.shownName(place))
		}
		if err := call.makeFolder(ctx, place); err != nil {
			return failMake(place, err)
		}
		self.folders = append(self.folders, &unzipFolder{place: place, entry: entry})
		return true
	}
	old, err := call.Files.Lstat(ctx, call.Path(place))
	if 0 < self.letters['f'] && err != nil {
		return true
	}
	if err == nil && (0 < self.letters['f'] || 0 < self.letters['u']) && !old.ModTime().Truncate(time.Second).Before(entry.changed.Truncate(time.Second)) {
		return true
	}
	if err == nil {
		goesOn, renamed := self.mayReplace(ctx, prefix, place)
		if !goesOn {
			return self.status < unzipStatusNoZip
		}
		if renamed != "" {
			place = renamed
		} else if err := call.Files.Remove(ctx, call.Path(place)); err != nil {
			return failMake(place, err)
		}
	}
	if entry.isLink() {
		content := &bytes.Buffer{}
		if _, _, err := entry.unpack(ctx, content, int64(zipCommentMost)); err != nil {
			return failMake(place, err)
		}
		if quiet == 0 {
			call.print("    linking: %-22s  -> %s \n", self.shownName(place), content)
		}
		self.links = append(self.links, &unzipLink{place: place, shown: self.shownName(place), target: content.String()})
		return true
	}
	file, err := call.openStream(ctx, place, writeNew)
	if err != nil {
		self.note(unzipStatusDisk)
		return failMake(place, err)
	}
	label := ""
	writer := io.Writer(struct{ io.Writer }{file})
	if 0 < self.letters['a'] {
		label = "[binary]"
		if entry.inner&1 != 0 || 1 < self.letters['a'] {
			label = "[text]  "
			writer = &textWriter{writer: file}
		}
	}
	if quiet == 0 {
		call.print("%s: %-22s  %s\n", entry.verb(), self.shownName(place), label)
	}
	sum, byteCount, err := entry.unpack(ctx, writer, self.left)
	self.left -= byteCount
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	switch {
	case err != nil:
		fmt.Fprintf(call.Stderr, "  error:  %s\n", errorText(err))
		self.note(unzipStatusError)
	case sum != entry.sum:
		fmt.Fprintf(call.Stderr, " bad CRC %08x  (should be %08x)\n", sum, entry.sum)
		self.note(unzipStatusError)
	}
	self.setAttributes(ctx, place, entry)
	return true
}

// The mode is the one that was packed, whatever umask is.
func (self *unzipCall) setAttributes(ctx context.Context, place string, entry *zipEntry) {
	if mode, info := entry.mode().Perm(), entry.mode(); info.IsDir() && mode != 0o755 || !info.IsDir() && mode != 0o644 || self.call.hasMask() {
		_ = self.call.setModeOf(ctx, place, mode)
	}
	_ = self.call.Files.SetTime(ctx, self.call.Path(place), entry.changed)
}

// Asks about a file that is there already, where no option and no answer has settled it. renamed is another name for
// the new one.
func (self *unzipCall) mayReplace(ctx context.Context, prefix string, place string) (goesOn bool, renamed string) {
	call := self.call
	if 0 < self.letters['n'] || self.forAll == 'N' {
		return false, ""
	}
	if 0 < self.letters['o'] || self.forAll == 'A' {
		return true, ""
	}
	for {
		fmt.Fprintf(call.Stderr, "replace %s? [y]es, [n]o, [A]ll, [N]one, [r]ename: ", self.shownName(place))
		line, ok := call.answerLine()
		if !ok {
			fmt.Fprint(call.Stderr, " NULL\n(EOF or read error, treating as \"[N]one\" ...)\n")
			self.forAll = 'N'
			self.note(unzipStatusWarning)
			return false, ""
		}
		switch (line + "\n")[0] {
		case 'y', 'Y':
			return true, ""
		case 'n':
			return false, ""
		case 'A':
			self.forAll = 'A'
			return true, ""
		case 'N':
			self.forAll = 'N'
			return false, ""
		case 'r', 'R':
			for renamed == "" {
				fmt.Fprint(call.Stderr, "new name: ")
				if renamed, ok = call.answerLine(); !ok {
					return false, ""
				}
			}
			if renamed = prefix + renamed; self.isFree(ctx, renamed) {
				return true, renamed
			}
			place = renamed
			renamed = ""
			continue
		}
		fmt.Fprintf(call.Stderr, "error:  invalid response [%s]\n", strings.TrimSuffix((line + "\n")[:max(1, len(line))], "\n"))
	}
}

func (self *unzipCall) isFree(ctx context.Context, name string) bool {
	_, err := self.call.look(ctx, name, false)
	return errors.Is(err, fs.ErrNotExist)
}

// Writes a text with this system's ends of lines.
type textWriter struct {
	writer   io.Writer
	returned bool
}

func (self *textWriter) Write(data []byte) (int, error) {
	out := make([]byte, 0, len(data)+1)
	for _, c := range data {
		if self.returned {
			// alone it ends a line too
			out = append(out, '\n')
			if self.returned = false; c == '\n' {
				continue
			}
		}
		if c == '\r' {
			self.returned = true
			continue
		}
		out = append(out, c)
	}
	if _, err := self.writer.Write(out); err != nil {
		return 0, err
	}
	return len(data), nil
}
