package bash

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Commands for packed files: gzip and its kin, tar, zip and unzip.
var packCommands = map[string]Command{
	"gzip": gzipFiles,
	"gunzip": func(ctx context.Context, call *Call) int {
		call.Args = append([]string{"-d"}, call.Args...)
		return gzipFiles(ctx, call)
	},
	"zcat": func(ctx context.Context, call *Call) int {
		call.Args = append([]string{"-cd"}, call.Args...)
		return gzipFiles(ctx, call)
	},
	"tar":   tarFiles,
	"zip":   zipFiles,
	"unzip": unzipFiles,
}

func validUtf8(text []byte) bool {
	// the last character may be cut
	for cut := range utf8.UTFMax {
		if cut <= len(text) && utf8.Valid(text[:len(text)-cut]) {
			return true
		}
	}
	return false
}

func validJson(text []byte) bool { return json.Valid(text) }

// Holds what a packed file may become: a small one can hold a very large one.
type unpackLimit struct {
	reader io.Reader
	left   int64
}

func (self *unpackLimit) Read(data []byte) (int, error) {
	count, err := self.reader.Read(data)
	if self.left -= int64(count); self.left < 0 {
		return 0, errHoldLimit
	}
	return count, err
}

func (self *Call) unpacked(reader io.Reader) io.Reader {
	return &unpackLimit{reader: reader, left: self.Settings.UnpackByteCount}
}

func gzipFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{number: "level", short: "cdfhklnNqrS:tv", long: map[string]string{"stdout": "c", "to-stdout": "c", "decompress": "d", "uncompress": "d", "force": "f",
		"keep": "k", "list": "", "no-name": "n", "name": "N", "quiet": "q", "recursive": "r", "suffix=": "S", "test": "t", "verbose": "v", "fast": "1", "best": "9"}})
	if parsed == nil {
		return status
	}
	level := gzip.DefaultCompression
	if value, err := strconv.Atoi(parsed.value("level", "")); err == nil {
		level = min(value, 9)
	}
	if parsed.has("9") {
		level = gzip.BestCompression
	}
	suffix, names := parsed.value("S", ".gz"), parsed.operands
	unpacks, prints := parsed.has("d", "t"), parsed.has("c") || len(names) == 0
	convert := func(reader io.Reader, writer io.Writer) error {
		if !unpacks {
			packer, err := gzip.NewWriterLevel(writer, level)
			if err != nil {
				return err
			}
			_, err = io.Copy(packer, struct{ io.Reader }{reader})
			return errors.Join(err, packer.Close())
		}
		opened, err := gzip.NewReader(bufio.NewReader(reader))
		if err != nil {
			return errors.New("not in gzip format")
		}
		if parsed.has("t") {
			writer = io.Discard
		}
		_, err = io.Copy(struct{ io.Writer }{writer}, call.unpacked(opened))
		return err
	}
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, name := range names {
		info, err := call.Files.Stat(ctx, call.Path(name))
		if name != "-" && err != nil && unpacks {
			// a name without its ending
			if other, otherErr := call.Files.Stat(ctx, call.Path(name+suffix)); otherErr == nil {
				name, info, err = name+suffix, other, nil
			}
		}
		if name != "-" && err == nil && info.IsDir() {
			fmt.Fprintf(call.Stderr, "%s: %s is a directory -- ignored\n", call.Name, name)
			status = 2
			continue
		}
		reader, err := call.openInput(ctx, name)
		if err != nil {
			status = call.Fail("%s: %s", name, errorText(err))
			continue
		}
		if prints || parsed.has("t") || name == "-" {
			err = convert(reader, call.Stdout)
			reader.Close()
			if err != nil && !isPipeClosed(err) {
				fmt.Fprintf(call.Stderr, "\n%s: %s: %s\n", call.Name, map[bool]string{true: "stdin", false: name}[name == "-"], errorText(err))
				status = 1
			}
			continue
		}
		target := name + suffix
		if unpacks {
			switch {
			case strings.HasSuffix(name, suffix):
				target = strings.TrimSuffix(name, suffix)
			case strings.HasSuffix(name, ".tgz"):
				target = strings.TrimSuffix(name, ".tgz") + ".tar"
			default:
				reader.Close()
				call.Fail("%s: unknown suffix -- ignored", name)
				status = 2
				continue
			}
		} else if strings.HasSuffix(name, suffix) {
			reader.Close()
			call.Fail("%s already has %s suffix -- unchanged", name, suffix)
			continue
		}
		if _, err := call.Files.Lstat(ctx, call.Path(target)); err == nil && !parsed.has("f") {
			reader.Close()
			call.Fail("%s already exists;\tnot overwritten", target)
			status = 2
			continue
		}
		file, err := call.Files.Open(ctx, call.Path(target), writeNew)
		if err == nil {
			err = errors.Join(convert(reader, file), file.Close())
		}
		reader.Close()
		if err != nil {
			// half a file is no file
			_ = call.Files.Remove(ctx, call.Path(target))
			fmt.Fprintf(call.Stderr, "\n%s: %s: %s\n", call.Name, name, errorText(err))
			status = 1
			continue
		}
		_ = call.Files.SetTime(ctx, call.Path(target), info.ModTime())
		if !parsed.has("k") {
			if err := call.Files.Remove(ctx, call.Path(name)); err != nil {
				status = call.Fail("%s: %s", name, errorText(err))
			}
		}
	}
	return status
}

// A name inside a packed file as a path below where it is put. One that leads out of there is refused.
func packedName(name string, strip int) (string, bool) {
	if strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return "", false
	}
	parts := slices.DeleteFunc(strings.Split(name, "/"), func(part string) bool { return part == "" || part == "." })
	if slices.Contains(parts, "..") {
		return "", false
	}
	if len(parts) <= strip {
		return "", true
	}
	return strings.Join(parts[strip:], "/"), true
}

// Opens what a packed file puts below a folder. A link that was unpacked before may not lead a later file elsewhere, so
// that every folder on the way has to be one itself.
func (self *Call) unpackTo(ctx context.Context, folder string, name string) error {
	place := folder
	for _, part := range strings.Split(path.Dir(name), "/") {
		if part == "." {
			continue
		}
		place = path.Join(place, part)
		info, err := self.Files.Lstat(ctx, place)
		if errors.Is(err, fs.ErrNotExist) {
			err = self.Files.Mkdir(ctx, place)
		} else if err == nil && !info.IsDir() {
			err = pathError("open", place, ErrNotDirectory)
		}
		if err != nil {
			return err
		}
	}
	if info, err := self.Files.Lstat(ctx, path.Join(folder, name)); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return self.Files.Remove(ctx, path.Join(folder, name))
	}
	return nil
}

func tarFiles(ctx context.Context, call *Call) int {
	// the first word may be letters without a dash
	if 0 < len(call.Args) && call.Args[0] != "" && !strings.HasPrefix(call.Args[0], "-") {
		letters, rest, words := call.Args[0], call.Args[1:], []string{}
		for _, letter := range letters {
			words = append(words, "-"+string(letter))
			if strings.ContainsRune("fCTX", letter) && 0 < len(rest) {
				words, rest = append(words, rest[0]), rest[1:]
			}
		}
		call.Args = append(words, rest...)
	}
	parsed, status := call.options(optionSpec{usage: 2, short: "acxtzjJf:vC:OkpPT:X:hmo", long: map[string]string{"create": "c", "extract": "x", "get": "x", "list": "t", "gzip": "z", "gunzip": "z",
		"bzip2": "j", "xz": "J", "zstd": "J", "file=": "f", "verbose": "v", "directory=": "C", "to-stdout": "O", "keep-old-files": "k", "exclude=": "exclude", "exclude-from=": "X", "files-from=": "T",
		"strip-components=": "strip", "dereference": "h", "auto-compress": "a", "touch": "m", "no-same-owner": "o", "no-same-permissions": "o", "preserve-permissions": "p", "absolute-names": "P",
		"owner=": "o", "group=": "o", "mtime=": "mtime", "sort=": "o", "numeric-owner": "o", "wildcards": "o", "transform=": "", "append": "", "update": "", "diff": ""}})
	if parsed == nil {
		return status
	}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 2
	}
	mode := parsed.last("c", "x", "t")
	if mode == "" {
		return fail("You must specify one of the '-Acdtrux', '--delete' or '--test-label' options")
	}
	if parsed.has("J") {
		return fail("xz and zstd aren't supported here")
	}
	archive := parsed.value("f", "-")
	strip, err := strconv.Atoi(parsed.value("strip", "0"))
	if err != nil || strip < 0 {
		return fail("%s: Invalid number of elements", parsed.value("strip", ""))
	}
	excluded := []string{}
	for _, given := range parsed.given {
		switch given.name {
		case "exclude":
			excluded = append(excluded, strings.TrimSuffix(given.value, "/"))
		case "X":
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				return fail("%s: Cannot open: %s", given.value, errorText(err))
			}
			excluded = append(excluded, strings.Fields(content)...)
		}
	}
	isExcluded := func(name string) bool {
		return slices.ContainsFunc(excluded, func(pattern string) bool {
			matcher, err := globPattern(pattern)
			if err != nil {
				return false
			}
			// a pattern may name any tail of a path, from one of its parts on
			for rest := strings.TrimSuffix(name, "/"); ; {
				if matcher.MatchString(rest) {
					return true
				}
				_, after, ok := strings.Cut(rest, "/")
				if !ok {
					return false
				}
				rest = after
			}
		})
	}
	folder, words := call.Dir, parsed.operands
	if parsed.has("C") {
		folder = call.Path(parsed.value("C", ""))
		if info, err := call.Files.Stat(ctx, folder); err != nil || !info.IsDir() {
			fmt.Fprintf(call.Stderr, "tar: %s: Cannot open: %s\ntar: Error is not recoverable: exiting now\n", parsed.value("C", ""), errorText(cmp.Or(err, ErrNotDirectory)))
			return 2
		}
	}
	if parsed.has("T") {
		content, err := call.scriptFile(ctx, parsed.value("T", ""))
		if err != nil {
			return fail("%s: Cannot open: %s", parsed.value("T", ""), errorText(err))
		}
		for _, line := range strings.Split(content, "\n") {
			if line != "" {
				words = append(words, line)
			}
		}
	}
	if mode == "c" {
		if len(words) == 0 {
			return fail("Cowardly refusing to create an empty archive")
		}
		return call.tarCreate(ctx, parsed, archive, folder, words, isExcluded)
	}
	reader, err := call.openInput(ctx, archive)
	if err != nil {
		fmt.Fprintf(call.Stderr, "tar: %s: Cannot open: %s\ntar: Error is not recoverable: exiting now\n", archive, errorText(err))
		return 2
	}
	defer reader.Close()
	buffered := bufio.NewReader(reader)
	var plain io.Reader = buffered
	if head, _ := buffered.Peek(3); bytes.HasPrefix(head, []byte{0x1f, 0x8b}) {
		opened, err := gzip.NewReader(buffered)
		if err != nil {
			return fail("This does not look like a tar archive")
		}
		plain = opened
	} else if string(head) == "BZh" {
		plain = bzip2.NewReader(buffered)
	}
	opened := tar.NewReader(call.unpacked(plain))
	wanted := func(name string) bool {
		return len(words) == 0 || slices.ContainsFunc(words, func(word string) bool {
			word = strings.TrimSuffix(word, "/")
			matched, _ := path.Match(word, strings.TrimSuffix(name, "/"))
			return matched || strings.TrimSuffix(name, "/") == word || strings.HasPrefix(name, word+"/")
		})
	}
	seen := map[string]bool{}
	for {
		header, err := opened.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintf(call.Stderr, "tar: %s\ntar: Exiting with failure status due to previous errors\n", map[bool]string{true: "This does not look like a tar archive", false: errorText(err)}[errors.Is(err, tar.ErrHeader) || errors.Is(err, io.ErrUnexpectedEOF)])
			return 2
		}
		if ctx.Err() != nil {
			return 2
		}
		if !wanted(header.Name) || isExcluded(header.Name) {
			continue
		}
		for _, word := range words {
			if word = strings.TrimSuffix(word, "/"); strings.TrimSuffix(header.Name, "/") == word || strings.HasPrefix(header.Name, word+"/") {
				seen[word] = true
			}
		}
		if mode == "t" {
			call.print("%s\n", tarLine(call, header, parsed.has("v")))
			continue
		}
		if parsed.has("O") {
			if header.Typeflag == tar.TypeReg {
				if _, err := io.Copy(struct{ io.Writer }{call.Stdout}, opened); err != nil {
					return 2
				}
			}
			continue
		}
		name, safe := packedName(header.Name, strip)
		if !safe {
			call.Fail("%s: Member name contains '..'", header.Name)
			status = 2
			continue
		}
		if name == "" {
			continue
		}
		if parsed.has("v") {
			call.print("%s\n", header.Name)
		}
		if err := call.tarExtract(ctx, header, opened, folder, name, strip, parsed); err != nil {
			call.Fail("%s: Cannot open: %s", header.Name, errorText(err))
			status = 2
		}
	}
	for _, word := range words {
		if word = strings.TrimSuffix(word, "/"); !seen[word] && !strings.ContainsAny(word, "*?[") {
			call.Fail("%s: Not found in archive", word)
			status = 2
		}
	}
	if status != 0 {
		call.Fail("Exiting with failure status due to previous errors")
	}
	return status
}

func tarLine(call *Call, header *tar.Header, long bool) string {
	if !long {
		return header.Name
	}
	owner := fmt.Sprintf("%s/%s", cmp.Or(header.Uname, strconv.Itoa(header.Uid)), cmp.Or(header.Gname, strconv.Itoa(header.Gid)))
	size := strconv.FormatInt(header.Size, 10)
	line := fmt.Sprintf("%s %s %*s %s %s", modeText(header.FileInfo().Mode()), owner, max(0, 18-len(owner)), size, header.ModTime.In(call.zone()).Format("2006-01-02 15:04"), header.Name)
	if header.Typeflag == tar.TypeSymlink {
		line += " -> " + header.Linkname
	}
	return line
}

func (self *Call) tarExtract(ctx context.Context, header *tar.Header, content io.Reader, folder string, name string, strip int, parsed *options) error {
	if err := self.unpackTo(ctx, folder, name); err != nil {
		return err
	}
	place := path.Join(folder, name)
	switch header.Typeflag {
	case tar.TypeDir:
		if info, err := self.Files.Stat(ctx, place); err == nil && info.IsDir() {
			return nil
		}
		return self.Files.Mkdir(ctx, place)
	case tar.TypeSymlink:
		// one that leads out of the folder isn't made
		target := path.Join(path.Dir(place), header.Linkname)
		if path.IsAbs(header.Linkname) || target != folder && !strings.HasPrefix(target, strings.TrimSuffix(folder, "/")+"/") {
			return errors.New("a link that leads out of the folder")
		}
		return self.Files.Symlink(ctx, header.Linkname, place)
	case tar.TypeLink:
		source, safe := packedName(header.Linkname, strip)
		if !safe || source == "" {
			return errors.New("a link that leads out of the folder")
		}
		return self.copyContent(ctx, path.Join(folder, source), place)
	case tar.TypeReg:
	default:
		return ErrUnsupported
	}
	if _, err := self.Files.Lstat(ctx, place); err == nil && parsed.has("k") {
		return fs.ErrExist
	}
	file, err := self.Files.Open(ctx, place, writeNew)
	if err != nil {
		return err
	}
	_, err = io.Copy(struct{ io.Writer }{file}, content)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if !parsed.has("m") {
		_ = self.Files.SetTime(ctx, place, header.ModTime)
	}
	return nil
}

func (self *Call) tarCreate(ctx context.Context, parsed *options, archive string, folder string, words []string, isExcluded func(name string) bool) int {
	target := io.Writer(self.Stdout)
	var file File
	if archive != "-" {
		opened, err := self.Files.Open(ctx, self.Path(archive), writeNew)
		if err != nil {
			fmt.Fprintf(self.Stderr, "tar: %s: Cannot open: %s\ntar: Error is not recoverable: exiting now\n", archive, errorText(err))
			return 2
		}
		file, target = opened, opened
	}
	var packer *gzip.Writer
	named := parsed.has("a") && (strings.HasSuffix(archive, ".gz") || strings.HasSuffix(archive, ".tgz"))
	if parsed.has("j") {
		self.Fail("bzip2 can only be read here; use -z")
		return 2
	}
	if parsed.has("z") || named {
		packer = gzip.NewWriter(target)
		target = packer
	}
	writer, status := tar.NewWriter(target), 0
	inner := *self
	inner.Dir = folder
	listing := self.Stdout
	if archive == "-" {
		listing = self.Stderr
	}
	stripped := false
	for _, word := range words {
		err := inner.walk(ctx, word, parsed.has("h"), func(name string, info fs.FileInfo, _ int) error {
			stored := name
			if !parsed.has("P") {
				if trimmed := strings.TrimLeft(stored, "/"); trimmed != stored {
					if stored = trimmed; !stripped {
						self.Fail("Removing leading `/' from member names")
						stripped = true
					}
				}
			}
			if stored == "" {
				return nil
			}
			if isExcluded(stored) {
				if info.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if archive != "-" && inner.Path(name) == self.Path(archive) {
				self.Fail("%s: archive cannot contain itself; not dumped", name)
				return nil
			}
			link := ""
			if info.Mode()&fs.ModeSymlink != 0 {
				link, _ = self.Files.Readlink(ctx, inner.Path(name))
			}
			header := &tar.Header{Name: strings.TrimSuffix(stored, "/"), Mode: int64(info.Mode().Perm()), ModTime: info.ModTime().Truncate(time.Second), Uid: 1000, Gid: 1000, Uname: self.shell.user, Gname: self.shell.user}
			switch {
			case info.IsDir():
				header.Typeflag, header.Name = tar.TypeDir, header.Name+"/"
			case link != "":
				header.Typeflag, header.Linkname = tar.TypeSymlink, link
			case !info.Mode().IsRegular():
				return nil
			default:
				header.Typeflag, header.Size = tar.TypeReg, info.Size()
			}
			if parsed.has("v") {
				fmt.Fprintf(listing, "%s\n", header.Name)
			}
			if header.Typeflag != tar.TypeReg {
				return writer.WriteHeader(header)
			}
			reader, err := inner.openInput(ctx, name)
			if err != nil {
				self.Fail("%s: Cannot open: %s", name, errorText(err))
				status = 2
				return nil
			}
			defer reader.Close()
			if err := writer.WriteHeader(header); err != nil {
				return err
			}
			_, err = io.CopyN(writer, reader, header.Size)
			return err
		}, nil)
		if err != nil {
			self.Fail("%s: Cannot stat: %s", word, errorText(err))
			status = 2
		}
	}
	err := writer.Close()
	if packer != nil {
		err = errors.Join(err, packer.Close())
	}
	if file != nil {
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		self.Fail("%s: Cannot write: %s", archive, errorText(err))
		return 2
	}
	if status != 0 {
		self.Fail("Exiting with failure status due to previous errors")
	}
	return status
}

func zipFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 16, number: "level", short: "rqj0x:ui:yD@", long: map[string]string{"recurse-paths": "r", "quiet": "q", "junk-paths": "j", "exclude=": "x", "symlinks": "y"}})
	if parsed == nil {
		return status
	}
	words := parsed.operands
	if len(words) == 0 {
		call.Fail("error: nothing to do")
		return 16
	}
	archive := words[0]
	words = words[1:]
	if archive != "-" && path.Ext(archive) == "" {
		archive += ".zip"
	}
	patterns := []string{}
	if parsed.has("x") {
		// every word after -x is one to leave out, unless a file has that name
		patterns = append(patterns, parsed.value("x", ""))
	}
	if len(words) == 0 {
		fmt.Fprintf(call.Stdout, "\nzip error: Nothing to do! (%s)\n", archive)
		return 12
	}
	held, updated := &bytes.Buffer{}, map[string]bool{}
	writer := zip.NewWriter(held)
	type entry struct {
		name string
		info fs.FileInfo
	}
	entries := []entry{}
	for _, word := range words {
		if _, err := call.Files.Stat(ctx, call.Path(word)); err != nil {
			fmt.Fprintf(call.Stderr, "\tzip warning: name not matched: %s\n", word)
			continue
		}
		err := call.walk(ctx, word, !parsed.has("y"), func(name string, info fs.FileInfo, depth int) error {
			if info.IsDir() && !parsed.has("r") {
				return fs.SkipDir
			}
			stored := strings.TrimLeft(path.Clean(name), "/")
			if parsed.has("j") {
				stored = path.Base(stored)
			}
			if stored == "." || info.IsDir() && parsed.has("j", "D") || call.Path(name) == call.Path(archive) {
				return nil
			}
			if slices.ContainsFunc(patterns, func(pattern string) bool {
				matcher, err := globPattern(pattern)
				return err == nil && matcher.MatchString(stored)
			}) {
				return nil
			}
			entries = append(entries, entry{name: name, info: info})
			updated[stored] = true
			return nil
		}, nil)
		if err != nil {
			call.Fail("%s: %s", word, errorText(err))
			status = 18
		}
	}
	if len(entries) == 0 {
		fmt.Fprintf(call.Stdout, "\nzip error: Nothing to do! (%s)\n", archive)
		return 12
	}
	// an archive that is there keeps its other files
	old := map[string]bool{}
	if archive != "-" {
		if side, err := call.compared(ctx, archive); err == nil {
			opened, err := zip.NewReader(bytes.NewReader(side.content), int64(len(side.content)))
			if err != nil {
				call.Fail("error: Zip file structure invalid (%s)", archive)
				return 3
			}
			for _, file := range opened.File {
				old[strings.TrimSuffix(file.Name, "/")] = true
				if !updated[strings.TrimSuffix(file.Name, "/")] {
					if err := writer.Copy(file); err != nil {
						return call.Fail("%s", errorText(err))
					}
				}
			}
		}
	}
	for _, one := range entries {
		stored := strings.TrimLeft(path.Clean(one.name), "/")
		if parsed.has("j") {
			stored = path.Base(stored)
		}
		header := &zip.FileHeader{Name: stored, Modified: one.info.ModTime().In(call.zone()), Method: zip.Deflate}
		header.SetMode(one.info.Mode())
		content := []byte{}
		if one.info.IsDir() {
			header.Name, header.Method = stored+"/", zip.Store
		} else {
			reader, err := call.openInput(ctx, one.name)
			if err == nil {
				content, err = call.hold(reader)
				reader.Close()
			}
			if err != nil {
				call.Fail("%s: %s", one.name, errorText(err))
				status = 18
				continue
			}
		}
		packed := packedSize(content)
		if len(content) <= packed || parsed.has("0") {
			header.Method, packed = zip.Store, len(content)
		}
		part, err := writer.CreateHeader(header)
		if err == nil {
			_, err = part.Write(content)
		}
		if err != nil {
			return call.Fail("%s", errorText(err))
		}
		if !parsed.has("q") && archive != "-" {
			how := "stored 0%"
			if header.Method == zip.Deflate {
				how = fmt.Sprintf("deflated %d%%", (100*(len(content)-packed)+len(content)/2)/len(content))
			}
			call.print("%s: %s (%s)\n", map[bool]string{true: "updating", false: "  adding"}[old[stored]], header.Name, how)
		}
	}
	if err := writer.Close(); err != nil {
		return call.Fail("%s", errorText(err))
	}
	if archive == "-" {
		_, _ = call.Stdout.Write(held.Bytes())
		return status
	}
	if err := call.writeFile(ctx, archive, held.Bytes()); err != nil {
		call.Fail("error: %s: %s", archive, errorText(err))
		return 15
	}
	return status
}

func packedSize(content []byte) int {
	counter := &byteCounter{}
	packer := gzip.NewWriter(counter)
	_, _ = packer.Write(content)
	_ = packer.Close()
	// without gzip's own head and tail
	return counter.count - 18
}

type byteCounter struct{ count int }

func (self *byteCounter) Write(data []byte) (int, error) {
	self.count += len(data)
	return len(data), nil
}

func unzipFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 10, short: "lpqod:njtvZx:1"})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		call.Fail("missing archive")
		return 10
	}
	archive, words := parsed.operands[0], parsed.operands[1:]
	side, err := call.compared(ctx, archive)
	if errors.Is(err, fs.ErrNotExist) && path.Ext(archive) == "" {
		archive += ".zip"
		side, err = call.compared(ctx, archive)
	}
	if err != nil {
		fmt.Fprintf(call.Stderr, "unzip:  cannot find or open %s\n", archive)
		return 9
	}
	opened, err := zip.NewReader(bytes.NewReader(side.content), int64(len(side.content)))
	if err != nil {
		fmt.Fprintf(call.Stderr, "  End-of-central-directory signature not found in %s\n", archive)
		return 9
	}
	wanted := func(name string) bool {
		matches := func(pattern string) bool {
			matcher, err := globPattern(pattern)
			return err == nil && matcher.MatchString(name)
		}
		if parsed.has("x") && matches(parsed.value("x", "")) {
			return false
		}
		return len(words) == 0 || slices.ContainsFunc(words, matches)
	}
	quiet := parsed.has("q", "p")
	if !quiet && !parsed.has("Z") {
		call.print("Archive:  %s\n", archive)
	}
	if parsed.has("Z", "1") {
		for _, file := range opened.File {
			call.print("%s\n", file.Name)
		}
		return 0
	}
	if parsed.has("l") {
		total, count := uint64(0), 0
		call.print("  Length      Date    Time    Name\n---------  ---------- -----   ----\n")
		for _, file := range opened.File {
			if !wanted(file.Name) {
				continue
			}
			total, count = total+file.UncompressedSize64, count+1
			call.print("%9d  %s   %s\n", file.UncompressedSize64, file.Modified.In(call.zone()).Format("2006-01-02 15:04"), file.Name)
		}
		plural := "files"
		if count == 1 {
			plural = "file"
		}
		call.print("---------                     -------\n%9d                     %d %s\n", total, count, plural)
		return 0
	}
	folder := call.Dir
	if parsed.has("d") {
		folder = call.Path(parsed.value("d", ""))
		call.makeParents(ctx, path.Join(folder, "x"))
	}
	left, found := call.Settings.UnpackByteCount, false
	for _, file := range opened.File {
		if !wanted(file.Name) {
			continue
		}
		if ctx.Err() != nil {
			return 3
		}
		found = true
		name, safe := packedName(file.Name, 0)
		if parsed.has("j") {
			name = path.Base(name)
		}
		if !safe || name == "" {
			call.Fail("%s: a name that leads out of the folder", file.Name)
			status = 2
			continue
		}
		shown := name
		if parsed.has("d") {
			shown = joinName(parsed.value("d", ""), name)
		}
		if strings.HasSuffix(file.Name, "/") {
			if !parsed.has("p", "t", "j") {
				if _, err := call.Files.Stat(ctx, path.Join(folder, name)); err != nil && !quiet {
					call.print("   creating: %s/\n", shown)
				}
				call.makeParents(ctx, path.Join(folder, name, "x"))
			}
			continue
		}
		reader, err := file.Open()
		if err != nil {
			call.Fail("%s: %s", file.Name, errorText(err))
			status = 2
			continue
		}
		limited := &unpackLimit{reader: reader, left: left}
		switch {
		case parsed.has("p"):
			_, err = io.Copy(struct{ io.Writer }{call.Stdout}, limited)
		case parsed.has("t"):
			sum := crc32.NewIEEE()
			if _, err = io.Copy(sum, limited); err == nil && !quiet {
				call.print("    testing: %-22s   OK\n", file.Name)
			}
		default:
			if _, there := call.Files.Lstat(ctx, path.Join(folder, name)); there == nil && !parsed.has("o") {
				reader.Close()
				if parsed.has("n") {
					continue
				}
				// nobody is there to answer unzip's question
				call.Fail("%s is there already; use -o to overwrite it or -n to leave it", shown)
				return 1
			}
			var target File
			if err = call.unpackTo(ctx, folder, name); err == nil {
				if target, err = call.Files.Open(ctx, path.Join(folder, name), writeNew); err == nil {
					_, err = io.Copy(struct{ io.Writer }{target}, limited)
					err = errors.Join(err, target.Close())
				}
			}
			if err == nil {
				_ = call.Files.SetTime(ctx, path.Join(folder, name), file.Modified)
				if !quiet {
					how := "  inflating"
					if file.Method == zip.Store {
						how = " extracting"
					}
					call.print("%s: %-22s  \n", how, shown)
				}
			}
		}
		reader.Close()
		left = limited.left
		if err != nil && !isPipeClosed(err) {
			call.Fail("%s: %s", file.Name, errorText(err))
			status = 2
		}
	}
	if !found && 0 < len(words) {
		fmt.Fprintf(call.Stderr, "caution: filename not matched:  %s\n", words[0])
		return 11
	}
	return status
}
