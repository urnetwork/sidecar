//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// What the rest of §32.4's flags need of a ref past its listing and its files' text: the files -f and --ignore-file
// name, the versions --sort, --max-filesize and -L ask about, and the places links lead to.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io/fs"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// One file's facts at a held head, none of which needs its body.
type RgFileVersion struct {
	ByteCount int64
	// The file is a symbolic link, whose content is where it leads.
	Link bool
	// The signed time of the push that wrote this version.
	TimeMs int64
}

// A reader that can tell files' facts without their bodies, which a search asks for only with the flags that need them.
type rgVersionsSource interface {
	// The files of names at head, without those that are none.
	RgFileVersions(ctx context.Context, ref []byte, refId Id, head uint64, names []string) (map[string]*RgFileVersion, error)
	// When the path was first written.
	RgCreatedTimeMs(ctx context.Context, ref []byte, name string) (int64, error)
}

// Reads the sealed fields of each name's version, a read's worth of paths at a time.
func (self *EvsRepo) RgFileVersions(ctx context.Context, ref []byte, refId Id, head uint64, names []string) (map[string]*RgFileVersion, error) {
	store := newIndexEvsStore(self, ref, false)
	store.searchMetadata = true
	versions := map[string]*RgFileVersion{}
	read := func(batch []string) error {
		result, err := self.read(ctx, refId, batch, 0, false)
		if err != nil {
			return err
		}
		defer result.objects.close()
		if indexHeadOfEvs(result.head).version != head || len(result.replies) != len(batch) {
			return ErrSearchCursorExpired
		}
		if err := self.client.preDecrypt(ctx, self.repoId, refId, nil); err != nil {
			return err
		}
		for index, verified := range result.replies {
			if verified.Entry == nil || verified.Removal != nil || verified.Absent ||
				verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
				continue
			}
			fields, err := store.openFields(ctx, result, verified)
			if err != nil {
				return err
			}
			versions[batch[index]] = &RgFileVersion{
				ByteCount: int64(min(fields.GetSize(), math.MaxInt64)), Link: fields.GetMode() == EvsGitModeSymlink,
				TimeMs: verified.Statement.Push.GetTimeMs(),
			}
		}
		return nil
	}
	for batch := range slices.Chunk(names, DefaultEvsFormatSettings().ReadMaxPathCount) {
		if err := read(batch); err != nil {
			return nil, err
		}
	}
	return versions, nil
}

// The oldest version the path's history tells of.
func (self *EvsRepo) RgCreatedTimeMs(ctx context.Context, ref []byte, name string) (int64, error) {
	history, err := self.History(ctx, &EvsReadArgs{RefName: ref, Path: name})
	if err != nil {
		return 0, err
	}
	if len(history.Versions) == 0 {
		return 0, fs.ErrNotExist
	}
	return history.Versions[len(history.Versions)-1].Time.UnixMilli(), nil
}

// The facts of names, read once a search and kept.
func (self *rgEvsRef) versionsOf(ctx context.Context, names []string) (map[string]*RgFileVersion, error) {
	unread := slices.DeleteFunc(slices.Clone(names), func(name string) bool { _, ok := self.versions[name]; return ok })
	if len(unread) == 0 {
		return self.versions, nil
	}
	source, ok := self.repo.Reader.(rgVersionsSource)
	if !ok {
		return nil, &rgWalkSourceError{cause: errors.New("rg: this ref tells no file's size or time")}
	}
	versions, err := source.RgFileVersions(ctx, self.ref, self.refId, self.head, unread)
	if err != nil {
		return nil, &rgWalkSourceError{cause: harnessEvsError(err)}
	}
	if self.versions == nil {
		self.versions = map[string]*RgFileVersion{}
	}
	for _, name := range unread {
		// a name that is no file is kept as nil, so it is not asked for again
		self.versions[name] = versions[name]
	}
	return self.versions, nil
}

// Whether a file is past --max-filesize, by its sealed size. The next files of its directory are asked about with it.
func (self *rgEvsRef) isPast(ctx context.Context, name string, limit uint64) (bool, error) {
	names := append([]string{name}, self.filesAfter(name, DefaultEvsFormatSettings().ReadMaxPathCount-1)...)
	versions, err := self.versionsOf(ctx, names)
	if err != nil {
		return false, err
	}
	version := versions[name]
	return version != nil && limit < uint64(version.ByteCount), nil
}

// Puts files in the order --sortr or a time asks for. Files of one time stay in their path's order.
func rgSortFiles(ctx context.Context, plan rgWalkPlan, args *rgArgs, files []rgWalkFile) error {
	if args.Sort == rgArgsSortPath {
		slices.SortStableFunc(files, func(a, b rgWalkFile) int {
			return -slices.Compare(strings.Split(a.DisplayPath, "/"), strings.Split(b.DisplayPath, "/"))
		})
		return nil
	}
	namesByRef := map[*rgEvsRef][]string{}
	for _, file := range files {
		ref := plan.roots[file.source].(*rgEvsDirectory).ref
		namesByRef[ref] = append(namesByRef[ref], file.HeldPath)
	}
	type held struct {
		ref  *rgEvsRef
		name string
	}
	times := map[held]int64{}
	for ref, names := range namesByRef {
		if args.Sort == rgArgsSortModified {
			versions, err := ref.versionsOf(ctx, names)
			if err != nil {
				return err
			}
			for _, name := range names {
				if version := versions[name]; version != nil {
					times[held{ref: ref, name: name}] = version.TimeMs
				}
			}
			continue
		}
		source, ok := ref.repo.Reader.(rgVersionsSource)
		if !ok {
			return errors.New("rg: this ref tells no file's size or time")
		}
		for _, name := range names {
			created, err := source.RgCreatedTimeMs(ctx, ref.ref, name)
			if err != nil {
				return harnessEvsError(err)
			}
			times[held{ref: ref, name: name}] = created
		}
	}
	slices.SortStableFunc(files, func(a, b rgWalkFile) int {
		order := cmp.Compare(
			times[held{ref: plan.roots[a.source].(*rgEvsDirectory).ref, name: a.HeldPath}],
			times[held{ref: plan.roots[b.source].(*rgEvsDirectory).ref, name: b.HeldPath}],
		)
		if args.SortReverse {
			return -order
		}
		return order
	})
	return nil
}

// The most links one path may lead through, as systems bound it.
const rgEvsMaxLinkCount = 40

var errRgEvsLinkLeaves = errors.New("rg: the link leads out of this ref")

// Follows a link inside its ref, a component at a time. A place outside the ref, or one this caller may not read, is
// never looked at.
func (self *rgEvsDirectory) resolveLink(ctx context.Context, entry rgWalkEntry, linksFollowed *int) (rgWalkLinkTarget, error) {
	ref := self.ref
	at := self.dir
	follow := func(name string, rest []string) ([]string, error) {
		*linksFollowed += 1
		if rgEvsMaxLinkCount < *linksFollowed {
			return nil, errRgWalkLinkLoop
		}
		target, err := ref.linkTarget(ctx, name)
		if err != nil {
			return nil, err
		}
		if target == "" {
			return nil, fs.ErrNotExist
		}
		if strings.HasPrefix(target, "/") {
			return nil, errRgEvsLinkLeaves
		}
		return append(strings.Split(target, "/"), rest...), nil
	}
	components, err := follow(path.Join(self.dir, entry.name), nil)
	if err != nil {
		return rgWalkLinkTarget{}, err
	}
	for 0 < len(components) {
		component := components[0]
		components = components[1:]
		switch component {
		case "", ".":
			continue
		case "..":
			if at == "." {
				return rgWalkLinkTarget{}, errRgEvsLinkLeaves
			}
			at = path.Dir(at)
			continue
		}
		if err := ref.list(ctx, at); err != nil {
			return rgWalkLinkTarget{}, err
		}
		name := path.Join(at, component)
		held, ok := ref.names[name]
		switch {
		case !ok:
			return rgWalkLinkTarget{}, fs.ErrNotExist
		case held.entry.mode.Type() == fs.ModeSymlink:
			if components, err = follow(name, components); err != nil {
				return rgWalkLinkTarget{}, err
			}
		case held.entry.mode.IsDir():
			at = name
		case len(components) != 0:
			return rgWalkLinkTarget{}, errRgWalkNotDirectory
		default:
			return rgWalkLinkTarget{directory: &rgEvsDirectory{ref: ref, dir: at}, entry: held.entry, release: func() {}}, nil
		}
	}
	return rgWalkLinkTarget{
		directory: &rgEvsDirectory{ref: ref, dir: path.Dir(at)}, entry: rgWalkEntry{name: path.Base(at), mode: fs.ModeDir}, release: func() {},
	}, nil
}

// Where a link leads, by its content, under the same checks as any other file's.
func (self *rgEvsRef) linkTarget(ctx context.Context, name string) (string, error) {
	// as long as systems let a path be
	const maxTargetByteCount = 4096
	if !self.repo.Allow(string(self.ref), name) {
		return "", errRgWalkWithheld
	}
	sink := &rgEvsGuardedBuffer{harnessLimitedBuffer: harnessLimitedBuffer{limit: maxTargetByteCount}, ref: self, path: name}
	info, err := self.repo.Reader.ReadHead(ctx, &EvsReadArgs{RefName: self.ref, Path: name, NoWait: true, MaxByteCount: maxTargetByteCount, Provenance: true}, sink)
	if errors.Is(err, ErrEvsReadTooLarge) || sink.over {
		return "", errRgEvsLinkLeaves
	}
	if err != nil {
		return "", &rgWalkSourceError{cause: harnessEvsError(err)}
	}
	if info == nil || info.RefId != self.refId || info.HeadVersion != self.head {
		return "", &rgWalkSourceError{cause: ErrSearchCursorExpired}
	}
	if !sink.admitted {
		if err := sink.admitEvsContent(ctx, info); err != nil {
			return "", &rgWalkSourceError{cause: err}
		}
	}
	if harnessEvsTrust(info, Id{}) == harnessDesignTrustUntrusted && !self.include {
		self.withheld += 1
		return "", errRgWalkWithheld
	}
	target := sink.buffer.String()
	if !utf8.ValidString(target) || strings.ContainsRune(target, 0) {
		return "", fs.ErrNotExist
	}
	return target, nil
}

// A ref's directories hold no descriptor: the listing is the same one however it is reached.
func (self *rgEvsDirectory) openPathDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	return self.openDirectory(ctx, entry)
}

// Whether both are one directory of one ref, which ends a loop of links.
func (self *rgEvsDirectory) sameDirectory(other rgWalkDirectory) bool {
	directory, ok := other.(*rgEvsDirectory)
	return ok && directory.ref == self.ref && directory.dir == self.dir
}

// The pinned listing cannot change under a walk.
func (self *rgEvsDirectory) verifyEntry(ctx context.Context, entry rgWalkEntry) error {
	return ctx.Err()
}

// The entry's content at the ref, read by its name in this directory.
func (self *rgEvsDirectory) readEntry(ctx context.Context, entry rgWalkEntry, limit int64) ([]byte, error) {
	return self.readFile(ctx, entry.name, limit)
}

// The same read, with the raw bytes it took and whether they were held here.
func (self *rgEvsDirectory) readEntryCounted(ctx context.Context, entry rgWalkEntry, limit int64) (rgWalkRead, error) {
	return self.readFileCounted(ctx, entry.name, limit)
}

// The file's own path in the ref, which a link reaches by another.
func (self *rgEvsDirectory) heldPath(name string) string {
	return path.Join(self.dir, name)
}

// A file's text under -E's label. A byte-order mark of UTF-16 still names the encoding itself, and one of UTF-8 is only
// dropped, unless the label is none, which leaves the mark in the text.
func rgDecodeAs(content []byte, label string) ([]byte, error) {
	switch {
	case label == "none":
		return content, nil
	case label == "" || label == "auto" || harnessRgUTF16Order(content) != nil:
		return harnessRgDecodeText(content)
	}
	named, err := rgEncodingOf(label)
	if err != nil || named == nil {
		return content, err
	}
	return named.NewDecoder().Bytes(bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf}))
}

// A file's text as the search holds it: decoded, and with --null-data NUL and LF in each other's place.
func (self *rgArgs) searchText(content []byte) ([]byte, error) {
	text, err := rgDecodeAs(content, self.Encoding)
	if err == nil && self.NullData {
		text = rgSwapLineEnds(text)
	}
	return text, err
}

// Reads the pattern files of -f into the patterns, each in its place among them, and the files of --ignore-file into
// the walk's rules. False says the search ended here, with its diagnostic out.
func (self *harnessRgTool) loadNamedFiles(ctx context.Context, limits rgArgsSettings, args *rgArgs, options *rgWalkOptions, output *harnessRgOutput) (bool, error) {
	if len(args.PatternFiles) == 0 && (len(args.IgnoreFiles) == 0 || args.NoIgnoreFiles) {
		return true, nil
	}
	ctx, access, err := self.boundAccess(ctx)
	if err != nil {
		return false, err
	}
	read := func(name string, limit int64) ([]byte, bool, error) {
		content, err := self.readNamedFile(ctx, access, args, name, limit)
		var sourceError *rgWalkSourceError
		switch {
		case err == nil:
			return content, true, nil
		case ctx.Err() != nil:
			return nil, false, ctx.Err()
		case errors.As(err, &sourceError) || errors.Is(err, errHarnessDesignNotAllowed):
			return nil, false, err
		case errors.Is(err, fs.ErrNotExist):
			output.diagnostic(true, "rg: ", name, ": No such file or directory (os error 2)\n")
		case errors.Is(err, errRgWalkIsDirectory):
			output.diagnostic(true, "rg: ", name, ": Is a directory (os error 21)\n")
		case errors.Is(err, errRgWalkReadLimit):
			output.diagnostic(true, "rg: ", name, ": more than ", rgByteCountText(limit), "\n")
		case errors.Is(err, errRgWalkWithheld):
			output.diagnostic(true, "rg: ", name, ": withheld, as an untrusted writer's; --ur-untrusted=include reads it, after tainting this run\n")
		default:
			output.diagnostic(true, "rg: ", name, ": ", strings.TrimPrefix(err.Error(), "rg: "), "\n")
		}
		return nil, false, nil
	}
	patterns := []string{}
	taken := 0
	filePatternCount := 0
	for _, file := range args.PatternFiles {
		content, ok, err := read(file.path, int64(limits.MaxArgByteCount))
		if !ok {
			return false, err
		}
		patterns = append(patterns, args.Patterns[taken:file.after]...)
		taken = file.after
		for line := range bytes.Lines(content) {
			line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte{'\n'}), []byte{'\r'})
			filePatternCount += 1
			if !utf8.Valid(line) {
				output.diagnostic(true, "rg: ", file.path, ": pattern given is not valid UTF-8\n")
				return false, nil
			}
			if limits.MaxFilePatternCount < filePatternCount {
				output.diagnostic(true, "rg: ", file.path, ": more than ", strconv.Itoa(limits.MaxFilePatternCount), " patterns\n")
				return false, nil
			}
			patterns = append(patterns, string(line))
		}
	}
	args.Patterns = append(patterns, args.Patterns[taken:]...)
	if args.NoIgnoreFiles {
		return true, nil
	}
	for _, name := range args.IgnoreFiles {
		content, ok, err := read(name, self.search.walk.MaxIgnoreFileByteCount)
		if err != nil {
			return false, err
		}
		if !ok {
			// ripgrep searches on without the file, and says so in its status
			continue
		}
		more := true
		rules, _ := rgWalkIgnoreParse(content, name, true, false, func(issue rgWalkIgnoreIssue) bool {
			more = output.trustedFile().globIssue(true, &issue, "rg: ", name, ": line ", strconv.Itoa(issue.Line), ": ")
			return more
		})
		if !more {
			return false, nil
		}
		// the last named speaks first
		options.Ignores.Files = slices.Insert(options.Ignores.Files, 0, &rgWalkIgnoreRuleFile{patterns: rules})
	}
	return true, nil
}

// One whole file a flag names, in a ref or in the workspace, under the checks of any file of a search.
func (self *harnessRgTool) readNamedFile(ctx context.Context, access *RgAccess, args *rgArgs, name string, limit int64) ([]byte, error) {
	file := &rgArgs{Paths: []string{name}, IncludeUntrusted: args.IncludeUntrusted}
	options := rgWalkOptions{Hidden: true, NoIgnore: true}
	var plan rgWalkPlan
	defer func() { plan.close() }()
	// only a search's own output is fenced and counted
	aside := harnessRgOutput{remaining: math.MaxInt32}
	if _, err := self.bindRoots(ctx, &plan, access, options, file, &SearchQuery{}, &aside); err != nil {
		return nil, err
	}
	var content []byte
	failure := error(fs.ErrNotExist)
	if _, err := plan.walk(ctx, options, self.search.walk, func(file rgWalkFile) bool {
		failure = errRgWalkIsDirectory
		if file.Explicit {
			var read rgWalkRead
			read, failure = file.readCounted(limit)
			content = bytes.Clone(read.content)
		}
		return false
	}, func(issue rgWalkIssue) bool {
		failure = issue.Err
		return false
	}); err != nil {
		return nil, err
	}
	return content, failure
}
