//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// An invocation owns its ref heads and verified directory listings. The
// existing walker controls order, ignores, globs, filters and early stops.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The same verified listing and content reads used by evs_read.
type RgRepoReader interface {
	List(context.Context, *EvsReadArgs) (*EvsListing, error)
	ReadHead(context.Context, *EvsReadArgs, io.Writer) (*EvsFileInfo, error)
}

// One authorized repo. The callback checks the selected ref and each
// current path again, including paths supplied by the stored listing.
type RgRepo struct {
	// Which repo it is, for RgAccess.Places.
	RepoId Id
	Remote EvsRepoRemote
	// The same remote by its network's canonical id (EvsRepoIdUrl), which git takes for it too; empty for none.
	IdUrl  string
	Reader RgRepoReader
	// An authorized marked node requires the private mark before any lookup.
	Private bool
	Allow   func(ref, name string) bool
}

// Caller-specific boundaries. An external harness accepts only evs paths.
type RgAccess struct {
	// The selected daemon or attached session supplies its own spool.
	Redactor *Redactor
	Fence    func(string) string
	Repos    []*RgRepo
	// Reads the paths a caller names and says what the output calls them. Nil takes and shows addresses alone.
	Places *EvsPlaces
	Taint  func(context.Context) error
	Mark   func(context.Context, HarnessMark) error
	// What refuses the whole result, as it was read.
	Secret func([]byte) bool
	// What refuses it as the live check leaves it, nil where Secret already finds every token form. The check marks only
	// ur's own forms where the person keeps no redaction list, and a token it leaves is shown to nobody.
	Shown func([]byte) bool
	Now   time.Time
	// The caller is an app on a phone, as its host says: a phone's read budget on whatever system the app was built for.
	Mobile bool
	// The caller prints on a terminal, where rg's diagnostics have their own output (RgResult.Errors).
	Apart bool
}

// Device read budgets. A zero budget refuses a content search.
type RgReadSettings struct {
	// New bytes in a desktop or enclave call.
	DesktopByteCount int64
	// New bytes in a phone call.
	MobileByteCount int64
	// New bytes in a page worker call.
	PageByteCount int64
	// Largest explicit override as a multiple of the default.
	MaxMultiplier int64
}

// The read policy of §32.4.
func DefaultRgReadSettings() *RgReadSettings {
	return &RgReadSettings{DesktopByteCount: 64 * 1024 * 1024, MobileByteCount: 16 * 1024 * 1024, PageByteCount: 8 * 1024 * 1024, MaxMultiplier: 4}
}

// Select the caller's budget before the first listing or content read.
func (self *RgReadSettings) budget(platform string, requested uint64) (int64, error) {
	limit := self.DesktopByteCount
	switch platform {
	case "android", "ios":
		limit = self.MobileByteCount
	case "js":
		limit = self.PageByteCount
	}
	if limit <= 0 || self.MaxMultiplier <= 0 || requested > uint64(limit*self.MaxMultiplier) {
		return 0, errors.New("rg: read limit exceeds this device's allowance")
	}
	if requested > 0 {
		return int64(requested), nil
	}
	return limit, nil
}

// One entry at a held pin. A missing version never proves coverage.
type rgEvsName struct {
	entry     rgWalkEntry
	version   uint64
	untrusted bool
}

// One ref at one head. A changed head aborts the search before delivery.
type rgEvsRef struct {
	frame  *rgEvsFrame
	repo   *RgRepo
	access *RgAccess
	// what the output calls it
	shown    string
	ref      []byte
	refId    Id
	head     uint64
	listed   map[string][]rgWalkEntry
	names    map[string]rgEvsName
	coverage string
	// The listing is the device's last pin, since its store is away: coverage says from when.
	offline    bool
	filesOnly  bool
	negative   bool
	include    bool
	query      *SearchQuery
	candidates *rgIndexCandidates
	withheld   int
	// The search's own arguments, which say how a file's text is read.
	args *rgArgs
	// The facts of files a flag asked for (versionsOf).
	versions map[string]*RgFileVersion
}

// Directory handles borrow immutable verified rows from the invocation.
type rgEvsDirectory struct {
	ref *rgEvsRef
	dir string
}

// No host path, parent, sidecar index or git control directory is a file.
func rgEvsPathAllowed(name string) bool {
	if !fs.ValidPath(name) || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00\r\n\\") {
		return false
	}
	for component := range strings.SplitSeq(name, "/") {
		if strings.EqualFold(component, ".ur-index") || strings.EqualFold(component, ".git") {
			return false
		}
	}
	return true
}

// Paths with /evs, which names every repo, as each of them.
func (self *RgAccess) expand(paths []string) ([]string, error) {
	if self.Places == nil {
		return paths, nil
	}
	expanded := []string{}
	for _, text := range paths {
		if isEvsPlaceText(text) {
			place, err := self.Places.Place("", text)
			if err != nil {
				return nil, err
			}
			if place.RepoId == (Id{}) {
				for _, repo := range self.Repos {
					if repo != nil && repo.Reader != nil && repo.Allow != nil && repo.Remote.Url != "" && repo.Allow("", "") {
						expanded = append(expanded, self.Places.Path(repo.RepoId, ""))
					}
				}
				continue
			}
		}
		expanded = append(expanded, text)
	}
	return expanded, nil
}

// The repo's address with the path that text means, and what the output calls the repo and the path.
func (self *RgAccess) address(text string) (address string, shownRoot string, shown string, err error) {
	place, err := self.Places.Place("", text)
	if err != nil {
		return "", "", "", err
	}
	root := EvsPlace{RepoId: place.RepoId, Ref: place.Ref}
	for _, repo := range self.Repos {
		if repo == nil || repo.RepoId != place.RepoId {
			continue
		}
		address = repo.Remote.Url
		if place.Ref != "" {
			address += "@" + place.Ref
		}
		if place.Path != "" {
			address += "/" + place.Path
		}
		if strings.HasSuffix(text, "/") {
			address += "/"
		}
	}
	return address, self.Places.File(root), self.Places.File(*place), nil
}

// Resolve only a whole repo authority advertised on the selected network.
func (self *RgAccess) operand(text string) (*rgEvsRef, rgWalkOperand, error) {
	shownRoot, shown := "", ""
	if self.Places != nil {
		var err error
		if text, shownRoot, shown, err = self.address(text); err != nil {
			return nil, rgWalkOperand{}, err
		}
	}
	for _, repo := range self.Repos {
		if repo == nil || repo.Reader == nil || repo.Allow == nil || repo.Remote.Url == "" {
			continue
		}
		root, rest, ok := cutEvsRepoUrl(text, repo.Remote.Url, repo.IdUrl)
		if !ok {
			continue
		}
		ref := ""
		if named, ok := strings.CutPrefix(rest, "@"); ok {
			var inside string
			ref, inside, _ = strings.Cut(named, "/")
			if ref == "" || ref == "." || !rgEvsPathAllowed(ref) {
				return nil, rgWalkOperand{}, errHarnessDesignNotAllowed
			}
			root += "@" + ref
			rest = "/" + inside
		}
		if rest != "" && !strings.HasPrefix(rest, "/") {
			continue
		}
		relative := strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/")
		if relative == "" {
			relative = "."
		}
		if !rgEvsPathAllowed(relative) || !repo.Allow(ref, "") || relative != "." && !repo.Allow(ref, relative) {
			return nil, rgWalkOperand{}, errHarnessDesignNotAllowed
		}
		held := &rgEvsRef{repo: repo, access: self, shown: repo.Remote.Url, listed: map[string][]rgWalkEntry{}, names: map[string]rgEvsName{}}
		display := strings.TrimSuffix(text, "/")
		if shownRoot != "" {
			root, display, held.shown = shownRoot, shown, shownRoot
		}
		if ref != "" {
			held.ref = []byte(ref)
		}
		return held, rgWalkOperand{path: relative, display: display, displayRoot: root, directoryOnly: strings.HasSuffix(text, "/")}, nil
	}
	return nil, rgWalkOperand{}, errors.New("rg needs a readable file ref. Use mail_list and mail_read for mail, or record_query and search for record streams.")
}

// Optional names partition. Only a listing query uses this path. It must
// never open an ignore file, enumerate a directory or read a file body.
type rgNamesSource interface {
	RgFileNames(context.Context, []byte, bool, func(string, string, uint64, bool, bool)) (Id, uint64, string, error)
}

// Insert implicit parents as git trees can omit explicit folder rows.
func (self *rgEvsRef) add(name string, mode fs.FileMode, version uint64, untrusted bool) {
	if !rgEvsPathAllowed(name) || name == "." || !self.repo.Allow(string(self.ref), name) {
		return
	}
	parent := path.Dir(name)
	if parent != "." {
		if _, seen := self.names[parent]; !seen {
			self.add(parent, fs.ModeDir, 0, false)
			if _, ok := self.names[parent]; !ok {
				return
			}
		}
	}
	if _, ok := self.names[name]; ok {
		return
	}
	entry := rgWalkEntry{name: path.Base(name), mode: mode}
	self.names[name] = rgEvsName{entry: entry, version: version, untrusted: untrusted}
	self.listed[parent] = append(self.listed[parent], entry)
}

// Bind each ref before a single candidate can be printed.
func (self *rgEvsRef) open(ctx context.Context, args *rgArgs, query *SearchQuery) error {
	if self.repo.Private {
		if self.access.Mark == nil {
			return errHarnessDesignNotAllowed
		}
		if err := self.access.Mark(ctx, HarnessMarkPrivate); err != nil {
			return err
		}
	}
	self.filesOnly = args.Mode == rgArgsModeFiles
	if err := self.bindFrame(ctx); err != nil {
		return err
	}
	self.negative = args.Mode == rgArgsModeFilesWithoutMatch
	self.include = args.IncludeUntrusted
	self.query = query
	self.args = args
	if self.filesOnly {
		source, ok := self.repo.Reader.(rgNamesSource)
		if !ok {
			return errors.New("rg: names index unavailable")
		}
		id, version, coverage, err := source.RgFileNames(ctx, self.ref, self.repo.Remote.RefMode == "git", func(name, kind string, version uint64, untrusted, ignored bool) {
			if ignored && !args.NoIgnore && !args.choosesIgnores() {
				return
			}

			var mode fs.FileMode
			switch kind {
			case "folder":
				mode = fs.ModeDir
			case "link":
				mode = fs.ModeSymlink
			case "file":
			default:
				return
			}
			self.add(name, mode, version, untrusted)
		})
		if err != nil {
			return harnessEvsError(err)
		}
		self.refId, self.head, self.coverage = id, version, coverage
		return self.retainFrame()
	}
	if err := self.list(ctx, "."); err != nil {
		return err
	}
	if err := self.retainFrame(); err != nil {
		return err
	}
	if !query.Empty() && (self.coverage == "" || self.offline) {
		if repo, ok := self.repo.Reader.(*EvsRepo); ok {
			// the remote's mode is what this device knew before the search, nothing on its first search of a repo or
			// its first after a push; the listing above read the head's own
			git := self.repo.Remote.RefMode == "git"
			if mode := repo.client.heldRefMode(repo.repoId, self.refId, self.head); mode != protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED {
				git = mode == protocol.EvsRefMode_EVS_REF_GIT
			}
			self.candidates = repo.rgIndexAt(ctx, self.ref, self.refId, self.head, query, git, self.offline)
			if self.candidates != nil {
				self.candidates.ahead = self.filesAfter
			}
		}
	}
	return ctx.Err()
}

// A fresh root fixes the head. Only an offline error permits a cached
// answer, whose age is disclosed. Never mix two pins in one traversal.
func (self *rgEvsRef) list(ctx context.Context, dir string) error {
	if _, ok := self.listed[dir]; ok || self.filesOnly {
		return nil
	}
	name := dir
	if name == "." {
		name = ""
	}
	if !self.repo.Allow(string(self.ref), name) {
		return errRgWalkWithheld
	}
	args := &EvsReadArgs{RefName: self.ref, Path: name, Fresh: dir == ".", NoWait: true}
	var listing *EvsListing
	var err error
	if repo, ok := self.repo.Reader.(*EvsRepo); ok && dir != "." && !self.offline {
		listing, err = repo.listAt(ctx, self.refId, self.head, args)
	} else {
		listing, err = self.repo.Reader.List(ctx, args)
	}
	if _, offline := EvsHolderOfflineOf(err); offline && args.Fresh {
		args.Fresh = false
		listing, err = self.repo.Reader.List(ctx, args)
	}
	if err != nil {
		return &rgWalkSourceError{cause: harnessEvsError(err)}
	}
	if listing == nil {
		return &rgWalkSourceError{cause: ErrSearchCursorExpired}
	}
	if dir == "." {
		if self.head != 0 && (listing.HeadVersion != self.head || listing.RefId != self.refId) {
			return ErrSearchCursorExpired
		}
		self.refId, self.head = listing.RefId, listing.HeadVersion
		if listing.Offline != nil {
			at := listing.Offline.CachedAt.In(self.access.Now.Location())
			self.coverage = fmt.Sprintf("as of %s, %s", at.Format("15:04"), rgAgoText(self.access.Now.Sub(at)))
			self.offline = true
		}
	}
	if listing.RefId != self.refId || listing.HeadVersion != self.head {
		return &rgWalkSourceError{cause: ErrSearchCursorExpired}
	}
	self.listed[dir] = nil
	versions := map[string]*RgFileVersion{}
	if self.args != nil && self.args.FollowLinks {
		// a listing does not tell a link from a file
		names := []string{}
		for _, child := range listing.Entries {
			if child != nil && child.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE && rgEvsPathAllowed(string(child.Name)) {
				names = append(names, path.Join(dir, string(child.Name)))
			}
		}
		if versions, err = self.versionsOf(ctx, names); err != nil {
			return err
		}
	}
	for _, child := range listing.Entries {
		if child == nil || !utf8.Valid(child.Name) {
			continue
		}
		base := string(child.Name)
		if base == "." || base == ".." || strings.Contains(base, "/") || !rgEvsPathAllowed(base) {
			continue
		}
		mode := fs.FileMode(0)
		switch child.Kind {
		case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
			mode = fs.ModeDir
		case protocol.EvsEntryKind_EVS_ENTRY_FILE:
			if version := versions[path.Join(dir, base)]; version != nil && version.Link {
				mode = fs.ModeSymlink
			}
		default:
			continue
		}
		self.add(path.Join(dir, base), mode, 0, false)
	}
	return nil
}

// Recheck revocation at every operation and before releasing results.
func (self *rgEvsDirectory) usable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.ref.checkFrame(); err != nil {
		return &rgWalkSourceError{cause: err}
	}
	if !self.ref.repo.Allow(string(self.ref.ref), "") {
		return &rgWalkSourceError{cause: errHarnessDesignNotAllowed}
	}
	return nil
}

// Resolve the operand from the same listing the walker would enumerate.
func (self *rgEvsDirectory) entry(ctx context.Context, name string) (rgWalkEntry, error) {
	if err := self.ref.list(ctx, self.dir); err != nil {
		return rgWalkEntry{}, err
	}
	held, ok := self.ref.names[path.Join(self.dir, name)]
	if !ok {
		return rgWalkEntry{}, fs.ErrNotExist
	}
	return held.entry, nil
}

// The walker sorts its own copy.
func (self *rgEvsDirectory) entries(ctx context.Context, limit int) ([]rgWalkEntry, error) {
	if err := self.ref.list(ctx, self.dir); err != nil {
		return nil, err
	}
	rows := self.ref.listed[self.dir]
	if len(rows) > limit {
		return nil, errRgWalkDirectoryLimit
	}
	return slices.Clone(rows), nil
}

// A child can be opened only as a directory.
func (self *rgEvsDirectory) openDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	if !entry.mode.IsDir() {
		return nil, fs.ErrInvalid
	}
	return &rgEvsDirectory{ref: self.ref, dir: path.Join(self.dir, entry.name)}, self.usable(ctx)
}

// Listing mode must never read a file. Content reads charge bytes even
// where a result is withheld. Local cache hits consume no network budget.
func (self *rgEvsDirectory) readFileCounted(ctx context.Context, name string, limit int64) (rgWalkRead, error) {
	ref := self.ref
	if err := ref.list(ctx, self.dir); err != nil {
		return rgWalkRead{}, err
	}
	full := path.Join(self.dir, name)
	if _, ok := ref.names[full]; ref.filesOnly && !ref.args.choosesIgnores() || !ok {
		return rgWalkRead{}, fs.ErrNotExist
	}
	if limit <= 0 {
		return rgWalkRead{}, errRgWalkReadLimit
	}
	if !ref.repo.Allow(string(ref.ref), full) {
		return rgWalkRead{}, errRgWalkWithheld
	}
	// A head that moved also takes the index from the search, so the next file may be one it would have ruled out: start
	// over before a body is fetched for an answer that is dropped.
	if err := ref.checkFrame(); err != nil {
		return rgWalkRead{}, &rgWalkSourceError{cause: err}
	}
	sink := &rgEvsGuardedBuffer{harnessLimitedBuffer: harnessLimitedBuffer{limit: limit}, ref: ref, path: full}
	text, info, held := ref.heldText(full)
	var err error
	if !held {
		info, err = ref.repo.Reader.ReadHead(ctx, &EvsReadArgs{RefName: ref.ref, Path: full, NoWait: true, MaxByteCount: limit, Provenance: true}, sink)
	} else if err = sink.admitEvsContent(ctx, info); err == nil {
		// the sink takes a copy of it, within the limit
		_, err = sink.Write(text)
	}
	read := rgWalkRead{byteCount: int64(sink.buffer.Len()), cached: held}
	if errors.Is(err, ErrEvsReadTooLarge) || sink.over {
		return read, errRgWalkReadLimit
	}
	if err != nil {
		return read, &rgWalkSourceError{cause: harnessEvsError(err)}
	}
	if info == nil || info.RefId != ref.refId || info.HeadVersion != ref.head || !ref.repo.Allow(string(ref.ref), full) {
		return read, &rgWalkSourceError{cause: ErrSearchCursorExpired}
	}
	if info.Offline != nil {
		read.cached = true
	}
	if !held {
		ref.keepVersion(full, info)
	}
	if info.Mode == 0o120000 {
		return read, errRgWalkWithheld
	}
	if !sink.admitted {
		if err := sink.admitEvsContent(ctx, info); err != nil {
			return read, &rgWalkSourceError{cause: err}
		}
	}
	if harnessEvsTrust(info, Id{}) == harnessDesignTrustUntrusted {
		if !ref.include {
			matched := false
			if ref.query.regex != nil {
				data, err := ref.args.searchText(sink.buffer.Bytes())
				if err != nil {
					return read, errRgWalkWithheld
				}
				err = ref.query.regex.scan(ctx, data, func(rgPatternHit) bool { matched = true; return false })
				if err != nil {
					return read, err
				}
				read.unmatched, read.unmatchedByteCount = !matched, len(data)
			}
			if matched != ref.negative {
				ref.withheld++
			}
			return read, errRgWalkWithheld
		}
		row := ref.names[full]
		row.untrusted = true
		ref.names[full] = row
	}
	read.content = sink.buffer.Bytes()
	return read, nil
}

// The head this search holds, as the client keeps what was checked under it; nil for a reader that pins none.
func (self *rgEvsRef) versionHead() *evsFileVersionHead {
	if self.frame == nil || self.frame.pin == nil {
		return nil
	}
	return &evsFileVersionHead{repoId: self.frame.repo.repoId, refId: self.refId, version: self.head, chain: self.frame.pin.Chain}
}

// Keeps what a read of full showed of its version and of who wrote it, for the next search at this head (heldText).
func (self *rgEvsRef) keepVersion(full string, info *EvsFileInfo) {
	head := self.versionHead()
	if head == nil || info.Provenance == nil || info.Offline != nil {
		return
	}
	client := self.frame.repo.client
	version, kept := client.fileVersions.get(*head, full)
	if !kept {
		version = evsFileVersion{
			file: true, version: info.Version, byteCount: int(info.Size), mode: info.Mode, gitOid: info.GitOid, signerSidecarId: info.SignerSidecarId,
		}
	}
	if !version.file || version.version != info.Version {
		return
	}
	version.provenance = info.Provenance
	client.fileVersions.put(*head, full, version, client.settings.FileVersionCacheCount)
}

// The text of full at the held head, where a search read it there before and this device still has it in memory
// (evs_search_text.go), with what that read showed of the version and of who wrote it; false where the store is to be
// asked. The searches of a run open the same files again and again, and what the device holds costs nothing
// (DESIGN-COMPUTE §32.4).
func (self *rgEvsRef) heldText(full string) ([]byte, *EvsFileInfo, bool) {
	head := self.versionHead()
	if head == nil || self.offline {
		return nil, nil, false
	}
	repo := self.frame.repo
	version, kept := repo.client.fileVersions.get(*head, full)
	if !kept || !version.file || version.provenance == nil {
		return nil, nil, false
	}
	text, held := repo.searchTextHeld(self.refId, full, version.version)
	if !held {
		return nil, nil, false
	}
	return text, &EvsFileInfo{
		RefId: self.refId, Path: full, HeadVersion: self.head, Version: version.version, Mode: version.mode, GitOid: version.gitOid, Size: uint64(len(text)),
		SignerSidecarId: version.signerSidecarId, Provenance: version.provenance,
	}, true
}

// Limited-use provenance applies even to a path-only result.
func (self *rgEvsRef) mark(ctx context.Context, info *EvsFileInfo) error {
	if !info.Provenance.MarksLimitedUse() {
		return nil
	}
	if self.access.Mark == nil {
		return errHarnessDesignNotAllowed
	}
	return self.access.Mark(ctx, HarnessMarkLimitedUse)
}

// Read controls under the walker's separate ignore-file budget.
func (self *rgEvsDirectory) readFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	read, err := self.readFileCounted(ctx, name, limit)
	return read.content, err
}

// No file bytes are needed to recheck a discovered name.
func (self *rgEvsDirectory) probeEntry(ctx context.Context, entry rgWalkEntry) error {
	if !self.ref.repo.Allow(string(self.ref.ref), path.Join(self.dir, entry.name)) {
		return errRgWalkWithheld
	}
	return self.usable(ctx)
}

// Only a git ref root introduces a git ignore scope.
func (self *rgEvsDirectory) gitRoot() bool {
	return self.dir == "." && self.ref.repo.Remote.RefMode == "git"
}

// Globs over a ref count from its root: its displayed names begin with its address, whose slashes no glob means.
func (self *rgEvsDirectory) globsFromRoot() bool {
	return true
}

// A listing borrows its ref state and holds no descriptor.
func (self *rgEvsDirectory) close() {
	if frame := self.ref.frame; self.dir == "." && frame != nil && frame.release != nil {
		frame.release()
		frame.release = nil
	}
}

// The budget applies to the entire invocation, including mixed roots.
func (self *RgAccess) readBudget(args *rgArgs) (int64, error) {
	platform := runtime.GOOS
	if self.Mobile {
		platform = "ios"
	}
	return DefaultRgReadSettings().budget(platform, args.MaxReadByteCount)
}

// The files listed after name in its directory, in the order the walk visits them, at most count: what the index's
// check of name reads ahead. Only listed names this caller may read are here (add).
func (self *rgEvsRef) filesAfter(name string, count int) []string {
	parent, base := path.Dir(name), path.Base(name)
	files := []string{}
	for _, entry := range self.listed[parent] {
		if entry.mode.IsRegular() && base < entry.name {
			files = append(files, path.Join(parent, entry.name))
		}
	}
	slices.Sort(files)
	return files[:min(count, len(files))]
}
