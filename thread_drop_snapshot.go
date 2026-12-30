//go:build !ios_extension && !sidecar_http

// The authenticated contents of one Drop. A temporary index points to the original staged tree and a
// second index to the working files, including untracked files. Ignored bytes never enter either index.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// About what the encoded archive adds to each object: its id, its kind and their marks.
const threadDropObjectByteCount = 80

// A complete Git object closure for each named ref, but for what the repository holds of a large one
// (thread_drop_held.go). A receipt's SHA-256 binds the entire serialized snapshot including names, modes, presence,
// staged state, ordered stashes and ignored-file sizes.
type threadDropSnapshot struct {
	HasEmptyRefs bool
	Loss         ThreadDropPreview
	What         ThreadWhat
	Refs         map[string]EvsGitOid
	Objects      map[string]threadDropObject
	// The objects left with the repository, whose other refs hold them.
	Held          []EvsGitOid `json:",omitempty"`
	Index         []byte
	Work          []threadDropPath
	Metadata      map[string][]byte
	StashLog      []byte
	Inventory     []threadDropStat
	BranchVersion uint64
	BranchChain   [32]byte
}

// The Git object payload. Its map key is the verified object id.
type threadDropObject struct {
	Kind string
	Data []byte
}

// Restoration uses the exact permission bits as well as the blob contents.
type threadDropPath struct {
	Path string
	Mode fs.FileMode
	Oid  EvsGitOid
}

// The mutation guard also covers ignored files, which never enter the object graph.
type threadDropStat struct {
	Path    string
	Size    int64
	Mode    fs.FileMode
	Changed int64
	Digest  [sha256.Size]byte
	// An ignored file's, in the place of Digest: which file it is and when anything of it last changed, in nanoseconds since
	// 1970. Its content, which may be gigabytes, is not read then, unless it changed last (digestRecent). 0 for every other,
	// and where the system says neither.
	FileId     uint64
	FileChange int64
}

// How long a write into a memory map may leave a file's times as they were: a system moves them with the first write to a
// page, and again only once that page is on the disk, about half a minute later.
const threadDropTimesLag = time.Minute

// What a look reads at most of the ignored files that changed last (digestRecent). A Drop looks up to four times within
// one call, which an app gives 30 s, and a build may have written gigabytes in its last minute.
const threadDropRecentByteCount = int64(128) << 20

// What the disk says of an ignored file, asked once the file is open: a network drive answers from memory for up to a
// minute, but looks again as a file is opened, so what another computer just wrote shows. One that this person may not
// read is told by what the drive remembers.
func threadDropLook(open func() (io.ReadCloser, error), look func() (fs.FileInfo, error)) (fs.FileInfo, error) {
	file, err := open()
	if err == nil {
		defer file.Close()
	} else if !errors.Is(err, fs.ErrPermission) {
		return nil, err
	}
	return look()
}

// Enforce the same path form on capture and restoration. Opaque names, nested repositories, links and
// special files refuse removal until the holder can prove a safe round trip for them.
func threadDropPathSafe(name string) bool {
	if !fs.ValidPath(name) || name == "." || !threadFinishText(name) || !filepath.IsLocal(name) || strings.ContainsAny(name, "\\:") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if strings.EqualFold(part, ".git") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
	}
	return true
}

// An object is retained only after the bundled decoder has authenticated its object id.
func threadDropChildren(obj threadDropObject) ([]EvsGitOid, error) {
	switch obj.Kind {
	case evsGitCommitKind:
		tree, parents, err := EvsGitCommitGraph(obj.Data)
		if err != nil {
			return nil, err
		}
		return append(parents, tree), nil
	case evsGitTreeKind:
		children, err := EvsGitTreeRead(obj.Data)
		if err != nil {
			return nil, err
		}
		out := []EvsGitOid{}
		for _, entry := range children {
			if entry.CanonMode == EvsGitModeGitlink {
				return nil, ErrThreadNeedsOwner
			}
			out = append(out, entry.Oid)
		}
		return out, nil
	case evsGitBlobKind:
		return nil, nil
	default:
		return nil, ErrThreadInvalid
	}
}

// Iterative walk with a shared set across all refs, down to what visit answers the repository holds. A short or changed
// object prevents removal.
func (self *threadDropSnapshot) walkObjects(visit func(oid EvsGitOid) (threadDropObject, error)) error {
	seen := map[EvsGitOid]bool{}
	held := 0
	pending := newEvsGitObjectQueue(func(oid EvsGitOid) bool { return seen[oid] }, slices.Collect(maps.Values(self.Refs))...)
	for 0 < pending.count() {
		oid := pending.takeLast()
		seen[oid] = true
		obj, err := visit(oid)
		if errors.Is(err, errThreadDropHeld) {
			held++
			continue
		}
		if err != nil {
			return err
		}
		if evsGitObjectOid(obj.Kind, obj.Data) != oid {
			return ErrThreadReviewChanged
		}
		next, err := threadDropChildren(obj)
		if err != nil {
			return err
		}
		pending.push(next...)
	}
	if len(seen)-held != len(self.Objects) {
		return ErrThreadInvalid
	}
	return nil
}

// Authenticate usability independently of the live checkout, so removing a branch never relies on an
// object surviving garbage collection there.
func readThreadDropSnapshot(data []byte, t *Thread) (*threadDropSnapshot, error) {
	snapshot := &threadDropSnapshot{}
	if err := json.Unmarshal(data, snapshot); err != nil {
		return nil, err
	}
	loss := snapshot.Loss
	if snapshot.What != t.What || loss.Repository != t.Where.Repository || loss.Worktree != t.Where.Worktree ||
		loss.Branch != t.Where.Branch || t.Where.Oid != nil && loss.Tip != t.Where.Oid.String() || len(snapshot.Refs) == 0 {
		return nil, ErrThreadReviewChanged
	}
	for name := range snapshot.Refs {
		if !strings.HasPrefix(name, "refs/archive/") || GitCheckRefName(name) != nil {
			return nil, ErrThreadInvalid
		}
	}
	held := map[EvsGitOid]bool{}
	for _, oid := range snapshot.Held {
		held[oid] = true
	}
	met := 0
	if err := snapshot.walkObjects(func(oid EvsGitOid) (threadDropObject, error) {
		if held[oid] {
			met++
			return threadDropObject{}, errThreadDropHeld
		}
		obj, ok := snapshot.Objects[oid.String()]
		if !ok {
			return obj, ErrThreadVaultUnavailable
		}
		return obj, nil
	}); err != nil {
		return nil, err
	}
	if met != len(snapshot.Held) {
		return nil, ErrThreadInvalid
	}
	seen := map[string]bool{}
	for _, file := range snapshot.Work {
		obj, ok := snapshot.Objects[file.Oid.String()]
		if seen[file.Path] || !threadDropPathSafe(file.Path) || !file.Mode.IsRegular() || !ok && met == 0 || ok && obj.Kind != evsGitBlobKind {
			return nil, ErrThreadInvalid
		}
		seen[file.Path] = true
	}
	return snapshot, nil
}

// The registered holder validates every component, including the common directory of a linked worktree.
type threadDropLocal struct {
	member   threadDropMemberAccess
	local    threadFoldersLocal
	settings *ThreadSettings
	// The root of the agents' container whose worker this is (thread_container_work.go), where nobody registered a
	// folder and its daemon named the work. Empty on a device.
	container string
	// Only reads the work, for a Finish: a branch some worktree has checked out can be read, and its stashes are not.
	reads bool
}

// Resolve the original registered folder, or the attached session's repository, again and refuse paths through
// replacement links. What a run of the person's filed there is the folder's work as any other (§36.13's who).
func (self *threadDropLocal) registered(ctx context.Context, t *Thread) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	held := func(name string) bool {
		relative, err := filepath.Rel(self.container, name)
		return err == nil && relative != "." && filepath.IsLocal(relative)
	}
	if self.container == "" {
		// Read the sealed registration directly. Never reenter the monitor from a store callback.
		monitor := &ThreadMonitor{local: self.local, clock: clockOrReal(nil), folders: map[string]map[string]threadFolderFinding{}}
		if err := monitor.loadFolders(); err != nil {
			return err
		}
		folders := slices.Collect(maps.Keys(monitor.folders))
		if t.Source.Kind == ThreadSourceSession {
			folders = append(folders, threadSessionRoots(ctx, t, self.settings.Scan)...)
		}
		held = func(name string) bool {
			return slices.ContainsFunc(folders, func(folder string) bool {
				checked, err := threadMonitorFolder(folder)
				if err != nil || checked != folder {
					return false
				}
				relative, err := filepath.Rel(folder, name)
				return err == nil && filepath.IsLocal(relative)
			})
		}
	}
	for _, name := range []string{t.Where.Repository, t.Where.Worktree} {
		if name == "" {
			continue
		}
		if !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return ErrThreadFolderRefused
		}
		checked, err := filepath.EvalSymlinks(name)
		if errors.Is(err, fs.ErrNotExist) && t.State == ThreadStateDropped && name == t.Where.Worktree {
			// the folders above it may have gone too, and come back with it
			for parent := filepath.Dir(name); ; parent = filepath.Dir(parent) {
				resolved, err := filepath.EvalSymlinks(parent)
				if errors.Is(err, fs.ErrNotExist) && filepath.Dir(parent) != parent {
					continue
				}
				if err != nil || resolved != parent {
					return ErrThreadFolderRefused
				}
				break
			}
		} else if err != nil || checked != name {
			return ErrThreadFolderRefused
		}
		if !held(name) {
			if self.container == "" {
				return ErrThreadFolderUnwatched
			}
			return ErrThreadFolderRefused
		}
	}
	if t.Where.Repository == "" {
		return ErrThreadNeedsOwner
	}
	return nil
}

// The repository the attached session of t works in, which the scanner reads though nobody added its folder (§36.8), and
// with it the linked worktree the session is in. None where t names another repository, one inside the session's
// included, since only an added folder covers those.
func threadSessionRoots(ctx context.Context, t *Thread, settings *ThreadScanSettings) []string {
	directories, err := threadSessionRepositories(ctx, t.Source.Folder)
	if err != nil || len(directories) != 1 || t.Where.Repository == "" {
		return nil
	}
	directory := directories[0]
	if directory == t.Where.Repository {
		return directories
	}
	view, err := openThreadGitFileSystem(directory, settings)
	if err != nil {
		return nil
	}
	defer view.Close()
	if view.commonPath != filepath.Join(t.Where.Repository, ".git") || filepath.Dir(view.gitDirPath) != filepath.Join(view.commonPath, "worktrees") {
		return nil
	}
	// a .git file can name any repository, so the repository must name this worktree too
	named, err := threadReadSmall(view.gitDir, "gitdir", settings.GitDirFileByteCount)
	if err != nil || strings.TrimSpace(string(named)) != filepath.Join(directory, ".git") {
		return nil
	}
	return []string{t.Where.Repository, directory}
}

// Read-only proof of the branch, the unmerged commits found nowhere else and the original stash order.
func (self *threadDropLocal) inspect(ctx context.Context, t *Thread) (*threadDropSnapshot, error) {
	if t.What == ThreadWhatWorkspace {
		return self.inspectMember(ctx, t)
	}
	if err := self.registered(ctx, t); err != nil {
		return nil, err
	}
	worktree := t.Where.Worktree
	if worktree == "" {
		worktree = t.Where.Repository
	}
	view, err := openThreadGitFileSystem(worktree, self.settings.Scan)
	if err != nil {
		return nil, err
	}
	defer view.Close()
	if view.commonPath != filepath.Join(t.Where.Repository, ".git") {
		return nil, ErrThreadFolderRefused
	}
	if common, err := filepath.EvalSymlinks(view.commonPath); err != nil || common != view.commonPath {
		return nil, ErrThreadFolderRefused
	}
	repo := newThreadMergeRepository(view, self.settings.ArchiveByteCount)
	scan := &threadScan{ctx: ctx, settings: self.settings, scan: self.settings.Scan, fileSystem: view, objects: repo.objects, refs: repo.refs,
		commits: map[EvsGitOid]*threadCommit{}, patchIds: map[EvsGitOid][]byte{}}
	if err := scan.checkConfig(); err != nil {
		return nil, err
	}
	out := &threadDropSnapshot{What: t.What, Loss: ThreadDropPreview{Repository: t.Where.Repository, Branch: t.Where.Branch, Worktree: t.Where.Worktree},
		Refs: map[string]EvsGitOid{}, Objects: map[string]threadDropObject{}, Metadata: map[string][]byte{}}
	if t.Where.Oid == nil {
		return nil, ErrThreadInvalid
	}
	tip := *t.Where.Oid
	out.Loss.Tip = tip.String()
	branch := GitBranchPrefix + t.Where.Branch
	refs, err := repo.refs.List("refs/")
	if err != nil {
		return nil, err
	}
	// a stash is popped as people work, so an archive leaves nothing with it
	var others, beside []EvsGitOid
	for _, ref := range refs {
		if ref.Name == branch {
			continue
		}
		others = append(others, ref.Oid)
		if ref.Name != threadStashRef {
			beside = append(beside, ref.Oid)
		}
	}
	if others, err = scan.peelAll(others); err != nil {
		return nil, err
	}
	if beside, err = scan.peelAll(beside); err != nil {
		return nil, err
	}
	if t.What != ThreadWhatStash {
		out.Refs["refs/archive/branch"] = tip
		if t.Where.Branch != "" {
			current, err := repo.refs.Read(branch)
			if err != nil || current == nil || *current != tip {
				return nil, ErrThreadReviewChanged
			}
		}
		if !self.reads {
			// a Finish takes the branch whole, and its inventory names what the person saw: which other refs hold the
			// commits changes as soon as the branch is pushed
			unique, _, err := scan.revList([]EvsGitOid{tip}, others)
			if err != nil {
				return nil, err
			}
			for _, oid := range unique {
				out.Loss.Commits = append(out.Loss.Commits, oid.String())
			}
		}
	}
	what := t.What
	if self.reads {
		switch what {
		case ThreadWhatUnmerged, ThreadWhatUnpushed, ThreadWhatChildBranch:
			return out, out.collect(ctx, repo, self.settings.ArchiveByteCount)
		case ThreadWhatStash:
			return nil, ErrThreadNeedsOwner
		}
	}
	switch what {
	case ThreadWhatUnmerged, ThreadWhatUnpushed:
		if t.Where.Branch == "" || t.Where.Worktree != "" {
			return nil, ErrThreadNeedsOwner
		}
		trees, err := scan.worktrees(t.Where.Repository)
		if err != nil {
			return nil, err
		}
		for _, tree := range trees {
			if tree.branch == t.Where.Branch {
				return nil, ErrThreadNeedsOwner
			}
		}
	case ThreadWhatUncommitted, ThreadWhatWorktree:
		if err := out.captureTree(ctx, repo, view, self.settings, t); err != nil {
			return nil, err
		}
	case ThreadWhatStash:
	default:
		return nil, ErrThreadNeedsOwner
	}
	if !self.reads && (what == ThreadWhatStash || what == ThreadWhatWorktree || what == ThreadWhatUncommitted) {
		stashes, err := scan.stashes()
		if err != nil {
			return nil, err
		}
		if len(stashes) > 0 {
			out.StashLog, err = gitReadFile(view, ".git/logs/refs/stash", self.settings.Scan.Git.ReflogByteCount)
			if err != nil {
				return nil, err
			}
		}
		for i, stash := range stashes {
			out.Loss.Stashes = append(out.Loss.Stashes, stash.oid.String())
			out.Refs[fmt.Sprintf("refs/archive/stash/%d", i)] = stash.oid
		}
		if t.What == ThreadWhatStash && !slices.Contains(out.Loss.Stashes, tip.String()) {
			return nil, ErrThreadReviewChanged
		}
	}
	if self.reads {
		// a Finish on another device takes all of it, whose own repository may hold none
		return out, out.collect(ctx, repo, self.settings.ArchiveByteCount)
	}
	return out, out.gather(ctx, repo, scan, beside, self.settings.ArchiveByteCount)
}

// Read the same bounded and authenticated closure from a checkout or a replayed EVS run.
func (self *threadDropSnapshot) collect(ctx context.Context, repo *GitRepository, remaining int64) error {
	return self.walkObjects(func(oid EvsGitOid) (threadDropObject, error) {
		return self.take(ctx, repo, oid, &remaining)
	})
}

// Reads one object into the archive, its contents taken from remaining.
func (self *threadDropSnapshot) take(ctx context.Context, repo *GitRepository, oid EvsGitOid, remaining *int64) (threadDropObject, error) {
	kind, data, err := repo.objects.ReadGitObject(ctx, oid)
	if err != nil {
		return threadDropObject{}, err
	}
	*remaining -= int64(len(data) + threadDropObjectByteCount)
	if *remaining < 0 {
		return threadDropObject{}, ErrGitWorkspaceFull
	}
	obj := threadDropObject{Kind: kind, Data: data}
	self.Objects[oid.String()] = obj
	return obj, nil
}

// Commit the two temporary indexes to independent archive refs. A stable author and timestamp make the
// result deterministic when re-reading the same checkout after the person confirms the preview.
func (self *threadDropSnapshot) indexRef(repo *GitRepository, name string, index *GitIndex, tip EvsGitOid) error {
	tree, err := repo.writeIndexTree(index)
	if err != nil {
		return err
	}
	who := []byte("Archive <archive@localhost> 1 +0000")
	oid, err := repo.objects.WriteCommit(&EvsGitCommit{TreeOid: tree, ParentOids: []EvsGitOid{tip}, Author: who, Committer: who, Message: []byte(name + "\n")})
	if err != nil {
		return err
	}
	self.Refs["refs/archive/"+name] = oid
	return nil
}

// Refuse in-progress operations, unexpected worktree metadata or an ambiguous registration.
func (self *threadDropSnapshot) captureTree(ctx context.Context, repo *GitRepository, view *threadGitFileSystem, settings *ThreadSettings, t *Thread) error {
	if t.Where.Worktree == "" || t.Where.Worktree != view.worktreePath {
		return ErrThreadInvalid
	}
	status, err := threadWorktreeStatus(ctx, view, settings.Scan.Git)
	if err != nil {
		return err
	}
	if status.Merging || status.Lazy || status.Sparse != "" || status.Head == nil || t.Where.Oid == nil || *status.Head != *t.Where.Oid ||
		status.Branch != t.Where.Branch || len(t.Where.Fingerprint) != 0 && !bytes.Equal(t.Where.Fingerprint, threadStatusFingerprint(view, status)) {
		return ErrThreadReviewChanged
	}
	if t.What == ThreadWhatWorktree {
		if filepath.Dir(view.gitDirPath) != filepath.Join(view.commonPath, "worktrees") || view.gitDirPath == view.commonPath {
			return ErrThreadFolderRefused
		}
		if resolved, err := filepath.EvalSymlinks(view.gitDirPath); err != nil || resolved != view.gitDirPath {
			return ErrThreadFolderRefused
		}
		self.Metadata[".git"], err = threadReadSmall(view.worktree, ".git", settings.Scan.GitDirFileByteCount)
		if err != nil {
			return err
		}
		names, err := fs.ReadDir(view.gitDir.FS(), ".")
		if err != nil {
			return err
		}
		for _, entry := range names {
			switch entry.Name() {
			case "index":
				continue
			case "refs":
				if !entry.IsDir() {
					return ErrThreadNeedsOwner
				}
				refs, err := fs.ReadDir(view.gitDir.FS(), "refs")
				if err != nil || len(refs) != 0 {
					return ErrThreadNeedsOwner
				}
				self.HasEmptyRefs = true
			case "logs":
				if !entry.IsDir() {
					return ErrThreadNeedsOwner
				}
				logs, err := fs.ReadDir(view.gitDir.FS(), "logs")
				if err != nil || len(logs) != 1 || logs[0].Name() != "HEAD" || !logs[0].Type().IsRegular() {
					return ErrThreadNeedsOwner
				}
				self.Metadata["logs/HEAD"], err = threadReadSmall(view.gitDir, "logs/HEAD", settings.Scan.Git.ReflogByteCount)
			case "HEAD", "ORIG_HEAD", "AUTO_MERGE", "gitdir", "commondir":
				// AUTO_MERGE names the tree git's last merge made, also that of a stash taken back, and stays after it
				self.Metadata[entry.Name()], err = threadReadSmall(view.gitDir, entry.Name(), settings.Scan.GitDirFileByteCount)
			case "COMMIT_EDITMSG", "FETCH_HEAD":
				// what git leaves beside the worktree once a person commits or fetches in it
				self.Metadata[entry.Name()], err = threadReadSmall(view.gitDir, entry.Name(), settings.Scan.Git.ReflogByteCount)
			default:
				return fmt.Errorf("%w: unexpected registration data", ErrThreadNeedsOwner)
			}
			if err != nil {
				return err
			}
		}
		if strings.TrimSpace(string(self.Metadata["gitdir"])) != filepath.Join(t.Where.Worktree, ".git") {
			return ErrThreadReviewChanged
		}
	}
	self.Index, err = gitReadFile(view, gitIndexName, settings.Scan.Git.IndexByteCount)
	if err != nil {
		return err
	}
	staged, err := GitIndexDecode(self.Index, settings.Scan.Git)
	if err != nil {
		return err
	}
	if err := self.indexRef(repo, "staged", staged, *status.Head); err != nil {
		return err
	}
	tracked := map[string]bool{}
	stagedOids := map[string]EvsGitOid{}
	for _, entry := range staged.Entries {
		if entry.Unwritten || entry.Mode == EvsGitModeGitlink || !threadDropPathSafe(entry.Path) {
			return fmt.Errorf("%w: unsafe staged path", ErrThreadNeedsOwner)
		}
		tracked[entry.Path] = true
		stagedOids[entry.Path] = entry.Oid
	}
	changes := map[string]string{}
	for _, f := range status.Files {
		if f.Index != " " {
			changes[f.Path] = "Staged"
		}
		if f.Worktree != " " {
			if changes[f.Path] != "" {
				changes[f.Path] = "Staged and unstaged"
			} else {
				changes[f.Path] = "Unstaged"
			}
		}
	}
	ignore, err := NewGitIgnore(view, repo.settings, repo.worktree.habits.CaseFold)
	if err != nil {
		return err
	}
	working := &GitIndex{}
	remaining := settings.ArchiveByteCount
	var walk func(string, bool) error
	walk = func(directory string, excluded bool) error {
		entries, err := view.ReadDir(directory)
		if err != nil {
			return err
		}
		slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := path.Join(directory, entry.Name())
			if name == ".git" {
				continue
			}
			if !threadDropPathSafe(name) {
				return fmt.Errorf("%w: unsafe working path", ErrThreadNeedsOwner)
			}
			info, err := view.Lstat(name)
			if err != nil {
				return err
			}
			ignored, err := ignore.Ignored(name, info.IsDir())
			if err != nil {
				return err
			}
			ignored = (excluded || ignored) && !tracked[name]
			open := func() (io.ReadCloser, error) { return view.Open(name) }
			if ignored && info.Mode().IsRegular() && t.What == ThreadWhatWorktree {
				info, err = threadDropLook(open, func() (fs.FileInfo, error) { return view.Lstat(name) })
				if err != nil {
					return err
				}
			}
			stat := threadDropStat{Path: name, Size: info.Size(), Mode: info.Mode(), Changed: info.ModTime().UnixNano()}
			if info.IsDir() {
				self.Inventory = append(self.Inventory, stat)
				if err := walk(name, ignored); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%w: unsupported working file", ErrThreadNeedsOwner)
			}
			if ignored {
				if t.What != ThreadWhatWorktree {
					continue
				}
				var known bool
				if stat.FileId, stat.FileChange, known = threadDropChangeOf(info, open); !known {
					stat.FileId, stat.FileChange = 0, 0
					if err := stat.digest(open); err != nil {
						return err
					}
				}
				if t.What == ThreadWhatWorktree {
					self.Loss.Files = append(self.Loss.Files, ThreadDropFile{Name: name, Size: info.Size(), State: threadDropIgnoredState, Change: "ignored"})
				}
			} else {
				body, err := gitReadFile(view, name, info.Size())
				if err != nil || int64(len(body)) != info.Size() {
					return ErrThreadReviewChanged
				}
				stat.Digest = sha256.Sum256(body)
				oid := evsGitObjectOid(evsGitBlobKind, body)
				if stagedOids[name] != oid || len(body) == 0 {
					// the repository holds what is staged, but for a file only announced, so the rest counts
					remaining -= info.Size()
					if remaining < 0 {
						return ErrGitWorkspaceFull
					}
					if _, err := repo.objects.WriteGitObject(evsGitBlobKind, body); err != nil {
						return err
					}
				}
				self.Work = append(self.Work, threadDropPath{Path: name, Mode: info.Mode().Perm(), Oid: oid})
				mode := EvsGitModeFile
				if info.Mode()&0o111 != 0 {
					mode = EvsGitModeExecutable
				}
				working.Entries = append(working.Entries, &GitIndexEntry{Path: name, Mode: mode, Oid: oid})
				state := changes[name]
				if !tracked[name] {
					state = "Untracked"
				}
				if state != "" {
					self.Loss.Files = append(self.Loss.Files, ThreadDropFile{Name: name, Size: info.Size(), State: state, Change: threadDropChange(state)})
				}
				delete(changes, name)
			}
			self.Inventory = append(self.Inventory, stat)
		}
		return nil
	}
	if err := walk(".", false); err != nil {
		return err
	}
	if err := self.digestRecent(ctx, view, clockOrReal(settings.Scan.Git.Clock).Now()); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(changes)) {
		self.Loss.Files = append(self.Loss.Files, ThreadDropFile{Name: name, State: changes[name] + " deletion", Change: threadDropChange(changes[name]), Deleted: true})
	}
	slices.SortFunc(working.Entries, gitIndexEntryCompare)
	return self.indexRef(repo, "working", working, *status.Head)
}

// Streams an ignored file's content without retaining it. Same-size writes still invalidate confirmation.
func (self *threadDropStat) digest(open func() (io.ReadCloser, error)) error {
	file, err := open()
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, file)
	if err != nil || n != self.Size {
		return ErrThreadReviewChanged
	}
	copy(self.Digest[:], hash.Sum(nil))
	return nil
}

// Reads whole the ignored files whose times may not say yet that they changed: each that changed less than
// threadDropTimesLag before the look, the smallest first, up to threadDropRecentByteCount in all. A larger one goes by its
// times and size alone, so that a big build never keeps its worktree from being dropped. The files' own times tell which
// these can be, since one that much older than the newest of them was that old at every look since. By the time of the look
// itself, the same files would read as others once the person took a minute to confirm. One dated later than now was
// written under a wrong clock, so it is read and counts for no other. One that the person may not read goes by its times.
func (self *threadDropSnapshot) digestRecent(ctx context.Context, view *threadGitFileSystem, now time.Time) error {
	newest := int64(0)
	for _, stat := range self.Inventory {
		if stat.FileChange <= now.UnixNano() {
			newest = max(newest, stat.FileChange)
		}
	}
	recent := []*threadDropStat{}
	for i := range self.Inventory {
		if stat := &self.Inventory[i]; stat.FileId != 0 && newest-stat.FileChange < int64(threadDropTimesLag) {
			recent = append(recent, stat)
		}
	}
	// in the inventory's order where two are as large, so that every look reads the same
	slices.SortStableFunc(recent, func(a, b *threadDropStat) int { return cmp.Compare(a.Size, b.Size) })
	remaining := threadDropRecentByteCount
	for _, stat := range recent {
		if remaining -= stat.Size; remaining < 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := stat.digest(func() (io.ReadCloser, error) { return view.Open(stat.Path) }); err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	return nil
}
