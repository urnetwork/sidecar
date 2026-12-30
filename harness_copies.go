//go:build !ios_extension && !sidecar_http

// An agent's changes in the Git repositories of the network, before it pushes them (DESIGN-COMPUTE §61.2): the first change
// of a run, and the first git that it runs there, make the repository's folder under /evs a working copy of that run's own.
// From then on its shell and each of its tools find the copy's files there, and nobody else does until git push.
//
//	where    a folder of the agent's workspace for each repository, which no tool lists. So a copy counts against the
//	         workspace's limit, stands as long as the workspace does, and is kept like a clone where it isn't pushed
//	whose    the caller's rights open the repository each time, and .git/config names it, no more: a copy whose config
//	         names another one is none
//	marks    opening a file of a copy that holds what an untrusted push brought taints the run before a byte of it is
//	         given, by the mark that git left (gitMarkUntrusted). A tainted run's first change leaves the same mark, so
//	         that a later run doesn't publish it as its own

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The workspace's folder of the working copies, each in one named by its repository's id.
const harnessCopiesFolder = ".evs"

// The folder of a repository's working copy, a path of the workspace.
func harnessCopyFolder(repoId Id) string {
	return harnessCopiesFolder + "/" + repoId.String()
}

// Whether a path of the workspace is the folder of the working copies or is in it, in any spelling that a disk may open.
func harnessInCopies(held string) bool {
	first, _, _ := strings.Cut(strings.TrimPrefix(held, "/"), "/")
	return strings.EqualFold(first, harnessCopiesFolder)
}

// A path of the workspace for git: a repository's working copy, and else as every tool has it (harnessWorkspacePath).
func harnessWorktreePath(name string) (string, error) {
	if place, ok := harnessCopyPlace(name); ok && place.Path == "" && harnessCopyFolder(place.RepoId) == name {
		return name, nil
	}
	return harnessWorkspacePath(name)
}

// The repository whose working copy a path of the workspace is in, and the path from the copy's folder.
func harnessCopyPlace(held string) (place EvsPlace, ok bool) {
	parts := strings.SplitN(held, "/", 3)
	if len(parts) < 2 || parts[0] != harnessCopiesFolder {
		return EvsPlace{}, false
	}
	repoId, err := ParseId(parts[1])
	if err != nil {
		return EvsPlace{}, false
	}
	place.RepoId = repoId
	if len(parts) == 3 {
		place.Path = parts[2]
	}
	return place, true
}

// The repositories that a workspace holds a working copy of.
func harnessCopiesOf(workspace *harnessWorkspace) []Id {
	repoIds := []Id{}
	for _, name := range workspace.copyNames() {
		if repoId, err := ParseId(name); err == nil {
			repoIds = append(repoIds, repoId)
		}
	}
	return repoIds
}

// Who writes a repository's commits, as EvsRepoRemotes says it, for one of files alone too. A repository that this device
// hasn't opened yet is opened for it, and "" is one that has no commit and wasn't made for Git, or can't be reached now.
func harnessRepoMode(ctx context.Context, network harnessDesignNetwork, repoId Id) string {
	if held := harnessHeldRepoMode(ctx, network, repoId); held != "" {
		return held
	}
	if harnessMadeForGit(ctx, network)[repoId] {
		return scriptRefModeGit
	}
	return ""
}

// harnessRepoMode by what the repository holds alone: "" for one with no commit, whatever it was made for.
func harnessHeldRepoMode(ctx context.Context, network harnessDesignNetwork, repoId Id) string {
	kind := network.RepoKind(repoId)
	if !EvsRepoKindHasRemote(kind) {
		return scriptRefModeFile
	}
	mode := func() string { return network.EvsRepoRemotes(map[Id]protocol.RepoKind{repoId: kind})[repoId].RefMode }
	if held := mode(); held != "" {
		return held
	}
	if repo := network.EvsRepo(repoId); repo != nil {
		// only for what the client learns of it
		_, _ = repo.List(ctx, &EvsReadArgs{})
	}
	return mode()
}

// A network that knows which repositories their person made for Git, which one with nothing in it doesn't show.
type harnessGitMadeNetwork interface {
	madeForGit(ctx context.Context) map[Id]bool
}

func (self *harnessSidecarNetwork) madeForGit(ctx context.Context) map[Id]bool {
	setup, err := self.sidecar.GitHostSetup()
	if err != nil {
		return nil
	}
	repoIds, _ := setup.RepositoriesForGit(ctx)
	return repoIds
}

// The network's repositories that were made for Git, nil for a network that doesn't know. Only one without a mode is
// asked for: what a repository holds says more.
func harnessMadeForGit(ctx context.Context, network harnessDesignNetwork) map[Id]bool {
	if made, ok := network.(harnessGitMadeNetwork); ok {
		return made.madeForGit(ctx)
	}
	return nil
}

// Opens the working copy of a repository in a workspace, nil for none. Set where the bundled git is part of the build.
var harnessOpenCopy func(workspace *harnessWorkspace, network harnessDesignNetwork, repoId Id) (*harnessCopy, error)

// Makes the working copy of a Git repository for a call of any tool, by the git of the call's agent, where there is none.
// An agent without git could publish none of its changes, so it gets none. Set where harnessOpenCopy is.
var harnessMakeCopy func(ctx context.Context, call *HarnessCall, repoId Id) error

// A change in a Git repository by an agent that has no git to publish it with.
var errHarnessCopyNoGit = errors.New("nothing was changed: this is a Git repository, and you have no git to commit with. evs_write saves one file there as a commit of its own")

// The first file of a repository that was made for Git, by an agent that has no git. Saved as a file, it would make the
// repository one of files for good.
var errHarnessCopyFirst = errors.New("nothing was changed: this repository is for Git and still empty, and its first commit takes git, which you don't have. Say so in your last message")

// Makes the working copy for an evs_write whose repository was made for Git and is still empty: a first file by itself
// would make it one of files. Nothing for every other repository.
func harnessFirstCopy(ctx context.Context, call *HarnessCall, network harnessDesignNetwork, repoId Id) error {
	if !harnessMadeForGit(ctx, network)[repoId] || harnessHeldRepoMode(ctx, network, repoId) != "" {
		return nil
	}
	if harnessMakeCopy == nil || harnessCopyAway(call) {
		return errHarnessCopyFirst
	}
	if err := harnessMakeCopy(ctx, call, repoId); errors.Is(err, errHarnessCopyNoGit) {
		return errHarnessCopyFirst
	} else if err != nil {
		return err
	}
	return nil
}

// One working copy, open. Its folder is a path of the workspace.
type harnessCopy struct {
	scriptCopy
	folder string
	// It holds what others wrote. mark says so for each later run.
	untrusted bool
	mark      func() error

	ctx context.Context
	run *HarnessRun
}

// Whether a call has no place for a working copy: it runs in an enclave, or in no workspace.
func harnessCopyAway(call *HarnessCall) bool {
	return harnessOpenCopy == nil || call == nil || call.agent == nil || call.Run() == nil || call.Workspace() == nil || call.Workspace().inContainer()
}

// The workspace with the working copies of a call: its agent's own, also while a later item of a deadline works in a copy
// of the files, which goes with the item. A change under /evs is no part of that copy.
func harnessCopiesWorkspace(call *HarnessCall) *harnessWorkspace {
	if call.agent != nil && call.agent.workspace != nil {
		return call.agent.workspace
	}
	return call.Workspace()
}

// The working copy that ctx's call has for a repository, nil for none.
func harnessCopyOf(ctx context.Context, network harnessDesignNetwork, repoId Id) (*harnessCopy, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || harnessCopyAway(call) {
		return nil, nil
	}
	copied, err := harnessOpenCopy(harnessCopiesWorkspace(call), network, repoId)
	if err != nil || copied == nil {
		return nil, err
	}
	copied.ctx, copied.run = ctx, call.Run()
	return copied, nil
}

// See scriptCopy. What came from outside taints the call's run first.
func (self *harnessCopy) Open(name string) (scriptCopyFile, error) {
	if self.untrusted {
		if guard := evsContentGuardOf(self.ctx); guard != nil {
			if err := guard.taintContent(self.ctx); err != nil {
				return nil, err
			}
		} else if err := self.run.Taint(self.ctx, RunTaintUntrustedData); err != nil {
			return nil, fmt.Errorf("%w: %w", errHarnessDesignTaint, err)
		}
	}
	return self.scriptCopy.Open(name)
}

func (self *harnessCopy) changing() error {
	if self.untrusted || !self.run.Tainted() {
		return nil
	}
	if err := self.mark(); err != nil {
		return err
	}
	self.untrusted = true
	return nil
}

// See scriptCopy.
func (self *harnessCopy) WriteFile(name string, content []byte) error {
	if err := self.changing(); err != nil {
		return err
	}
	return self.scriptCopy.WriteFile(name, content)
}

// See scriptCopy.
func (self *harnessCopy) Remove(name string) error {
	if err := self.changing(); err != nil {
		return err
	}
	return self.scriptCopy.Remove(name)
}

// Makes the change of an evs_write or an evs_delete in the working copy that the run has of the repository, false where it
// has none.
func (self *harnessEvsWritePlan) intoCopy(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork) (bool, error) {
	copied, err := harnessCopyOf(ctx, network, self.repoId)
	if err != nil || copied == nil {
		return false, err
	}
	defer copied.Close()
	if self.base != 0 {
		// a version is the network's, read before the copy was made, and the copy has the newest
		newest, _, err := harnessEvsParkedBase(ctx, tool, network, self)
		if err != nil {
			return false, err
		}
		if newest != self.base {
			return false, errHarnessEvsConflict
		}
	}
	standing, err := copied.Stat(self.path)
	switch {
	case err == nil && standing.IsDir() && self.remove:
		return false, ErrEvsDeleteFolder
	case err == nil && standing.IsDir():
		return false, errHarnessPlaceFolder
	case self.remove && err != nil:
		return false, harnessCopyError(err)
	case self.remove:
		if err := copied.Remove(self.path); err != nil {
			return false, harnessCopyError(err)
		}
		removeEmptyFolders(copied, path.Dir(self.path))
		return true, nil
	}
	return true, copied.WriteFile(self.path, self.content)
}

// The repository's calls as ctx's call reads them: its files as the call's working copy has them, where there is one.
func harnessReadRepoOf(ctx context.Context, network harnessDesignNetwork, repoId Id) (harnessEvsRepo, error) {
	repo, err := harnessEvsRepoOf(network, repoId)
	if err != nil {
		return nil, err
	}
	copied, err := harnessCopyOf(ctx, network, repoId)
	if err != nil || copied == nil {
		return repo, err
	}
	copied.Close()
	signer := Id{}
	if identity := network.Identity(); identity != nil {
		signer = identity.SidecarId
	}
	return &harnessCopyRepo{harnessEvsRepo: repo, signer: signer, open: func(ctx context.Context) (*harnessCopy, error) {
		copied, err := harnessCopyOf(ctx, network, repoId)
		if err == nil && copied == nil {
			err = ErrEvsPathAbsent
		}
		return copied, err
	}}, nil
}

// A repository whose newest files are a working copy's. Older versions, other branches and the writes are the network's.
type harnessCopyRepo struct {
	harnessEvsRepo
	signer Id
	open   func(ctx context.Context) (*harnessCopy, error)
}

func (*harnessCopyRepo) isCopied(args *EvsReadArgs) bool {
	return args.Version == 0 && args.RefId == nil && len(args.RefName) == 0
}

func (self *harnessCopyRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if !self.isCopied(args) {
		return self.harnessEvsRepo.List(ctx, args)
	}
	copied, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	defer copied.Close()
	if args.Path != "" {
		info, err := copied.Stat(args.Path)
		if err != nil {
			return nil, harnessCopyError(err)
		}
		if !info.IsDir() {
			return nil, errEvsListFile
		}
	}
	entries, err := copied.ReadDir(args.Path)
	if err != nil {
		return nil, harnessCopyError(err)
	}
	listing := &EvsListing{Path: args.Path}
	for _, entry := range entries {
		if scriptIsGitPath(entry.Name()) {
			continue
		}
		kind := protocol.EvsEntryKind_EVS_ENTRY_FILE
		if info, err := copied.Stat(path.Join(args.Path, entry.Name())); err == nil && info.IsDir() {
			kind = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		}
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(entry.Name()), Kind: kind})
	}
	return listing, nil
}

func (self *harnessCopyRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if !self.isCopied(args) {
		return self.harnessEvsRepo.ReadHead(ctx, args, out)
	}
	if scriptIsGitPath(args.Path) {
		return nil, ErrEvsPathAbsent
	}
	copied, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	defer copied.Close()
	stands, err := copied.Stat(args.Path)
	if err != nil {
		return nil, harnessCopyError(err)
	}
	if stands.IsDir() {
		return nil, errEvsReadFolder
	}
	if 0 < args.MaxByteCount && args.MaxByteCount < stands.Size() {
		return nil, ErrEvsReadTooLarge
	}
	info := &EvsFileInfo{Path: args.Path, Size: uint64(stands.Size()), Time: stands.ModTime(), SignerSidecarId: self.signer,
		Provenance: &EvsPushProvenance{Tainted: copied.untrusted}}
	if gate, ok := out.(interface {
		admitEvsContent(context.Context, *EvsFileInfo) error
	}); ok {
		if err := gate.admitEvsContent(ctx, info); err != nil {
			return nil, err
		}
	}
	if !args.Provenance {
		info.Provenance = nil
	}
	file, err := copied.Open(args.Path)
	if err != nil {
		return nil, harnessCopyError(err)
	}
	defer file.Close()
	_, err = io.Copy(out, io.NewSectionReader(file, 0, stands.Size()))
	return info, err
}

func (self *harnessCopyRepo) ReadQueued(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if !self.isCopied(args) {
		return self.harnessEvsRepo.ReadQueued(ctx, args, out)
	}
	return self.ReadHead(ctx, args, out)
}

// What a working copy's error is to a reader of the network's files.
func harnessCopyError(err error) error {
	if refusal := scriptCopyRefusal(err); refusal != nil && refusal.Kind == ScriptAbsent || errors.Is(err, fs.ErrNotExist) {
		return ErrEvsPathAbsent
	}
	return err
}

// Each file and folder of a working copy but git's own, a folder before what is in it.
func (self *harnessCopy) walk(ctx context.Context, folder string, visit func(name string, info fs.FileInfo) error) error {
	entries, err := self.ReadDir(folder)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := path.Join(folder, entry.Name())
		if scriptIsGitPath(name) {
			continue
		}
		info, err := self.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = visit(name, info)
		}
		if err == nil && info.IsDir() {
			err = self.walk(ctx, name, visit)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func harnessCopyKind(info fs.FileInfo) string {
	switch {
	case info.IsDir():
		return "folder"
	case info.Mode()&fs.ModeSymlink != 0:
		return "link"
	}
	return "file"
}

// See rgNamesSource.
func (self *harnessCopyRepo) RgFileNames(ctx context.Context, ref []byte, git bool, visit func(string, string, uint64, bool, bool)) (Id, uint64, string, error) {
	if len(ref) != 0 {
		source, ok := self.harnessEvsRepo.(rgNamesSource)
		if !ok {
			return Id{}, 0, "", errHarnessEvsUnavailable
		}
		return source.RgFileNames(ctx, ref, git, visit)
	}
	copied, err := self.open(ctx)
	if err != nil {
		return Id{}, 0, "", err
	}
	defer copied.Close()
	return Id{}, 0, "", copied.walk(ctx, "", func(name string, info fs.FileInfo) error {
		visit(name, harnessCopyKind(info), 0, copied.untrusted, false)
		return nil
	})
}

// See rgVersionsSource.
func (self *harnessCopyRepo) RgFileVersions(ctx context.Context, ref []byte, refId Id, head uint64, names []string) (map[string]*RgFileVersion, error) {
	if len(ref) != 0 {
		source, ok := self.harnessEvsRepo.(rgVersionsSource)
		if !ok {
			return nil, errHarnessEvsUnavailable
		}
		return source.RgFileVersions(ctx, ref, refId, head, names)
	}
	copied, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	defer copied.Close()
	versions := map[string]*RgFileVersion{}
	for _, name := range names {
		if info, err := copied.Lstat(name); err == nil && !info.IsDir() {
			versions[name] = &RgFileVersion{ByteCount: info.Size(), Link: info.Mode()&fs.ModeSymlink != 0, TimeMs: info.ModTime().UnixMilli()}
		}
	}
	return versions, nil
}

// See rgVersionsSource. A copy's file has the time of its last change alone.
func (self *harnessCopyRepo) RgCreatedTimeMs(ctx context.Context, ref []byte, name string) (int64, error) {
	if len(ref) != 0 {
		if source, ok := self.harnessEvsRepo.(rgVersionsSource); ok {
			return source.RgCreatedTimeMs(ctx, ref, name)
		}
		return 0, errHarnessEvsUnavailable
	}
	versions, err := self.RgFileVersions(ctx, ref, Id{}, 0, []string{name})
	if err != nil || versions[name] == nil {
		return 0, err
	}
	return versions[name].TimeMs, nil
}

// What a search for names asks a repository, whose index holds nothing of a copy.
func (self *harnessCopyRepo) FileNames(ctx context.Context, ref []byte, git bool) (*FileNames, error) {
	if len(ref) != 0 {
		source, ok := self.harnessEvsRepo.(fileNamesSource)
		if !ok {
			return nil, errHarnessEvsUnavailable
		}
		return source.FileNames(ctx, ref, git)
	}
	copied, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	defer copied.Close()
	names := &FileNames{}
	return names, copied.walk(ctx, "", func(name string, info fs.FileInfo) error {
		names.Files = append(names.Files, &FileName{Path: name, Kind: harnessCopyKind(info), Size: uint64(max(0, info.Size())), ChangedSeconds: info.ModTime().Unix(),
			WriterId: self.signer, Hidden: strings.HasPrefix(path.Base(name), "."), Tainted: copied.untrusted})
		return nil
	})
}

type fileNamesSource interface {
	FileNames(ctx context.Context, ref []byte, git bool) (*FileNames, error)
}
