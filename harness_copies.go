//go:build !ios_extension && !sidecar_http

// An agent's changes in the Git repositories of the network, before it pushes them (DESIGN-COMPUTE §61.2): the first change
// of a run, and the first git that it runs there, make the repository's folder under /evs a working copy of that run's own.
// From then on its shell and each of its tools find the copy's files there, and nobody else does until git push.
//
//	where    a folder of the agent's workspace for each repository, which no tool lists. So a copy counts against the
//	         workspace's limit, stands as long as the workspace does, and is kept like a clone where it isn't pushed
//	whose    the caller's rights open the repository each time, and .git/config names it, no more: a copy whose config
//	         names another one is none
//	marks    a copy that holds what an untrusted push brought taints a run before a byte of it is given, by the mark
//	         that git left (gitMarkUntrusted)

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

// Opens the working copy of a repository in a workspace, nil for none. Set where the bundled git is part of the build.
var harnessOpenCopy func(workspace *harnessWorkspace, network harnessDesignNetwork, repoId Id) (*harnessCopy, error)

// One working copy, open. Its folder is a path of the workspace.
type harnessCopy struct {
	scriptCopy
	folder    string
	untrusted bool
}

// The working copy that ctx's call has for a repository, nil for none. What came from outside taints the call's run first.
func harnessCopyOf(ctx context.Context, network harnessDesignNetwork, repoId Id) (*harnessCopy, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || harnessOpenCopy == nil || call.Run() == nil || call.Workspace() == nil || call.Workspace().inContainer() {
		return nil, nil
	}
	copied, err := harnessOpenCopy(call.Workspace(), network, repoId)
	if err != nil || copied == nil {
		return nil, err
	}
	if copied.untrusted {
		if guard := evsContentGuardOf(ctx); guard != nil {
			err = guard.taintContent(ctx)
		} else if err = call.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
			err = fmt.Errorf("%w: %w", errHarnessDesignTaint, err)
		}
		if err != nil {
			return nil, errors.Join(err, copied.Close())
		}
	}
	return copied, nil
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
