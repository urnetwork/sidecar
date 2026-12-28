//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// A sparse worktree of the bundled git's as a search reads it (rg_sparse.go), and the question it puts to the ref's
// index (DESIGN-COMPUTE §32.4's Worktrees and narrowing).
//
//	reader  .git/ur/state says the worktree is this git's and defers blobs; one it does not say so of is left alone. The
//	        repository is wired over the files as they stand: unlike OpenGitRepository nothing is probed, cleaned or
//	        written, so a search changes no worktree but by the blobs it fetches
//	index   the index is kept at a ref's head, and the worktree stands at the commit it was checked out at, so a row
//	        rules an unfetched file out only where the path's current signed version names the very blob the
//	        worktree's index names: then the row is that blob's. A path changed since, moved, gone, unindexed or
//	        unreadable is a candidate, read as any other. The ref asked is the one the blob's promise names, which the
//	        clone read it from
//	store   a worktree that borrows the device's store has its promises and its fetched blobs there (git_borrow.go). What a
//	        search fetches, or finds there already, is copied into the worktree's own objects, so that a later search in
//	        a process that opens no store reads it and asks nobody
//	agent   an agent's search reaches the network through the git tool's own checks: the repo listed and readable for
//	        this sidecar, an untrusted worktree or push tainting the run before a byte of it is read (§13.6)

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
)

// The repository of a worktree cloned sparse, to read: nil for a directory that is none.
func openGitSparseReader(fileSystem GitFileSystem, settings *GitSettings) (*GitRepository, error) {
	content, err := gitReadFile(fileSystem, gitStateName, settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state := &gitRepositoryState{}
	if err := json.Unmarshal(content, state); err != nil || state.Version != gitRepositoryStateVersion {
		return nil, fmt.Errorf("%w: .git/ur/state does not read", ErrGitNoRepository)
	}
	if !state.Lazy {
		return nil, nil
	}
	habits, err := gitReadHabits(fileSystem, settings)
	if err != nil {
		return nil, err
	}
	if habits == nil {
		habits = &GitWorktreeHabits{}
	}
	repository := &GitRepository{fileSystem: fileSystem, settings: settings, state: state}
	repository.wire(habits)
	return repository, nil
}

// The oid each of paths has in the worktree's index, of those its checkout left out.
func (self *GitRepository) unfetchedOids(paths []string) (map[string]EvsGitOid, error) {
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	asked := make(map[string]bool, len(paths))
	for _, name := range paths {
		asked[name] = true
	}
	oids := map[string]EvsGitOid{}
	for _, entry := range index.Entries {
		if entry.Unwritten && entry.Stage == 0 && entry.Mode != EvsGitModeGitlink && asked[entry.Path] {
			oids[entry.Path] = entry.Oid
		}
	}
	return oids, nil
}

// Fetches the blobs of paths the checkout left out, as a command's first read of each would, and keeps each in the
// worktree's own objects.
func (self *GitRepository) fetchUnfetched(ctx context.Context, paths []string) error {
	oids, err := self.unfetchedOids(paths)
	if err != nil {
		return err
	}
	wanted := make([]EvsGitOid, 0, len(oids))
	for _, name := range paths {
		if oid, ok := oids[name]; ok {
			wanted = append(wanted, oid)
		}
	}
	if err := self.objects.FetchPromised(ctx, wanted); err != nil {
		return err
	}
	return self.keepBorrowed(ctx, wanted)
}

// Copies into the worktree's own objects those of oids that only the store it borrows holds. Each is read there as any
// command reads it, admitted and held to its oid, and is written with nothing borrowed in sight: a store that borrows
// writes no object that it can read already.
func (self *GitRepository) keepBorrowed(ctx context.Context, oids []EvsGitOid) error {
	own := newGitObjectStore(self.fileSystem, self.settings)
	keep := func(oid EvsGitOid) error {
		kind, size, content, err := self.objects.OpenGitObject(ctx, oid)
		if err != nil {
			return err
		}
		defer content.Close()
		written, err := own.WriteGitObjectFrom(kind, content, size)
		if err == nil && written != oid {
			err = fmt.Errorf("%w: a borrowed object that is not its oid", ErrGitObjectCorrupt)
		}
		return err
	}
	for _, oid := range oids {
		if own.Local(oid) || !self.objects.borrowed(oid) {
			continue
		}
		if err := keep(oid); err != nil {
			return err
		}
	}
	return nil
}

// The size of each of paths the checkout left out, by path: as its promise states it, or as the store the worktree
// borrows holds it. A path that neither knows is not answered.
func (self *GitRepository) unfetchedSizes(ctx context.Context, paths []string) (map[string]uint64, error) {
	oids, err := self.unfetchedOids(paths)
	if err != nil {
		return nil, err
	}
	sizes := map[string]uint64{}
	for name, oid := range oids {
		if self.objects.here(oid) {
			_, size, content, err := self.objects.OpenGitObject(ctx, oid)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// one that does not open says why when it is read
			if err == nil {
				content.Close()
				sizes[name] = uint64(size)
			}
			continue
		}
		locator, err := self.promises.read(oid)
		if err != nil {
			return nil, err
		}
		if locator != nil {
			sizes[name] = locator.Size
		}
	}
	return sizes, nil
}

// Those of paths, left out of the checkout and not fetched since, that the index of the ref each came from shows hold
// no match of query: see the file header's index row. The repository is connected.
func (self *GitRepository) rgRuledOut(ctx context.Context, query *SearchQuery, paths []string) ([]string, error) {
	_, repo, err := self.connected()
	if err != nil {
		return nil, err
	}
	ruledOut := []string{}
	if query.Empty() {
		return ruledOut, nil
	}
	oids, err := self.unfetchedOids(paths)
	if err != nil {
		return nil, err
	}
	table := self.promises
	refIds := []Id{}
	refPaths := map[Id][]string{}
	for _, name := range paths {
		oid, ok := oids[name]
		if !ok || self.objects.Local(oid) {
			continue
		}
		locator, err := table.read(oid)
		if err != nil {
			return nil, err
		}
		if locator == nil {
			continue
		}
		if _, asked := refPaths[locator.RefId]; !asked {
			refIds = append(refIds, locator.RefId)
		}
		refPaths[locator.RefId] = append(refPaths[locator.RefId], name)
	}
	for _, refId := range refIds {
		head, err := repo.pinnedHead(ctx, refId)
		if err != nil {
			return nil, err
		}
		candidates := repo.rgIndexAt(ctx, nil, refId, head.Version, query, true, false)
		if candidates == nil {
			continue
		}
		candidates.oids = oids
		candidates.verdicts = map[string]rgIndexVerdict{}
		for names := range slices.Chunk(refPaths[refId], DefaultEvsFormatSettings().ReadMaxPathCount) {
			candidates.judge(ctx, names, false)
			for _, name := range names {
				if candidates.verdicts[name].excluded {
					ruledOut = append(ruledOut, name)
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return ruledOut, nil
}

// An agent's workspace as its search's host.
type rgSparseAgentHost struct {
	harness   *Harness
	call      *HarnessCall
	workspace *harnessWorkspace
	// Each worktree's connection, tried once.
	connections map[*rgSparseWorktree]error
}

// The host of an agent's search, nil for a call with no run.
func newRgSparseAgentHost(harness *Harness, call *HarnessCall, workspace *harnessWorkspace) rgSparseHost {
	if harness == nil || call == nil || call.Run() == nil || workspace == nil || workspace.container != nil {
		return nil
	}
	return &rgSparseAgentHost{harness: harness, call: call, workspace: workspace, connections: map[*rgSparseWorktree]error{}}
}

// See rgSparseHost: what a fetch writes counts against the workspace's cap.
func (self *rgSparseAgentHost) open(ctx context.Context, name string) (*rgSparseOpened, error) {
	if info, err := self.workspace.root.Lstat(harnessWorkspaceHostName(path.Join(name, gitStateName))); err != nil || !info.Mode().IsRegular() {
		return nil, nil
	}
	used, err := self.workspace.Usage()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(self.workspace.HostPath(), harnessWorkspaceHostName(name))
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, NewGitCapBudget(self.workspace.CapByteCount(), used))
	if err != nil {
		return nil, err
	}
	return &rgSparseOpened{fileSystem: fileSystem, close: closeFileSystem, dir: dir, inside: "."}, nil
}

// Connects a worktree's repository to its remote's network once, its run tainted first where the worktree holds what
// an untrusted push brought.
func (self *rgSparseAgentHost) connect(ctx context.Context, worktree *rgSparseWorktree) error {
	if err, tried := self.connections[worktree]; tried {
		return err
	}
	err := func() error {
		if self.harness.network == nil {
			return ErrGitNotConnected
		}
		if gitWorktreeUntrusted(worktree.fileSystem) {
			if err := self.call.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
				return fmt.Errorf("%w: %w", errHarnessDesignTaint, err)
			}
		}
		remote, err := ParseGitRemoteUrl(worktree.repository.Remote())
		if err != nil {
			return err
		}
		args, err := NewGitTool(self.harness, nil).connection(self.call, worktree.fileSystem)(ctx, remote)
		if err != nil {
			return err
		}
		// the worktree is where the git tool finds it, which keeps its history in the device's store
		args.Directory, args.Temporary = worktree.dir, true
		return worktree.repository.Connect(args)
	}()
	if ctx.Err() == nil {
		self.connections[worktree] = err
	}
	return err
}

// See rgSparseHost.
func (self *rgSparseAgentHost) ruleOut(ctx context.Context, worktree *rgSparseWorktree, query *SearchQuery, paths []string) ([]string, error) {
	if err := self.connect(ctx, worktree); err != nil {
		return nil, err
	}
	return worktree.repository.rgRuledOut(ctx, query, paths)
}

// See rgSparseHost.
func (self *rgSparseAgentHost) sizes(ctx context.Context, worktree *rgSparseWorktree, paths []string) (map[string]uint64, error) {
	if err := self.connect(ctx, worktree); err != nil {
		return nil, err
	}
	return worktree.repository.unfetchedSizes(ctx, paths)
}

// See rgSparseHost.
func (self *rgSparseAgentHost) fetch(ctx context.Context, worktree *rgSparseWorktree, paths []string) error {
	if err := self.connect(ctx, worktree); err != nil {
		return err
	}
	if err := worktree.repository.fetchUnfetched(ctx, paths); err != nil {
		return harnessEvsError(err)
	}
	return nil
}
