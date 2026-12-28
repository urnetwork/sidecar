//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A terminal's search of a sparse worktree (DESIGN-COMPUTE §32.4's Worktrees; rg_sparse.go): ur rg walks and reads the
// terminal's files in its own process, which holds no network, and asks the daemon, as ur git does for a lazy blob,
// for the two things that need one. files.rg_sparse names the worktree and paths of it its checkout left out:
//
//	narrow  with groups, what a match needs of the index's keys, it answers the paths the ref's index rules out
//	fetch   with fetch, it brings their blobs into the worktree's own store, each held to its oid, but for those past the
//	        size the terminal reads, whose sizes it answers
//
// It answers no file's text, reads no path but the worktree's .git, and takes no path the worktree's index does not list
// as left out. The network is the one the worktree's remote names, resolved as git.run resolves it (git_daemon.go), and
// the taint is git.run's: the caller's runs are tainted, fsynced, before an untrusted push's bytes land, and before a
// worktree that holds some is touched; a caller whose process cannot be read gets none.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The daemon's half of a terminal's search of a sparse worktree.
const DaemonMethodRgSparse = "files.rg_sparse"

var (
	// files.rg_sparse's params that do not read.
	errDaemonRgSparseParams = errors.New("files.rg_sparse takes dir, a sparse worktree's absolute top, paths of it, and either groups or fetch")
	// A directory that is no sparse worktree of the bundled git's.
	errDaemonRgSparseNone = errors.New("the directory is no sparse clone of ur git's")
)

// files.rg_sparse's params.
type DaemonRgSparseParams struct {
	// The worktree's absolute top.
	Dir string `json:"dir"`
	// Paths of it its checkout left out.
	Paths []string `json:"paths"`
	// Every group must match; a group matches where one of its alternatives has every key in the file.
	Groups [][][]uint32 `json:"groups,omitempty"`
	// Bring the paths' blobs, in place of the question.
	Fetch bool `json:"fetch,omitempty"`
	// With Fetch, the most bytes of a blob to bring, 0 for no limit.
	MaxByteCount int64 `json:"max_byte_count,omitempty"`
}

// files.rg_sparse's answer.
type DaemonRgSparseResult struct {
	// Those of the paths that hold no match.
	RuledOut []string `json:"ruled_out,omitempty"`
	// The sizes of those past MaxByteCount, whose blobs were not brought.
	Large map[string]uint64 `json:"large,omitempty"`
}

// Asks the daemon files.rg_sparse: the terminal's control session.
type RgSparseAsk func(ctx context.Context, params *DaemonRgSparseParams, result *DaemonRgSparseResult) error

// files.rg_sparse over the backends git.run acts through.
func DaemonRgSparseMethod(backends *DaemonGitBackends) *DaemonMethod {
	if backends == nil {
		backends = &DaemonGitBackends{}
	}
	return &DaemonMethod{Name: DaemonMethodRgSparse, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &DaemonRgSparseParams{}
		if err := json.Unmarshal(call.Params, params); err != nil || !filepath.IsAbs(params.Dir) || len(params.Paths) == 0 ||
			params.Fetch == (0 < len(params.Groups)) || params.MaxByteCount < 0 {
			return nil, errDaemonRgSparseParams
		}
		repository, closeRepository, err := openDaemonRgSparse(ctx, backends, call, params.Dir)
		if err != nil {
			return nil, err
		}
		defer closeRepository()
		if params.Fetch {
			large, err := repository.fetchUnfetched(ctx, params.Paths, params.MaxByteCount)
			if err != nil {
				return nil, err
			}
			return &DaemonRgSparseResult{Large: large}, nil
		}
		query := &SearchQuery{}
		for _, alternatives := range params.Groups {
			group := []*SearchTerm{}
			for _, keys := range alternatives {
				group = append(group, &SearchTerm{trigrams: indexKeySet(keys)})
			}
			query.Groups = append(query.Groups, group)
		}
		ruledOut, err := repository.rgRuledOut(ctx, query, params.Paths)
		if err != nil {
			return nil, err
		}
		return &DaemonRgSparseResult{RuledOut: ruledOut}, nil
	}}
}

// Opens the sparse worktree at dir for the call and connects it to its remote's network.
func openDaemonRgSparse(ctx context.Context, backends *DaemonGitBackends, call *DaemonCall, dir string) (*GitRepository, func() error, error) {
	fileSystem, closeFileSystem, err := backends.openDirectory(dir)
	if err != nil {
		return nil, nil, err
	}
	repository, err := func() (_ *GitRepository, returnErr error) {
		repository, err := openGitSparseReader(fileSystem, backends.gitSettings())
		if err != nil {
			return nil, err
		}
		if repository == nil {
			return nil, errDaemonRgSparseNone
		}
		defer func() {
			if returnErr != nil {
				repository.Close()
			}
		}()
		remote, err := ParseGitRemoteUrl(repository.Remote())
		if err != nil {
			return nil, err
		}
		network, err := backends.networkFor(call, remote.Network)
		if err != nil {
			return nil, err
		}
		pid := 0
		if call.Hello != nil {
			pid = int(call.Hello.PeerPid)
		}
		if gitWorktreeUntrusted(fileSystem) {
			if err := gitDaemonTaint(ctx, network, pid); err != nil {
				return nil, fmt.Errorf("%w: %w", errGitDaemonUntrusted, err)
			}
		}
		args, err := gitDaemonConnection(ctx, call, network, remote, dir, fileSystem)
		if err != nil {
			return nil, err
		}
		return repository, repository.Connect(args)
	}()
	if err != nil {
		return nil, nil, errors.Join(err, closeFileSystem())
	}
	return repository, func() error { return errors.Join(repository.Close(), closeFileSystem()) }, nil
}

// A terminal's directory as its search's host.
type rgSparseTerminalHost struct {
	// The absolute directory searched.
	dir string
	ask RgSparseAsk
}

// See rgSparseHost: the directory searched may lie below its worktree's top.
func (self *rgSparseTerminalHost) open(ctx context.Context, name string) (*rgSparseOpened, error) {
	dir, inside := filepath.Join(self.dir, filepath.FromSlash(name)), "."
	if name == "." {
		top := gitFindWorktree(dir)
		if top == "" {
			return nil, nil
		}
		below, err := filepath.Rel(top, dir)
		if err != nil {
			return nil, err
		}
		dir, inside = top, filepath.ToSlash(below)
	}
	if info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(gitStateName))); err != nil || !info.Mode().IsRegular() {
		return nil, nil
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		return nil, err
	}
	return &rgSparseOpened{fileSystem: fileSystem, close: closeFileSystem, dir: dir, inside: inside}, nil
}

// See rgSparseHost.
func (self *rgSparseTerminalHost) ruleOut(ctx context.Context, worktree *rgSparseWorktree, query *SearchQuery, paths []string) ([]string, error) {
	params := &DaemonRgSparseParams{Dir: worktree.dir, Paths: paths}
	for _, group := range query.Groups {
		alternatives := [][]uint32{}
		for _, term := range group {
			alternatives = append(alternatives, []uint32(term.trigrams))
		}
		params.Groups = append(params.Groups, alternatives)
	}
	result := &DaemonRgSparseResult{}
	if err := self.asked(ctx, params, result); err != nil {
		return nil, err
	}
	return result.RuledOut, nil
}

// See rgSparseHost.
func (self *rgSparseTerminalHost) fetch(ctx context.Context, worktree *rgSparseWorktree, paths []string, maxByteCount int64) (map[string]uint64, error) {
	result := &DaemonRgSparseResult{}
	err := self.asked(ctx, &DaemonRgSparseParams{Dir: worktree.dir, Paths: paths, Fetch: true, MaxByteCount: maxByteCount}, result)
	return result.Large, err
}

// Asks the daemon, where the terminal reaches one.
func (self *rgSparseTerminalHost) asked(ctx context.Context, params *DaemonRgSparseParams, result *DaemonRgSparseResult) error {
	if self.ask == nil {
		return ErrGitNotConnected
	}
	return self.ask(ctx, params, result)
}
