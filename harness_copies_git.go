//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The working copy that an agent's run has of a Git repository of the network (harness_copies.go), made and opened with the
// bundled git: a clone in the agent's workspace.
//
//	made     under the folder's lock, by the caller's own way to the repository (GitTool.connection): one that it may not
//	         read makes none, whatever a .git/config names. A clone that was cut off is made anew
//	marked   a clone that brought what others wrote is marked and taints no run by itself: the names that git status
//	         prints are what ls prints. Opening a file of it taints, and so does any other command of git's
//	opened   only where the clone ended, and where its .git names this very repository. Git goes by its own state there
//	         (git_repository.go), and writes .git/config anew from it, so a changed config names nothing

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"syscall"
)

// Written last into a copy, as it is whole.
const harnessCopyWholeName = ".git/ur/copy"

// A folder in the place of a repository's working copy that is one of another.
var errHarnessCopyOther = errors.New("its .git names another repository, so nothing in it is opened")

// The Harness opens and makes working copies where git is built in.
func init() {
	harnessOpenCopy, harnessMakeCopy = openHarnessCopy, makeHarnessCopy
}

// See harnessOpenCopy.
func openHarnessCopy(workspace *harnessWorkspace, network harnessDesignNetwork, repoId Id) (copied *harnessCopy, err error) {
	folder := harnessCopyFolder(repoId)
	if !gitWorkspaceHasMetadata(workspace, folder) {
		return nil, nil
	}
	opened, _, err := openGitWorkspaceWorktree(workspace, folder)
	if err != nil {
		return nil, err
	}
	defer func() {
		if copied == nil {
			err = errors.Join(err, opened.close())
		}
	}()
	if _, err := opened.Lstat(harnessCopyWholeName); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	state, err := gitReadState(opened.GitFileSystem, DefaultGitSettings())
	if err != nil {
		return nil, err
	}
	if state.Remote != EvsRepoIdUrl(network.Identity(), repoId) {
		return nil, errHarnessCopyOther
	}
	return &harnessCopy{scriptCopy: &gitCopy{gitOpenedWorktree: opened}, folder: folder, untrusted: gitWorktreeUntrusted(opened.GitFileSystem),
		mark: func() error { return gitMarkUntrusted(opened.GitFileSystem) }}, nil
}

// Makes the working copy that call's run has of a repository, where it has none.
func (self *GitTool) makeCopy(ctx context.Context, call *HarnessCall, repoId Id) (err error) {
	workspace, folder := harnessCopiesWorkspace(call), harnessCopyFolder(repoId)
	return workspace.withMutation(folder, func() error {
		stands, err := openHarnessCopy(workspace, self.harness.network, repoId)
		if err != nil {
			return err
		}
		if stands != nil {
			return stands.Close()
		}
		opened, _, err := openGitWorkspaceWorktree(workspace, folder)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, opened.close()) }()
		gitRemoveAll(opened.GitFileSystem, ".")
		address := EvsRepoIdUrl(self.harness.network.Identity(), repoId)
		remote, err := ParseGitRemoteUrl(address)
		if err != nil {
			return err
		}
		evs, err := self.connection(call, opened.GitFileSystem)(ctx, remote)
		if err != nil {
			return err
		}
		evs.Directory, evs.Temporary = opened.mainDirectory, true
		evs.Taint = func(context.Context) error { return gitMarkUntrusted(opened.GitFileSystem) }
		repository, _, err := GitClone(ctx, &GitCloneArgs{Url: address, FileSystem: opened.GitFileSystem, Settings: self.settings, Evs: evs})
		if err != nil {
			return err
		}
		if err := repository.Close(); err != nil {
			return err
		}
		return gitWriteFileAtomic(opened.GitFileSystem, gitUrDirectory, harnessCopyWholeName, []byte("whole\n"), 0o644, true)
	})
}

// A working copy's folder on git's file system, whose links lead nowhere else than in the folder.
type gitCopy struct {
	*gitOpenedWorktree
}

// name as git's file system has it, with every link on the way followed, and the last one too where isLast.
func (self *gitCopy) held(name string, isLast bool) (string, error) {
	folder, last := name, ""
	if !isLast {
		folder, last = path.Split(name)
	}
	held, ok := harnessFollowLinks(folder, self.gitOpenedWorktree.Readlink)
	if !ok {
		return "", fs.ErrPermission
	}
	return path.Join(".", held, last), nil
}

// See scriptCopy.
func (self *gitCopy) Lstat(name string) (fs.FileInfo, error) {
	held, err := self.held(name, false)
	if err != nil {
		return nil, err
	}
	return self.gitOpenedWorktree.Lstat(held)
}

// See scriptCopy.
func (self *gitCopy) Stat(name string) (fs.FileInfo, error) {
	held, err := self.held(name, true)
	if err != nil {
		return nil, err
	}
	return self.gitOpenedWorktree.Lstat(held)
}

// See scriptCopy.
func (self *gitCopy) ReadDir(name string) ([]fs.DirEntry, error) {
	held, err := self.held(name, true)
	if err != nil {
		return nil, err
	}
	info, err := self.gitOpenedWorktree.Lstat(held)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, syscall.ENOTDIR
	}
	return self.gitOpenedWorktree.ReadDir(held)
}

// See scriptCopy.
func (self *gitCopy) Open(name string) (scriptCopyFile, error) {
	held, err := self.held(name, true)
	if err != nil {
		return nil, err
	}
	file, err := self.gitOpenedWorktree.Open(held)
	if err != nil {
		return nil, err
	}
	if opened, ok := file.(scriptCopyFile); ok {
		return opened, nil
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	return &gitCopyContent{Reader: bytes.NewReader(content)}, nil
}

// A file of a file system that gives no part of one.
type gitCopyContent struct {
	*bytes.Reader
}

// Its bytes are in memory.
func (*gitCopyContent) Close() error { return nil }

// See scriptCopy.
func (self *gitCopy) WriteFile(name string, content []byte) error {
	held, err := self.held(name, true)
	if err != nil {
		return err
	}
	if harnessInGit(held) {
		return errScriptGit
	}
	if err := self.MkdirAll(path.Dir(held), 0o755); err != nil {
		return err
	}
	return gitWriteFile(self.gitOpenedWorktree.GitFileSystem, held, content, 0o644)
}

// See scriptCopy.
func (self *gitCopy) Remove(name string) error {
	held, err := self.held(name, false)
	if err != nil {
		return err
	}
	if harnessInGit(held) {
		return errScriptGit
	}
	return self.gitOpenedWorktree.Remove(held)
}

// See scriptCopy.
func (self *gitCopy) Close() error { return self.close() }

// See harnessMakeCopy.
func makeHarnessCopy(ctx context.Context, call *HarnessCall, repoId Id) error {
	tool, _, ok := call.agent.commandTool(ctx, harnessUrCommand{tool: HarnessToolGit})
	git, isBundled := tool.(*GitTool)
	if !ok || !isBundled {
		return errHarnessCopyNoGit
	}
	if err := git.makeCopy(ctx, call, repoId); err != nil {
		places := harnessPlacesOf(ctx, git.harness.network, git.harness.clock.Now())
		return fmt.Errorf("%s couldn't be copied for your changes: %w", harnessShownName(strings.TrimSuffix(places.Path(repoId, ""), "/")), err)
	}
	return nil
}
