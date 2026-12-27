//go:build !ios_extension && !sidecar_http

// git worktree add, list and remove (DESIGN-COMPUTE §13.5's worktree row; Q-JJ-7), over git_linked_worktree.go's layout,
// each as stock git does it:
//
//	add     [-b <branch>] [--detach] <path> [<commit-ish>]: a branch of that name is checked out, one only origin
//	        holds made from it, any other commit detached; with none named, a branch named after the directory, new
//	        at HEAD where none stands. The directory must be absent or empty, and a branch in use elsewhere is
//	        refused. The sparse prefix is the repository's. One that fails leaves neither the directory's files, nor
//	        the branch, nor the link
//	list    [--porcelain]: the main worktree, then the linked ones by directory, each with its commit and branch, and
//	        `prunable` for one whose directory is gone
//	remove  [--force] <path>: refused for the main worktree and the one it runs in, and without --force for one that
//	        holds a change or an untracked file. Its branch and commits stay, the repository's
//
// The caller says which directories may be reached and how an answer names one (GitWorktreeDirectories): the Harness
// takes its workspace's alone, by their names in it, and a container's worktrees take none.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The directories a command may make, list and remove worktrees at.
type GitWorktreeDirectories struct {
	// The main worktree of the repository the command runs in, an absolute directory.
	Main string
	// The command's own worktree's, the same for the main one.
	Own string
	// The absolute directory a path argument names, or why this caller may not reach it.
	Resolve func(name string) (string, error)
	// A directory as an answer names it.
	Show func(directory string) string
	// A directory's file system, the directory made where create is set.
	Open func(directory string, create bool) (GitFileSystem, func() error, error)
	// Removes an empty directory.
	Remove func(directory string) error
}

// A caller with no directory to put a worktree at.
var errGitWorktreeNowhere = errors.New("git: worktrees are not linked here; clone the repo again beside this one, which costs its files alone")

// One worktree as list answers it.
type gitListedWorktree struct {
	// The directory of its own files as this repository names it, and its place on the host.
	own       string
	directory string
	head      *GitHead
	oid       *EvsGitOid
	gone      bool
}

// worktree add, list or remove.
func gitRunWorktree(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	form, _ := rest.next()
	run := map[string]func(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error{
		"add": gitRunWorktreeAdd, "list": gitRunWorktreeList, "remove": gitRunWorktreeRemove,
	}[form]
	if run == nil {
		out.err("usage: git worktree (add | list | remove)")
		out.exitCode = 129
		return nil
	}
	if args.Worktrees == nil {
		return errGitWorktreeNowhere
	}
	return run(ctx, args, settings, rest, out)
}

// The repository's worktrees, the main one first, then by directory.
func (self *GitRepository) listWorktrees(directories *GitWorktreeDirectories) ([]*gitListedWorktree, error) {
	names, err := gitWorktreeDirectories(self.fileSystem)
	if err != nil {
		return nil, err
	}
	worktrees := []*gitListedWorktree{}
	for _, name := range names {
		worktree := &gitListedWorktree{own: name, directory: directories.Main}
		switch {
		case name == ".git":
			worktree.directory = directories.Own
		case name != gitMainWorktreeDirectory:
			back, err := gitReadFile(self.fileSystem, name+"/gitdir", gitLinkFileByteCount)
			if errors.Is(err, fs.ErrNotExist) {
				// half made, by a command under way or one that stopped
				continue
			}
			if err != nil {
				return nil, err
			}
			worktree.directory = filepath.Dir(gitLinkedBack(back, directories.Main, path.Base(name)))
			opened, closeOpened, err := directories.Open(worktree.directory, false)
			if err != nil {
				worktree.gone = true
			} else {
				_, _, err := gitReadLinkFile(opened, worktree.directory)
				worktree.gone = err != nil
				closeOpened()
			}
		}
		if worktree.head, err = self.headOf(name); err != nil {
			return nil, err
		}
		if worktree.head == nil {
			continue
		}
		if worktree.oid = worktree.head.Oid; worktree.oid == nil {
			if worktree.oid, err = self.refs.Read(worktree.head.Symbolic); err != nil {
				return nil, err
			}
		}
		worktrees = append(worktrees, worktree)
	}
	slices.SortFunc(worktrees, func(a *gitListedWorktree, b *gitListedWorktree) int {
		if (a.directory == directories.Main) != (b.directory == directories.Main) {
			if a.directory == directories.Main {
				return -1
			}
			return 1
		}
		return strings.Compare(a.directory, b.directory)
	})
	return worktrees, nil
}

// worktree list [--porcelain].
func gitRunWorktreeList(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	porcelain := false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		porcelain = porcelain || arg == "--porcelain"
		return arg == "--porcelain", nil
	})
	if err != nil {
		return err
	}
	if 0 < len(names) {
		return &gitUnknownOptionError{option: names[0]}
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	worktrees, err := repository.listWorktrees(args.Worktrees)
	if err != nil {
		return err
	}
	width := 0
	for _, worktree := range worktrees {
		width = max(width, len([]rune(args.Worktrees.Show(worktree.directory))))
	}
	for _, worktree := range worktrees {
		shown := args.Worktrees.Show(worktree.directory)
		if porcelain {
			oid := EvsGitOid{}
			if worktree.oid != nil {
				oid = *worktree.oid
			}
			out.out("worktree "+shown, "HEAD "+oid.String())
			if worktree.head.Symbolic != "" {
				out.out("branch " + worktree.head.Symbolic)
			} else {
				out.out("detached")
			}
			if worktree.gone {
				out.out("prunable gitdir file points to non-existent location")
			}
			out.out("")
			continue
		}
		at := "(detached HEAD)"
		if worktree.head.Symbolic != "" {
			at = "[" + strings.TrimPrefix(worktree.head.Symbolic, GitBranchPrefix) + "]"
		}
		if worktree.gone {
			at += " prunable"
		}
		out.out(shown + strings.Repeat(" ", 1+width-len([]rune(shown))) + " " + gitDiffAbbrev(repository.objects, worktree.oid, settings) + " " + at)
	}
	return nil
}

// What add checks out: a branch, new at target where create is set, or target itself.
type gitWorktreeStart struct {
	branch   string
	create   bool
	tracking string
	target   EvsGitOid
	// Its name among the repository's linked worktrees: the one asked for, "" for the folder's, then the one it got.
	name string
}

// What the arguments of add name: see the file header's add row.
func (self *GitRepository) worktreeStart(ctx context.Context, branch string, detach bool, directory string, rev string) (*gitWorktreeStart, error) {
	head := func(name string) (*EvsGitOid, error) {
		if GitCheckRefName(name) != nil {
			return nil, nil
		}
		return self.refs.Read(name)
	}
	start := &gitWorktreeStart{branch: branch, create: branch != ""}
	if branch == "" && !detach {
		named := rev
		if rev == "" {
			// the directory's name names the branch, made where none stands
			named = filepath.Base(directory)
		}
		held, err := head(GitBranchPrefix + named)
		if err != nil {
			return nil, err
		}
		if held != nil {
			start.branch, start.target = named, *held
			return start, nil
		}
		tracked, err := head(GitRemotePrefix + named)
		if err != nil {
			return nil, err
		}
		if tracked != nil {
			start.branch, start.create, start.tracking, start.target = named, true, named, *tracked
			return start, nil
		}
		if rev == "" {
			start.branch, start.create = named, true
		}
	}
	if start.create {
		if err := GitCheckRefName(GitBranchPrefix + start.branch); err != nil {
			return nil, err
		}
		if held, err := self.refs.Read(GitBranchPrefix + start.branch); err != nil {
			return nil, err
		} else if held != nil {
			return nil, fmt.Errorf("%w: '%s'", ErrGitBranchExists, start.branch)
		}
	}
	if rev == "" {
		rev = GitHeadRef
	}
	var err error
	start.target, err = self.ResolveRev(ctx, rev)
	return start, err
}

// worktree add [-b <branch>] [--detach] <path> [<commit-ish>].
func gitRunWorktreeAdd(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	branch, detach := "", false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		if arg == "--detach" {
			detach = true
			return true, nil
		}
		value, matched, err := rest.value(arg, "", "-b")
		if matched {
			branch = value
		}
		return matched, err
	})
	if err != nil {
		return err
	}
	if len(names) == 0 || 2 < len(names) || branch != "" && detach {
		out.err("usage: git worktree add [-b <new-branch> | --detach] <path> [<commit-ish>]")
		out.exitCode = 129
		return nil
	}
	directory, err := args.Worktrees.Resolve(names[0])
	if err != nil {
		return err
	}
	rev := ""
	if len(names) == 2 {
		rev = names[1]
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	start, err := repository.worktreeStart(ctx, branch, detach, directory, rev)
	if err != nil {
		return err
	}
	abbrev := gitDiffAbbrev(repository.objects, &start.target, settings)
	switch {
	case start.branch == "":
		out.err("Preparing worktree (detached HEAD " + abbrev + ")")
	case start.create:
		out.err("Preparing worktree (new branch '" + start.branch + "')")
	default:
		out.err("Preparing worktree (checking out '" + start.branch + "')")
	}
	if err := repository.addWorktree(ctx, args, settings, directory, start); err != nil {
		return err
	}
	commit, err := repository.objects.ReadCommit(ctx, start.target)
	if err != nil {
		return err
	}
	subject := ""
	if commit.Commit != nil {
		subject, _, _ = strings.Cut(string(commit.Commit.Message), "\n")
	}
	out.out("HEAD is now at " + abbrev + " " + subject)
	return nil
}

// Makes the linked worktree at directory and checks start out in it.
func (self *GitRepository) addWorktree(ctx context.Context, args *GitRunArgs, settings *GitSettings, directory string, start *gitWorktreeStart) (err error) {
	if start.branch != "" && !start.create {
		if head, err := self.refs.Head(); err != nil {
			return err
		} else if head.Symbolic == GitBranchPrefix+start.branch {
			return fmt.Errorf("%w: '%s' is used by this worktree", ErrGitBranchElsewhere, start.branch)
		}
		if err := self.checkBranchElsewhere(start.branch); err != nil {
			return err
		}
	}
	if directory == args.Worktrees.Main || strings.HasPrefix(directory, filepath.Join(args.Worktrees.Main, ".git")+string(filepath.Separator)) {
		return ErrGitCloneTargetNotEmpty
	}
	tree, closeTree, err := args.Worktrees.Open(directory, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeTree()) }()
	entries, err := tree.ReadDir(".")
	if err != nil {
		return err
	}
	if 0 < len(entries) {
		return fmt.Errorf("%w: '%s'", ErrGitCloneTargetNotEmpty, args.Worktrees.Show(directory))
	}
	main := self.fileSystem
	if linked, ok := main.(*gitLinkedFileSystem); ok {
		main = linked.main
	}
	name, err := gitClaimWorktreeName(main, cmp.Or(start.name, filepath.Base(directory)), filepath.Join(directory, ".git"))
	if err != nil {
		return err
	}
	start.name = name
	own := gitLinkedDirectory + "/" + name
	made := false
	defer func() {
		if err != nil {
			gitRemoveAll(tree, ".")
			args.Worktrees.Remove(directory)
			gitRemoveAll(main, own)
			if made {
				err = errors.Join(err, self.refs.Delete(GitBranchPrefix+start.branch, &start.target))
			}
		}
	}()
	if start.create {
		if err := self.refs.Update(GitBranchPrefix+start.branch, start.target, nil); err != nil {
			return err
		}
		made = true
		if start.tracking != "" {
			if err := self.SetUpstream(start.branch, GitBranchPrefix+start.tracking); err != nil {
				return err
			}
		}
	}
	head := start.target.String()
	if start.branch != "" {
		head = gitSymbolicPrefix + GitBranchPrefix + start.branch
	}
	for _, file := range []struct{ name, content string }{{name: "commondir", content: "../.."}, {name: path.Base(gitHeadName), content: head}} {
		if err := gitWriteFile(main, own+"/"+file.name, []byte(file.content+"\n"), 0o644); err != nil {
			return err
		}
	}
	link := filepath.ToSlash(filepath.Join(args.Worktrees.Main, ".git", "worktrees", name))
	if err := gitWriteFile(tree, ".git", []byte("gitdir: "+link+"\n"), 0o644); err != nil {
		return err
	}
	linkedArgs := *args
	linkedArgs.FileSystem = &gitLinkedFileSystem{GitFileSystem: tree, main: main, name: name}
	linked, err := gitRunOpen(ctx, &linkedArgs, settings)
	if err != nil {
		return err
	}
	commit, err := linked.objects.ReadCommit(ctx, start.target)
	if err != nil {
		return err
	}
	lock, err := linked.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	checkout, err := linked.worktree.Checkout(ctx, &GitCheckoutArgs{Tree: commit.TreeOid, SparsePrefix: linked.state.Sparse}, &GitIndex{})
	if err != nil {
		return err
	}
	return lock.Commit(checkout.Index)
}

// Makes a linked worktree's own directory under the first free name after base, naming the worktree's .git file, which
// claims it: two commands never take one name.
func gitClaimWorktreeName(main GitFileSystem, base string, gitFile string) (string, error) {
	base = strings.Map(func(r rune) rune {
		if strings.ContainsRune("/\\:*?\"<>| \x00\n\r\t~^[]", r) {
			return '-'
		}
		return r
	}, base)
	if !gitLinkedNameValid(base) {
		base = "worktree"
	}
	for at := 0; ; at += 1 {
		name := base
		if 0 < at {
			name += strconv.Itoa(at)
		}
		own := gitLinkedDirectory + "/" + name
		if err := main.MkdirAll(own, 0o755); err != nil {
			return "", err
		}
		file, err := main.Create(own+"/gitdir", 0o644, true)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = file.Write([]byte(filepath.ToSlash(gitFile) + "\n"))
		if err = errors.Join(err, file.Close()); err != nil {
			gitRemoveAll(main, own)
			return "", err
		}
		return name, nil
	}
}

// worktree remove [--force] <path>.
func gitRunWorktreeRemove(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	force := false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		if arg == "--force" || arg == "-f" {
			force = true
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	if len(names) != 1 {
		out.err("usage: git worktree remove [-f | --force] <path>")
		out.exitCode = 129
		return nil
	}
	directory, err := args.Worktrees.Resolve(names[0])
	if err != nil {
		return err
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	worktrees, err := repository.listWorktrees(args.Worktrees)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(worktrees, func(worktree *gitListedWorktree) bool {
		return gitSameFile(filepath.Join(worktree.directory, ".git"), filepath.Join(directory, ".git"))
	})
	switch {
	case at < 0:
		out.fail(128, fmt.Errorf("'%s' is not a working tree", names[0]))
		return nil
	case worktrees[at].directory == args.Worktrees.Main:
		out.fail(128, fmt.Errorf("'%s' is a main working tree", names[0]))
		return nil
	case worktrees[at].own == ".git":
		out.fail(128, fmt.Errorf("'%s' is the worktree this runs in; run it in another", names[0]))
		return nil
	}
	worktree := worktrees[at]
	main := repository.fileSystem
	if linked, ok := main.(*gitLinkedFileSystem); ok {
		main = linked.main
	}
	if _, err := main.Lstat(worktree.own + "/locked"); err == nil {
		out.fail(128, errors.New("cannot remove a locked working tree"))
		return nil
	}
	if !worktree.gone {
		if err := repository.removeWorktree(ctx, args, settings, worktree, force); err != nil {
			return err
		}
	}
	gitRemoveAll(main, worktree.own)
	if _, err := main.Lstat(worktree.own); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("git: the worktree's files in the repository were not all removed")
	}
	if left, err := main.ReadDir(gitLinkedDirectory); err == nil && len(left) == 0 {
		main.Remove(gitLinkedDirectory)
	}
	return nil
}

// A worktree that holds what a removal would lose.
var errGitWorktreeDirty = errors.New("git: it contains modified or untracked files, use --force to delete it")

// Removes a linked worktree's files, refused without force where it holds a change.
func (self *GitRepository) removeWorktree(ctx context.Context, args *GitRunArgs, settings *GitSettings, worktree *gitListedWorktree, force bool) (err error) {
	tree, closeTree, err := args.Worktrees.Open(worktree.directory, false)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, closeTree())
		if err == nil {
			err = args.Worktrees.Remove(worktree.directory)
		}
	}()
	if !force {
		main := self.fileSystem
		if linked, ok := main.(*gitLinkedFileSystem); ok {
			main = linked.main
		}
		linkedArgs := *args
		linkedArgs.FileSystem = &gitLinkedFileSystem{GitFileSystem: tree, main: main, name: path.Base(worktree.own)}
		linked, err := gitRunOpen(ctx, &linkedArgs, settings)
		if err != nil {
			return err
		}
		status, err := linked.Status(ctx)
		if err != nil {
			return err
		}
		if status.Merging || 0 < len(status.Files) || 0 < len(status.Untracked) {
			return fmt.Errorf("%w: '%s'", errGitWorktreeDirty, args.Worktrees.Show(worktree.directory))
		}
	}
	gitRemoveAll(tree, ".")
	if left, err := tree.ReadDir("."); err != nil || 0 < len(left) {
		return fmt.Errorf("git: the worktree's files were not all removed")
	}
	return nil
}
