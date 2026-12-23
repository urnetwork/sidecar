//go:build !ios_extension && !sidecar_http

// Linked worktrees (DESIGN-COMPUTE §13.5's worktree row, §52.8's Q-JJ-7): more than one worktree of one repository, in
// the layout stock git gives them (gitrepository-layout), so either git reads the other's.
//
//	layout    the linked worktree's .git is a file naming <main>/.git/worktrees/<name>, which names the worktree back
//	          (gitdir) and the shared directory (commondir). Both are read and must agree before anything else is
//	mapping   the bundled git's code sees one .git/: HEAD, the index, a merge's files, the temporaries and the disk's
//	          habits are the worktree's own, and everything else is shared, as git's path.c splits them: the refs, the
//	          objects, the config, the place in the device's store, the replay states and the untrusted mark, so a
//	          linked worktree carries its repository's taint and brings it its own (§52.8's Q-JJ-7)
//	addresses .git/worktrees/<name>/ and, from a linked one, .git/main-worktree/ are the others' own files
//	roots     every worktree's HEAD, index and merge are the repository's roots, for what may be read and for what the
//	          device's store keeps (git_borrow.go)
//	branches  a branch is checked out in one worktree at a time, and is not deleted while it is, as git has it
//
// Not safe for concurrent use: one command's.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	gitLinkedDirectory = ".git/worktrees"
	// The main worktree's own files as a linked one names them, git's main-worktree/ (gitrevisions).
	gitMainWorktreeDirectory = ".git/main-worktree"
	// The directory gitProbeHabits probes in stands where the worktree's files do.
	gitProbePrefix = "ur/probe-"
)

// A branch another worktree of the repository has checked out.
var ErrGitBranchElsewhere = errors.New("git: a branch of another worktree")

// Whether rest, a name under .git/, is a linked worktree's own.
func gitLinkedOwn(rest string) bool {
	rest = strings.TrimSuffix(rest, gitLockSuffix)
	first, _, _ := strings.Cut(rest, "/")
	if first == "ur" {
		return ".git/"+rest == gitHabitsName || ".git/"+rest == gitUrTempDirectory || strings.HasPrefix(".git/"+rest, gitUrTempDirectory+"/")
	}
	if !slices.Contains(threadGitCommonNames, first) {
		return true
	}
	return slices.ContainsFunc(threadGitWorktreeExceptions, func(exception string) bool {
		return rest == exception || strings.HasPrefix(rest, exception+"/")
	})
}

// A linked worktree's file system over its own files and its repository's: see the file header's mapping row.
type gitLinkedFileSystem struct {
	// The linked worktree's files.
	GitFileSystem
	// The main worktree's, whose .git is shared.
	main GitFileSystem
	name string
}

// The file system a name is in, and its name there.
func (self *gitLinkedFileSystem) at(name string) (GitFileSystem, string) {
	name = path.Clean(name)
	rest, found := strings.CutPrefix(name, ".git/")
	if !found {
		if name == ".git" {
			return self.main, name
		}
		return self.GitFileSystem, name
	}
	if of, found := strings.CutPrefix(name, gitMainWorktreeDirectory+"/"); found {
		return self.main, ".git/" + of
	}
	if probe, found := strings.CutPrefix(rest, gitProbePrefix); found {
		return self.GitFileSystem, ".ur-probe-" + probe
	}
	if gitLinkedOwn(rest) {
		return self.main, gitLinkedDirectory + "/" + self.name + "/" + rest
	}
	return self.main, name
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Lstat(name string) (fs.FileInfo, error) {
	fileSystem, name := self.at(name)
	return fileSystem.Lstat(name)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Open(name string) (io.ReadCloser, error) {
	fileSystem, name := self.at(name)
	return fileSystem.Open(name)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	fileSystem, name := self.at(name)
	return fileSystem.Create(name, perm, exclusive)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Remove(name string) error {
	fileSystem, name := self.at(name)
	return fileSystem.Remove(name)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) MkdirAll(name string, perm fs.FileMode) error {
	fileSystem, name := self.at(name)
	return fileSystem.MkdirAll(name, perm)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) ReadDir(name string) ([]fs.DirEntry, error) {
	fileSystem, name := self.at(name)
	return fileSystem.ReadDir(name)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Symlink(target string, name string) error {
	fileSystem, name := self.at(name)
	return fileSystem.Symlink(target, name)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Readlink(name string) (string, error) {
	fileSystem, name := self.at(name)
	return fileSystem.Readlink(name)
}

// See GitFileSystem.
func (self *gitLinkedFileSystem) Chmod(name string, mode fs.FileMode) error {
	fileSystem, name := self.at(name)
	return fileSystem.Chmod(name, mode)
}

// See GitFileSystem. A temporary moves from the repository to the worktree's files, which may be on another disk, as a
// copy: what stood there goes first, so a stop leaves the file short, as git's own write does, and its next status
// says so.
func (self *gitLinkedFileSystem) Rename(oldName string, newName string) error {
	from, oldName := self.at(oldName)
	to, newName := self.at(newName)
	if from == to {
		return from.Rename(oldName, newName)
	}
	info, err := from.Lstat(oldName)
	if err != nil {
		return err
	}
	if held, err := to.Lstat(newName); err == nil && !held.IsDir() {
		if err := to.Remove(newName); err != nil {
			return err
		}
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := from.Readlink(oldName)
		if err != nil {
			return err
		}
		if err := to.Symlink(target, newName); err != nil {
			return err
		}
		return from.Remove(oldName)
	}
	if err := gitCopyFile(from, oldName, to, newName, info); err != nil {
		return err
	}
	return from.Remove(oldName)
}

// Copies a file between two file systems, its blocks shared where the host can.
func gitCopyFile(from GitFileSystem, oldName string, to GitFileSystem, newName string, info fs.FileInfo) error {
	in, err := from.Open(oldName)
	if err != nil {
		return err
	}
	defer in.Close()
	if file, ok := in.(*os.File); ok {
		if cloner, ok := to.(gitFileCloner); ok {
			if cloned, err := cloner.cloneFile(file, newName, info.Mode().Perm(), info.Size()); err != nil || cloned {
				return err
			}
		}
	}
	out, err := to.Create(newName, info.Mode().Perm(), true)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// See gitFileCloner.
func (self *gitLinkedFileSystem) cloneFile(source *os.File, name string, perm fs.FileMode, byteCount int64) (bool, error) {
	fileSystem, name := self.at(name)
	cloner, ok := fileSystem.(gitFileCloner)
	if !ok {
		return false, nil
	}
	return cloner.cloneFile(source, name, perm, byteCount)
}

// A worktree's file system opened at a directory, and its repository's place.
type gitOpenedWorktree struct {
	GitFileSystem
	// The main worktree's absolute directory, this one's own where it is no linked one.
	mainDirectory string
	// The linked worktree's name, "" for the main one.
	linkedName string
	close      func() error
}

// Opens the worktree at directory, an absolute path, through open, which answers a directory's own file system and
// refuses one its caller may not reach: a linked worktree's repository is opened through it too.
func openGitWorktree(directory string, open func(directory string) (GitFileSystem, func() error, error)) (*gitOpenedWorktree, error) {
	directory = filepath.Clean(directory)
	tree, closeTree, err := open(directory)
	if err != nil {
		return nil, err
	}
	opened := &gitOpenedWorktree{GitFileSystem: tree, mainDirectory: directory, close: closeTree}
	info, err := tree.Lstat(".git")
	if err != nil || !info.Mode().IsRegular() {
		// a directory, or none yet, as clone and init find it
		return opened, nil
	}
	mainDirectory, name, err := gitReadLinkFile(tree, directory)
	if err != nil {
		return nil, errors.Join(err, closeTree())
	}
	main, closeMain, err := open(mainDirectory)
	if err != nil {
		return nil, errors.Join(err, closeTree())
	}
	if err := gitCheckLink(main, mainDirectory, name, directory); err != nil {
		return nil, errors.Join(err, closeMain(), closeTree())
	}
	opened.GitFileSystem = &gitLinkedFileSystem{GitFileSystem: tree, main: main, name: name}
	opened.mainDirectory, opened.linkedName = mainDirectory, name
	opened.close = func() error { return errors.Join(closeTree(), closeMain()) }
	return opened, nil
}

// The most bytes of the files that link two worktrees: a path's.
const gitLinkFileByteCount = 64 * 1024

// The main worktree and the name a linked worktree's .git file gives.
func gitReadLinkFile(tree GitFileSystem, directory string) (string, string, error) {
	refused := fmt.Errorf("%w: a .git file that names no linked worktree", ErrGitNoRepository)
	content, err := gitReadFile(tree, ".git", gitLinkFileByteCount)
	if err != nil {
		return "", "", err
	}
	named, found := strings.CutPrefix(strings.TrimSuffix(string(content), "\n"), "gitdir: ")
	if !found || strings.ContainsAny(named, "\n\x00") {
		return "", "", refused
	}
	named = filepath.FromSlash(named)
	if !filepath.IsAbs(named) {
		named = filepath.Join(directory, named)
	}
	worktrees, name := filepath.Split(filepath.Clean(named))
	gitDirectory := filepath.Dir(filepath.Clean(worktrees))
	if filepath.Base(worktrees) != path.Base(gitLinkedDirectory) || filepath.Base(gitDirectory) != ".git" || !gitLinkedNameValid(name) {
		return "", "", refused
	}
	return filepath.Dir(gitDirectory), name, nil
}

// Whether name may be a linked worktree's: one component, none of git's own.
func gitLinkedNameValid(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00\n") && !gitDotGitName(name)
}

// Refuses a link the repository does not name back.
func gitCheckLink(main GitFileSystem, mainDirectory string, name string, directory string) error {
	own := gitLinkedDirectory + "/" + name
	common, err := gitReadFile(main, own+"/commondir", gitLinkFileByteCount)
	if err != nil {
		return fmt.Errorf("%w: the repository has no worktree of that name", ErrGitNoRepository)
	}
	back, err := gitReadFile(main, own+"/gitdir", gitLinkFileByteCount)
	if err != nil || path.Clean(strings.TrimSpace(string(common))) != "../.." || !gitSameFile(gitLinkedBack(back, mainDirectory, name), filepath.Join(directory, ".git")) {
		return fmt.Errorf("%w: the repository names another worktree there", ErrGitNoRepository)
	}
	return nil
}

// The linked worktree's .git file as its gitdir names it, from the directory gitdir is in where it is relative, as
// stock git's worktree.useRelativePaths writes it.
func gitLinkedBack(content []byte, mainDirectory string, name string) string {
	back := filepath.FromSlash(strings.TrimSpace(string(content)))
	if !filepath.IsAbs(back) {
		back = filepath.Join(mainDirectory, filepath.FromSlash(gitLinkedDirectory), name, back)
	}
	return filepath.Clean(back)
}

// Whether two absolute paths are one file: by name, or by what they lead to where a directory above is a link.
func gitSameFile(a string, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	held, err := os.Lstat(a)
	if err != nil {
		return false
	}
	other, err := os.Lstat(b)
	return err == nil && os.SameFile(held, other)
}

// The name of the linked worktree fileSystem is of, "" for a main one's.
func gitLinkedNameOf(fileSystem GitFileSystem) string {
	if linked, ok := fileSystem.(*gitLinkedFileSystem); ok {
		return linked.name
	}
	return ""
}

// The directory of each worktree's own files as fileSystem names them, this one's (.git) first, then the main one's
// for a linked one, then each linked one's in name order.
func gitWorktreeDirectories(fileSystem GitFileSystem) ([]string, error) {
	directories := []string{".git"}
	own := gitLinkedNameOf(fileSystem)
	if own != "" {
		directories = append(directories, gitMainWorktreeDirectory)
	}
	entries, err := fileSystem.ReadDir(gitLinkedDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return directories, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != own && gitLinkedNameValid(entry.Name()) {
			directories = append(directories, gitLinkedDirectory+"/"+entry.Name())
		}
	}
	return directories, nil
}

// The HEAD in a worktree's own directory, nil where it has none, as one half made has not.
func (self *GitRepository) headOf(directory string) (*GitHead, error) {
	if directory == ".git" {
		return self.refs.Head()
	}
	content, err := gitReadFile(self.fileSystem, directory+"/"+path.Base(gitHeadName), self.settings.RefByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	oid, symbolic, err := gitParseRefContents(content)
	if err != nil {
		return nil, err
	}
	return &GitHead{Symbolic: symbolic, Oid: oid}, nil
}

// Refuses branch where another worktree of the repository has it checked out.
func (self *GitRepository) checkBranchElsewhere(branch string) error {
	directories, err := gitWorktreeDirectories(self.fileSystem)
	if err != nil {
		return err
	}
	for _, directory := range directories[1:] {
		head, err := self.headOf(directory)
		if err != nil {
			return err
		}
		if head != nil && head.Symbolic == GitBranchPrefix+branch {
			return fmt.Errorf("%w: '%s' is used by the worktree '%s'", ErrGitBranchElsewhere, branch, path.Base(directory))
		}
	}
	return nil
}
