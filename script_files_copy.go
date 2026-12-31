//go:build !ios_extension && !sidecar_http

// Git in a script's folders (DESIGN-COMPUTE §61.2): each repo's folder has a .git, so that git works there as in a
// clone. What it is goes by who writes the repo:
//
//	a git repo   as it is on its main branch, until the script changes a file there or runs git: then the folder is a
//	             working copy, a clone in this device's own state, one for each run and one for the person. What a
//	             script changes stays there until git commits and pushes it
//	any other    each change is saved as it is made (scriptFiles.save), so there is nothing to commit. Its .git is its
//	             history as evs exports it, a commit for each version, made anew where the repo has moved since
//	before that  .git holds only HEAD and config, made up as they are read, so that looking around makes no clone
//
// The daemon's git.run runs the commands, the clone among them, with its own checks (git_daemon.go): this file finds and
// reads the folder. A script of the Harness's own agent has its copies in the agent's workspace, and the git tool makes
// them (harness_copies.go). A copy that holds what an untrusted push brought taints an agent's runs before a byte of it is
// given, by the mark that git left. Every name is opened beneath the copy's folder, whatever a link there says, and none
// that is written leads to what git keeps.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/urnetwork/sidecar/protocol"
)

const DaemonMethodScriptCopy = "files.script.copy"

// Which repository's copy files.script.copy is to find.
type ScriptCopyParams struct {
	Network string `json:"network,omitempty"`
	RepoId  Id     `json:"repo_id"`
	// A save was answered with ScriptUncopied, so that git writes it, whatever is known of it by now.
	Git bool `json:"git,omitempty"`
}

// Where the copy is, or what has to come first.
type ScriptCopyReply struct {
	Refusal *ScriptRefusal `json:"refusal,omitempty"`
	// The copy's folder on this computer, where git.run runs.
	Directory string `json:"directory,omitempty"`
	// Nothing is there yet: git.run's clone makes it, in the folder's parent under the folder's name.
	Clone bool `json:"clone,omitempty"`
	// Where what stood there before is now, for a repository of files that git writes since.
	Kept string `json:"kept,omitempty"`
	// It is a repo's history, which git only reads. Its files aren't written out yet where Reset says so.
	History bool `json:"history,omitempty"`
	Reset   bool `json:"reset,omitempty"`
}

// A git repo's file can't be changed before its folder is a working copy: files.script.copy makes the way for one.
const ScriptUncopied = "uncopied"

const (
	scriptGitName = ".git"
	// Beside a history's export: the repo's version it was made at.
	scriptHistoryName = "ur-version"
	// Whose copies those of the person's own scripts are, and those of an agent whose run isn't known.
	scriptPersonName = "person"
	scriptAgentName  = "agent"
)

var (
	errScriptNoCopy = errors.New("this device keeps no working copy of a repository; clone it to /tmp")
	errScriptGit    = errors.New("only git changes its own files")
)

// The folder of a working copy. Names are from it, with / between their parts and "" for the folder itself. A link is
// followed, but for Lstat, and never out of the folder.
type scriptCopy interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
	// By name. syscall.ENOTDIR for a file.
	ReadDir(name string) ([]fs.DirEntry, error)
	Open(name string) (scriptCopyFile, error)
	// Writes a file whole, and makes the folders on its way.
	WriteFile(name string, content []byte) error
	// Takes away a file, a link or an empty folder.
	Remove(name string) error
	Close() error
}

// An opened file of a copy.
type scriptCopyFile interface {
	io.ReaderAt
	io.Closer
}

// The terminal's copy, a folder on this computer.
type scriptRootCopy struct {
	root *os.Root
}

// See scriptCopy.
func (self *scriptRootCopy) Lstat(name string) (fs.FileInfo, error) {
	return self.root.Lstat(scriptCopyName(name))
}

// See scriptCopy.
func (self *scriptRootCopy) Stat(name string) (fs.FileInfo, error) {
	return self.root.Stat(scriptCopyName(name))
}

// See scriptCopy.
func (self *scriptRootCopy) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(self.root.FS(), path.Clean("./"+name))
}

// See scriptCopy.
func (self *scriptRootCopy) Open(name string) (scriptCopyFile, error) {
	return self.root.Open(scriptCopyName(name))
}

// Where name lands in the copy with its links followed, which only git may change where that is git's.
func (self *scriptRootCopy) landed(name string) (string, error) {
	held, ok := harnessFollowLinks(name, func(name string) (string, error) { return self.root.Readlink(scriptCopyName(name)) })
	if !ok {
		return "", fs.ErrPermission
	}
	if harnessInGit(held) {
		return "", errScriptGit
	}
	return held, nil
}

// See scriptCopy.
func (self *scriptRootCopy) WriteFile(name string, content []byte) error {
	held, err := self.landed(name)
	if err != nil {
		return err
	}
	if err := self.root.MkdirAll(scriptCopyName(path.Dir(held)), 0o755); err != nil {
		return err
	}
	return self.root.WriteFile(scriptCopyName(held), content, 0o644)
}

// See scriptCopy.
func (self *scriptRootCopy) Remove(name string) error {
	folder, err := self.landed(path.Dir(name))
	if err != nil {
		return err
	}
	return self.root.Remove(scriptCopyName(path.Join(folder, path.Base(name))))
}

// See scriptCopy.
func (self *scriptRootCopy) Close() error { return self.root.Close() }

// A repo's copy where there is one, opened so that no name leads out of it. nil for none.
func (self *scriptFiles) openCopy(ctx context.Context, repoId Id) (scriptCopy, error) {
	if self.agentCopy != nil {
		return self.agentCopy(ctx, repoId)
	}
	if self.copies == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(filepath.Join(self.copies, repoId.String()))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := root.Lstat(scriptGitName); err != nil {
		root.Close()
		return nil, nil
	}
	if _, err := root.Lstat(filepath.FromSlash(gitUntrustedName)); err == nil {
		if guard := evsContentGuardOf(ctx); guard != nil {
			if err := guard.taintContent(ctx); err != nil {
				root.Close()
				return nil, err
			}
		}
	}
	return &scriptRootCopy{root: root}, nil
}

// Makes the working copy of an agent's run.
func (self *scriptFiles) copyMade(ctx context.Context, repoId Id) (*ScriptCopyReply, error) {
	if self.makeCopy == nil {
		return &ScriptCopyReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Text: errScriptNoCopy.Error()}}, nil
	}
	if _, refusal, err := self.repoOf(repoId, protocol.AclAction_ACL_ACTION_WRITE); refusal != nil || err != nil {
		return &ScriptCopyReply{Refusal: refusal}, err
	}
	if err := self.makeCopy(ctx, repoId); err != nil {
		return &ScriptCopyReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Text: err.Error()}}, nil
	}
	return &ScriptCopyReply{}, nil
}

func (self *scriptFiles) isGit(ctx context.Context, repoId Id) bool {
	return self.isGitOf(ctx, repoId, self.network.EvsRepoRemotes(scriptKinds(self.network, repoId))[repoId].RefMode, func() map[Id]bool { return harnessMadeForGit(ctx, self.network) })
}

// Whether git writes a repository of that mode. "" is one whose mode isn't known now, and not one of files: the client knows
// it only while it holds the newest version (EvsClient.HeldMainRefModes). A clone that stands says it then as well. made is
// asked for those that were made for Git.
func (self *scriptFiles) isGitOf(ctx context.Context, repoId Id, mode string, made func() map[Id]bool) bool {
	return mode == scriptRefModeGit || mode == "" && (self.hasClone(ctx, repoId) || made()[repoId])
}

// Whether a repository's folder is a clone, which only one that git writes has. Nothing of it is opened for a caller here.
func (self *scriptFiles) hasClone(ctx context.Context, repoId Id) bool {
	if self.agentCopy != nil {
		copied, err := self.agentCopy(ctx, repoId)
		if copied != nil {
			copied.Close()
		}
		// one that can't be opened says so where it is read
		return copied != nil || err != nil
	}
	if self.copies == "" {
		return false
	}
	directory := filepath.Join(self.copies, repoId.String(), scriptGitName)
	if _, err := os.Lstat(directory); err != nil {
		return false
	}
	_, err := os.Lstat(filepath.Join(directory, scriptHistoryName))
	return errors.Is(err, fs.ErrNotExist)
}

// Whether a path is .git or below it.
func scriptIsGitPath(name string) bool {
	return name == scriptGitName || strings.HasPrefix(name, scriptGitName+"/")
}

// The copy a place is read from: a git repo's for all of its files, and any repo's for what is in .git. nil where evs
// itself is read.
func (self *scriptFiles) copyFor(ctx context.Context, place *ScriptPlace) (scriptCopy, error) {
	if place.Ref != "" || !scriptIsGitPath(place.Path) && !self.isGit(ctx, place.RepoId) {
		return nil, nil
	}
	return self.openCopy(ctx, place.RepoId)
}

// What the first change in a repository's working copy is answered with.
func ScriptUnpushedText(folder string) string {
	git := "git -C " + harnessNoteWord(folder)
	return harnessShownName(folder) + " is a Git repository: its changes stay on this device until " + git + " add -A, " + git + " commit -m \"...\" and " + git + " push"
}

// The made up files of .git before there is a copy, nil for another name.
func (self *scriptFiles) generatedGit(repoId Id, name string) []byte {
	switch name {
	case scriptGitName + "/HEAD":
		return []byte("ref: refs/heads/" + harnessEvsMainRef + "\n")
	case scriptGitName + "/config":
		url := ""
		if identity := self.network.Identity(); identity != nil {
			url = EvsRepoIdUrl(identity, repoId)
		}
		return fmt.Appendf(nil, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = %s\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"%s\"]\n\tremote = origin\n\tmerge = refs/heads/%s\n",
			url, harnessEvsMainRef, harnessEvsMainRef)
	}
	return nil
}

func scriptGeneratedEntries(name string) []*ScriptEntry {
	if name == scriptGitName {
		return []*ScriptEntry{{Name: "HEAD"}, {Name: "config"}}
	}
	return nil
}

func scriptCopyRefusal(err error) *ScriptRefusal {
	switch {
	case errors.Is(err, errScriptGit):
		return &ScriptRefusal{Kind: ScriptDenied, Text: errScriptGit.Error()}
	case errors.Is(err, fs.ErrNotExist), strings.Contains(err.Error(), "not a directory"):
		return &ScriptRefusal{Kind: ScriptAbsent}
	case errors.Is(err, fs.ErrPermission), strings.Contains(err.Error(), "path escapes from parent"):
		// os.Root names no error for a link that leads out of it
		return &ScriptRefusal{Kind: ScriptDenied}
	}
	return nil
}

func scriptCopyName(name string) string {
	if name == "" {
		return "."
	}
	return filepath.FromSlash(name)
}

func scriptCopyList(copied scriptCopy, name string) (*ScriptListReply, error) {
	entries, err := copied.ReadDir(name)
	if errors.Is(err, syscall.ENOTDIR) {
		return &ScriptListReply{Refusal: &ScriptRefusal{Kind: ScriptNotFolder}}, nil
	}
	if err != nil {
		if refusal := scriptCopyRefusal(err); refusal != nil {
			return &ScriptListReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	reply := &ScriptListReply{Entries: []*ScriptEntry{}}
	for _, entry := range entries {
		reply.Entries = append(reply.Entries, &ScriptEntry{Name: entry.Name(), Folder: entry.IsDir(), Generated: name == "" && entry.Name() == scriptGitName})
	}
	return reply, nil
}

// A copy's file as a version: its time is all that tells one content from another.
func scriptCopyVersion(info fs.FileInfo) *ScriptVersion {
	return &ScriptVersion{Version: uint64(info.ModTime().UnixNano()), ByteCount: info.Size(), TimeMillis: info.ModTime().UnixMilli(), Copied: true}
}

func scriptCopyStat(copied scriptCopy, name string) (*ScriptStatReply, error) {
	info, err := copied.Stat(name)
	if err == nil && info.IsDir() {
		err = fs.ErrNotExist
	}
	if err != nil {
		if refusal := scriptCopyRefusal(err); refusal != nil {
			return &ScriptStatReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	return &ScriptStatReply{Version: scriptCopyVersion(info)}, nil
}

func (self *scriptFiles) copyRead(copied scriptCopy, params *ScriptReadParams) (*ScriptReadReply, error) {
	stat, err := scriptCopyStat(copied, params.Path)
	if err != nil {
		return nil, err
	}
	if stat.Refusal != nil {
		return &ScriptReadReply{Refusal: stat.Refusal}, nil
	}
	if 0 < params.Offset && params.Version != stat.Version.Version {
		return &ScriptReadReply{Refusal: &ScriptRefusal{Kind: ScriptChanged}}, nil
	}
	file, err := copied.Open(params.Path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.NewSectionReader(file, params.Offset, self.settings.PartByteCount))
	if err != nil {
		return nil, err
	}
	return &ScriptReadReply{Version: stat.Version, Content: content}, nil
}

// Changes a working copy, whose git tells what was changed. Nothing of it reaches evs before a push.
func scriptCopySave(copied scriptCopy, changes []*ScriptChange) (*ScriptSaveReply, error) {
	refuse := func(kind string, name string) *ScriptSaveReply {
		return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: kind, Path: name}}
	}
	for _, change := range changes {
		if scriptIsGitPath(change.Path) {
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: errScriptGit.Error()}}, nil
		}
		if change.Folder {
			continue
		}
		standing, err := scriptCopyStat(copied, change.Path)
		if err != nil {
			return nil, err
		}
		version := uint64(0)
		if standing.Version != nil {
			version = standing.Version.Version
		}
		if version != change.BaseVersion {
			return refuse(ScriptChanged, change.Path), nil
		}
	}
	reply, folders := &ScriptSaveReply{Copied: true}, []string{}
	for _, change := range changes {
		name := change.Path
		if change.Folder {
			folders = append(folders, name)
			reply.Versions = append(reply.Versions, &ScriptVersion{})
			continue
		}
		if change.Remove {
			if err := copied.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				if refusal := scriptCopyRefusal(err); refusal != nil {
					refusal.Path = change.Path
					return &ScriptSaveReply{Refusal: refusal}, nil
				}
				return nil, err
			}
			removeEmptyFolders(copied, path.Dir(change.Path))
			reply.Versions = append(reply.Versions, &ScriptVersion{})
			continue
		}
		if err := copied.WriteFile(name, change.Content); err != nil {
			if refusal := scriptCopyRefusal(err); refusal != nil {
				refusal.Path = change.Path
				return &ScriptSaveReply{Refusal: refusal}, nil
			}
			return nil, err
		}
		info, err := copied.Stat(name)
		if err != nil {
			return nil, err
		}
		reply.Versions = append(reply.Versions, scriptCopyVersion(info))
	}
	slices.Sort(folders)
	for _, name := range slices.Backward(folders) {
		// the last file of most took them along
		if err := copied.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return reply, nil
}

// A folder whose last file went goes too, as git has it.
func removeEmptyFolders(copied scriptCopy, name string) {
	for name != "." && name != "/" {
		if copied.Remove(name) != nil {
			return
		}
		name = path.Dir(name)
	}
}
