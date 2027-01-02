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
// reads the folder. A copy that holds what an untrusted push brought taints an agent's runs before a byte of it is given,
// by the mark git.run left. Every name is opened beneath the copy's folder, whatever a link there says.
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
)

const DaemonMethodScriptCopy = "files.script.copy"

// A git repo's file can't be changed before its folder is a working copy: files.script.copy makes the way for one.
const ScriptUncopied = "uncopied"

const (
	scriptGitName = ".git"
	// Below a device's state, the copies of each network, of each caller.
	scriptCopiesName = "scripts"
	// Beside a history's export: the repo's version it was made at (script_copies_export.go).
	scriptHistoryName = "ur-version"
	// Whose copies those of the person's own scripts are, and those of an agent whose run isn't known.
	scriptPersonName = "person"
	scriptAgentName  = "agent"
)

var (
	errScriptNoCopy = errors.New("this device keeps no working copy of a repository; clone it to /tmp")
	errScriptGit    = errors.New("only git changes its own files")
)

// A repo's copy where there is one, opened so that no name leads out of it. nil for none.
func (self *scriptFiles) openCopy(ctx context.Context, repoId Id) (*os.Root, error) {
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
	return root, nil
}

// Whether git writes the repo, so a script's changes go to a working copy.
func (self *scriptFiles) isGit(repoId Id) bool {
	return self.isGitOf(repoId, self.network.EvsRepoRemotes(scriptKinds(self.network, repoId))[repoId].RefMode)
}

// Whether git writes a repo of that mode. "" is one whose mode isn't known now, and not one of files: a clone that stands says
// it then, and what is changed in it is read from there.
func (self *scriptFiles) isGitOf(repoId Id, mode string) bool {
	return mode == scriptRefModeGit || mode == "" && self.hasClone(repoId)
}

// Whether a repo's folder is a clone, which only one that git writes has, and not the export of a history.
func (self *scriptFiles) hasClone(repoId Id) bool {
	if self.copies == "" {
		return false
	}
	git := filepath.Join(self.copies, repoId.String(), scriptGitName)
	if _, err := os.Lstat(filepath.Join(git, "HEAD")); err != nil {
		return false
	}
	_, err := os.Lstat(filepath.Join(git, scriptHistoryName))
	return errors.Is(err, fs.ErrNotExist)
}

// Whether a path is .git or below it.
func scriptIsGitPath(name string) bool {
	return name == scriptGitName || strings.HasPrefix(name, scriptGitName+"/")
}

// The copy a place is read from: a git repo's for all of its files, and any repo's for what is in .git. nil where evs
// itself is read.
func (self *scriptFiles) copyFor(ctx context.Context, place *ScriptPlace) (*os.Root, error) {
	switch {
	case place.Ref != "":
		return nil, nil
	case scriptIsGitPath(place.Path):
		return self.openCopy(ctx, place.RepoId)
	case self.isGit(place.RepoId):
		return self.openClone(ctx, place.RepoId)
	}
	return nil, nil
}

// openCopy of a clone alone: an export can stand there still, from when the repo's mode wasn't known.
func (self *scriptFiles) openClone(ctx context.Context, repoId Id) (*os.Root, error) {
	if !self.hasClone(repoId) {
		return nil, nil
	}
	return self.openCopy(ctx, repoId)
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

// The made up entries of .git before there is a copy, nil for another folder.
func scriptGeneratedEntries(name string) []*ScriptEntry {
	if name == scriptGitName {
		return []*ScriptEntry{{Name: "HEAD"}, {Name: "config"}}
	}
	return nil
}

// What a script is told of an error of the working copy's file system, nil for one that isn't a refusal.
func scriptCopyRefusal(err error) *ScriptRefusal {
	switch {
	case errors.Is(err, fs.ErrNotExist), strings.Contains(err.Error(), "not a directory"):
		return &ScriptRefusal{Kind: ScriptAbsent}
	case errors.Is(err, fs.ErrPermission), strings.Contains(err.Error(), "path escapes from parent"):
		// os.Root names no error for a link that leads out of it
		return &ScriptRefusal{Kind: ScriptDenied}
	}
	return nil
}

// A script's path as the working copy's root takes it, "." for the root itself.
func scriptCopyName(name string) string {
	if name == "" {
		return "."
	}
	return filepath.FromSlash(name)
}

// A folder of the working copy, with its own .git marked as no part of the repo's files.
func scriptCopyList(copied *os.Root, name string) (*ScriptListReply, error) {
	entries, err := fs.ReadDir(copied.FS(), path.Clean("./"+name))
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
	return &ScriptVersion{Version: uint64(info.ModTime().UnixNano()), ByteCount: info.Size(), TimeMillis: info.ModTime().UnixMilli()}
}

// A file of the working copy, whose modification time stands for its version. A folder is absent.
func scriptCopyStat(copied *os.Root, name string) (*ScriptStatReply, error) {
	info, err := copied.Stat(scriptCopyName(name))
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

// One part of a file of the working copy, as read gives one of a file in EVS.
func (self *scriptFiles) copyRead(copied *os.Root, params *ScriptReadParams) (*ScriptReadReply, error) {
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
	file, err := copied.Open(scriptCopyName(params.Path))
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
func scriptCopySave(copied *os.Root, changes []*ScriptChange) (*ScriptSaveReply, error) {
	refuse := func(kind string, name string) *ScriptSaveReply {
		return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: kind, Path: name}}
	}
	// what kept a change from being made, nil for what isn't a refusal
	refusalOf := func(change *ScriptChange, err error) *ScriptSaveReply {
		switch refusal := scriptCopyRefusal(err); {
		case errors.Is(err, errScriptGit):
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: errScriptGit.Error()}}
		case errors.Is(err, errScriptMoved):
			return refuse(ScriptChanged, change.Path)
		case refusal != nil:
			refusal.Path = change.Path
			return &ScriptSaveReply{Refusal: refusal}
		}
		return nil
	}
	gits := scriptCopyGits(copied)
	for _, change := range changes {
		// all are looked at before one is made, and each is followed again as it is made
		place, err := scriptCopyFollow(copied, gits, change.Path, !change.Remove && !change.Folder, false)
		if errors.Is(err, errScriptGit) {
			return refusalOf(change, err), nil
		}
		if err == nil {
			place.Close()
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
		if change.Folder {
			folders = append(folders, change.Path)
			reply.Versions = append(reply.Versions, &ScriptVersion{})
			continue
		}
		if change.Remove {
			if err := scriptCopyRemoveAt(copied, gits, change.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				if errors.Is(err, errScriptGit) || errors.Is(err, errScriptMoved) {
					return refusalOf(change, err), nil
				}
				return nil, err
			}
			removeEmptyFolders(copied, gits, path.Dir(change.Path))
			reply.Versions = append(reply.Versions, &ScriptVersion{})
			continue
		}
		place, err := scriptCopyFollow(copied, gits, change.Path, true, true)
		if err != nil {
			if refusal := refusalOf(change, err); refusal != nil {
				return refusal, nil
			}
			return nil, err
		}
		info, err := place.write(change.Content)
		place.Close()
		if err != nil {
			if refusal := refusalOf(change, err); refusal != nil {
				return refusal, nil
			}
			return nil, err
		}
		reply.Versions = append(reply.Versions, scriptCopyVersion(info))
	}
	slices.Sort(folders)
	for _, name := range slices.Backward(folders) {
		// the last file of most took them along
		if err := scriptCopyRemoveAt(copied, gits, name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return reply, nil
}
