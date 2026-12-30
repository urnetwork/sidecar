//go:build !ios_extension && !sidecar_http

// The folder that a command runs in, where that is below its worktree's own (GitRunArgs.Prefix). As in git, the paths that
// are given begin there, and so do those that status and grep print; :/<path> is one from the top, as is a path below
// GitRunArgs.Root. Diffs, commits and --porcelain name files from the top.

package sidecar

import (
	"fmt"
	"path"
	"strings"
)

// A path given to a command, as one from the worktree's top.
func (self *GitRunArgs) fromTop(given string) (string, error) {
	name := given
	if top, ok := strings.CutPrefix(given, ":/"); ok {
		name = path.Clean("./" + top)
	} else if below, ok := strings.CutPrefix(given+"/", self.Root+"/"); self.Root != "" && ok {
		name = path.Clean("./" + below)
	} else if self.Prefix == "" || path.IsAbs(given) {
		return given, nil
	} else {
		name = path.Join(self.Prefix, given)
	}
	if name == ".." || strings.HasPrefix(name, "../") {
		return "", fmt.Errorf("%s: '%s' is outside repository at '%s'", given, given, self.Root)
	}
	if self.givenPaths != nil {
		self.givenPaths[name] = given
	}
	if strings.HasSuffix(given, "/") && name != "." {
		name += "/"
	}
	return name, nil
}

// fromTop of each path, given with error's error beside it so that what read the paths may be passed as it is.
func (self *GitRunArgs) allFromTop(given []string, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, one := range given {
		name, err := self.fromTop(one)
		if err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

// <rev>:./<path>, whose path begins at the command's folder, as <rev>:<path>. Any other object is as it was given.
func (self *GitRunArgs) objectFromTop(object string) (string, error) {
	rev, name, found := strings.Cut(object, ":")
	if !found || rev == "" || name != "." && name != ".." && !strings.HasPrefix(name, "./") && !strings.HasPrefix(name, "../") {
		return object, nil
	}
	name, err := self.fromTop(name)
	if err != nil {
		return "", err
	}
	return rev + ":" + strings.TrimPrefix(path.Clean(name), "."), nil
}

// A path from the worktree's top as one from the command's folder.
func (self *GitRunArgs) fromFolder(name string) string {
	if self.Prefix == "" {
		return name
	}
	from, to := strings.Split(self.Prefix, "/"), strings.Split(name, "/")
	shared := 0
	for shared < len(from) && shared < len(to) && from[shared] == to[shared] {
		shared += 1
	}
	shown := strings.Repeat("../", len(from)-shared) + strings.Join(to[shared:], "/")
	if shown == "" {
		return "./"
	}
	return shown
}

// A status whose files are named from the command's folder.
func (self *GitRunArgs) statusFromFolder(status *GitStatus) *GitStatus {
	if self.Prefix == "" {
		return status
	}
	shown := *status
	shown.Files, shown.Untracked = nil, nil
	for _, file := range status.Files {
		named := *file
		named.Path = self.fromFolder(file.Path)
		if file.OrigPath != "" {
			named.OrigPath = self.fromFolder(file.OrigPath)
		}
		shown.Files = append(shown.Files, &named)
	}
	for _, name := range status.Untracked {
		shown.Untracked = append(shown.Untracked, self.fromFolder(name))
	}
	return &shown
}

// What a command said of paths, with each as it was given.
func (self *GitRunArgs) asGiven(text string) string {
	for name, given := range self.givenPaths {
		text = strings.ReplaceAll(text, "'"+name+"'", "'"+given+"'")
	}
	return text
}
