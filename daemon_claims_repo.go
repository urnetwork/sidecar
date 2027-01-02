//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The evs repo a session's work tree is of (§16.11's where: a run in an evs repo names the repo's id, and its name and
// branch only while the repo is announced). Read as any other tree, one of these would announce a private repo by name:
//
//	ur://    a clone's remote, whose <repo> may be the name the network's config gives it
//	mounted  the person's own tree a repo is mounted for (ur mount add), and every other work tree of its git repository
//	         (git worktree add), whatever its remote
//	served   a clone of a mount's local http or ssh address, whose path is the repo's id
//	folder   a clone of any of these by its folder on this device (git clone ~/notes), as a harness makes one for a run

package sidecar

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// What git strips before it hands git-remote-ur a url written with the helper named.
const daemonEvsRemoteHelperPrefix = "ur::"

// Reads a session's evs repo.
func init() {
	daemonClaimsRepoOf = func(daemon *Daemon, networkId Id, tree *SidecarProjectTree) (*Id, string, bool) {
		return daemon.sessionEvsRepo(networkId, tree)
	}
}

// The evs repo tree is of, or the folder it was cloned from, with the name networkId's config gives it, "" for none this
// device knows; held alone, with no id, for a tree whose repo it cannot tell: another network's, or a name the config
// does not give.
func (self *Daemon) sessionEvsRepo(networkId Id, tree *SidecarProjectTree) (repoId *Id, name string, held bool) {
	if tree == nil {
		return nil, "", false
	}
	if repoId, name, held = self.treeEvsRepo(networkId, tree); held {
		return repoId, name, held
	}
	if source := daemonRemoteTree(tree.Remote, self.projectSettings()); source != nil {
		return self.treeEvsRepo(networkId, source)
	}
	return nil, "", false
}

// The work tree that remote names as a folder of this device, as git clone writes the one it is given; nil for any other
// remote.
func daemonRemoteTree(remote string, settings *SidecarProjectSettings) *SidecarProjectTree {
	folder := strings.TrimSpace(remote)
	if parsed, err := url.Parse(folder); err == nil && parsed.Scheme == "file" {
		folder = filepath.FromSlash(daemonFileUrlPath(parsed.Host, parsed.Path, runtime.GOOS == "windows"))
	}
	if !filepath.IsAbs(folder) {
		return nil
	}
	folder = filepath.Clean(folder)
	if filepath.Base(folder) == ".git" {
		folder = filepath.Dir(folder)
	}
	// looked for in that folder alone, none above it
	tree := FindSidecarProjectTree(folder, folder, settings)
	if tree == nil || !tree.Git {
		return nil
	}
	return tree
}

// The path of a file url as the device names it: on Windows a drive's letter stands behind a slash there, file:///C:/notes,
// or where a host would, file://C:/notes, which git takes too.
func daemonFileUrlPath(host string, path string, windows bool) string {
	if windows && len(host) == 2 && gitDrivePrefix(host) {
		return host + path
	}
	if drive, ok := strings.CutPrefix(path, "/"); ok && windows && gitDrivePrefix(drive) {
		return drive
	}
	return path
}

// sessionEvsRepo of the very tree.
func (self *Daemon) treeEvsRepo(networkId Id, tree *SidecarProjectTree) (repoId *Id, name string, held bool) {
	hosted, ok := self.SidecarForNetwork(networkId)
	if !ok {
		return nil, "", daemonEvsRemote(tree.Remote)
	}
	// nil before this device holds the network's config: an id needs no name
	names, _ := hosted.StandingRepoNames()
	client := hosted.EvsClient()
	if id, ok := evsMountedFor(client, tree, self.projectSettings()); ok {
		return &id, names[id], true
	}
	for _, other := range self.Sidecars() {
		if _, ok := evsMountedFor(other.Sidecar.EvsClient(), tree, self.projectSettings()); ok {
			return nil, "", true
		}
	}
	if !daemonEvsRemote(tree.Remote) {
		return nil, "", false
	}
	if id, ok := evsServedRepo(tree.Remote); ok {
		// the address names no network: the repo is this one's when this network's mount serves it
		if client != nil && client.mounts() != nil {
			if _, ok := client.mounts().Get(id); ok {
				return &id, names[id], true
			}
		}
		return nil, "", true
	}
	path, err := EvsGitRemoteRepo(strings.TrimPrefix(strings.TrimSpace(tree.Remote), daemonEvsRemoteHelperPrefix))
	if err != nil {
		return nil, "", true
	}
	network, repo, _ := strings.Cut(path, "/")
	if named, err := self.resolveNetworkName(network, false, true); err != nil || named != networkId {
		return nil, "", true
	}
	id, err := EvsGitRepoNamed(repo, names)
	if err != nil {
		return nil, "", true
	}
	return &id, names[id], true
}

// Whether remote is an evs repo's: ur://, or a mount's local address.
func daemonEvsRemote(remote string) bool {
	if strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(remote), daemonEvsRemoteHelperPrefix), "ur://") {
		return true
	}
	_, ok := evsServedRepo(remote)
	return ok
}

// The repo a mount's http or ssh address serves (EvsGitHttpPath), false for any other remote.
func evsServedRepo(remote string) (Id, bool) {
	parsed, err := url.Parse(strings.TrimSpace(remote))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "ssh") {
		return Id{}, false
	}
	repoId, err := ParseId(strings.TrimSuffix(strings.Trim(parsed.Path, "/"), evsLocalBareRepoExtension))
	return repoId, err == nil
}

// The repo client mounts for tree, whichever path to it either names: the mount of that very tree, else the one of another
// work tree of its git repository, whose branches it shares. None for a nil client.
func evsMountedFor(client *EvsClient, tree *SidecarProjectTree, settings *SidecarProjectSettings) (Id, bool) {
	if client == nil || tree.TopLevel == "" {
		return Id{}, false
	}
	mounts := client.mounts()
	if mounts == nil {
		return Id{}, false
	}
	list := mounts.List()
	for _, mount := range list {
		if evsSameDirectory(tree.TopLevel, mount.Dir) {
			return mount.RepoId, true
		}
	}
	for _, mount := range list {
		if tree.Repository == "" || mount.Dir == "" {
			continue
		}
		gitPath := filepath.Join(mount.Dir, ".git")
		info, err := os.Lstat(gitPath)
		if err != nil {
			continue
		}
		if configPath := sidecarGitConfigPath(gitPath, info, settings); configPath != "" && evsSameDirectory(tree.Repository, filepath.Dir(configPath)) {
			return mount.RepoId, true
		}
	}
	return Id{}, false
}

// Whether two paths lead to one directory; none for an empty path or one that does not read.
func evsSameDirectory(a string, b string) bool {
	if a == "" || b == "" {
		return false
	}
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}
