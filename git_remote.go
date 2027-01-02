//go:build !ios_extension && !sidecar_http

// The bundled git's one kind of remote (DESIGN-COMPUTE §13.4's remote row, Q-GIT-2; GIT-M13-02): ur://<net>/<repo>,
// DESIGN §11.11's names, so the local Harness reaches nothing but EVS. The caller resolves <net> to the evs client by
// label, alias, or the canonical id of an unlabeled hosted network. <repo> is id:<repo_id>, dashed or as 32 hex digits,
// alone: a name the network's config gives a repo is for git-remote-ur, whose daemon reads that config (EvsGitRepoNamed),
// and a person who changes it leaves this git's worktrees where they are. Every other remote,
// http, https, ssh, git, file, scp's host:path and a local path among them, answers "not supported by ur git"
// (the owner's answer to Q-GIT-2, QD-1305: a GitHub remote would be network access by another name; enclaves use the
// system git for GitHub, through their egress).
//
// Package-level functions, safe for concurrent use.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// The scheme the one remote takes.
const gitRemoteScheme = evsAddressScheme

var (
	// A remote of any kind but ur://: Q-GIT-2's answer.
	ErrGitRemoteUnsupported = errors.New("not supported by ur git: its only remote is a repository in your network, at ur://<network>/id:<id>, and ur repo ls lists yours")
	// A ur:// remote whose <net> or <repo> does not read.
	ErrGitRemoteInvalid = errors.New("git: a remote that is not ur://<net>/id:<repo_id>")
)

// A remote, ur://<net>/<repo>.
type GitRemoteUrl struct {
	// The network selector the caller resolves. A label, alias, or canonical id.
	Network string
	// The repo.
	RepoId Id
}

// Reads a remote: see the file header.
func ParseGitRemoteUrl(url string) (*GitRemoteUrl, error) {
	rest, found := strings.CutPrefix(url, gitRemoteScheme)
	if !found {
		return nil, ErrGitRemoteUnsupported
	}
	network, repo, cut := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	if !cut || network == "" || repo == "" || strings.Contains(repo, "/") || strings.ContainsAny(url, " \t\r\n\x00\"\\#;") {
		return nil, ErrGitRemoteInvalid
	}
	idText, found := strings.CutPrefix(repo, "id:")
	if !found {
		return nil, fmt.Errorf("%w: ur git takes a repo as id:<repo_id>, never by its name", ErrGitRemoteInvalid)
	}
	if repoId, err := ParseId(idText); err == nil {
		return &GitRemoteUrl{Network: network, RepoId: repoId}, nil
	}
	decoded, err := hex.DecodeString(idText)
	if err != nil || len(decoded) != len(Id{}) {
		return nil, fmt.Errorf("%w: id:<repo_id> takes a repo id", ErrGitRemoteInvalid)
	}
	return &GitRemoteUrl{Network: network, RepoId: Id(decoded)}, nil
}

// The remote as a URL, its repo by its dashed id.
func (self *GitRemoteUrl) String() string {
	return gitRemoteScheme + self.Network + "/id:" + self.RepoId.String()
}

// The command that brings branch of remote, a ur:// remote's text, to a clone of a person's own ("Get the branch",
// DESIGN-COMPUTE §43.12), or "" where a name in it is no branch or remote, or would mean anything else to a shell.
func gitFetchCommand(remote string, branch string) string {
	name, found := strings.CutPrefix(remote, gitRemoteScheme)
	if !found || name == "" || strings.HasPrefix(name, "-") || GitCheckRefName(GitBranchPrefix+branch) != nil {
		return ""
	}
	for _, r := range name + branch {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/.-_:", r)) {
			return ""
		}
	}
	return "git fetch " + remote + " " + GitBranchPrefix + branch
}
