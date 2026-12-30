//go:build !ios_extension && !sidecar_http

// git init (DESIGN-COMPUTE §13.5's init row; GIT-M13-05): a worktree for one EVS repo, taken as clone takes its remote,
// since §13.5 names no arguments:
//
//	existing  `init ur://<net>/id:<repo>`: a repo the agent's evs_repos lists, whose git-mode ref its first fetch
//	          reads and its first push creates; the remote is resolved through the caller's Connect first, as clone
//	          resolves one, so the git tool's resolution refuses a repo evs_repos does not list (GIT-M13-07) before
//	          anything is written, and with no Connect init of an existing repo is refused
//	new       `init ur://<net>`: a new general repo on the network, made through the caller's CreateRepo, an act of the
//	          person alone (owner decision 1176); with none, init of a new repo is refused before anything is written
//	none      `init` alone: a worktree with no remote, which commits locally and cannot fetch or push until one is set
//
// The repository's layout and clean config are InitGitRepository's (GIT-M13-01). A GitRepository is one command's:
// not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// init of a new repo for anybody but the person in their own shell. The person makes one, and the agent takes its address.
var ErrGitInitNeedsPerson = errors.New("nothing was made: git init makes no new repository of your person's. ur repo create and its name does, " +
	"once they say yes. Do all the rest of the work now, everything that doesn't need it")

// Makes a new general repo on a network for init; nil refuses every one.
type GitCreateRepo func(ctx context.Context, network string) (Id, error)

// What init is asked to do.
type GitInitCommandArgs struct {
	FileSystem GitFileSystem
	Settings   *GitSettings
	// ur://<net>/id:<repo>, ur://<net> for a new repo, "" for none.
	Remote     string
	CreateRepo GitCreateRepo
	// Resolves an existing repo's remote as clone's Connect does, refusing a repo the agent may not reach; nil
	// refuses init of an existing repo.
	Connect func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error)
}

// Makes the worktree's repository: see the file header. Answers the remote it took, a new repo's among them.
func GitInit(ctx context.Context, args *GitInitCommandArgs) (*GitRepository, string, error) {
	remote := args.Remote
	if remote != "" {
		rest, found := strings.CutPrefix(remote, gitRemoteScheme)
		if !found {
			return nil, "", ErrGitRemoteUnsupported
		}
		if network, repo, _ := strings.Cut(strings.TrimSuffix(rest, "/"), "/"); repo == "" {
			// a new repo
			if network == "" || strings.ContainsAny(network, " \t\r\n\x00\"\\#;") {
				return nil, "", ErrGitRemoteInvalid
			}
			if args.CreateRepo == nil {
				return nil, "", ErrGitInitNeedsPerson
			}
			repoId, err := args.CreateRepo(ctx, network)
			if err != nil {
				return nil, "", fmt.Errorf("git: no new repository: %w", err)
			}
			remote = (&GitRemoteUrl{Network: network, RepoId: repoId}).String()
		} else {
			// an existing repo: only one the caller's resolution reaches, before anything is written
			parsed, err := ParseGitRemoteUrl(remote)
			if err != nil {
				return nil, "", err
			}
			if args.Connect == nil {
				return nil, "", ErrGitNotConnected
			}
			if _, err := args.Connect(ctx, parsed); err != nil {
				return nil, "", err
			}
			remote = parsed.String()
		}
	}
	repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: args.FileSystem, Settings: args.Settings, Remote: remote})
	if err != nil {
		return nil, "", err
	}
	return repository, remote, nil
}
