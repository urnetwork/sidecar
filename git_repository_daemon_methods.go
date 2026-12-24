//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for a person's own repositories (DESIGN §11.11, "A new repository"; owner decision 1176), for
// ur repo and the desktop apps, each on its call's network through its Sidecar's GitHostSetup (git_repositories.go):
//
//	git_repositories.list    their names, and every other git repository this device opens. It changes nothing
//	git_repositories.create  makes one. The same name again finishes one that was cut short. A Confirm method, a
//	                         person's act from control
//
// ur daemon refuses create to a caller with a harness process among its ancestors (cli/cmd_git_host_methods.go).

package sidecar

import (
	"context"
	"fmt"
)

// The daemon's repository methods.
const (
	DaemonMethodGitRepositoriesList   = "git_repositories.list"
	DaemonMethodGitRepositoriesCreate = "git_repositories.create"
)

// git_repositories.list's params.
type DaemonGitRepositoriesParams struct {
	Network string `json:"network,omitempty"`
}

// git_repositories.create's params.
type DaemonGitRepositoriesCreateParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
	// Whether the team's directory shows it.
	Team bool `json:"team,omitempty"`
}

// What either answers.
type DaemonGitRepositoriesReply struct {
	// Why nothing was made or listed; the other fields then hold what stands in the way, if anything.
	Refusal *GitHostRefusal `json:"refusal,omitempty"`
	// create's: the one that was made, or the one that has the name.
	Repository *GitRepositoryView `json:"repository,omitempty"`
	// list's.
	View *GitRepositoriesView `json:"view,omitempty"`
}

// The daemon's repository methods, unguarded: ur daemon's guard refuses create under a harness before it runs.
func DaemonGitRepositoryMethods() []*DaemonMethod {
	method := func(name string, confirm bool, params func() any, act func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitRepositoriesReply) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			read := params()
			if err := decodeDaemonSocketParams(call, read); err != nil {
				return nil, fmt.Errorf("%w: %w", errDaemonGitHostsParams, err)
			}
			if call.Sidecar == nil {
				return nil, fmt.Errorf("%w: no network's sidecar", errDaemonGitHostsParams)
			}
			reply := &DaemonGitRepositoriesReply{}
			setup, err := call.Sidecar.GitHostSetup()
			if err == nil {
				err = act(ctx, call, setup, read, reply)
			}
			if err != nil {
				if reply.Refusal = GitRepositoryRefusalOf(err); reply.Refusal == nil {
					return nil, err
				}
			}
			return reply, nil
		}}
	}
	return []*DaemonMethod{
		method(DaemonMethodGitRepositoriesList, false, func() any { return &DaemonGitRepositoriesParams{} },
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitRepositoriesReply) (err error) {
				reply.View, err = setup.Repositories(ctx)
				return err
			}),
		method(DaemonMethodGitRepositoriesCreate, true, func() any { return &DaemonGitRepositoriesCreateParams{} },
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitRepositoriesReply) (err error) {
				made := params.(*DaemonGitRepositoriesCreateParams)
				reply.Repository, err = setup.MakeRepository(ctx, &GitRepositoryMakeArgs{Confirmed: call.Confirmed, Name: made.Name, Team: made.Team})
				return err
			}),
	}
}
