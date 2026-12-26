// ur evs name (§11.12's display names; config_repo_names.go): the names the network's encrypted config gives its repos,
// read from what this device holds, or one changed through this device's config writer once the person confirms on
// /dev/tty, never through MCP:
//
//	ur evs name [<repo_id>]                      each named repo and its name, or that one's
//	ur evs name <repo_id> (<name>|--clear)       names the repo, or takes its name back, for everyone who reads the
//	                                             network's config; an Owner's or Admin's device alone
//
// A name decides nothing: a policy names a repo by its label or id. It goes only between ur and its daemon on this
// device, and into the encrypted config (I-13).

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur evs name calls.
const (
	urMethodEvsNames = "evs.names"
	urMethodEvsName  = "evs.name"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsNameMethods)
}

// What the name methods act on: the Sidecar of the network a call names (namedSidecar).
type urEvsNameTarget interface {
	repoNames(network string) (map[sidecar.Id]string, error)
	setRepoName(ctx context.Context, network string, repoId sidecar.Id, name string) error
}

func (self *urDaemonNetwork) repoNames(network string) (map[sidecar.Id]string, error) {
	running, err := self.prefixRulesSidecar(network)
	if err != nil {
		return nil, err
	}
	names, ok := running.RepoNames()
	if !ok {
		return nil, errors.New("this device has not read the network's config yet")
	}
	return names, nil
}

func (self *urDaemonNetwork) setRepoName(ctx context.Context, network string, repoId sidecar.Id, name string) error {
	running, err := self.prefixRulesSidecar(network)
	if err != nil {
		return err
	}
	return running.SetRepoNames(ctx, map[sidecar.Id]string{repoId: name}, sidecar.SidecarActConfirmed)
}

// evs.name's params: an empty name takes the repo's back.
type urEvsNameParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	RepoId  string `json:"repo_id"`
	Name    string `json:"name,omitempty"`
}

// One named repo.
type urEvsNamedRepo struct {
	RepoId string `json:"repo_id"`
	Name   string `json:"name"`
}

type urEvsNamesReply struct {
	Repos []*urEvsNamedRepo `json:"repos"`
}

// The name methods over target, when it hosts a Sidecar: the listing reads, and the change is a Confirm one, so nothing
// but a control call a person confirmed files a name.
func urEvsNameMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	named, ok := target.(urEvsNameTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodEvsNames,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				names, err := named.repoNames(params.Network)
				if err != nil {
					return nil, err
				}
				reply := &urEvsNamesReply{Repos: []*urEvsNamedRepo{}}
				for repoId, name := range names {
					reply.Repos = append(reply.Repos, &urEvsNamedRepo{RepoId: repoId.String(), Name: name})
				}
				slices.SortFunc(reply.Repos, func(a *urEvsNamedRepo, b *urEvsNamedRepo) int {
					return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.RepoId, b.RepoId))
				})
				return reply, nil
			},
		},
		{
			Name: urMethodEvsName, Confirm: true, Long: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEvsNameParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				repoId, err := sidecar.ParseId(params.RepoId)
				if err != nil {
					return nil, errors.New("no repo id")
				}
				return struct{}{}, named.setRepoName(ctx, params.Network, repoId, params.Name)
			},
		},
	}
}

// Runs ur evs name: the listing prints; a change asks on the terminal first.
func runUrEvsName(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urEvsNameParams{
		Network: urOptionString(options, "--network"), RepoId: urOptionString(options, "<repo_id>"), Name: urOptionString(options, "<name>"),
	}
	if params.RepoId != "" {
		repoId, err := sidecar.ParseId(params.RepoId)
		if err != nil {
			return fmt.Errorf("%q is no repo id", params.RepoId)
		}
		params.RepoId = repoId.String()
	}
	takeBack := urOptionBool(options, "--clear")
	if params.Name == "" && !takeBack {
		reply := &urEvsNamesReply{}
		if err := cli.callDaemon(ctx, urMethodEvsNames, &urNetworkParams{Network: params.Network}, false, reply); err != nil {
			return err
		}
		listed := false
		for _, repo := range reply.Repos {
			if params.RepoId == "" || repo.RepoId == params.RepoId {
				cli.printf("%s  %s\n", repo.RepoId, repo.Name)
				listed = true
			}
		}
		if !listed && params.RepoId != "" {
			cli.printf("%s has no name\n", params.RepoId)
		}
		return nil
	}
	name, err := sidecar.ConfigRepoNameOf(params.Name, nil)
	if err != nil {
		return err
	}
	if name == "" && !takeBack {
		return errors.New("an empty name; --clear takes a repo's name back")
	}
	params.Name = name
	question := fmt.Sprintf("name %s %q for everyone in the network?", params.RepoId, name)
	if takeBack {
		question = fmt.Sprintf("take back the name of %s?", params.RepoId)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.awaitDaemon(ctx, urMethodEvsName, params, true, &struct{}{}); err != nil {
		return err
	}
	if takeBack {
		cli.printf("%s has no name now\n", params.RepoId)
		return nil
	}
	cli.printf("%s is %q now\n", params.RepoId, name)
	return nil
}
