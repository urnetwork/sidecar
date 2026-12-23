// ur jj (DESIGN-THIRD-PASS.md 52.3, D-JJ-3): stock jj on an evs repo.
//
//	ur jj setup [<dir>]   tells the jj repository <dir> is in, else the working directory, who this sidecar commits as:
//	                      user.name, user.email and where `jj git push -c` makes its bookmarks (the root's
//	                      evs_local_jj.go), all in jj's own repo config
//
// Which network, the repo's ur:// remote names: origin's when it is one, else the only network the others name;
// --network is for a repo with none, a clone of the mount's directory. The daemon answers that network's client and
// sidecar ids (evs.jj.identity) and the mount's agent label, --agent's when given. jj itself runs here, as the person,
// from their PATH. In an agents' enclave ur is the measured one, which is how setup knows to turn automatic tracking
// off there and nowhere else (Q-JJ-5).
//
// ur mount add --jj makes such a clone and sets it up (cmd_mount.go).

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "jj",
		usage:   "  ur jj setup [<dir>] [--network=<net>] [--agent=<label>] [--json]",
		summary: "set up a jj repository to push to a ur:// repo as this sidecar",
		run:     runUrJj,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urJjMethods)
}

// evs.jj.identity's params and reply.
type urJjIdentityParams struct {
	Network string `json:"network,omitempty"`
	// The remote's repo, whose mount's label stands for an agent not named.
	RepoId string `json:"repo_id,omitempty"`
	Agent  string `json:"agent,omitempty"`
}

type urJjIdentityReply struct {
	NetworkId sidecar.Id `json:"network_id"`
	ClientId  sidecar.Id `json:"client_id"`
	SidecarId sidecar.Id `json:"sidecar_id"`
	Agent     string     `json:"agent"`
}

// The identity jj commits as, read from the network's enrolled Sidecar.
func urJjMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.daemon == nil {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: sidecar.DaemonMethodJjIdentity,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urJjIdentityParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			networkId, err := network.daemon.ResolveNetwork(call.Hello, params.Network)
			if err != nil {
				return nil, err
			}
			hosted, ok := network.daemon.SidecarForNetwork(networkId)
			if !ok || hosted == nil {
				return nil, fmt.Errorf("network %s is not hosted by this daemon", networkId)
			}
			return urJjIdentityOf(hosted, params)
		},
	}}
}

// hosted's identity, and the label params names, else the repo's mount's, else the sidecar's id as a mount defaults to.
func urJjIdentityOf(hosted *sidecar.Sidecar, params *urJjIdentityParams) (*urJjIdentityReply, error) {
	identity, networkId := hosted.Identity(), hosted.NetworkId()
	if identity == nil || networkId == nil {
		return nil, sidecar.ErrSidecarNoIdentity
	}
	reply := &urJjIdentityReply{NetworkId: *networkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, Agent: params.Agent}
	if repoId, err := sidecar.ParseId(params.RepoId); reply.Agent == "" && err == nil && urDaemonEvsClient != nil {
		// a network whose clients wait still has its identity
		if client, err := urDaemonEvsClient(hosted); err == nil {
			if mounts, err := client.Mounts(); err == nil {
				if mount, ok := mounts.Get(repoId); ok {
					reply.Agent = mount.AgentLabel
				}
			}
		}
	}
	if reply.Agent == "" {
		reply.Agent = identity.SidecarId.String()
	}
	return reply, nil
}

// What ur jj setup answers, --json's object.
type urJjSetupReport struct {
	*sidecar.EvsJjSetupResult
	urJjIdentityReply
	// Whether this is an agents' enclave, where jj takes only the files it is told to.
	Enclave bool `json:"enclave"`
}

// The person's jj, from the PATH.
func (self *urCli) openJj(ctx context.Context) (*sidecar.EvsJj, error) {
	path, err := self.lookJj()
	if errors.Is(err, exec.ErrNotFound) {
		return nil, fmt.Errorf("%w: install jj, then run this again", sidecar.ErrEvsJjAbsent)
	}
	if err != nil {
		return nil, err
	}
	if path, err = filepath.Abs(path); err != nil {
		return nil, err
	}
	return sidecar.OpenEvsJj(ctx, &sidecar.EvsJjArgs{Path: path, Progress: self.stderr, Evs: sidecar.DefaultEvsSettings()})
}

// The ur:// remote that names the repo's network: origin, else the others when they agree. Nil for no ur:// remote.
func urJjRemote(remotes map[string]string) (*sidecar.GitRemoteUrl, error) {
	names := make([]string, 0, len(remotes))
	for name := range remotes {
		names = append(names, name)
	}
	slices.Sort(names)
	var found *sidecar.GitRemoteUrl
	for _, name := range names {
		remote, err := sidecar.ParseGitRemoteUrl(remotes[name])
		if err != nil {
			continue
		}
		if name == "origin" {
			return remote, nil
		}
		if found != nil && found.Network != remote.Network {
			return nil, errors.New("this repository's ur:// remotes name more than one network: choose one with --network")
		}
		if found == nil {
			found = remote
		}
	}
	return found, nil
}

// ur jj setup: see the file header.
func runUrJj(ctx context.Context, cli *urCli, options docopt.Opts) error {
	dir, _ := options.String("<dir>")
	network, _ := options.String("--network")
	agent, _ := options.String("--agent")
	if dir == "" {
		working, err := cli.cwd()
		if err != nil {
			return fmt.Errorf("the working directory does not read: %w", err)
		}
		dir = working
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	jj, err := cli.openJj(ctx)
	if err != nil {
		return err
	}
	workspace, err := jj.Workspace(ctx, dir)
	if err != nil {
		return err
	}
	params := &urJjIdentityParams{Network: network, Agent: agent}
	if params.Network == "" {
		remote, err := urJjRemote(workspace.Remotes)
		if err != nil {
			return err
		}
		if remote == nil {
			return errors.New("this repository has no ur:// remote: add one, or name its network with --network")
		}
		params.Network, params.RepoId = remote.Network, remote.RepoId.String()
	}
	identity := &urJjIdentityReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodJjIdentity, params, false, identity); err != nil {
		return err
	}
	result, err := jj.Setup(ctx, workspace, identity.committer(cli.container))
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrComputeJson(cli, &urJjSetupReport{EvsJjSetupResult: result, urJjIdentityReply: *identity, Enclave: cli.container})
	}
	cli.printJjSetup(result, identity)
	return nil
}

// The identity as setup takes it.
func (self *urJjIdentityReply) committer(enclave bool) *sidecar.EvsJjIdentity {
	return &sidecar.EvsJjIdentity{ClientId: self.ClientId, SidecarId: self.SidecarId, AgentLabel: self.Agent, Enclave: enclave}
}

// What setup did, for a person.
func (self *urCli) printJjSetup(result *sidecar.EvsJjSetupResult, identity *urJjIdentityReply) {
	self.printf("jj in %s commits as %s <%s>\n", result.Dir, identity.Agent, sidecar.SidecarCommitterEmail(identity.ClientId))
	self.printf("  push a change with jj git push -c @, to a bookmark under ur/%s/\n", identity.SidecarId)
	switch {
	case result.RestatedCount == 1:
		self.printf("  1 change made before this has the new committer: jj undo takes that back\n")
	case 1 < result.RestatedCount:
		self.printf("  %d changes made before this have the new committer: jj undo takes that back\n", result.RestatedCount)
	}
	if self.container {
		self.printf("  new files wait for jj file track <path>\n")
	}
	if result.Untested != "" {
		self.printf("  %s\n", result.Untested)
	}
}
