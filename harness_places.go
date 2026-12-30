//go:build !ios_extension && !sidecar_http

// How the Harness's tools read and write places in the network's files (evs_repo_named.go), and what of the workspace's
// own tools reaches them: read, ls, find and grep take a path of /evs or an address and go the way of evs_read, evs_list,
// the file finder and rg, with their guard, grant, private mark, taint and receipts, and write and edit that of evs_write
// (harness_places_write.go). Every other tool of the workspace refuses such a path (harness_workspace_path.go).

package sidecar

import (
	"context"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A network that knows what its addresses call it.
type harnessNetworkNamed interface {
	isNetworkName(text string) bool
}

// Whether text is a name of this network, as the Sidecar knows it.
func (self *harnessSidecarNetwork) isNetworkName(text string) bool {
	return self.sidecar.IsNetworkName(text)
}

// The places of a call's session.
func harnessPlacesOf(ctx context.Context, network harnessDesignNetwork, now time.Time) *EvsPlaces {
	readable := func() map[Id]protocol.RepoKind {
		kinds := map[Id]protocol.RepoKind{}
		for _, repoId := range network.RepoIds() {
			if check, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now); installed && check.Allowed {
				kinds[repoId] = network.RepoKind(repoId)
			}
		}
		return kinds
	}
	args := &EvsPlacesArgs{Kinds: readable}
	if identity := network.Identity(); identity != nil {
		args.NetworkId = identity.NetworkId
	}
	if named, ok := network.(harnessNamedNetwork); ok {
		args.Names = func() (map[Id]string, error) { return named.repoNames(ctx) }
	}
	if named, ok := network.(harnessNetworkNamed); ok {
		args.IsNetwork = named.isNetworkName
	} else {
		args.IsNetwork = func(text string) bool {
			for _, remote := range network.EvsRepoRemotes(readable()) {
				if strings.HasPrefix(remote.Url, gitRemoteScheme+text+"/") {
					return true
				}
			}
			return false
		}
	}
	return NewEvsPlaces(args)
}

// The places as this device's own commands read them.
func (self *Sidecar) ReadablePlaces(ctx context.Context) *EvsPlaces {
	return harnessPlacesOf(ctx, &harnessSidecarNetwork{sidecar: self}, self.clock.Now())
}

// The places of a tool's call.
func (self *harnessDesignTool) places(ctx context.Context, network harnessDesignNetwork) *EvsPlaces {
	return harnessPlacesOf(ctx, network, self.now())
}

// The evs tool that a tool of the workspace goes through for a path of /evs, where the agent's own tools hold it, so that
// no agent reaches the network's files by read that isn't given evs_read.
func harnessPlaceTool(ctx context.Context, name string) (*harnessDesignTool, *HarnessCall, harnessDesignNetwork, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.agent == nil || call.Run() == nil || call.agent.harness == nil || call.agent.harness.network == nil {
		return nil, nil, nil, errHarnessNetworkPath
	}
	tool, _, ok := call.agent.commandTool(ctx, harnessUrCommand{tool: name})
	if !ok {
		return nil, nil, nil, errHarnessNetworkPath
	}
	evs, ok := tool.(*harnessDesignTool)
	if !ok {
		return nil, nil, nil, errHarnessNetworkPath
	}
	return evs, call, call.agent.harness.network, nil
}

// read on a path of /evs: evs_read's own way and answer, with the lines that read was asked for.
func harnessReadPlace(ctx context.Context, read *harnessReadArgs, documents FileDocuments) (*HarnessToolResult, error) {
	tool, call, network, err := harnessPlaceTool(ctx, HarnessToolEvsRead)
	if err != nil {
		return nil, err
	}
	in := &harnessEvsReadIn{Path: read.Path, lines: (&harnessReadLines{args: read, settings: call.agent.harness.settings, documents: documents}).of}
	return in.read(ctx, tool, call, network)
}

// ls on a path of /evs: evs_list's own way and answer.
func harnessListPlace(ctx context.Context, ls *harnessLsArgs) (*HarnessToolResult, error) {
	tool, call, network, err := harnessPlaceTool(ctx, HarnessToolEvsList)
	if err != nil {
		return nil, err
	}
	limit := call.agent.harness.settings.LsEntryCount
	if ls.Limit != nil {
		limit = int(*ls.Limit)
	}
	return (&harnessEvsListIn{Path: ls.Path, limit: &limit}).list(ctx, tool, call, network)
}
