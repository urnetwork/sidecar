//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// How the tools over MCP read and write places in the network's files, by the one reader and writer that every tool has
// (sidecar's evs_repo_named.go; DESIGN-COMPUTE §31.5's table).

package mcp

import (
	"context"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A network that knows its repositories' names: a *sidecar.Sidecar's.
type mcpNamedNetwork interface {
	EvsPlaces(ctx context.Context, kinds func() map[sidecar.Id]protocol.RepoKind) *sidecar.EvsPlaces
}

// The places of the call's session: one for the whole call, so that what its guard judged is what it does.
func (self *McpCall) evsPlaces() *sidecar.EvsPlaces {
	if self.places != nil {
		return self.places
	}
	kinds := func() map[sidecar.Id]protocol.RepoKind {
		readable := map[sidecar.Id]protocol.RepoKind{}
		network, ok := self.Network.(McpEvsNetwork)
		if !ok {
			return readable
		}
		now := mcpCallNow(self)
		for _, repoId := range network.RepoIds() {
			access := mcpEvsAccess(repoId, protocol.AclAction_ACL_ACTION_READ)[0]
			if check, installed := network.Allow(access.Action, access.Resource, now); installed && check.Allowed {
				readable[repoId] = network.RepoKind(repoId)
			}
		}
		return readable
	}
	if named, ok := self.Network.(mcpNamedNetwork); ok {
		// Targets and Access have no context of their own; the names are this device's
		self.places = named.EvsPlaces(context.Background(), kinds)
	} else {
		self.places = sidecar.NewEvsPlaces(&sidecar.EvsPlacesArgs{NetworkId: self.NetworkId, Kinds: kinds})
	}
	return self.places
}

// What is wrong with a place that a call named, with names that are near it. The text is the reader's own and holds nothing
// of the call.
func mcpPlaceError(err error) error {
	if sidecar.IsEvsPlaceError(err) {
		return newMcpNamedError(McpCodeInvalidArguments, err.Error(), false)
	}
	return err
}

// The place a call names by its repo and path: /evs itself or a repo's root only where isFolder.
func mcpEvsPlace(call *McpCall, repo string, path string, isFolder bool) (*sidecar.EvsPlace, error) {
	place, err := call.evsPlaces().Place(repo, path)
	if err != nil {
		return nil, mcpPlaceError(err)
	}
	if place.Ref == mcpEvsMainRef {
		place.Ref = ""
	}
	switch {
	case !isFolder && place.RepoId == (sidecar.Id{}):
		return nil, mcpPlaceError(call.evsPlaces().Explained(sidecar.ErrEvsPlaceRepo, repo, path))
	case !isFolder && place.Path == "":
		return nil, errMcpEvsPath
	}
	return place, nil
}

// The file a write or a deletion names. isWhole refuses the start of an id.
func mcpEvsWritePlace(call *McpCall, repo string, path string, isWhole bool) (*sidecar.EvsPlace, error) {
	if isWhole {
		if _, err := call.evsPlaces().PlaceWhole(repo, path); err != nil {
			return nil, mcpPlaceError(err)
		}
	}
	place, err := mcpEvsPlace(call, repo, path, false)
	if err != nil {
		return nil, err
	}
	switch {
	case place.Ref != "":
		return nil, mcpPlaceError(sidecar.ErrEvsPlaceRef)
	case sidecar.EvsPlaceIsFolder(repo, path):
		return nil, mcpPlaceError(sidecar.ErrEvsPlaceFolder)
	}
	return place, nil
}

// The repo that text means.
func mcpEvsRepoId(call *McpCall, text string) (sidecar.Id, error) {
	repoId, err := call.evsPlaces().RepoId(text)
	if err != nil {
		return sidecar.Id{}, mcpPlaceError(err)
	}
	return repoId, nil
}

// The guard's target of a call reaching place by operation.
func mcpEvsPlaceTarget(call *McpCall, place *sidecar.EvsPlace, operation McpRepoOperation) McpTarget {
	target := mcpEvsTarget(call, place.RepoId, operation, place.Path)
	if place.Ref != "" {
		target.Ref = place.Ref
	}
	return target
}

// What evs reads of a place.
func mcpEvsReadArgs(place *sidecar.EvsPlace) *sidecar.EvsReadArgs {
	args := &sidecar.EvsReadArgs{Path: place.Path}
	if place.Ref != "" {
		args.RefName = []byte(place.Ref)
	}
	return args
}

// err of a read of place, as mcpEvsError answers it, with what stands near where nothing does there. Only names that
// evs_list would show are named.
func mcpEvsAbsentError(ctx context.Context, call *McpCall, repo McpEvsRepo, place *sidecar.EvsPlace, err error) error {
	if !errors.Is(err, sidecar.ErrEvsPathAbsent) {
		return mcpEvsError(err)
	}
	near := call.evsPlaces().Near(*place, func(folder sidecar.EvsPlace) ([]string, error) {
		if refusal := McpGuard([]McpTarget{mcpEvsPlaceTarget(call, &folder, McpRepoList)}); refusal != nil {
			return nil, refusal
		}
		args := mcpEvsReadArgs(&folder)
		args.NoWait = true
		listing, err := repo.List(ctx, args)
		if err != nil {
			return nil, err
		}
		names := []string{}
		for _, entry := range listing.Entries {
			child := folder
			child.Path = mcpEvsJoin(folder.Path, string(entry.Name))
			if child.Path != mcpEvsIndexName && !strings.HasPrefix(child.Path, mcpEvsIndexName+"/") && McpGuardAdmits(mcpEvsPlaceTarget(call, &child, McpRepoList)) {
				names = append(names, string(entry.Name))
			}
		}
		return names, nil
	})
	return newMcpNamedError(errMcpEvsAbsent.Code, errMcpEvsAbsent.Message+near, errMcpEvsAbsent.Retryable)
}
