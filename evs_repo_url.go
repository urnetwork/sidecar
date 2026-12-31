//go:build !ios_extension && !sidecar_http

// The remote and main ref mode of a readable repo in evs_repos (§11.11, §16.5, QD-1758). MCP and the Harness
// apply their own name guards and access checks before asking for the whole listing's metadata.

package sidecar

import (
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Optional fields of an evs_repos row. An unknown mode is absent even when the URL is known.
type EvsRepoRemote struct {
	Url     string `json:"url,omitempty"`
	RefMode string `json:"ref_mode,omitempty"`
}

// The requested repos' remotes on this Sidecar. kinds contains only the rows the caller may name and read.
// A host supplying its own EVS client can supply held modes only for the same enrollment and client generation.
func (self *Sidecar) EvsRepoRemotes(client *EvsClient, kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
	repoIds := make([]Id, 0, len(kinds))
	for repoId, kind := range kinds {
		if EvsRepoKindHasRemote(kind) && repoId != (Id{}) {
			repoIds = append(repoIds, repoId)
		}
	}
	if len(repoIds) == 0 {
		return nil
	}
	identity := self.Identity()
	if identity == nil || identity.NetworkId == (Id{}) {
		return nil
	}
	network := self.evsRepoNetworkName(identity.NetworkId)
	matches := func(current *SidecarIdentity) bool {
		return current != nil && identity.NetworkId == current.NetworkId && identity.SidecarId == current.SidecarId &&
			identity.ClientId == current.ClientId && identity.Generation == current.Generation
	}
	var modes map[Id]protocol.EvsRefMode
	if client != nil && client.NetworkId() == identity.NetworkId && matches(client.args.Identity()) {
		modes = client.HeldMainRefModes(repoIds)
		if !matches(client.args.Identity()) {
			modes = nil
		}
	}
	if !matches(self.Identity()) {
		return nil
	}
	remotes := make(map[Id]EvsRepoRemote, len(repoIds))
	for _, repoId := range repoIds {
		remote := EvsRepoRemote{}
		if network != "" {
			remote.Url = (&GitRemoteUrl{Network: network, RepoId: repoId}).String()
		}
		remote.RefMode = evsRefModeName(modes[repoId])
		remotes[repoId] = remote
	}
	return remotes
}

// The name of a mode in EvsRepoRemote, "" for none.
func evsRefModeName(mode protocol.EvsRefMode) string {
	switch mode {
	case protocol.EvsRefMode_EVS_REF_GIT:
		return "git"
	case protocol.EvsRefMode_EVS_REF_FILE:
		return "file"
	}
	return ""
}

// The address of a repo by its network's canonical id, empty before enrollment. A device that knows a label or an alias
// of the network shows that name instead, and another of its devices may not know it yet, so an address by the id must
// open wherever the repo does.
func EvsRepoIdUrl(identity *SidecarIdentity, repoId Id) string {
	if identity == nil || identity.NetworkId == (Id{}) {
		return ""
	}
	return (&GitRemoteUrl{Network: identity.NetworkId.String(), RepoId: repoId}).String()
}

// Cuts a repo's address off the front of name: url, the one this device shows, or idUrl. root is the one that name has.
func cutEvsRepoUrl(name, url, idUrl string) (root, rest string, ok bool) {
	for _, root := range []string{url, idUrl} {
		if root == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(name, root); ok {
			return root, rest, true
		}
	}
	return "", "", false
}

// Whether evs_repos gives a repo of kind its url and ref mode: never the config repo, which evs_repos alone names, nor a
// secret repo, which it never names, nor a kind this build does not know.
func EvsRepoKindHasRemote(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_UNSPECIFIED, protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_SECRET:
		return false
	}
	_, known := protocol.RepoKind_name[int32(kind)]
	return known
}

// Only this network's own row under the Sidecar's user root can name it. An unreadable table cannot establish
// that the network has no label. A rootless daemon routes by canonical id alone.
func (self *Sidecar) evsRepoNetworkName(networkId Id) string {
	root := self.userRoot()
	if root == "" {
		return networkId.String()
	}
	table, err := self.NetworkLabels()
	if err != nil {
		return ""
	}
	for _, row := range table.Networks() {
		if row.Root == root && row.NetworkId == networkId {
			if row.Label != "" {
				return row.Label
			}
			if row.Alias != "" {
				return row.Alias
			}
		}
	}
	return networkId.String()
}
