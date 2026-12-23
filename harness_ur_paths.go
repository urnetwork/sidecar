//go:build !ios_extension && !sidecar_http

// A ur EVS operand (§42.7). Only remotes the typed repo list already exposes can name a repo.
// Finding a name here never grants access. The typed tool still checks its path, tier, selected
// version and current grants before reading or mutating anything.

package sidecar

import (
	"context"
	"io/fs"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Resolve a complete network and repo authority. A label collision is not a reason to guess.
func (self *Harness) urRepoPath(ctx context.Context, value string) (Id, string, error) {
	rest, ok := strings.CutPrefix(value, gitRemoteScheme)
	net, rest, hasNetwork := strings.Cut(rest, "/")
	repo, path, _ := strings.Cut(rest, "/")
	if !ok || !hasNetwork || net == "" || repo == "" || self.network == nil || self.network.Identity() == nil {
		return Id{}, "", errHarnessEvsRepo
	}
	if path != "" && (path == "." || !fs.ValidPath(path) || strings.Contains(path, "\\")) {
		return Id{}, "", errHarnessEvsPath
	}
	authority := gitRemoteScheme + net + "/" + repo
	ids := harnessGuardOmit(self.network.RepoIds(), func(id Id) harnessGuardTarget {
		return harnessEvsTarget(ctx, self.network, id, harnessRepoName, "")
	})
	kinds := map[Id]protocol.RepoKind{}
	now := self.clock.Now()
	for _, id := range ids {
		if kind := self.network.RepoKind(id); EvsRepoKindHasRemote(kind) {
			readable, installed := self.network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: id}, now)
			if installed && readable.Allowed {
				kinds[id] = kind
			}
		}
	}
	var match Id
	identity := self.network.Identity()
	for id, remote := range self.network.EvsRepoRemotes(kinds) {
		if _, allowed := kinds[id]; !allowed || remote.Url != authority && EvsRepoIdUrl(identity, id) != authority {
			continue
		}
		if match != (Id{}) {
			return Id{}, "", errHarnessEvsRepo
		}
		match = id
	}
	if match == (Id{}) {
		return Id{}, "", errHarnessEvsRepo
	}
	return match, path, nil
}

// Native tools take an explicit repo and path. A new file starts at version zero. Replacing or
// deleting a standing file requires the base version the model actually read, as on a typed call.
func (self *Harness) urEvsFields(ctx context.Context, command string, fields map[string]any) error {
	path, _ := fields["path"].(string)
	if strings.HasPrefix(path, gitRemoteScheme) {
		if _, supplied := fields["repo"]; supplied {
			return errHarnessEvsRepo
		}
		repoId, relative, err := self.urRepoPath(ctx, path)
		if err != nil {
			return err
		}
		fields["repo"] = repoId.String()
		fields["path"] = relative
	}
	if _, named := fields["base_version"]; !named && command == "evs write" {
		fields["base_version"] = 0
	}
	return nil
}
