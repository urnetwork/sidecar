//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// One pass over every repo with rules: what is due is filed. What fails is logged by repo and tried again at the next pass.
func (self *Sidecar) passPrefixRoles(ctx context.Context, client *EvsClient) {
	identity := self.Identity()
	judge := client.prefixJudge()
	if identity == nil || judge == nil {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return
	}
	acl, err := state.Acl()
	if err != nil {
		return
	}
	for _, repoId := range acl.RepoIds() {
		repo := state.Repo(repoId)
		if ctx.Err() != nil {
			return
		}
		if len(repo.GetPrefixRules()) == 0 || repo.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || !aclPrefixMayFile(state, repoId, identity.SidecarId) {
			continue
		}
		inForce, _, err := judge.inForce(ctx, state, repoId)
		if err != nil || inForce == nil {
			continue
		}
		standing, err := judge.rolesState(self, state, repo, inForce, identity.SidecarId)
		if err != nil || standing.DueMillis == 0 || client.clock.Now().UnixMilli() < standing.DueMillis {
			continue
		}
		newest, _ := AclPrefixRulesNewestAt(repo)
		request := &AclPrefixRulesRequest{RepoId: repoId, Change: AclPrefixRulesRoles, SawAt: &newest}
		switch _, err := self.FilePrefixRules(ctx, client, request, SidecarActStanding, nil); {
		case err == nil, errors.Is(err, ErrAclPrefixRulesSame), errors.Is(err, ErrAclPrefixRulesMoved):
		default:
			self.log.Infof("[evs]the folder rules of repo %s wait for a role's people: %v", repoId, err)
		}
	}
}
