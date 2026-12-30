//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
)

// Files the repo's next set of folder rules as the person confirmed it (origin; never MCP or a hook) through
// AclPrefixRulesFiler, sealed under client's current repo key and built from the sets client holds. In a browser the page's
// word is no proof that the person changed the rules: they confirm the sheet that says what changes, or nothing does (owner
// decisions 1441 and 1463). No branch is bound to it here.
func (self *Sidecar) filePrefixRules(ctx context.Context, client *EvsClient, request *AclPrefixRulesRequest, origin SidecarActOrigin, check SidecarPresenceCheck) (*EvsPrefixRulesFiling, error) {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	judge := client.prefixJudge()
	if judge == nil {
		return nil, &EvsPrefixRuleError{Detail: EvsPrefixDetailPending}
	}
	config := follower.Client()
	firstSet := false
	if state := config.State(); state != nil {
		if repo := state.Repo(request.RepoId); repo != nil {
			firstSet = len(repo.GetPrefixRules()) == 0
		}
	}
	filer := NewAclPrefixRulesFiler(&AclPrefixRulesFilerArgs{
		Sidecar: self,
		Config:  config,
		RepoKey: func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
			return gkmRulesKey(ctx, client.args.Gkm, repoId)
		},
		Sets: func(ctx context.Context, state *ConfigState, repoId Id) ([]*AclPrefixRuleSet, error) {
			return judge.setsOf(ctx, repoId, state)
		},
		Before: func(act *sidecarAct) error {
			if origin != SidecarActConfirmed || !self.asksInBrowser() {
				return nil
			}
			act.keyed = true
			if self.signedActFacts(act.statements) == nil {
				return fmt.Errorf("%w: what would change can't be said", ErrSidecarActPresence)
			}
			return nil
		},
		Settings: judge.settings,
	})
	filed, err := filer.File(ctx, request, origin, check)
	if err != nil {
		return nil, err
	}
	return &EvsPrefixRulesFiling{Filed: filed, FirstSet: firstSet}, nil
}

// Binds the repo's branches to the set at on this device's own time: the person's page doesn't wait for them, and what
// fails stays owed (evs_prefix_repair.go).
func (self *Sidecar) bindPrefixRules(client *EvsClient, repoId Id, at uint64) {
	go func() {
		if _, err := client.PinPushRules(self.ctx, repoId, at); err != nil && self.ctx.Err() == nil {
			self.log.Warningf("[evs]the pin pushes after a prefix rule set on repo %s: %v", repoId, err)
		}
	}()
}
