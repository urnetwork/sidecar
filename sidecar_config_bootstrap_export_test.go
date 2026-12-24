//go:build !ios_extension && !sidecar_http && !js

// The first set-up's seam for the external tests (package sidecar_test): one run of it on the draft its device keeps,
// as trustFirstOwnerGenesis runs it.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// BootstrapNetwork over args on the draft secrets holds, or on a new one, a Team's for team.
func BootstrapOnFirstConfigDraftForTest(ctx context.Context, args *ConfigBootstrapArgs, secrets SidecarSecrets, team bool) (*ConfigBootstrapResult, error) {
	draft := &sidecarFirstConfigDraft{RepoId: args.ConfigRepoId, OwnerMemberId: args.OwnerMemberId, SidecarId: args.SidecarId,
		TimeMillis: args.Clock.Now().UnixMilli(), Team: team}
	record, err := secrets.Get(sidecarFirstConfigDraftName)
	switch {
	case err == nil:
		draft = &sidecarFirstConfigDraft{}
		if err := json.Unmarshal(record, draft); err != nil {
			return nil, err
		}
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return nil, err
	}
	args.GenesisTime = time.UnixMilli(draft.TimeMillis)
	if err := draft.attach(args, secrets, func(ctx context.Context, genesis *ConfigState, head *ConfigHead) (*ConfigHead, error) {
		plan, err := planFirstTeamAcl(ctx, genesis, head, &QuotaLimits{Tier: storageTierTeam}, DefaultSidecarSettings().AclWriter, args.Clock.Now())
		if err != nil {
			return nil, err
		}
		return plan.Head, nil
	}); err != nil {
		return nil, err
	}
	return BootstrapNetwork(ctx, args)
}
