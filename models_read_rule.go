//go:build !ios_extension && !sidecar_http

// One current rule for MCP, the install preview and model settings (D-FL-2, QD-2138).
package sidecar

import (
	"context"
	"slices"
)

// An empty rule authorizes no access on its own. A missing head, unreadable settings and an unknown floor are errors.
func mcpModelReadRule(network *ComputeNetworkModels, key *HarnessModelsKeyRead) (ComputeModelRule, error) {
	if network == nil || key == nil || key.Unreadable || key.Key == nil {
		return "", ErrHarnessConfigUnavailable
	}
	switch network.Floor {
	case ComputeLabelNone:
		if !slices.Contains(modelTiersOnOf(key.Key.TiersOn(), network.Tiers), ModelTierNotPrivate) {
			return ComputeModelRuleTier, nil
		}
		return "", nil
	case ComputeLabelAp, ComputeLabelA1, ComputeLabelA2:
		return ComputeModelRuleFloor, nil
	default:
		return "", ErrHarnessConfigUnavailable
	}
}

// Read the installed network head and this member's current settings, checking enrollment through the read.
func (self *Sidecar) McpModelFloor(ctx context.Context, networkId Id) (ComputeModelRule, error) {
	return self.mcpModelFloor(ctx, networkId, self.ModelsKey)
}

// McpModelFloor for run_restore, which needs no network (DESIGN §16.7) and names files that stand on this device: while the
// store is away, the person's settings as this device last verified them decide. A device that never read them refuses.
func (self *Sidecar) McpRestoreFloor(ctx context.Context, networkId Id) (ComputeModelRule, error) {
	return self.mcpModelFloor(ctx, networkId, func(ctx context.Context) (*HarnessModelsKeyRead, error) {
		return self.modelsKeyHeld(ctx, (*MemberHarnessConfig).ReadStoreAway)
	})
}

// The model rule that stands for networkId at an agent's read, by the member's models as modelsKey reads them. An error where
// the network, the models or the policy is unknown, and the read is refused then.
func (self *Sidecar) mcpModelFloor(ctx context.Context, networkId Id, modelsKey func(ctx context.Context) (*HarnessModelsKeyRead, error)) (ComputeModelRule, error) {
	identity := self.Identity()
	if identity == nil || identity.NetworkId != networkId || networkId == (Id{}) {
		return "", ErrHarnessConfigUnavailable
	}
	// The agent is told only that the rule is unknown, and this device's log why.
	read, err := modelsKey(ctx)
	if err != nil {
		self.log.Infof("[models]an agent's read is refused, the member's models are unknown: %v", err)
		return "", err
	}
	rule, err := self.settledMcpReadRule(ctx, identity, read, self.settings.ModelsKey)
	if err != nil {
		self.log.Infof("[models]an agent's read is refused, the network's policy is unknown: %v", err)
	}
	return rule, err
}

// currentMcpReadRule for a read that goes ahead or not by it. Every statement moves the head a moment before its policy
// is installed, and that moment is no answer about the rule: this waits it out, within ReadRuleMovedTimeout. A device
// that has no policy, or no head, is refused at once. Nil settings are the defaults.
func (self *Sidecar) settledMcpReadRule(ctx context.Context, identity *SidecarIdentity, read *HarnessModelsKeyRead, settings *ModelsKeySettings) (ComputeModelRule, error) {
	var rule ComputeModelRule
	err := self.settledPolicy(ctx, settings, func() (err error) {
		rule, err = self.currentMcpReadRule(identity, read)
		return err
	})
	return rule, err
}

// What judge answers once the policy of this device's head is installed, waited for within ReadRuleMovedTimeout. judge
// decides alone: a refusal with nothing on its way stands after one more read. It looks again at each install, and each
// ReadRuleMovedInterval for what no install tells. Nil settings are the defaults.
func (self *Sidecar) settledPolicy(ctx context.Context, settings *ModelsKeySettings, judge func() error) error {
	if settings == nil {
		settings = DefaultModelsKeySettings()
	}
	clock := clockOrReal(self.clock)
	end := clock.Now().Add(settings.ReadRuleMovedTimeout)
	for settled := false; ; {
		err := judge()
		if err == nil || settled || !clock.Now().Before(end) {
			return err
		}
		installed, installing := self.computePolicyInstalls()
		if !installing {
			// installed since the read, or refused for another reason: one more read tells
			settled = true
			continue
		}
		select {
		case <-installed:
		case <-clock.After(settings.ReadRuleMovedInterval):
		case <-ctx.Done():
			return err
		}
	}
}

// Project the same member setting already read for a model picker or server request.
func (self *Sidecar) currentMcpReadRule(identity *SidecarIdentity, read *HarnessModelsKeyRead) (ComputeModelRule, error) {
	if identity == nil || identity.NetworkId == (Id{}) {
		return "", ErrHarnessConfigUnavailable
	}
	view, err := self.ComputePolicy()
	if err != nil || view == nil {
		return "", ErrHarnessConfigUnavailable
	}
	current := self.Identity()
	if current == nil || current.NetworkId != identity.NetworkId || current.SidecarId != identity.SidecarId ||
		current.Generation != identity.Generation || current.ClientId != identity.ClientId {
		return "", ErrHarnessConfigUnavailable
	}
	return mcpModelReadRule(view.NetworkModels(), read)
}
