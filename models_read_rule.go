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
	identity := self.Identity()
	if identity == nil || identity.NetworkId != networkId || networkId == (Id{}) {
		return "", ErrHarnessConfigUnavailable
	}
	// The agent is told only that the rule is unknown, and this device's log why.
	read, err := self.ModelsKey(ctx)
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

// Whether the store that holds this person's settings gives no answer now, for an act of an agent on this device's own
// files, which needs no network (DESIGN 16.7's restore): it goes on, and is told nothing of what it did, since nothing
// says what rule holds. The store has the time a turn on this device gives it (DESIGN-COMPUTE 7.10). Settings that are
// refused or don't read are an answer, and no reason to go on.
func (self *Sidecar) McpModelFloorAway(ctx context.Context, networkId Id) bool {
	identity := self.Identity()
	if identity == nil || identity.NetworkId != networkId || networkId == (Id{}) {
		return false
	}
	models, err := self.models()
	if err != nil {
		return false
	}
	limit := DefaultModelsKeySettings().ConfigOfflineAfter
	if models.settings != nil {
		limit = models.settings.ConfigOfflineAfter
	}
	// a hosted store that is down is refused by its front, again and again until the limit
	var refusal error
	silent, err := askStore(ctx, clockOrReal(self.clock), limit, func(ctx context.Context) error {
		ctx, answers := withStoreAnswers(ctx)
		_, err := self.ModelsKey(ctx)
		refusal = answers.refused()
		return err
	})
	switch {
	case err == nil:
		return false
	case refusal != nil:
		return harnessStoreAway(refusal)
	}
	return silent || harnessStoreAway(err)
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
// decides alone: a refusal with nothing on its way stands after one more read. Nil settings are the defaults.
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
		if !self.computePolicyInstalling() {
			// installed since the read, or refused for another reason: one more read tells
			settled = true
			continue
		}
		select {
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
