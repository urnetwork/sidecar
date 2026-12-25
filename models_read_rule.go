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
	read, err := self.ModelsKey(ctx)
	if err != nil {
		return "", err
	}
	return self.currentMcpReadRule(identity, read)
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
