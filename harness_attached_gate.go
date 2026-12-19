//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
)

// §16.4 gives a harness a selector outside the gateway's model grammar.
// A provider slug for the same lab does not select the person's login.
func (self *ComputeModelGate) allowsAttached(binary string) error {
	selector := "harness:" + binary
	switch {
	case !aclAttachedProvider(selector):
		return &ComputeModelRefusedError{Rule: ComputeModelRuleProvider, Reason: "unknown harness"}
	case self.floor != ComputeLabelNone:
		return &ComputeModelRefusedError{Rule: ComputeModelRuleFloor, Reason: "a harness cannot meet the network assurance floor"}
	case self.teeOnly:
		return &ComputeModelRefusedError{Rule: ComputeModelRuleTeeOnly, Reason: "tee_only requires a TEE"}
	case !slices.Contains(self.providers, computeEveryProvider) && !slices.Contains(self.providers, selector):
		return &ComputeModelRefusedError{Rule: ComputeModelRuleProvider, Reason: "the network does not allow this harness"}
	case self.unreadable || self.allow != nil && !slices.Contains(self.allow, "*") && !slices.Contains(self.allow, "harness:*") && !slices.Contains(self.allow, selector):
		return &ComputeModelRefusedError{Rule: ComputeModelRuleAllow, Reason: "the person's allow list does not cover this harness"}
	}
	return nil
}

// Read both current policies for each send and each dispatch, including a queued turn.
func (self *Sidecar) checkAttachedModel(ctx context.Context, binary string) error {
	policy, err := self.ComputePolicy()
	if err != nil {
		return err
	}
	key, err := self.ModelsKey(ctx)
	if err != nil {
		return err
	}
	if key == nil || key.Key == nil {
		return ErrHarnessConfigUnavailable
	}
	return NewComputeModelGate(policy.NetworkModels(), key, nil).allowsAttached(binary)
}
