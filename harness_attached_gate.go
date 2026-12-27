//go:build !ios_extension && !sidecar_http

// Check attached model choices against current network and device policy at each use.
package sidecar

import (
	"context"
	"slices"
	"strings"
)

// A public policy explanation composed only from the rule and this
// release's binary labels. Never copy private selectors or session data.
type AttachedModelRefusal struct {
	binary string
	rule   ComputeModelRule
}

// Use the same short label in the picker and the signed reply.
func attachedRefusalLabel(binary string, rule ComputeModelRule) string {
	switch rule {
	case ComputeModelRuleFloor:
		return "Your team allows models in a TEE or on your device"
	case ComputeModelRuleTier:
		return "Not private is off"
	case ComputeModelRuleProvider:
		if label := attachedDisplayName(binary); label != "" {
			return "Your team doesn't allow " + label
		}
	case ComputeModelRuleAllow:
		return "Check your allowed models"
	}
	return "Model unavailable"
}

// Include the recovery action without suggesting an override of a Team decision.
func (self *AttachedModelRefusal) reason() string {
	label := attachedRefusalLabel(self.binary, self.rule)
	switch self.rule {
	case ComputeModelRuleTier:
		return label + ". Choose a more private model, or turn Not private on in Models."
	case ComputeModelRuleFloor:
		return label + ". Choose one of those models."
	case ComputeModelRuleProvider:
		return label + ". Choose an allowed provider."
	}
	return label + "."
}

// The same bounded refusal reaches both the daemon client and the tool.
func (self *AttachedModelRefusal) Error() string {
	return "model_refused: " + self.reason()
}

// Whether a run's stop reason is such a refusal, met after the run had started.
func attachedPolicyStop(reason string) bool {
	return strings.HasPrefix(reason, "model_refused: ")
}

// Preserve the ordinary model gate's typed refusal and sentinel.
func (self *AttachedModelRefusal) Unwrap() error {
	return &ComputeModelRefusedError{Rule: self.rule, Reason: self.reason()}
}

// §16.4 gives a harness a selector outside the gateway's model grammar.
// A provider slug for the same lab does not select the person's login.
func (self *ComputeModelGate) allowsAttached(binary string) error {
	selector := "harness:" + binary
	switch {
	case !aclAttachedProvider(selector):
		return &ComputeModelRefusedError{Rule: ComputeModelRuleProvider, Reason: "unknown harness"}
	case self.floor != ComputeLabelNone:
		return &AttachedModelRefusal{binary: binary, rule: ComputeModelRuleFloor}
	case !slices.Contains(self.tiers, ModelTierNotPrivate):
		return &AttachedModelRefusal{binary: binary, rule: ComputeModelRuleTier}
	case !slices.Contains(self.providers, computeEveryProvider) && !slices.Contains(self.providers, selector):
		return &AttachedModelRefusal{binary: binary, rule: ComputeModelRuleProvider}
	case self.unreadable || self.allow != nil && !slices.Contains(self.allow, "*") && !slices.Contains(self.allow, "harness:*") && !slices.Contains(self.allow, selector):
		return &AttachedModelRefusal{binary: binary, rule: ComputeModelRuleAllow}
	}
	return nil
}

// Read both current policies for each send and each dispatch, including a queued turn.
func (self *Sidecar) attachedGate(ctx context.Context) (*ComputeModelGate, error) {
	policy, err := self.ComputePolicy()
	if err != nil {
		return nil, err
	}
	key, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	if key == nil || key.Key == nil {
		return nil, ErrHarnessConfigUnavailable
	}
	return NewComputeModelGate(policy.NetworkModels(), key, nil), nil
}

// Use what the caller named, even if no matching session exists. A display
// alias never identifies a provider, device or project for this check.
func (self *ComputeModelGate) attachedSelector(model string) error {
	if self.floor != ComputeLabelNone {
		return &AttachedModelRefusal{rule: ComputeModelRuleFloor}
	}
	if !slices.Contains(self.tiers, ModelTierNotPrivate) {
		return &AttachedModelRefusal{rule: ComputeModelRuleTier}
	}
	if rest, ok := strings.CutPrefix(model, "harness/"); ok {
		if binary, _, ok := strings.Cut(rest, "/"); ok && aclAttachedProvider("harness:"+binary) {
			return self.allowsAttached(binary)
		}
	}
	return nil
}

// A previous search is never authorization for a subsequent operation.
func (self *Sidecar) checkAttachedModel(ctx context.Context, binary string) error {
	gate, err := self.attachedGate(ctx)
	if err != nil {
		return err
	}
	return gate.allowsAttached(binary)
}
