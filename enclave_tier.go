//go:build !ios_extension && !sidecar_http

// The tier of an enclave, and what a switch that is off does to one (DESIGN-COMPUTE §59.2, §59.5). The signed policy's
// line for enclave:<provider> is the most it may be: Cathedral's is Privacy light by the owner's word, though it has no
// TEE label. One in the person's own cloud is Enterprise privacy only where the CPU's evidence covers all that boots,
// Intel's TDX; on AMD the cloud vouches for a part, which is Privacy light.
//
// Its provider's use waits for the tiers' page like any other. A new enclave, and a start of an old one, are refused
// where its tier is off or the page isn't accepted, as the terms are read and again right before anything is made. An
// enclave that runs already keeps running, since stopping it could lose work: it is marked, and takes no new task.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// The most an enclave of provider with label may show under policy.
func enclaveTierOf(policy *ComputePolicy, provider string, label ComputeLabel) ModelTier {
	tier := policy.highestTier(string(ComputeDisclosureFamilyEnclave) + ":" + provider)
	if !label.Meets(ComputeLabelA1) {
		tier = tier.Lower(ModelTierLight)
	}
	return tier
}

// The gate of this sidecar's person and network as they stand now, for a use that is no model call. Settings that don't
// read refuse every tier, as they refuse every model. It waits while the newest statement's policy is on its way.
func (self *Sidecar) modelTierGate(ctx context.Context) (*ComputeModelGate, error) {
	var settings *ModelsKeySettings
	if self.settings != nil {
		settings = self.settings.ModelsKey
	}
	var view *ComputePolicyView
	// each statement in the network's log is applied a moment before its policy: an agent in an enclave ends by none
	err := self.settledPolicy(ctx, settings, func() (err error) {
		view, err = self.ComputePolicy()
		return err
	})
	if err != nil {
		return nil, err
	}
	return self.modelTierGateOf(ctx, view)
}

// modelTierGate under view, the network's policy as the caller read it.
func (self *Sidecar) modelTierGateOf(ctx context.Context, view *ComputePolicyView) (*ComputeModelGate, error) {
	key, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	if key == nil || key.Unreadable && !key.ToConfirm {
		return nil, ErrHarnessConfigUnreadable
	}
	// a key that waits for the person's answer holds the strictest of what was read
	return NewComputeModelGate(view.NetworkModels(), key, self.settings.Infer), nil
}

// Nil where tier is on for this sidecar's person and their network now; else a *ComputeModelRefusedError by tier, or
// why the settings don't read.
func (self *Sidecar) modelTierAllowed(ctx context.Context, tier ModelTier) error {
	gate, err := self.modelTierGate(ctx)
	if err != nil {
		return err
	}
	return gate.AllowsTier(tier)
}

// Whether a new use of an enclave of provider with label may go ahead, and its tier either way: nil,
// a *ComputeModelRefusedError by tier where its switch is off, or a *DisclosureRequiredError for models:tiers.
func (self *Sidecar) enclaveTierAllowed(ctx context.Context, provider string, label ComputeLabel) (ModelTier, error) {
	gate, err := self.modelTierGate(ctx)
	if err != nil {
		return enclaveTierOf(self.inferCurrentPolicy(), provider, label), err
	}
	return self.enclaveTierAllowedBy(ctx, gate, provider, label)
}

// enclaveTierAllowed with the tiers that gate has on.
func (self *Sidecar) enclaveTierAllowedBy(ctx context.Context, gate *ComputeModelGate, provider string, label ComputeLabel) (ModelTier, error) {
	tier := enclaveTierOf(self.inferCurrentPolicy(), provider, label)
	if err := gate.AllowsTier(tier); err != nil {
		return tier, err
	}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return tier, err
	}
	verdict, err := check.Check(ctx, string(ComputeDisclosureFamilyEnclave)+":"+provider)
	if err != nil {
		return tier, err
	}
	if verdict.Page != nil && !verdict.Covered {
		return tier, verdict.Required("")
	}
	return tier, nil
}

// The check of an enclave's launch: its tier's switch, then id's disclosure, whose verdict carries the tier. The notice
// of a program's import, import:enclave, has no tier: it isn't about who reads a person's work.
func (self *Sidecar) enclaveCheck(ctx context.Context, check *ComputeDisclosureCheck, id string, label ComputeLabel) (*ComputeDisclosureVerdict, error) {
	provider, isEnclave := strings.CutPrefix(id, string(ComputeDisclosureFamilyEnclave)+":")
	if !isEnclave {
		return check.Check(ctx, id)
	}
	tier := enclaveTierOf(self.inferCurrentPolicy(), provider, label)
	if err := self.modelTierAllowed(ctx, tier); err != nil {
		return nil, err
	}
	verdict, err := check.Check(ctx, id)
	if err != nil || verdict == nil {
		return verdict, err
	}
	held := *verdict
	held.tier = tier
	return &held, nil
}

// What a list of enclaves says of each: its tier, and whether that is off. A gate that doesn't read marks none.
type enclaveTiers struct {
	policy *ComputePolicy
	gate   *ComputeModelGate
}

// What decides an enclave's privacy tier now: the signed policy, and the tiers that are on where that reads. It is read
// for a mark in a list alone, on the way of every list, view and session of the person's enclaves, so none of them stands
// still for a policy that isn't installed yet, or that this release can't install: a new task waits for it.
func (self *Sidecar) enclaveTiers(ctx context.Context) *enclaveTiers {
	tiers := &enclaveTiers{policy: self.inferCurrentPolicy()}
	view, err := self.ComputePolicy()
	if err != nil {
		return tiers
	}
	if gate, err := self.modelTierGateOf(ctx, view); err == nil {
		tiers.gate = gate
	}
	return tiers
}

// The tier of an enclave of provider with label, empty where no policy is current to say one.
func (self *enclaveTiers) of(provider string, label ComputeLabel) (tier ModelTier, off bool) {
	if self == nil || self.policy == nil {
		return "", false
	}
	tier = enclaveTierOf(self.policy, provider, label)
	return tier, self.gate != nil && self.gate.AllowsTier(tier) != nil
}

// Whether the enclave of this person's named name may take a new task: its tier is on and the page accepted. A name
// this device knows no enclave by is the caller's to refuse.
func (self *Sidecar) enclaveWorkAllowed(ctx context.Context, name string) error {
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return err
	}
	id, err := store.ResolveName(ctx, name)
	if err != nil {
		return err
	}
	read, err := store.Read(ctx, id)
	if err != nil {
		return err
	}
	if read == nil || read.File == nil {
		return fmt.Errorf("%w: %s", ErrEnclaveNameMissing, name)
	}
	_, err = self.enclaveTierAllowed(ctx, read.File.Provider, ComputeLabel(read.File.Label))
	return err
}

// err where it says that an enclave's tier is off or that the tiers' page waits for the person, which every way into
// an enclave passes on as it is; else other, the way's own refusal.
func enclaveTierRefusalOr(err error, other error) error {
	if required := (*DisclosureRequiredError)(nil); errors.As(err, &required) {
		return required
	}
	if refused := (*ComputeModelRefusedError)(nil); errors.As(err, &refused) && refused.Rule == ComputeModelRuleTier {
		return refused
	}
	return other
}

// The enclave a remote target names, false for a device.
func enclaveOfTarget(name string) (string, bool) {
	return strings.CutPrefix(name, harnessLaunchWhereEnclavePrefix)
}
