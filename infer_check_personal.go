//go:build !ios_extension && !sidecar_http

// What a call on the person's own account at a provider holds to whatever the account is, a plan's login or a provider
// key (DESIGN-COMPUTE §30.7; DESIGN-THIRD-PASS §56.9): their own allow first, so a model they left out names no other
// rule, then the network's floor, providers and residency with the tiers both have on, then the exit they chose under the
// network's rule on exits.

package sidecar

import (
	"context"
)

// The context key of a list's reads.
type inferPersonalReadsKey struct{}

// What the checks of personal models read, each thing once, for the rows of one list. A call's own checks never share
// one, so each of them reads what holds then. Not safe for concurrent use.
type inferPersonalReads struct {
	rules      bool
	key        *HarnessModelsKeyRead
	keyErr     error
	network    *ComputeNetworkModels
	networkErr error
	// provider keys by slug, and why one doesn't read
	keys    map[string]*ProviderKeyEntry
	keyErrs map[string]error
}

// ctx for the checks of one list's rows.
func inferCheckReadingOnce(ctx context.Context) context.Context {
	return context.WithValue(ctx, inferPersonalReadsKey{}, newInferPersonalReads())
}

// Starts with nothing read.
func newInferPersonalReads() *inferPersonalReads {
	return &inferPersonalReads{keys: map[string]*ProviderKeyEntry{}, keyErrs: map[string]error{}}
}

// The list's reads, or new ones for a call.
func inferPersonalReadsOf(ctx context.Context) *inferPersonalReads {
	if reads, _ := ctx.Value(inferPersonalReadsKey{}).(*inferPersonalReads); reads != nil {
		return reads
	}
	return newInferPersonalReads()
}

// The person's and the network's rules for call's personal model, and the exit it leaves by: see the file header. The
// caller has checked that both sources are wired.
func (self *inferSourceChecker) checkPersonal(ctx context.Context, call *InferCall) (*ComputeModelGate, ModelEgress, error) {
	return self.checkPersonalOnLeg(ctx, call, modelEgressInPage)
}

// checkPersonal on a device whose calls leave as a page's do where page, a test's stand-in for one among them.
func (self *inferSourceChecker) checkPersonalOnLeg(ctx context.Context, call *InferCall, page bool) (*ComputeModelGate, ModelEgress, error) {
	gate, reads, refused := self.personalGate(ctx, call)
	if refused != nil {
		return nil, "", refused
	}
	var models *HarnessModelsKey
	if reads.key != nil {
		models = reads.key.Key
	}
	choice := models.modelEgressOnLeg(call.Entry.Provider, true, page)
	if network := reads.network; (network != nil && network.Egress != "" && !network.Egress.allows(choice)) || (call.Egress != "" && call.Egress != choice) {
		return nil, "", inferRefused(call, inferRefusedRuleModelEgress, "the selected exit is no longer allowed")
	}
	return gate, choice, nil
}

// The person's allow list and tiers and the network's rules on the model call names, before any exit, with what they
// were read from.
func (self *inferSourceChecker) personalGate(ctx context.Context, call *InferCall) (*ComputeModelGate, *inferPersonalReads, *InferError) {
	reads := inferPersonalReadsOf(ctx)
	if !reads.rules {
		reads.rules = true
		reads.key, reads.keyErr = self.sources.ModelsKey.ModelsKey(ctx)
		if reads.keyErr == nil {
			reads.network, reads.networkErr = self.sources.ComputeBlock.ComputeNetworkModels(ctx)
		}
	}
	if reads.keyErr != nil {
		return nil, nil, inferRefused(call, string(ComputeModelRuleAllow), "the models key does not read")
	}
	personal := NewComputeModelGate(nil, reads.key, self.settings)
	// theirs and the network's tiers, both below
	personal.tiers, personal.networkTiers = ModelTiersAll(), nil
	if refused := inferModelGateRefusal(call, personal.Allows(call.Name, ComputeLabelNone)); refused != nil {
		return nil, nil, refused
	}
	if reads.networkErr != nil {
		return nil, nil, inferRefused(call, InferRefusedRuleSource, "the network's compute block does not read")
	}
	gate := NewComputeModelGate(reads.network, reads.key, self.settings)
	if refused := inferModelGateRefusal(call, gate.Allows(call.Name, ComputeLabelNone)); refused != nil {
		return nil, nil, refused
	}
	return gate, reads, nil
}
