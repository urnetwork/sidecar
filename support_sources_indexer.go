//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's grant of its indexer enclave's automatic reports is given and ended by an Owner or Admin alone.
var ErrSupportIndexerAdmin = errors.New("an Owner or Admin of the network turns its indexer enclave's automatic reports on and off, on their own approval-capable device")

// Where the network's own grant of automatic reports stands, the one that lets its indexer enclave report its failures
// (DESIGN-COMPUTE §28.6). The enclave is no one member's and reads no vault, so no person's grant can cover it.
type SupportIndexerSource interface {
	// Whether this sidecar is the network's indexer enclave.
	SupportIndexerSelf() bool
	// The grant as the network's verified policy holds it on this device, nil for none.
	SupportIndexerGrant() (*SupportAutoGrant, error)
	// Whether this device may change it.
	SupportIndexerSettable() bool
	// Nil while the network's own acknowledgment of support:urnetwork stands at its current version, which is the one
	// that covers the enclave; else what is missing and who gives it.
	SupportIndexerDisclosure(ctx context.Context) error
	// Gives the network grant in place of the one it holds, or ends it for nil, on the person's confirmed act.
	SetSupportIndexerGrant(ctx context.Context, grant *SupportAutoGrant) error
}

// Reads the grant from the network's compute block, support.indexer (§16.4), where every sidecar of the network takes
// the same signed value and the config log names who gave it, and writes it there from an Owner's or Admin's device.
type networkSupportIndexerSource struct {
	sidecar *Sidecar
}

var _ SupportIndexerSource = (*networkSupportIndexerSource)(nil)

// See SupportIndexerSource: by the enclave admission the verified config log holds of this sidecar.
func (self *networkSupportIndexerSource) SupportIndexerSelf() bool {
	identity, follower := self.sidecar.currentIdentity(), self.sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return false
	}
	state := follower.VerifiedState()
	if state == nil {
		return false
	}
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(identity.SidecarId))
	return ok && !admission.Agents
}

// See SupportIndexerSource. ErrComputePolicyUnread before this device has read the network's policy, so the enclave
// sends nothing before it knows the grant.
func (self *networkSupportIndexerSource) SupportIndexerGrant() (*SupportAutoGrant, error) {
	policy, err := self.sidecar.ComputePolicy()
	if err != nil {
		return nil, err
	}
	grant := policy.Support().Indexer
	if grant == nil {
		return nil, nil
	}
	return &SupportAutoGrant{GrantedSeconds: grant.GrantedSeconds, ExpiresSeconds: grant.ExpiresSeconds}, nil
}

// See SupportIndexerSource: who acknowledges a disclosure for the network gives this too (disclosure_network.go).
func (self *networkSupportIndexerSource) SupportIndexerSettable() bool {
	identity := self.sidecar.currentIdentity()
	state, err := self.sidecar.configState()
	if identity == nil || err != nil {
		return false
	}
	actor := &computeNetworkDisclosureActor{sidecarId: identity.SidecarId, view: &computeNetworkDisclosureConfig{state: state}}
	_, err = actor.admin()
	return err == nil
}

// See SupportIndexerSource.
func (self *networkSupportIndexerSource) SupportIndexerDisclosure(ctx context.Context) error {
	registry, err := self.sidecar.ComputeDisclosureRegistry()
	if err != nil {
		return err
	}
	disclosure, err := registry.Disclosure(SupportDisclosureId)
	if err != nil {
		return err
	}
	disclosures, err := self.sidecar.ComputeNetworkDisclosures()
	if err != nil {
		return err
	}
	versions, err := disclosures.Versions(ctx)
	if err != nil {
		return err
	}
	if versions[SupportDisclosureId] == disclosure.Version() {
		return nil
	}
	summary, _ := registry.Line(SupportDisclosureId, "")
	return &DisclosureRequiredError{Id: SupportDisclosureId, Version: disclosure.Version(), Summary: summary, Scope: ComputeDisclosureScopeNetwork}
}

// See SupportIndexerSource.
func (self *networkSupportIndexerSource) SetSupportIndexerGrant(ctx context.Context, grant *SupportAutoGrant) error {
	var actor *computeNetworkDisclosureActor
	_, err := self.sidecar.saveOverNewEntries(ctx, func() (_ *bridge.AuthPin, err error) {
		if actor, err = self.sidecar.computeNetworkDisclosureActor(ctx); err != nil {
			return nil, err
		}
		return nil, actor.setSupportIndexer(ctx, grant)
	})
	switch {
	case actor != nil:
		return self.sidecar.finishPolicySave(ctx, actor.writer, err)
	case errors.Is(err, ErrConfigWriterNotWriter):
		return fmt.Errorf("%w: %w", ErrSupportIndexerAdmin, ErrConfigWriterNotWriter)
	case errors.Is(err, ErrNetworkDisclosureRefused):
		return ErrSupportIndexerAdmin
	}
	return err
}

// Saves grant as the block's support.indexer, or takes it out for nil, on the actor's writer at its tip, in the
// network's document or its block-alone record. The edit changes no one's reach, which the save checks.
func (self *computeNetworkDisclosureActor) setSupportIndexer(ctx context.Context, grant *SupportAutoGrant) error {
	if _, err := self.admin(); err != nil {
		return ErrSupportIndexerAdmin
	}
	if self.writer == nil || self.tip == nil || self.tip.Head == nil {
		return ErrSupportIndexerAdmin
	}
	var held *AclComputeSupportIndexer
	if grant != nil {
		held = &AclComputeSupportIndexer{GrantedSeconds: grant.GrantedSeconds, ExpiresSeconds: grant.ExpiresSeconds}
	} else {
		source, err := self.tip.Head.ReadFile(ConfigHeadPolicyPath)
		if err == nil && source == nil {
			source, err = self.tip.Head.ReadFile(ConfigHeadComputePath)
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(source)) == 0 {
			// neither a document nor a record: no grant to end
			return nil
		}
	}
	// saved even where the head reads the same already: the base that puts it in force may never have landed
	_, err := self.save(ctx, func(source []byte) ([]byte, error) {
		return editSupportIndexer(source, held)
	})
	return err
}
