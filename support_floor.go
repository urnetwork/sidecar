//go:build !ios_extension && !sidecar_http

// The agent support floor and the exact signed readers it covers (§§28.8, 47.6, QD-2108, QD-2129).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// A release may recognize only an exact approved reader set and its signed destination and disclosure.
type supportReaderPair struct {
	readers uint32
	digest  [sha256.Size]byte
}

// No pair ships before owner review, signing and the separate triage agreement where required (Q-SUP-10).
func supportReleaseReaderPairs() []supportReaderPair {
	return nil
}

// A floor applies to every agent message. Missing settings cannot establish the absence of a floor.
func supportAgentFloor(network *ComputeNetworkModels, key *HarnessModelsKeyRead) (bool, error) {
	rule, err := mcpModelReadRule(network, key)
	if err != nil {
		return false, supportUnavailable("the workspace's or the person's model settings do not read")
	}
	return rule != "", nil
}

// Bind the signed disclosure with all its locale text and its version. A policy renewal with identical support
// evidence leaves this digest alone. The destination covers the host and each reader's purpose and retention.
func supportReaderDigest(readers uint32, scope string, disclosure *ComputePolicyDisclosure) ([sha256.Size]byte, error) {
	if supportReaderNotice(readers) == "" || scope == "" || disclosure == nil || disclosure.Id != SupportDisclosureId ||
		disclosure.Version == 0 || len(disclosure.Locales) == 0 {
		return [sha256.Size]byte{}, ErrSupportUnavailable
	}
	encoded, err := json.Marshal(struct {
		Readers    uint32
		Scope      string
		Disclosure *ComputePolicyDisclosure
	}{Readers: readers, Scope: scope, Disclosure: disclosure})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// Resolve the reader mode from exactly one authorized pair. An empty subprocessor list alone proves no routing.
func supportApprovedReaders(policy *ComputePolicy, scope string, version uint32, pairs []supportReaderPair) (supportReaderPair, error) {
	if policy == nil || version == 0 {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	line, err := ParseSupportPolicyLine(policy.Support)
	if err != nil || line.scope() != scope {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	disclosure := policy.Disclosure(SupportDisclosureId)
	if disclosure == nil || disclosure.Version != version {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	var match supportReaderPair
	for _, pair := range pairs {
		digest, err := supportReaderDigest(pair.readers, scope, disclosure)
		if err != nil || digest != pair.digest {
			continue
		}
		if match.readers != 0 || (pair.readers == supportReaderTriage) != (len(line.Subprocessors) > 0) {
			return supportReaderPair{}, ErrSupportUnavailable
		}
		match = pair
	}
	if match.readers == 0 {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	return match, nil
}

// Check the current Team policy and this person's own signed preferences, even for a previously queued message.
// The floor needs fresh evidence. The person's composer keeps its existing newest-policy behavior.
func (self *Sidecar) supportAgentReaders(ctx context.Context, scope string, version uint32) (supportReaderPair, error) {
	view, err := self.ComputePolicy()
	if err != nil {
		return supportReaderPair{}, err
	}
	key, err := self.ModelsKey(ctx)
	if err != nil {
		return supportReaderPair{}, err
	}
	required, err := supportAgentFloor(view.NetworkModels(), key)
	if err != nil || !required {
		return supportReaderPair{}, err
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return supportReaderPair{}, err
	}
	policy, err := gate.PolicyCurrent()
	if err != nil {
		return supportReaderPair{}, err
	}
	if supportDisclosure(&computeDisclosureSupportSource{sidecar: self}).approvedVersion() != version {
		return supportReaderPair{}, ErrSupportUnavailable
	}
	return supportApprovedReaders(policy, scope, version, supportReleaseReaderPairs())
}

// The reader source stays fixed for this client and only the enrolled host
// can authorize a release. Changing disclosure sources cannot change that host.
func (self *SupportClient) supportAgentReaders(ctx context.Context, scope string, version uint32) (supportReaderPair, error) {
	if self.recordedReaders != nil {
		return self.recordedReaders(ctx, scope, version)
	}
	return self.host.supportAgentReaders(ctx, scope, version)
}

// Recheck a sealed item's authorization before presenting or spending its request and before every post.
func (self *SupportClient) checkAgentReaders(ctx context.Context, item *supportOutboxItem) error {
	if item.Agent == "" {
		return nil
	}
	readers, err := self.supportAgentReaders(ctx, item.Scope, item.Disclosure)
	if err != nil {
		return err
	}
	if len(item.Canonical) == 0 && readers.readers == 0 {
		return nil
	}
	stored, err := ParseStoredCanonicalAction(item.Canonical)
	if err != nil || !supportSendActionBinds(stored.Action, item.Body) {
		return &supportConsentHold{hold: SupportHoldNewDraft}
	}
	support := stored.Action.GetSupport()
	if support.GetReaders() != readers.readers || readers.readers != 0 &&
		(!bytes.Equal(support.GetReaderScope(), readers.digest[:]) ||
			item.State != supportOutboxAwaiting && item.Approved != SupportApprovedPerson) {
		return &supportConsentHold{hold: SupportHoldNewDraft}
	}
	return nil
}

// The gate verified the decisions. For this effect a standing grant, a classifier or an approval of another
// canonical action must never substitute for the individual person's answer.
func supportFloorSpend(item *supportOutboxItem, spend *ApprovalSpend) error {
	if spend == nil || len(spend.Decisions) == 0 || !bytes.Equal(spend.Action, item.Canonical) ||
		item.ApprovalId != nil && *item.ApprovalId != spend.ApprovalId {
		return fmt.Errorf("%w: no personal support approval", ErrSidecarEffectNotDone)
	}
	digest := sha256.Sum256(item.Canonical)
	for _, signed := range spend.Decisions {
		stored, err := ParseStoredApprovalDecision(signed)
		if err != nil {
			return fmt.Errorf("%w: invalid support approval", ErrSidecarEffectNotDone)
		}
		decision := stored.Decision
		if decision.GetDecision() != uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE) ||
			decision.GetUses() != 1 || !bytes.Equal(decision.GetApprovalId(), spend.ApprovalId[:]) ||
			!bytes.Equal(decision.GetPayloadSha256(), digest[:]) || decision.GetAuto() || decision.GetBasis() != nil {
			return fmt.Errorf("%w: wrong support approval", ErrSidecarEffectNotDone)
		}
		switch protocol.ApprovalChannel(decision.GetChannel()) {
		case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
			protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, ApprovalChannelUnlock:
		default:
			return fmt.Errorf("%w: support approval needs the person", ErrSidecarEffectNotDone)
		}
	}
	return nil
}
