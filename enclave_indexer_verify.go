//go:build !ios_extension && !sidecar_http

// A member's device's own check of the network's indexer enclave, and what it tells its person of one (§11.10, Q-ENC-10).
//
//	asked      the incarnation the log admitted, over the overlay, by the EVIDENCE call: its peer must hold the identity
//	           key its admission names, before and after the call
//	answered   B, naming this network, this enclave and the indexer's role, with the keys it binds, the identity key among
//	           them, and both its services running
//	provider   the broker's word for whom to hold the answer to. A wrong one passes nothing: Cathedral, which gives no
//	           evidence, is consented to as that and with no label, and every other is refused (enclaveIndexerChecks)
//	own cloud  its evidence needs the machine type and region its owner's device keeps, so another member's device
//	           passes none of it yet: the member may withdraw a grant and make none
//
// Nothing of another member's check, or of an earlier one, is taken for this one.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Opens a designation's services with the config repo's keys this device already holds.
func (self *Sidecar) heldIndexerServices() MailIndexerServices {
	return ConfigIndexerServicesOpener(func(generation uint64) *EvsRepoKey {
		state, err := self.verifiedConfigState()
		if err != nil || state == nil {
			return nil
		}
		repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			return nil
		}
		return self.GkmHeldKey(repoId, generation)
	})
}

// The admission of a standing incarnation of the network's indexer enclave.
func enclaveIndexerAdmitted(state *ConfigState, enclaveId Id, sidecarId Id, now time.Time) (*bridge.SidecarRow, error) {
	if state == nil || enclaveId == (Id{}) || !state.AuthFeatureOn(AuthFeatureEnclaves) || state.Suspended(sidecarId) || state.Parked(sidecarId) {
		return nil, ErrEnclaveIndexerGrant
	}
	row, standing := state.standingSidecar(sidecarId, now.UnixMilli())
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(enclaveId) {
		return nil, ErrEnclaveIndexerGrant
	}
	return row, nil
}

// See EnclaveIndexerVerification.Verify and the file header. The second answer is what the incarnation said, whose
// receiving the device's check keeps (enclaveIndexerCheck.verify). An answer that isn't the indexer's wraps
// ErrEnclaveIndexerGrant.
func (self *Sidecar) verifyEnclaveIndexer(ctx context.Context, enclaveId Id, sidecarId Id) (EnclaveIndexerConsent, *protocol.EnclaveEvidenceResult, error) {
	refuse := func(why string, err error) (EnclaveIndexerConsent, *protocol.EnclaveEvidenceResult, error) {
		if err == nil {
			err = fmt.Errorf("%w: %w", ErrEnclaveIndexerGrant, ErrEnclaveEvidenceInvalid)
		}
		return EnclaveIndexerConsent{}, nil, fmt.Errorf("the indexer's %s: %w", why, err)
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return refuse("admission", err)
	}
	row, err := enclaveIndexerAdmitted(state, enclaveId, sidecarId, self.clock.Now())
	if err != nil {
		return refuse("admission", err)
	}
	verifier, err := self.EnclaveVerifier()
	if err != nil {
		return refuse("verifier", err)
	}
	dispatcher := self.runningSubprotocol()
	if dispatcher == nil {
		return refuse("connection", ErrListenersAskUnavailable)
	}
	clientId, err := self.listenersHostClient(ctx, dispatcher, sidecarId)
	if err != nil {
		return refuse("connection", err)
	}
	peer, err := (&subprotocolSocketOpener{subprotocol: dispatcher}).verify(ctx, clientId)
	if err != nil {
		return refuse("connection", err)
	}
	if peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != sidecarId {
		return refuse("identity", nil)
	}
	nonce, err := verifier.Nonce()
	if err != nil {
		return refuse("evidence", err)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
	if err != nil {
		return refuse("evidence", err)
	}
	raw, err := dispatcher.Call(ctx, clientId, protocol.MessageType_EVIDENCE, body, nil)
	if err != nil {
		return refuse("evidence", err)
	}
	after, ok := dispatcher.PeerIdentity(clientId)
	result := &protocol.EnclaveEvidenceResult{}
	if !ok || after == nil || !samePeerIdentity(peer, after) || !enclaveReadCanonical(raw, result) {
		return refuse("evidence", nil)
	}
	bootstrap, err := enclaveIndexerAnswered(result, row, peer.IdentityPublicKey, state.NetworkId(), enclaveId, verifier.formats)
	if err != nil {
		return refuse("answer", err)
	}
	// admitted still, once it has answered
	if state, err = self.verifiedConfigState(); err != nil {
		return refuse("admission", err)
	}
	if _, err = enclaveIndexerAdmitted(state, enclaveId, sidecarId, self.clock.Now()); err != nil {
		return refuse("admission", err)
	}
	provider, err := self.enclaveIndexerProvider(ctx, enclaveId, sidecarId, bootstrap, result.Bootstrap)
	if err != nil {
		return refuse("provider", err)
	}
	consent := EnclaveIndexerConsent{EnclaveId: enclaveId, Provider: provider}
	verified, err := verifier.Verify(ctx, &EnclaveVerifyArgs{Approved: &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(), Provider: provider},
		Provider: provider, Bootstrap: result.Bootstrap, Nonce: nonce, Answer: result.Answer})
	switch {
	case errors.Is(err, ErrEnclaveUnattested) && enclaveRoomAnswer(result.Answer, false):
		return consent, result, nil
	case err != nil:
		return refuse("evidence", err)
	}
	consent.Label = verified.Result.GetLabel()
	return consent, result, nil
}

// Holds the incarnation's answer to its admission: B is this network's indexer, its two services run and nothing of an
// agents' enclave does, and the keys it binds name the identity the log admitted and the peer proved. One in a person's own
// cloud is refused, and so is evidence beside a room's keys: neither can be judged here yet. Each refusal wraps
// ErrEnclaveIndexerGrant.
func enclaveIndexerAnswered(result *protocol.EnclaveEvidenceResult, row *bridge.SidecarRow, identity []byte, networkId Id, enclaveId Id,
	formats *EnclaveFormatSettings) (*protocol.EnclaveBootstrap, error) {
	bootstrap, err := ParseEnclaveBootstrap(result.GetBootstrap(), formats)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveIndexerGrant, err)
	}
	if bootstrap.GetCloud() != "" {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveIndexerGrant, ErrEnclaveUnattested)
	}
	hash, bound := bridge.SigningKeyHash(identity), result.GetAnswer().GetKeys().GetIdentityPublicKey()
	switch {
	case !bytes.Equal(bootstrap.GetNetworkId(), networkId.Bytes()) || !bytes.Equal(bootstrap.GetEnclaveId(), enclaveId.Bytes()),
		bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER,
		!enclaveRoomAnswer(result.GetAnswer(), false),
		!bytes.Equal(bound, hash[:]) || !bytes.Equal(bound, row.GetIdentityKeySha256()),
		result.GetHarnessServing() || result.GetCardsTakenOver() || !result.GetMailReceiverUp() || !result.GetSearchUp():
		return nil, fmt.Errorf("%w: %w", ErrEnclaveIndexerGrant, ErrEnclaveEvidenceInvalid)
	}
	return bootstrap, nil
}

// The provider the incarnation of bootstrap runs at: the broker's word, held to this very incarnation. It is kept for the
// notice.
func (self *Sidecar) enclaveIndexerProvider(ctx context.Context, enclaveId Id, sidecarId Id, bootstrap *protocol.EnclaveBootstrap, raw []byte) (string, error) {
	client, err := self.EnclaveClient()
	if err != nil {
		return "", err
	}
	view, err := client.Get(ctx, enclaveId)
	if err != nil {
		return "", err
	}
	hash := EnclaveBootstrapSha256(raw)
	provider := view.GetProvider()
	if view.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || view.GetIncarnation() != bootstrap.GetIncarnation() ||
		!bytes.Equal(view.GetBootstrapSha256(), hash[:]) || provider == "" {
		return "", fmt.Errorf("%w: %w", ErrEnclaveIndexerGrant, ErrEnclaveEvidenceInvalid)
	}
	if component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName); err == nil {
		component.keepProvider(sidecarId, provider)
	}
	return provider, nil
}

// The provider and its disclosure's line for the notice, from what a check of the running incarnation kept or the
// broker says now. A notice makes no claim of evidence, so it waits for none.
func (self *Sidecar) enclaveIndexerDisclosure(ctx context.Context, running Id) func(enclaveId Id) (string, string, error) {
	return func(enclaveId Id) (string, string, error) {
		component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName)
		if err != nil {
			return "", "", err
		}
		provider := component.keptProvider(running)
		if provider == "" {
			client, err := self.EnclaveClient()
			if err != nil {
				return "", "", err
			}
			asking, cancel := context.WithTimeout(ctx, self.enclaveSettings().ReadinessPollTimeout)
			defer cancel()
			view, err := client.Get(asking, enclaveId)
			if err != nil {
				return "", "", err
			}
			if view.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || view.GetProvider() == "" {
				return "", "", ErrEnclaveIndexerUnavailable
			}
			provider = view.GetProvider()
			if running != (Id{}) {
				component.keepProvider(running, provider)
			}
		}
		registry, err := self.ComputeDisclosureRegistry()
		if err != nil {
			return "", "", err
		}
		line, err := registry.Line("enclave:"+provider, "")
		if err != nil {
			return "", "", err
		}
		return provider, line, nil
	}
}

// What this device tells its person of the network's indexer enclave: nil where none reads the network's mail. The
// provider is left out where it cannot be read now, since the member is told at once all the same.
func (self *Sidecar) enclaveIndexerNotice(ctx context.Context, state *ConfigState, services MailIndexerServices) (*MailIndexerNotice, error) {
	now := self.clock.Now()
	settings := self.enclaveSettings()
	running := Id{}
	if indexer, ok := state.EnclaveIndexer(now.UnixMilli(), settings.IndexerTeamReceptionDelay, nil); ok && indexer.HasRunning {
		running = indexer.Running
	}
	notice, err := state.IndexerNotice(now, settings, services, self.enclaveIndexerDisclosure(ctx, running))
	if err != nil || notice == nil {
		return nil, err
	}
	told := &MailIndexerNotice{EnclaveId: notice.EnclaveId, SetUpBy: notice.SignerId, DesignatedMillis: notice.Designated.UnixMilli(),
		ReadsFromMillis: notice.ReadAt.UnixMilli(), Provider: notice.Provider, Disclosure: notice.Disclosure, MailAccess: notice.MailAccess}
	if member, ok := configRowMember(state.SidecarRow(notice.SignerId)); ok {
		told.SetUpByMember = &member
		told.SetUpByName = self.computeConfigMemberEmails()[member]
	}
	return told, nil
}

// The provider the incarnation sidecarId was last seen to run at, for the device's own notice.
func (self *enclaveMailboxComponent) keepProvider(sidecarId Id, provider string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.provider, self.providerOf = provider, sidecarId
}

// See keepProvider. Empty for another incarnation, which may run elsewhere.
func (self *enclaveMailboxComponent) keptProvider(sidecarId Id) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if sidecarId == (Id{}) || self.providerOf != sidecarId {
		return ""
	}
	return self.provider
}
