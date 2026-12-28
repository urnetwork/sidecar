//go:build !ios_extension && !sidecar_http

// The revocation of an enclave's incarnation by a device of its sponsor's, or for the network's indexer by an Owner's or
// Admin's (DESIGN-COMPUTE §11.4, §11.11). An incarnation is tagged, so it is no device of the member's in the sense of
// PreviewDeviceRevoke, which refuses it, and it seals no other device: its revocation has nothing to preview.

package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The context's key of the presence check a person's act on an enclave runs.
type enclavePresenceKey struct{}

// Gives the presence check of the person's confirmed act on an enclave to what that act signs. Without one, a device
// whose log asks for presence signs nothing (ErrSidecarActPresence), so an unattended pass leaves the act to a person.
func WithEnclavePresence(ctx context.Context, check SidecarPresenceCheck) context.Context {
	return context.WithValue(ctx, enclavePresenceKey{}, check)
}

// Signs target's revocation for reason and waits until this device's own verified state holds it. An incarnation that is
// revoked already takes nothing more.
func (self *Sidecar) revokeEnclave(ctx context.Context, target EnclaveLifecycleTarget, reason bridge.SidecarRevokeReason) error {
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	identity := self.currentIdentity()
	if identity == nil || target.EnclaveId == (Id{}) || target.SidecarId == (Id{}) || target.SidecarId == identity.SidecarId {
		return ErrSidecarGateDenied
	}
	row := state.SidecarRow(target.SidecarId)
	admission, admitted := ConfigRowEnclaveAdmission(row)
	if !admitted || admission.EnclaveTagId != EnclaveIdTagAtom(target.EnclaveId) {
		return ErrSidecarGateDenied
	}
	if row.GetRevokedAt() != 0 {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	own, standing := state.standingSidecar(identity.SidecarId, self.clock.Now().UnixMilli())
	memberId, untagged := configRowMember(own)
	if !standing || !untagged || !acl.ConfigSigner(identity.SidecarId, memberId) ||
		admission.Agents && admission.MemberId != memberId ||
		!admission.Agents && !configRoleAdmitsMembers(state.Member(memberId).GetRole()) {
		return ErrSidecarGateDenied
	}
	return self.signEnclaveEnd(ctx, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{SidecarId: target.SidecarId.Bytes(), Reason: reason})
}

// Ends the designation of a removed enclave as the network's indexer, and waits as revokeEnclave does. Only the removal
// does: a stop, whose revocation reads the same, leaves it for the next start. While it stands nobody can set up another
// one. An act of its own: it takes no key of the person's, whose sheet then says the revocation alone.
func (self *Sidecar) retireEnclaveIndexer(ctx context.Context, enclaveId Id) error {
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	if !state.enclaveIndexerNamed(enclaveId) {
		return nil
	}
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarGateDenied
	}
	if _, _, allowed := enclaveIndexerAdministrator(state, identity.SidecarId, self.clock.Now().UnixMilli()); !allowed {
		return ErrSidecarGateDenied
	}
	return self.signEnclaveEnd(ctx, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		EnclaveId: enclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
}

// Signs statement as the person's confirmed act and waits until this device's own verified state holds it.
func (self *Sidecar) signEnclaveEnd(ctx context.Context, signedType bridge.SignedType, statement proto.Message) error {
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := act.Add(signedType, statement); err != nil {
		return err
	}
	check, _ := ctx.Value(enclavePresenceKey{}).(SidecarPresenceCheck)
	pins, err := act.Run(ctx, check)
	if err != nil {
		return err
	}
	return self.awaitConfigEntry(ctx, pins)
}

// Waits until this device's own verified state holds the newest of pins.
func (self *Sidecar) awaitConfigEntry(ctx context.Context, pins []*bridge.AuthPin) error {
	version := uint64(0)
	for _, pin := range pins {
		version = max(version, pin.GetVersion())
	}
	var client *ConfigClient
	if follower := self.ConfigFollower(); follower != nil {
		client = follower.Client()
	} else if authority, ok := self.authority().(*ConfigAuthority); ok && authority != nil {
		// a Sidecar that was given a log's client without a follower of its own reads its state there (verifiedConfigState)
		client = authority.client
	}
	if version == 0 || client == nil {
		return ctx.Err()
	}
	_, err := client.WaitFor(ctx, version)
	return err
}
