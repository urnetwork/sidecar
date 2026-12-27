//go:build !sidecar_http && !ios_extension

// B8's one live local store candidate (QD-2037, QD-2039). No answer to
// this read confers authority. The person's confirmed designation still
// passes through the ordinary storage signer and presence checks.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One challenge, on the authenticated paired service of the expected receiver.
type mailStoreCandidateRequest struct {
	SidecarId Id     `json:"sidecar_id"`
	Nonce     []byte `json:"nonce"`
}

// The sole measurement this operation discloses. Never cached.
type mailStoreCandidateReply struct {
	SidecarId Id     `json:"sidecar_id"`
	Nonce     []byte `json:"nonce"`
	FreeBytes int64  `json:"free_bytes"`
}

// The one target the Owner may confirm in this visit. Its name is for display only.
type MailStoreCandidate struct {
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name,omitempty"`
	FreeBytes int64  `json:"free_bytes"`
}

// A local Community or local Pro island with no move in progress. A full destination cannot be offered.
func mailStoreIsland(status *SidecarStorageState) bool {
	return status != nil && status.Mode == string(StorageModeIsland) && status.HolderThis && !status.Clearable &&
		status.GraceKind == "" && status.MigrationBytes == 0
}

// Only a daemon's leg may answer. A phone in the foreground may also listen for mail.
func (self *mailStoreCandidateRequest) answer(id Id, profile MailHostProfile, appHost bool, status *SidecarStorageState) (*mailStoreCandidateReply, error) {
	if self == nil || len(self.Nonce) != 16 || id == (Id{}) || id != self.SidecarId || appHost || profile != MailHostProfileDaemon ||
		!mailStoreIsland(status) || status.Full || status.FreeBytes <= 0 || status.HolderId == nil || *status.HolderId != id {
		return nil, ErrMailRemoteRefused
	}
	return &mailStoreCandidateReply{SidecarId: id, Nonce: bytes.Clone(self.Nonce), FreeBytes: status.FreeBytes}, nil
}

// Only a fresh answer from the requested target belongs to this visit.
func (self *mailStoreCandidateRequest) matches(reply *mailStoreCandidateReply) bool {
	return self != nil && reply != nil && self.SidecarId != (Id{}) && reply.SidecarId == self.SidecarId &&
		len(self.Nonce) == 16 && bytes.Equal(self.Nonce, reply.Nonce) && reply.FreeBytes > 0
}

// Who may ask: a consented device of this mailbox's own member, or that member's own standing pair (D-ACL-29). Nobody
// consents a paired admission, so every other call asks for consent and refuses one; this read answers a nonce, an id and
// free bytes, and shows nothing of the mailbox.
func (self *MailClient) storeCandidatePeer(ctx context.Context) error {
	refused := self.remotePeerConsented(ctx)
	if !errors.Is(refused, ErrMailVaultNotConsented) {
		return refused
	}
	peer, ok := StoragePeerOf(ctx)
	if !ok {
		return refused
	}
	_, _, state, err := self.state()
	if err != nil {
		return err
	}
	if memberId, ok := mailMemberOf(state, self.sidecarId); !ok || !state.pairedFor(peer.SidecarId, memberId) {
		return refused
	}
	return nil
}

// The paired route already checks a current authenticated peer and actual mailbox custody.
func (self *MailClient) serveStoreCandidate(ctx context.Context, request *mailStoreCandidateRequest) (*mailStoreCandidateReply, error) {
	if err := self.storeCandidatePeer(ctx); err != nil {
		return nil, err
	}
	if request == nil || self.sidecar == nil || self.sidecarId != request.SidecarId {
		return nil, ErrMailRemoteRefused
	}
	_, _, state, err := self.state()
	if err != nil {
		return nil, err
	}
	owner := state.sidecarState(self.sidecarId)
	if owner == nil || !owner.valid || owner.tagged || owner.autogroups&aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_OWNER) == 0 {
		return nil, ErrMailRemoteRefused
	}
	limits, ok := self.sidecar.StorageLimits()
	if !ok || storageLimitsStoreTier(limits) != storageTierCommunity {
		return nil, ErrMailRemoteRefused
	}
	return request.answer(self.sidecarId, self.Profile(), indexerAppHostLeg(), self.sidecar.StorageStatus())
}

// The signer must be an Owner's standing member device, never a paired-only admission.
func mailStoreOwner(state *ConfigState, signer Id, nowMs int64) bool {
	if state == nil || signer == (Id{}) {
		return false
	}
	if _, standing := state.StoreIndexer(); standing {
		return false
	}
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signer}}
	_, ok := state.anyMemberDevice(signers, max(state.timeMs, nowMs), func(id Id, _ Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER && !configRowStorePaired(state.sidecars[id])
	})
	return ok
}

// The Owner-only setup entry is available before pairing too. Nothing is sent to a peer. It's closed while nothing brings
// what this network's devices hold into the receiver's store: the pair would end, and each device keep its own files
// (owner decision 1473).
func (self *Sidecar) CanSetUpMailStore() bool {
	if !self.StorageMigrations().bringsIslands() {
		return false
	}
	identity := self.currentIdentity()
	limits, ok := self.StorageLimits()
	if identity == nil || !ok || storageLimitsStoreTier(limits) != storageTierCommunity || !mailStoreIsland(self.StorageStatus()) {
		return false
	}
	state, err := self.verifiedConfigState()
	return err == nil && mailStoreOwner(state, identity.SidecarId, self.clock.Now().UnixMilli())
}

// Re-read the live listing and admission. No stale paired receiver, typed id or name can choose the peer.
func (self *Sidecar) mailStoreTarget(ctx context.Context, expected Id) (*mailRemoteCall, error) {
	if !self.CanSetUpMailStore() {
		return nil, ErrMailRemoteRefused
	}
	client, err := self.Mail()
	if err != nil {
		return nil, err
	}
	remote, err := client.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	if remote == nil || !remote.listed || remote.place.Receiver == nil {
		return nil, ErrMailRemoteRefused
	}
	target := remote.place.Receiver.SidecarId
	identity := self.currentIdentity()
	if target == (Id{}) || identity == nil || identity.SidecarId == target || expected != (Id{}) && target != expected {
		return nil, ErrMailRemoteRefused
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	row := state.SidecarRow(target)
	if row == nil || len(row.GetTagIds()) != 0 {
		return nil, ErrMailRemoteRefused
	}
	designation := &IndexerDesignation{SidecarId: target, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}
	id, err := CheckStoreDesignation(state, identity.SidecarId, designation, self.clock.Now().UnixMilli())
	if err != nil || id != target {
		return nil, ErrMailRemoteRefused
	}
	return remote, nil
}

// Ask only the current receiver over the paired transport. Each read or confirmation gets a new nonce.
func (self *Sidecar) MailStoreReceiver(ctx context.Context, expected Id) (*MailStoreCandidate, error) {
	if !self.CanSetUpMailStore() {
		return nil, ErrMailRemoteRefused
	}
	if err := self.indexerStoreTier(ctx); err != nil {
		return nil, err
	}
	remote, err := self.mailStoreTarget(ctx, expected)
	if err != nil {
		return nil, err
	}
	request := &mailStoreCandidateRequest{SidecarId: remote.place.Receiver.SidecarId, Nonce: make([]byte, 16)}
	if _, err := rand.Read(request.Nonce); err != nil {
		return nil, err
	}
	payload, err := mailRemoteJson(request)
	if err != nil {
		return nil, err
	}
	reply, err := remote.send(ctx, MailRemoteCallStoreCandidate, payload)
	if err != nil {
		return nil, err
	}
	if reply == nil {
		return nil, ErrMailRemoteRefused
	}
	answer := &mailStoreCandidateReply{}
	if err := mailRemoteReplyInto(reply, answer); err != nil || !request.matches(answer) {
		return nil, ErrMailRemoteRefused
	}
	current, err := self.mailStoreTarget(ctx, request.SidecarId)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &MailStoreCandidate{SidecarId: request.SidecarId, Name: current.place.Receiver.Name, FreeBytes: answer.FreeBytes}, nil
}

// Confirm only the previously shown target, after a new probe. Migration is a separate act.
func (self *Sidecar) DesignateMailStoreReceiver(ctx context.Context, expected Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return self.designateMailStoreReceiver(ctx, ctx, expected, origin, check)
}

// DesignateMailStoreReceiver, its probe of the receiver bounded by probeCtx alone.
func (self *Sidecar) designateMailStoreReceiver(probeCtx context.Context, ctx context.Context, expected Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed || expected == (Id{}) {
		return ErrSidecarActRefused
	}
	if _, err := self.MailStoreReceiver(probeCtx, expected); err != nil {
		return err
	}
	return self.DesignateStoreHolder(ctx, &expected, nil, origin, check)
}
