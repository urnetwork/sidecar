//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrEvsStoreTargetUnverified = errors.New("evs: Store target is not verified")
	// No accepted enrollment pin or locally verified replay lineage. A cold projection is not enough to route EVS.
	ErrEvsStoreTargetProofUnavailable = fmt.Errorf("%w: Store proof unavailable", ErrEvsStoreTargetUnverified)
	ErrEvsStoreNotDesignated          = errors.New("evs: no standing Store designation")
)

// EvsStoreTarget is the holder identity that an already admitted Community EVS client may seek. This is not an
// origin, a service grant or a serving-store receipt. Discovery must still bind its signed Store claim to this
// Genesis and the stream's verified Hello to this sidecar and key. A migration has its own handoff.
type EvsStoreTarget struct {
	NetworkId         Id
	SidecarId         Id
	GenesisSha256     [sha256.Size]byte
	IdentityPublicKey [bridge.SigningPublicKeySize]byte
	DesignatedAt      uint64
	VerifiedAt        *bridge.AuthPin
}

// One standing reader's independently verified Store selection at an exact
// config pin. Nil Candidate means this selection found no eligible
// designation. Neither outcome establishes a tier, a local island, a serving
// holder, custody, reachability, or disk figures. The caller owns the copies.
type EvsStoreDesignationProof struct {
	NetworkId       Id
	ReaderSidecarId Id
	GenesisSha256   [sha256.Size]byte
	VerifiedAt      *bridge.AuthPin
	Candidate       *EvsStoreTarget
}

// Verifies signed Store placement for status preparation without resolving a
// socket or reading a hosted quota, mirror, or disk. A cold projection, lost
// enrollment pin, ended follower, or changed reader yields no proof.
func (self *Sidecar) EvsStoreDesignation() (EvsStoreDesignationProof, error) {
	if self == nil || self.ctx == nil || self.ctx.Err() != nil {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	identity := self.currentIdentity()
	follower := self.ConfigFollower()
	if identity == nil || follower == nil {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	client := follower.Client()
	if client == nil || client.ctx.Err() != nil {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	log := client.Log()
	if log == nil || log.rowsOnly {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	state := log.State()
	if fork := client.Fork(); fork != nil {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, fork)
	}
	anchor, err := self.Anchor()
	if err != nil {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, err)
	}
	proof, err := selectEvsStoreDesignation(state, anchor, identity, self.clock.Now().UnixMilli())
	if err != nil {
		return EvsStoreDesignationProof{}, err
	}
	// The anchor read may cross a close, client replacement, or config
	// advance. Do not attribute the sampled pin to the wrong reader.
	current := self.currentIdentity()
	if self.ctx.Err() != nil || current == nil || current.NetworkId != identity.NetworkId ||
		current.SidecarId != identity.SidecarId || current.ClientId != identity.ClientId ||
		current.Generation != identity.Generation || !bytes.Equal(current.IdentityPublicKey, identity.IdentityPublicKey) ||
		self.ConfigFollower() != follower || follower.Client() != client || client.ctx.Err() != nil ||
		client.Log() != log || log.State() != state {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	if fork := client.Fork(); fork != nil {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, fork)
	}
	return proof, nil
}

// Picks a prospective EVS peer from the current verified Store designation.
// Callers still need established Community routing. No serving authority or
// hosted fallback is inferred here.
func (self *Sidecar) CommunityEvsStoreTarget() (EvsStoreTarget, error) {
	proof, err := self.EvsStoreDesignation()
	return communityEvsStoreCandidate(proof, err)
}

// Keeps the target-only contract for callers that need a prospective peer.
func communityEvsStoreCandidate(proof EvsStoreDesignationProof, err error) (EvsStoreTarget, error) {
	if err != nil {
		return EvsStoreTarget{}, err
	}
	if proof.Candidate == nil {
		return EvsStoreTarget{}, ErrEvsStoreNotDesignated
	}
	return *proof.Candidate, nil
}

// The target-only projection of the signed state and enrollment checks.
func selectCommunityEvsStoreTarget(state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity, nowMs int64) (EvsStoreTarget, error) {
	proof, err := selectEvsStoreDesignation(state, anchor, identity, nowMs)
	return communityEvsStoreCandidate(proof, err)
}

// Preserves a checked negative as a pin-bound observation, never as an
// unverified default. Uses the existing native Store eligibility rules.
func selectEvsStoreDesignation(state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity, nowMs int64) (EvsStoreDesignationProof, error) {
	if state == nil || state.base == nil || anchor == nil || identity == nil || state.networkId != identity.NetworkId {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	if anchor.Head.GetVersion() == 0 {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: no enrollment head", ErrEvsStoreTargetProofUnavailable)
	}
	pin := state.Pin()
	if err := anchor.Check(state.genesisChain[:], pin); err != nil {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, err)
	}
	if !state.OnChain(anchor.Head) {
		if _, held := state.chainAt(anchor.Head.GetVersion()); held {
			return EvsStoreDesignationProof{}, fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, ErrSidecarAnchorMismatch)
		}
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: enrollment head is not retained", ErrEvsStoreTargetProofUnavailable)
	}
	if !state.authReplayVerified {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: signed replay and projection checks from Genesis are missing", ErrEvsStoreTargetProofUnavailable)
	}
	acl, err := state.Acl()
	if err != nil {
		return EvsStoreDesignationProof{}, fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, err)
	}
	nowMs = max(nowMs, state.timeMs)
	row, standing := state.standingSidecar(identity.SidecarId, nowMs)
	key := state.IdentityKey(identity.SidecarId)
	if !standing || acl.Suspended(identity.SidecarId) || configRowStorePaired(row) ||
		!configIdentityKeyValid(key) || !configIdentityRowAlgValid(row, bytes.Equal(identity.SidecarId.Bytes(), state.genesis.GetOwnerSidecarId())) ||
		!bytes.Equal(key, identity.IdentityPublicKey) {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	proof := EvsStoreDesignationProof{
		NetworkId: state.networkId, ReaderSidecarId: identity.SidecarId, GenesisSha256: state.genesisChain, VerifiedAt: pin,
	}
	indexer, found := state.communityStoreIndexerAt(nowMs)
	if !found {
		return proof, nil
	}
	row = state.sidecars[indexer.SidecarId]
	key = state.IdentityKey(indexer.SidecarId)
	if configRowStorePaired(row) || !configIdentityKeyValid(key) ||
		!configIdentityRowAlgValid(row, bytes.Equal(indexer.SidecarId.Bytes(), state.genesis.GetOwnerSidecarId())) {
		return EvsStoreDesignationProof{}, ErrEvsStoreTargetUnverified
	}
	proof.Candidate = &EvsStoreTarget{
		NetworkId: state.networkId, SidecarId: indexer.SidecarId, GenesisSha256: state.genesisChain,
		IdentityPublicKey: [bridge.SigningPublicKeySize]byte(key), DesignatedAt: indexer.At, VerifiedAt: state.Pin(),
	}
	return proof, nil
}
