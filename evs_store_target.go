//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrEvsStoreTargetUnverified = errors.New("evs: Store target is not verified")
	// No accepted enrollment pin or locally verified replay lineage. A cold projection is not enough to route EVS.
	ErrEvsStoreTargetProofUnavailable = fmt.Errorf("%w: Store proof unavailable", ErrEvsStoreTargetUnverified)
	ErrEvsStoreNotDesignated          = errors.New("evs: no standing Store designation")
)

// The holder identity an admitted Community EVS client may seek. Discovery must bind the signed Store
// claim to this Genesis and the stream's verified Hello to this sidecar and key. The designation alone
// supplies no origin, service grant or serving-store receipt. Migration has its own handoff.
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
	var proof EvsStoreDesignationProof
	err := self.checkStandingStoreState(self.Anchor, func(state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity) error {
		var err error
		proof, err = selectEvsStoreDesignation(state, anchor, identity, self.clock.Now().UnixMilli())
		return err
	})
	if err != nil {
		return EvsStoreDesignationProof{}, err
	}
	return proof, nil
}

// Whether this device is the holder that the log it keeps itself designates, at pin, its verified tip. The log is its
// own disk's, which it wrote and no other device serves it, so it needs neither the enrollment head nor the replay
// from Genesis that hold another holder's log to account: a device that founded the network has no such head, and one
// that started again read its projection from that disk. A holder that took the store over follows another log than the
// island it enrolled with, so the log's own anchor counts.
func (self *Sidecar) checkHeldStoreDesignation(pin *bridge.AuthPin) error {
	return self.checkStandingStoreState(self.LogAnchor, func(state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity) error {
		return heldStoreDesignationStands(state, anchor, identity, pin, self.clock.Now().UnixMilli())
	})
}

// Samples the standing follower's verified state with the anchor readAnchor gives and this enrollment's identity, and
// runs check over them.
// An error of check's, or any of them changed meanwhile, yields no answer.
func (self *Sidecar) checkStandingStoreState(
	readAnchor func() (*SidecarAnchor, error), check func(state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity) error,
) error {
	if self == nil || self.ctx == nil || self.ctx.Err() != nil {
		return ErrEvsStoreTargetUnverified
	}
	identity := self.currentIdentity()
	follower := self.ConfigFollower()
	if identity == nil || follower == nil {
		return ErrEvsStoreTargetUnverified
	}
	client := follower.Client()
	if client == nil || client.ctx.Err() != nil {
		return ErrEvsStoreTargetUnverified
	}
	log := client.Log()
	if log == nil || log.rowsOnly {
		return ErrEvsStoreTargetUnverified
	}
	state := log.State()
	if fork := client.Fork(); fork != nil {
		return fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, fork)
	}
	anchor, err := readAnchor()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, err)
	}
	if err := check(state, anchor, identity); err != nil {
		return err
	}
	// The anchor read may cross a close, client replacement, or config
	// advance. Do not attribute the sampled pin to the wrong reader.
	current := self.currentIdentity()
	if self.ctx.Err() != nil || current == nil || current.NetworkId != identity.NetworkId ||
		current.SidecarId != identity.SidecarId || current.ClientId != identity.ClientId ||
		current.Generation != identity.Generation || !bytes.Equal(current.IdentityPublicKey, identity.IdentityPublicKey) ||
		self.ConfigFollower() != follower || follower.Client() != client || client.ctx.Err() != nil ||
		client.Log() != log || log.State() != state {
		return ErrEvsStoreTargetUnverified
	}
	if fork := client.Fork(); fork != nil {
		return fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, fork)
	}
	return nil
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

// Whether the state admits this very device, by its key, as one that may use a Store at nowMs.
func evsStoreReaderStands(state *ConfigState, identity *SidecarIdentity, nowMs int64) error {
	acl, err := state.Acl()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, err)
	}
	row, standing := state.standingSidecar(identity.SidecarId, nowMs)
	key := state.IdentityKey(identity.SidecarId)
	if !standing || acl.Suspended(identity.SidecarId) || configRowStorePaired(row) ||
		!configIdentityKeyValid(key) || !configIdentityRowAlgValid(row, bytes.Equal(identity.SidecarId.Bytes(), state.genesis.GetOwnerSidecarId())) ||
		!bytes.Equal(key, identity.IdentityPublicKey) {
		return ErrEvsStoreTargetUnverified
	}
	return nil
}

// checkHeldStoreDesignation's rule over one state.
func heldStoreDesignationStands(state *ConfigState, anchor *SidecarAnchor, identity *SidecarIdentity, pin *bridge.AuthPin, nowMs int64) error {
	if state == nil || state.base == nil || anchor == nil || identity == nil || state.networkId != identity.NetworkId {
		return ErrEvsStoreTargetUnverified
	}
	if tip := state.Pin(); pin == nil || !proto.Equal(tip, pin) {
		return fmt.Errorf("%w: the log moved on", ErrEvsStoreTargetUnverified)
	}
	if err := anchor.Check(state.genesisChain[:], pin); err != nil {
		return fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, err)
	}
	if head := anchor.Head; head.GetVersion() != 0 && !state.OnChain(head) {
		if _, held := state.chainAt(head.GetVersion()); held {
			return fmt.Errorf("%w: %w", ErrEvsStoreTargetUnverified, ErrSidecarAnchorMismatch)
		}
	}
	nowMs = max(nowMs, state.timeMs)
	if err := evsStoreReaderStands(state, identity, nowMs); err != nil {
		return err
	}
	if indexer, found := state.communityStoreIndexerAt(nowMs); !found || indexer.SidecarId != identity.SidecarId {
		return ErrEvsStoreNotDesignated
	}
	return nil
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
	nowMs = max(nowMs, state.timeMs)
	if err := evsStoreReaderStands(state, identity, nowMs); err != nil {
		return EvsStoreDesignationProof{}, err
	}
	proof := EvsStoreDesignationProof{
		NetworkId: state.networkId, ReaderSidecarId: identity.SidecarId, GenesisSha256: state.genesisChain, VerifiedAt: pin,
	}
	indexer, found := state.communityStoreIndexerAt(nowMs)
	if !found {
		return proof, nil
	}
	row := state.sidecars[indexer.SidecarId]
	key := state.IdentityKey(indexer.SidecarId)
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
