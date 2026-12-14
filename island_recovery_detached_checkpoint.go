//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrIslandRecoveryDetachedWitness  = errors.New("Island recovery: missing or invalid detached BASE witness")
	ErrIslandRecoveryDetachedWriter   = errors.New("Island recovery: detached BASE requires the original continuously eligible personal owner")
	ErrIslandRecoveryDetachedConflict = errors.New("Island recovery: detached proof conflicts with the selected or previously held checkpoint")
)

// The ordinary BASE header a writer signed for position n+1, and the rows whose digest it signed. No AuthEntry or
// outer entry time is accepted here. The BASE will not be appended, applied or considered to have landed.
// An existing destination must supply its independently held, fully replayed checkpoint as known. Failure to
// qualify an existing destination is a refusal, not the absent-destination policy. Disk is never its source.
type islandRecoveryDetachedBase struct {
	signedHeader []byte
	rows         []byte
	known        *islandRecoveryTrustedCheckpoint
}

// A recovered historical pin authenticated by the existing ConfigWriter signature. Not a ConfigState, exporter
// authorization, storage approval, admission credential or commitment to the snapshot remaining current.
type islandRecoveryDetachedCheckpoint struct {
	scope         islandRecoveryReplay
	witnessSha256 [sha256.Size]byte
}

// Returns a copy of the detached checkpoint's claimed position and chain.
func (self *islandRecoveryDetachedCheckpoint) pin() *bridge.AuthPin {
	if self == nil {
		return nil
	}
	return &bridge.AuthPin{Version: self.scope.n, Chain: bytes.Clone(self.scope.chain[:])}
}

// Only a signed A_0 anchored by the entered recovery code can supply the original writer key. The prototype supports
// the personal Island whose original owner remains the same eligible config writer through the export tip, not
// handoff or a signer first established in the candidate tail. Callers own the recovery keys and pass already
// bounded input that stays immutable throughout verification. This prototype caps the individual detached header
// and rows at the existing config row limit before decoding; it does not set or change the store-export wire limits.
func verifyIslandRecoveryDetachedCheckpoint(ctx context.Context, args *islandRecoveryReplayArgs, keys *RecoveryKeys,
	detached *islandRecoveryDetachedBase) (*islandRecoveryDetachedCheckpoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if detached == nil || len(detached.signedHeader) == 0 || len(detached.signedHeader) > configRowsMaxByteCount ||
		len(detached.rows) == 0 || len(detached.rows) > configRowsMaxByteCount {
		return nil, ErrIslandRecoveryDetachedWitness
	}
	replay, err := replayIslandRecoveryReadOnly(ctx, args, keys, detached)
	if err != nil {
		return nil, err
	}
	return &islandRecoveryDetachedCheckpoint{scope: *replay, witnessSha256: sha256.Sum256(detached.signedHeader)}, nil
}

// The key comes from signed Genesis, never a supplied manifest signer or a row in the candidate suffix. Until the
// code anchor authenticates Genesis, this is only a candidate root and the checks can only withhold a result.
type islandRecoveryOriginalWriter struct {
	sidecarId Id
	memberId  Id
	key       [bridge.SigningPublicKeySize]byte
}

// Identifies the original owner and writer from signed genesis and checks any known checkpoint's lineage.
func islandRecoveryOriginalWriterAtGenesis(state *ConfigState, memberId Id, known *islandRecoveryTrustedCheckpoint,
	tip uint64) (*islandRecoveryOriginalWriter, error) {
	if state.n != 0 || state.genesis == nil {
		return nil, ErrIslandRecoveryDetachedWriter
	}
	genesis := state.genesis
	sidecarId, err := IdFromBytes(genesis.GetOwnerSidecarId())
	key := genesis.GetOwnerIdentityPublicKey()
	if err != nil || sidecarId == (Id{}) || len(key) != bridge.SigningPublicKeySize ||
		!bytes.Equal(genesis.GetOwnerMemberId(), memberId.Bytes()) || !state.IsConfigWriter(sidecarId) {
		return nil, ErrIslandRecoveryDetachedWriter
	}
	if known != nil {
		if !islandRecoveryCheckpointHasLineage(known.state) || known.state.n > tip ||
			known.state.NetworkId() != state.NetworkId() || known.state.genesisChain != state.genesisChain {
			return nil, ErrIslandRecoveryDetachedConflict
		}
	}
	return &islandRecoveryOriginalWriter{sidecarId: sidecarId, memberId: memberId, key: [bridge.SigningPublicKeySize]byte(key)}, nil
}

// Checks that the original device still belongs to the sole owner, holds the same identity key and can write config.
func (self *islandRecoveryOriginalWriter) eligible(state *ConfigState) bool {
	row := state.SidecarRow(self.sidecarId)
	return len(state.members) == 1 && state.Member(self.memberId).GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER &&
		bytes.Equal(row.GetMemberId(), self.memberId.Bytes()) && bytes.Equal(state.IdentityKey(self.sidecarId), self.key[:]) &&
		state.IsConfigWriter(self.sidecarId)
}

// Run after each applied position, not merely at the tip. A removal, changed key, proprietor or writer handoff
// cannot extend this bounded proof even if the original writer would appear eligible again at the very end.
func (self *islandRecoveryOriginalWriter) checkPosition(state *ConfigState, known *islandRecoveryTrustedCheckpoint) error {
	if known != nil && known.state.n == state.n &&
		(known.state.chain != state.chain || !self.eligible(known.state)) {
		return ErrIslandRecoveryDetachedConflict
	}
	if !self.eligible(state) {
		return ErrIslandRecoveryDetachedWriter
	}
	return nil
}

// Verifies the signed BASE witness with the original writer's key and checks its predecessor and rows.
func (self *islandRecoveryOriginalWriter) verifyAtTip(state *ConfigState, detached *islandRecoveryDetachedBase) error {
	if state.n == math.MaxUint64 {
		return ErrIslandRecoveryDetachedWitness
	}
	// Only a view for the existing BASE validator: no outer time or next position becomes trusted state.
	entry := &bridge.AuthEntry{
		NetworkId: state.NetworkId().Bytes(), N: state.n + 1, PrevChain: state.chain[:],
		Kind: bridge.AuthEntryKindBase, Body: detached.signedHeader,
	}
	signed, header, err := configParseBase(entry)
	if err != nil {
		return ErrIslandRecoveryDetachedWitness
	}
	signer, err := configBaseSigner(signed)
	if err != nil || signer != self.sidecarId || signed.GetWebauthn() != nil {
		return ErrIslandRecoveryDetachedWriter
	}
	const typ = bridge.SignedType_SIGNED_PROJECTION_HEADER
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, typ, bridge.SignedKeyAlgSigning, self.key[:]); err != nil {
		return ErrIslandRecoveryDetachedWitness
	}
	if !bytes.Equal(header.GetNetworkId(), entry.GetNetworkId()) || header.GetVersion() != entry.GetN() ||
		!bytes.Equal(header.GetPrevChain(), entry.GetPrevChain()) {
		return ErrIslandRecoveryDetachedConflict
	}
	// This is the existing signature, row hash, length, and monotonicity check, not Apply/CheckBase (both
	// judge the behavior of n+1 at a supplied sequencer time, which the detached witness cannot authenticate).
	if _, err := bridge.VerifyBaseKeyless(entry, self.key[:], detached.rows, state.Base()); err != nil {
		return ErrIslandRecoveryDetachedWitness
	}
	return nil
}
