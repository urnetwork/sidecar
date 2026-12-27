// §17.9's verify row (D-BRIDGE-17, I-3, I-4): BridgeEgressPolicy.VerifyPrincipal, which connect calls once per contract
// a source presents, in its first flow's sequence before that flow dials, and whose answer it keeps on the contract's
// flows (C5). A host admits a native flow only from a window client a customer key vouches for: the delegation's
// signature by the subject's identity key, pinned in the state and neither revoked nor suspended at it, or by the key
// of the subject's forwarding Delegation live at the state (owner decision 197; DESIGN-DETAILS 4.2.2), and every value
// the delegation names held to what the host established itself (bridge.VerifyWindowDelegation). C13's seals are the
// operator's statements, so they serve only as consistency checks: the sealed network must be this one and the
// delegation's, and the sealed subject, a client id, must be one the delegation's subject binds in the compiled rules
// (plan-BRIDGE-subject-resolution), else the contract is refused and alarms. A sealed subject the rules bind to no
// device is handed on, so that the sidecar role looks it up (bridge_refused_client.go).
//
// Any failure answers nil, which the hook's "no verified principal" row denies; nothing falls back to a seal. A peer
// with no verified session key reads as no session, as on a client without ExposeVerifiedPeerClientKey, so a host must
// turn that on (BRIDGE-M4-17). The principal lapses at the delegation's not_after_ms, and ResolveEgress rechecks its
// subject against the published state on every flow, one lookup, so a revocation between the two denies.
//
// Which key admitted a principal is kept with it (bridgeForwardPrincipals): the per-flow recheck denies one a
// forwarding key admitted while the overlay holds a DelegationRevoke of that Delegation or a supersession of its
// sidecar, or once the state no longer lists it, and its flows carry their own tags (BridgeForwardRuleTag), so those
// end and the flows the same subject's identity key admitted go on (DESIGN-DETAILS 4.2.5).
//
// A share link's delegation, FriendsAndFamily under a ShareSigner, is §17.9's admit row (bridge_share.go): a
// FriendsAndFamily contract takes that branch alone, and a Network one never does. An sdk provider verifies none until
// C16 (§17.6's sdk exit NAT); an sdk host after it verifies a Network contract's as a host does, and no
// FriendsAndFamily one, since shares host only on sidecar-owned clients and its FriendsAndFamily stays Public
// (BRIDGE-M8-01).

package device

import (
	"crypto/sha256"
	"runtime"
	"sync"
	"time"
	"weak"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// connect.EgressHook: the contract's principal, or nil. See the file's comment.
func (self *BridgeEgressPolicy) VerifyPrincipal(source connect.TransferPath, peer connect.Peer) *connect.BridgePrincipal {
	switch {
	case !self.profile.principals():
		return nil
	case peer.ProvideMode == protocol.ProvideMode_Network:
	case peer.ProvideMode == protocol.ProvideMode_FriendsAndFamily && !self.profile.publicRole():
	default:
		return nil
	}
	sessionKey, ok := peer.VerifiedClientPublicKey()
	if !ok {
		return self.refusePrincipal("the session verified no key of its client")
	}
	if peer.ProvideMode == protocol.ProvideMode_FriendsAndFamily {
		// a share link's, from another network (bridge_share.go)
		return self.verifySharePrincipal(source.SourceId, sessionKey[:], peer.SourceNetwork, peer.WindowDelegation)
	}
	if ssh := self.settings.DeviceSsh; ssh != nil && ssh.Agents && !peer.SourceSubjectSidecarHeld {
		return nil
	}
	return self.verifyPrincipal(source.SourceId, sessionKey[:], peer.SourceNetwork, peer.SourceSubject, peer.WindowDelegation)
}

// VerifyPrincipal's checks over what it reads of the contract: its source, the session's verified key, C13's sealed
// network and subject, and the delegation as sealed.
func (self *BridgeEgressPolicy) verifyPrincipal(
	sourceId connect.Id,
	sessionKey []byte,
	sealedNetwork connect.Id,
	sealedSubject connect.Id,
	delegationBytes []byte,
) *connect.BridgePrincipal {
	state := self.state.Load()
	if !state.posture.Enforcing() || state.rulesRefused || len(delegationBytes) == 0 {
		return self.refusePrincipal("no policy is in force, or the contract carries no delegation")
	}
	// a same-network link: the sealed network is this one, and the delegation must name it too
	if state.networkId == (connect.Id{}) || sealedNetwork != state.networkId {
		return nil
	}
	subjects, clients := state.subjectBySidecarId, state.subjectByClientId
	agents := self.settings.DeviceSsh != nil && self.settings.DeviceSsh.Agents
	if agents {
		if self.profile != BridgePolicyProfileHost || self.settings.DeviceSsh.Endpoint == nil {
			return nil
		}
		subjects, clients = state.harnessBySidecarId, state.harnessByClientId
	}
	self.principalVerifiedCount.Add(1)
	// the state holds each key's hash alone (D-TEAM-44): the key is the one the delegation carries in Signed.public_key,
	// and only where it is the kind of key the signer's path takes and its bridge.SigningKeyHash is the subject's, so a
	// key the delegation does not carry, or another's, admits nothing (§17.9's verify: never by trying keys)
	carried := bridgeCarriedSigningKey(delegationBytes, self.settings.WindowDelegation)
	keyByHash := func(keyHash []byte, keyByteCount int) []byte {
		if len(carried) != keyByteCount || len(keyHash) != bridge.SigningKeyHashSize {
			return nil
		}
		if carriedHash := bridge.SigningKeyHash(carried); [bridge.SigningKeyHashSize]byte(keyHash) != carriedHash {
			return nil
		}
		return carried
	}
	admission, err := bridge.VerifyWindowDelegationAdmission(delegationBytes, &bridge.WindowDelegationCheck{
		NetworkId:             sealedNetwork[:],
		WindowClientId:        sourceId[:],
		WindowClientPublicKey: sessionKey,
		TargetSidecarId:       state.hostSidecarId[:],
		NowMs:                 self.clock.Now().UnixMilli(),
		IdentityKey: func(sidecarId []byte) ([]byte, bool) {
			if len(sidecarId) != len(connect.Id{}) {
				return nil, false
			}
			subject := subjects[connect.Id(sidecarId)]
			if subject == nil || !subject.admitted || !subject.hasIdentity {
				return nil, false
			}
			// an identity key, a double signing key (§6.9; owner decision 821)
			key := keyByHash(subject.identityKeySha256, bridge.SigningPublicKeySize)
			return key, key != nil
		},
		ForwardingKey: func(delegationId []byte) ([]byte, []byte, bool) {
			if agents || len(delegationId) != sha256.Size {
				return nil, nil, false
			}
			subject := state.subjectByForwardDelegationId[[sha256.Size]byte(delegationId)]
			if subject == nil || !subject.forwardAdmitted() {
				return nil, nil, false
			}
			// a forwarding key, a double signing key (§6.9; owner decision 821)
			key := keyByHash(subject.forwardKeySha256, bridge.SigningPublicKeySize)
			return subject.sidecarId[:], key, key != nil
		},
		Settings: self.settings.WindowDelegation,
	})
	if err != nil {
		return self.refusePrincipal(err.Error())
	}
	delegation := admission.Delegation
	subject := subjects[connect.Id(delegation.GetSubjectSidecarId())]
	if subject == nil || clients[sealedSubject] != subject ||
		agents && subject.allowDial(bridgeProtocolTcp, BridgeDeviceSshPort, self.clock.Now()) == nil {
		// the operator sealed a subject the customer's delegation does not bind
		self.principalMismatchCount.Add(1)
		if subject != nil && clients[sealedSubject] == nil && sealedSubject != (connect.Id{}) {
			// or a client the subject took since this state was compiled, as a device that pairs again does
			self.noteRefusedClient(sealedSubject, subject.sidecarId)
		}
		return self.refusePrincipal("the contract's client is not the delegation's device's")
	}
	principal := &connect.BridgePrincipal{
		Subject:  subject.sidecarId,
		Network:  state.networkId,
		NotAfter: time.UnixMilli(delegation.GetNotAfterMs()),
	}
	if len(admission.ForwardDelegationId) == sha256.Size {
		self.forwardPrincipals.add(principal, [sha256.Size]byte(admission.ForwardDelegationId))
	}
	return principal
}

// No principal, and why, kept for the host's own log where it serves device SSH.
func (self *BridgeEgressPolicy) refusePrincipal(reason string) *connect.BridgePrincipal {
	if ssh := self.settings.DeviceSsh; ssh != nil && ssh.Refused != nil {
		self.principalRefusal.Store(&reason)
	}
	return nil
}

// The signing key a delegation's Signed carries in public_key, or nil for bytes over the settings' bound, that do not
// decode, or that carry no key. Only the caller's length and hash checks make it a key anything verifies under.
func bridgeCarriedSigningKey(delegationBytes []byte, settings *bridge.WindowDelegationSettings) []byte {
	if settings == nil {
		settings = bridge.DefaultWindowDelegationSettings()
	}
	if settings.MaxByteCount < len(delegationBytes) {
		return nil
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(delegationBytes, signed); err != nil || len(signed.GetPublicKey()) == 0 {
		return nil
	}
	return signed.GetPublicKey()
}

// Which forwarding Delegation's key admitted a principal, for the principals a forwarding key admitted and no other:
// connect's BridgePrincipal has no field for it, and the NAT hands the hook back the pointer the hook answered with, so
// the pointer is the key. Each entry is held weakly and leaves when its principal is collected, which is after the NAT
// drops the contract's answer, so an entry is never lost while a flow can still present its principal, and one the
// table does not hold was admitted by the identity key. Safe for concurrent use; a read takes no lock.
type bridgeForwardPrincipals struct {
	// weak.Pointer[connect.BridgePrincipal] -> [sha256.Size]byte
	delegationIds sync.Map
}

// Records that the forwarding Delegation's key admitted principal, until principal is collected.
func (self *bridgeForwardPrincipals) add(principal *connect.BridgePrincipal, delegationId [sha256.Size]byte) {
	key := weak.Make(principal)
	self.delegationIds.Store(key, delegationId)
	runtime.AddCleanup(principal, func(key weak.Pointer[connect.BridgePrincipal]) {
		self.delegationIds.Delete(key)
	}, key)
}

// The forwarding Delegation whose key admitted principal, and false for one the identity key admitted.
func (self *bridgeForwardPrincipals) delegationId(principal *connect.BridgePrincipal) ([sha256.Size]byte, bool) {
	if principal == nil {
		return [sha256.Size]byte{}, false
	}
	value, ok := self.delegationIds.Load(weak.Make(principal))
	if !ok {
		return [sha256.Size]byte{}, false
	}
	return value.([sha256.Size]byte), true
}
