// A socket ticket's Ed25519 signature (§9.6): the one Ed25519 signature left over a Signed's bytes once owner decision
// 821 withdrew the single-signature form of every statement (§2.6's Algorithms, D-TRUST-14). §2.6 keeps it as evidence
// beside the HMAC-SHA256 under the listener's lease key that admits a ticket (D-SOCK-23), because a double signature
// would not fit a ticket's 512 B in StreamOpen. VerifySigned takes no Ed25519 signature alone, so this is the only
// check of one, and it checks the ticket's type and nothing else.
//
// No key is created, derived or unwrapped here, so nothing calls testHookSecret. Safe for concurrent use.

package bridge

import (
	"crypto/ed25519"
	"fmt"
)

// Checks signed as a socket ticket the sockets service's Ed25519 ticket key signed: Ed25519 over SignedBytes(purpose,
// SIGNED_SOCKET_TICKET, body), as received. Refuses, as VerifySigned would, a nil Signed, an unusable purpose and a
// Signed.type other than SIGNED_SOCKET_TICKET, then any WebAuthn evidence or carried key, which a ticket never has, a
// key of another length than Ed25519's (ed25519.Verify panics on one) and a signature that does not verify.
//
// A nil says the service signed these bytes, which is a record's reach evidence and the service's word (§9.6's step 7).
// It is not what admits a ticket: the lease key's MAC is (D-SOCK-23). Until that MAC is built (track sig-tickets),
// VerifySocketTicket still admits a ticket on this signature alone, the last single-signature admission there is.
func VerifyTicketEvidence(signed *Signed, purpose string, publicKey []byte) error {
	if signed == nil {
		return ErrSignedMissing
	}
	if !signedPurposeUsable(purpose) {
		return fmt.Errorf("%w: %q", ErrSignedPurpose, purpose)
	}
	if signed.GetType() != uint32(SignedType_SIGNED_SOCKET_TICKET) {
		return fmt.Errorf(
			"%w: got %d, expected %d",
			ErrSignedTypeMismatch,
			signed.GetType(),
			int32(SignedType_SIGNED_SOCKET_TICKET),
		)
	}
	if signed.GetWebauthn() != nil {
		return fmt.Errorf("%w: evidence beside a ticket's signature", ErrSignedEvidence)
	}
	if len(signed.GetPublicKey()) != 0 {
		return fmt.Errorf("%w: a carried key beside a ticket's signature", ErrSignedKey)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: a ticket key of %d bytes", ErrSignedKey, len(publicKey))
	}
	signedBytes := SignedBytes(purpose, SignedType_SIGNED_SOCKET_TICKET, signed.GetBody())
	if !ed25519.Verify(publicKey, signedBytes, signed.GetSignature()) {
		return ErrSignedSignature
	}
	return nil
}
