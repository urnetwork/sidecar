// §16.6's presence profiles at every verifier, from a key's row (D-MCP-19, D-MCP-43, I-8; FS-124): a presence key's
// countersignature over an act (§7.9's presence row), a presence decision's two signatures, the deciding device's and
// the countersignature beside it, and a presence key's own signature over the KeyRegister that registers it
// (protos-bridge-presence-gaps #3, QD-086), the one statement such a key signs alone. api, evs, gkm and every member
// device run these alike, so they refuse alike, and the spend check and the gates read a presence decision as
// VerifyPresenceSigned does.
//
// A presence key never signs alone (owner decision 821's answer 2; D-MCP-43): bridge.VerifySigned refuses either
// profile anywhere but a KeyRegister's own proof, so a decision, a cancel or any other statement a presence key signed
// by itself decides nothing. A presence decision is the deciding device's identity signature, a double signature that
// verifies first, with the countersignature of a presence key registered to the approver over the act beside it.
//
// protocol/bridge holds the checks that need no state, the rp id, flags, client data, origin table and signatures,
// because the keyless device role verifies there; this file adds what a key's row gives: the algorithm from the KeyRow
// and never from the message (§6.9's algorithm), so an ES256 assertion presented to an ecdsa-p256-sha256 key fails, and
// a key registered as one kind never verifies as another. No
// check here compares a signCount: a countersignature's never is (D-MCP-19), each statement carrying its own nonce
// (§7.9's replay), and a registration's has no count before it.
//
// What a key's row cannot say stays with the caller: that the key is its signer's or approver's, registered through an
// I-8 channel, not void and within its not_after at the verifying state (TEAM-M2-06's LiveKeys); which device's
// identity key signed a presence decision, and that it may (record_spend.go); that a statement needs a
// countersignature at all (§7.9's presence row); and that an ecdsa-p256-sha256 key was created to ask for its person at
// each use, by kSecAccessControlUserPresence in a Secure Enclave or by the Android Keystore's user authentication with
// no time window, a creation rule no verifier can see, which MCP-M3-09's prompts and the apps keep. Every key shows
// under one label, presence (owner decision 608).
//
// No key is created, derived or unwrapped here, since these checks take public keys only, so nothing calls
// testHookSecret. Safe for concurrent use. On every leg: nothing here names a connect type.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose of a presence key's own signature over the KeyRegister that registers it (QD-086), the one statement
// bridge.VerifySigned takes from a presence key (D-MCP-43). No §6.11 type is signed under it but SIGNED_KEY_REGISTER,
// by that KeyRegister's new key, and the identity key never signs it (identity_sign.go), so its signed bytes meet no
// statement's.
const PresenceKeyProofPurpose = bridge.SignedPurposeKeyProof

// KeyRegister's fields that carry the new key's own proof (QD-086), written last, in this order.
const (
	presenceKeySignatureNumber protowire.Number = 9
	presenceKeyWebAuthnNumber  protowire.Number = 10
)

var (
	// The row is no presence key's: missing, of purpose other than presence, revoked, or of an algorithm no §16.6
	// profile has, an SSH key's among them.
	ErrPresenceKey = errors.New("presence key refused")
	// A KeyRegister's own proof is missing, misplaced, followed by anything, carried by a key that is no presence key,
	// or does not verify (QD-086).
	ErrPresenceRegistration = errors.New("presence registration refused")
)

// §6.9's SignedKeyAlg for a presence key's row, which the row's alg fixes, never the message: webauthn-es256,
// webauthn-rs256 or ecdsa-p256-sha256. Refuses a row that is missing, of another purpose, revoked at the state it was
// read from, or of any other algorithm. A row's not_after and void are the caller's, at the verifying state.
func PresenceKeyAlg(key *bridge.KeyRow) (bridge.SignedKeyAlg, error) {
	if key == nil {
		return 0, fmt.Errorf("%w: no key row", ErrPresenceKey)
	}
	if key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE {
		return 0, fmt.Errorf("%w: purpose %s", ErrPresenceKey, key.GetPurpose())
	}
	if key.GetRevokedAt() != 0 {
		return 0, fmt.Errorf("%w: revoked at %d", ErrPresenceKey, key.GetRevokedAt())
	}
	return presenceSignedKeyAlg(key.GetAlg())
}

// The SignedKeyAlg of a presence key's KeyAlg, and a refusal for any other.
func presenceSignedKeyAlg(keyAlg bridge.KeyAlg) (bridge.SignedKeyAlg, error) {
	switch keyAlg {
	case bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256:
		return bridge.SignedKeyAlgWebAuthnEs256, nil
	case bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256:
		return bridge.SignedKeyAlgWebAuthnRs256, nil
	case bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256:
		return bridge.SignedKeyAlgEcdsaP256, nil
	}
	return 0, fmt.Errorf("%w: algorithm %s", ErrPresenceKey, keyAlg)
}

// A statement whose presence the act beside it shows, a presence decision (channel presence) among them, as signedType
// under purpose (§16.6's presence channel; D-MCP-43; owner decision 821's answer 2): first the deciding device's identity
// signature, bridge.VerifySigned under identityKey, the double key P admits for signed.signer_id, and then the
// countersignature of key, a presence key's row, over that signer's act beside it (VerifyPresenceCountersignature), its
// signCount never compared. A statement a presence key signed alone carries the key's key_id where the identity key
// leaves it empty, and is refused before any signature is read (bridge.ErrSignedKey), so no presence key's signature
// decides anything without the identity signature it stands beside.
//
// What the countersignature shows is that a person was there for the act, never the decision: the decision is the
// identity key's device's, and decides only what that device may. Which device signed and that it may (an
// approval-capable device of the approver, the spender included), and that key is registered to the approver and live,
// are the caller's (record_spend.go).
func VerifyPresenceSigned(signed *bridge.Signed, purpose string, signedType bridge.SignedType, identityKey []byte, key *bridge.KeyRow) error {
	if signed == nil {
		return bridge.ErrSignedMissing
	}
	if len(signed.GetKeyId()) != 0 {
		return fmt.Errorf("%w: a statement a presence key signed alone (D-MCP-43)", bridge.ErrSignedKey)
	}
	if err := bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgSigning, identityKey); err != nil {
		return err
	}
	return VerifyPresenceCountersignature(signed, purpose, key)
}

// §16.6's countersign check from the row of the key that signed.webauthn.key_id names: bridge.VerifyPresenceCountersign
// under the row's algorithm and public key, which walks the statement's leaf to its act's root and checks the
// countersigned bytes with UV set, the signCount never compared (D-MCP-19). The evidence must name this row's key_id.
//
// A nil says this key countersigned purpose, type and body in an act of signed.signer_id, and nothing more, never that
// the statement is signed: the caller runs VerifySigned for the identity signature first, as VerifyPresenceSigned does
// for a presence decision, and decides, from §7.9's presence row, whether a countersignature is required at all,
// ignoring one it does not require (TEAM-M2-06).
func VerifyPresenceCountersignature(signed *bridge.Signed, purpose string, key *bridge.KeyRow) error {
	keyAlg, err := PresenceKeyAlg(key)
	if err != nil {
		return err
	}
	if signed != nil && !bytes.Equal(signed.GetWebauthn().GetKeyId(), key.GetKeyId()) {
		return fmt.Errorf("%w: the countersignature names another key", bridge.ErrSignedEvidence)
	}
	return bridge.VerifyPresenceCountersign(signed, purpose, keyAlg, key.GetPublicKey())
}

// VerifyPresenceCountersignature for an act that a browser signs (Browsers, §7.9): the passkey must have been asked for by
// ur.io's key origin itself, beside its own words of what is approved, so that no script on ur.io's page can borrow a touch
// for an act that it words. A key that doesn't say where it was asked is none of a browser's.
func VerifyBrowserPresenceCountersignature(signed *bridge.Signed, purpose string, key *bridge.KeyRow) error {
	keyAlg, err := PresenceKeyAlg(key)
	if err != nil {
		return err
	}
	if signed != nil && !bytes.Equal(signed.GetWebauthn().GetKeyId(), key.GetKeyId()) {
		return fmt.Errorf("%w: the countersignature names another key", bridge.ErrSignedEvidence)
	}
	return bridge.VerifyKeyOriginCountersign(signed, purpose, keyAlg, key.GetPublicKey())
}

// The check of a countersignature by a device that is a browser or isn't.
func verifyPresenceCountersignatureOf(isBrowser bool, signed *bridge.Signed, purpose string, key *bridge.KeyRow) error {
	if isBrowser {
		return VerifyBrowserPresenceCountersignature(signed, purpose, key)
	}
	return VerifyPresenceCountersignature(signed, purpose, key)
}

// Checks a presence key's own signature over the KeyRegister that registers it (§16.6's register row; QD-086). register
// is signed's body as ParseConfigStatement parsed it, and signed the statement as received, whose identity signature
// and rule are the caller's (TEAM-M2-06).
//
// The proof is KeyRegister's fields 9 and 10, written last: the body is sliced at field 9's first byte, never
// re-marshaled or emptied, and the new key's signature covers §6.9's signed bytes over what comes before, purpose
// key-proof and type SIGNED_KEY_REGISTER. Field 9 holds the signature as the key's profile has it; the WebAuthn
// profiles add field 10, their authenticator data and client data, whose challenge is those signed bytes' SHA-256, with
// UP and UV set and an origin on the release table, checked by bridge.VerifySigned. ecdsa-p256-sha256 has
// no field 10. Anything after the proof, a repeat of either field or field 10 first is refused.
//
// The key's algorithm and public key are register's, which must be what the sliced bytes give, so a register parsed
// from other bytes is refused. A KeyRegister of purpose sshsig carries no proof and is refused here: its rule checks
// that fields 9 and 10 are empty instead.
func VerifyPresenceRegistration(register *protocol.KeyRegister, signed *bridge.Signed) error {
	return verifyPresenceRegistration(register, signed, bridge.VerifySigned)
}

// VerifyPresenceRegistration for a key that a browser registers (Browsers, §7.9): a passkey whose own proof ur.io's key
// origin asked for itself.
func VerifyBrowserPresenceRegistration(register *protocol.KeyRegister, signed *bridge.Signed) error {
	return verifyPresenceRegistration(register, signed, bridge.VerifyKeyOriginSigned)
}

// The two checks above, the proof's signature checked by verify.
func verifyPresenceRegistration(
	register *protocol.KeyRegister,
	signed *bridge.Signed,
	verify func(signed *bridge.Signed, purpose string, expectedType bridge.SignedType, keyAlg bridge.SignedKeyAlg, publicKey []byte) error,
) error {
	if register == nil || signed == nil {
		return fmt.Errorf("%w: no KeyRegister", ErrPresenceRegistration)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_KEY_REGISTER) {
		return fmt.Errorf("%w: type %d", ErrPresenceRegistration, signed.GetType())
	}
	if register.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE {
		return fmt.Errorf("%w: purpose %s carries no proof", ErrPresenceRegistration, register.GetPurpose())
	}
	keyAlg, err := presenceSignedKeyAlg(register.GetAlg())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPresenceRegistration, err)
	}

	body := signed.GetBody()
	prefixSize, keySignature, keyWebAuthn, err := presenceRegistrationProof(body)
	if err != nil {
		return err
	}
	// what the key signed is the prefix, so the key it names must be the prefix's
	prefix := &protocol.KeyRegister{}
	if err := proto.Unmarshal(body[:prefixSize], prefix); err != nil {
		return fmt.Errorf("%w: %w", ErrPresenceRegistration, err)
	}
	if prefix.GetAlg() != register.GetAlg() || prefix.GetPurpose() != register.GetPurpose() ||
		!bytes.Equal(prefix.GetPublicKey(), register.GetPublicKey()) || !bytes.Equal(prefix.GetKeyId(), register.GetKeyId()) {
		return fmt.Errorf("%w: register is not the statement's body", ErrPresenceRegistration)
	}

	proofSigned := &bridge.Signed{
		Body:      body[:prefixSize],
		Signature: keySignature,
		Type:      uint32(bridge.SignedType_SIGNED_KEY_REGISTER),
	}
	switch keyAlg {
	case bridge.SignedKeyAlgEcdsaP256:
		if keyWebAuthn != nil {
			return fmt.Errorf("%w: webauthn evidence beside an ecdsa-p256-sha256 key's proof", ErrPresenceRegistration)
		}
	case bridge.SignedKeyAlgWebAuthnEs256, bridge.SignedKeyAlgWebAuthnRs256:
		if keyWebAuthn == nil {
			return fmt.Errorf("%w: a WebAuthn key's proof without its evidence", ErrPresenceRegistration)
		}
		evidence := &bridge.WebAuthnEvidence{}
		if err := proto.Unmarshal(keyWebAuthn, evidence); err != nil {
			return fmt.Errorf("%w: evidence: %w", ErrPresenceRegistration, err)
		}
		proofSigned.Webauthn = evidence
	}
	err = verify(
		proofSigned,
		PresenceKeyProofPurpose,
		bridge.SignedType_SIGNED_KEY_REGISTER,
		keyAlg,
		register.GetPublicKey(),
	)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPresenceRegistration, err)
	}
	return nil
}

// Where a KeyRegister body's proof starts, with the proof's two values: field 9's bytes, and field 10's bytes or nil
// when it is absent. The proof is field 9 then, optionally, field 10, each once and length-delimited, at the end of the
// body; field 10 alone, either one first after the other, or any field after them is refused.
func presenceRegistrationProof(body []byte) (int, []byte, []byte, error) {
	offset := 0
	for offset < len(body) {
		number, wireType, tagSize := protowire.ConsumeTag(body[offset:])
		if tagSize < 0 {
			return 0, nil, nil, fmt.Errorf("%w: %w", ErrPresenceRegistration, protowire.ParseError(tagSize))
		}
		if number == presenceKeySignatureNumber || number == presenceKeyWebAuthnNumber {
			break
		}
		valueSize := protowire.ConsumeFieldValue(number, wireType, body[offset+tagSize:])
		if valueSize < 0 {
			return 0, nil, nil, fmt.Errorf("%w: %w", ErrPresenceRegistration, protowire.ParseError(valueSize))
		}
		offset += tagSize + valueSize
	}
	prefixSize := offset

	// One length-delimited field of number, or false where the next field is another or the body ends.
	consumeProofField := func(number protowire.Number) ([]byte, bool, error) {
		if offset == len(body) {
			return nil, false, nil
		}
		fieldNumber, wireType, tagSize := protowire.ConsumeTag(body[offset:])
		if tagSize < 0 {
			return nil, false, fmt.Errorf("%w: %w", ErrPresenceRegistration, protowire.ParseError(tagSize))
		}
		if fieldNumber != number {
			return nil, false, nil
		}
		if wireType != protowire.BytesType {
			return nil, false, fmt.Errorf("%w: field %d of wire type %d", ErrPresenceRegistration, number, wireType)
		}
		value, valueSize := protowire.ConsumeBytes(body[offset+tagSize:])
		if valueSize < 0 {
			return nil, false, fmt.Errorf("%w: %w", ErrPresenceRegistration, protowire.ParseError(valueSize))
		}
		offset += tagSize + valueSize
		return value, true, nil
	}

	keySignature, ok, err := consumeProofField(presenceKeySignatureNumber)
	if err != nil {
		return 0, nil, nil, err
	}
	if !ok || len(keySignature) == 0 {
		return 0, nil, nil, fmt.Errorf("%w: no key_signature first in the proof", ErrPresenceRegistration)
	}
	keyWebAuthn, ok, err := consumeProofField(presenceKeyWebAuthnNumber)
	if err != nil {
		return 0, nil, nil, err
	}
	if !ok {
		keyWebAuthn = nil
	} else if keyWebAuthn == nil {
		// present but empty is still present, so it cannot read as absent
		keyWebAuthn = []byte{}
	}
	if offset != len(body) {
		return 0, nil, nil, fmt.Errorf("%w: %d bytes after the proof", ErrPresenceRegistration, len(body)-offset)
	}
	return prefixSize, keySignature, keyWebAuthn, nil
}

// §16.6's profile names as the keys methods carry a key's algorithm.
const (
	DaemonPresenceAlgWebAuthnEs256   = "webauthn-es256"
	DaemonPresenceAlgWebAuthnRs256   = "webauthn-rs256"
	DaemonPresenceAlgEcdsaP256Sha256 = "ecdsa-p256-sha256"
)

// The key algorithm a keys call names.
func daemonPresenceKeyAlg(name string) (bridge.KeyAlg, bool) {
	switch name {
	case DaemonPresenceAlgWebAuthnEs256:
		return bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, true
	case DaemonPresenceAlgWebAuthnRs256:
		return bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256, true
	case DaemonPresenceAlgEcdsaP256Sha256:
		return bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256, true
	}
	return 0, false
}
