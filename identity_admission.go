// §5.6's admission on the device (CORE-M2-01): the one gate, Admitted, that §6's Hello check, §10's upkeep and §8's
// grants ask before a sidecar gets a peer, a group, a wrap or a grant; the safety number a `ur login` device with no
// anchor shows for its admitter to compare (plan-CORE-safety-number); and a pre-approved key's self-admission, a
// SidecarAdmit signed by the Delegation's key from the bundle, carrying exactly its tags (§5.6, §7.8, C-03).
//
// Admission is the config repo's, never api's: Admitted reads only the installed SidecarAuthority, and a sidecar with
// none installed, or whose state does not name it, is not admitted. A revoked admission, or an agent's whose not_after
// has passed, is not admitted either; a parked one is (§7.9's cascade parks owner-bound reads, which §8's gates ask
// Consented about, not admission).
//
// A bundle's two seeds are a credential every other copy of the auth key string still holds (§7.8): the signing seed
// is used once, here, and erased, and only the reader seed is kept, never logged, persisted raw elsewhere or passed to
// MCP. Each reaches testHookSecret as it is used, so the privacy harness finds either one leaked.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The safety number's format values (plan-CORE-safety-number): its domain, its 60 digits, and its groups.
const (
	sidecarSafetyNumberDomain      = "urnetwork-sidecar-v1/safety-number"
	sidecarSafetyNumberDigitCount  = 60
	sidecarSafetyNumberGroupDigits = 5
	sidecarSafetyNumberLineGroups  = 4
)

// The keychain record of the core's namespace that keeps a Delegation-admitted sidecar's reader seed (§10.5's d
// wrap path): the one seed of a bundle this device keeps.
const sidecarDelegationReaderKeyRecordName = "delegation_reader_key"

var (
	// A safety number's input is not two 32-byte values: a genesis hash and an identity key's hash.
	ErrSidecarSafetyNumber = errors.New("a safety number needs a 32-byte genesis hash and an identity key's 32-byte hash")
	// A self-admission that the bundle, the Delegation's row or this sidecar's identity cannot make: refused,
	// nothing signed.
	ErrSidecarDelegationAdmit = errors.New("the Delegation cannot admit this sidecar")
)

// Whether this sidecar is admitted (§5.6): the installed authority's state names it in a SidecarAdmit, not revoked,
// and, for an agent, before its not_after. False with no authority, no identity, or a state that does not name it.
// Everything §5.6 lists asks this one place: no peer (§6's Hello check), MLS group or wrap (§10's upkeep, KEYS-M2-18),
// or grant (§8) before it is true.
func (self *Sidecar) Admitted() bool {
	return self.admittedBy(self.authority())
}

// Checks the current identity's admission, revocation and expiry against the supplied authority.
func (self *Sidecar) admittedBy(authority SidecarAuthority) bool {
	identity := self.currentIdentity()
	if authority == nil || identity == nil {
		return false
	}
	admission := admissionForKeyHash(authority, identity.SidecarId)
	if admission == nil || admission.Row == nil || !bytes.Equal(admission.Row.GetSidecarId(), identity.SidecarId.Bytes()) {
		return false
	}
	if admission.Row.GetRevokedAt() != 0 {
		return false
	}
	// an admission's not_after binds agents only (§7.9); an expired one admits nothing
	if notAfter := admission.Row.GetNotAfter(); notAfter != 0 && notAfter <= self.clock.Now().UnixMilli() {
		return false
	}
	return true
}

// The safety number of a device's identity key in a network (plan-CORE-safety-number): digest =
// SHA-256("urnetwork-sidecar-v1/safety-number" || 0x00 || genesis_sha256 || identity key's hash), both 32 bytes, N the
// digest read big-endian, and the number N mod 10^60, 60 decimal digits zero-padded. genesisSha256 is SHA-256(Signed
// Genesis), A_0. The key's hash is bridge.SigningKeyHash, the hash rows, pins and links hold (§6.9; D-TEAM-44), so the
// input stays 32 bytes whatever the key's size (question sig-plan-safety-number-input, QD-1731): a device hashes its
// own key, and an admitter its request's key or the admission row's identity_key_sha256. The hash is its own type, so
// a whole key, of the same 32 bytes while the key is Ed25519, is never taken for it. A zero hash names no key. ur and
// SidecarApprovals show it alike (FormatSafetyNumber), so an admitter compares the same digits the device shows.
func SafetyNumber(genesisSha256 []byte, identityKeySha256 [bridge.SigningKeyHashSize]byte) (string, error) {
	if len(genesisSha256) != sha256.Size || identityKeySha256 == ([bridge.SigningKeyHashSize]byte{}) {
		return "", ErrSidecarSafetyNumber
	}
	hash := sha256.New()
	hash.Write([]byte(sidecarSafetyNumberDomain))
	hash.Write([]byte{0x00})
	hash.Write(genesisSha256)
	hash.Write(identityKeySha256[:])
	return sidecarNumberDigits(hash.Sum(nil)), nil
}

// A digest as §5.6's numbers show it, the safety number and the pairing number alike: read big-endian, mod 10^60, and
// written as 60 decimal digits, zero-padded.
func sidecarNumberDigits(digest []byte) string {
	number := new(big.Int).SetBytes(digest)
	modulus := new(big.Int).Exp(big.NewInt(10), big.NewInt(sidecarSafetyNumberDigitCount), nil)
	number.Mod(number, modulus)
	digits := number.String()
	return strings.Repeat("0", sidecarSafetyNumberDigitCount-len(digits)) + digits
}

// A safety number as ur and the apps show it: 12 groups of 5 digits, in three lines of 4 groups. Anything but 60
// digits is answered as given, which no comparison matches.
func FormatSafetyNumber(number string) string {
	if len(number) != sidecarSafetyNumberDigitCount {
		return number
	}
	lines := []string{}
	lineDigits := sidecarSafetyNumberGroupDigits * sidecarSafetyNumberLineGroups
	for lineStart := 0; lineStart < len(number); lineStart += lineDigits {
		groups := []string{}
		for groupStart := lineStart; groupStart < lineStart+lineDigits; groupStart += sidecarSafetyNumberGroupDigits {
			groups = append(groups, number[groupStart:groupStart+sidecarSafetyNumberGroupDigits])
		}
		lines = append(lines, strings.Join(groups, " "))
	}
	return strings.Join(lines, "\n")
}

// This sidecar's own safety number, over the genesis of the log it follows (LogAnchor) and its identity key's hash: what `ur login`
// shows a device with no invite's or auth key's anchor, and what its admitter must see before signing its admission
// (§5.6's genesis row). ErrSidecarStoreAbsent before an anchor is recorded, ErrSidecarNoIdentity before enrollment.
func (self *Sidecar) SafetyNumber() (string, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return "", ErrSidecarNoIdentity
	}
	genesisSha256, err := self.followedGenesis()
	if err != nil {
		return "", err
	}
	return SafetyNumber(genesisSha256, bridge.SigningKeyHash(identity.IdentityPublicKey))
}

// What a pre-approved key's self-admission is made from: the bundle, the Delegation's row as the verified log holds
// it, and this sidecar's identity.
type sidecarDelegationAdmitArgs struct {
	networkId Id
	identity  *SidecarIdentity
	bundle    *AuthKeyBundle
	// the Delegation's row at the state the statement is signed at, whose not_after an admission may not undercut
	delegation *bridge.DelegationRow
	// the state the statement is signed at
	at *bridge.AuthPin
	// --ephemeral: the admission's mark, beside the same not_after
	ephemeral bool
	// the end of an ephemeral admission that ends before its Delegation does, a Go app's (config_go_app.go), and 0 for any
	// other
	admitNotAfterMs int64
	// the statement's own not_after, at most 7 days after signing (§7.9)
	statementNotAfterMs int64
	random              io.Reader
}

// The SidecarAdmit a pre-approved key's Delegation signs for this sidecar (§5.6, §7.8, C-03): exactly the bundle's
// tag_ids and exactly the Delegation's not_after, an ephemeral one's too, whose admission the log takes only with a
// not_after to come (§7.9; config_admit.go); signer_id the
// delegation_id and key_id the hash of the Delegation's key, bridge.SigningKeyHash, the hash its row holds (§6.9's
// Signers; QD-1729). The bundle's 32-byte signing seed makes the Delegation's double key (§6.9: an Ed25519 and an
// ML-DSA-65 half, each derived from the seed), which signs it with both halves (owner decision 821). The bundle keeps
// its size. The self-admission carries the public key so a verifier can check it against the row's hash even when its
// store does not have the key yet (§6.9). Refuses a bundle whose Delegation the row does not name, a Delegation that
// has ended, a bundle with no tags, a signing seed whose key is not the Delegation's, and a row with no not_after.
// The signing seed is erased whatever the outcome; the caller keeps the reader seed (keepDelegationReaderKey) and
// erases the bundle.
func newDelegationSidecarAdmit(args *sidecarDelegationAdmitArgs) (*bridge.Signed, error) {
	if args == nil || args.bundle == nil {
		return nil, ErrSidecarDelegationAdmit
	}
	bundle := args.bundle
	defer clear(bundle.DelegationSigningSeed)
	if args.identity == nil || args.delegation == nil || args.at == nil || args.random == nil ||
		len(bundle.DelegationSigningSeed) != bridge.SigningKeySeedSize {
		return nil, ErrSidecarDelegationAdmit
	}
	testHookSecret("delegation_signing_seed", bundle.DelegationSigningSeed)
	// a delegation_id is SHA-256(Signed Delegation), 32 bytes (§10.5's d, QD-731), in the bundle as in the row; an
	// id of any other width names no Delegation, so two empty ids never match
	if len(bundle.DelegationId) != authKeyDelegationIdByteCount ||
		!bytes.Equal(args.delegation.GetDelegationId(), bundle.DelegationId) || args.delegation.GetEndedAt() != 0 {
		return nil, fmt.Errorf("%w: the Delegation is not this bundle's, or has ended", ErrSidecarDelegationAdmit)
	}
	if len(bundle.TagIds) == 0 {
		return nil, fmt.Errorf("%w: a Delegation admits tagged sidecars only", ErrSidecarDelegationAdmit)
	}
	delegationNotAfter := args.delegation.GetNotAfter()
	if delegationNotAfter <= 0 {
		return nil, fmt.Errorf("%w: the Delegation has no not_after", ErrSidecarDelegationAdmit)
	}
	signingKey, err := bridge.NewSigningKey(bundle.DelegationSigningSeed)
	if err != nil {
		return nil, ErrSidecarDelegationAdmit
	}
	// the key whose hash the row's pubkey_sha256 holds is the one the log takes this Delegation's admissions from, and
	// that hash is the statement's key_id (§6.9's Signers; QD-1729)
	publicKey := signingKey.PublicKey()
	keyHash := bridge.SigningKeyHash(publicKey)
	if !bytes.Equal(args.delegation.GetPubkeySha256(), keyHash[:]) {
		return nil, fmt.Errorf("%w: the signing seed is not the Delegation's key", ErrSidecarDelegationAdmit)
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := io.ReadFull(args.random, nonce); err != nil {
		return nil, fmt.Errorf("no randomness for a nonce: %w", err)
	}
	admit := &protocol.SidecarAdmit{
		Header: &bridge.StatementHeader{
			NetworkId:  args.networkId.Bytes(),
			At:         &bridge.AuthPin{Version: args.at.GetVersion(), Chain: bytes.Clone(args.at.GetChain())},
			Nonce:      nonce,
			NotAfterMs: args.statementNotAfterMs,
		},
		NetworkId:         args.networkId.Bytes(),
		SidecarId:         args.identity.SidecarId.Bytes(),
		IdentityPublicKey: bytes.Clone(args.identity.IdentityPublicKey),
		IdentityAlg:       configIdentityAlgDouble,
		Ephemeral:         args.ephemeral,
		// the Delegation's own, but for a Go app's that ends sooner
		NotAfter: delegationNotAfter,
	}
	for _, tagId := range bundle.TagIds {
		admit.TagIds = append(admit.TagIds, bytes.Clone(tagId))
	}
	if args.ephemeral && args.admitNotAfterMs != 0 {
		admit.NotAfter = min(delegationNotAfter, args.admitNotAfterMs)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(admit)
	if err != nil {
		return nil, err
	}
	signedType := bridge.SignedType_SIGNED_SIDECAR_ADMIT
	signature, err := signingKey.Sign(bridge.SignedPurposeAuthority, signedType, body)
	if err != nil {
		return nil, err
	}
	return &bridge.Signed{
		Type:      uint32(signedType),
		SignerId:  bytes.Clone(bundle.DelegationId),
		KeyId:     keyHash[:],
		Body:      body,
		Signature: signature,
		PublicKey: publicKey,
	}, nil
}

// Keeps the bundle's reader seed in the core's namespace (§10.5's d wrap path), the one seed this device keeps, then
// erases it from the bundle. Refuses a seed that is not 32 bytes.
func keepDelegationReaderKey(secrets SidecarSecrets, bundle *AuthKeyBundle) error {
	defer clear(bundle.DelegationReaderSeed)
	if len(bundle.DelegationReaderSeed) != authKeySeedByteCount {
		return ErrSidecarDelegationAdmit
	}
	testHookSecret("delegation_reader_seed", bundle.DelegationReaderSeed)
	return secrets.Put(sidecarDelegationReaderKeyRecordName, bundle.DelegationReaderSeed)
}
