// §17.9's ShareCert (D-BRIDGE-17; DESIGN-DETAILS 12.2.8): what a share's ShareKey signs to certify one ShareSigner of
// one generation of the accepting network's config, and a host's check of it before it reads a share link's
// delegation. ShareCertSigned writes one and VerifyShareCert is the host's admit row's first half, both here, std and
// protobuf only, so the keyless device role that verifies and the root's keyring share one definition (§4.4).
//
// The ShareKey and every ShareSigner are double signing keys (§6.9, D-PROTO-27; owner decision 821): each is the
// SigningKey of a 32-byte seed, with a 1,984-byte public key, and signs Ed25519 and ML-DSA-65 together, both of which
// must verify. A half missing, short, long, changed or swapped for another key's refuses the whole, and no
// single-signature form of either is checked here.
//
// A ShareCert is a Signed of type 0x1909 under purpose window-delegation: signer_id is the share_id, key_id the
// ShareKey's SigningKeyHash, and the body names the share, the generation g, g's ShareSigner's 1,984-byte public key
// and a not_after_ms at most Lifetime ahead. The cert carries the ShareKey in Signed.public_key. The host checks it
// against the ShareKey hash that its own network's approving admin pinned for the share (QD-1730).
//
// The verifier checks the size, type, and share's signer_id, then checks key_id and the carried key against the pin
// and verifies both signatures. The body must name the share and a double signing key. Its not_after_ms must be
// ahead and at most Lifetime and Skew away, and its generation must be at least the newest one the host has kept.
// Raising the ratchet is the caller's, committed before the contract that carried the cert is admitted (QD-671).
//
// Errors name the check that failed, never a value (I-13). Package-level functions are safe for concurrent use.

package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
)

// The format's limits, which the ShareKey's holder and every host share, so their default lives here and each side's
// settings carry it.
type ShareCertSettings struct {
	// A Signed ShareCert may use at most 8 KiB. It uses about 7.4 KB with the ShareSigner's key in the body and
	// the ShareKey and double signature in the envelope. A longer certificate is refused unread. Positive.
	MaxByteCount int
	// The longest a cert runs from its signing, and so the furthest ahead of a verifier's time its not_after_ms may
	// lie, beside Skew: 168 h, §17.9's 7 days. Positive.
	Lifetime time.Duration
	// What a verifier allows between its clock and a signer's (§8.6): 60 s.
	Skew time.Duration
}

// §17.9's values.
func DefaultShareCertSettings() *ShareCertSettings {
	return &ShareCertSettings{
		MaxByteCount: 8 * 1024,
		Lifetime:     168 * time.Hour,
		Skew:         60 * time.Second,
	}
}

var (
	// The bytes are no Signed ShareCert: past the bound, not decoding, holding a field this verifier does not know, or
	// an id or key of the wrong length.
	ErrShareCertMalformed = errors.New("share certificate malformed")
	// Not signed by the share's pinned ShareKey, or for another share.
	ErrShareCertSigner = errors.New("share certificate signer refused")
	// not_after_ms is not ahead of the verifier's time.
	ErrShareCertExpired = errors.New("share certificate expired")
	// not_after_ms lies further ahead than a cert may run.
	ErrShareCertLifetime = errors.New("share certificate runs past its lifetime")
	// The cert's generation is below the newest this host verified for the share.
	ErrShareCertGeneration = errors.New("share certificate below the share's newest generation")
)

// What a host holds a ShareCert to (§17.9's admit row). Each value is one the host established itself.
type ShareCertCheck struct {
	// The share the delegation names, which this host's state compiled.
	ShareId []byte
	// The share's pinned ShareKey hash (BridgeRuleShare.share_key_sha256).
	ShareKeySha256 []byte
	// The verifier's time in ms since the epoch.
	NowMs int64
	// The share's ratchet: the newest generation this host verified and kept; 0 before any.
	Generation uint64
	// The format's limits; nil is DefaultShareCertSettings.
	Settings *ShareCertSettings
}

// Verifies a ShareCert as a share link's delegation carried it, and returns it only when every check passes (the
// file's comment).
func VerifyShareCert(signedBytes []byte, check *ShareCertCheck) (*ShareCert, error) {
	cert, err := verifyShareCertSignature(signedBytes, check)
	if err != nil {
		return nil, err
	}
	settings := check.Settings
	if settings == nil {
		settings = DefaultShareCertSettings()
	}
	if cert.GetNotAfterMs() <= check.NowMs {
		return nil, ErrShareCertExpired
	}
	if check.NowMs+(settings.Lifetime+settings.Skew).Milliseconds() < cert.GetNotAfterMs() {
		return nil, ErrShareCertLifetime
	}
	if cert.GetConfigGeneration() < check.Generation {
		return nil, ErrShareCertGeneration
	}
	return cert, nil
}

// Re-verifies the signature and exact generation of evidence a host kept after it admitted a contract.
// Its generation remains the share's floor even after the certificate expires.
func VerifyStoredShareCert(signedBytes []byte, check *ShareCertCheck) error {
	cert, err := verifyShareCertSignature(signedBytes, check)
	if err != nil {
		return err
	}
	if cert.GetConfigGeneration() != check.Generation {
		return ErrShareCertGeneration
	}
	return nil
}

// Checks a ShareCert's signed bytes and binding to its independently established share and key.
func verifyShareCertSignature(signedBytes []byte, check *ShareCertCheck) (*ShareCert, error) {
	if check == nil || len(check.ShareId) != windowDelegationIdByteCount || !windowDelegationNonZero(check.ShareId) ||
		len(check.ShareKeySha256) != SigningKeyHashSize {
		return nil, fmt.Errorf("%w: no share to hold the certificate to", ErrShareCertSigner)
	}
	settings := check.Settings
	if settings == nil {
		settings = DefaultShareCertSettings()
	}
	if len(signedBytes) == 0 || settings.MaxByteCount < len(signedBytes) {
		return nil, fmt.Errorf("%w: %d bytes", ErrShareCertMalformed, len(signedBytes))
	}
	signed := &Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: the Signed does not decode", ErrShareCertMalformed)
	}
	if signed.GetType() != uint32(SignedType_SIGNED_SHARE_CERT) {
		return nil, fmt.Errorf("%w: got %d, expected %d", ErrSignedTypeMismatch, signed.GetType(), int32(SignedType_SIGNED_SHARE_CERT))
	}
	if !bytes.Equal(signed.GetSignerId(), check.ShareId) {
		return nil, fmt.Errorf("%w: signed for another share", ErrShareCertSigner)
	}
	if !bytes.Equal(signed.GetKeyId(), check.ShareKeySha256) {
		return nil, fmt.Errorf("%w: a key_id that is not the pinned ShareKey's", ErrShareCertSigner)
	}
	if signed.GetWebauthn() != nil {
		return nil, fmt.Errorf("%w: %w", ErrShareCertSigner, ErrSignedEvidence)
	}
	if err := VerifySigned(signed, SignedPurposeWindowDelegation, SignedType_SIGNED_SHARE_CERT, SignedKeyAlgDouble, check.ShareKeySha256); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrShareCertSigner, err)
	}
	cert := &ShareCert{}
	if err := proto.Unmarshal(signed.GetBody(), cert); err != nil {
		return nil, fmt.Errorf("%w: the body does not decode", ErrShareCertMalformed)
	}
	if 0 < len(cert.ProtoReflect().GetUnknown()) {
		return nil, fmt.Errorf("%w: a field this verifier does not know", ErrShareCertMalformed)
	}
	if !bytes.Equal(cert.GetShareId(), check.ShareId) {
		return nil, fmt.Errorf("%w: a body for another share", ErrShareCertSigner)
	}
	if len(cert.GetSignerPublicKey()) != SigningPublicKeySize {
		return nil, fmt.Errorf("%w: a signer key of %d bytes", ErrShareCertMalformed, len(cert.GetSignerPublicKey()))
	}
	if cert.GetNotAfterMs() <= 0 {
		return nil, fmt.Errorf("%w: no not_after_ms", ErrShareCertMalformed)
	}
	if cert.GetConfigGeneration() == 0 {
		return nil, ErrShareCertGeneration
	}
	return cert, nil
}

// How a double key signs: SigningKey.Sign in the product, its ML-DSA half hedged, or signDeterministic for the test
// vectors alone.
type shareSigningFunc func(key *SigningKey, purpose string, signedType SignedType, body []byte) ([]byte, error)

// The bytes a BridgeShareSigner file and a share link's delegation carry (§17.9's keys row): cert encoded
// deterministically, signed by the ShareKey whose seed is shareSeed under purpose window-delegation and type 0x1909,
// with signer_id the share_id, key_id the ShareKey's SigningKeyHash, and public_key the ShareKey. Nil settings are
// DefaultShareCertSettings.
func ShareCertSigned(cert *ShareCert, shareSeed []byte, settings *ShareCertSettings) ([]byte, error) {
	return shareCertSigned(cert, shareSeed, settings, (*SigningKey).Sign)
}

// ShareCertSigned's work, signing with sign.
func shareCertSigned(cert *ShareCert, shareSeed []byte, settings *ShareCertSettings, sign shareSigningFunc) ([]byte, error) {
	if settings == nil {
		settings = DefaultShareCertSettings()
	}
	switch {
	case cert == nil || len(cert.GetShareId()) != windowDelegationIdByteCount || !windowDelegationNonZero(cert.GetShareId()):
		return nil, fmt.Errorf("%w: no share", ErrShareCertMalformed)
	case len(cert.GetSignerPublicKey()) != SigningPublicKeySize:
		return nil, fmt.Errorf("%w: a signer key of %d bytes", ErrShareCertMalformed, len(cert.GetSignerPublicKey()))
	case cert.GetConfigGeneration() == 0:
		return nil, fmt.Errorf("%w: no config generation", ErrShareCertMalformed)
	case cert.GetNotAfterMs() <= 0:
		return nil, fmt.Errorf("%w: no not_after_ms", ErrShareCertMalformed)
	case len(shareSeed) != SigningKeySeedSize:
		return nil, fmt.Errorf("%w: a ShareKey seed of %d bytes", ErrShareCertMalformed, len(shareSeed))
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(cert)
	if err != nil {
		return nil, fmt.Errorf("%w: the body does not encode", ErrShareCertMalformed)
	}
	shareKey, err := NewSigningKey(shareSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrShareCertMalformed, err)
	}
	signature, err := sign(shareKey, SignedPurposeWindowDelegation, SignedType_SIGNED_SHARE_CERT, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrShareCertMalformed, err)
	}
	publicKey := shareKey.PublicKey()
	keyHash := SigningKeyHash(publicKey)
	signed := &Signed{
		Body:      body,
		SignerId:  bytes.Clone(cert.GetShareId()),
		KeyId:     keyHash[:],
		Signature: signature,
		Type:      uint32(SignedType_SIGNED_SHARE_CERT),
		PublicKey: publicKey,
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("%w: the Signed does not encode", ErrShareCertMalformed)
	}
	if settings.MaxByteCount < len(signedBytes) {
		return nil, fmt.Errorf("%w: %d bytes", ErrShareCertMalformed, len(signedBytes))
	}
	return signedBytes, nil
}

// A share link's delegation signed by a ShareSigner (§17.9's keys and sign rows): the Signed a ShareSigner whose seed
// is signerSeed makes over body under purpose window-delegation and type 0x1908, with signer_id the share_id, key_id
// the ShareSigner's SigningKeyHash and its 1,984-byte key in Signed.public_key, as a delegation carries its signer's
// key (§17.9's cost row). A host verifies it under the key its ShareCert certifies, to which the carried one must be
// equal. WindowDelegationSigned takes it as its sign function's answer.
func ShareSignerSign(shareId []byte, signerSeed []byte, body []byte) (*Signed, error) {
	return shareSignerSign(shareId, signerSeed, body, (*SigningKey).Sign)
}

// ShareSignerSign's work, signing with sign.
func shareSignerSign(shareId []byte, signerSeed []byte, body []byte, sign shareSigningFunc) (*Signed, error) {
	if len(shareId) != windowDelegationIdByteCount || len(signerSeed) != SigningKeySeedSize {
		return nil, fmt.Errorf("%w: no share signer", ErrWindowDelegationMalformed)
	}
	signer, err := NewSigningKey(signerSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWindowDelegationMalformed, err)
	}
	signature, err := sign(signer, SignedPurposeWindowDelegation, SignedType_SIGNED_WINDOW_DELEGATION, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWindowDelegationMalformed, err)
	}
	publicKey := signer.PublicKey()
	keyHash := SigningKeyHash(publicKey)
	return &Signed{
		Body:      body,
		SignerId:  bytes.Clone(shareId),
		KeyId:     keyHash[:],
		Signature: signature,
		Type:      uint32(SignedType_SIGNED_WINDOW_DELEGATION),
		PublicKey: publicKey,
	}, nil
}
