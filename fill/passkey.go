package fill

// A passkey's bytes: an ES256 key under a random id, WebAuthn's authenticator data, its attestation object with format none,
// and an assertion's signature (WebAuthn §6). The platform or the browser made the client data and gives its hash, or the
// core made it; both sign the same way.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
)

// A passkey's key, id or client data hash out of shape. Names no value.
var ErrPasskeyInvalid = errors.New("passkey invalid")

// COSE's number of ES256, the one algorithm made here.
const PasskeyAlgorithmEs256 = -7

// The bytes of a passkey's id.
const PasskeyIdByteCount = 16

// WebAuthn §6.1's flags of the authenticator data.
const (
	passkeyFlagUserPresent    byte = 0x01
	passkeyFlagUserVerified   byte = 0x04
	passkeyFlagBackupEligible byte = 0x08
	passkeyFlagBackupState    byte = 0x10
	passkeyFlagAttestedData   byte = 0x40
	passkeyAaguidByteCount         = 16
	passkeyAuthDataByteCount       = 37
)

// CBOR's major types (RFC 8949 §3.1).
const (
	cborUnsigned byte = 0
	cborNegative byte = 1
	cborBytes    byte = 2
	cborText     byte = 3
	cborMap      byte = 5
)

// A new passkey. PrivateKey is the P-256 scalar, 32 bytes, big-endian: it is kept sealed.
type Passkey struct {
	Id         [PasskeyIdByteCount]byte
	PrivateKey []byte
	// SEC 1's uncompressed point.
	PublicPoint []byte
	// A SubjectPublicKeyInfo, DER.
	PublicKey []byte
}

// Makes a passkey from the system's randomness.
func NewPasskey() (*Passkey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, ErrPasskeyInvalid
	}
	passkey := &Passkey{}
	if passkey.PrivateKey, err = key.Bytes(); err != nil {
		return nil, ErrPasskeyInvalid
	}
	if passkey.PublicPoint, err = key.PublicKey.Bytes(); err != nil {
		return nil, ErrPasskeyInvalid
	}
	if passkey.PublicKey, err = x509.MarshalPKIXPublicKey(&key.PublicKey); err != nil {
		return nil, ErrPasskeyInvalid
	}
	// never fails: a broken system generator ends the program instead
	rand.Read(passkey.Id[:])
	return passkey, nil
}

// A registration's authenticator data and attestation object, with format none. userVerified says that the person unlocked
// the device for it.
func (self *Passkey) Register(rpId string, userVerified bool) (authenticatorData []byte, attestationObject []byte) {
	authenticatorData = AuthenticatorData(rpId, userVerified, AttestedCredential(self.Id[:], self.PublicPoint))
	return authenticatorData, AttestationObject(authenticatorData)
}

// Signs in with a passkey: the authenticator data, and the ECDSA signature over it and the client data's hash, ASN.1 DER.
func Assert(privateKey []byte, rpId string, clientDataHash []byte, userVerified bool) (authenticatorData []byte, signature []byte, err error) {
	if len(clientDataHash) != sha256.Size {
		return nil, nil, ErrPasskeyInvalid
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), privateKey)
	if err != nil {
		return nil, nil, ErrPasskeyInvalid
	}
	authenticatorData = AuthenticatorData(rpId, userVerified, nil)
	digest := sha256.New()
	digest.Write(authenticatorData)
	digest.Write(clientDataHash)
	signature, err = ecdsa.SignASN1(rand.Reader, key, digest.Sum(nil))
	if err != nil {
		return nil, nil, ErrPasskeyInvalid
	}
	return authenticatorData, signature, nil
}

// WebAuthn §6.1's authenticator data: the hash of rpId, the flags, a signature counter of zero, and attested, the attested
// credential of a registration or nil. The key is in the person's vault, which every device of theirs reads, so it counts
// as backed up.
func AuthenticatorData(rpId string, userVerified bool, attested []byte) []byte {
	flags := passkeyFlagUserPresent | passkeyFlagBackupEligible | passkeyFlagBackupState
	if userVerified {
		flags |= passkeyFlagUserVerified
	}
	if attested != nil {
		flags |= passkeyFlagAttestedData
	}
	rpIdHash := sha256.Sum256([]byte(rpId))
	data := make([]byte, 0, passkeyAuthDataByteCount+len(attested))
	data = append(data, rpIdHash[:]...)
	data = append(data, flags)
	data = binary.BigEndian.AppendUint32(data, 0)
	return append(data, attested...)
}

// WebAuthn §6.5.1's attested credential: a zero AAGUID, the id's length and bytes, and the public point as a COSE_Key of
// ES256 in CTAP2's canonical CBOR (RFC 9053 §7.1.1). publicPoint is SEC 1's uncompressed point: 0x04, x, y.
func AttestedCredential(credentialId []byte, publicPoint []byte) []byte {
	attested := make([]byte, passkeyAaguidByteCount)
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(credentialId)))
	attested = append(attested, credentialId...)
	attested = cborHead(attested, cborMap, 5)
	// kty 2, EC2
	attested = cborHead(attested, cborUnsigned, 1)
	attested = cborHead(attested, cborUnsigned, 2)
	// alg -7, which CBOR writes as its negative 6
	attested = cborHead(attested, cborUnsigned, 3)
	attested = cborHead(attested, cborNegative, -1-PasskeyAlgorithmEs256)
	// crv 1, P-256
	attested = cborHead(attested, cborNegative, 0)
	attested = cborHead(attested, cborUnsigned, 1)
	for index, coordinate := range [][]byte{publicPoint[1:33], publicPoint[33:65]} {
		attested = cborHead(attested, cborNegative, uint64(index)+1)
		attested = cborHead(attested, cborBytes, uint64(len(coordinate)))
		attested = append(attested, coordinate...)
	}
	return attested
}

// WebAuthn §6.5's attestation object with format none: fmt, attStmt, authData.
func AttestationObject(authenticatorData []byte) []byte {
	text := func(out []byte, value string) []byte {
		return append(cborHead(out, cborText, uint64(len(value))), value...)
	}
	object := cborHead(nil, cborMap, 3)
	object = text(text(object, "fmt"), "none")
	object = cborHead(text(object, "attStmt"), cborMap, 0)
	object = cborHead(text(object, "authData"), cborBytes, uint64(len(authenticatorData)))
	return append(object, authenticatorData...)
}

// Appends the shortest head of a CBOR item (RFC 8949 §3).
func cborHead(out []byte, major byte, value uint64) []byte {
	major <<= 5
	switch {
	case value < 24:
		return append(out, major|byte(value))
	case value < 1<<8:
		return append(out, major|24, byte(value))
	case value < 1<<16:
		return binary.BigEndian.AppendUint16(append(out, major|25), uint16(value))
	case value < 1<<32:
		return binary.BigEndian.AppendUint32(append(out, major|26), uint32(value))
	}
	return binary.BigEndian.AppendUint64(append(out, major|27), value)
}
