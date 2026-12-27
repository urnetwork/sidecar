//go:build !ios_extension

// Windows 11's own question for a passkey, answered by the desktop app as a plugin authenticator (§15.8, the sdk's
// sidecar_passkey_windows.go): any program and browser asks Windows, and Windows asks the app over COM.
//
//	who asks   every program of the person's own account can call the app's COM class. Windows signs each request with a
//	           key that it keeps for this plugin, whose public half webauthn.dll alone answers, so a request counts as
//	           Windows' only where that key signed its bytes (VerifyWindowsPasskeyRequest). It is checked before one
//	           field of it is read, and a request that fails it makes no prompt
//	the key    CNG's public key blob, little-endian: BCRYPT_RSAKEY_BLOB, its exponent and modulus after it, for which
//	           the signature is RSA-PSS over SHA-256 with a 32-byte salt; or BCRYPT_ECCKEY_BLOB, x and y after it, for
//	           which it is ECDSA's r and s side by side
//	what we    WindowsPasskeyAuthenticatorInfo, CTAP2's authenticatorGetInfo as Windows takes it when the plugin is
//	are        added: ES256 alone, passkeys that need no user name, a person who is there and verified for each use,
//	           no extension, and the zero AAGUID that mail_passkey.go's registrations carry

package sidecar

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/urnetwork/sidecar/protocol"
)

// A passkey request that Windows did not sign for this app's plugin, or a key that signs none. Names no value.
var ErrWindowsPasskeyRequest = errors.New("mail vault: not a passkey request of Windows' own")

// CNG's magic numbers of public key blobs (bcrypt.h), and the least RSA key taken.
const (
	windowsKeyRsaPublic       uint32 = 0x31415352
	windowsKeyEcdsaP256Public uint32 = 0x31534345
	windowsKeyEcdsaP384Public uint32 = 0x33534345
	windowsKeyEcdsaP521Public uint32 = 0x35534345
	windowsKeyEcdhP256Public  uint32 = 0x314b4345
	windowsKeyEcdhP384Public  uint32 = 0x334b4345
	windowsKeyEcdhP521Public  uint32 = 0x354b4345
	windowsKeyRsaMinBitCount         = 2048
	windowsKeyRsaMaxBitCount         = 16384
	// the salt that Windows signs with
	windowsRequestSaltByteCount = 32
)

// Refuses, with ErrWindowsPasskeyRequest, a request that publicKey did not sign (the file header's first rows). request
// is the whole of what the signature is over, and none is empty.
func VerifyWindowsPasskeyRequest(publicKey []byte, request []byte, signature []byte) error {
	if len(request) == 0 || len(signature) == 0 {
		return ErrWindowsPasskeyRequest
	}
	digest := sha256.Sum256(request)
	switch key := windowsPublicKeyOf(publicKey).(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: windowsRequestSaltByteCount}) == nil {
			return nil
		}
	case *ecdsa.PublicKey:
		size := (key.Curve.Params().BitSize + 7) / 8
		if len(signature) == 2*size &&
			ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])) {
			return nil
		}
	}
	return ErrWindowsPasskeyRequest
}

// The key a CNG public key blob holds, nil for any other bytes.
func windowsPublicKeyOf(blob []byte) crypto.PublicKey {
	if len(blob) < 8 {
		return nil
	}
	field := func(i int) uint32 { return binary.LittleEndian.Uint32(blob[4*i:]) }
	var curve elliptic.Curve
	switch field(0) {
	case windowsKeyRsaPublic:
		// Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2
		if len(blob) < 24 {
			return nil
		}
		exponentSize, modulusSize := uint64(field(2)), uint64(field(3))
		if exponentSize == 0 || 4 < exponentSize || windowsKeyRsaMaxBitCount/8 < modulusSize || uint64(len(blob)) != 24+exponentSize+modulusSize {
			return nil
		}
		exponent := 0
		for _, value := range blob[24 : 24+exponentSize] {
			exponent = exponent<<8 | int(value)
		}
		modulus := new(big.Int).SetBytes(blob[24+exponentSize:])
		if modulus.BitLen() < windowsKeyRsaMinBitCount || exponent < 3 || exponent%2 == 0 {
			return nil
		}
		return &rsa.PublicKey{N: modulus, E: exponent}
	case windowsKeyEcdsaP256Public, windowsKeyEcdhP256Public:
		curve = elliptic.P256()
	case windowsKeyEcdsaP384Public, windowsKeyEcdhP384Public:
		curve = elliptic.P384()
	case windowsKeyEcdsaP521Public, windowsKeyEcdhP521Public:
		curve = elliptic.P521()
	default:
		return nil
	}
	size := (curve.Params().BitSize + 7) / 8
	if uint64(field(1)) != uint64(size) || len(blob) != 8+2*size {
		return nil
	}
	key, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{0x04}, blob[8:]...))
	if err != nil {
		return nil
	}
	return key
}

// CTAP2's authenticatorGetInfo of the plugin in canonical CBOR (the file header's last row): versions, aaguid, options,
// transports and algorithms.
func WindowsPasskeyAuthenticatorInfo() []byte {
	const (
		cborMajorUnsigned byte = 0
		cborMajorNegative byte = 1
		cborMajorArray    byte = 4
		cborTrue          byte = 0xf5
	)
	text := func(out []byte, value string) []byte {
		return append(presenceCborAppendHead(out, presenceCborMajorText, uint64(len(value))), value...)
	}
	key := func(out []byte, value uint64) []byte {
		return presenceCborAppendHead(out, cborMajorUnsigned, value)
	}
	info := presenceCborAppendHead(nil, presenceCborMajorMap, 5)
	info = presenceCborAppendHead(key(info, 1), cborMajorArray, 2)
	info = text(text(info, "FIDO_2_0"), "FIDO_2_1")
	info = presenceCborAppendHead(key(info, 3), presenceCborMajorBytes, presenceAuthAaguidSize)
	info = append(info, make([]byte, presenceAuthAaguidSize)...)
	info = presenceCborAppendHead(key(info, 4), presenceCborMajorMap, 3)
	for _, option := range []string{"rk", "up", "uv"} {
		info = append(text(info, option), cborTrue)
	}
	info = text(presenceCborAppendHead(key(info, 9), cborMajorArray, 1), "internal")
	info = presenceCborAppendHead(key(info, 10), cborMajorArray, 1)
	info = text(presenceCborAppendHead(info, presenceCborMajorMap, 2), "alg")
	info = presenceCborAppendHead(info, cborMajorNegative, uint64(-1-int64(presenceCoseAlgEs256)))
	return text(text(info, "type"), "public-key")
}

// Whether a login with these urls can hold a passkey of rpId, by the rule of every passkey (mail_passkey.go's site row).
func MailPasskeySiteHolds(urls []string, rpId string) bool {
	return mailPasskeyCheckRpId(rpId) == nil && mailPasskeySiteHolds(&protocol.VaultEntry{Urls: urls}, rpId)
}
