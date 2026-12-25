//go:build !ios_extension && !sidecar_http

// QD-2041. The host holds the private key. Only the verified public point
// and the exact credential id may enter the core's KeyRegister flow.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Decode an attestation-none ES256 credential from this create ceremony.
// The caller must still take a fresh assertion from this key over the core's
// sealed registration. No label or local key id is proof of registration.
func PresenceKeyFromWebAuthnCreation(origin string, challenge, credentialId, clientData, object []byte) (*PresenceKeyHandle, error) {
	settings := DefaultPresenceAttestationSettings()
	if !bridge.WebAuthnOriginAllowed(origin) || len(challenge) != sha256.Size || len(credentialId) == 0 ||
		len(credentialId) > configKeyIdMaxByteCount || len(clientData) > settings.AttestationMaxByteCount ||
		len(object) > settings.AttestationMaxByteCount || bridge.CheckWebAuthnRegistrationClientData(clientData) != nil {
		return nil, ErrPresenceKeyInvalid
	}
	// Reject duplicate JSON keys before comparing the exact fields.
	canonical, err := CanonicalJson(clientData)
	var fields map[string]any
	if err != nil || json.Unmarshal(canonical, &fields) != nil || fields["type"] != "webauthn.create" ||
		fields["origin"] != origin || fields["challenge"] != base64.RawURLEncoding.EncodeToString(challenge) {
		return nil, ErrPresenceKeyInvalid
	}
	if cross, present := fields["crossOrigin"]; present && cross != false {
		return nil, ErrPresenceKeyInvalid
	}
	if _, present := fields["topOrigin"]; present {
		return nil, ErrPresenceKeyInvalid
	}
	decoded, err := presenceCborDecodeAll(object, settings.CborMaxDepth)
	if err != nil || !decoded.hasTextKeysExactly("fmt", "attStmt", "authData") {
		return nil, ErrPresenceKeyInvalid
	}
	format, _ := decoded.textKey("fmt")
	statement, _ := decoded.textKey("attStmt")
	authData, _ := decoded.textKey("authData")
	if format.kind != presenceCborText || string(format.content) != "none" ||
		statement.kind != presenceCborMap || len(statement.keys) != 0 || authData.kind != presenceCborBytes {
		return nil, ErrPresenceKeyInvalid
	}
	auth, err := parsePresenceAuthData(authData.content, settings)
	if err != nil || !bytes.Equal(auth.credentialId, credentialId) {
		return nil, ErrPresenceKeyInvalid
	}
	return &PresenceKeyHandle{
		KeyId: bytes.Clone(credentialId), Alg: bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256,
		PublicKey: bytes.Clone(auth.credentialPublicKey),
	}, nil
}

// A native registration is tied to one verified login on one device. Only
// established live WebAuthn keys for that exact member and sidecar qualify.
func (self *Sidecar) LocalPresenceKeys(networkId, memberId Id, generation int64) ([][]byte, error) {
	authority, identity, own, err := self.presenceStanding()
	if err != nil {
		return nil, err
	}
	if identity.NetworkId != networkId || own.MemberId != memberId || identity.Generation != generation || generation <= 0 {
		return nil, ErrPresenceUnavailable
	}
	keys := [][]byte{}
	for _, row := range authority.LiveKeys(identity.SidecarId) {
		if row.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE ||
			row.GetAt() == 0 || row.GetRevokedAt() != 0 || row.GetNotAfter() <= self.clock.Now().UnixMilli() ||
			!bytes.Equal(row.GetMemberId(), memberId[:]) || !bytes.Equal(row.GetSigner(), identity.SidecarId[:]) ||
			len(row.GetKeyId()) == 0 || len(row.GetKeyId()) > configKeyIdMaxByteCount {
			continue
		}
		keyAlg, err := presenceSignedKeyAlg(row.GetAlg())
		if err != nil || keyAlg != bridge.SignedKeyAlgWebAuthnEs256 && keyAlg != bridge.SignedKeyAlgWebAuthnRs256 ||
			bridge.CheckPresencePublicKey(keyAlg, row.GetPublicKey()) != nil {
			continue
		}
		keys = append(keys, bytes.Clone(row.GetKeyId()))
	}
	return keys, nil
}
