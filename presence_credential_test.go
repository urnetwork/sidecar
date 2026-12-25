//go:build !ios_extension && !sidecar_http

// The synthetic create ceremony uses the existing deterministic ES256
// fixtures and release browser origin. It makes no real credential.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Origin, challenge, id, relying party, presence, verification and the
// attestation-none requirement all bind the same decoded credential.
func TestPresenceCredentialForEnrollment(t *testing.T) {
	challenge := bytes.Repeat([]byte{17}, sha256.Size)
	origin := testPresenceOrigin
	client := []byte(fmt.Sprintf(`{"type":"webauthn.create","origin":"%s","challenge":"%s","crossOrigin":false}`, origin, base64.RawURLEncoding.EncodeToString(challenge)))
	key, _ := testAttestCredentials(t)
	auth := testAttestAuthData(key, testAttestFlags)
	object := testAttestObject("none", testCborMap{}, auth)
	credential, err := PresenceKeyFromWebAuthnCreation(origin, challenge, testAttestCredentialId, client, object)
	if err != nil || credential.Alg != bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256 ||
		!bytes.Equal(credential.KeyId, testAttestCredentialId) || !bytes.Equal(credential.PublicKey, key.publicKey) ||
		len(credential.Attestation) != 0 {
		t.Fatalf("credential registration rejected: %v", err)
	}
	bad := func(origin string, challenge, id, client, object []byte) {
		t.Helper()
		if handle, err := PresenceKeyFromWebAuthnCreation(origin, challenge, id, client, object); handle != nil || !errors.Is(err, ErrPresenceKeyInvalid) {
			t.Fatal("accepted invalid credential")
		}
	}
	bad("", challenge, testAttestCredentialId, client, object)
	bad("android:apk-key-hash:not-a-release", challenge, testAttestCredentialId, client, object)
	bad(origin, make([]byte, sha256.Size), testAttestCredentialId, client, object)
	bad(origin, challenge, []byte("other"), client, object)
	for _, invalid := range [][]byte{
		bytes.Replace(client, []byte(origin), []byte("https://other.example"), 1),
		bytes.Replace(client, []byte("false"), []byte("true"), 1),
		bytes.Replace(client, []byte("webauthn.create"), []byte("webauthn.get"), 1),
		bytes.Replace(client, []byte(`"type":`), []byte(`"type":"webauthn.get","type":`), 1),
		bytes.Replace(client, []byte(`"type":`), []byte(`"topOrigin":"https://other.example","type":`), 1),
	} {
		bad(origin, challenge, testAttestCredentialId, invalid, object)
	}
	otherRp := bytes.Clone(auth)
	otherRp[0] ^= 1
	for _, invalid := range [][]byte{
		nil, append(bytes.Clone(object), 1), testAttestObject("packed", testCborMap{}, auth),
		testAttestObject("none", testCborMap{{key: "extra", value: 1}}, auth),
		testAttestObject("none", testCborMap{}, otherRp),
		testAttestObject("none", testCborMap{}, testAttestAuthData(key, testAttestFlags&^presenceAuthFlagUserVerified)),
		testAttestObject("none", testCborMap{}, testAttestAuthData(key, testAttestFlags&^presenceAuthFlagUserPresent)),
	} {
		bad(origin, challenge, testAttestCredentialId, client, invalid)
	}
}

// Even when the authority returns a member's full list, only live WebAuthn
// keys for this exact device reach the platform.
func TestPresenceCredentialForLocalDevice(t *testing.T) {
	_, world, _ := newTestHumanDevice(t)
	owner := world.sidecar
	identity := owner.Identity()
	row := world.authority.LiveKeys(identity.SidecarId)[0]
	row.Alg = bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256
	row.At = 1
	row.Signer = identity.SidecarId.Bytes()
	row.NotAfter = owner.clock.Now().Add(time.Minute).UnixMilli()
	list := func() [][]byte {
		t.Helper()
		rows, err := owner.LocalPresenceKeys(identity.NetworkId, world.memberId, identity.Generation)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	ids := list()
	if len(ids) != 1 || !bytes.Equal(ids[0], row.KeyId) {
		t.Fatal("lost this device's live key")
	}
	ids[0][0] ^= 1
	if bytes.Equal(ids[0], row.KeyId) {
		t.Fatal("native caller could modify the key row")
	}
	// Windows Hello's key on a computer that makes no ES256 one
	rsaKey := newTestPresenceKey(t, "local rsa key", bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256)
	rsaRow := proto.Clone(row).(*bridge.KeyRow)
	rsaRow.KeyId, rsaRow.Alg, rsaRow.PublicKey = rsaKey.keyId, rsaKey.alg, rsaKey.publicKey
	world.authority.stateLock.Lock()
	world.authority.liveKeys = []*bridge.KeyRow{rsaRow}
	world.authority.stateLock.Unlock()
	if ids := list(); len(ids) != 1 || !bytes.Equal(ids[0], rsaKey.keyId) {
		t.Fatal("lost this device's live webauthn-rs256 key")
	}
	for _, change := range []func(*bridge.KeyRow){
		func(key *bridge.KeyRow) { key.Alg = bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256 },
		func(key *bridge.KeyRow) { key.At = 0 },
		func(key *bridge.KeyRow) { key.RevokedAt = 2 },
		func(key *bridge.KeyRow) { key.NotAfter = owner.clock.Now().UnixMilli() },
		func(key *bridge.KeyRow) { key.Signer = NewId().Bytes() },
		func(key *bridge.KeyRow) { key.MemberId = NewId().Bytes() },
		func(key *bridge.KeyRow) { key.Purpose = 0 },
		func(key *bridge.KeyRow) { key.Alg = bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256 },
		func(key *bridge.KeyRow) { key.KeyId = nil },
		func(key *bridge.KeyRow) { key.PublicKey = nil },
	} {
		candidate := proto.Clone(row).(*bridge.KeyRow)
		change(candidate)
		world.authority.stateLock.Lock()
		world.authority.liveKeys = []*bridge.KeyRow{candidate}
		world.authority.stateLock.Unlock()
		if len(list()) != 0 {
			t.Fatal("ineligible registration reached a platform")
		}
	}
	reject := func(network, member Id, generation int64) {
		t.Helper()
		if rows, err := owner.LocalPresenceKeys(network, member, generation); err == nil || len(rows) != 0 {
			t.Fatal("accepted a stale or unauthorized reading")
		}
	}
	reject(NewId(), world.memberId, identity.Generation)
	reject(identity.NetworkId, NewId(), identity.Generation)
	reject(identity.NetworkId, world.memberId, identity.Generation+1)
	world.authority.stateLock.Lock()
	world.authority.liveKeys = []*bridge.KeyRow{row}
	delete(world.authority.consents, [2]Id{identity.SidecarId, world.memberId})
	world.authority.stateLock.Unlock()
	reject(identity.NetworkId, world.memberId, identity.Generation)
}
