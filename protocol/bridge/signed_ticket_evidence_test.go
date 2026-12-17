// VerifyTicketEvidence's answers: a socket ticket's Ed25519 signature verifies as the ticket's alone, and each refusal
// asserts why, so a case cannot pass on an unrelated failure.

package bridge

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
)

// The service's fixed synthetic ticket key, and a ticket it signed under the ticket's purpose.
func testTicketEvidence() (*Signed, ed25519.PublicKey) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize))
	signedType := SignedType_SIGNED_SOCKET_TICKET
	return &Signed{
		Body:      testBody,
		Signature: ed25519.Sign(key, SignedBytes("socket-ticket", signedType, testBody)),
		Type:      uint32(signedType),
	}, key.Public().(ed25519.PublicKey)
}

func TestVerifyTicketEvidenceTakesTheServicesSignature(t *testing.T) {
	signed, publicKey := testTicketEvidence()
	if err := VerifyTicketEvidence(signed, "socket-ticket", publicKey); err != nil {
		t.Fatal(err)
	}
}

// Every refusal VerifySigned makes of a Signed's frame, and the ones a ticket adds: no evidence and no carried key
// beside it, and a key of Ed25519's length, since ed25519.Verify panics on another.
func TestVerifyTicketEvidenceRefusals(t *testing.T) {
	good, publicKey := testTicketEvidence()
	spoiled := func(mutate func(signed *Signed)) *Signed {
		signed := proto.CloneOf(good)
		mutate(signed)
		return signed
	}
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, c := range []struct {
		name      string
		signed    *Signed
		purpose   string
		publicKey []byte
		want      error
	}{
		{name: "nil", signed: nil, purpose: "socket-ticket", publicKey: publicKey, want: ErrSignedMissing},
		{name: "no purpose", signed: good, purpose: "", publicKey: publicKey, want: ErrSignedPurpose},
		{name: "the countersigned purpose", signed: good, purpose: "presence-act", publicKey: publicKey, want: ErrSignedPurpose},
		{name: "another purpose", signed: good, purpose: "socket-registration", publicKey: publicKey, want: ErrSignedSignature},
		{
			name:      "another type",
			signed:    spoiled(func(signed *Signed) { signed.Type = uint32(SignedType_SIGNED_SOCKET_REGISTRATION) }),
			purpose:   "socket-ticket",
			publicKey: publicKey,
			want:      ErrSignedTypeMismatch,
		},
		{
			name:      "evidence beside it",
			signed:    spoiled(func(signed *Signed) { signed.Webauthn = &WebAuthnEvidence{KeyId: []byte("a key")} }),
			purpose:   "socket-ticket",
			publicKey: publicKey,
			want:      ErrSignedEvidence,
		},
		{
			name:      "a carried key",
			signed:    spoiled(func(signed *Signed) { signed.PublicKey = publicKey }),
			purpose:   "socket-ticket",
			publicKey: publicKey,
			want:      ErrSignedKey,
		},
		{name: "a key of 31 bytes", signed: good, purpose: "socket-ticket", publicKey: publicKey[:31], want: ErrSignedKey},
		{name: "a double key", signed: good, purpose: "socket-ticket", publicKey: testIdentityPublic(), want: ErrSignedKey},
		{name: "another key", signed: good, purpose: "socket-ticket", publicKey: otherKey, want: ErrSignedSignature},
		{
			name:      "a body changed",
			signed:    spoiled(func(signed *Signed) { signed.Body = append(bytes.Clone(signed.Body), 0x00) }),
			purpose:   "socket-ticket",
			publicKey: publicKey,
			want:      ErrSignedSignature,
		},
		{
			name: "a double signature",
			signed: spoiled(func(signed *Signed) {
				signed.Signature = testSignIdentity("socket-ticket", SignedType_SIGNED_SOCKET_TICKET, testBody).Signature
			}),
			purpose:   "socket-ticket",
			publicKey: publicKey,
			want:      ErrSignedSignature,
		},
	} {
		if err := VerifyTicketEvidence(c.signed, c.purpose, c.publicKey); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}
