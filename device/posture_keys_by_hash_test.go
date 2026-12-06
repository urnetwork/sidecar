package device

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The posture holds its sidecar's identity key by hash alone (Pending.identity_key_sha256; D-TEAM-44), and a restart
// re-checks a sign-out from what it stores: a SidecarRevoke of its own id that carries no key, or another key, in
// Signed.public_key wipes nothing, before or after the restart; the one carrying the key whose hash it keeps wipes
// (question sig-plan-device-key-source).
func TestOwnSignOutVerifiesOnlyUnderTheCarriedKeyItsHashNames(t *testing.T) {
	for _, c := range []struct {
		name  string
		carry func(fixture *postureFixture) []byte
		wipes bool
	}{
		{name: "no carried key", carry: func(fixture *postureFixture) []byte { return nil }},
		{name: "another sidecar's key", carry: func(fixture *postureFixture) []byte { return fixture.aliceLaptop.publicKey() }},
		{name: "its own key", carry: func(fixture *postureFixture) []byte { return fixture.self.publicKey() }, wipes: true},
	} {
		fixture := newPostureFixture(t)
		store := newMemoryPostureStore()
		fixture.enforcing(store, true)
		if manifest, err := decodePostureManifest(store.record(postureManifestName)); err != nil ||
			string(manifest.identityKeySha256) != string(postureFixtureKeyHash(fixture.self.publicKey())) {
			t.Fatalf("%s: the manifest keeps no hash of the sidecar's key: %v", c.name, err)
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.SidecarRevoke{
			Header: fixture.header(), SidecarId: fixture.self.id, Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
			Body:      body,
			SignerId:  fixture.self.id,
			Signature: fixture.self.key.Sign(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_REVOKE, body),
			Type:      uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE),
			PublicKey: c.carry(fixture),
		})
		if err != nil {
			t.Fatal(err)
		}
		fixture.append(bridge.AuthEntryKindStatement, signed)
		n := fixture.tip()
		// the restarted posture has only what its store holds to check the sign-out against
		posture, _ := fixture.open(store.survivor())
		decision, err := posture.ApplyDeltas(fixture.log(n, n))
		if wiped := err == nil && decision.State == PostureLegacy; wiped != c.wipes {
			t.Errorf("%s: wiped %t, want %t: %v, %v, %v", c.name, wiped, c.wipes, err, decision.State, decision.Alarms)
		}
		if !c.wipes && decision.Pin.GetVersion() != n {
			t.Errorf("%s: the sign-out did not apply as a statement: %v, %v", c.name, err, decision.Pin)
		}
	}
}
