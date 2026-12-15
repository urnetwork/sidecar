package device

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a signer's Signed carries in public_key, and which key signs, by case: only its own key is the one whose hash
// the rows, the state, the Pending and the manifest hold (D-TEAM-44; question sig-plan-device-key-source).
var postureCarriedKeyCases = []struct {
	name string
	// arms the fixture for the statements it signs next
	arm func(fixture *postureFixture)
	// the posture verifies under it
	verifies bool
}{
	{name: "no carried key", arm: func(fixture *postureFixture) {
		fixture.carried = func(*postureFixtureSidecar) []byte { return nil }
	}},
	{name: "another sidecar's key beside the signer's signature", arm: func(fixture *postureFixture) {
		fixture.carried = func(sidecar *postureFixtureSidecar) []byte { return postureOtherSidecar(fixture, sidecar).publicKey() }
	}},
	// the case only the hash stops: the signature verifies under the key carried
	{name: "another sidecar's key and signature under the signer's id", arm: func(fixture *postureFixture) {
		fixture.forger = fixture.aliceWorker
		fixture.carried = func(*postureFixtureSidecar) []byte { return fixture.aliceWorker.publicKey() }
	}},
	{name: "a key no row holds, and its signature, under the signer's id", arm: func(fixture *postureFixture) {
		stranger := &postureFixtureSidecar{id: postureFixtureId(0x7e), key: postureFixtureKey(0x7e)}
		fixture.forger = stranger
		fixture.carried = func(*postureFixtureSidecar) []byte { return stranger.publicKey() }
	}},
	{name: "its own key cut short", arm: func(fixture *postureFixture) {
		fixture.carried = func(sidecar *postureFixtureSidecar) []byte {
			return sidecar.publicKey()[:bridge.SigningPublicKeyByteCount-1]
		}
	}},
	{name: "its own key", verifies: true, arm: func(fixture *postureFixture) {
		fixture.carried = func(sidecar *postureFixtureSidecar) []byte { return sidecar.publicKey() }
	}},
}

// A sidecar of the fixture's other than sidecar.
func postureOtherSidecar(fixture *postureFixture, sidecar *postureFixtureSidecar) *postureFixtureSidecar {
	if sidecar == fixture.aliceLaptop {
		return fixture.agent
	}
	return fixture.aliceLaptop
}

// The streaming posture reader only takes identity keys from rows that name the switched algorithm.
func TestPostureIdentityRowsRequireTheirAlgorithm(t *testing.T) {
	fixture := newPostureFixture(t)
	settings := testPostureSettings()
	var rows bridge.ProjectionRows
	if err := proto.Unmarshal(fixture.rows(true), &rows); err != nil {
		t.Fatal(err)
	}
	var ownerRow *bridge.SidecarRow
	for _, row := range rows.GetSidecars() {
		if bytes.Equal(row.GetSidecarId(), fixture.ownerPhone.id) {
			ownerRow = row
			break
		}
	}
	if ownerRow == nil {
		t.Fatal("the owner's device has no row")
	}
	ownerId := [postureIdByteCount]byte(fixture.ownerPhone.id)
	roles := map[[postureIdByteCount]byte]bridge.MemberRole{
		[postureIdByteCount]byte(fixture.owner.id): bridge.MemberRole_MEMBER_ROLE_OWNER,
	}
	ids := map[[postureIdByteCount]byte]bool{ownerId: true}
	for _, alg := range []string{postureIdentityAlg, "", "ed25519"} {
		ownerRow.IdentityAlg = alg
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(&rows)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(encoded)
		want := alg == postureIdentityAlg
		writers, err := readPostureWriters(bytes.NewReader(encoded), settings, digest, roles)
		if err != nil || (writers[ownerId] != nil) != want {
			t.Errorf("writer row with algorithm %q: %v, %v", alg, writers[ownerId], err)
		}
		identities, err := readPostureSidecars(bytes.NewReader(encoded), settings, digest, ids)
		if err != nil || (identities[ownerId] != nil) != want {
			t.Errorf("sidecar row with algorithm %q: %v, %v", alg, identities[ownerId], err)
		}
	}
}

// The posture holds its sidecar's identity key by hash alone (Pending.identity_key_sha256; D-TEAM-44), and a restart
// re-checks a sign-out from what it stores: a SidecarRevoke of its own id that carries no key, or another key, in
// Signed.public_key wipes nothing, before or after the restart; the one carrying the key whose hash it keeps wipes
// (question sig-plan-device-key-source).
func TestOwnSignOutVerifiesOnlyUnderTheCarriedKeyItsHashNames(t *testing.T) {
	for _, c := range postureCarriedKeyCases {
		fixture := newPostureFixture(t)
		store := newMemoryPostureStore()
		fixture.enforcing(store, true)
		if manifest, err := decodePostureManifest(store.record(postureManifestName)); err != nil ||
			!bytes.Equal(manifest.identityKeySha256, postureFixtureKeyHash(fixture.self.publicKey())) {
			t.Fatalf("%s: the manifest keeps no hash of the sidecar's key: %v", c.name, err)
		}
		c.arm(fixture)
		n := fixture.sidecarRevoke(fixture.self, fixture.self, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)
		// the restarted posture has only what its store holds to check the sign-out against
		posture, _ := fixture.open(store.survivor())
		decision, err := posture.ApplyDeltas(fixture.log(n, n))
		if wiped := err == nil && decision.State == PostureLegacy; wiped != c.verifies {
			t.Errorf("%s: wiped %t, want %t: %v, %v, %v", c.name, wiped, c.verifies, err, decision.State, decision.Alarms)
		}
		if !c.verifies && (decision.Pin.GetVersion() != n || !decision.State.Enforcing()) {
			t.Errorf("%s: the sign-out was not followed by its chain under the state in force: %v, %v, %v", c.name, err, decision.State, decision.Pin)
		}
	}
}

// A base passes only under the key its header carries, and only where that key's hash is the one the rows hold for
// its signer: a header that carries no key, another sidecar's, or the signer's cut short is refused and the posture
// stays pending, since the role holds no key of its own to try (QD-1732).
func TestABaseVerifiesOnlyUnderTheCarriedKeyItsRowsHashNames(t *testing.T) {
	for _, c := range postureCarriedKeyCases {
		fixture := newPostureFixture(t)
		c.arm(fixture)
		fixture.base(fixture.ownerPhone, true)
		fixture.carried, fixture.forger = nil, nil
		fixture.tick()
		posture, _ := fixture.open(newMemoryPostureStore())
		if _, err := posture.SetPending(fixture.pending()); err != nil {
			t.Fatal(err)
		}
		decision, err := posture.SetState(fixture.state(2, true), fixture.log(1, 2))
		if enforcing := err == nil && decision.State == PostureEnforcingDocument; enforcing != c.verifies {
			t.Errorf("%s: enforcing %t, want %t: %v, %v, %v", c.name, enforcing, c.verifies, err, decision.State, decision.Alarms)
		}
		if !c.verifies && (decision.State != PosturePending || !postureAlarmed(decision, PostureAlarmBaseRefused)) {
			t.Errorf("%s: a base under no key left %v with %v", c.name, decision.State, decision.Alarms)
		}
	}
}

// A state vouches for a base's signer by hash alone (BridgeIdentity.identity_key_sha256, and
// BridgeState.base_signer_identity_key_sha256 where no rule lets the signer reach the host; QD-1193, QD-1200): the base
// of a writer admitted after the rows held passes only under the key it carries where that key's hash is the one the
// state names, so a base another key signed and carries under that writer's id is refused, as is one carrying no key.
func TestAStateVouchesOnlyForTheCarriedKeyItsHashNames(t *testing.T) {
	vouches := map[string]func(fixture *postureLaterWriterFixture, n uint64) *bridge.BridgeState{
		"its identities": func(fixture *postureLaterWriterFixture, n uint64) *bridge.BridgeState {
			return fixture.stateNaming(n, true, fixture.second)
		},
		"its base signer key hash": func(fixture *postureLaterWriterFixture, n uint64) *bridge.BridgeState {
			state := fixture.stateNaming(n, true)
			state.BaseSignerIdentityKeySha256 = postureFixtureKeyHash(fixture.second.publicKey())
			return state
		},
	}
	for vouch, stateAt := range vouches {
		for _, c := range postureCarriedKeyCases {
			fixture := newPostureLaterWriterFixture(t)
			posture, _ := NewPosture(newMemoryPostureStore(), testPostureSettings())
			if _, err := posture.SetPending(fixture.pending()); err != nil {
				t.Fatal(err)
			}
			c.arm(fixture.postureFixture)
			saved := fixture.save(fixture.second)
			decision, err := posture.SetState(stateAt(fixture, saved), fixture.log(saved, saved))
			if enforcing := err == nil && decision.State == PostureEnforcingDocument; enforcing != c.verifies {
				t.Errorf("a state vouching by %s for a base with %s: enforcing %t, want %t: %v, %v, %v", vouch, c.name, enforcing,
					c.verifies, err, decision.State, decision.Alarms)
			}
			if !c.verifies && (decision.State != PosturePending || !postureAlarmed(decision, PostureAlarmBaseRefused)) {
				t.Errorf("a state vouching by %s for a base with %s left %v with %v", vouch, c.name, decision.State, decision.Alarms)
			}
		}
	}
}

// Every statement the posture applies as a denial between states (§17.8's forwarding roles) passes only under the key
// it carries, held to the hash its signer's row holds: with its signer's key it denies at once, and with no key,
// another's or one cut short it alarms, waits for the compile and denies nothing.
func TestADenialVerifiesOnlyUnderTheCarriedKeyItsRowsHashNames(t *testing.T) {
	denials := []struct {
		name string
		kind PostureOverlayKind
		file func(fixture *postureFixture, delegationId []byte) uint64
	}{
		{name: "a SidecarRevoke", kind: PostureOverlaySidecarRevoke, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			return fixture.sidecarRevoke(fixture.ownerPhone, fixture.aliceLaptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)
		}},
		{name: "a MemberRevoke", kind: PostureOverlayMemberRevoke, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			return fixture.statement(fixture.ownerPhone, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_MEMBER_REVOKE,
				&bridge.MemberRevoke{Header: fixture.header(), MemberId: fixture.alice.id})
		}},
		{name: "a Suspend", kind: PostureOverlaySuspend, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			return fixture.suspend(fixture.ownerPhone, fixture.agent.id, postureFixtureId(0x81))
		}},
		{name: "a GrantRevoke", kind: PostureOverlayGrantRevoke, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			return fixture.statement(fixture.ownerPhone, bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_GRANT_REVOKE,
				&bridge.GrantRevoke{Header: fixture.header(), GrantId: postureFixtureId(0x83)})
		}},
		{name: "a BridgeWithdraw", kind: PostureOverlayBridgeWithdraw, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			return fixture.statement(fixture.ownerPhone, bridge.SignedPurposeBridge, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW,
				&bridge.BridgeWithdraw{Header: fixture.header(), RuleId: postureFixtureId(0xa0)})
		}},
		{name: "a DelegationRevoke", kind: PostureOverlayDelegationRevoke, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			return fixture.delegationRevoke(fixture.aliceLaptop, delegationId, 0)
		}},
		{name: "a newer forwarding Delegation", kind: PostureOverlayForwardSupersede, file: func(fixture *postureFixture, delegationId []byte) uint64 {
			n, _ := fixture.delegation(fixture.aliceLaptop, fixture.aliceLaptop)
			return n
		}},
	}
	for _, denial := range denials {
		for _, c := range postureCarriedKeyCases {
			fixture := newPostureFixture(t)
			posture, delegationId := fixture.forwarding(newMemoryPostureStore(), testPostureSettings())
			c.arm(fixture)
			n := denial.file(fixture, delegationId)
			decision, err := posture.ApplyDeltas(fixture.log(n, n))
			if err != nil || decision.State != PostureEnforcingDocument || decision.Pin.GetVersion() != n {
				t.Fatalf("%s with %s: %v, %v, %v", denial.name, c.name, err, decision.State, decision.Pin)
			}
			denied := len(decision.Overlay) == 1 && decision.Overlay[0].Kind == denial.kind && decision.Overlay[0].N == n
			if denied != c.verifies {
				t.Errorf("%s with %s: denied %t, want %t: %+v, %v", denial.name, c.name, denied, c.verifies, decision.Overlay, decision.Alarms)
			}
			if !c.verifies && (len(decision.Overlay) != 0 || !postureAlarmed(decision, PostureAlarmStatementRefused) || !postureWaits(decision, n)) {
				t.Errorf("%s with %s: %+v, waiting %+v, alarms %v", denial.name, c.name, decision.Overlay, decision.Waiting, decision.Alarms)
			}
		}
	}
}

// A restart re-checks a stored state from what it stores (the brief's test; QD-1732): the manifest keeps hashes
// alone, of its sidecar's key and of the key a later writer's base verified under, and the base, the denial after it
// and the sign-out identity all verify again from the store's records with no key handed in. A base entry whose
// carried key is taken out, or swapped for another sidecar's, restores pending with store_unverified, never legacy.
func TestARestartRechecksAStoredStateFromWhatItStores(t *testing.T) {
	fixture := newPostureLaterWriterFixture(t)
	store := newMemoryPostureStore()
	settings := testPostureSettings()
	posture, _ := NewPosture(store, settings)
	if _, err := posture.SetPending(fixture.pending()); err != nil {
		t.Fatal(err)
	}
	// a base by a writer admitted after the rows held, which only the state's hash vouches for, then a denial over it
	saved := fixture.save(fixture.second)
	if _, err := posture.SetState(fixture.stateNaming(saved, true, fixture.second), fixture.log(saved, saved)); err != nil {
		t.Fatal(err)
	}
	denial := fixture.sidecarRevoke(fixture.ownerPhone, fixture.aliceLaptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)
	before, err := posture.ApplyDeltas(fixture.log(denial, denial))
	if err != nil || before.State != PostureEnforcingDocument || len(before.Overlay) != 1 {
		t.Fatalf("%v, %v, %+v", err, before.State, before.Overlay)
	}
	manifest, err := decodePostureManifest(store.record(postureManifestName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(manifest.identityKeySha256, postureFixtureKeyHash(fixture.self.publicKey())) ||
		!bytes.Equal(manifest.baseSignerKeySha256, postureFixtureKeyHash(fixture.second.publicKey())) {
		t.Fatalf("the manifest keeps %x and %x, not the two keys' hashes", manifest.identityKeySha256, manifest.baseSignerKeySha256)
	}
	// no field of the manifest's own is a key: the keys ride in the entries it stores, each held to its hash
	for _, field := range [][]byte{manifest.identityKeySha256, manifest.baseSignerKeySha256} {
		if len(field) != bridge.SigningKeyHashSize {
			t.Fatalf("a manifest key field of %d bytes", len(field))
		}
	}

	_, restored := NewPosture(store.survivor(), settings)
	if restored.State != before.State || restored.Pin.GetVersion() != before.Pin.GetVersion() ||
		!bytes.Equal(restored.Pin.GetChain(), before.Pin.GetChain()) || len(restored.Alarms) != 0 ||
		len(restored.Overlay) != 1 || !postureOverlayEntryEqual(restored.Overlay[0], before.Overlay[0]) {
		t.Fatalf("restored %v at %v with %+v and %v, not %v at %v with %+v", restored.State, restored.Pin, restored.Overlay,
			restored.Alarms, before.State, before.Pin, before.Overlay)
	}

	// the stored base with its carried key changed: the same header and signature under no key the hashes name
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(manifest.baseEntry, entry); err != nil {
		t.Fatal(err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil || !bytes.Equal(signed.GetPublicKey(), fixture.second.publicKey()) {
		t.Fatalf("the stored base carries %x: %v", signed.GetPublicKey(), err)
	}
	for name, carried := range map[string][]byte{"no key": nil, "another sidecar's key": fixture.ownerPhone.publicKey()} {
		changedSigned := proto.Clone(signed).(*bridge.Signed)
		changedSigned.PublicKey = carried
		changedEntry := proto.Clone(entry).(*bridge.AuthEntry)
		if changedEntry.Body, err = (proto.MarshalOptions{Deterministic: true}).Marshal(changedSigned); err != nil {
			t.Fatal(err)
		}
		changed := *manifest
		if changed.baseEntry, err = (proto.MarshalOptions{Deterministic: true}).Marshal(changedEntry); err != nil {
			t.Fatal(err)
		}
		survivor := store.survivor()
		survivor.setRecord(postureManifestName, changed.encode())
		_, restored := NewPosture(survivor, settings)
		if restored.State != PosturePending || !postureAlarmed(restored, PostureAlarmStoreUnverified) {
			t.Errorf("a stored base carrying %s: %v, %v", name, restored.State, restored.Alarms)
		}
	}
}
