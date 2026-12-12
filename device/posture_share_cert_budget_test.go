// The manifest holds a full set of certificate references and the largest overlay and waiting lists.
// Share certificate records commit in the same order as the other records and are verified before a restart serves.

package device

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestPostureManifestFitsItsReadBoundAtItsFullest(t *testing.T) {
	settings := DefaultPostureSettings()
	if settings.ShareCertMaxCount != 1024 {
		t.Fatalf("a posture keeps %d shares, want 1,024", settings.ShareCertMaxCount)
	}
	full := func(byteCount int) []byte {
		return bytes.Repeat([]byte{0xff}, byteCount)
	}
	generation := uint64(math.MaxUint64)
	manifest := &postureManifest{
		generation: generation, stored: postureStoredEnforcing, networkId: full(16), anchor: full(32), sidecarId: full(16),
		identityKeySha256: full(32), pinN: math.MaxUint64, pinChain: full(32), baseEntry: full(settings.EntryMaxByteCount),
		rowsRecord: fmt.Sprintf("rows-%d-%d", generation, uint64(math.MaxUint64)), rowsSha256: full(32),
		entriesRecord: fmt.Sprintf("entries-%d", generation), entriesSha256: full(32), entriesCount: math.MaxUint64,
		stateRecord: fmt.Sprintf("state-%d", generation), stateSha256: full(32), documentSeenAt: math.MaxUint64,
		fork: true, overlayFullThroughN: math.MaxUint64, baseSignerKeySha256: full(32),
	}
	for range settings.ShareCertMaxCount {
		manifest.shareCerts = append(manifest.shareCerts, postureShareCert{
			shareId: full(16), generation: math.MaxUint64, recordSha256: full(sha256.Size),
		})
	}
	for range settings.OverlayMaxCount {
		manifest.overlay = append(manifest.overlay, PostureOverlayEntry{
			Kind: PostureOverlayForwardSupersede, N: math.MaxUint64, Id: full(32), SuspendId: full(16),
			WithdrawMode: bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_DRAIN, Covered: true, DelegationId: full(32),
		})
	}
	for range settings.WaitingMaxCount {
		manifest.waiting = append(manifest.waiting, PostureWaitingEntry{
			N: math.MaxUint64 - 1, ThroughN: math.MaxUint64, FirstSeen: time.UnixMilli(math.MaxInt64),
		})
	}
	if encoded := manifest.encode(); settings.ManifestMaxByteCount < len(encoded) {
		t.Fatalf("the fullest manifest takes %d bytes, past its read bound of %d", len(encoded), settings.ManifestMaxByteCount)
	}
}

func TestShareCertificateThatWouldExceedManifestBoundIsRefused(t *testing.T) {
	fixture := newPostureFixture(t)
	store := newMemoryPostureStore()
	posture := fixture.enforcing(store, true)
	shareId := postureFixtureId(0x90)
	cert := bytes.Repeat([]byte{0x91}, bridge.SigningSignatureSize)
	if err := posture.RaiseShareCert(shareId, 3, cert); err != nil {
		t.Fatal(err)
	}

	manifest := store.record(postureManifestName)
	settings := testPostureSettings()
	settings.ManifestMaxByteCount = len(manifest)
	posture, decision := NewPosture(store, settings)
	if !decision.State.Enforcing() {
		t.Fatalf("the manifest at the limit did not restore: %v", decision.Alarms)
	}
	anotherShareId := postureFixtureId(0x92)
	if err := posture.RaiseShareCert(anotherShareId, 4, cert); !errors.Is(err, ErrPostureStoreFailed) {
		t.Errorf("a certificate over the manifest's limit returned %v", err)
	}
	if _, ok := posture.ShareCertGeneration(anotherShareId); ok {
		t.Error("the refused certificate changed the ratchet")
	}
	if generation, ok := posture.ShareCertGeneration(shareId); !ok || generation != 3 {
		t.Errorf("the running posture kept generation %d, present %t", generation, ok)
	}
	if !bytes.Equal(store.record(postureManifestName), manifest) {
		t.Error("the refused certificate changed the manifest")
	}

	restarted, decision := NewPosture(store.survivor(), settings)
	if !decision.State.Enforcing() {
		t.Fatalf("the refused certificate left a manifest that cannot be restored: %v", decision.Alarms)
	}
	if generation, ok := restarted.ShareCertGeneration(shareId); !ok || generation != 3 {
		t.Errorf("restart restored generation %d, present %t", generation, ok)
	}
}

func TestPostureShareCertRecordsCommitAndReclaimAtomically(t *testing.T) {
	fixture := newPostureFixture(t)
	store := newMemoryPostureStore()
	posture := fixture.enforcing(store, true)
	shareId := postureFixtureId(0x90)
	if err := posture.RaiseShareCert(shareId, 3, []byte("certificate 3")); err != nil {
		t.Fatal(err)
	}
	certificate4 := []byte("certificate 4")
	ref3 := store.recordOf("cert")
	digest4 := postureShareCertRecordSha256(shareId, 4, sha256.Sum256(certificate4))
	ref4 := (postureShareCert{recordSha256: digest4[:]}).recordName()
	for _, test := range []struct {
		name     string
		killStep int
		kept     uint64
		present  string
		removed  string
	}{
		{"during certificate write", 1, 3, ref3, ref4},
		{"before publishing the manifest", 3, 3, ref3, ref4},
		{"after publishing the manifest", 5, 4, ref4, ref3},
	} {
		t.Run(test.name, func(t *testing.T) {
			attempt := store.survivor()
			posture, _ := fixture.open(attempt)
			attempt.killAtStep = test.killStep
			_ = posture.RaiseShareCert(shareId, 4, certificate4)
			survivor := attempt.survivor()
			restarted, decision := fixture.open(survivor)
			if generation, ok := restarted.ShareCertGeneration(shareId); !decision.State.Enforcing() || !ok || generation != test.kept {
				t.Fatalf("restored %v at generation %d, expected %d: %v", decision.State, generation, test.kept, decision.Alarms)
			}
			if len(survivor.record(test.present)) == 0 || len(survivor.record(test.removed)) != 0 {
				t.Error("restart did not keep the referenced record and remove the orphan")
			}
		})
	}
}

// A certificate held as evidence keeps its generation after expiry. Restart checks the actual ShareKey
// signature and generation even when the file matches its manifest reference.
func TestPostureReverifiesStoredShareCertificates(t *testing.T) {
	fixture := newPostureFixture(t)
	store := newMemoryPostureStore()
	posture := fixture.enforcing(store, true)
	shareId := postureFixtureId(0x90)
	shareSeed := bytes.Repeat([]byte{0x91}, bridge.SigningKeySeedSize)
	shareKey, err := bridge.NewSigningKey(shareSeed)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := bridge.NewSigningKey(bytes.Repeat([]byte{0x92}, bridge.SigningKeySeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pin := bridge.SigningKeyHash(shareKey.PublicKey())
	state := fixture.state(fixture.tip(), true)
	// The live rule carries the pin even when the state's supplementary ShareKeys list is absent.
	state.Rules, err = proto.Marshal(&bridge.BridgeRules{Shares: []*bridge.BridgeRuleShare{{
		ShareId: shareId, AcceptingNetworkId: postureFixtureId(0x95), ShareKeySha256: pin[:],
		GrantId: bytes.Repeat([]byte{0x96}, postureDigestByteCount),
		Targets: []*bridge.BridgeRuleShareTarget{{
			AliasHostBits: 0x8101, Length: 32, Target: &bridge.BridgeIpv4Prefix{Address: 0x7f000001, Length: 32},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBridgeRules(state.Rules, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := posture.SetState(state, nil); err != nil {
		t.Fatal(err)
	}
	expiry := time.UnixMilli(1_800_000_000_000)
	cert, err := bridge.ShareCertSigned(&bridge.ShareCert{
		ShareId: shareId, ConfigGeneration: 3, SignerPublicKey: signer.PublicKey(), NotAfterMs: expiry.UnixMilli(),
	}, shareSeed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.VerifyShareCert(cert, &bridge.ShareCertCheck{
		ShareId: shareId, ShareKeySha256: pin[:], NowMs: expiry.Add(-time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := posture.RaiseShareCert(shareId, 3, cert); err != nil {
		t.Fatal(err)
	}
	settings := testPostureSettings()
	settings.Now = func() time.Time { return expiry.Add(time.Hour) }
	restarted, decision := NewPosture(store.survivor(), settings)
	if generation, ok := restarted.ShareCertGeneration(shareId); !decision.State.Enforcing() || !ok || generation != 3 {
		t.Fatalf("an expired but authentic certificate lost its floor: %v, %d, %v", decision.State, generation, decision.Alarms)
	}
	ref := store.recordOf("cert")
	if !bytes.Equal(store.record(ref), cert) {
		t.Fatal("the store lost the certificate's original bytes")
	}

	signed := &bridge.Signed{}
	if err := proto.Unmarshal(cert, signed); err != nil {
		t.Fatal(err)
	}
	signed.Signature[len(signed.Signature)-1] ^= 1
	damaged, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		generation uint64
		content    []byte
	}{
		{"missing object", 3, nil},
		{"matching digest but invalid signature", 3, damaged},
		{"matching digest but invalid generation", 2, cert},
	} {
		t.Run(test.name, func(t *testing.T) {
			corrupted := store.survivor()
			manifest, err := decodePostureManifest(corrupted.record(postureManifestName))
			if err != nil {
				t.Fatal(err)
			}
			if test.content == nil {
				if err := corrupted.Remove(ref); err != nil {
					t.Fatal(err)
				}
			} else {
				record := &manifest.shareCerts[0]
				record.generation = test.generation
				digest := postureShareCertRecordSha256(shareId, record.generation, sha256.Sum256(test.content))
				record.recordSha256 = digest[:]
				corrupted.setRecord(record.recordName(), test.content)
				corrupted.setRecord(postureManifestName, manifest.encode())
			}
			restarted, decision := NewPosture(corrupted, settings)
			if decision.State != PosturePending || len(decision.Alarms) == 0 {
				t.Fatalf("the damaged store restored as %v: %v", decision.State, decision.Alarms)
			}
			if _, ok := restarted.ShareCertGeneration(shareId); ok {
				t.Error("an unverified generation was available to contract admission")
			}
			if _, err := restarted.SetState(state, fixture.log(1, fixture.tip())); !errors.Is(err, ErrPostureStoreFailed) {
				t.Errorf("a compile reapplied the invalid floor: %v", err)
			}
		})
	}

	legacy := store.survivor()
	manifest, err := decodePostureManifest(legacy.record(postureManifestName))
	if err != nil {
		t.Fatal(err)
	}
	manifest.shareCerts[0].cert, manifest.shareCerts[0].recordSha256 = cert, nil
	legacy.setRecord(postureManifestName, manifest.encode())
	restarted, decision = NewPosture(legacy, settings)
	if generation, ok := restarted.ShareCertGeneration(shareId); !decision.State.Enforcing() || !ok || generation != 3 {
		t.Fatalf("an inline certificate did not restore: %v, %d, %v", decision.State, generation, decision.Alarms)
	}
	if err := restarted.raiseShareCertForPin(shareId, pin[:], 3, cert); err != nil {
		t.Fatalf("the current pin and generation: %v", err)
	}
	unserved := proto.Clone(state).(*bridge.BridgeState)
	unserved.Rules = nil
	if _, err := restarted.SetState(unserved, nil); err != nil {
		t.Fatal(err)
	}
	// A contract verified just before this compile cannot use the removed pin, even at its retained generation.
	if err := restarted.raiseShareCertForPin(shareId, pin[:], 3, cert); !errors.Is(err, ErrPostureRefused) {
		t.Errorf("a contract verified before the pin was removed: %v", err)
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	rules.Shares[0].ShareKeySha256[0] ^= 1
	rekeyed := proto.Clone(state).(*bridge.BridgeState)
	rekeyed.Rules, err = proto.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	decision, err = restarted.SetState(rekeyed, nil)
	if !errors.Is(err, ErrPostureStoreFailed) || decision.State != PosturePending {
		t.Fatalf("a mismatched retained certificate enabled the share: %v, %v", decision.State, err)
	}
	if _, ok := restarted.ShareCertGeneration(shareId); ok {
		t.Error("the rekeyed share exposed a floor it could not verify")
	}
	if decision, err = restarted.SetState(state, nil); err != nil || !decision.State.Enforcing() {
		t.Fatalf("the original authenticated pin did not restore the share's floor: %v, %v", decision.State, err)
	}
	if generation, ok := restarted.ShareCertGeneration(shareId); !ok || generation != 3 {
		t.Errorf("the compiled pin changes lost the authenticated floor: %d, %t", generation, ok)
	}
}
