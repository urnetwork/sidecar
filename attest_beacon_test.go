//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M15-03's beacon nonces (DESIGN-COMPUTE §5.6, Q-ATTEST-1 (c)) on a test chain: a BLS12-381 key on G2 from a
// fixed seed, signing rounds on G1 as quicknet does, its genesis an hour before testAttestNow and its period quicknet's
// 3 s. testdata/attest/beacon/test-chain.json holds its key and rounds, which TestBeaconTestChainVectorsAreCurrent holds
// to what the seed makes (SIDECAR_WRITE_ATTEST_VECTORS=1 rewrites them); nonces.json's nonces were computed when they
// were written by an implementation apart from attest_beacon.go (Python's hashlib). No round of quicknet's own is here:
// none could be fetched, so the pinned key's convention is held only to the test chain's, made the same way.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/bls"
)

// The beacon vectors' directory.
const testAttestBeaconVectorDirectory = "testdata/attest/beacon"

// The test chain's genesis: an hour before testAttestNow, so round 1201 is produced at testAttestNow.
var testAttestBeaconGenesis = testAttestNow.Add(-time.Hour)

// The test chain's key, from a fixed seed so its rounds' signatures repeat byte for byte and its vectors stay current:
// a test's key, which no build pins.
func testAttestBeaconKey(t testing.TB) *bls.PrivateKey[bls.KeyG2SigG1] {
	t.Helper()
	seed := sha256.Sum256([]byte("urnetwork-sidecar test beacon chain, not drand's"))
	key, err := bls.KeyGen[bls.KeyG2SigG1](append(seed[:], seed[:]...), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Settings pinning the test chain.
func testAttestBeaconSettings(t testing.TB) *AttestSettings {
	t.Helper()
	publicKey, err := testAttestBeaconKey(t).PublicKey().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultAttestSettings()
	settings.BeaconPublicKey = hex.EncodeToString(publicKey)
	settings.BeaconGenesisUnixSeconds = testAttestBeaconGenesis.Unix()
	return settings
}

// The test chain's round, signed as quicknet signs: the key's signature over SHA-256 of the round's 8 bytes.
func testAttestBeaconRound(t testing.TB, round uint64) *AttestBeaconRound {
	t.Helper()
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], round)
	digest := sha256.Sum256(message[:])
	return &AttestBeaconRound{Round: round, Signature: bls.Sign(testAttestBeaconKey(t), digest[:])}
}

// The round produced at at, on the test chain.
func testAttestBeaconRoundAt(at time.Time) uint64 {
	return uint64(at.Sub(testAttestBeaconGenesis)/(3*time.Second)) + 1
}

// The test chain's vector file as the seed makes it.
type testAttestBeaconChainFile struct {
	PublicKey          string `json:"public_key"`
	GenesisUnixSeconds int64  `json:"genesis_unix_seconds"`
	PeriodSeconds      int64  `json:"period_seconds"`
	Rounds             []struct {
		Round     uint64 `json:"round"`
		Signature string `json:"signature"`
	} `json:"rounds"`
}

func testAttestBeaconChainVectors(t testing.TB) []byte {
	t.Helper()
	settings := testAttestBeaconSettings(t)
	file := &testAttestBeaconChainFile{PublicKey: settings.BeaconPublicKey, GenesisUnixSeconds: settings.BeaconGenesisUnixSeconds, PeriodSeconds: 3}
	for _, round := range []uint64{1, 1100, 1101, 1200, 1201, 1204, 1205} {
		signed := testAttestBeaconRound(t, round)
		file.Rounds = append(file.Rounds, struct {
			Round     uint64 `json:"round"`
			Signature string `json:"signature"`
		}{Round: round, Signature: hex.EncodeToString(signed.Signature)})
	}
	data, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// The committed test chain is what the seed makes, so a reader of the vectors reads what the tests sign.
func TestBeaconTestChainVectorsAreCurrent(t *testing.T) {
	path := filepath.Join(testAttestBeaconVectorDirectory, "test-chain.json")
	made := testAttestBeaconChainVectors(t)
	if os.Getenv(testAttestWriteVectorsEnvironment) != "" {
		if err := os.WriteFile(path, made, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (rewrite with %s=1)", err, testAttestWriteVectorsEnvironment)
	}
	if !bytes.Equal(committed, made) {
		t.Fatalf("%s differs from what the test chain's seed makes (rewrite with %s=1)", path, testAttestWriteVectorsEnvironment)
	}
}

// The beacon nonce is SHA-256 of the label, the round's 8 bytes and the signature, as nonces.json's independently
// computed vectors give it.
func TestBeaconNonceDerivation(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(testAttestBeaconVectorDirectory, "nonces.json"))
	if err != nil {
		t.Fatal(err)
	}
	vectors := &struct {
		Nonces []struct {
			Round     uint64 `json:"round"`
			Signature string `json:"signature"`
			Nonce     string `json:"nonce"`
		} `json:"nonces"`
	}{}
	if err := json.Unmarshal(data, vectors); err != nil || len(vectors.Nonces) == 0 {
		t.Fatalf("nonces.json: %v", err)
	}
	for _, vector := range vectors.Nonces {
		nonce := attestBeaconNonce(vector.Round, testAttestHex(t, vector.Signature))
		if hex.EncodeToString(nonce[:]) != vector.Nonce {
			t.Errorf("round %d: nonce %x", vector.Round, nonce)
		}
	}
}

// The test chain's rounds verify under its key and no other; a round produced up to five minutes before now passes
// and one a moment older does not; a round from the future, round 0, a short or changed signature: each refused.
func TestBeaconRoundSignatureVerifies(t *testing.T) {
	committed := &testAttestBeaconChainFile{}
	data, err := os.ReadFile(filepath.Join(testAttestBeaconVectorDirectory, "test-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, committed); err != nil {
		t.Fatal(err)
	}
	settings := testAttestBeaconSettings(t)
	beacon, err := NewAttestBeacon(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range committed.Rounds {
		if err := beacon.VerifySignature(&AttestBeaconRound{Round: vector.Round, Signature: testAttestHex(t, vector.Signature)}); err != nil {
			t.Errorf("round %d: %v", vector.Round, err)
		}
	}

	now := testAttestNow
	if testAttestBeaconRoundAt(now) != 1201 {
		t.Fatalf("round %d at now", testAttestBeaconRoundAt(now))
	}
	cases := []struct {
		round uint64
		pass  bool
	}{
		{round: 1201, pass: true},
		{round: 1200, pass: true},
		// produced exactly five minutes before now
		{round: 1101, pass: true},
		{round: 1100, pass: false},
		// 9 s ahead of the device's clock, inside its 10 s of skew
		{round: 1204, pass: true},
		{round: 1205, pass: false},
	}
	for _, c := range cases {
		round := testAttestBeaconRound(t, c.round)
		nonce, err := beacon.Verify(round, now)
		if c.pass != (err == nil) {
			t.Errorf("round %d: %v", c.round, err)
			continue
		}
		if c.pass && nonce != attestBeaconNonce(c.round, round.Signature) {
			t.Errorf("round %d: nonce %x", c.round, nonce)
		}
		if !c.pass && !errors.Is(err, ErrAttestBeacon) {
			t.Errorf("round %d: %v", c.round, err)
		}
	}

	// under another key: quicknet's own, which the defaults pin
	quicknet, err := NewAttestBeacon(DefaultAttestSettings())
	if err != nil {
		t.Fatal(err)
	}
	if err := quicknet.VerifySignature(testAttestBeaconRound(t, 1201)); !errors.Is(err, ErrAttestBeacon) {
		t.Fatalf("a test round under quicknet's key: %v", err)
	}
	changed := testAttestBeaconRound(t, 1201)
	changed.Signature[5] ^= 1
	another := testAttestBeaconRound(t, 1200)
	another.Round = 1201
	for _, round := range []*AttestBeaconRound{nil, {Round: 0, Signature: testAttestBeaconRound(t, 1).Signature}, {Round: 1201, Signature: changed.Signature[:47]}, changed, another} {
		if _, err := beacon.Verify(round, now); !errors.Is(err, ErrAttestBeacon) {
			t.Errorf("a refused round passed: %v", err)
		}
	}

	// a chain the settings do not pin
	for _, publicKey := range []string{"", "00", hex.EncodeToString(make([]byte, 96))} {
		unpinned := DefaultAttestSettings()
		unpinned.BeaconPublicKey = publicKey
		if _, err := NewAttestBeacon(unpinned); !errors.Is(err, ErrAttestBeacon) {
			t.Errorf("key %q: %v", publicKey, err)
		}
	}
}

// Beacon evidence passes only for an instance the device's own list of the chute names, since the broker's fetch
// names no chute; a beacon is never taken for an enclave, nor beside a nonce, nor past its age.
func TestBeaconEvidenceOnlyForListedInstances(t *testing.T) {
	world := newTestChutesWorld(t)
	settings := testAttestBeaconSettings(t)
	world.tdx.settings.BeaconPublicKey, world.tdx.settings.BeaconGenesisUnixSeconds = settings.BeaconPublicKey, settings.BeaconGenesisUnixSeconds
	round := testAttestBeaconRound(t, testAttestBeaconRoundAt(testAttestNow))
	nonce := attestBeaconNonce(round.Round, round.Signature)
	world.nonce = nonce[:]
	world.bodyNonce = hex.EncodeToString(nonce[:])
	world.tdx.serve()
	// the broker's one fetch for the instance, which names no chute
	entry, err := json.Marshal(world.entry())
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := ParseAttestChutesInstanceEvidence(entry, world.tdx.settings)
	if err != nil {
		t.Fatal(err)
	}
	verifier := world.verifier(nil)
	verify := func(expected *AttestExpected, scheme AttestScheme) (*AttestPass, error) {
		return verifier.Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: world.instanceId, Chutes: evidence}, scheme, expected)
	}
	expected := func() *AttestExpected {
		return &AttestExpected{Beacon: round, ListedInstanceIds: []string{"instance-0000", world.instanceId}, E2ePublicKey: world.e2eKey, Model: testChutesModel}
	}

	pass, err := verify(expected(), AttestSchemeChutesE2e)
	if err != nil {
		t.Fatal(err)
	}
	if pass.Result.GetProviderModelId() != testChutesChuteId {
		t.Fatalf("the pass %+v", pass.Result)
	}

	// the broker hands over an instance the device's own list does not name
	unlisted := expected()
	unlisted.ListedInstanceIds = []string{"instance-0000"}
	_, err = verify(unlisted, AttestSchemeChutesE2e)
	requireAttestChecks(t, err, AttestCheckInstance)

	// a beacon beside a nonce, for an enclave, or past its age
	both := expected()
	both.Nonce = nonce[:]
	_, err = verify(both, AttestSchemeChutesE2e)
	requireAttestChecks(t, err, AttestCheckNonce)
	world.tdx.provider.Schemes = append(world.tdx.provider.Schemes, ComputePolicySchemeEnclave)
	_, err = verify(expected(), AttestSchemeEnclave)
	requireAttestChecks(t, err, AttestCheckNonce)
	world.tdx.clock.Set(testAttestNow.Add(world.tdx.settings.BeaconMaxAge + time.Second))
	_, err = verify(expected(), AttestSchemeChutesE2e)
	requireAttestChecks(t, err, AttestCheckNonce)
}
