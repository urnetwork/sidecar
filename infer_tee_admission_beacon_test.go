//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The committed BLS signatures use a synthetic key and quicknet's signing
// convention. They exercise the same signature and time checks as the pin.
func testInferTeeBeaconRounds(t *testing.T, settings *AttestSettings) map[uint64]AttestBeaconRound {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testAttestBeaconVectorDirectory, "test-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture testAttestBeaconChainFile
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	settings.BeaconPublicKey = fixture.PublicKey
	settings.BeaconGenesisUnixSeconds = fixture.GenesisUnixSeconds
	settings.BeaconPeriod = time.Duration(fixture.PeriodSeconds) * time.Second
	rounds := make(map[uint64]AttestBeaconRound, len(fixture.Rounds))
	for _, sample := range fixture.Rounds {
		rounds[sample.Round] = AttestBeaconRound{Round: sample.Round, Signature: testAttestHex(t, sample.Signature)}
	}
	return rounds
}

func testInferTeeBeaconEntry(t *testing.T, world *testChutesWorld, id string, nonce []byte) map[string]any {
	t.Helper()
	instance := *world
	tdx := *world.tdx
	instance.tdx = &tdx
	instance.instanceId = id
	instance.nonce = nonce
	instance.bodyNonce = hex.EncodeToString(nonce)
	entry := instance.entry()
	if instance.leaf.key != testChutesRsaKey() {
		// The shared fixture signs with its fixed RSA key. Re-sign with
		// the alternate VM key when the test needs two distinct VMs.
		body, err := base64.StdEncoding.DecodeString(entry["attested_body"].(string))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(body)
		signature, err := instance.leaf.key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		entry["signature"] = base64.StdEncoding.EncodeToString(signature)
	}
	return entry
}

func testInferTeeBeaconRecord(t *testing.T, world *testChutesWorld, id string, round AttestBeaconRound, nonce []byte) inferTeeBeaconEvidence {
	t.Helper()
	if nonce == nil {
		beaconNonce := attestBeaconNonce(round.Round, round.Signature)
		nonce = beaconNonce[:]
	}
	document, err := json.Marshal(testInferTeeBeaconEntry(t, world, id, nonce))
	if err != nil {
		t.Fatal(err)
	}
	return inferTeeBeaconEvidence{InstanceId: id, Round: round, Document: document}
}

func testInferTeeBeaconAlternateVM(t *testing.T, world *testChutesWorld) *testChutesWorld {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, world.tdx.settings.ChutesRsaMinBitCount)
	if err != nil {
		t.Fatal(err)
	}
	alternate := *world
	alternate.leaf = newTestChutesPki(t, "alternate attestation service", key, world.root, false)
	alternate.reportSpki = alternate.leaf.certificate.RawSubjectPublicKeyInfo
	return &alternate
}

func TestInferTeeBeaconAdmissionSelectsCurrentBoundInstance(t *testing.T) {
	world, call, verifier, dialer := testInferTeeAdmissionWorld(t, []string{"instance-down"})
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	transport := world.tdx.provider.Transport
	if got := dialer.asked(); !slices.Equal(got, []string{transport.Evidence.Host + ":443"}) {
		t.Fatalf("device tunnel addressed %v", got)
	}
	record := testInferTeeBeaconRecord(t, world, world.instanceId, round, nil)
	alias := *admission
	prepared := testInferTeePrepared(world)
	invoke, err := alias.takeBeaconInvocation(ctx, prepared, []inferTeeBeaconEvidence{record}, http.MethodPost, transport.Invoke, transport.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	wantExpires := testAttestNow.Add(verifier.settings.BeaconMaxAge)
	if invoke == nil || invoke.instanceId != world.instanceId || invoke.nonce != prepared[0].Nonces[0] ||
		!bytes.Equal(invoke.publicKey, world.e2eKey) || !invoke.expires.Equal(wantExpires) ||
		invoke.attestation.GetProviderModelId() != testChutesChuteId {
		t.Fatal("the beacon invocation lost its bound key, nonce, model or signed round deadline")
	}
	if again, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); again != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("the device-nonce mode took an admission already used by beacon mode: %v", err)
	}
}

func TestInferTeeBeaconAdmissionRefusesInvalidEvidence(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	rounds := testInferTeeBeaconRounds(t, verifier.settings)
	mismatched := rounds[1200]
	mismatched.Round = 1201
	cases := []struct {
		name      string
		relayed   AttestBeaconRound
		signedFor AttestBeaconRound
		chainKey  string
		check     string
	}{
		{name: "mismatched round and signature", relayed: mismatched, signedFor: rounds[1201], check: AttestCheckNonce},
		{name: "wrong chain", relayed: rounds[1201], signedFor: rounds[1201], chainKey: DefaultAttestSettings().BeaconPublicKey, check: AttestCheckNonce},
		{name: "signed future round", relayed: rounds[1205], signedFor: rounds[1205], check: AttestCheckNonce},
		{name: "signed old round", relayed: rounds[1100], signedFor: rounds[1100], check: AttestCheckNonce},
		{name: "signed round at expiry", relayed: rounds[1101], signedFor: rounds[1101], check: "verified 0 of 1"},
		{name: "replayed document from another round", relayed: rounds[1201], signedFor: rounds[1200], check: AttestCheckBody},
		{name: "mixed device and beacon nonces", relayed: rounds[1201], check: AttestCheckBody},
	}
	// each case starts from the settings' chain key, as the test ends with it
	chainKey := verifier.settings.BeaconPublicKey
	t.Cleanup(func() { verifier.settings.BeaconPublicKey = chainKey })
	for _, test := range cases {
		verifier.settings.BeaconPublicKey = chainKey
		if test.chainKey != "" {
			verifier.settings.BeaconPublicKey = test.chainKey
		}
		ctx := context.Background()
		admission, err := beginInferTeeAdmission(ctx, call, verifier)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		var nonce []byte
		if test.signedFor.Round == 0 {
			nonce = admission.state.Load().nonce
		}
		record := testInferTeeBeaconRecord(t, world, world.instanceId, test.signedFor, nonce)
		record.Round = test.relayed
		transport := world.tdx.provider.Transport
		prepared := testInferTeePrepared(world)
		invoke, err := admission.takeBeaconInvocation(ctx, prepared, []inferTeeBeaconEvidence{record}, http.MethodPost, transport.Invoke, transport.Envelope)
		if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), test.check) {
			t.Fatalf("%s: invalid beacon evidence yielded an invocation or an unexpected check: %v", test.name, err)
		}
		if again, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); again != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Fatalf("%s: the admission fell back after invalid beacon evidence: %v", test.name, err)
		}
	}
}

func TestInferTeeBeaconAdmissionRequiresIndependentVMIdentity(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	foreign := testInferTeeBeaconAlternateVM(t, world)
	// The outer instance_id names a real member, while the valid quote and
	// signed body belong to another VM under the same trusted root.
	record := testInferTeeBeaconRecord(t, foreign, world.instanceId, round, nil)
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	transport := world.tdx.provider.Transport
	invoke, err := admission.takeBeaconInvocation(ctx, testInferTeePrepared(world), []inferTeeBeaconEvidence{record}, http.MethodPost, transport.Invoke, transport.Envelope)
	if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), AttestCheckInstance) {
		t.Fatalf("the device accepted other evidence under a listed instance id: %v", err)
	}
}

func TestInferTeeBeaconAdmissionRefusesUnavailableMember(t *testing.T) {
	const failedId = "instance-down"
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, []string{failedId})
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	prepared := testInferTeePrepared(world)
	prepared[0].InstanceId = failedId
	record := testInferTeeBeaconRecord(t, world, failedId, round, nil)
	transport := world.tdx.provider.Transport
	invoke, err := admission.takeBeaconInvocation(ctx, prepared, []inferTeeBeaconEvidence{record}, http.MethodPost, transport.Invoke, transport.Envelope)
	if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), "verified 0 of 2") {
		t.Fatalf("a signed broker record supplied the missing independent evidence: %v", err)
	}
}

func TestInferTeeBeaconAdmissionRefusesMissingEvidenceAndChangedKey(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	record := testInferTeeBeaconRecord(t, world, world.instanceId, round, nil)
	for _, test := range []struct {
		name      string
		records   []inferTeeBeaconEvidence
		changeKey bool
	}{
		{name: "explicit beacon mode without evidence"},
		{name: "duplicate beacon evidence", records: []inferTeeBeaconEvidence{record, record}},
		{name: "substituted envelope key", records: []inferTeeBeaconEvidence{record}, changeKey: true},
	} {
		ctx := context.Background()
		admission, err := beginInferTeeAdmission(ctx, call, verifier)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		prepared := testInferTeePrepared(world)
		if test.changeKey {
			prepared[0].E2ePublicKey[0] ^= 1
		}
		transport := world.tdx.provider.Transport
		invoke, err := admission.takeBeaconInvocation(ctx, prepared, test.records, http.MethodPost, transport.Invoke, transport.Envelope)
		if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Fatalf("%s: an incomplete or changed prepare received a beacon invocation: %v", test.name, err)
		}
		if again, err := admission.takeInvocation(ctx, testInferTeePrepared(world), http.MethodPost, transport.Invoke, transport.Envelope); again != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Fatalf("%s: the admission fell back to device-nonce mode: %v", test.name, err)
		}
	}
}

func TestInferTeeBeaconAdmissionRefusesRotatedEnvelopeKey(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	oldRecord := testInferTeeBeaconRecord(t, world, world.instanceId, round, nil)
	oldPrepared := testInferTeePrepared(world)

	// Keep the only listed instance and its VM signing certificate. The
	// device now reads fresh challenge evidence for its new envelope key.
	world.e2eKey = bytes.Clone(world.e2eKey)
	world.e2eKey[0] ^= 1
	world.reportE2eKey = world.e2eKey

	ctx := context.Background()
	transport := world.tdx.provider.Transport
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	invoke, err := admission.takeBeaconInvocation(ctx, oldPrepared, []inferTeeBeaconEvidence{oldRecord}, http.MethodPost, transport.Invoke, transport.Envelope)
	if invoke != nil || err == nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), AttestTeeCheckBinding) {
		t.Fatalf("a still-current round supplied the retired key of the only listed VM: %v", err)
	}

	admission, err = beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	currentRecord := testInferTeeBeaconRecord(t, world, world.instanceId, round, nil)
	invoke, err = admission.takeBeaconInvocation(ctx, testInferTeePrepared(world), []inferTeeBeaconEvidence{currentRecord}, http.MethodPost, transport.Invoke, transport.Envelope)
	if err != nil || invoke == nil || !bytes.Equal(invoke.publicKey, world.e2eKey) {
		t.Fatalf("the device did not admit the new key that both proofs bind: %v", err)
	}
}

func TestInferTeeBeaconAdmissionCountsDistinctBoundKeys(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	sharedVM := *world
	sharedVM.e2eKey = bytes.Clone(world.e2eKey)
	sharedVM.e2eKey[0] ^= 1
	sharedVM.reportE2eKey = sharedVM.e2eKey
	sharedEnvelopeKey := testInferTeeBeaconAlternateVM(t, world)
	for _, test := range []struct {
		name  string
		other *testChutesWorld
	}{
		{name: "shared VM key", other: &sharedVM},
		{name: "shared envelope key", other: sharedEnvelopeKey},
	} {
		const otherId = "instance-alias"
		const failedId = "instance-down"
		verifier.dialer = newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			nonce, err := hex.DecodeString(request.URL.Query().Get("nonce"))
			if err != nil || len(nonce) != 32 {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			err = json.NewEncoder(writer).Encode(map[string]any{
				"evidence": []any{
					testInferTeeBeaconEntry(t, world, world.instanceId, nonce),
					testInferTeeBeaconEntry(t, test.other, otherId, nonce),
				},
				"failed_instance_ids": []string{failedId},
			})
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
		}))
		ctx := context.Background()
		admission, err := beginInferTeeAdmission(ctx, call, verifier)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		prepared := append(testInferTeePrepared(world),
			inferTeePreparedInstance{InstanceId: otherId, E2ePublicKey: test.other.e2eKey, Nonces: []string{"other-invoke-nonce"}},
		)
		records := []inferTeeBeaconEvidence{
			testInferTeeBeaconRecord(t, world, world.instanceId, round, nil),
			testInferTeeBeaconRecord(t, test.other, otherId, round, nil),
		}
		transport := world.tdx.provider.Transport
		invoke, err := admission.takeBeaconInvocation(ctx, prepared, records, http.MethodPost, transport.Invoke, transport.Envelope)
		if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), "verified 1 of 3") {
			t.Fatalf("%s: an alias or the failed row changed the verified coverage: %v", test.name, err)
		}
	}
}

func TestInferTeeBeaconAdmissionRefusesRoundExpiredAtHandoff(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	round := testInferTeeBeaconRounds(t, verifier.settings)[1201]
	record := testInferTeeBeaconRecord(t, world, world.instanceId, round, nil)
	relay, err := ParseAttestChutesInstanceEvidence(record.Document, verifier.settings)
	if err != nil {
		t.Fatal(err)
	}
	relayDigest := sha256.Sum256(relay.Instance(world.instanceId).AttestedBody)
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	scoped := admission.state.Load().verifier
	readPolicy := scoped.policy
	key := sha256.Sum256(world.e2eKey)
	expires := testAttestNow.Add(verifier.settings.BeaconMaxAge)
	verified := false
	scoped.policy = func() (*ComputePolicy, error) {
		policy, err := readPolicy()
		if policy != nil {
			pass := scoped.Passes().Get(call.Entry.Provider, world.instanceId, key, policy.Version)
			if pass != nil && bytes.Equal(pass.Result.GetEvidenceSha256(), relayDigest[:]) {
				verified = true
				world.tdx.clock.Set(expires)
			}
		}
		return policy, err
	}
	transport := world.tdx.provider.Transport
	invoke, err := admission.takeBeaconInvocation(ctx, testInferTeePrepared(world), []inferTeeBeaconEvidence{record}, http.MethodPost, transport.Invoke, transport.Envelope)
	if !verified || invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("a round that expired at handoff yielded an invocation or failed earlier: %v", err)
	}
}

// Prepare's wire answer reads as the broker's route gave it: the authority it names, the nonces' lifetime counted from
// the answer's arrival, and each instance's id, key, nonces and load hint, copied. An authority this device does not
// take, a zero lifetime and a zero arrival read as none, and a lifetime past what a Duration holds stays after the
// arrival. Relayed beacon evidence reads as given, copied.
func TestInferTeePrepareAnswerOfReadsTheWire(t *testing.T) {
	if inferTeePrepareAnswerOf(nil, testAttestNow) != nil {
		t.Fatal("no wire answer read as an answer")
	}
	key := []byte{1, 2, 3}
	wire := &protocol.InferPrepareAnswer{
		NonceLifetimeMs: 90_000,
		NonceAuthority:  protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE,
		Instances: []*protocol.InferPreparedInstance{
			{InstanceId: "instance-a1", E2EPublicKey: key, Nonces: []string{"nonce-1", "nonce-2"}, LoadHintMilli: 1500},
			{InstanceId: "instance-a2", E2EPublicKey: []byte{4}, Nonces: []string{"nonce-3"}},
		},
	}
	relayed := &protocol.InferBeaconEvidence{InstanceId: "instance-a1", Round: 1201, RoundSignature: []byte{5, 6}, Document: []byte("evidence")}
	answer := inferTeePrepareAnswerOf(wire, testAttestNow)
	if answer.NonceAuthority != inferTeeNonceAuthorityDevice || !answer.NoncesExpire.Equal(testAttestNow.Add(90*time.Second)) ||
		len(answer.Beacon) != 0 || len(answer.Instances) != 2 {
		t.Fatalf("read %+v", answer)
	}
	first, second := answer.Instances[0], answer.Instances[1]
	if first.InstanceId != "instance-a1" || !bytes.Equal(first.E2ePublicKey, []byte{1, 2, 3}) ||
		!slices.Equal(first.Nonces, []string{"nonce-1", "nonce-2"}) || first.LoadHint != 1.5 {
		t.Fatalf("read the first instance as %+v", first)
	}
	if second.InstanceId != "instance-a2" || second.LoadHint != 0 || !slices.Equal(second.Nonces, []string{"nonce-3"}) {
		t.Fatalf("read the second instance as %+v", second)
	}
	key[0] = 9
	wire.Instances[0].Nonces[0] = "changed"
	if first.E2ePublicKey[0] != 1 || first.Nonces[0] != "nonce-1" {
		t.Fatal("the answer shares the wire's key or nonces")
	}

	wire.NonceAuthority = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON
	if read := inferTeePrepareAnswerOf(wire, testAttestNow); read.NonceAuthority != inferTeeNonceAuthorityBeacon || len(read.Beacon) != 0 {
		t.Fatalf("the beacon authority read as %q with %d records", read.NonceAuthority, len(read.Beacon))
	}
	wire.BeaconEvidence = []*protocol.InferBeaconEvidence{relayed}
	read := inferTeePrepareAnswerOf(wire, testAttestNow)
	relayed.RoundSignature[0], relayed.Document[0] = 0, 0
	if len(read.Beacon) != 1 || read.Beacon[0].InstanceId != "instance-a1" || read.Beacon[0].Round.Round != 1201 ||
		!bytes.Equal(read.Beacon[0].Round.Signature, []byte{5, 6}) || string(read.Beacon[0].Document) != "evidence" {
		t.Fatalf("the beacon evidence read as %+v", read.Beacon)
	}
	wire.BeaconEvidence = nil
	for _, authority := range []protocol.InferNonceAuthority{protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_UNSPECIFIED, 7} {
		wire.NonceAuthority = authority
		if read := inferTeePrepareAnswerOf(wire, testAttestNow); read.NonceAuthority != "" {
			t.Fatalf("the wire's authority %d read as %q", authority, read.NonceAuthority)
		}
	}

	wire.NonceLifetimeMs = 0
	if read := inferTeePrepareAnswerOf(wire, testAttestNow); !read.NoncesExpire.IsZero() {
		t.Fatalf("a zero lifetime read as %v", read.NoncesExpire)
	}
	wire.NonceLifetimeMs = 1
	if read := inferTeePrepareAnswerOf(wire, time.Time{}); !read.NoncesExpire.IsZero() {
		t.Fatalf("an answer with no arrival read a lifetime to %v", read.NoncesExpire)
	}
	wire.NonceLifetimeMs = math.MaxUint64
	if read := inferTeePrepareAnswerOf(wire, testAttestNow); !testAttestNow.Before(read.NoncesExpire) {
		t.Fatalf("the longest lifetime read as %v", read.NoncesExpire)
	}
}
