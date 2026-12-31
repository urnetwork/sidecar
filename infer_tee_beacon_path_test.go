//go:build !ios_extension && !sidecar_http && !js

// The TEE path's beacon nonces through its normal entry, the router (DESIGN-COMPUTE §5.6; infer_tee_admission_beacon.go,
// infer_tee_nonce_store.go), over the real verifier: the committed test chain's vectors pinned (a synthetic key under
// quicknet's signing convention, round 1201 produced at the test clock's now), each synthetic instance on a VM key of
// its own, and the broker fake answering prepare under the beacon authority with its fetch of each prepared instance's
// evidence for the relayed round's nonce. A call serves under both nonces, and the device's record spends the
// provider's nonce; each way the round, the relay, prepare's answer, the deadlines or the nonce's one use can fail
// refuses tee_unverified with nothing sealed or sent.

package sidecar

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The VM keys of the beacon world's instances, one per instance its providers serve: generated once, as each costs a
// test a good part of a second.
var testTeeBeaconVmKeys = sync.OnceValue(func() []*rsa.PrivateKey {
	keys := []*rsa.PrivateKey{}
	for range 5 {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		keys = append(keys, key)
	}
	return keys
})

// The TEE path world under beacon nonces.
type testTeeBeaconWorld struct {
	*testTeePathWorld
	// the test chain's committed rounds, by number
	rounds map[uint64]AttestBeaconRound
	// each instance's VM certificate under the world's VM root, by instance id
	vms map[string]*testChutesPki
	// the chute that each instance runs, by instance id
	chuteIds map[string]string
	// the store the path's nonce record lives in
	store SidecarStore

	stateLock sync.Mutex
	// the round the broker relays; nil relays none, and prepare answers under the device's own nonce authority
	relayRound *AttestBeaconRound
	// where set, rewrites the relayed answer last
	rewrite func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer
	// the documents the last prepare relayed, by instance id
	relayed map[string][]byte
}

// A beacon world whose nonce record is on store, a fresh test network's where nil, with change made to the path world
// before its policy is signed. Its broker relays round 1201.
func newTestTeeBeaconWorld(t *testing.T, store SidecarStore, change func(world *testTeePathWorld)) *testTeeBeaconWorld {
	t.Helper()
	if store == nil {
		store = testInferTeeNonceSidecarStore(t)
	}
	beacon := &testTeeBeaconWorld{vms: map[string]*testChutesPki{}, chuteIds: map[string]string{}, store: store}
	beacon.testTeePathWorld = newTestTeePathWorld(t, func(world *testTeePathWorld) {
		beacon.rounds = testInferTeeBeaconRounds(t, world.chutes.tdx.settings)
		keys := testTeeBeaconVmKeys()
		for _, provider := range world.providers {
			for _, instance := range provider.instances {
				beacon.vms[instance.id] = newTestChutesPki(t, "attestation-service", keys[len(beacon.vms)], world.chutes.root, false)
				beacon.chuteIds[instance.id] = provider.modelId
			}
		}
		world.evidenceEntry = func(provider *testTeeProvider, instance *testTeeInstance, nonce []byte) map[string]any {
			return beacon.entry(instance.id, beacon.vms[instance.id], instance.publicKey(), nonce)
		}
		world.nonces = testInferTeeNonceStore(t, world.settings.Tee, store)
		if change != nil {
			change(world)
		}
	})
	beacon.relayAt(1201)
	beacon.broker.answer = beacon.relay
	return beacon
}

// An evidence entry for instanceId signed by vm, binding key and nonce: the device's own read under the device's nonce,
// or the broker's beacon fetch under a round's.
func (self *testTeeBeaconWorld) entry(instanceId string, vm *testChutesPki, key []byte, nonce []byte) map[string]any {
	platform := *self.chutes
	platform.leaf = vm
	platform.reportSpki = vm.certificate.RawSubjectPublicKeyInfo
	platform.e2eKey = key
	platform.reportE2eKey = key
	platform.chuteId = self.chuteIds[instanceId]
	return testInferTeeBeaconEntry(self.t, &platform, instanceId, nonce)
}

// Instance's evidence for round's nonce, as the broker's fetch relays it.
func (self *testTeeBeaconWorld) document(instance *testTeeInstance, round AttestBeaconRound) []byte {
	return self.documentOf(instance.id, self.vms[instance.id], instance.publicKey(), round)
}

// An evidence document for instanceId signed by vm, binding key and round's nonce.
func (self *testTeeBeaconWorld) documentOf(instanceId string, vm *testChutesPki, key []byte, round AttestBeaconRound) []byte {
	nonce := attestBeaconNonce(round.Round, round.Signature)
	document, err := json.Marshal(self.entry(instanceId, vm, key, nonce[:]))
	if err != nil {
		self.t.Error(err)
	}
	return document
}

// Relays the committed round number from the next prepare on.
func (self *testTeeBeaconWorld) relayAt(number uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	round := self.rounds[number]
	self.relayRound = &round
}

// Relays no round from the next prepare on: prepare answers under the device's own nonce authority.
func (self *testTeeBeaconWorld) relayNone() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.relayRound = nil
}

// Rewrites each relayed answer last, from the next prepare on; nil rewrites none.
func (self *testTeeBeaconWorld) rewriteWith(rewrite func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rewrite = rewrite
}

// The document the last prepare relayed for instanceId.
func (self *testTeeBeaconWorld) relayedDocument(instanceId string) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.relayed[instanceId]
}

// See testTeeBroker.answer: prepare's answer under the beacon authority, with the broker's fetch of each prepared
// instance's evidence for the relayed round's nonce, or under the device's own where the world relays no round.
func (self *testTeeBeaconWorld) relay(request *inferTeePrepareRequest, answer *inferTeePrepareAnswer) (*inferTeePrepareAnswer, error) {
	self.stateLock.Lock()
	round, rewrite := self.relayRound, self.rewrite
	self.stateLock.Unlock()
	provider := self.provider(request.Provider)
	if provider == nil {
		return nil, errors.New("prepare for a provider the world does not serve")
	}
	if round != nil {
		answer.NonceAuthority = inferTeeNonceAuthorityBeacon
		for _, prepared := range answer.Instances {
			instance := provider.instance(prepared.InstanceId)
			if instance == nil {
				return nil, errors.New("prepare named an instance the provider does not serve")
			}
			answer.Beacon = append(answer.Beacon, inferTeeBeaconEvidence{
				InstanceId: instance.id, Round: *round, Document: self.document(instance, *round),
			})
		}
	}
	if rewrite != nil {
		answer = rewrite(answer)
	}
	relayed := map[string][]byte{}
	if answer != nil {
		for _, record := range answer.Beacon {
			relayed[record.InstanceId] = record.Document
		}
	}
	self.stateLock.Lock()
	self.relayed = relayed
	self.stateLock.Unlock()
	return answer, nil
}

// Fails unless the call ended tee_unverified with message holding want, having sent nothing past the prepare.
func (self *testTeeBeaconWorld) requireRefused(t *testing.T, why string, events []*InferEvent, err error, want string) {
	t.Helper()
	var refused *InferError
	if !errors.As(err, &refused) || refused.Code != InferErrorTeeUnverified {
		t.Fatalf("%s: wanted tee_unverified, got %v", why, err)
	}
	if !strings.Contains(refused.Message, want) {
		t.Fatalf("%s: refused with %q, want %q", why, refused.Message, want)
	}
	self.requireNothingSent(t, events)
}

// A TEE model's call through the router under a beacon nonce: the device reads its own evidence over its own TLS under
// its own challenge, prepare relays the broker's fetch of each instance's evidence for round 1201's nonce, and the
// device verifies both, each instance on a VM key of its own, before it seals to the chosen instance. The attestation
// it shows is the relayed evidence's for the instance and key it sealed to, the call spends the provider's nonce in the
// device's record, and the answer opens. Rounds 1200 and 1204 (9 s ahead, inside BeaconFutureSkew) serve the same way,
// and so does a call under the device's own nonce authority on the same path.
func TestTeePathServesUnderABeaconNonceThroughTheRouter(t *testing.T) {
	world := newTestTeeBeaconWorld(t, nil, nil)
	provider := world.provider("teeone")
	for _, number := range []uint64{1201, 1200, 1204} {
		world.relayAt(number)
		_, before := world.broker.asked()
		events, err := world.infer(t, "teeone")
		if err != nil {
			t.Fatalf("round %d: %v", number, err)
		}
		attestations := testTeeEventsOf(events, InferEventAttestation)
		texts := testTeeEventsOf(events, InferEventText)
		if len(attestations) != 1 || len(texts) == 0 || slices.Index(events, attestations[0]) > slices.Index(events, texts[0]) {
			t.Fatalf("round %d: the attestation did not come once, before the first token", number)
		}
		answer := ""
		for _, text := range texts {
			answer += text.Text
		}
		if answer != strings.Join(provider.answer, "") {
			t.Fatalf("round %d: answered %q", number, answer)
		}
		_, invokes := world.broker.asked()
		if len(invokes) != len(before)+1 {
			t.Fatalf("round %d: %d invokes", number, len(invokes)-len(before))
		}
		invoke := invokes[len(invokes)-1]
		instance := provider.instance(invoke.InstanceId)
		if instance == nil {
			t.Fatalf("round %d: the call went to an instance the provider does not list", number)
		}
		relayed, err := ParseAttestChutesInstanceEvidence(world.relayedDocument(invoke.InstanceId), world.chutes.tdx.settings)
		if err != nil {
			t.Fatal(err)
		}
		bodySha256 := sha256.Sum256(relayed.Instance(invoke.InstanceId).AttestedBody)
		key := sha256.Sum256(instance.publicKey())
		attest := attestations[0].Attest
		if attest.GetProvider() != "teeone" || attest.GetProviderModelId() != provider.modelId || attest.GetInstanceId() != invoke.InstanceId ||
			!bytes.Equal(attest.GetKeySha256(), key[:]) || !bytes.Equal(attest.GetEvidenceSha256(), bodySha256[:]) ||
			attest.GetPolicyVersion() != world.policy.Version {
			t.Fatalf("round %d: the attestation is not the relayed evidence's for the instance and key sealed to", number)
		}
		if invoke.Method != http.MethodPost || invoke.Route != provider.transport.Invoke || invoke.ProviderModelId != provider.modelId {
			t.Fatalf("round %d: the invoke did not take the signed route", number)
		}
		if instance.useNonce(invoke.Nonce) {
			t.Fatalf("round %d: the call's nonce was not prepare's for the chosen instance, or was not used", number)
		}
		spent := &inferTeeNonceUse{Provider: "teeone", InstanceId: invoke.InstanceId, Nonce: invoke.Nonce, Expires: testAttestNow.Add(time.Minute)}
		testInferTeeRefusalOf(t, world.nonces.Consume(spent, testAttestNow), SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
	}

	// the device's own nonce authority on the same path: prepare relays nothing, and the device's challenge alone serves
	world.relayNone()
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatalf("the device's own nonce authority: %v", err)
	}
	if relayed := world.relayedDocument("instance-a1"); relayed != nil {
		t.Fatal("prepare relayed beacon evidence under the device's own nonce authority")
	}
	if asked := world.dialer.asked(); len(asked) != 4 || slices.ContainsFunc(asked, func(address string) bool { return address != "evidence.teeone.test:443" }) {
		t.Fatalf("the device's own TLS addressed %v", asked)
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
}

// A relayed round that the pinned chain does not verify, or whose time is past BeaconMaxAge or more than
// BeaconFutureSkew ahead, or whose deadline is now, admits no instance: nothing is sealed or sent, and no nonce is spent.
func TestTeePathRefusesARelayedRoundThatDoesNotVerify(t *testing.T) {
	for _, test := range []struct {
		why    string
		before func(world *testTeeBeaconWorld)
		want   string
	}{
		{why: "a chain key other than the pinned one's", before: func(world *testTeeBeaconWorld) {
			world.chutes.tdx.settings.BeaconPublicKey = DefaultAttestSettings().BeaconPublicKey
		}, want: "verified 0 of 3 independently listed TEE instances, need 2 (" + AttestCheckNonce},
		{why: "a round relayed with another round's signature", before: func(world *testTeeBeaconWorld) {
			other := world.rounds[1200].Signature
			world.rewriteWith(func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
				for i := range answer.Beacon {
					answer.Beacon[i].Round.Signature = other
				}
				return answer
			})
		}, want: "(" + AttestCheckNonce},
		{why: "a round past BeaconMaxAge", before: func(world *testTeeBeaconWorld) { world.relayAt(1100) },
			want: "(" + AttestCheckNonce},
		{why: "a round past BeaconFutureSkew", before: func(world *testTeeBeaconWorld) { world.relayAt(1205) },
			want: "(" + AttestCheckNonce},
		{why: "a round whose deadline is now", before: func(world *testTeeBeaconWorld) { world.relayAt(1101) },
			want: "verified 0 of 3 independently listed TEE instances, need 2"},
	} {
		world := newTestTeeBeaconWorld(t, nil, nil)
		test.before(world)
		events, err := world.infer(t, "teeone")
		world.requireRefused(t, test.why, events, err, test.want)
		if _, err := world.store.Open(inferTeeNonceStoreFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
			t.Fatalf("%s: a refused call spent a nonce: %v", test.why, err)
		}
	}
}

// Relayed evidence counts only for the instance, key and round it binds: a document bound to another round's nonce,
// another instance's document, another VM's document relabelled with a listed instance's id, a document binding a key
// prepare did not give, and evidence for too few instances each leave the call short of half the list.
func TestTeePathRefusesRelayedEvidenceNotBoundToItsInstance(t *testing.T) {
	for _, test := range []struct {
		why     string
		rewrite func(world *testTeeBeaconWorld, answer *inferTeePrepareAnswer)
		want    string
	}{
		{why: "documents bound to round 1200's nonce, relayed as 1201", rewrite: func(world *testTeeBeaconWorld, answer *inferTeePrepareAnswer) {
			for i, record := range answer.Beacon {
				answer.Beacon[i].Document = world.document(world.provider("teeone").instance(record.InstanceId), world.rounds[1200])
			}
		}, want: AttestCheckBody},
		{why: "two instances' documents swapped", rewrite: func(world *testTeeBeaconWorld, answer *inferTeePrepareAnswer) {
			answer.Beacon[0].Document, answer.Beacon[1].Document = answer.Beacon[1].Document, answer.Beacon[0].Document
		}, want: "verified 1 of 3 independently listed TEE instances, need 2 (" + AttestCheckInstance},
		{why: "other VMs' documents under listed ids", rewrite: func(world *testTeeBeaconWorld, answer *inferTeePrepareAnswer) {
			for i, record := range answer.Beacon[:2] {
				other := answer.Beacon[(i+1)%2].InstanceId
				instance := world.provider("teeone").instance(record.InstanceId)
				answer.Beacon[i].Document = world.documentOf(record.InstanceId, world.vms[other], instance.publicKey(), record.Round)
			}
		}, want: "verified 1 of 3 independently listed TEE instances, need 2 (" + AttestCheckInstance},
		{why: "documents binding keys prepare did not give", rewrite: func(world *testTeeBeaconWorld, answer *inferTeePrepareAnswer) {
			for i, record := range answer.Beacon {
				other, err := mlkem.GenerateKey768()
				if err != nil {
					world.t.Error(err)
					return
				}
				answer.Beacon[i].Document = world.documentOf(record.InstanceId, world.vms[record.InstanceId], other.EncapsulationKey().Bytes(), record.Round)
			}
		}, want: AttestTeeCheckBinding},
		{why: "beacon evidence for one instance of three", rewrite: func(world *testTeeBeaconWorld, answer *inferTeePrepareAnswer) {
			answer.Beacon = answer.Beacon[:1]
		}, want: "verified 1 of 3 independently listed TEE instances, need 2 (" + AttestCheckInstance},
	} {
		world := newTestTeeBeaconWorld(t, nil, nil)
		world.rewriteWith(func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			test.rewrite(world, answer)
			return answer
		})
		events, err := world.infer(t, "teeone")
		world.requireRefused(t, test.why, events, err, test.want)
	}
}

// Prepare's answer must name the nonce authority its evidence answers to and the lifetime of its nonces, relay beacon
// evidence under the beacon authority alone, and relay each instance's once: an answer that breaks one refuses as
// prepare's, the admission spent, so no refusal falls back to the other authority.
func TestTeePathRefusesAPrepareAnswerOfNoAuthority(t *testing.T) {
	for _, test := range []struct {
		why     string
		rewrite func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer
		want    string
		class   string
	}{
		{why: "no answer", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer { return nil },
			want: "prepare gave no answer", class: "prepare"},
		{why: "no nonce lifetime", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.NoncesExpire = time.Time{}
			return answer
		}, want: "prepare gave no lifetime for its one-use nonces", class: "prepare"},
		{why: "no authority", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.NonceAuthority = ""
			return answer
		}, want: "prepare names no nonce authority this device takes", class: "prepare"},
		{why: "an authority of no device's", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.NonceAuthority = "provider"
			return answer
		}, want: "prepare names no nonce authority this device takes", class: "prepare"},
		{why: "beacon evidence under the device's authority", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.NonceAuthority = inferTeeNonceAuthorityDevice
			return answer
		}, want: "prepare relays beacon evidence under the device's own nonce authority", class: "prepare"},
		{why: "the beacon authority with no evidence", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.Beacon = nil
			return answer
		}, want: "prepare has no bounded, fresh beacon evidence", class: "prepare"},
		{why: "an instance's evidence twice", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.Beacon = append(answer.Beacon, answer.Beacon[0])
			return answer
		}, want: "prepare repeats an instance's beacon evidence", class: "prepare"},
		{why: "nonces past their lifetime", rewrite: func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			answer.NoncesExpire = testAttestNow
			return answer
		}, want: "prepare's one-use nonces expired before the device verified them", class: "expired"},
	} {
		log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
		world := newTestTeeBeaconWorld(t, nil, func(world *testTeePathWorld) {
			world.supportLog = log
		})
		world.rewriteWith(test.rewrite)
		events, err := world.infer(t, "teeone")
		world.requireRefused(t, test.why, events, err, test.want)
		if codes := testTeeSupportLogCodes(t, log); !slices.Equal(codes, []string{"tee_refused " + test.class}) {
			t.Fatalf("%s: the support log holds %q", test.why, codes)
		}
	}
}

// The handoff holds the call to the first of its deadlines at the send too: at the relayed round's (its time plus
// BeaconMaxAge) or at the end of the lifetime prepare relayed for its nonces, a call admitted a moment before refuses
// before anything is sealed, and spends no nonce; a millisecond before either, the same call serves.
func TestTeePathRefusesABeaconCallPastItsDeadlineAtTheSend(t *testing.T) {
	for _, test := range []struct {
		why string
		// the broker's nonce lifetime, the default where zero
		noncesLifetime time.Duration
		// the deadline
		at func(world *testTeeBeaconWorld) time.Time
	}{
		{why: "the round's deadline", at: func(world *testTeeBeaconWorld) time.Time {
			return testAttestNow.Add(world.chutes.tdx.settings.BeaconMaxAge)
		}},
		{why: "the nonces' lifetime", noncesLifetime: time.Minute, at: func(world *testTeeBeaconWorld) time.Time {
			return testAttestNow.Add(time.Minute)
		}},
	} {
		for _, early := range []time.Duration{time.Millisecond, 0} {
			log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
			world := newTestTeeBeaconWorld(t, nil, func(world *testTeePathWorld) {
				world.supportLog = log
				world.broker.noncesLifetime = test.noncesLifetime
			})
			at := test.at(world).Add(-early)
			// the plan asks the gate first, the send next
			world.pathGate.onAsk = func(asked int) {
				if asked == 2 {
					world.chutes.tdx.clock.Set(at)
				}
			}
			events, err := world.infer(t, "teeone")
			if 0 < early {
				if err != nil {
					t.Fatalf("%s: a send %v before it: %v", test.why, early, err)
				}
				continue
			}
			world.requireRefused(t, test.why, events, err, "the TEE selection expired before sealing")
			if codes := testTeeSupportLogCodes(t, log); !slices.Equal(codes, []string{"tee_refused expired"}) {
				t.Fatalf("%s: the support log holds %q", test.why, codes)
			}
			if _, err := world.store.Open(inferTeeNonceStoreFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
				t.Fatalf("%s: a call refused at the send spent a nonce: %v", test.why, err)
			}
		}
	}
}

// A provider nonce the device has sealed under is never sealed under again: a broker that relays it once more refuses
// at the send, before anything is sealed, and so does a new path on the same device after the instance restarts. The
// path then serves the next fresh nonce.
func TestTeePathRefusesAReplayedNonceAcrossARestart(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	first := newTestTeeBeaconWorld(t, storeOf(t, instance, testNetworkId, inferTeeNonceStoreClass), nil)
	// instance-b1 alone covers half of teetwo's list, so every call goes to it
	first.broker.keep = 1
	if _, err := first.infer(t, "teetwo"); err != nil {
		t.Fatal(err)
	}
	_, invokes := first.broker.asked()
	if len(invokes) != 1 || invokes[0].InstanceId != "instance-b1" {
		t.Fatalf("the first call's invokes: %d", len(invokes))
	}
	spent := invokes[0].Nonce
	replay := func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
		answer.Instances[0].Nonces = []string{spent}
		return answer
	}
	first.rewriteWith(replay)
	_, err := first.infer(t, "teetwo")
	var refused *InferError
	if !errors.As(err, &refused) || refused.Code != InferErrorTeeUnverified || !strings.Contains(refused.Message, "already spent") {
		t.Fatalf("a replayed nonce: %v", err)
	}
	if _, invokes := first.broker.asked(); len(invokes) != 1 {
		t.Fatal("a replayed nonce was sent")
	}

	instance.Close()
	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	second := newTestTeeBeaconWorld(t, storeOf(t, reopened, testNetworkId, inferTeeNonceStoreClass), nil)
	second.broker.keep = 1
	second.rewriteWith(replay)
	events, err := second.infer(t, "teetwo")
	second.requireRefused(t, "a nonce replayed after a restart", events, err, "already spent")
	second.rewriteWith(nil)
	if _, err := second.infer(t, "teetwo"); err != nil {
		t.Fatalf("a fresh nonce after a refused replay: %v", err)
	}
}

// Prepare's answer as the broker's TEE route carries it (protocol.InferPrepareAnswer, encoded and read back,
// inferTeePrepareAnswerOf) through the router. Under the device's own authority, with the route's lifetime or one past
// what a Duration holds, the call serves and spends its nonce. A send at the end of the wire's lifetime refuses, and so
// do a wire answer naming the beacon authority (the wire relays no beacon evidence), one naming none and one with no
// lifetime, each with nothing sealed or sent and no nonce spent.
func TestTeePathTakesPrepareAnswerAsTheWireCarriesIt(t *testing.T) {
	overWire := func(world *testTeeBeaconWorld, change func(wire *protocol.InferPrepareAnswer)) {
		world.relayNone()
		world.rewriteWith(func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			now := world.chutes.tdx.clock.Now()
			wire := &protocol.InferPrepareAnswer{
				NonceLifetimeMs: uint64(answer.NoncesExpire.Sub(now) / time.Millisecond),
				NonceAuthority:  protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE,
			}
			for _, instance := range answer.Instances {
				wire.Instances = append(wire.Instances, &protocol.InferPreparedInstance{
					InstanceId: instance.InstanceId, E2EPublicKey: instance.E2ePublicKey, Nonces: instance.Nonces,
					LoadHintMilli: uint32(math.Round(instance.LoadHint * inferTeeLoadHintMilli)),
				})
			}
			if change != nil {
				change(wire)
			}
			data, err := proto.Marshal(wire)
			if err != nil {
				world.t.Error(err)
				return nil
			}
			read := &protocol.InferPrepareAnswer{}
			if err := proto.Unmarshal(data, read); err != nil {
				world.t.Error(err)
				return nil
			}
			return inferTeePrepareAnswerOf(read, now)
		})
	}

	for _, test := range []struct {
		why    string
		change func(wire *protocol.InferPrepareAnswer)
	}{
		{why: "the route's lifetime"},
		{why: "a lifetime past what a Duration holds", change: func(wire *protocol.InferPrepareAnswer) {
			wire.NonceLifetimeMs = math.MaxUint64
		}},
	} {
		world := newTestTeeBeaconWorld(t, nil, nil)
		overWire(world, test.change)
		if _, err := world.infer(t, "teeone"); err != nil {
			t.Fatalf("%s: %v", test.why, err)
		}
		_, invokes := world.broker.asked()
		if len(invokes) != 1 || world.relayedDocument(invokes[0].InstanceId) != nil {
			t.Fatalf("%s: %d invokes, or beacon evidence relayed", test.why, len(invokes))
		}
		spent := &inferTeeNonceUse{Provider: "teeone", InstanceId: invokes[0].InstanceId, Nonce: invokes[0].Nonce, Expires: testAttestNow.Add(time.Minute)}
		testInferTeeRefusalOf(t, world.nonces.Consume(spent, testAttestNow), SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
	}

	world := newTestTeeBeaconWorld(t, nil, nil)
	overWire(world, func(wire *protocol.InferPrepareAnswer) { wire.NonceLifetimeMs = uint64(time.Minute / time.Millisecond) })
	// the plan asks the gate first, the send next
	world.pathGate.onAsk = func(asked int) {
		if asked == 2 {
			world.chutes.tdx.clock.Set(testAttestNow.Add(time.Minute))
		}
	}
	events, err := world.infer(t, "teeone")
	world.requireRefused(t, "a send at the end of the wire's lifetime", events, err, "the TEE selection expired before sealing")
	if _, err := world.store.Open(inferTeeNonceStoreFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("a send at the end of the wire's lifetime spent a nonce: %v", err)
	}

	for _, test := range []struct {
		why    string
		change func(wire *protocol.InferPrepareAnswer)
		want   string
	}{
		{why: "the beacon authority, which the wire relays no evidence for", change: func(wire *protocol.InferPrepareAnswer) {
			wire.NonceAuthority = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON
		}, want: "prepare has no bounded, fresh beacon evidence"},
		{why: "no authority", change: func(wire *protocol.InferPrepareAnswer) {
			wire.NonceAuthority = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_UNSPECIFIED
		}, want: "prepare names no nonce authority this device takes"},
		{why: "no lifetime", change: func(wire *protocol.InferPrepareAnswer) {
			wire.NonceLifetimeMs = 0
		}, want: "prepare gave no lifetime for its one-use nonces"},
	} {
		world := newTestTeeBeaconWorld(t, nil, nil)
		overWire(world, test.change)
		events, err := world.infer(t, "teeone")
		world.requireRefused(t, test.why, events, err, test.want)
		if _, err := world.store.Open(inferTeeNonceStoreFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
			t.Fatalf("%s: a refused call spent a nonce: %v", test.why, err)
		}
	}
}
