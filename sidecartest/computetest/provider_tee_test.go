//go:build sidecar_testhooks && !js

package computetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Chutes stand-in, a second TEE provider and the evidence they stand on, one network over them, and the product's
// verifier under a policy that pins both.
type testTeeProviderWorld struct {
	t        *testing.T
	clock    *sidecartest.FakeClock
	tee      *FakeTeeEvidence
	chutes   *FakeTeeService
	second   *FakeTeeService
	net      *FakeEvidenceNet
	policy   *sidecar.ComputePolicy
	verifier *sidecar.AttestVerifier
	// the requests signed, which set their nonces apart
	signCount atomic.Int64
}

const (
	testTeeModelId = "11111111-2222-4333-8444-555555555555"
	testTeeSecond  = "66666666-7777-4888-8999-aaaaaaaaaaaa"
)

func testTeeModel(modelId string, name string, instances ...*FakeTeeInstanceArgs) *FakeTeeModel {
	return &FakeTeeModel{
		Model: &FakeInferenceModel{
			ModelId: modelId, CanonicalModel: name, ContextWindow: 131072, MaxOutput: 8192,
			InputMicroUsdPerMillion: 400000, OutputMicroUsdPerMillion: 1600000, CachedInputMicroUsdPerMillion: 40000,
		},
		Instances: instances,
	}
}

func newTestTeeProviderWorld(t *testing.T, settings *FakeTeeServiceSettings) *testTeeProviderWorld {
	t.Helper()
	world := &testTeeProviderWorld{t: t, clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())}
	var err error
	if world.tee, err = NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: t.Name(), Clock: world.clock}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.tee.Close)
	chutes, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Kind: FakeInferenceProviderChutes, Seed: t.Name(), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chutes.Close)
	if world.chutes, err = chutes.ServeTee(&FakeTeeServeArgs{
		Settings: settings, Tee: world.tee,
		Models: []*FakeTeeModel{testTeeModel(testTeeModelId, "testmodel", &FakeTeeInstanceArgs{Region: "Finland"}, &FakeTeeInstanceArgs{LoadHintMilli: 250})},
	}); err != nil {
		t.Fatal(err)
	}
	second, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Kind: FakeInferenceProviderTee, Seed: t.Name(), Clock: world.clock, Host: "api.ptest.example"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Close)
	if world.second, err = second.ServeTee(&FakeTeeServeArgs{
		Tee: world.tee, Slug: "ptest",
		Models: []*FakeTeeModel{testTeeModel(testTeeSecond, "testmodel", &FakeTeeInstanceArgs{Gpus: []string{"gpu-1", "gpu-2"}}, nil)},
	}); err != nil {
		t.Fatal(err)
	}
	world.net = NewFakeEvidenceNet(world.tee, chutes, second)
	policies, err := NewFakeComputePolicy(&FakeComputePolicyArgs{Seed: t.Name(), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	world.policy = policies.NewPolicy(1)
	world.tee.ApplyPolicy(world.policy)
	world.tee.ApplyGpuPolicy(world.policy)
	world.chutes.ApplyPolicy(world.policy)
	world.second.ApplyPolicy(world.policy)
	collateral, err := world.tee.CollateralClient(world.clock)
	if err != nil {
		t.Fatal(err)
	}
	gpus, err := sidecar.NewAttestNrasClient(&sidecar.AttestNrasClientArgs{Dialer: world.net, Settings: world.tee.AttestSettings(), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	if world.verifier, err = sidecar.NewAttestVerifier(&sidecar.AttestVerifierArgs{
		Policy:     func() (*sidecar.ComputePolicy, error) { return world.policy, nil },
		Collateral: collateral, Gpus: gpus, Dialer: world.net, Settings: world.tee.AttestSettings(), Clock: world.clock,
	}); err != nil {
		t.Fatal(err)
	}
	return world
}

// The service's one model's evidence for nonce, as a device reads it through its own TLS.
func (self *testTeeProviderWorld) evidence(service *FakeTeeService, modelId string, nonce []byte) *sidecar.AttestChutesEvidence {
	self.t.Helper()
	response, err := self.net.HttpClient().Get("https://" + service.ApiHost() + "/chutes/" + modelId + "/evidence?nonce=" + hex.EncodeToString(nonce))
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	document, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		self.t.Fatalf("evidence answered %d %s: %v", response.StatusCode, document, err)
	}
	evidence, err := sidecar.ParseAttestChutesEvidence(document, modelId, self.tee.AttestSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	return evidence
}

// Whether the product's verifier passes instance over evidence, for the key given.
func (self *testTeeProviderWorld) verify(service *FakeTeeService, evidence *sidecar.AttestChutesEvidence, instanceId string, key []byte, nonce []byte) error {
	_, err := self.verifier.Verify(context.Background(), &sidecar.AttestEvidence{Provider: service.Slug(), InstanceId: instanceId, Chutes: evidence},
		sidecar.AttestSchemeChutesE2e, &sidecar.AttestExpected{Nonce: nonce, E2ePublicKey: key, Model: "testmodel"})
	return err
}

type testTeeListed struct {
	InstanceId string   `json:"instance_id"`
	E2ePubkey  string   `json:"e2e_pubkey"`
	Nonces     []string `json:"nonces"`
}

func (self *testTeeProviderWorld) list(service *FakeTeeService, modelId string) []*testTeeListed {
	self.t.Helper()
	request, err := http.NewRequest(http.MethodGet, "https://"+service.ApiHost()+"/e2e/instances/"+modelId, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+service.ApiKey())
	response, err := self.net.HttpClient().Do(request)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	list := &struct {
		Instances []*testTeeListed `json:"instances"`
	}{}
	if err := json.NewDecoder(response.Body).Decode(list); err != nil || response.StatusCode != http.StatusOK {
		self.t.Fatalf("the list answered %d: %v", response.StatusCode, err)
	}
	return list.Instances
}

// Posts envelope to an instance under nonce: the status and the bytes answered.
func (self *testTeeProviderWorld) invoke(service *FakeTeeService, modelId string, instanceId string, nonce string, envelope []byte) (int, []byte, http.Header) {
	self.t.Helper()
	answer := self.send(service, modelId, instanceId, nonce, envelope, nil)
	if answer.err != nil {
		self.t.Fatal(answer.err)
	}
	return answer.status, answer.body, answer.header
}

type testTeeAnswer struct {
	status int
	body   []byte
	header http.Header
	err    error
}

// The same for a caller on a goroutine of its own, signed by signer where there is one, under the API key where not.
func (self *testTeeProviderWorld) send(service *FakeTeeService, modelId string, instanceId string, nonce string, envelope []byte, signer *FakeBtauthSigner) testTeeAnswer {
	request, err := http.NewRequest(http.MethodPost, "https://"+service.ApiHost()+fakeTeeInvokePath, bytes.NewReader(envelope))
	if err != nil {
		return testTeeAnswer{err: err}
	}
	if signer == nil {
		request.Header.Set("Authorization", "Bearer "+service.ApiKey())
	} else if err := self.sign(service, request, envelope, signer); err != nil {
		return testTeeAnswer{err: err}
	}
	for name, value := range map[string]string{
		"Content-Type": "application/octet-stream", "X-Chute-Id": modelId, "X-Instance-Id": instanceId, "X-E2E-Nonce": nonce, "X-E2E-Stream": "false",
	} {
		request.Header.Set(name, value)
	}
	return self.do(request)
}

// Signs request by btauth/1 to service's hotkey, under a nonce of its own.
func (self *testTeeProviderWorld) sign(service *FakeTeeService, request *http.Request, body []byte, signer *FakeBtauthSigner) error {
	nonce := self.clock.Now().UnixNano() + self.signCount.Add(1)
	header, err := signer.Sign(request.Method, request.URL.RequestURI(), FakeBtauthBodySha256(body), nonce, service.provider.receiverHotkey)
	if err != nil {
		return err
	}
	for name := range header {
		request.Header.Set(name, header.Get(name))
	}
	return nil
}

func (self *testTeeProviderWorld) do(request *http.Request) testTeeAnswer {
	response, err := self.net.HttpClient().Do(request)
	if err != nil {
		return testTeeAnswer{err: err}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return testTeeAnswer{status: response.StatusCode, body: body, header: response.Header, err: err}
}

func testChutesHalf(t *testing.T) sidecar.InferProviderHalf {
	t.Helper()
	half, err := sidecar.InferRegisteredProviderHalfForTest("chutes", sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	return half
}

func testTeeRequest(modelId string) []byte {
	return []byte(`{"model":"` + modelId + `","messages":[{"role":"user","content":"a synthetic question"}],"stream":false}`)
}

// INFER's client seals what the fake opens, member for member with the response key beside them, and opens what the fake
// seals; neither opens a frame the other direction's label made, and no other instance opens the request.
func TestFakeChutesEnvelopeRoundTrip(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	envelope := testChutesHalf(t).Envelope()
	if envelope.Id() != world.chutes.PolicyProvider().Transport.Envelope {
		t.Fatalf("INFER's envelope is %q", envelope.Id())
	}
	instances := world.chutes.Instances(testTeeModelId)
	body := testTeeRequest(testTeeModelId)
	frame, opener, err := envelope.Seal(instances[0].PublicKey(), "one-use", body)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := instances[0].OpenRequest(frame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(opened, body[:len(body)-1]) || !bytes.Contains(opened, []byte(`"e2e_response_pk":"`)) {
		t.Fatalf("the instance opened %.200s", opened)
	}
	if _, err := instances[1].OpenRequest(frame); !errors.Is(err, ErrFakeTeeEnvelope) {
		t.Fatalf("another instance opened it: %v", err)
	}

	answer := []byte(`{"model":"` + testTeeModelId + `","choices":[]}`)
	sealed, err := instances[0].SealAnswer(opened, answer)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := opener.Open(bytes.NewReader(sealed))
	if err != nil {
		t.Fatal(err)
	}
	if read, err := io.ReadAll(reader); err != nil || !bytes.Equal(read, answer) {
		t.Fatalf("INFER opened %q: %v", read, err)
	}

	// a frame of the wrong direction, and one changed byte, open on neither side
	_, opener, err = envelope.Seal(instances[0].PublicKey(), "one-use", body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opener.Open(bytes.NewReader(frame)); err == nil {
		t.Fatal("INFER opened a request as an answer")
	}
	for _, at := range []int{0, 1088, 1100, len(frame) - 1} {
		changed := slices.Clone(frame)
		changed[at] ^= 0x01
		if _, err := instances[0].OpenRequest(changed); !errors.Is(err, ErrFakeTeeEnvelope) {
			t.Fatalf("a request changed at %d opened: %v", at, err)
		}
	}
}

// The product's verifier passes every instance that names no GPU, and refuses one whose profile names GPUs without a
// floor for them, though NRAS passed them, and one without GPUs of a model that has some.
func TestFakeTeeProviderEvidenceVerifies(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	nonce := bytes.Repeat([]byte{7}, 32)
	evidence := world.evidence(world.chutes, testTeeModelId, nonce)
	for _, instance := range world.chutes.Instances(testTeeModelId) {
		if err := world.verify(world.chutes, evidence, instance.Id(), instance.PublicKey(), nonce); err != nil {
			t.Fatalf("instance %s: %v", instance.Id(), err)
		}
		if read := world.chutes.EvidenceReads()[0]; read.BodySha256s[instance.Id()] != sha256.Sum256(evidence.Instance(instance.Id()).AttestedBody) {
			t.Fatalf("instance %s: the read names another evidence", instance.Id())
		}
	}
	evidence = world.evidence(world.second, testTeeSecond, nonce)
	for index, instance := range world.second.Instances(testTeeSecond) {
		err := world.verify(world.second, evidence, instance.Id(), instance.PublicKey(), nonce)
		if checks := sidecar.AttestChecksOf(err); !slices.Contains(checks, sidecar.AttestCheckGpu) {
			t.Fatalf("machine %d of a model with GPUs: %v (%v)", index, checks, err)
		}
	}
	calls := world.tee.NrasCalls()
	if len(calls) != 1 || !calls[0].Passed || calls[0].GpuCount != 2 {
		t.Fatalf("NRAS's attestations: %+v", calls)
	}
}

// Each machine passes as the list names it, its CPU's report covering its cards' and NVSwitches': one card, two with
// encrypted links, one of eight whose others are other customers', a whole board of Hopper cards. With each fault of one
// card each is refused, and so is one whose model has another number of cards.
func TestFakeTeeProviderMachinesWithGpusPass(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	nonce := bytes.Repeat([]byte{21}, 32)
	for index, test := range []struct {
		name     string
		model    string
		instance *FakeTeeInstanceArgs
		topology string
	}{
		{name: "one card", model: "b200", instance: &FakeTeeInstanceArgs{Gpus: []string{"one"}}, topology: "single"},
		{name: "two cards", model: "b300", instance: &FakeTeeInstanceArgs{Gpus: []string{"first", "second"}}, topology: "mpt"},
		{name: "one card of eight", model: "b200", instance: &FakeTeeInstanceArgs{Gpus: []string{"shared"}, MachineGpuCount: 8}, topology: "mpt"},
		{name: "two cards without a board", model: "rtx-pro-6000", instance: &FakeTeeInstanceArgs{Gpus: []string{"left", "right"}, MachineGpuCount: 8}, topology: "single"},
		{name: "a whole board", model: "h200", instance: &FakeTeeInstanceArgs{Gpus: testGpuBoard()}, topology: "ppcie"},
	} {
		slug := fmt.Sprintf("floor%d", index)
		provider, err := NewFakeInferenceProvider(&FakeInferenceProviderArgs{Kind: FakeInferenceProviderTee, Seed: t.Name() + slug, Clock: world.clock, Host: "api." + slug + ".example"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(provider.Close)
		service, err := provider.ServeTee(&FakeTeeServeArgs{
			Tee: world.tee, Slug: slug, GpuModel: test.model, Models: []*FakeTeeModel{testTeeModel(testTeeSecond, "testmodel", test.instance)},
		})
		if err != nil {
			t.Fatal(err)
		}
		world.net = NewFakeEvidenceNet(world.tee, provider)
		service.ApplyPolicy(world.policy)
		line := world.policy.Provider(slug)
		world.tee.GpuFloor(line.Profiles[0])
		machine := service.Instances(testTeeSecond)[0]
		verify := func() error {
			return world.verify(service, world.evidence(service, testTeeSecond, nonce), machine.Id(), machine.PublicKey(), nonce)
		}
		if err := verify(); err != nil || line.Profiles[0].GpuTopology != test.topology {
			t.Errorf("%s: %q: %v", test.name, line.Profiles[0].GpuTopology, err)
			continue
		}
		for _, fault := range FakeGpuFaults {
			if err := machine.SetFaults(&FakeTeeInstanceFaults{Gpu: map[string][]FakeGpuFault{test.instance.Gpus[0]: {fault}}}); err != nil {
				t.Fatal(err)
			}
			if err := verify(); !slices.Equal(sidecar.AttestChecksOf(err), []string{sidecar.AttestCheckGpu}) {
				t.Errorf("%s with %s: %v", test.name, fault, err)
			}
		}
		if err := machine.SetFaults(nil); err != nil {
			t.Fatal(err)
		}
		line.Models[0].GpuCount += 1
		if err := verify(); !slices.Equal(sidecar.AttestChecksOf(err), []string{sidecar.AttestCheckGpu}) {
			t.Errorf("%s, a model with one card more: %v", test.name, err)
		}
	}
}

// Every wrapper fault refuses the one instance it is on, at its own check, is counted once for each answer that carried
// it, and leaves with the fault.
func TestFakeTeeProviderFaultsAreRefused(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	nonce := bytes.Repeat([]byte{9}, 32)
	instances := world.chutes.Instances(testTeeModelId)
	faulty, sound := instances[0], instances[1]
	checks := map[FakeInstanceFault]string{
		FakeInstanceFaultSignature:   sidecar.AttestCheckBodySignature,
		FakeInstanceFaultBodyNonce:   sidecar.AttestCheckBody,
		FakeInstanceFaultAnswerQuote: sidecar.AttestCheckBody,
		FakeInstanceFaultReplay:      sidecar.AttestCheckBody,
		FakeInstanceFaultKey:         sidecar.AttestTeeCheckBinding,
		FakeInstanceFaultCertificate: sidecar.AttestTeeCheckBinding,
	}
	for _, fault := range FakeInstanceFaults {
		if slices.Contains(fakeInstanceFaultsGpu, fault) {
			// an instance with no GPUs has none to miss: TestFakeTeeProviderGpuFaultsAreServed gives it to one that has
			if err := faulty.SetFaults(&FakeTeeInstanceFaults{Wrapper: []FakeInstanceFault{fault}}); !errors.Is(err, ErrFakeProviderInvalid) {
				t.Fatalf("%s on an instance with no GPU: %v", fault, err)
			}
			continue
		}
		if err := faulty.SetFaults(&FakeTeeInstanceFaults{Wrapper: []FakeInstanceFault{fault}}); err != nil {
			t.Fatal(err)
		}
		evidence := world.evidence(world.chutes, testTeeModelId, nonce)
		if err := world.verify(world.chutes, evidence, sound.Id(), sound.PublicKey(), nonce); err != nil {
			t.Fatalf("%s: the sound instance: %v", fault, err)
		}
		if check, ok := checks[fault]; ok {
			err := world.verify(world.chutes, evidence, faulty.Id(), faulty.PublicKey(), nonce)
			if failed := sidecar.AttestChecksOf(err); !slices.Contains(failed, check) {
				t.Fatalf("%s: %v (%v)", fault, failed, err)
			}
		} else if evidence.Instance(faulty.Id()) != nil {
			t.Fatalf("%s: its evidence is still there", fault)
		}
		listed := slices.Contains(evidence.FailedInstanceIds, faulty.Id()) || slices.Contains(evidence.ExcludedInstanceIds, faulty.Id())
		if listed != (fault == FakeInstanceFaultFailed || fault == FakeInstanceFaultExcluded) || world.chutes.FaultCount(string(fault)) != 1 {
			t.Fatalf("%s: listed apart %t, served %d times", fault, listed, world.chutes.FaultCount(string(fault)))
		}
	}
	// an instance the answer leaves out carries none of its other faults
	if err := faulty.SetFaults(&FakeTeeInstanceFaults{
		Wrapper: []FakeInstanceFault{FakeInstanceFaultSignature, FakeInstanceFaultFailed}, Cpu: []FakeTeeFault{FakeTeeFaultDebug},
	}); err != nil {
		t.Fatal(err)
	}
	world.evidence(world.chutes, testTeeModelId, nonce)
	if world.chutes.FaultCount(string(FakeInstanceFaultFailed)) != 2 || world.chutes.FaultCount(string(FakeInstanceFaultSignature)) != 1 || world.chutes.FaultCount(string(FakeTeeFaultDebug)) != 0 {
		t.Fatal("a fault that no answer carried was counted")
	}
	if err := faulty.SetFaults(nil); err != nil {
		t.Fatal(err)
	}
	if err := world.verify(world.chutes, world.evidence(world.chutes, testTeeModelId, nonce), faulty.Id(), faulty.PublicKey(), nonce); err != nil {
		t.Fatalf("without a fault: %v", err)
	}
	if err := faulty.SetFaults(&FakeTeeInstanceFaults{Wrapper: []FakeInstanceFault{"none such"}}); !errors.Is(err, ErrFakeProviderInvalid) {
		t.Fatalf("an unknown fault: %v", err)
	}
}

// Every fault of a CPU's quote refuses the instance it is on at the check it names, is counted once, and leaves with the
// fault. Each verification has a new collateral client, so none passes on what an earlier one kept.
func TestFakeTeeProviderCpuFaultsAreRefused(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	nonce := bytes.Repeat([]byte{11}, 32)
	faulty := world.chutes.Instances(testTeeModelId)[0]
	verify := func() []string {
		t.Helper()
		verifier, err := world.tee.Verifier(func() (*sidecar.ComputePolicy, error) { return world.policy, nil }, nil)
		if err != nil {
			t.Fatal(err)
		}
		world.verifier = verifier
		err = world.verify(world.chutes, world.evidence(world.chutes, testTeeModelId, nonce), faulty.Id(), faulty.PublicKey(), nonce)
		if err != nil && len(sidecar.AttestChecksOf(err)) == 0 {
			t.Fatalf("no check refused, but: %v", err)
		}
		return sidecar.AttestChecksOf(err)
	}
	checks := map[FakeTeeFault]string{
		FakeTeeFaultDebug:             sidecar.AttestTeeCheckDebug,
		FakeTeeFaultMeasurement:       sidecar.AttestTeeCheckMeasurement,
		FakeTeeFaultRtmr:              sidecar.AttestTeeCheckMeasurement,
		FakeTeeFaultTcbStale:          sidecar.AttestTeeCheckTcb,
		FakeTeeFaultTcbRevoked:        sidecar.AttestTeeCheckTcb,
		FakeTeeFaultPckRevoked:        sidecar.AttestTeeCheckRevocation,
		FakeTeeFaultCollateralExpired: sidecar.AttestTeeCheckCollateral,
		FakeTeeFaultCollateralAged:    sidecar.AttestTeeCheckCollateral,
		FakeTeeFaultTcbEvaluationLow:  sidecar.AttestTeeCheckCollateral,
		FakeTeeFaultReportData:        sidecar.AttestTeeCheckBinding,
		FakeTeeFaultReplayedNonce:     sidecar.AttestTeeCheckBinding,

		FakeTeeFaultConfigurationAndSwHardening: sidecar.AttestTeeCheckTcb,
		FakeTeeFaultOutOfDateConfiguration:      sidecar.AttestTeeCheckTcb,
		FakeTeeFaultSwHardening:                 sidecar.AttestTeeCheckTcb,
		FakeTeeFaultTdRelaunchAdvised:           sidecar.AttestTeeCheckTcb,
		FakeTeeFaultTdProfiling:                 sidecar.AttestTeeCheckTdAttributes,
		FakeTeeFaultTdMigratable:                sidecar.AttestTeeCheckTdAttributes,
		FakeTeeFaultServiceTd:                   sidecar.AttestTeeCheckMeasurement,
	}
	for _, fault := range FakeTeeFaultsOf(sidecar.ComputePolicyCpuTdx) {
		check := checks[fault]
		if check == "" {
			t.Fatalf("no check is named for %s", fault)
		}
		if err := faulty.SetFaults(&FakeTeeInstanceFaults{Cpu: []FakeTeeFault{fault}}); err != nil {
			t.Fatal(err)
		}
		if failed := verify(); !slices.Equal(failed, []string{check}) || world.chutes.FaultCount(string(fault)) != 1 {
			t.Fatalf("%s: refused at %v, served %d times", fault, failed, world.chutes.FaultCount(string(fault)))
		}
		if err := faulty.SetFaults(nil); err != nil {
			t.Fatal(err)
		}
		if failed := verify(); len(failed) != 0 {
			t.Fatalf("after %s: refused at %v", fault, failed)
		}
	}
	if err := faulty.SetFaults(&FakeTeeInstanceFaults{Cpu: []FakeTeeFault{"none such"}}); err == nil {
		t.Fatal("an unknown fault was taken")
	}
}

// Every GPU fault stands in the machine's own evidence and is counted. NRAS fails it there, but for those that the
// device sees itself, which ask NRAS nothing, as a machine that leaves its GPUs' evidence out does. The device refuses a
// sound machine too, whose profile names no floor, so what tells them apart is NRAS's verdict and the reason, not the
// check.
func TestFakeTeeProviderGpuFaultsAreServed(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	nonce := bytes.Repeat([]byte{13}, 32)
	machine := world.second.Instances(testTeeSecond)[0]
	// the refusal, and how many attestations NRAS had been asked for once it came
	verify := func() (string, int) {
		t.Helper()
		err := world.verify(world.second, world.evidence(world.second, testTeeSecond, nonce), machine.Id(), machine.PublicKey(), nonce)
		if checks := sidecar.AttestChecksOf(err); !slices.Equal(checks, []string{sidecar.AttestCheckGpu}) {
			t.Fatalf("a machine with GPUs was refused at %v: %v", checks, err)
		}
		return err.Error(), len(world.tee.NrasCalls())
	}
	sound, asked := verify()
	if asked != 1 || !world.tee.NrasCalls()[0].Passed || strings.Contains(sound, "overall result") {
		t.Fatalf("NRAS did not pass a sound machine: %s", sound)
	}
	seen := map[FakeGpuFault]string{
		FakeGpuFaultSignature: "not signed under its certificate", FakeGpuFaultNonce: "answers another nonce", FakeGpuFaultModeFlag: "signs no mode",
	}
	for _, fault := range FakeGpuFaults {
		if err := machine.SetFaults(&FakeTeeInstanceFaults{Gpu: map[string][]FakeGpuFault{"gpu-2": {fault}}}); err != nil {
			t.Fatal(err)
		}
		reason, count := verify()
		if says, ok := seen[fault]; ok {
			if count != asked || !strings.Contains(reason, says) || world.second.GpuFaultCount(fault) != 1 {
				t.Fatalf("%s: %d attestations, served %d times: %s", fault, count, world.second.GpuFaultCount(fault), reason)
			}
			continue
		}
		asked += 1
		if count != asked || world.tee.NrasCalls()[count-1].Passed || !strings.Contains(reason, "overall result") || world.second.GpuFaultCount(fault) != 1 {
			t.Fatalf("%s: %d attestations, served %d times: %s", fault, count, world.second.GpuFaultCount(fault), reason)
		}
	}
	if world.second.FaultCount(string(FakeTeeFaultMeasurement)) != 0 {
		t.Fatal("a GPU's fault was counted as the CPU's of the same word")
	}
	if err := machine.SetFaults(&FakeTeeInstanceFaults{
		Wrapper: []FakeInstanceFault{FakeInstanceFaultGpuMissing}, Gpu: map[string][]FakeGpuFault{"gpu-2": {FakeGpuFaultNonce}},
	}); err != nil {
		t.Fatal(err)
	}
	if reason, count := verify(); count != asked || !strings.Contains(reason, "carries none") ||
		world.second.FaultCount(string(FakeInstanceFaultGpuMissing)) != 1 || world.second.GpuFaultCount(FakeGpuFaultNonce) != 1 {
		t.Fatalf("a machine without its GPUs' evidence: %d attestations, %s", count, reason)
	}
	// one report short of the profile, the last GPU's, whose own fault no answer then carries
	if err := machine.SetFaults(&FakeTeeInstanceFaults{
		Wrapper: []FakeInstanceFault{FakeInstanceFaultGpuShort}, Gpu: map[string][]FakeGpuFault{machine.gpus[len(machine.gpus)-1]: {FakeGpuFaultRimHold}},
	}); err != nil {
		t.Fatal(err)
	}
	held := world.second.GpuFaultCount(FakeGpuFaultRimHold)
	if reason, count := verify(); count != asked || !strings.Contains(reason, fmt.Sprintf("names %d", len(machine.gpus))) ||
		world.second.FaultCount(string(FakeInstanceFaultGpuShort)) != 1 || world.second.GpuFaultCount(FakeGpuFaultRimHold) != held {
		t.Fatalf("a machine one report short: %d attestations, %s", count, reason)
	}
	for _, faults := range []map[string][]FakeGpuFault{{"gpu-2": {"none such"}}, {"gpu-3": {FakeGpuFaultNonce}}} {
		if err := machine.SetFaults(&FakeTeeInstanceFaults{Gpu: faults}); !errors.Is(err, ErrFakeProviderInvalid) {
			t.Fatalf("%v was taken: %v", faults, err)
		}
	}
}

// A sealed call opens, answers and is billed; the usage recorded can stand apart from the usage sealed; each tamper is
// refused by INFER's client, and each is counted.
func TestFakeTeeProviderCall(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	envelope := testChutesHalf(t).Envelope()
	instance := world.chutes.Instances(testTeeModelId)[0]
	call := func() (int, []byte, sidecar.InferProviderEnvelopeOpener, http.Header) {
		t.Helper()
		listed := world.list(world.chutes, testTeeModelId)
		frame, opener, err := envelope.Seal(instance.PublicKey(), listed[0].Nonces[0], testTeeRequest(testTeeModelId))
		if err != nil {
			t.Fatal(err)
		}
		status, answer, header := world.invoke(world.chutes, testTeeModelId, listed[0].InstanceId, listed[0].Nonces[0], frame)
		return status, answer, opener, header
	}
	sealed := &FakeInferenceUsage{InputTokens: 1000, OutputTokens: 100}
	if err := world.chutes.Script(&FakeTeeTurn{
		Text: "an answer", Usage: sealed, RecordedUsage: &FakeInferenceUsage{InputTokens: 1050, OutputTokens: 105},
	}); err != nil {
		t.Fatal(err)
	}
	status, answer, opener, header := call()
	if status != http.StatusOK {
		t.Fatalf("answered %d %s", status, answer)
	}
	reader, err := opener.Open(bytes.NewReader(answer))
	if err != nil {
		t.Fatal(err)
	}
	opened, _ := io.ReadAll(reader)
	if !bytes.Contains(opened, []byte("an answer")) || !bytes.Contains(opened, []byte(`"prompt_tokens":1000`)) || bytes.Contains(answer, []byte("an answer")) {
		t.Fatalf("INFER opened %s", opened)
	}
	record, err := world.chutes.Records().ByProviderRequestId(header.Get("X-Test-Invocation"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(world.chutes.Calls()[0].Nonce))
	// 1050 tokens in at $0.40 and 105 out at $1.60 a million
	if record.ChargeMicroUsd != 588 || record.Usage.InputTokens != 1050 || !bytes.Equal(record.NonceDigest, digest[:]) {
		t.Fatalf("the record: %+v", record)
	}

	for _, tamper := range FakeTeeTampers {
		if err := world.chutes.Script(&FakeTeeTurn{Text: "an answer", Usage: sealed, Tamper: tamper}); err != nil {
			t.Fatal(err)
		}
		status, answer, opener, _ := call()
		if status != http.StatusOK || world.chutes.FaultCount(string(tamper)) != 1 {
			t.Fatalf("%s: %d, %d times", tamper, status, world.chutes.FaultCount(string(tamper)))
		}
		if _, err := opener.Open(bytes.NewReader(answer)); err == nil {
			t.Fatalf("%s opened", tamper)
		}
	}
	if status, answer, _, _ := call(); status != http.StatusInternalServerError || !strings.Contains(string(answer), ErrFakeProviderUnscripted.Error()) {
		t.Fatalf("a call past the script: %d %s", status, answer)
	}
}

// A one-use nonce opens one call to its own instance within its lifetime, and a key rotated away opens none.
func TestFakeTeeProviderNoncesAreOneUse(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	envelope := testChutesHalf(t).Envelope()
	instances := world.chutes.Instances(testTeeModelId)
	turn := &FakeTeeTurn{Text: "an answer", Usage: &FakeInferenceUsage{InputTokens: 10, OutputTokens: 1}}
	if err := world.chutes.Script(turn, turn); err != nil {
		t.Fatal(err)
	}
	seal := func(instance *FakeTeeInstance) []byte {
		t.Helper()
		frame, _, err := envelope.Seal(instance.PublicKey(), "one-use", testTeeRequest(testTeeModelId))
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	nonces := world.list(world.chutes, testTeeModelId)[0].Nonces
	expect := func(what string, wanted int, instance *FakeTeeInstance, nonce string) {
		t.Helper()
		if status, answer, _ := world.invoke(world.chutes, testTeeModelId, instance.Id(), nonce, seal(instance)); status != wanted {
			t.Fatalf("%s: %d %s", what, status, answer)
		}
	}
	expect("another instance's nonce", http.StatusForbidden, instances[1], nonces[0])
	expect("a fresh nonce", http.StatusOK, instances[0], nonces[0])
	expect("a spent nonce", http.StatusForbidden, instances[0], nonces[0])
	expect("a nonce never given", http.StatusForbidden, instances[0], strings.Repeat("0", 32))
	instances[0].SetCapacity(-1)
	expect("an instance with no room", http.StatusTooManyRequests, instances[0], nonces[1])
	digest := sha256.Sum256([]byte(nonces[1]))
	if !world.chutes.Records().Unserved(digest[:]) {
		t.Fatal("the refused call is not vouched unserved")
	}
	instances[0].SetCapacity(0)
	world.clock.Advance(world.chutes.Settings().NonceLifetime)
	expect("an expired nonce", http.StatusForbidden, instances[0], nonces[2])
	stale := seal(instances[0])
	if err := instances[0].RotateKey(); err != nil {
		t.Fatal(err)
	}
	fresh := world.list(world.chutes, testTeeModelId)[0].Nonces
	if status, _, _ := world.invoke(world.chutes, testTeeModelId, instances[0].Id(), fresh[0], stale); status != http.StatusBadRequest {
		t.Fatalf("an envelope for a key rotated away: %d", status)
	}
	expect("the new key", http.StatusOK, instances[0], fresh[1])
	instances[0].Withdraw()
	expect("an instance taken down", http.StatusNotFound, instances[0], fresh[2])
	expect("a spent nonce of one taken down", http.StatusNotFound, instances[0], fresh[1])
	served, gone := sha256.Sum256([]byte(fresh[1])), sha256.Sum256([]byte(fresh[2]))
	if !world.chutes.Records().Unserved(gone[:]) || world.chutes.Records().Unserved(served[:]) {
		t.Fatal("the provider does not vouch the one call unserved that it answered was gone")
	}
	if len(world.chutes.Calls()) != 3 || world.chutes.Remaining() != 0 {
		t.Fatalf("%d calls, %d turns left", len(world.chutes.Calls()), world.chutes.Remaining())
	}
}

// Unauthorized, unknown and plain-route requests are refused and kept; the evidence rate holds; a cut-off host refuses.
func TestFakeTeeProviderRefusals(t *testing.T) {
	settings := DefaultFakeTeeServiceSettings()
	settings.EvidenceReadMaxCount = 2
	world := newTestTeeProviderWorld(t, settings)
	retryAfter := ""
	get := func(url string) (int, error) {
		response, err := world.net.HttpClient().Get(url)
		if err != nil {
			return 0, err
		}
		defer response.Body.Close()
		retryAfter = response.Header.Get("Retry-After")
		return response.StatusCode, nil
	}
	api := "https://" + world.chutes.ApiHost()
	if status, err := get(api + "/e2e/instances/" + testTeeModelId); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("the list without a key: %d %v", status, err)
	}
	if status, err := get("https://" + world.chutes.PlainHost() + "/v1/chat/completions"); err != nil || status != http.StatusForbidden || len(world.chutes.PlainRequests()) != 1 {
		t.Fatalf("the plain route: %d %v", status, err)
	}
	evidence := api + "/chutes/" + testTeeModelId + "/evidence?nonce=" + strings.Repeat("ab", 32)
	for index, wanted := range []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests} {
		if status, err := get(evidence); err != nil || status != wanted {
			t.Fatalf("evidence read %d: %d %v", index, status, err)
		}
	}
	if retryAfter != "" {
		t.Fatalf("a host that says nothing of its rate said %q", retryAfter)
	}
	settings.EvidenceRetryAfterSent = true
	world.clock.Advance(settings.EvidenceReadWindow - 1500*time.Millisecond)
	if status, err := get(evidence); err != nil || status != http.StatusTooManyRequests || retryAfter != "2" {
		t.Fatalf("evidence a second and a half before the window ends: %d %v, again after %q", status, err, retryAfter)
	}
	world.clock.Advance(2 * time.Second)
	if status, err := get(evidence); err != nil || status != http.StatusOK {
		t.Fatalf("evidence after the window: %d %v", status, err)
	}
	if reads := world.chutes.EvidenceReads(); len(reads) != 5 || !errors.Is(reads[2].Err, ErrFakeTeeRate) || !errors.Is(reads[3].Err, ErrFakeTeeRate) {
		t.Fatalf("the evidence reads: %+v", reads)
	}
	world.net.SetUnreachable(world.chutes.ApiHost(), true)
	if _, err := get(evidence); !errors.Is(err, ErrFakeHostUnreachable) || world.net.UnreachableCount(world.chutes.ApiHost()) != 1 {
		t.Fatalf("a host cut off: %v", err)
	}
	if _, err := get("https://nowhere.example/"); !errors.Is(err, ErrFakeHostUnserved) {
		t.Fatalf("a host no fake serves: %v", err)
	}
	if err := world.chutes.Script(&FakeTeeTurn{Text: "no usage"}); !errors.Is(err, ErrFakeProviderInvalid) {
		t.Fatalf("a turn silent about its usage: %v", err)
	}
}

// One chip behind two instances is one identity, and a renamed model's instances answer under its new id alone.
func TestFakeTeeProviderChipsAndRenames(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	first, err := world.chutes.AddInstance(testTeeModelId, &FakeTeeInstanceArgs{Platform: "shared chip", FirstToken: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	other, err := world.second.AddInstance(testTeeSecond, &FakeTeeInstanceArgs{Platform: "shared chip"})
	if err != nil {
		t.Fatal(err)
	}
	firstChip, firstErr := first.Chip()
	otherChip, otherErr := other.Chip()
	if firstErr != nil || otherErr != nil || *firstChip != *otherChip {
		t.Fatalf("one chip reads %+v and %+v: %v, %v", firstChip, otherChip, firstErr, otherErr)
	}
	renamed := "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
	if err := world.chutes.RenameModel(testTeeModelId, renamed); err != nil {
		t.Fatal(err)
	}
	if _, err := world.chutes.EvidenceDocument(testTeeModelId, strings.Repeat("ab", 32)); !errors.Is(err, ErrFakeTeeUnserved) {
		t.Fatalf("the old id: %v", err)
	}
	line := world.chutes.PolicyProvider()
	if line.ProviderModelId("testmodel") != renamed || len(world.list(world.chutes, renamed)) != 3 {
		t.Fatalf("the policy line after the rename: %+v", line.Models[0])
	}
	if _, err := base64.StdEncoding.DecodeString(world.list(world.chutes, renamed)[0].E2ePubkey); err != nil {
		t.Fatal(err)
	}
}
