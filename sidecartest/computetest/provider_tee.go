//go:build !js

// FakeInferenceProvider's TEE half (CTEST-M15-01; DESIGN-COMPUTE §5.3's wrapper, §5.5, §6.6's TEE path, §18): ServeTee
// makes a provider serve models from instances that attest themselves, as Chutes' published API reads. One provider
// may be Chutes (kind chutes) and another a second TEE provider (kind tee under a slug of its own, such as ptest), each
// with its own hosts, prices and key. provider_tee_invoke.go opens the envelopes and holds the usage records.
//
//	GET  <api>/chutes/{model}/evidence?nonce=<64 hex>  every instance's evidence for the device's nonce, unauthenticated
//	                                                   as a device asks: the TDX quote whose report data binds that
//	                                                   instance's E2E key, its VM's certificate, its image, its chute,
//	                                                   its configuration and its GPUs' and NVSwitches' evidence, and
//	                                                   the VM's signature. 429 past the settings' rate
//	GET  <api>/e2e/instances/{model}                   each instance's key and fresh one-use nonces, under the API key
//	                                                   or btauth/1 of a trusted sender
//	POST <api>/e2e/invoke                              one sealed call (provider_tee_invoke.go)
//	any  <plain>/...                                   the provider's route outside the TEE, which a TEE call must never
//	                                                   reach: every request is recorded with its body (PlainRequests)
//	GET  <gamma>/gamma/services.json                   of a provider on a subnet: the hotkey its subnet pays, and gamma
//	                                                   under btauth/1 as a way to pay
//	GET  <gamma>/gamma/balance                         the signing hotkey's balance, the provider's own
//	                                                   (FakeInferenceProvider.SetBalance), in micro-USD
//
// A call signed by btauth/1 is paid from its hotkey's balance: 402 with ErrFakeTeeBalance once nothing is left, and each
// call billed takes its charge. The provider cannot read a sealed call's size, so the last one may overdraw the balance.
//
// An instance is one host's machine: its id, its E2E key, its CPU's platform (two instances naming one platform are one
// chip behind two hosts), its GPUs, its image, a claimed region, how many calls it takes at once and how long its first
// token waits on the test's clock. SetFaults gives an instance any of FakeTeeEvidence's CPU and GPU faults and the
// wrapper's (FakeInstanceFault), from the next evidence read until they are set again; FaultCount, and GpuFaultCount for
// a GPU's, say how often an answer carried each, so a test knows its fault acted. A fault another one hides is not counted.
//
// Nonces expire on the clock (NonceLifetime) and each opens one call: a spent, late, foreign or unknown one is refused.
//
// Limits a user of this must know: an instance with GPUs passes the device once its profile has its floors
// (FakeTeeEvidence.GpuFloor) and its model's count is that of its instances (FakeTeeModel.GpuCount). A service answers whole or, with Streams, chunk by
// chunk, as its policy line pins, and refuses a call that asks for the other form with ErrFakeTeeStream. Nothing here has
// met a live provider.
//
// Safe for concurrent use.

package computetest

import (
	"crypto"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/abi"

	"github.com/urnetwork/sidecar"
)

var (
	// A request without the provider's API key and without a trusted btauth/1.
	ErrFakeTeeUnauthorized = errors.New("computetest: the TEE provider's request carries no key it takes")
	// A one-use nonce that is spent, expired, of another instance or never given.
	ErrFakeTeeNonce = errors.New("computetest: the one-use nonce opens no call")
	// An instance or model the provider does not serve.
	ErrFakeTeeUnserved = errors.New("computetest: the TEE provider serves no such model or instance")
	// A sealed request the instance cannot open.
	ErrFakeTeeEnvelope = errors.New("computetest: the sealed request does not open")
	// A call that asks for the other form of answer than the service's.
	ErrFakeTeeStream = errors.New("computetest: the TEE provider answers in the other form than the call asks for")
	// A signed call whose hotkey has nothing left to pay with.
	ErrFakeTeeBalance = errors.New("computetest: the hotkey's balance at the TEE provider has run out")
	// A request signed by a hotkey the provider stopped (FakeInferenceProvider.StopHotkey).
	ErrFakeTeeHotkeyStopped = errors.New("computetest: the TEE provider stopped this hotkey")
	// The provider's gamma service failing (SetGammaFailing).
	ErrFakeTeeGammaFailing = errors.New("computetest: the TEE provider's gamma service is failing")
	// An instance at its capacity.
	ErrFakeTeeCapacity = errors.New("computetest: the instance is at capacity")
	// An evidence read past the provider's rate.
	ErrFakeTeeRate = errors.New("computetest: the evidence endpoint is past its rate")
	// A request on the provider's route outside the TEE.
	ErrFakeTeePlainRoute = errors.New("computetest: a request reached the provider's route outside the TEE")
)

// One fault of the evidence's wrapper, beside FakeTeeFault's of the quote and FakeGpuFault's of a GPU.
type FakeInstanceFault string

const (
	// The signature over the attested body broken.
	FakeInstanceFaultSignature FakeInstanceFault = "body_signature"
	// The signed body names another nonce, over a quote of the right one.
	FakeInstanceFaultBodyNonce FakeInstanceFault = "body_nonce"
	// The quote beside the body is not the body's.
	FakeInstanceFaultAnswerQuote FakeInstanceFault = "answer_quote"
	// The quote binds another E2E key than the one the instance list names.
	FakeInstanceFaultKey FakeInstanceFault = "unbound_key"
	// The quote binds another certificate than the VM's.
	FakeInstanceFaultCertificate FakeInstanceFault = "unbound_certificate"
	// The whole entry is a true one made for another nonce.
	FakeInstanceFaultReplay FakeInstanceFault = "replayed_evidence"
	// The answer lists the instance as failed, or as excluded, with no evidence.
	FakeInstanceFaultFailed   FakeInstanceFault = "failed"
	FakeInstanceFaultExcluded FakeInstanceFault = "excluded"
	// The answer does not mention the instance, though the instance list does.
	FakeInstanceFaultUnlisted FakeInstanceFault = "unlisted"
	// The body carries no GPU evidence, though the machine has GPUs.
	FakeInstanceFaultGpuMissing FakeInstanceFault = "gpu_missing"
	// The body leaves out the last GPU's evidence.
	FakeInstanceFaultGpuShort FakeInstanceFault = "gpu_short"
)

// Every wrapper fault.
var FakeInstanceFaults = []FakeInstanceFault{
	FakeInstanceFaultSignature,
	FakeInstanceFaultBodyNonce,
	FakeInstanceFaultAnswerQuote,
	FakeInstanceFaultKey,
	FakeInstanceFaultCertificate,
	FakeInstanceFaultReplay,
	FakeInstanceFaultFailed,
	FakeInstanceFaultExcluded,
	FakeInstanceFaultUnlisted,
	FakeInstanceFaultGpuMissing,
	FakeInstanceFaultGpuShort,
}

// The faults of a machine's GPU evidence, which one without GPUs cannot have.
var fakeInstanceFaultsGpu = []FakeInstanceFault{FakeInstanceFaultGpuMissing, FakeInstanceFaultGpuShort}

// The faults that leave an instance's entry out of the answer, the first of them alone acting where several are given.
var fakeInstanceFaultsAbsent = []FakeInstanceFault{FakeInstanceFaultUnlisted, FakeInstanceFaultFailed, FakeInstanceFaultExcluded}

// The gamma routes of a provider on a subnet, as Chutes documents them.
const (
	fakeGammaServicesPath = "/gamma/services.json"
	fakeGammaBalancePath  = "/gamma/balance"
)

// The faults of one instance's evidence.
type FakeTeeInstanceFaults struct {
	Wrapper []FakeInstanceFault
	// The quote's (FakeTeeEvidence.TdxQuote).
	Cpu []FakeTeeFault
	// Each faulty GPU's, by name.
	Gpu map[string][]FakeGpuFault
}

// The settings (QD-702).
type FakeTeeServiceSettings struct {
	// How long a one-use nonce opens a call: 75 s, Chutes' documented lifetime on its own side.
	NonceLifetime time.Duration
	// The nonces one read of the instance list gives each instance.
	NoncesPerInstance int
	// At most this many evidence reads in the window; 0 for no rate, the default.
	EvidenceReadMaxCount int
	EvidenceReadWindow   time.Duration
	// Whether an evidence read refused for the rate says, in Retry-After, when the window has room again; false for a host
	// that says nothing, the default.
	EvidenceRetryAfterSent bool
	// The largest request body read, and the largest opened request.
	RequestMaxByteCount   int64
	PlaintextMaxByteCount int64
	// The response header naming the provider's id for a call. Chutes documents none, so the name is this fake's.
	InvocationIdHeader string
	// How long before the fake's start a VM's certificate begins, and how long it lasts.
	CertificateBackdate time.Duration
	CertificateLifetime time.Duration
}

// The defaults, the only place one is set.
func DefaultFakeTeeServiceSettings() *FakeTeeServiceSettings {
	return &FakeTeeServiceSettings{
		NonceLifetime:         75 * time.Second,
		NoncesPerInstance:     4,
		EvidenceReadWindow:    time.Minute,
		RequestMaxByteCount:   16 * 1024 * 1024,
		PlaintextMaxByteCount: 64 * 1024 * 1024,
		InvocationIdHeader:    "X-Test-Invocation",
		CertificateBackdate:   24 * time.Hour,
		CertificateLifetime:   365 * 24 * time.Hour,
	}
}

// One instance a model is served from.
type FakeTeeInstanceArgs struct {
	// Empty takes one from the seed, the model and the instance's place.
	Id string
	// Its CPU, by FakeTeeEvidence's platform name: empty is a chip of its own.
	Platform string
	// Its GPUs, by FakeTeeEvidence's names; none for a machine that names no GPU.
	Gpus []string
	// How many GPUs its machine has, where Gpus are some of them and other customers have the others; 0 for a machine that
	// has these alone.
	MachineGpuCount int
	// The image it runs, whose measurements its quote carries; empty takes the service's.
	Image string
	// Where its host says it stands, which nothing signs.
	Region string
	// How many calls it takes at once; 0 for no limit.
	Capacity int
	// Its load as the provider claims it, in thousandths.
	LoadHintMilli uint32
	// How long, on the clock, it holds each answer.
	FirstToken time.Duration
}

// One model the TEE half serves.
type FakeTeeModel struct {
	// Its provider id, canonical name, window and prices. A cache write is billed as plain input.
	Model *FakeInferenceModel
	// The policy's identity of its weights, and its bench, for a model two sellers serve.
	Weights    string
	BenchTasks string
	BenchScore *int32
	// How many of a machine's GPUs each instance uses, as the policy fixes it; 0 takes the number of its first instance
	// that has any.
	GpuCount  uint32
	Instances []*FakeTeeInstanceArgs
}

// What ServeTee builds on.
type FakeTeeServeArgs struct {
	// Nil takes DefaultFakeTeeServiceSettings.
	Settings *FakeTeeServiceSettings
	// Required: whose roots and collateral its evidence stands on.
	Tee *FakeTeeEvidence
	// The provider's id in the policy and its models' names; empty takes the kind, which only chutes may.
	Slug string
	// The hosts; empty takes the provider's own host, and llm.<slug>.example.
	ApiHost   string
	PlainHost string
	// Where its gamma service answers; empty takes the API host. The broker's adapter reads a host of its own there,
	// whatever routes the policy pins.
	GammaHost string
	// The key the broker calls with; empty takes one from the seed.
	ApiKey string
	// The image its instances run unless they name one; empty takes "<slug> vm".
	Image  string
	Models []*FakeTeeModel
	// The GPU model its profiles name for instances with GPUs; empty takes b200.
	GpuModel string
	// A prompt cache, each instance's its own: where set, a call's input and cache reads come from it.
	Cache *FakePrefixCache
	// Whether it answers in Chutes' streamed form (provider_tee_stream.go) rather than whole.
	Streams bool
}

// One read of the evidence endpoint.
type FakeTeeEvidenceRead struct {
	ModelId string
	Nonce   string
	// The instances whose evidence it answered, and the SHA-256 of the body each signed, by which a device names the
	// evidence it verified.
	InstanceIds []string
	BodySha256s map[string][sha256.Size]byte
	Err         error
}

// One read of the instance list.
type FakeTeeListRead struct {
	ModelId     string
	InstanceIds []string
	Err         error
}

// One read of the gamma service.
type FakeTeeGammaRead struct {
	Path string
	// The hotkey that signed, and the balance it was answered; both empty for the public document.
	Hotkey          string
	BalanceMicroUsd int64
	Err             error
}

// One request on the route outside the TEE.
type FakeTeePlainRequest struct {
	Method string
	Target string
	Header http.Header
	Body   []byte
}

// A provider's TEE half. See the file header.
type FakeTeeService struct {
	settings  *FakeTeeServiceSettings
	provider  *FakeInferenceProvider
	tee       *FakeTeeEvidence
	slug      string
	apiHost   string
	plainHost string
	gammaHost string
	apiKey    string
	image     string
	gpuModel  string
	cache     *FakePrefixCache
	streams   bool
	seed      string
	clock     sidecar.Clock
	start     time.Time

	stateLock     sync.Mutex
	models        []*FakeTeeModel
	instances     []*FakeTeeInstance
	instanceCount int
	nonceCount    uint64
	nonces        map[string]*fakeTeeNonce
	turns         []*FakeTeeTurn
	calls         []*FakeTeeCall
	refusals      []*FakeInferenceRefusal
	reads         []*FakeTeeEvidenceRead
	readTimes     []time.Time
	lists         []*FakeTeeListRead
	plain         []*FakeTeePlainRequest
	gammaReads    []*FakeTeeGammaRead
	// closed and replaced at each gamma read
	gammaRead      chan struct{}
	faultCounts    map[string]int
	gpuFaultCounts map[FakeGpuFault]int
	listFailing    bool
	gammaFailing   bool
	lastFrame      []byte
	records        *FakeUsageRecords
}

// A one-use nonce as given.
type fakeTeeNonce struct {
	instance *FakeTeeInstance
	expires  time.Time
	spent    bool
}

// One instance, as the test steers it.
type FakeTeeInstance struct {
	service     *FakeTeeService
	id          string
	platform    string
	gpus        []string
	machine     int
	region      string
	loadHint    uint32
	rsaKey      *rsa.PrivateKey
	certificate *x509.Certificate

	// guarded by the service's stateLock
	modelId     string
	image       string
	capacity    int
	firstToken  time.Duration
	key         *mlkem.DecapsulationKey768
	keyCount    int
	faults      *FakeTeeInstanceFaults
	withdrawn   bool
	activeCount int
}

// The process's RSA keys for test VMs, each made once: the instance at place n of every service holds key n, so the
// instances of one service never share one.
var fakeVmKeys = struct {
	stateLock sync.Mutex
	keys      []*rsa.PrivateKey
}{}

func fakeVmKey(index int) (*rsa.PrivateKey, error) {
	fakeVmKeys.stateLock.Lock()
	defer fakeVmKeys.stateLock.Unlock()
	for len(fakeVmKeys.keys) <= index {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		fakeVmKeys.keys = append(fakeVmKeys.keys, key)
	}
	return fakeVmKeys.keys[index], nil
}

// Serves args' models from this provider's listener. See the file header.
func (self *FakeInferenceProvider) ServeTee(args *FakeTeeServeArgs) (*FakeTeeService, error) {
	if args == nil || args.Tee == nil || len(args.Models) == 0 {
		return nil, fmt.Errorf("%w: a TEE half needs evidence to stand on and a model", ErrFakeProviderInvalid)
	}
	slug := args.Slug
	if slug == "" && self.kind == FakeInferenceProviderChutes {
		slug = string(self.kind)
	}
	if slug == "" {
		return nil, fmt.Errorf("%w: a TEE provider of kind %q names its slug", ErrFakeProviderInvalid, self.kind)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeTeeServiceSettings()
	}
	or := func(value string, fallback string) string {
		if value == "" {
			return fallback
		}
		return value
	}
	seed := self.seed + " tee " + slug
	service := &FakeTeeService{
		settings:    settings,
		provider:    self,
		tee:         args.Tee,
		slug:        slug,
		apiHost:     strings.ToLower(or(args.ApiHost, self.host)),
		plainHost:   strings.ToLower(or(args.PlainHost, "llm."+slug+".example")),
		gammaHost:   strings.ToLower(or(args.GammaHost, or(args.ApiHost, self.host))),
		apiKey:      or(args.ApiKey, "test-key-"+hex.EncodeToString(fakeBytes(seed, "api key", 16))),
		image:       or(args.Image, slug+" vm"),
		gpuModel:    or(args.GpuModel, "b200"),
		cache:       args.Cache,
		streams:     args.Streams,
		seed:        seed,
		clock:       self.clock,
		start:       self.clock.Now(),
		nonces:      map[string]*fakeTeeNonce{},
		gammaRead:   make(chan struct{}),
		faultCounts: map[string]int{},
		records:     NewFakeUsageRecords(),

		gpuFaultCounts: map[FakeGpuFault]int{},
	}
	for _, model := range args.Models {
		if err := service.AddModel(model); err != nil {
			return nil, err
		}
	}
	self.https.handle(service.apiHost, http.HandlerFunc(service.serveApi))
	self.https.handle(service.plainHost, http.HandlerFunc(service.servePlain))
	if service.gammaHost != service.apiHost {
		self.https.handle(service.gammaHost, http.HandlerFunc(service.serveGamma))
	}
	return service, nil
}

// A VM's own certificate, which its machine makes at its start and no root vouches for.
func (self *FakeTeeService) vmCertificate(instanceId string, key *rsa.PrivateKey) (*x509.Certificate, error) {
	return fakeTeeCertificate(&x509.Certificate{
		SerialNumber: fakeTeeSerial(self.seed, "vm "+instanceId),
		Subject:      pkix.Name{CommonName: instanceId, Organization: []string{"urnetwork sidecar test"}},
		NotBefore:    self.start.Add(-self.settings.CertificateBackdate),
		NotAfter:     self.start.Add(self.settings.CertificateLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, nil, &key.PublicKey, key)
}

// Serves model from now on, with its instances.
func (self *FakeTeeService) AddModel(model *FakeTeeModel) error {
	if model == nil || model.Model == nil || model.Model.ModelId == "" {
		return fmt.Errorf("%w: a TEE model with no id", ErrFakeProviderInvalid)
	}
	copied := *model
	self.stateLock.Lock()
	taken := self.modelWithLock(model.Model.ModelId) != nil
	if !taken {
		self.models = append(self.models, &copied)
	}
	self.stateLock.Unlock()
	if taken {
		return fmt.Errorf("%w: model %q twice", ErrFakeProviderInvalid, model.Model.ModelId)
	}
	for _, instance := range model.Instances {
		if _, err := self.AddInstance(model.Model.ModelId, instance); err != nil {
			return err
		}
	}
	return nil
}

// Adds an instance to the model of modelId, as a provider's new host does.
func (self *FakeTeeService) AddInstance(modelId string, args *FakeTeeInstanceArgs) (*FakeTeeInstance, error) {
	if args == nil {
		args = &FakeTeeInstanceArgs{}
	}
	self.stateLock.Lock()
	index := self.instanceCount
	self.instanceCount += 1
	known := self.modelWithLock(modelId) != nil
	self.stateLock.Unlock()
	if !known {
		return nil, fmt.Errorf("%w: model %q", ErrFakeTeeUnserved, modelId)
	}
	instance := &FakeTeeInstance{
		service: self, id: args.Id, platform: args.Platform, gpus: slices.Clone(args.Gpus), machine: max(len(args.Gpus), args.MachineGpuCount), region: args.Region,
		loadHint: args.LoadHintMilli, modelId: modelId, image: args.Image, capacity: args.Capacity, firstToken: args.FirstToken,
		faults: &FakeTeeInstanceFaults{},
	}
	if instance.id == "" {
		drawn := hex.EncodeToString(fakeBytes(self.seed, fmt.Sprintf("instance %d", index), 16))
		instance.id = drawn[0:8] + "-" + drawn[8:12] + "-" + drawn[12:16] + "-" + drawn[16:20] + "-" + drawn[20:]
	}
	if instance.platform == "" {
		instance.platform = self.slug + " " + instance.id
	}
	if instance.image == "" {
		instance.image = self.image
	}
	var err error
	if instance.key, err = self.instanceKey(instance.id, 0); err != nil {
		return nil, err
	}
	if instance.rsaKey, err = fakeVmKey(index); err != nil {
		return nil, err
	}
	if instance.certificate, err = self.vmCertificate(instance.id, instance.rsaKey); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.instanceWithLock(instance.id) != nil {
		return nil, fmt.Errorf("%w: instance %q twice", ErrFakeProviderInvalid, instance.id)
	}
	self.instances = append(self.instances, instance)
	return instance, nil
}

func (self *FakeTeeService) instanceKey(instanceId string, index int) (*mlkem.DecapsulationKey768, error) {
	return mlkem.NewDecapsulationKey768(fakeBytes(self.seed, fmt.Sprintf("e2e key %s %d", instanceId, index), mlkem.SeedSize))
}

func (self *FakeTeeService) modelWithLock(modelId string) *FakeTeeModel {
	for _, model := range self.models {
		if model.Model.ModelId == modelId {
			return model
		}
	}
	return nil
}

func (self *FakeTeeService) instanceWithLock(id string) *FakeTeeInstance {
	for _, instance := range self.instances {
		if instance.id == id {
			return instance
		}
	}
	return nil
}

// Its slug, as the policy and its models' names carry it.
func (self *FakeTeeService) Slug() string {
	return self.slug
}

// The host of its evidence, list and invoke routes, and the one outside the TEE.
func (self *FakeTeeService) ApiHost() string {
	return self.apiHost
}

func (self *FakeTeeService) PlainHost() string {
	return self.plainHost
}

// The host of its gamma service.
func (self *FakeTeeService) GammaHost() string {
	return self.gammaHost
}

// The key the broker calls with.
func (self *FakeTeeService) ApiKey() string {
	return self.apiKey
}

func (self *FakeTeeService) Settings() *FakeTeeServiceSettings {
	return self.settings
}

// The instances still served of the model of modelId, or of every model for an empty one.
func (self *FakeTeeService) Instances(modelId string) []*FakeTeeInstance {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.servedWithLock(modelId)
}

func (self *FakeTeeService) servedWithLock(modelId string) []*FakeTeeInstance {
	served := []*FakeTeeInstance{}
	for _, instance := range self.instances {
		if !instance.withdrawn && (modelId == "" || instance.modelId == modelId) {
			served = append(served, instance)
		}
	}
	return served
}

// The instance of id, nil for none.
func (self *FakeTeeService) Instance(id string) *FakeTeeInstance {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.instanceWithLock(id)
}

// Gives the model of modelId another provider id, as a provider's redeploy does; its instances go with it.
func (self *FakeTeeService) RenameModel(modelId string, newModelId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	model := self.modelWithLock(modelId)
	if model == nil || newModelId == "" || self.modelWithLock(newModelId) != nil {
		return fmt.Errorf("%w: rename %q to %q", ErrFakeTeeUnserved, modelId, newModelId)
	}
	renamed := *model.Model
	renamed.CanonicalModel, renamed.ModelId = model.Model.canonical(), newModelId
	model.Model = &renamed
	for _, instance := range self.instances {
		if instance.modelId == modelId {
			instance.modelId = newModelId
		}
	}
	return nil
}

// Makes the instance list answer 503, or answer again.
func (self *FakeTeeService) SetListFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listFailing = failing
}

// Makes the gamma service's two reads answer 503, or answer again. A signed call is still paid from the balance.
func (self *FakeTeeService) SetGammaFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.gammaFailing = failing
}

// How often an evidence answer carried fault (a FakeInstanceFault or FakeTeeFault by its word), or an answer was
// tampered with (a FakeTeeTamper).
func (self *FakeTeeService) FaultCount(fault string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.faultCounts[fault]
}

// How often an evidence answer carried a GPU with fault, whose words a CPU's faults share.
func (self *FakeTeeService) GpuFaultCount(fault FakeGpuFault) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.gpuFaultCounts[fault]
}

// Every evidence read, instance list read and request outside the TEE, each oldest first.
func (self *FakeTeeService) EvidenceReads() []*FakeTeeEvidenceRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reads)
}

func (self *FakeTeeService) ListReads() []*FakeTeeListRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lists)
}

// Every read of the gamma service, oldest first, and a channel that closes at the next: a test subscribes, then reads
// GammaReads, then waits on it.
func (self *FakeTeeService) GammaReads() []*FakeTeeGammaRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.gammaReads)
}

func (self *FakeTeeService) GammaRead() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.gammaRead
}

func (self *FakeTeeService) PlainRequests() []*FakeTeePlainRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.plain)
}

// Every request refused, oldest first.
func (self *FakeTeeService) Refusals() []*FakeInferenceRefusal {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.refusals)
}

// The policy's line for the provider as it stands: its models, one profile for each image and GPU count
// its machines run, and its transport. FakeTeeEvidence.ApplyPolicy pins the CPU vendors' roots beside it.
func (self *FakeTeeService) PolicyProvider() *sidecar.ComputePolicyProvider {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	envelope := fakeTeeEnvelopeBuffered
	if self.streams {
		envelope = fakeTeeEnvelopeStreamed
	}
	line := &sidecar.ComputePolicyProvider{
		Id:      self.slug,
		Cpus:    []string{sidecar.ComputePolicyCpuTdx},
		Schemes: []string{sidecar.ComputePolicySchemeChutesE2e},
		Label:   sidecar.ComputeLabelAp,
		Roots:   []*sidecar.ComputePolicyProviderRoot{},
		Transport: &sidecar.ComputePolicyTeeTransport{
			Evidence:      sidecar.ComputePolicyTeeEndpoint{Host: self.apiHost, Path: "/chutes/{model}/evidence"},
			InstanceList:  sidecar.ComputePolicyTeeEndpoint{Host: self.apiHost, Path: "/e2e/instances/{model}"},
			Invoke:        sidecar.ComputePolicyTeeEndpoint{Host: self.apiHost, Path: fakeTeeInvokePath},
			BindingScheme: sidecar.ComputePolicySchemeChutesE2e,
			Envelope:      envelope,
			InvokeHeaders: []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"},
		},
	}
	for _, model := range self.models {
		line.Models = append(line.Models, &sidecar.ComputePolicyModel{
			Model: model.Model.canonical(), ProviderModelId: model.Model.ModelId,
			Weights: model.Weights, BenchTasks: model.BenchTasks, BenchScore: model.BenchScore, GpuCount: self.gpuCountWithLock(model),
		})
	}
	for _, instance := range self.instances {
		shape := fakeTeeShape(instance.image, instance.machine)
		id := strings.ReplaceAll(fmt.Sprintf("%s-tdx-%s", self.slug, shape), " ", "-")
		if line.Profile(id) != nil {
			continue
		}
		profile := self.tee.TdxProfile(id, self.tee.TdxImage(shape), false)
		if 0 < len(instance.gpus) {
			profile.GpuModel, profile.GpuCount = self.gpuModel, uint32(instance.machine)
		}
		line.Profiles = append(line.Profiles, profile)
	}
	return line
}

// How many GPUs the policy gives an instance of model (FakeTeeModel.GpuCount).
func (self *FakeTeeService) gpuCountWithLock(model *FakeTeeModel) uint32 {
	if model.GpuCount != 0 {
		return model.GpuCount
	}
	for _, instance := range self.instances {
		if instance.modelId == model.Model.ModelId && 0 < len(instance.gpus) {
			return uint32(len(instance.gpus))
		}
	}
	return 0
}

// The measured image of a machine: the image it runs and how many GPUs it was launched with, which a TD's registers
// tell apart, so a profile naming GPUs never matches a machine without them.
func fakeTeeShape(image string, gpuCount int) string {
	if gpuCount == 0 {
		return image
	}
	return fmt.Sprintf("%s %d gpus", image, gpuCount)
}

// Puts the provider's line in policy, in place of one of its slug.
func (self *FakeTeeService) ApplyPolicy(policy *sidecar.ComputePolicy) {
	policy.Providers = slices.DeleteFunc(policy.Providers, func(line *sidecar.ComputePolicyProvider) bool { return line.Id == self.slug })
	policy.Providers = append(policy.Providers, self.PolicyProvider())
}

// Its id.
func (self *FakeTeeInstance) Id() string {
	return self.id
}

// The E2E public key it serves under now.
func (self *FakeTeeInstance) PublicKey() []byte {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	return self.key.EncapsulationKey().Bytes()
}

// Its CPU's identity, as a policy's custody or revoked line names it.
func (self *FakeTeeInstance) Chip() (*sidecar.ComputePolicyChip, error) {
	ppid, err := self.service.tee.TdxPpid(self.platform)
	if err != nil {
		return nil, err
	}
	return &sidecar.ComputePolicyChip{Kind: sidecar.ComputePolicyChipIntelPpid, Id: ppid}, nil
}

// Gives its evidence faults from the next read on, in place of those it had; nil for none.
func (self *FakeTeeInstance) SetFaults(faults *FakeTeeInstanceFaults) error {
	if faults == nil {
		faults = &FakeTeeInstanceFaults{}
	}
	for _, fault := range faults.Wrapper {
		if !slices.Contains(FakeInstanceFaults, fault) {
			return fmt.Errorf("%w: no instance fault %q", ErrFakeProviderInvalid, fault)
		}
		if slices.Contains(fakeInstanceFaultsGpu, fault) && len(self.gpus) == 0 {
			return fmt.Errorf("%w: instance %s has no GPU to miss", ErrFakeProviderInvalid, self.id)
		}
	}
	if err := fakeTeeCheckFaults(faults.Cpu, FakeTeeFaultsOf(sidecar.ComputePolicyCpuTdx)...); err != nil {
		return err
	}
	for name, gpuFaults := range faults.Gpu {
		if !slices.Contains(self.gpus, name) {
			return fmt.Errorf("%w: instance %s has no GPU %q", ErrFakeProviderInvalid, self.id, name)
		}
		for _, fault := range gpuFaults {
			if !slices.Contains(FakeGpuFaults, fault) {
				return fmt.Errorf("%w: no GPU fault %q", ErrFakeProviderInvalid, fault)
			}
		}
	}
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	self.faults = faults
	return nil
}

// How many calls it takes at once from now on; 0 for no limit, negative for none at all.
func (self *FakeTeeInstance) SetCapacity(count int) {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	self.capacity = count
}

// How long it holds each answer from now on.
func (self *FakeTeeInstance) SetFirstToken(wait time.Duration) {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	self.firstToken = wait
}

// The image it runs from now on, as after a provider's upgrade.
func (self *FakeTeeInstance) SetImage(image string) {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	self.image = image
}

// Gives it a new E2E key, as a restarted instance makes; nonces and envelopes for the old one open nothing.
func (self *FakeTeeInstance) RotateKey() error {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	key, err := self.service.instanceKey(self.id, self.keyCount+1)
	if err != nil {
		return err
	}
	self.key = key
	self.keyCount += 1
	self.service.dropNoncesWithLock(self)
	return nil
}

// Takes it out of service: it leaves the list, and a call under a nonce it gave before finds it gone and never runs.
func (self *FakeTeeInstance) Withdraw() {
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	self.withdrawn = true
}

func (self *FakeTeeService) dropNoncesWithLock(instance *FakeTeeInstance) {
	for nonce, given := range self.nonces {
		if given.instance == instance {
			delete(self.nonces, nonce)
		}
	}
}

// The GPU nonce chutes-e2e-v1 derives: SHA-256 of the device's nonce in lower-case hex and the E2E key in base64.
func FakeChutesGpuNonce(nonceHex string, publicKey []byte) []byte {
	sum := sha256.Sum256([]byte(nonceHex + base64.StdEncoding.EncodeToString(publicKey)))
	return sum[:]
}

// One entry of the evidence answer.
type fakeTeeEntryJson struct {
	InstanceId   string `json:"instance_id"`
	TeeType      string `json:"tee_type"`
	Quote        string `json:"quote"`
	Certificate  string `json:"certificate"`
	Signature    string `json:"signature"`
	AttestedBody string `json:"attested_body"`
}

type fakeTeeBodyJson struct {
	Evidence *fakeTeeBodyEvidenceJson `json:"evidence"`
	Nonce    string                   `json:"nonce"`
}

type fakeTeeBodyEvidenceJson struct {
	Quote string `json:"quote"`
	// Each a JSON list as text, so that the quote covers its very bytes.
	GpuEvidence      string              `json:"gpu_evidence"`
	NvswitchEvidence string              `json:"nvswitch_evidence"`
	Workload         fakeTeeWorkloadJson `json:"workload"`
}

type fakeTeeWorkloadJson struct {
	ImageDigest string `json:"image_digest"`
	ChuteId     string `json:"chute_id"`
	ConfigId    string `json:"config_id"`
}

// The quote's report data for this evidence: the SHA-256 over n, the image, the chute, the configuration and the two
// texts, and the certificate's key.
func (self *fakeTeeBodyEvidenceJson) reportData(gpuNonce []byte, imageSha256 [sha256.Size]byte, spki [sha256.Size]byte) [abi.ReportDataSize]byte {
	covered := append(slices.Clone(gpuNonce), imageSha256[:]...)
	for _, text := range []string{self.Workload.ChuteId, self.Workload.ConfigId, self.GpuEvidence, self.NvswitchEvidence} {
		sum := sha256.Sum256([]byte(text))
		covered = append(covered, sum[:]...)
	}
	session := sha256.Sum256(covered)
	reportData := [abi.ReportDataSize]byte{}
	copy(reportData[:], session[:])
	copy(reportData[sha256.Size:], spki[:])
	return reportData
}

type fakeTeeGpuEntry struct {
	Evidence    string `json:"evidence"`
	Certificate string `json:"certificate"`
	// A mode flag that no GPU signs, which a device takes for nothing.
	CcMode string `json:"cc_mode,omitempty"`
}

// What one entry is made from, read under the lock.
type fakeTeeEntryArgs struct {
	instance  *FakeTeeInstance
	image     string
	chuteId   string
	publicKey []byte
	faults    *FakeTeeInstanceFaults
}

// Its GPUs' and NVSwitches' evidence over gpuNonce, as the body's two texts.
func (self *FakeTeeService) gpuTexts(args *fakeTeeEntryArgs, gpuNonce []byte) (string, string, error) {
	instance := args.instance
	cards, switches := []*fakeTeeGpuEntry{}, []*fakeTeeGpuEntry{}
	if 0 < len(instance.gpus) && !slices.Contains(args.faults.Wrapper, FakeInstanceFaultGpuMissing) {
		gpus, err := self.tee.GpuEvidence(&FakeGpuEvidenceArgs{Model: self.gpuModel, Gpus: instance.gpus, MachineGpuCount: instance.machine, Nonce: gpuNonce, Faults: args.faults.Gpu})
		if err != nil {
			return "", "", err
		}
		for index, item := range gpus.Items {
			entry := &fakeTeeGpuEntry{Evidence: item.Evidence, Certificate: item.Certificate}
			if slices.Contains(args.faults.Gpu[instance.gpus[index]], FakeGpuFaultModeFlag) {
				entry.CcMode = "on"
			}
			cards = append(cards, entry)
		}
		if slices.Contains(args.faults.Wrapper, FakeInstanceFaultGpuShort) {
			cards = cards[:len(cards)-1]
		}
		for _, item := range gpus.Switches {
			switches = append(switches, &fakeTeeGpuEntry{Evidence: item.Evidence, Certificate: item.Certificate})
		}
	}
	cardText, err := json.Marshal(cards)
	if err != nil {
		return "", "", err
	}
	switchText, err := json.Marshal(switches)
	return string(cardText), string(switchText), err
}

// The entry of args for nonceHex, and its signed body's SHA-256.
func (self *FakeTeeService) entry(args *fakeTeeEntryArgs, nonceHex string) (*fakeTeeEntryJson, [sha256.Size]byte, error) {
	none := [sha256.Size]byte{}
	instance := args.instance
	has := func(fault FakeInstanceFault) bool { return slices.Contains(args.faults.Wrapper, fault) }
	if has(FakeInstanceFaultReplay) {
		nonceHex = hex.EncodeToString(fakeBytes(self.seed, "replayed evidence "+nonceHex, 32))
	}
	publicKey := args.publicKey
	if has(FakeInstanceFaultKey) {
		other, err := self.instanceKey(instance.id+" unbound", 0)
		if err != nil {
			return nil, none, err
		}
		publicKey = other.EncapsulationKey().Bytes()
	}
	spki := sha256.Sum256(instance.certificate.RawSubjectPublicKeyInfo)
	if has(FakeInstanceFaultCertificate) {
		spki = sha256.Sum256([]byte("another machine's key"))
	}
	gpuNonce := FakeChutesGpuNonce(nonceHex, publicKey)
	imageSha256 := sha256.Sum256([]byte(self.seed + " container of " + args.chuteId))
	carried := &fakeTeeBodyEvidenceJson{Workload: fakeTeeWorkloadJson{
		ImageDigest: "sha256:" + hex.EncodeToString(imageSha256[:]), ChuteId: args.chuteId, ConfigId: "configuration of " + args.chuteId,
	}}
	err := error(nil)
	if carried.GpuEvidence, carried.NvswitchEvidence, err = self.gpuTexts(args, gpuNonce); err != nil {
		return nil, none, err
	}
	quoteArgs := &FakeTdxQuoteArgs{Platform: instance.platform, Measurements: self.tee.TdxImage(fakeTeeShape(args.image, instance.machine)),
		ReportData: carried.reportData(gpuNonce, imageSha256, spki)}
	if slices.Contains(args.faults.Cpu, FakeTeeFaultReplayedNonce) {
		// the quote the machine answers again, made for an earlier nonce
		earlier := *quoteArgs
		earlier.ReportData = carried.reportData(FakeChutesGpuNonce(hex.EncodeToString(fakeBytes(self.seed, "earlier than "+nonceHex, 32)), publicKey), imageSha256, spki)
		if _, err := self.tee.TdxQuote(&earlier); err != nil {
			return nil, none, err
		}
	}
	quoteArgs.Faults = args.faults.Cpu
	quote, err := self.tee.TdxQuote(quoteArgs)
	if err != nil {
		return nil, none, err
	}
	carried.Quote = base64.StdEncoding.EncodeToString(quote)
	body := &fakeTeeBodyJson{Nonce: nonceHex, Evidence: carried}
	if has(FakeInstanceFaultBodyNonce) {
		body.Nonce = hex.EncodeToString(fakeBytes(self.seed, "another body nonce", 32))
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, none, err
	}
	digest := sha256.Sum256(encoded)
	signature, err := rsa.SignPKCS1v15(nil, instance.rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return nil, none, err
	}
	if has(FakeInstanceFaultSignature) {
		signature[len(signature)-1] ^= 0x01
	}
	answerQuote := slices.Clone(quote)
	if has(FakeInstanceFaultAnswerQuote) {
		answerQuote[len(answerQuote)-1] ^= 0x01
	}
	return &fakeTeeEntryJson{
		InstanceId:   instance.id,
		TeeType:      "tdx",
		Quote:        base64.StdEncoding.EncodeToString(answerQuote),
		Certificate:  base64.StdEncoding.EncodeToString(instance.certificate.Raw),
		Signature:    base64.StdEncoding.EncodeToString(signature),
		AttestedBody: base64.StdEncoding.EncodeToString(encoded),
	}, digest, nil
}

// The evidence answer for the model of modelId over nonceHex, as the endpoint gives it, its faults counted.
func (self *FakeTeeService) EvidenceDocument(modelId string, nonceHex string) ([]byte, error) {
	return self.evidence(&FakeTeeEvidenceRead{ModelId: modelId, Nonce: nonceHex})
}

// The same for read, which it completes with what the answer carried.
func (self *FakeTeeService) evidence(read *FakeTeeEvidenceRead) ([]byte, error) {
	modelId, nonceHex := read.ModelId, read.Nonce
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != 32 || nonceHex != strings.ToLower(nonceHex) {
		return nil, fmt.Errorf("%w: evidence answers a nonce of 32 bytes in lower-case hex", ErrFakeProviderInvalid)
	}
	self.stateLock.Lock()
	if self.modelWithLock(modelId) == nil {
		self.stateLock.Unlock()
		return nil, fmt.Errorf("%w: model %q", ErrFakeTeeUnserved, modelId)
	}
	entries := []*fakeTeeEntryArgs{}
	failed, excluded, answered := []string{}, []string{}, []string{}
	// what the answer carries, counted once it is made
	carried, gpuCarried := []string{}, []FakeGpuFault{}
	for _, instance := range self.servedWithLock(modelId) {
		if index := slices.IndexFunc(fakeInstanceFaultsAbsent, func(fault FakeInstanceFault) bool {
			return slices.Contains(instance.faults.Wrapper, fault)
		}); 0 <= index {
			fault := fakeInstanceFaultsAbsent[index]
			carried = append(carried, string(fault))
			switch fault {
			case FakeInstanceFaultFailed:
				failed = append(failed, instance.id)
			case FakeInstanceFaultExcluded:
				excluded = append(excluded, instance.id)
			}
			continue
		}
		for _, fault := range instance.faults.Wrapper {
			carried = append(carried, string(fault))
		}
		for _, fault := range instance.faults.Cpu {
			carried = append(carried, string(fault))
		}
		if !slices.Contains(instance.faults.Wrapper, FakeInstanceFaultGpuMissing) {
			for name, faults := range instance.faults.Gpu {
				if slices.Contains(instance.faults.Wrapper, FakeInstanceFaultGpuShort) && name == instance.gpus[len(instance.gpus)-1] {
					continue
				}
				gpuCarried = append(gpuCarried, faults...)
			}
		}
		entries = append(entries, &fakeTeeEntryArgs{
			instance: instance, image: instance.image, chuteId: modelId, publicKey: instance.key.EncapsulationKey().Bytes(), faults: instance.faults,
		})
		answered = append(answered, instance.id)
	}
	self.stateLock.Unlock()
	evidence := []*fakeTeeEntryJson{}
	bodySha256s := map[string][sha256.Size]byte{}
	for _, args := range entries {
		entry, bodySha256, err := self.entry(args, nonceHex)
		if err != nil {
			return nil, err
		}
		evidence = append(evidence, entry)
		bodySha256s[entry.InstanceId] = bodySha256
	}
	document, err := json.Marshal(map[string]any{"evidence": evidence, "failed_instance_ids": failed, "excluded_instance_ids": excluded})
	if err != nil {
		return nil, err
	}
	read.InstanceIds, read.BodySha256s = answered, bodySha256s
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, fault := range carried {
		self.faultCounts[fault] += 1
	}
	for _, fault := range gpuCarried {
		self.gpuFaultCounts[fault] += 1
	}
	return document, nil
}

// Records and answers a refusal.
func (self *FakeTeeService) refuse(writer http.ResponseWriter, request *http.Request, status int, err error) {
	self.stateLock.Lock()
	self.refusals = append(self.refusals, &FakeInferenceRefusal{
		Method: request.Method, Target: request.URL.RequestURI(), Status: status, Reason: err.Error(), Err: err,
	})
	self.stateLock.Unlock()
	fakeTeeWriteJson(writer, status, map[string]string{"error": err.Error()})
}

// The hotkey that signed request, by btauth/1 of a sender the provider trusts and has not stopped, or the refusal's
// status and why.
func (self *FakeTeeService) signer(request *http.Request, body []byte) (string, int, error) {
	signer, _, err := self.provider.verifyBtauth(request, body)
	if err != nil {
		return "", http.StatusUnauthorized, err
	}
	self.provider.stateLock.Lock()
	defer self.provider.stateLock.Unlock()
	if self.provider.stopped[signer.Hotkey()] {
		return "", http.StatusForbidden, ErrFakeTeeHotkeyStopped
	}
	return signer.Hotkey(), 0, nil
}

// Whether request may use a paid route: the API key, which names no hotkey, or a signature, whose hotkey it gives.
func (self *FakeTeeService) authorized(request *http.Request, body []byte) (string, int, error) {
	if request.Header.Get(fakeBtauthHeaderSignature) != "" {
		return self.signer(request, body)
	}
	if request.Header.Get("Authorization") != "Bearer "+self.apiKey {
		return "", http.StatusUnauthorized, ErrFakeTeeUnauthorized
	}
	return "", 0, nil
}

// The API host's routes.
func (self *FakeTeeService) serveApi(writer http.ResponseWriter, request *http.Request) {
	segments := strings.Split(strings.TrimPrefix(request.URL.Path, "/"), "/")
	switch {
	case request.Method == http.MethodGet && len(segments) == 3 && segments[0] == "chutes" && segments[2] == "evidence":
		self.serveEvidence(writer, request, segments[1])
	case request.Method == http.MethodGet && len(segments) == 3 && segments[0] == "e2e" && segments[1] == "instances":
		self.serveInstances(writer, request, segments[2])
	case request.Method == http.MethodPost && request.URL.Path == fakeTeeInvokePath:
		self.serveInvoke(writer, request)
	case strings.HasPrefix(request.URL.Path, "/gamma/") && self.gammaHost == self.apiHost:
		self.serveGamma(writer, request)
	default:
		self.refuse(writer, request, http.StatusNotFound, fmt.Errorf("%w: %s %s", ErrFakeTeeUnserved, request.Method, request.URL.Path))
	}
}

func (self *FakeTeeService) serveEvidence(writer http.ResponseWriter, request *http.Request, modelId string) {
	read := &FakeTeeEvidenceRead{ModelId: modelId, Nonce: request.URL.Query().Get("nonce")}
	now := self.clock.Now()
	self.stateLock.Lock()
	self.readTimes = slices.DeleteFunc(self.readTimes, func(at time.Time) bool { return !now.Before(at.Add(self.settings.EvidenceReadWindow)) })
	limited := 0 < self.settings.EvidenceReadMaxCount && self.settings.EvidenceReadMaxCount <= len(self.readTimes)
	if !limited {
		self.readTimes = append(self.readTimes, now)
	} else if self.settings.EvidenceRetryAfterSent {
		// whole seconds, the last one begun
		wait := self.readTimes[0].Add(self.settings.EvidenceReadWindow).Sub(now)
		writer.Header().Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
	}
	self.stateLock.Unlock()
	var document []byte
	status := http.StatusTooManyRequests
	if limited {
		read.Err = ErrFakeTeeRate
	} else {
		status = http.StatusBadRequest
		document, read.Err = self.evidence(read)
		if errors.Is(read.Err, ErrFakeTeeUnserved) {
			status = http.StatusNotFound
		}
	}
	self.stateLock.Lock()
	self.reads = append(self.reads, read)
	self.stateLock.Unlock()
	if read.Err != nil {
		self.refuse(writer, request, status, read.Err)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Write(document)
}

// The gamma service's two reads. A provider on no subnet has none.
func (self *FakeTeeService) serveGamma(writer http.ResponseWriter, request *http.Request) {
	read := &FakeTeeGammaRead{Path: request.URL.Path}
	self.stateLock.Lock()
	failing := self.gammaFailing
	self.stateLock.Unlock()
	status := http.StatusOK
	var answer any
	switch {
	case self.provider.netuid == 0 || request.Method != http.MethodGet || read.Path != fakeGammaServicesPath && read.Path != fakeGammaBalancePath:
		status, read.Err = http.StatusNotFound, fmt.Errorf("%w: %s %s", ErrFakeTeeUnserved, request.Method, read.Path)
	case failing:
		status, read.Err = http.StatusServiceUnavailable, ErrFakeTeeGammaFailing
	case read.Path == fakeGammaServicesPath:
		answer = map[string]any{
			"publishers": []map[string]any{{"netuid": self.provider.netuid, "hotkey": self.provider.receiverHotkey}},
			"payments":   []map[string]any{{"type": "gamma", "signature": fakeBtauthProtocol, "balance": "https://" + self.gammaHost + fakeGammaBalancePath}},
		}
	default:
		if read.Hotkey, status, read.Err = self.signer(request, nil); read.Err == nil {
			read.BalanceMicroUsd = self.provider.Balance(read.Hotkey)
			status, answer = http.StatusOK, map[string]any{"hotkey": read.Hotkey, "balance_micro": read.BalanceMicroUsd}
		}
	}
	self.stateLock.Lock()
	self.gammaReads = append(self.gammaReads, read)
	close(self.gammaRead)
	self.gammaRead = make(chan struct{})
	self.stateLock.Unlock()
	if read.Err != nil {
		self.refuse(writer, request, status, read.Err)
		return
	}
	fakeTeeWriteJson(writer, status, answer)
}

func (self *FakeTeeService) serveInstances(writer http.ResponseWriter, request *http.Request, modelId string) {
	read := &FakeTeeListRead{ModelId: modelId}
	finish := func(status int, err error) {
		read.Err = err
		self.stateLock.Lock()
		self.lists = append(self.lists, read)
		self.stateLock.Unlock()
		if err != nil {
			self.refuse(writer, request, status, err)
		}
	}
	if _, status, err := self.authorized(request, nil); err != nil {
		finish(status, err)
		return
	}
	type instanceJson struct {
		InstanceId string   `json:"instance_id"`
		E2ePubkey  string   `json:"e2e_pubkey"`
		Nonces     []string `json:"nonces"`
		Region     string   `json:"region,omitempty"`
		LoadMilli  uint32   `json:"load_milli,omitempty"`
	}
	listed := []*instanceJson{}
	expires := self.clock.Now().Add(self.settings.NonceLifetime)
	self.stateLock.Lock()
	failing, known := self.listFailing, self.modelWithLock(modelId) != nil
	if !failing && known {
		for _, instance := range self.servedWithLock(modelId) {
			entry := &instanceJson{
				InstanceId: instance.id, Region: instance.region, LoadMilli: instance.loadHint,
				E2ePubkey: base64.StdEncoding.EncodeToString(instance.key.EncapsulationKey().Bytes()), Nonces: []string{},
			}
			for range self.settings.NoncesPerInstance {
				self.nonceCount += 1
				nonce := hex.EncodeToString(fakeBytes(self.seed, fmt.Sprintf("invoke nonce %d", self.nonceCount), 16))
				self.nonces[nonce] = &fakeTeeNonce{instance: instance, expires: expires}
				entry.Nonces = append(entry.Nonces, nonce)
			}
			listed = append(listed, entry)
			read.InstanceIds = append(read.InstanceIds, instance.id)
		}
	}
	self.stateLock.Unlock()
	switch {
	case failing:
		finish(http.StatusServiceUnavailable, fmt.Errorf("%w: the instance list is failing", ErrFakeTeeUnserved))
	case !known:
		finish(http.StatusNotFound, fmt.Errorf("%w: model %q", ErrFakeTeeUnserved, modelId))
	default:
		finish(0, nil)
		fakeTeeWriteJson(writer, http.StatusOK, map[string]any{"instances": listed})
	}
}

// The route outside the TEE: whatever comes is kept whole and refused, since no TEE call may come this way.
func (self *FakeTeeService) servePlain(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount))
	self.stateLock.Lock()
	self.plain = append(self.plain, &FakeTeePlainRequest{
		Method: request.Method, Target: request.URL.RequestURI(), Header: request.Header.Clone(), Body: body,
	})
	self.stateLock.Unlock()
	self.refuse(writer, request, http.StatusForbidden, ErrFakeTeePlainRoute)
}
