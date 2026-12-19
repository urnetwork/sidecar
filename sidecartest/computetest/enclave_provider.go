//go:build !js

// computetest.FakeEnclaveProvider (CTEST-M14-02; DESIGN-COMPUTE §18's Enclaves, Setup over SSH and Harness management
// rows, §11.3's platform contract, §11.6, §11.7, §4.6): an enclave provider and its VMs, for ENC, SSH and HARN. It
// stands for the provider and the hardware alone: what boots in a VM is FakeEnclaveGuest, in process, whose evidence
// FakeTeeEvidence makes, and a test gives it the real `ur` in enclave mode to run (FakeEnclaveBoot) where ENC's guest is
// what it tests.
//
//	api        the reference provider's API as PROV's reference adapter speaks it (computeservice.ComputeEnclaveSide):
//	           the catalog of shapes, and per VM create, evidence, status and delete (EPC-5), Provider being
//	           computeservice.NewReferenceProvider over it, or the same calls under another slug's id; and beside it what
//	           a provider's API offers that no adapter call needs, start, stop and list, each VM's id, state, machine and
//	           time running
//	forms      EPC-1's four, one per provider (FakeEnclaveForm): URnetwork's image measured at launch; the provider's
//	           image with SHA-256(B) as launch data (MRCONFIGID, HOST_DATA); the provider's image extending a register
//	           with it (RTMR3, or an SVSM vTPM's PCR); and setup over SSH, with or without the installed key and the
//	           enclave id measured into a register. A TEE is TDX or SEV-SNP, one per provider
//	vm         created, booted BootDelay later by the provider's clock on the machine the test places it on
//	           (PlaceNext), and then running until it is stopped, deleted, lost or past VmLifetime; its setup address
//	           under the fourth form is a documentation address on SetupPort, 22 or any other, which the provider's
//	           dialer maps to the VM's SSH server: DialContext for a direct dial, and Resolve and Dial for the broker's
//	           tunnel (computeservice.ComputeTunnelDialer), so the broker's public-address check runs as in production
//	policy     ApplyPolicy lists the provider with its images' measurement profiles, so a device's policy passes its
//	           evidence; FakeTeeEvidence.ApplyPolicy pins the roots
//	failures   Hold keeps every VM at one of §11.6's states before running, until Release, whatever the clock says;
//	           Lose takes a VM without a delete; Suspend suspends the account, its VMs stopped with it where asked;
//	           FailNext fails a call and LoseNextAnswer loses its answer; RewriteBootstrap and AddHostInput are a
//	           miner's acts on what the host hands the next VMs; AllowLateAccess makes the provider's API give its
//	           customer a key, a console or a command into a running guest, which a conforming provider refuses; a VM
//	           made on the same image for another key or enclave is a genuine VM holding other keys, and SwapSetup
//	           answers one VM's setup address with another's, Interpose with whatever a test dials; SetFaults gives a
//	           VM's evidence FakeTeeEvidence's negative vectors
//	placement  a statement the provider's own scheduler signs of where it put a VM, for the indexer role's Where row
//	           (§11.10): no provider offers one and the design gives it no format, so the bytes are the fake's own
//
// Safe for concurrent use. Close ends every VM and waits for what runs in them.

package computetest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	// What the provider does not take: no TEE fake, a CPU type, form, shape, image or spec it has none of.
	ErrFakeEnclaveInvalid = errors.New("computetest: the enclave provider does not take that")
	// No VM of that id was ever made.
	ErrFakeEnclaveVmUnknown = errors.New("computetest: the enclave provider has no such VM")
	// The VM does not run, so nothing in it answers.
	ErrFakeEnclaveVmDown = errors.New("computetest: the VM is not running")
	// The account is suspended: no VM is made or started.
	ErrFakeEnclaveSuspended = errors.New("computetest: the provider suspended the account")
	// The provider gives its customer no key, console or command into a running guest (§11.3's EPC-1).
	ErrFakeEnclaveNoWayIn = errors.New("computetest: the provider gives no way into a running guest")
	// The provider makes no more VMs.
	ErrFakeEnclaveCapacity = errors.New("computetest: the enclave provider has no capacity")
	// The call took effect and its answer was lost (LoseNextAnswer).
	ErrFakeEnclaveAnswerLost = errors.New("computetest: the enclave provider's answer was lost")
	// The provider has closed.
	ErrFakeEnclaveClosed = errors.New("computetest: the enclave provider has closed")
)

// How a provider binds B, EPC-1's forms (§11.3): identifiers.
type FakeEnclaveForm string

const (
	// The first: the VM boots URnetwork's image, measured at launch, B bound through the report data alone.
	FakeEnclaveFormImage FakeEnclaveForm = "image"
	// The second: the provider's image checks B against the launch data, SHA-256(B) as MRCONFIGID or HOST_DATA.
	FakeEnclaveFormLaunchData FakeEnclaveForm = "launch_data"
	// The third: the provider's image extends a register with SHA-256(B), RTMR3 or an SVSM vTPM's PCR.
	FakeEnclaveFormRegister FakeEnclaveForm = "register"
	// The fourth: setup over SSH.
	FakeEnclaveFormSetupSsh FakeEnclaveForm = "setup_ssh"
)

// Every form, in the contract's order.
var FakeEnclaveForms = []FakeEnclaveForm{FakeEnclaveFormImage, FakeEnclaveFormLaunchData, FakeEnclaveFormRegister, FakeEnclaveFormSetupSsh}

// §11.6's states before running, which Hold keeps a VM at.
var fakeEnclaveHeldStates = []protocol.EnclaveState{
	protocol.EnclaveState_ENCLAVE_STATE_REQUESTED,
	protocol.EnclaveState_ENCLAVE_STATE_CREATING,
	protocol.EnclaveState_ENCLAVE_STATE_ATTESTING,
	protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED,
	protocol.EnclaveState_ENCLAVE_STATE_JOINING,
}

// What a placement's signature covers before its statement: an identifier of the fake's own format.
const fakeEnclavePlacementDomain = "urnetwork-sidecar computetest enclave placement v1"

// The provider's settings (QD-702).
type FakeEnclaveProviderSettings struct {
	// The enclave formats' limits, which B, the evidence answer and the provisioning bundle are read under. Nil takes
	// sidecar.DefaultEnclaveFormatSettings.
	Formats *sidecar.EnclaveFormatSettings
	// The catalog's shapes: §11.5's CPU shapes at synthetic prices, 0.05, 0.10 and 0.20 USD an hour, each telling eight
	// VMs' capacity whatever was made; and what one of its "gamma", its dollar, costs: 1,000,000,000 nano-USD.
	Shapes       []*computeservice.ComputeProviderShape
	GammaNanoUsd int64
	// How long after a create a VM boots: 20 s, a reading. Non-positive boots it before the create answers.
	BootDelay time.Duration
	// The longest a VM runs before the provider ends it, its customer not asked: non-positive for no bound, the default.
	VmLifetime time.Duration
	// The size of the payload of the one image version a provider takes where a test gives none, drawn from the seed: 4
	// KiB.
	PayloadByteCount int
	// The machines VMs land on in turn where a test places none: three. A machine's name is its platform's or chip's in
	// FakeTeeEvidence, so two providers over one Tee that use one name share that machine.
	Machines []string
	// The AMD family of the machines of an SEV-SNP provider: Genoa, eligible without custody.
	SnpFamily string
	// The PCR an SVSM vTPM's image extends: 15, a reading, since §11.3 names no index.
	LaunchPcr uint
	// The VMPL a guest above an SVSM asks its own report at: 0, the only one §5.3 passes. A guest above a real SVSM runs
	// at a VMPL of its own and can ask for no lower one, so its report would be refused there; a test sets 2 to see it.
	// What binds such a guest's keys is the SVSM's own report, the report data its nonce (QD-1616, FakeVtpm.SvsmReport),
	// once ENC-M14-07 recomputes it.
	SvsmGuestVmpl uint32
	// Under setup over SSH, the port of every VM's setup address where a test asks no other: 22, SSH's own.
	SetupPort int
	// The commands a setup session runs, until ENC-M14-18 names its own: the server-bound report's, its answer the
	// report's bytes; and the payload's, which reads B, the payload and the secret s from its input.
	SetupReportCommand string
	SetupRunCommand    string
	// The largest of B, the payload and the secret a setup session may copy, in bytes: 16 MiB, past any test's payload.
	SetupFrameMaxByteCount int
	// The longest a setup session's handshake may take, by the provider's clock: 10 s, so a peer that never speaks is
	// dropped. Non-positive bounds none.
	SetupHandshakeTimeout time.Duration
	// The most VMs the provider makes: 250, within what one documentation block's addresses hold.
	VmMaxCount int
	// The most API calls and dials kept for a test to read, the oldest dropped past it: 4096.
	CallKeptMaxCount int
}

// The provider's defaults, the only place one is set.
func DefaultFakeEnclaveProviderSettings() *FakeEnclaveProviderSettings {
	shape := func(id string, vcpus int64, memoryGib int64, diskGib int64, hourNanoGamma int64) *computeservice.ComputeProviderShape {
		return &computeservice.ComputeProviderShape{
			ShapeId:         id,
			Label:           sidecar.ComputeLabelAp,
			VcpuCount:       vcpus,
			MemoryByteCount: memoryGib * 1024 * 1024 * 1024,
			DiskByteCount:   diskGib * 1024 * 1024 * 1024,
			HourNanoGamma:   hourNanoGamma,
			Capacity:        8,
			CapacityKnown:   true,
		}
	}
	return &FakeEnclaveProviderSettings{
		Formats: sidecar.DefaultEnclaveFormatSettings(),
		Shapes: []*computeservice.ComputeProviderShape{
			shape("cpu-2", 2, 8, 64, 50_000_000),
			shape("cpu-4", 4, 16, 128, 100_000_000),
			shape("cpu-8", 8, 32, 256, 200_000_000),
			// entry 23's smallest shapes at Cathedral's room prices, sealed-1x2 and sealed-2x4 (DESIGN-SECOND-PASS.md
			// §48.14): the indexer's default and its step up, with 10 GiB of scratch
			shape("cpu-1", 1, 2, 10, 5_000_000),
			shape("cpu-2s", 2, 4, 10, 10_000_000),
		},
		GammaNanoUsd:           1_000_000_000,
		BootDelay:              20 * time.Second,
		VmLifetime:             0,
		PayloadByteCount:       4 * 1024,
		Machines:               []string{"machine-1", "machine-2", "machine-3"},
		SnpFamily:              sidecar.ComputePolicyAmdGenoa,
		LaunchPcr:              15,
		SvsmGuestVmpl:          0,
		SetupPort:              22,
		SetupReportCommand:     "ur-enclave-setup-report",
		SetupRunCommand:        "ur-enclave-setup-run",
		SetupFrameMaxByteCount: 16 * 1024 * 1024,
		SetupHandshakeTimeout:  10 * time.Second,
		VmMaxCount:             250,
		CallKeptMaxCount:       4096,
	}
}

// One image version the provider's VMs boot or run the payload of.
type FakeEnclaveImage struct {
	// The ur-enclave release, as B and the policy's profiles name it.
	Version string
	// What it runs: synthetic bytes, whose SHA-256 stands for the release's payload root hash (ENC-M14-17's).
	Payload []byte
}

// The payload's root hash, which B names and the policy's profile for the version pins.
func (self *FakeEnclaveImage) PayloadRootSha256() [sha256.Size]byte {
	return sha256.Sum256(self.Payload)
}

// What runs in a VM in place of the guest's stand-in init: the real `ur` in enclave mode, in process. It is called on a
// goroutine of the VM's once the VM has booted, its context ending when the VM stops, and it answers the provider's
// evidence calls through guest.ServeEvidence. Its error is kept (FakeEnclaveGuest.BootErr), and one that wraps
// ErrFakeEnclaveBootRefused powers the VM off, as the stand-in's refusal does (FakeEnclaveProvider.Failure).
type FakeEnclaveBoot func(ctx context.Context, guest *FakeEnclaveGuest) error

// What NewFakeEnclaveProvider builds on.
type FakeEnclaveProviderArgs struct {
	// Where the VMs' evidence is made. Required; its clock is the provider's unless Clock is set.
	Tee *FakeTeeEvidence
	// What ids, keys and addresses are drawn from; empty takes "computetest".
	Seed string
	// Nil takes DefaultFakeEnclaveProviderSettings; a nil Formats, its default.
	Settings *FakeEnclaveProviderSettings
	// Nil takes Tee's.
	Clock sidecar.Clock
	// The provider's slug in a policy and a placement; empty takes the reference provider's.
	ProviderId computeservice.ComputeProviderId
	// tdx or snp; empty takes tdx.
	Cpu string
	// EPC-1's form; empty takes FakeEnclaveFormImage.
	Form FakeEnclaveForm
	// Under setup over SSH, whether the image measures the installed key and the enclave id into RTMR3 or a vTPM's PCR
	// as well as binding them in its report.
	MeasureSetupKeys bool
	// Under setup over SSH, the port every VM's setup address is on; 0 takes the settings'.
	SetupPort int
	// The image versions it takes; nil takes one, "computetest-1", its payload drawn from the seed.
	Images []*FakeEnclaveImage
	// What runs in a VM; nil takes the guest's stand-in init.
	Boot FakeEnclaveBoot
	// What a setup session's commands do; nil takes the two the settings name.
	SetupExec FakeSetupExec
}

// One call of the provider's API, as it arrived.
type FakeEnclaveCall struct {
	// catalog, create, evidence, status, delete, start, stop, list, add_key, console, command or placement.
	Method string
	// The VM asked of, or made; empty for a create that made none.
	VmId string
	// A create's enclave and incarnation.
	EnclaveId   sidecar.Id
	Incarnation uint64
	At          time.Time
	// What it answered, nil for none.
	Err error
}

// One dial the provider's setup addresses received.
type FakeEnclaveDial struct {
	// tunnel for the broker's (Dial), direct for DialContext.
	Route   string
	Address string
	VmId    string
}

// What the host hands a VM beside B, which an init that reads nothing from the host but B refuses.
type FakeEnclaveHostInput struct {
	// An SSH key, a script, a console, as a test names it.
	Name string
	Data []byte
}

// One VM as its provider tells of it: what a list answers.
type FakeEnclaveVm struct {
	// The provider's id for it.
	VmId        string
	State       computeservice.ComputeVmState
	EnclaveId   sidecar.Id
	Incarnation uint64
	ShapeId     string
	// Empty under setup over SSH, whose image is the provider's own.
	ImageVersion string
	Machine      string
	SetupHost    string
	SetupPort    int
	CreatedAt    time.Time
	// Its newest boot, zero before the first; and its end, zero while it has none.
	BootedAt time.Time
	EndedAt  time.Time
	// How long it has been running, its stops apart: what a provider billing by the second bills.
	RunningFor time.Duration
}

// One VM's record.
type fakeEnclaveVm struct {
	id          string
	spec        *computeservice.ComputeVmSpec
	image       *FakeEnclaveImage
	machine     string
	setupHost   string
	setupPort   int
	bootstrap   []byte
	hostInputs  []*FakeEnclaveHostInput
	state       computeservice.ComputeVmState
	faults      []FakeTeeFault
	createdAt   time.Time
	bootedAt    time.Time
	endedAt     time.Time
	runningFor  time.Duration
	runningFrom time.Time
	// counts boots, so a timer of an earlier one does nothing
	bootIndex int
	// whether the newest boot is under way, and whether a hold on creating keeps it from booting
	booting  bool
	bootHeld bool
	timers   []func() bool
	guest    *FakeEnclaveGuest
	// why its guest powered itself off, nil for none
	failure error
	// the setup address answered by another dial
	interposed func(ctx context.Context) (net.Conn, error)
}

// See the file header.
type FakeEnclaveProvider struct {
	tee          *FakeTeeEvidence
	seed         string
	settings     *FakeEnclaveProviderSettings
	clock        sidecar.Clock
	providerId   computeservice.ComputeProviderId
	cpu          string
	form         FakeEnclaveForm
	measureSetup bool
	setupPort    int
	boot         FakeEnclaveBoot
	setupExec    FakeSetupExec
	placementKey ed25519.PrivateKey
	holds        *fakeEnclaveHolds
	ctx          context.Context
	cancel       context.CancelFunc
	wait         sync.WaitGroup

	stateLock        sync.Mutex
	closed           bool
	suspended        bool
	lateAccess       bool
	rewriteBootstrap func(bootstrap []byte) []byte
	hostInputs       []*FakeEnclaveHostInput
	shapes           []*computeservice.ComputeProviderShape
	methodFailures   map[string][]error
	methodLosses     map[string]int
	versionImages    map[string]*FakeEnclaveImage
	placements       []string
	vms              map[string]*fakeEnclaveVm
	vmIds            []string
	calls            []*FakeEnclaveCall
	dials            []*FakeEnclaveDial
}

var _ computeservice.ComputeEnclaveSide = (*FakeEnclaveProvider)(nil)
var _ computeservice.ComputeTunnelDialer = (*FakeEnclaveProvider)(nil)

// A provider over args.
func NewFakeEnclaveProvider(args *FakeEnclaveProviderArgs) (*FakeEnclaveProvider, error) {
	if args == nil || args.Tee == nil {
		return nil, fmt.Errorf("%w: no FakeTeeEvidence to make its VMs' evidence", ErrFakeEnclaveInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeEnclaveProviderSettings()
	}
	if settings.Formats == nil {
		copied := *settings
		copied.Formats = sidecar.DefaultEnclaveFormatSettings()
		settings = &copied
	}
	self := &FakeEnclaveProvider{
		tee:            args.Tee,
		seed:           args.Seed,
		settings:       settings,
		clock:          args.Clock,
		providerId:     args.ProviderId,
		cpu:            args.Cpu,
		form:           args.Form,
		measureSetup:   args.MeasureSetupKeys,
		setupPort:      args.SetupPort,
		boot:           args.Boot,
		setupExec:      args.SetupExec,
		shapes:         settings.Shapes,
		methodFailures: map[string][]error{},
		methodLosses:   map[string]int{},
		versionImages:  map[string]*FakeEnclaveImage{},
		vms:            map[string]*fakeEnclaveVm{},
	}
	if self.seed == "" {
		self.seed = "computetest"
	}
	if self.clock == nil {
		self.clock = args.Tee.Clock()
	}
	if self.providerId == "" {
		self.providerId = computeservice.ComputeProviderIdReference
	}
	if self.cpu == "" {
		self.cpu = sidecar.ComputePolicyCpuTdx
	}
	if self.form == "" {
		self.form = FakeEnclaveFormImage
	}
	if self.setupPort == 0 {
		self.setupPort = settings.SetupPort
	}
	if self.setupExec == nil {
		self.setupExec = self.defaultSetupExec
	}
	switch {
	case self.cpu != sidecar.ComputePolicyCpuTdx && self.cpu != sidecar.ComputePolicyCpuSnp:
		return nil, fmt.Errorf("%w: CPU type %q", ErrFakeEnclaveInvalid, self.cpu)
	case !slices.Contains(FakeEnclaveForms, self.form):
		return nil, fmt.Errorf("%w: form %q", ErrFakeEnclaveInvalid, self.form)
	case self.measureSetup && self.form != FakeEnclaveFormSetupSsh:
		return nil, fmt.Errorf("%w: installed keys measured without setup over SSH", ErrFakeEnclaveInvalid)
	case self.setupPort < 1 || 65535 < self.setupPort:
		return nil, fmt.Errorf("%w: setup port %d", ErrFakeEnclaveInvalid, self.setupPort)
	case len(settings.Machines) == 0:
		return nil, fmt.Errorf("%w: no machine", ErrFakeEnclaveInvalid)
	}
	images := args.Images
	if images == nil {
		images = []*FakeEnclaveImage{{Version: "computetest-1", Payload: fakeBytes(self.seed, "enclave payload computetest-1", settings.PayloadByteCount)}}
	}
	for _, image := range images {
		if image == nil || image.Version == "" || len(image.Payload) == 0 || self.versionImages[image.Version] != nil {
			return nil, fmt.Errorf("%w: an image without a version or payload, or given twice", ErrFakeEnclaveInvalid)
		}
		self.versionImages[image.Version] = image
	}
	self.placementKey = ed25519.NewKeyFromSeed(fakeBytes(self.seed, "enclave placement key", ed25519.SeedSize))
	self.holds = newFakeEnclaveHolds()
	self.ctx, self.cancel = context.WithCancel(context.Background())
	return self, nil
}

// Ends every VM, and waits for what runs in them. Safe more than once.
func (self *FakeEnclaveProvider) Close() {
	ended := []*fakeEnclaveVm{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		for _, vm := range self.vms {
			ended = append(ended, vm)
		}
	}()
	self.cancel()
	for _, vm := range ended {
		self.end(vm, computeservice.ComputeVmLost)
	}
	self.wait.Wait()
}

// The fake the VMs' evidence is made by.
func (self *FakeEnclaveProvider) Tee() *FakeTeeEvidence {
	return self.tee
}

// The provider's settings, read-only.
func (self *FakeEnclaveProvider) Settings() *FakeEnclaveProviderSettings {
	return self.settings
}

// tdx or snp.
func (self *FakeEnclaveProvider) Cpu() string {
	return self.cpu
}

// EPC-1's form.
func (self *FakeEnclaveProvider) Form() FakeEnclaveForm {
	return self.form
}

// The provider behind PROV's interface: PROV's reference adapter over it, or, for one of another slug, the same calls
// under its own id, so a test holds two providers at once.
func (self *FakeEnclaveProvider) Provider() computeservice.ComputeProvider {
	if self.providerId == computeservice.ComputeProviderIdReference {
		return computeservice.NewReferenceProvider(self)
	}
	return &fakeEnclaveAdapter{ComputeProviderBase: computeservice.ComputeProviderBase{ProviderId: self.providerId}, enclave: self}
}

// A provider of another slug behind PROV's interface: its catalog and VM calls forwarded, every other call not offered,
// as the reference adapter answers.
type fakeEnclaveAdapter struct {
	computeservice.ComputeProviderBase
	enclave computeservice.ComputeEnclaveSide
}

// The provider's.
func (self *fakeEnclaveAdapter) Catalog(ctx context.Context) (*computeservice.ComputeProviderCatalog, error) {
	return self.enclave.Catalog(ctx)
}

// The provider's.
func (self *fakeEnclaveAdapter) CreateVm(ctx context.Context, spec *computeservice.ComputeVmSpec) (*computeservice.ComputeVm, error) {
	return self.enclave.CreateVm(ctx, spec)
}

// The provider's.
func (self *fakeEnclaveAdapter) VmEvidence(ctx context.Context, vmId string, nonce []byte) (*computeservice.ComputeEvidence, error) {
	return self.enclave.VmEvidence(ctx, vmId, nonce)
}

// The provider's.
func (self *fakeEnclaveAdapter) VmStatus(ctx context.Context, vmId string) (*computeservice.ComputeVm, error) {
	return self.enclave.VmStatus(ctx, vmId)
}

// The provider's.
func (self *fakeEnclaveAdapter) DeleteVm(ctx context.Context, vmId string) error {
	return self.enclave.DeleteVm(ctx, vmId)
}

// The image of version, nil for one it has none of.
func (self *FakeEnclaveProvider) Image(version string) *FakeEnclaveImage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.versionImages[version]
}

// The image versions, sorted.
func (self *FakeEnclaveProvider) imageVersions() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := []string{}
	for version := range self.versionImages {
		versions = append(versions, version)
	}
	slices.Sort(versions)
	return versions
}

// The measured image's name of version: URnetwork's own under the first form, the provider's one image under the others.
func (self *FakeEnclaveProvider) measuredImage(version string) string {
	if self.form == FakeEnclaveFormImage {
		return "ur-enclave " + version
	}
	return "provider " + string(self.form)
}

// The TDX measurements a VM of version launches with.
func (self *FakeEnclaveProvider) tdxMeasurements(version string) *FakeTdxMeasurements {
	return self.tee.TdxImage(self.measuredImage(version))
}

// The register a vTPM's image extends, as a profile names it.
func (self *FakeEnclaveProvider) launchPcrName() string {
	return "pcr" + strconv.FormatUint(uint64(self.settings.LaunchPcr), 10)
}

// The event the provider's image extends its PCR with before B, a digest: what a vTPM profile's replay lists.
func (self *FakeEnclaveProvider) vtpmImageEvent() [sha256.Size]byte {
	var event [sha256.Size]byte
	copy(event[:], fakeBytes(self.seed, "enclave vtpm image event", sha256.Size))
	return event
}

// Whether a VM's register is measured beside its launch: RTMR3 or a vTPM's PCR holds B, or the installed keys and id.
func (self *FakeEnclaveProvider) registerMeasured() bool {
	return self.form == FakeEnclaveFormRegister || self.measureSetup
}

// The measurement profiles a policy lists for the provider's images, one per version, each with its payload's root hash:
// under the first form each version its own image, under the others the provider's one image measured the same for
// each. They are what FakeTeeEvidence's evidence of its VMs matches. A profile that replays a vTPM's PCR is one ATTEST's
// verifier passes no report for until ENC-M14-07's check lands.
func (self *FakeEnclaveProvider) Profiles() []*sidecar.ComputePolicyProfile {
	profiles := []*sidecar.ComputePolicyProfile{}
	for _, version := range self.imageVersions() {
		image := self.Image(version)
		id := fmt.Sprintf("%s-%s-%s-%s", self.providerId, self.cpu, self.form, version)
		var profile *sidecar.ComputePolicyProfile
		if self.cpu == sidecar.ComputePolicyCpuTdx {
			profile = self.tee.TdxProfile(id, self.tdxMeasurements(version), self.registerMeasured())
		} else {
			profile = self.tee.SnpProfile(id, self.tee.SnpImage(self.measuredImage(version)))
			if self.registerMeasured() {
				event := self.vtpmImageEvent()
				profile.Replayed = []*sidecar.ComputePolicyReplayed{{Register: self.launchPcrName(), Events: []string{hex.EncodeToString(event[:])}}}
			}
		}
		profile.GuestVersion = version
		root := image.PayloadRootSha256()
		profile.PayloadRootSha256 = hex.EncodeToString(root[:])
		profiles = append(profiles, profile)
	}
	return profiles
}

// Lists the provider in policy, its CPU type, the enclave schemes, AP and its profiles, in place of an entry of its
// slug: the edit that makes a test policy take its VMs' evidence, whose roots FakeTeeEvidence.ApplyPolicy pins.
func (self *FakeEnclaveProvider) ApplyPolicy(policy *sidecar.ComputePolicy) {
	policy.Providers = slices.DeleteFunc(policy.Providers, func(provider *sidecar.ComputePolicyProvider) bool {
		return provider != nil && provider.Id == string(self.providerId)
	})
	policy.Providers = append(policy.Providers, &sidecar.ComputePolicyProvider{
		Id:   string(self.providerId),
		Cpus: []string{self.cpu},
		Schemes: []string{
			sidecar.ComputePolicySchemeEnclave,
			sidecar.ComputePolicySchemeEnclaveSession,
			sidecar.ComputePolicySchemeEnclaveSshSetup,
		},
		Label:    sidecar.ComputeLabelAp,
		Roots:    []*sidecar.ComputePolicyProviderRoot{},
		Models:   []*sidecar.ComputePolicyModel{},
		Profiles: self.Profiles(),
	})
}

// One call of the API: ctx's end or a failure a test gave answers it with nothing done, else run does, its answer lost
// where a test asked; each is kept with what it came to.
func (self *FakeEnclaveProvider) call(ctx context.Context, call *FakeEnclaveCall, run func() error) error {
	err := ctx.Err()
	if err == nil {
		err = self.takeFailure(call.Method)
	}
	if err == nil {
		err = run()
		if err == nil && self.takeLoss(call.Method) {
			err = ErrFakeEnclaveAnswerLost
		}
	}
	call.Err = err
	call.At = self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
	if over := len(self.calls) - self.settings.CallKeptMaxCount; 0 < over {
		self.calls = slices.Delete(self.calls, 0, over)
	}
	return err
}

// Fails the next call of method, catalog, create, evidence, status, delete, start, stop or list, with err and nothing
// done; given again, the one after it.
func (self *FakeEnclaveProvider) FailNext(method string, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.methodFailures[method] = append(self.methodFailures[method], err)
}

// The failure method's next call takes, nil for none.
func (self *FakeEnclaveProvider) takeFailure(method string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	failures := self.methodFailures[method]
	if len(failures) == 0 {
		return nil
	}
	self.methodFailures[method] = failures[1:]
	return failures[0]
}

// Does the next call of method and loses its answer, ErrFakeEnclaveAnswerLost in its place: a create whose VM stands
// unseen, a delete that took effect.
func (self *FakeEnclaveProvider) LoseNextAnswer(method string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.methodLosses[method] += 1
}

// Whether method's answer is lost.
func (self *FakeEnclaveProvider) takeLoss(method string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.methodLosses[method] == 0 {
		return false
	}
	self.methodLosses[method] -= 1
	return true
}

// Every call of the API, oldest first.
func (self *FakeEnclaveProvider) Calls() []*FakeEnclaveCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// Every dial its setup addresses received, oldest first.
func (self *FakeEnclaveProvider) Dials() []*FakeEnclaveDial {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

// Offers shapes in the catalog's place from now on; a create of any other is refused.
func (self *FakeEnclaveProvider) SetShapes(shapes ...*computeservice.ComputeProviderShape) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.shapes = slices.Clone(shapes)
}

// The shapes offered now, copies.
func (self *FakeEnclaveProvider) offered() []*computeservice.ComputeProviderShape {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shapes := []*computeservice.ComputeProviderShape{}
	for _, shape := range self.shapes {
		copied := *shape
		shapes = append(shapes, &copied)
	}
	return shapes
}

// The shapes and their prices (computeservice.ComputeEnclaveSide).
func (self *FakeEnclaveProvider) Catalog(ctx context.Context) (*computeservice.ComputeProviderCatalog, error) {
	var catalog *computeservice.ComputeProviderCatalog
	if err := self.call(ctx, &FakeEnclaveCall{Method: "catalog"}, func() error {
		catalog = &computeservice.ComputeProviderCatalog{Provider: self.providerId, GammaNanoUsd: self.settings.GammaNanoUsd, Shapes: self.offered()}
		return nil
	}); err != nil {
		return nil, err
	}
	return catalog, nil
}

// A VM made to spec (computeservice.ComputeEnclaveSide), creating until it boots BootDelay later; under setup over SSH
// its setup address. Each call that passes makes a VM of its own, two creates of one incarnation two VMs, as a provider
// that knows nothing of incarnations would.
func (self *FakeEnclaveProvider) CreateVm(ctx context.Context, spec *computeservice.ComputeVmSpec) (*computeservice.ComputeVm, error) {
	call := &FakeEnclaveCall{Method: "create"}
	if spec != nil {
		call.EnclaveId, call.Incarnation = spec.EnclaveId, spec.Incarnation
	}
	var view *computeservice.ComputeVm
	if err := self.call(ctx, call, func() error {
		vm, err := self.createVm(ctx, spec)
		if err != nil {
			return err
		}
		call.VmId = vm.id
		self.scheduleBoot(vm, 0)
		view = self.view(vm)
		return nil
	}); err != nil {
		return nil, err
	}
	return view, nil
}

// CreateVm's record, before it boots.
func (self *FakeEnclaveProvider) createVm(ctx context.Context, spec *computeservice.ComputeVmSpec) (*fakeEnclaveVm, error) {
	if err := self.checkSpec(spec); err != nil {
		return nil, err
	}
	if err := self.holds.wait(ctx, self.ctx, protocol.EnclaveState_ENCLAVE_STATE_REQUESTED); err != nil {
		if self.ctx.Err() != nil {
			return nil, ErrFakeEnclaveClosed
		}
		return nil, err
	}
	copied := *spec
	copied.Bootstrap = slices.Clone(spec.Bootstrap)
	copied.BootstrapSha256 = slices.Clone(spec.BootstrapSha256)
	copied.VmToken = slices.Clone(spec.VmToken)
	copied.SetupSshPublicKey = slices.Clone(spec.SetupSshPublicKey)
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.closed:
		return nil, ErrFakeEnclaveClosed
	case self.suspended:
		return nil, ErrFakeEnclaveSuspended
	case self.settings.VmMaxCount <= len(self.vmIds):
		return nil, fmt.Errorf("%w: %d VMs made", ErrFakeEnclaveCapacity, len(self.vmIds))
	}
	index := len(self.vmIds)
	setupAddr, addressed := fakeSetupAddr(index)
	if self.form == FakeEnclaveFormSetupSsh && !addressed {
		return nil, fmt.Errorf("%w: no setup address left", ErrFakeEnclaveCapacity)
	}
	vm := &fakeEnclaveVm{
		id:        "fake-vm-" + hex.EncodeToString(fakeBytes(self.seed, fmt.Sprintf("enclave vm %d", index), 8)),
		spec:      &copied,
		image:     self.versionImages[spec.ImageVersion],
		state:     computeservice.ComputeVmCreating,
		createdAt: now,
	}
	vm.machine = self.settings.Machines[index%len(self.settings.Machines)]
	if 0 < len(self.placements) {
		vm.machine, self.placements = self.placements[0], slices.Clone(self.placements[1:])
	}
	if self.form == FakeEnclaveFormSetupSsh {
		vm.setupHost = setupAddr.String()
		vm.setupPort = self.setupPort
	} else {
		vm.bootstrap = slices.Clone(copied.Bootstrap)
		if self.rewriteBootstrap != nil {
			vm.bootstrap = slices.Clone(self.rewriteBootstrap(slices.Clone(copied.Bootstrap)))
		}
	}
	for _, input := range self.hostInputs {
		vm.hostInputs = append(vm.hostInputs, &FakeEnclaveHostInput{Name: input.Name, Data: slices.Clone(input.Data)})
	}
	self.vms[vm.id] = vm
	self.vmIds = append(self.vmIds, vm.id)
	return vm, nil
}

// The index-th VM's setup address, false past what the documentation blocks hold: RFC 5737's, which stand for public
// ones.
func fakeSetupAddr(index int) (netip.Addr, bool) {
	blocks := [][3]byte{{203, 0, 113}, {198, 51, 100}, {192, 0, 2}}
	block, host := index/254, index%254
	if len(blocks) <= block {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{blocks[block][0], blocks[block][1], blocks[block][2], byte(1 + host)}), true
}

// A spec the provider takes: a shape of its catalog, an image version it has, an enclave and incarnation, and what its
// form needs: B with its hash, and no key, under the first three, and under setup over SSH one key and no need of B.
func (self *FakeEnclaveProvider) checkSpec(spec *computeservice.ComputeVmSpec) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrFakeEnclaveInvalid}, args...)...)
	}
	switch {
	case spec == nil:
		return refuse("no spec")
	case spec.EnclaveId == (sidecar.Id{}) || spec.Incarnation == 0:
		return refuse("no enclave or incarnation")
	case !slices.ContainsFunc(self.offered(), func(shape *computeservice.ComputeProviderShape) bool { return shape.ShapeId == spec.ShapeId }):
		return refuse("shape %q", spec.ShapeId)
	case self.Image(spec.ImageVersion) == nil:
		return refuse("image version %q", spec.ImageVersion)
	}
	if self.form == FakeEnclaveFormSetupSsh {
		if _, err := fakeSshWireKey(spec.SetupSshPublicKey); err != nil {
			return refuse("setup over SSH without one SSH key: %s", err)
		}
		return nil
	}
	switch {
	case 0 < len(spec.SetupSshPublicKey):
		return refuse("an SSH key where the form sets none up")
	case len(spec.Bootstrap) == 0 || self.settings.Formats.BootstrapMaxByteCount < len(spec.Bootstrap):
		return refuse("a bootstrap of %d bytes", len(spec.Bootstrap))
	case len(spec.BootstrapSha256) != sha256.Size:
		return refuse("launch data of %d bytes", len(spec.BootstrapSha256))
	}
	return nil
}

// Boots vm BootDelay from now, its index-th boot.
func (self *FakeEnclaveProvider) scheduleBoot(vm *fakeEnclaveVm, index int) {
	if self.settings.BootDelay <= 0 {
		self.bootVm(vm, index)
		return
	}
	stop := self.clock.AfterFunc(self.settings.BootDelay, func() { self.bootVm(vm, index) })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vm.timers = append(vm.timers, stop)
}

// vm's index-th boot, unless it has ended or booted since, or a hold on creating keeps it, which Release boots then.
func (self *FakeEnclaveProvider) bootVm(vm *fakeEnclaveVm, index int) {
	boot := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || vm.state != computeservice.ComputeVmCreating || vm.bootIndex != index || vm.booting || vm.guest != nil {
			return false
		}
		if self.holds.held(protocol.EnclaveState_ENCLAVE_STATE_CREATING) {
			vm.bootHeld = true
			return false
		}
		vm.bootHeld = false
		vm.booting = true
		return true
	}()
	if !boot {
		return
	}
	guest, err := newFakeEnclaveGuest(self, vm, index)
	// a boot whose VM ended meanwhile launches nothing, and changes nothing of a newer one
	current := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if vm.bootIndex != index {
			return false
		}
		vm.booting = false
		if vm.state != computeservice.ComputeVmCreating {
			return false
		}
		if err == nil {
			now := self.clock.Now()
			vm.guest = guest
			vm.state = computeservice.ComputeVmRunning
			vm.bootedAt = now
			vm.runningFrom = now
		}
		return true
	}()
	if err != nil || !current {
		if guest != nil {
			guest.end()
		}
		if current {
			// the machine could not launch it: the provider reports it gone
			self.end(vm, computeservice.ComputeVmLost)
		}
		return
	}
	if 0 < self.settings.VmLifetime {
		stop := self.clock.AfterFunc(self.settings.VmLifetime, func() {
			current := func() bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return vm.guest == guest
			}()
			if current {
				self.end(vm, computeservice.ComputeVmLost)
			}
		})
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			vm.timers = append(vm.timers, stop)
		}()
	}
	guest.start()
}

// Takes vm to state, one it ends in, its guest ended and its timers stopped. A stopped VM may still be lost, and a lost
// one is lost until its delete; a deleted one stays deleted.
func (self *FakeEnclaveProvider) end(vm *fakeEnclaveVm, state computeservice.ComputeVmState) {
	var guest *FakeEnclaveGuest
	var timers []func() bool
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if vm.state == computeservice.ComputeVmDeleted || (vm.state == computeservice.ComputeVmLost && state != computeservice.ComputeVmDeleted) {
			return
		}
		now := self.clock.Now()
		if vm.state == computeservice.ComputeVmRunning {
			vm.runningFor += now.Sub(vm.runningFrom)
		}
		if vm.endedAt.IsZero() {
			vm.endedAt = now
		}
		vm.state = state
		vm.bootHeld = false
		guest, vm.guest = vm.guest, nil
		timers, vm.timers = vm.timers, nil
	}()
	for _, stop := range timers {
		stop()
	}
	if guest != nil {
		guest.end()
	}
}

// Powers off the VM guest runs in, its init having refused with err: the provider reports it stopped.
func (self *FakeEnclaveProvider) fail(guest *FakeEnclaveGuest, err error) {
	current := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if guest.vm.guest != guest {
			return false
		}
		guest.vm.failure = err
		return true
	}()
	if current {
		self.end(guest.vm, computeservice.ComputeVmStopped)
	}
}

// Why the guest of the VM of id powered itself off, nil for none.
func (self *FakeEnclaveProvider) Failure(vmId string) error {
	vm, err := self.vm(vmId)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return vm.failure
}

// Runs run on a goroutine Close waits for; false once the provider has closed.
func (self *FakeEnclaveProvider) goRun(run func()) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.wait.Add(1)
	go func() {
		defer self.wait.Done()
		run()
	}()
	return true
}

// The VM of id, or ErrFakeEnclaveVmUnknown.
func (self *FakeEnclaveProvider) vm(vmId string) (*fakeEnclaveVm, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vm := self.vms[vmId]
	if vm == nil {
		return nil, fmt.Errorf("%w: %q", ErrFakeEnclaveVmUnknown, vmId)
	}
	return vm, nil
}

// vm as the adapter reads it.
func (self *FakeEnclaveProvider) view(vm *fakeEnclaveVm) *computeservice.ComputeVm {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &computeservice.ComputeVm{
		VmId:      vm.id,
		State:     vm.state,
		SetupHost: vm.setupHost,
		SetupPort: vm.setupPort,
		ReadTime:  now,
	}
}

// vm as a list tells of it.
func (self *FakeEnclaveProvider) listed(vm *fakeEnclaveVm) *FakeEnclaveVm {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	listed := &FakeEnclaveVm{
		VmId:        vm.id,
		State:       vm.state,
		EnclaveId:   vm.spec.EnclaveId,
		Incarnation: vm.spec.Incarnation,
		ShapeId:     vm.spec.ShapeId,
		Machine:     vm.machine,
		SetupHost:   vm.setupHost,
		SetupPort:   vm.setupPort,
		CreatedAt:   vm.createdAt,
		BootedAt:    vm.bootedAt,
		EndedAt:     vm.endedAt,
		RunningFor:  vm.runningFor,
	}
	if self.form != FakeEnclaveFormSetupSsh {
		listed.ImageVersion = vm.spec.ImageVersion
	}
	if vm.state == computeservice.ComputeVmRunning {
		listed.RunningFor += now.Sub(vm.runningFrom)
	}
	return listed
}

// A VM's evidence for nonce as the provider's API fetches it from the guest (computeservice.ComputeEnclaveSide): the
// EnclaveEvidenceAnswer ur-enclave-v1's answer is, in deterministic protobuf.
func (self *FakeEnclaveProvider) VmEvidence(ctx context.Context, vmId string, nonce []byte) (*computeservice.ComputeEvidence, error) {
	var evidence *computeservice.ComputeEvidence
	if err := self.call(ctx, &FakeEnclaveCall{Method: "evidence", VmId: vmId}, func() error {
		guest, err := self.Guest(vmId)
		if err != nil {
			return err
		}
		answer, err := guest.Evidence(ctx, nonce)
		if err != nil {
			return err
		}
		document, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
		if err != nil {
			return err
		}
		evidence = &computeservice.ComputeEvidence{Scheme: sidecar.ComputePolicySchemeEnclave, Document: document}
		return nil
	}); err != nil {
		return nil, err
	}
	return evidence, nil
}

// A VM as the provider reports it now (computeservice.ComputeEnclaveSide).
func (self *FakeEnclaveProvider) VmStatus(ctx context.Context, vmId string) (*computeservice.ComputeVm, error) {
	var view *computeservice.ComputeVm
	if err := self.call(ctx, &FakeEnclaveCall{Method: "status", VmId: vmId}, func() error {
		vm, err := self.vm(vmId)
		if err != nil {
			return err
		}
		view = self.view(vm)
		return nil
	}); err != nil {
		return nil, err
	}
	return view, nil
}

// Deletes a VM, whatever its state; one already gone is no error (computeservice.ComputeEnclaveSide).
func (self *FakeEnclaveProvider) DeleteVm(ctx context.Context, vmId string) error {
	return self.call(ctx, &FakeEnclaveCall{Method: "delete", VmId: vmId}, func() error {
		vm, err := self.vm(vmId)
		if err != nil {
			return err
		}
		self.end(vm, computeservice.ComputeVmDeleted)
		return nil
	})
}

// Stops a running VM, its machine kept and what it held in memory gone: the provider's API, which no adapter call
// needs, since an enclave's stop ends its incarnation (§11.11).
func (self *FakeEnclaveProvider) StopVm(ctx context.Context, vmId string) error {
	return self.call(ctx, &FakeEnclaveCall{Method: "stop", VmId: vmId}, func() error {
		vm, err := self.vm(vmId)
		if err != nil {
			return err
		}
		if self.view(vm).State != computeservice.ComputeVmRunning {
			return fmt.Errorf("%w: %s", ErrFakeEnclaveVmDown, vmId)
		}
		self.end(vm, computeservice.ComputeVmStopped)
		return nil
	})
}

// Starts a stopped VM again, on its machine with its launch inputs: a new boot, whose guest holds none of the last
// one's keys. The provider's API, which no adapter call needs.
func (self *FakeEnclaveProvider) StartVm(ctx context.Context, vmId string) error {
	return self.call(ctx, &FakeEnclaveCall{Method: "start", VmId: vmId}, func() error {
		vm, err := self.vm(vmId)
		if err != nil {
			return err
		}
		index, err := func() (int, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			switch {
			case self.closed:
				return 0, ErrFakeEnclaveClosed
			case self.suspended:
				return 0, ErrFakeEnclaveSuspended
			case vm.state != computeservice.ComputeVmStopped:
				return 0, fmt.Errorf("%w: %s is not stopped", ErrFakeEnclaveInvalid, vmId)
			}
			vm.state = computeservice.ComputeVmCreating
			vm.endedAt = time.Time{}
			vm.failure = nil
			vm.bootIndex += 1
			vm.booting = false
			return vm.bootIndex, nil
		}()
		if err != nil {
			return err
		}
		self.scheduleBoot(vm, index)
		return nil
	})
}

// Every VM ever made, in the order they were, the deleted ones too.
func (self *FakeEnclaveProvider) ListVms(ctx context.Context) ([]*FakeEnclaveVm, error) {
	listed := []*FakeEnclaveVm{}
	if err := self.call(ctx, &FakeEnclaveCall{Method: "list"}, func() error {
		vms := func() []*fakeEnclaveVm {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			vms := []*fakeEnclaveVm{}
			for _, vmId := range self.vmIds {
				vms = append(vms, self.vms[vmId])
			}
			return vms
		}()
		for _, vm := range vms {
			listed = append(listed, self.listed(vm))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return listed, nil
}

// The VM of id as a list tells of it.
func (self *FakeEnclaveProvider) Vm(vmId string) (*FakeEnclaveVm, error) {
	vm, err := self.vm(vmId)
	if err != nil {
		return nil, err
	}
	return self.listed(vm), nil
}

// What runs in the VM of id, while it runs: ErrFakeEnclaveVmDown before its boot and after its end.
func (self *FakeEnclaveProvider) Guest(vmId string) (*FakeEnclaveGuest, error) {
	vm, err := self.vm(vmId)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if vm.guest == nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeEnclaveVmDown, vmId)
	}
	return vm.guest, nil
}

// Places the next VMs made on machines, one each, in order; after them VMs land on the settings' machines in turn.
func (self *FakeEnclaveProvider) PlaceNext(machines ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.placements = append(self.placements, machines...)
}

// A machine's chip identity, as a verified quote's or report's claims and a policy's revocations name it: its kind
// (intel_ppid or amd_chip_id) and its id.
func (self *FakeEnclaveProvider) MachineChip(machine string) (string, string, error) {
	if self.cpu == sidecar.ComputePolicyCpuTdx {
		id, err := self.tee.TdxPpid(machine)
		return sidecar.ComputePolicyChipIntelPpid, id, err
	}
	id, err := self.tee.SnpChipId(machine, self.settings.SnpFamily)
	return sidecar.ComputePolicyChipAmdChipId, id, err
}

// Keeps every VM at state, one of §11.6's before running, whatever the clock says, until Release: requested holds each
// create unanswered; creating, each VM unbooted; attesting, each guest's evidence unanswered; provisioned, each
// provisioning bundle untaken; and joining, each guest unready.
func (self *FakeEnclaveProvider) Hold(state protocol.EnclaveState) error {
	if !slices.Contains(fakeEnclaveHeldStates, state) {
		return fmt.Errorf("%w: a hold at %s", ErrFakeEnclaveInvalid, state)
	}
	self.holds.hold(state)
	return nil
}

// Ends a hold at state: what waited on it goes on, and the VMs it kept from booting boot now.
func (self *FakeEnclaveProvider) Release(state protocol.EnclaveState) {
	self.holds.release(state)
	if state != protocol.EnclaveState_ENCLAVE_STATE_CREATING {
		return
	}
	type heldBoot struct {
		vm    *fakeEnclaveVm
		index int
	}
	held := func() []*heldBoot {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := []*heldBoot{}
		for _, vmId := range self.vmIds {
			if vm := self.vms[vmId]; vm.bootHeld {
				held = append(held, &heldBoot{vm: vm, index: vm.bootIndex})
			}
		}
		return held
	}()
	for _, each := range held {
		self.bootVm(each.vm, each.index)
	}
}

// Returns once at least count calls wait at a hold of state, or ctx ends: how a test knows a create, an evidence or a
// provision has reached the hold before it moves the clock, with no sleep.
func (self *FakeEnclaveProvider) AwaitHeld(ctx context.Context, state protocol.EnclaveState, count int) error {
	return self.holds.awaitWaiting(ctx, state, count)
}

// Takes a VM without a delete: the provider reports it lost, and what it held is gone (§11.11's Lost).
func (self *FakeEnclaveProvider) Lose(vmId string) error {
	vm, err := self.vm(vmId)
	if err != nil {
		return err
	}
	self.end(vm, computeservice.ComputeVmLost)
	return nil
}

// Suspends the account: every create and start answers ErrFakeEnclaveSuspended until Unsuspend, and, where stopVms,
// every VM running or on its way is stopped.
func (self *FakeEnclaveProvider) Suspend(stopVms bool) {
	live := func() []*fakeEnclaveVm {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.suspended = true
		live := []*fakeEnclaveVm{}
		for _, vmId := range self.vmIds {
			if vm := self.vms[vmId]; vm.state == computeservice.ComputeVmRunning || vm.state == computeservice.ComputeVmCreating {
				live = append(live, vm)
			}
		}
		return live
	}()
	if !stopVms {
		return
	}
	for _, vm := range live {
		self.end(vm, computeservice.ComputeVmStopped)
	}
}

// Ends a suspension. A VM it stopped stays stopped.
func (self *FakeEnclaveProvider) Unsuspend() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.suspended = false
}

// Hands the next VMs rewrite's bytes in place of B, as a miner who rewrites the bundle the host carries would, the
// launch data as asked all the same; nil hands them B again.
func (self *FakeEnclaveProvider) RewriteBootstrap(rewrite func(bootstrap []byte) []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rewriteBootstrap = rewrite
}

// Hands the next VMs one more host input beside B, as a miner who adds an SSH key or a boot script would; ClearHostInputs
// ends it.
func (self *FakeEnclaveProvider) AddHostInput(name string, data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hostInputs = append(self.hostInputs, &FakeEnclaveHostInput{Name: name, Data: slices.Clone(data)})
}

// Hands the next VMs nothing beside B again.
func (self *FakeEnclaveProvider) ClearHostInputs() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hostInputs = nil
}

// Whether the provider's API gives its customer a later way into a running guest, which a conforming provider never
// does (§11.3): false unless a test sets it.
func (self *FakeEnclaveProvider) AllowLateAccess(allow bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lateAccess = allow
}

// One of the provider's API's late ways in, through the guest's provider agent: ErrFakeEnclaveNoWayIn from a conforming
// provider, and from any once the guest stopped the agent.
func (self *FakeEnclaveProvider) lateWayIn(ctx context.Context, method string, vmId string, kind FakeEnclaveLateAccessKind, data []byte) error {
	return self.call(ctx, &FakeEnclaveCall{Method: method, VmId: vmId}, func() error {
		guest, err := self.Guest(vmId)
		if err != nil {
			return err
		}
		allowed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.lateAccess
		}()
		if !allowed {
			return fmt.Errorf("%w: %s", ErrFakeEnclaveNoWayIn, kind)
		}
		return guest.takeLateAccess(kind, data)
	})
}

// The provider's API asked to install publicKey, in SSH's wire form or as an authorized_keys line, in a running guest.
func (self *FakeEnclaveProvider) AddSshKey(ctx context.Context, vmId string, publicKey []byte) error {
	wire, err := fakeSshWireKey(publicKey)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrFakeEnclaveInvalid, err)
	}
	return self.lateWayIn(ctx, "add_key", vmId, FakeEnclaveLateKey, wire)
}

// The provider's API asked for a console into a running guest.
func (self *FakeEnclaveProvider) OpenConsole(ctx context.Context, vmId string) error {
	return self.lateWayIn(ctx, "console", vmId, FakeEnclaveLateConsole, nil)
}

// The provider's API asked to run command in a running guest.
func (self *FakeEnclaveProvider) RunCommand(ctx context.Context, vmId string, command string) error {
	return self.lateWayIn(ctx, "command", vmId, FakeEnclaveLateCommand, []byte(command))
}

// Gives the VM's evidence faults from now on, FakeTeeEvidence's negative vectors; none makes it genuine again.
func (self *FakeEnclaveProvider) SetFaults(vmId string, faults ...FakeTeeFault) error {
	vm, err := self.vm(vmId)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vm.faults = slices.Clone(faults)
	return nil
}

// The VM's faults.
func (self *FakeEnclaveProvider) faultsOf(vm *fakeEnclaveVm) []FakeTeeFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(vm.faults)
}

// Answers vmId's setup address with otherVmId's SSH server, as a broker that returned a genuine VM of the same image
// made for other keys would.
func (self *FakeEnclaveProvider) SwapSetup(vmId string, otherVmId string) error {
	if _, err := self.vm(otherVmId); err != nil {
		return err
	}
	return self.Interpose(vmId, func(ctx context.Context) (net.Conn, error) {
		guest, err := self.Guest(otherVmId)
		if err != nil {
			return nil, err
		}
		return guest.dialSetup(ctx)
	})
}

// Answers vmId's setup address with dial, a relay's or a terminating proxy's a test runs; nil answers with the VM's own
// server again.
func (self *FakeEnclaveProvider) Interpose(vmId string, dial func(ctx context.Context) (net.Conn, error)) error {
	vm, err := self.vm(vmId)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vm.interposed = dial
	return nil
}

// A connection to a setup address, whichever VM has it or what is interposed there; ErrFakeHostUnserved for any other
// address.
func (self *FakeEnclaveProvider) dialSetup(ctx context.Context, route string, host string, port int) (net.Conn, error) {
	var interposed func(ctx context.Context) (net.Conn, error)
	var guest *FakeEnclaveGuest
	address := net.JoinHostPort(host, strconv.Itoa(port))
	vmId := ""
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, id := range self.vmIds {
			vm := self.vms[id]
			if vm.setupHost == host && vm.setupPort == port {
				vmId, interposed, guest = id, vm.interposed, vm.guest
			}
		}
		self.dials = append(self.dials, &FakeEnclaveDial{Route: route, Address: address, VmId: vmId})
		if over := len(self.dials) - self.settings.CallKeptMaxCount; 0 < over {
			self.dials = slices.Delete(self.dials, 0, over)
		}
	}()
	switch {
	case vmId == "":
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, address)
	case interposed != nil:
		return interposed(ctx)
	case guest == nil:
		return nil, fmt.Errorf("%w: %s", ErrFakeEnclaveVmDown, vmId)
	}
	return guest.dialSetup(ctx)
}

// Dials a VM's setup address as a device's own egress would, a name or port no VM has refused: what stands for `auto`
// where it carries the port (§11.7).
func (self *FakeEnclaveProvider) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, address)
	}
	return self.dialSetup(ctx, "direct", host, port)
}

// See computeservice.ComputeTunnelDialer: a setup address is an address, so no name resolves here.
func (self *FakeEnclaveProvider) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
}

// See computeservice.ComputeTunnelDialer: the broker's dial of a setup address.
func (self *FakeEnclaveProvider) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	return self.dialSetup(ctx, "tunnel", address.Addr().String(), int(address.Port()))
}

// What a placement states: where the provider's own scheduler put a VM, the chip its evidence must show.
type FakeEnclavePlacement struct {
	Provider        string `json:"provider"`
	VmId            string `json:"vm_id"`
	EnclaveId       string `json:"enclave_id"`
	Incarnation     uint64 `json:"incarnation"`
	BootstrapSha256 string `json:"bootstrap_sha256"`
	ChipKind        string `json:"chip_kind"`
	ChipId          string `json:"chip_id"`
	PlacedMs        int64  `json:"placed_ms"`
}

// A placement as the provider signs it.
type FakeSignedPlacement struct {
	// The placement's JSON, as signed.
	Statement []byte
	// Ed25519 by the provider's placement key over the domain, a zero byte and the statement.
	Signature []byte
}

// The key the provider's placements verify under.
func (self *FakeEnclaveProvider) PlacementPublicKey() ed25519.PublicKey {
	return self.placementKey.Public().(ed25519.PublicKey)
}

// The provider's signed statement of where its scheduler put the VM of id, for the indexer role (§11.10's Where row).
func (self *FakeEnclaveProvider) Placement(ctx context.Context, vmId string) (*FakeSignedPlacement, error) {
	var signed *FakeSignedPlacement
	if err := self.call(ctx, &FakeEnclaveCall{Method: "placement", VmId: vmId}, func() error {
		vm, err := self.vm(vmId)
		if err != nil {
			return err
		}
		kind, chipId, err := self.MachineChip(vm.machine)
		if err != nil {
			return err
		}
		statement, err := json.Marshal(&FakeEnclavePlacement{
			Provider:        string(self.providerId),
			VmId:            vm.id,
			EnclaveId:       hex.EncodeToString(vm.spec.EnclaveId[:]),
			Incarnation:     vm.spec.Incarnation,
			BootstrapSha256: hex.EncodeToString(vm.spec.BootstrapSha256),
			ChipKind:        kind,
			ChipId:          chipId,
			PlacedMs:        vm.createdAt.UnixMilli(),
		})
		if err != nil {
			return err
		}
		signed = &FakeSignedPlacement{Statement: statement, Signature: ed25519.Sign(self.placementKey, fakeEnclavePlacementMessage(statement))}
		return nil
	}); err != nil {
		return nil, err
	}
	return signed, nil
}

// What a placement's signature is over.
func fakeEnclavePlacementMessage(statement []byte) []byte {
	return append(append([]byte(fakeEnclavePlacementDomain), 0), statement...)
}

// The placement signed under publicKey; ErrFakeEnclaveInvalid for one that does not verify or read.
func VerifyFakePlacement(publicKey ed25519.PublicKey, signed *FakeSignedPlacement) (*FakeEnclavePlacement, error) {
	if signed == nil || len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(publicKey, fakeEnclavePlacementMessage(signed.Statement), signed.Signature) {
		return nil, fmt.Errorf("%w: a placement its provider did not sign", ErrFakeEnclaveInvalid)
	}
	placement := &FakeEnclavePlacement{}
	if err := json.Unmarshal(signed.Statement, placement); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeEnclaveInvalid, err)
	}
	return placement, nil
}

// The holds on §11.6's states, and who waits at each.
type fakeEnclaveHolds struct {
	stateLock sync.Mutex
	// a held state's channel, closed at its release
	stateReleased map[protocol.EnclaveState]chan struct{}
	stateWaiting  map[protocol.EnclaveState]int
	// closed and replaced whenever a wait begins
	waitBegan chan struct{}
}

// No state held.
func newFakeEnclaveHolds() *fakeEnclaveHolds {
	return &fakeEnclaveHolds{
		stateReleased: map[protocol.EnclaveState]chan struct{}{},
		stateWaiting:  map[protocol.EnclaveState]int{},
		waitBegan:     make(chan struct{}),
	}
}

// Holds state until its release.
func (self *fakeEnclaveHolds) hold(state protocol.EnclaveState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stateReleased[state] == nil {
		self.stateReleased[state] = make(chan struct{})
	}
}

// Releases state, held or not.
func (self *fakeEnclaveHolds) release(state protocol.EnclaveState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if released := self.stateReleased[state]; released != nil {
		close(released)
		delete(self.stateReleased, state)
	}
}

// Whether state is held.
func (self *fakeEnclaveHolds) held(state protocol.EnclaveState) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stateReleased[state] != nil
}

// Waits while state is held: nil at its release, ctx's error at ctx's end, ErrFakeEnclaveVmDown at gone's.
func (self *fakeEnclaveHolds) wait(ctx context.Context, gone context.Context, state protocol.EnclaveState) error {
	for {
		var released chan struct{}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			released = self.stateReleased[state]
			if released == nil {
				return
			}
			self.stateWaiting[state] += 1
			close(self.waitBegan)
			self.waitBegan = make(chan struct{})
		}()
		if released == nil {
			return nil
		}
		err := func() error {
			defer func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.stateWaiting[state] -= 1
			}()
			select {
			case <-released:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			case <-gone.Done():
				return ErrFakeEnclaveVmDown
			}
		}()
		if err != nil {
			return err
		}
	}
}

// Returns once count waits stand at state, or ctx ends.
func (self *fakeEnclaveHolds) awaitWaiting(ctx context.Context, state protocol.EnclaveState, count int) error {
	for {
		var began chan struct{}
		enough := false
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			began = self.waitBegan
			enough = count <= self.stateWaiting[state]
		}()
		if enough {
			return nil
		}
		select {
		case <-began:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// ENC's orchestrator's stand-in for the evidence tunnel's setup addresses (computeservice.ComputeTunnelAllowlist; §5.7,
// §11.7, D-ENC-18), until ENC-M14-18's EnclaveSetupAllowlist: the addresses a test admits, each for one network's
// sidecars until it withdraws it, whatever the port, and an orchestrator that cannot tell where a test asks one. Safe
// for concurrent use.
type FakeSetupAllowlist struct {
	stateLock sync.Mutex
	unknown   bool
	entries   map[string]*fakeSetupAllowlistEntry
}

// One address admitted.
type fakeSetupAllowlistEntry struct {
	networkId sidecar.Id
	enclaveId sidecar.Id
}

var _ computeservice.ComputeTunnelAllowlist = (*FakeSetupAllowlist)(nil)

// One that admits no address.
func NewFakeSetupAllowlist() *FakeSetupAllowlist {
	return &FakeSetupAllowlist{entries: map[string]*fakeSetupAllowlistEntry{}}
}

// The address vm was given, as a tunnel's target names it.
func fakeSetupAddress(vm *computeservice.ComputeVm) string {
	return net.JoinHostPort(vm.SetupHost, strconv.Itoa(vm.SetupPort))
}

// Admits vm's setup address for networkId's sidecars, as the orchestrator does while the enclave's incarnation is
// creating or attesting.
func (self *FakeSetupAllowlist) Admit(networkId sidecar.Id, enclaveId sidecar.Id, vm *computeservice.ComputeVm) error {
	if vm == nil || vm.SetupHost == "" || vm.SetupPort == 0 {
		return fmt.Errorf("%w: a VM with no setup address", ErrFakeEnclaveInvalid)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries[fakeSetupAddress(vm)] = &fakeSetupAllowlistEntry{networkId: networkId, enclaveId: enclaveId}
	return nil
}

// Withdraws vm's setup address, as the orchestrator does once its incarnation is past attesting.
func (self *FakeSetupAllowlist) Withdraw(vm *computeservice.ComputeVm) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.entries, fakeSetupAddress(vm))
}

// Whether the orchestrator cannot tell, which the broker answers 503.
func (self *FakeSetupAllowlist) SetUnknown(unknown bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unknown = unknown
}

// See computeservice.ComputeTunnelAllowlist.
func (self *FakeSetupAllowlist) SetupAddress(ctx context.Context, caller *computeservice.ComputeCaller, target *sidecar.AttestTunnelTarget) (*computeservice.ComputeTunnelSetupEntry, computeservice.ComputeAuthAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unknown {
		return nil, computeservice.ComputeAuthUnknown
	}
	entry := self.entries[target.String()]
	if entry == nil || entry.networkId != caller.NetworkId {
		return nil, computeservice.ComputeAuthDenied
	}
	return &computeservice.ComputeTunnelSetupEntry{EnclaveId: entry.enclaveId}, computeservice.ComputeAuthAllowed
}
