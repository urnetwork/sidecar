//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The person's own cloud as an enclave provider (STORAGE-814's T71) on a synthetic TDX world whose provider is gcp: a
// VM whose console the test writes, the device's verifier over that world's policy and collateral, and its admitter
// over an enclave net whose reader judges what it posts. No evidence here comes from a cloud: the quotes are the TDX
// world's, signed under its test roots.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A stepping clock: each After moves it on by its timeout and fires at once, so a wait runs out with no real time.
type testCloudEnclaveClock struct {
	stateLock sync.Mutex
	now       time.Time
	waits     int
}

// See Clock.
func (self *testCloudEnclaveClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// See Clock.
func (self *testCloudEnclaveClock) After(timeout time.Duration) <-chan time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(max(timeout, 0))
	self.waits += 1
	fired := make(chan time.Time, 1)
	fired <- self.now
	return fired
}

// See Clock.
func (self *testCloudEnclaveClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	<-self.After(timeout)
	function()
	return func() bool { return false }
}

// The waits the clock answered.
func (self *testCloudEnclaveClock) waited() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.waits
}

// A VM whose console the test writes: the nth read answers the nth snapshot, the last one again after that, and fails
// first with each of readErrs.
type testCloudEnclaveVm struct {
	stateLock sync.Mutex
	consoles  [][]byte
	readErrs  []error
	reads     int
	deletes   int
}

// See CloudEnclaveVm.
func (self *testCloudEnclaveVm) ReadConsole(ctx context.Context) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	console := self.consoles[min(self.reads, len(self.consoles)-1)]
	self.reads += 1
	if self.reads <= len(self.readErrs) {
		return nil, self.readErrs[self.reads-1]
	}
	return bytes.Clone(console), nil
}

// See CloudEnclaveVm.
func (self *testCloudEnclaveVm) DeleteVm(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deletes += 1
	return nil
}

// The reads and deletions so far.
func (self *testCloudEnclaveVm) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads, self.deletes
}

// One cloud incarnation of role: B naming gcp and no broker, made by the admit world's device; the TDX world whose
// policy lists gcp with ur-enclave's profile for B, and the release and endorsement beside it; the sidecar the VM
// enrolled as, whose keys the evidence binds; and the provider over them.
type testCloudEnclaveWorld struct {
	admit     *testEnclaveAdmitWorld
	verify    *testEnclaveVerifyWorld
	enclaveId Id
	bootstrap []byte
	expiresMs int64
	enrolled  CloudEnclaveEnrolled
	record    *SidecarIdentityRecord
	// what api's next answers for an identity fail with
	identityErrs []error
	anchor       *SidecarAnchor
	clock        *testCloudEnclaveClock
	settings     *CloudEnclaveSettings
	provider     *CloudEnclaveProvider
	// what the device holds the evidence to beside the policy
	release *testCloudEnclaveRelease
}

// The device's authority, whose verified state is the net's own at each read.
type testCloudEnclaveAuthority struct {
	*testActAuthority
	net *testEnclaveNet
}

// The net's state now.
func (self *testCloudEnclaveAuthority) configVerifiedState() *ConfigState {
	return self.net.log.State()
}

func newTestCloudEnclaveWorld(t *testing.T, role protocol.EnclaveRole) *testCloudEnclaveWorld {
	t.Helper()
	return newTestCloudEnclaveWorldOn(t, role, newTestEnclaveAdmitWorld(t, role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, 0))
}

// newTestCloudEnclaveWorld's over admit.
func newTestCloudEnclaveWorldOn(t *testing.T, role protocol.EnclaveRole, admit *testEnclaveAdmitWorld) *testCloudEnclaveWorld {
	t.Helper()
	testStandInsOnly(t)
	t.Cleanup(admit.sidecar.InstallAuthority(&testCloudEnclaveAuthority{testActAuthority: newTestActAuthority(), net: admit.net}))
	identity := admit.sidecar.currentIdentity()
	world := &testCloudEnclaveWorld{
		admit:     admit,
		enclaveId: testConfigId("cloud enclave " + role.String()),
		clock:     &testCloudEnclaveClock{now: time.UnixMilli(admit.net.timeMs).UTC()},
		settings:  DefaultCloudEnclaveSettings(),
	}
	args := testEnclaveBootstrapVectorFields()[0].args(t)
	args.EnclaveId, args.NetworkId, args.SidecarId, args.Role = world.enclaveId, identity.NetworkId, identity.SidecarId, role
	args.BrokerUrl, args.Cloud = "", EnclaveProviderGcp
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.bootstrap = bootstrap
	world.verify = newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuTdx, bootstrap)
	world.verify.provider.Id = EnclaveProviderGcp
	world.release = newTestCloudEnclaveRelease(t, world.verify)
	world.expiresMs = max(world.verify.tdx.clock.Now().UnixMilli(), admit.net.timeMs) + 30*24*60*60*1000
	world.verify.profile.ExpiresMs = world.expiresMs

	world.anchor = &SidecarAnchor{GenesisSha256: bytes.Repeat([]byte{0x5a}, 32)}
	world.enroll(t, role.String())
	world.provider, err = NewCloudEnclaveProvider(&CloudEnclaveProviderArgs{
		Sidecar:  admit.sidecar,
		Verifier: world.verify.verifier,
		Admitter: admit.admitter,
		Policy:   func() (*ComputePolicy, error) { return world.verify.policy, nil },
		Release:  world.release, ReleaseKeys: world.release.release.keys, Collateral: world.release.collateral,
		// what a device itself answers here is TestCloudEnclaveReleaseMissing's
		ReleaseMissing: func(cloud string) string { return "" },
		Identity: func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
			if 0 < len(world.identityErrs) {
				err := world.identityErrs[0]
				world.identityErrs = world.identityErrs[1:]
				return nil, err
			}
			if sidecarId != world.record.SidecarId {
				return nil, &SidecarApiError{Route: "GET /sidecar/identity/<sidecar_id>", Status: http.StatusNotFound}
			}
			return world.record, nil
		},
		Anchor:   func() (*SidecarAnchor, error) { return world.anchor, nil },
		Settings: world.settings,
		Clock:    world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return world
}

// The VM boots and enrolls as a new sidecar label names: its own binding, whose identity key hash and ClientKey the
// evidence binds from here on.
func (self *testCloudEnclaveWorld) enroll(t *testing.T, label string) *SidecarIdentityBinding {
	t.Helper()
	identitySeed, clientSeed := make([]byte, 32), make([]byte, 32)
	cryptorand.Read(identitySeed)
	cryptorand.Read(clientSeed)
	enrolledId := testConfigId("cloud enclave enrolled " + label)
	signedBinding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: self.admit.sidecar.currentIdentity().NetworkId, SidecarId: enrolledId, ClientId: testConfigId("cloud enclave client " + label),
		Generation: 1, IssuedAt: time.UnixMilli(self.admit.net.timeMs).UTC(),
	}, identitySeed, clientSeed)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := VerifySidecarIdentityBinding(signedBinding)
	if err != nil {
		t.Fatal(err)
	}
	identityKeySha256 := binding.IdentityKeySha256()
	self.verify.keys.IdentityPublicKey = identityKeySha256[:]
	self.verify.keys.ClientPublicKey = bytes.Clone(binding.ClientPublicKey)
	self.record = &SidecarIdentityRecord{
		SidecarId: enrolledId, IdentityPublicKey: bytes.Clone(binding.IdentityPublicKey), IdentityAlg: configIdentityAlgDouble,
		Status: "active", Binding: signedBinding,
	}
	number, err := SafetyNumber(self.anchor.GenesisSha256, identityKeySha256)
	if err != nil {
		t.Fatal(err)
	}
	self.enrolled = CloudEnclaveEnrolled{SidecarId: enrolledId, SafetyNumber: number}
	return binding
}

// The boot's own lines before any evidence: a log line and the VM's boot line (D-CORE-26).
func (self *testCloudEnclaveWorld) bootLines() string {
	return "Booting ur-enclave\nur-cloud-v1 boot sidecar_id=" + self.enrolled.SidecarId.String() + " safety=" +
		self.enrolled.SafetyNumber + "\n"
}

// An answer's framed lines, of evidence an incarnation that read bootstrap and drew keys gave for nonce.
func (self *testCloudEnclaveWorld) framed(t *testing.T, nonce []byte, bootstrap []byte, keys *protocol.EnclavePublicKeys) []byte {
	t.Helper()
	answer := &protocol.EnclaveEvidenceAnswer{Evidence: self.verify.evidence(nonce, bootstrap, keys, nil), Keys: keys}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	return self.frame(t, encoded)
}

// encoded framed under gcp's bounds.
func (self *testCloudEnclaveWorld) frame(t *testing.T, encoded []byte) []byte {
	t.Helper()
	framed, err := FrameCloudEnclaveEvidence(encoded, self.settings.GcpEvidence)
	if err != nil {
		t.Fatal(err)
	}
	return framed
}

// What the device verifies the world's incarnation under, its VM vm.
func (self *testCloudEnclaveWorld) args(vm CloudEnclaveVm) *CloudEnclaveVerifyArgs {
	return &CloudEnclaveVerifyArgs{
		Approved:    &protocol.EnclaveFields{EnclaveId: self.enclaveId.Bytes(), Provider: EnclaveProviderGcp, Region: "us-central1"},
		Region:      "us-central1",
		MachineType: "c3-standard-4",
		Bootstrap:   self.bootstrap,
		Nonce:       slices.Clone(self.verify.nonce),
		Enrolled:    self.enrolled,
		Vm:          vm,
	}
}

// B in the person's own cloud names gcp or aws and no broker url; a broker's names its https url and no cloud. Naming
// both, neither, or a cloud of no one's is refused on making and on reading.
func TestCloudEnclaveBootstrapNamesCloudOrBroker(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	for _, cloud := range []string{EnclaveProviderGcp, EnclaveProviderAws} {
		args := testEnclaveBootstrapVectorFields()[1].args(t)
		args.BrokerUrl, args.Cloud = "", cloud
		bootstrap, err := NewEnclaveBootstrap(args, settings)
		if err != nil {
			t.Fatalf("%s: %v", cloud, err)
		}
		parsed, err := ParseEnclaveBootstrap(bootstrap, settings)
		if err != nil || parsed.GetCloud() != cloud || parsed.GetBrokerUrl() != "" {
			t.Fatalf("%s: read back %v, %v", cloud, parsed, err)
		}
	}
	for _, edit := range []func(args *EnclaveBootstrapArgs){
		func(args *EnclaveBootstrapArgs) { args.Cloud = EnclaveProviderGcp },
		func(args *EnclaveBootstrapArgs) { args.BrokerUrl = "" },
		func(args *EnclaveBootstrapArgs) { args.BrokerUrl, args.Cloud = "", "azure" },
		func(args *EnclaveBootstrapArgs) { args.BrokerUrl, args.Cloud = "", "GCP" },
	} {
		args := testEnclaveBootstrapVectorFields()[1].args(t)
		edit(args)
		if _, err := NewEnclaveBootstrap(args, settings); !errors.Is(err, ErrEnclaveBootstrapInvalid) {
			t.Errorf("cloud %q, broker %q: %v", args.Cloud, args.BrokerUrl, err)
		}
		// the same fields as bytes, past NewEnclaveBootstrap's check
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveBootstrap{
			EnclaveId: args.EnclaveId.Bytes(), Incarnation: args.Incarnation, NetworkId: args.NetworkId.Bytes(), Role: args.Role,
			ImageVersion: args.ImageVersion, PayloadRootSha256: args.PayloadRootSha256, BrokerUrl: args.BrokerUrl,
			SidecarId: args.SidecarId.Bytes(), Cloud: args.Cloud,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseEnclaveBootstrap(encoded, settings); !errors.Is(err, ErrEnclaveBootstrapInvalid) {
			t.Errorf("read cloud %q, broker %q: %v", args.Cloud, args.BrokerUrl, err)
		}
	}
}

// Nothing is admitted until one fresh console snapshot carries the whole answer and it verifies: reads before the
// answer is whole wait; then the enrolled sidecar is admitted under its two tags with bit 4, beside bit 3 for an
// agents' enclave, not_after the profile's expires, and the log's reader takes it. A console that never carries the
// answer runs out the wait and deletes the VM, admitting nothing.
func TestCloudEnclaveAdmittedOnlyAfterEvidence(t *testing.T) {
	for _, role := range []protocol.EnclaveRole{protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER} {
		world := newTestCloudEnclaveWorld(t, role)
		framed := world.framed(t, world.verify.nonce, world.bootstrap, world.verify.keys)
		boot := []byte(world.bootLines())
		vm := &testCloudEnclaveVm{consoles: [][]byte{
			boot,
			append(slices.Clone(boot), framed[:len(framed)/2]...),
			append(append(slices.Clone(boot), framed...), "ur-enclave: waiting for admission\n"...),
		}}
		verified, err := world.provider.Verify(context.Background(), world.args(vm))
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if reads, deletes := vm.counts(); reads != 3 || deletes != 0 || world.clock.waited() != 2 {
			t.Fatalf("%s: %d reads, %d deletions, %d waits", role, reads, deletes, world.clock.waited())
		}
		if verified.SidecarId != world.enrolled.SidecarId || !bytes.Equal(verified.IdentityPublicKey, world.record.IdentityPublicKey) ||
			verified.ProfileExpiresMs != world.expiresMs || verified.Enclave.Result.GetProvider() != EnclaveProviderGcp {
			t.Fatalf("%s: verified %+v", role, verified)
		}
		if posts := world.admit.delta.postsSoFar(); len(posts) != 0 {
			t.Fatalf("%s: %d posts before the admission", role, len(posts))
		}

		if _, err := world.provider.Admit(context.Background(), verified, SidecarActConfirmed, nil); err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		admit := world.admit.posted(t)
		capabilities := configCapabilityPersistentDisk
		if role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
			capabilities |= configCapabilityEnclave
		}
		if !bytes.Equal(admit.GetSidecarId(), world.enrolled.SidecarId.Bytes()) || !bytes.Equal(admit.GetIdentityPublicKey(), world.record.IdentityPublicKey) ||
			admit.GetCapabilities() != capabilities || admit.GetNotAfter() != world.expiresMs || len(admit.GetTagIds()) != 2 ||
			!bytes.Equal(admit.GetTagIds()[1], EnclaveIdTagAtom(world.enclaveId).Bytes()) {
			t.Fatalf("%s: the admission %v", role, admit)
		}
		admit.Header, admit.NetworkId = world.admit.net.header(), world.admit.net.networkId.Bytes()
		world.admit.net.mustPost(world.admit.device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
		if row := world.admit.net.log.State().SidecarRow(world.enrolled.SidecarId); row == nil || row.GetCapabilities()&configCapabilityPersistentDisk == 0 {
			t.Fatalf("%s: the row %v", role, row)
		}
	}

	// no answer ever: the wait runs out after its polls, and the VM goes
	world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	vm := &testCloudEnclaveVm{consoles: [][]byte{[]byte(world.bootLines())}}
	if _, err := world.provider.Verify(context.Background(), world.args(vm)); !errors.Is(err, ErrCloudEnclaveEvidence) {
		t.Fatalf("no evidence: %v", err)
	}
	polls := int(world.settings.EvidenceWaitTimeout / world.settings.EvidencePollInterval)
	if reads, deletes := vm.counts(); reads != polls+1 || deletes != 1 || len(world.admit.delta.postsSoFar()) != 0 {
		t.Fatalf("no evidence: %d reads, %d deletions", reads, deletes)
	}
}

// Evidence that is not this VM's is refused and the VM deleted, admitting nothing: an answer to another VM's nonce,
// one for another B, keys that are not the enrolled sidecar's, a boot line's safety number or identity that does not
// verify, a malformed line, an answer carrying an unknown field. B of a broker, or an approval of another provider, is
// no cloud enclave's: refused with the VM left standing.
func TestCloudEnclaveRefusesOtherVmEvidence(t *testing.T) {
	type refusal struct {
		name    string
		console func(t *testing.T, world *testCloudEnclaveWorld) []byte
		edit    func(world *testCloudEnclaveWorld, args *CloudEnclaveVerifyArgs)
		want    error
	}
	ownConsole := func(t *testing.T, world *testCloudEnclaveWorld) []byte {
		return append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, world.bootstrap, world.verify.keys)...)
	}
	refusals := []refusal{
		{name: "another VM's nonce", want: ErrCloudEnclaveEvidence, console: func(t *testing.T, world *testCloudEnclaveWorld) []byte {
			return append([]byte(world.bootLines()), world.framed(t, bytes.Repeat([]byte{0x42}, 32), world.bootstrap, world.verify.keys)...)
		}},
		{name: "another B", want: ErrCloudEnclaveEvidence, console: func(t *testing.T, world *testCloudEnclaveWorld) []byte {
			other := testEnclaveVerifyBootstrap(t, func(args *EnclaveBootstrapArgs) {
				parsed := world.verify.parsed
				args.EnclaveId, _ = IdFromBytes(parsed.GetEnclaveId())
				args.NetworkId, _ = IdFromBytes(parsed.GetNetworkId())
				args.SidecarId, _ = IdFromBytes(parsed.GetSidecarId())
				args.Role, args.Incarnation = parsed.GetRole(), parsed.GetIncarnation()+1
				args.BrokerUrl, args.Cloud = "", EnclaveProviderGcp
			})
			return append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, other, world.verify.keys)...)
		}},
		{name: "keys not the enrolled sidecar's", want: ErrCloudEnclaveEnrolled, console: func(t *testing.T, world *testCloudEnclaveWorld) []byte {
			keys, _ := testEnclaveKeys(t)
			return append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, world.bootstrap, keys)...)
		}},
		{name: "the boot line's safety number", want: ErrCloudEnclaveEnrolled, console: ownConsole,
			edit: func(world *testCloudEnclaveWorld, args *CloudEnclaveVerifyArgs) {
				args.Enrolled.SafetyNumber = strings.Repeat("1", sidecarSafetyNumberDigitCount)
			}},
		{name: "another enrolled sidecar", want: ErrCloudEnclaveEnrolled, console: ownConsole,
			edit: func(world *testCloudEnclaveWorld, args *CloudEnclaveVerifyArgs) {
				args.Enrolled.SidecarId = testConfigId("cloud enclave someone else")
			}},
		{name: "a revoked identity", want: ErrCloudEnclaveEnrolled, console: ownConsole,
			edit: func(world *testCloudEnclaveWorld, args *CloudEnclaveVerifyArgs) {
				world.record.Status = "revoked"
			}},
		{name: "a malformed line", want: ErrCloudEnclaveEvidence, console: func(t *testing.T, world *testCloudEnclaveWorld) []byte {
			return []byte(world.bootLines() + "ur-cloud-v1 evidence 2/2 YQ\n")
		}},
		{name: "an unknown field", want: ErrCloudEnclaveEvidence, console: func(t *testing.T, world *testCloudEnclaveWorld) []byte {
			answer := &protocol.EnclaveEvidenceAnswer{
				Evidence: world.verify.evidence(world.verify.nonce, world.bootstrap, world.verify.keys, nil), Keys: world.verify.keys,
			}
			encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
			if err != nil {
				t.Fatal(err)
			}
			encoded = protowire.AppendVarint(protowire.AppendTag(encoded, 99, protowire.VarintType), 1)
			return append([]byte(world.bootLines()), world.frame(t, encoded)...)
		}},
	}
	for _, refusal := range refusals {
		world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		vm := &testCloudEnclaveVm{consoles: [][]byte{refusal.console(t, world)}}
		args := world.args(vm)
		if refusal.edit != nil {
			refusal.edit(world, args)
		}
		verified, err := world.provider.Verify(context.Background(), args)
		if !errors.Is(err, refusal.want) || verified != nil {
			t.Errorf("%s: %v", refusal.name, err)
		}
		if reads, deletes := vm.counts(); reads != 1 || deletes != 1 || len(world.admit.delta.postsSoFar()) != 0 {
			t.Errorf("%s: %d reads, %d deletions", refusal.name, reads, deletes)
		}
	}

	// no cloud enclave's at all: nothing read, the VM left
	world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	broker, _ := testEnclaveBootstrap(t)
	invalid := []struct {
		name string
		edit func(args *CloudEnclaveVerifyArgs)
	}{
		{name: "a broker's B", edit: func(args *CloudEnclaveVerifyArgs) { args.Bootstrap = broker }},
		{name: "unsigned region", edit: func(args *CloudEnclaveVerifyArgs) { args.Approved.Region = "" }},
		{name: "moved VM", edit: func(args *CloudEnclaveVerifyArgs) { args.Region = "europe-west4" }},
		{name: "another provider", edit: func(args *CloudEnclaveVerifyArgs) { args.Approved.Provider = EnclaveProviderAws }},
		{name: "no approval", edit: func(args *CloudEnclaveVerifyArgs) { args.Approved = nil }},
		{name: "B that does not read", edit: func(args *CloudEnclaveVerifyArgs) { args.Bootstrap = append(slices.Clone(args.Bootstrap), 0) }},
	}
	for _, invalid := range invalid {
		vm := &testCloudEnclaveVm{consoles: [][]byte{ownConsole(t, world)}}
		args := world.args(vm)
		invalid.edit(args)
		if _, err := world.provider.Verify(context.Background(), args); !errors.Is(err, ErrCloudEnclaveInvalid) {
			t.Errorf("%s: %v", invalid.name, err)
		}
		if reads, deletes := vm.counts(); reads != 0 || deletes != 0 {
			t.Errorf("%s: %d reads, %d deletions", invalid.name, reads, deletes)
		}
	}
}

// An egress whose first session the person ends.
type testEndedEgress struct {
	end context.CancelFunc
}

// Ends the person's session and waits for ctx, so the first session never opens.
func (self *testEndedEgress) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.end()
	<-ctx.Done()
	return nil, ctx.Err()
}

// A check the person ends while it reads the hardware makers' records refused nothing: the VM stands, unverified, and is
// checked again, as where they end it before the VM's evidence is there.
func TestCloudEnclaveStandsWhenItsCheckIsEnded(t *testing.T) {
	world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	console := append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, world.bootstrap, world.verify.keys)...)
	vm := &testCloudEnclaveVm{consoles: [][]byte{console}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended, err := NewAttestCollateralClient(&AttestCollateralClientArgs{Egress: &testEndedEgress{end: cancel}, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	collateral := world.release.collateral.(*testCloudEnclaveCollateral)
	records := collateral.AttestCollateralClient
	collateral.AttestCollateralClient = ended
	if verified, err := world.provider.Verify(ctx, world.args(vm)); verified != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("an ended check answered %v", err)
	}
	if _, deletes := vm.counts(); deletes != 0 {
		t.Fatalf("an ended check deleted the VM %d times", deletes)
	}
	collateral.AttestCollateralClient = records
	if verified, err := world.provider.Verify(t.Context(), world.args(vm)); verified == nil || err != nil {
		t.Fatalf("the check made again answered %v", err)
	}
}

// A hardware maker's records whose first reads fail, each with the next of errs.
type testFailingCollateral struct {
	cloudAttestCollateralGetter
	errs []error
}

// Answers the scripted errors in order, then the item.
func (self *testFailingCollateral) Get(ctx context.Context, ref *AttestCollateralRef, policy *ComputePolicy) (*AttestCollateralItem, error) {
	if len(self.errs) == 0 {
		return self.cloudAttestCollateralGetter.Get(ctx, ref, policy)
	}
	err := self.errs[0]
	self.errs = self.errs[1:]
	return nil, err
}

// A check that gets no answer refuses nothing: this device offline for a moment, api down or a hardware maker's server
// that does not answer says nothing of the VM, which the person pays for and an enclave restarted there runs on. What did
// not answer is asked again, and the same evidence then passes, its nonce unspent until it does; what never answers
// leaves the VM standing at the deadline, unadmitted, and the check made again later passes. A refusal of this device's
// own access to the cloud ends the check at once and says so. What was answered and refused still deletes the VM.
func TestCloudEnclaveStandsWhileItsCheckGetsNoAnswer(t *testing.T) {
	offline := errors.New("no route to host")
	unavailable := &AttestCollateralError{Item: "intel/tcb-info", Check: AttestCollateralCheckUnavailable}
	down := &SidecarApiError{Route: "GET /sidecar/identity/<sidecar_id>", Status: http.StatusServiceUnavailable}
	many := 1 + int(DefaultCloudEnclaveSettings().EvidenceWaitTimeout/DefaultCloudEnclaveSettings().EvidencePollInterval)
	for _, test := range []struct {
		name           string
		readErrs       []error
		identityErrs   []error
		collateralErrs []error
		// the first check's error, nil for one that passes
		want    error
		deletes int
	}{
		{name: "each for a moment", readErrs: []error{offline, offline}, identityErrs: []error{offline, down}, collateralErrs: []error{unavailable}},
		{name: "the console never read", readErrs: slices.Repeat([]error{offline}, many), want: ErrCloudEnclaveUnanswered},
		{name: "the cloud refused this device", readErrs: []error{cloudRefusal(CloudCodeSignIn, "sign in again")}, want: ErrCloudEnclaveUnanswered},
		{name: "api never answered", identityErrs: slices.Repeat([]error{down}, many), want: ErrCloudEnclaveUnanswered},
		{name: "a maker never answered", collateralErrs: slices.Repeat([]error{unavailable}, many), want: ErrCloudEnclaveUnanswered},
		{name: "a maker's record refused", want: ErrCloudEnclaveEvidence, deletes: 1,
			collateralErrs: []error{&AttestCollateralError{Item: "intel/tcb-info", Check: AttestCollateralCheckSignature}}},
	} {
		world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		vm := &testCloudEnclaveVm{readErrs: test.readErrs, consoles: [][]byte{
			append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, world.bootstrap, world.verify.keys)...),
		}}
		world.identityErrs = test.identityErrs
		collateral := &testFailingCollateral{cloudAttestCollateralGetter: world.release.collateral, errs: test.collateralErrs}
		world.provider.args.Collateral = collateral
		started := world.clock.Now()
		verified, err := world.provider.Verify(t.Context(), world.args(vm))
		if (verified == nil) != (test.want != nil) || !errors.Is(err, test.want) {
			t.Fatalf("%s: %v", test.name, err)
		}
		if code := CloudErrorCode(err); test.name == "the cloud refused this device" && (code != CloudCodeSignIn || world.clock.waited() != 0) {
			t.Errorf("%s: code %q after %d waits", test.name, code, world.clock.waited())
		}
		if waited := world.clock.Now().Sub(started); world.settings.EvidenceWaitTimeout < waited {
			t.Errorf("%s: the check took %s", test.name, waited)
		}
		if _, deletes := vm.counts(); deletes != test.deletes {
			t.Fatalf("%s: the VM was deleted %d times: %v", test.name, deletes, err)
		}
		if test.want != ErrCloudEnclaveUnanswered {
			continue
		}
		// all answer again: the VM that stood passes the check it was left with
		vm.readErrs, world.identityErrs, collateral.errs = nil, nil, nil
		if verified, err := world.provider.Verify(t.Context(), world.args(vm)); verified == nil || err != nil {
			t.Errorf("%s: the check made again: %v", test.name, err)
		}
	}
}

// A policy that lapses while a VM is checked deletes no VM: read before the evidence, it is asked again with the nonce
// unspent; lapsed just after the evidence passed, the profile's end is the one the check began with.
func TestCloudEnclaveStandsWhenThePolicyLapsesDuringItsCheck(t *testing.T) {
	for _, lapsedAt := range []int{1, 2} {
		world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		vm := &testCloudEnclaveVm{consoles: [][]byte{
			append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, world.bootstrap, world.verify.keys)...),
		}}
		args := *world.provider.args
		reads := 0
		args.Policy = func() (*ComputePolicy, error) {
			reads += 1
			if reads == lapsedAt {
				return nil, ErrComputePolicyNotCurrent
			}
			return world.verify.policy, nil
		}
		provider, err := NewCloudEnclaveProvider(&args)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := provider.Verify(t.Context(), world.args(vm))
		if _, deletes := vm.counts(); err != nil || deletes != 0 {
			t.Fatalf("lapsed at read %d: %v, %d deletions", lapsedAt, err, deletes)
		}
		if verified.ProfileExpiresMs != world.expiresMs {
			t.Errorf("lapsed at read %d: the profile ends at %d", lapsedAt, verified.ProfileExpiresMs)
		}
	}
}

// Bit 4 rides every cloud enclave's admission and the reader takes it there (TestCloudEnclaveAdmittedOnlyAfterEvidence
// posts both shapes); anywhere else, a member's plain device or an ephemeral one, the reader refuses it.
func TestCloudEnclaveBit4OnlyOnEnclaves(t *testing.T) {
	net := newTestEnclaveNet(t)
	plain := net.device("plain device with bit 4", net.member)
	if verdict := net.post(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(plain, nil, false, 0, configCapabilityPersistentDisk)); verdict.Accepted() {
		t.Error("a member device's admission took bit 4")
	}
	ephemeral := net.device("ephemeral device with bit 4", net.member)
	if verdict := net.post(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(ephemeral, nil, true, net.timeMs+60*60*1000, configCapabilityPersistentDisk)); verdict.Accepted() {
		t.Error("an ephemeral admission took bit 4")
	}
	// an enclave's admission with it is taken, an agents' beside bit 3
	incarnation := net.incarnation("cloud agents incarnation")
	admit := net.enclaveAdmission(incarnation, net.member, testConfigId("cloud agents enclave"))
	admit.Capabilities |= configCapabilityPersistentDisk
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
}

// Only the indexer enclave may hold the network's store: an agents' cloud enclave named as store indexer is refused
// before anything is signed, while the indexer's goes on to DesignateIndexerSidecar, whose own refusals are its (here
// the tier, which this world never learned).
func TestCloudEnclaveStoreOnlyIndexerRole(t *testing.T) {
	for _, role := range []protocol.EnclaveRole{protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER} {
		world := newTestCloudEnclaveWorld(t, role)
		vm := &testCloudEnclaveVm{consoles: [][]byte{append([]byte(world.bootLines()), world.framed(t, world.verify.nonce, world.bootstrap, world.verify.keys)...)}}
		verified, err := world.provider.Verify(context.Background(), world.args(vm))
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		err = world.provider.DesignateStore(context.Background(), verified, SidecarActConfirmed, nil)
		switch role {
		case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
			if !errors.Is(err, ErrCloudEnclaveStoreRole) {
				t.Errorf("an agents' enclave as store indexer: %v", err)
			}
		default:
			if err == nil || errors.Is(err, ErrCloudEnclaveStoreRole) || !errors.Is(err, ErrIndexerStoreRefused) {
				t.Errorf("the indexer enclave as store indexer with no tier known: %v", err)
			}
		}
		if posts := world.admit.delta.postsSoFar(); len(posts) != 0 {
			t.Errorf("%s: %d posts", role, len(posts))
		}
	}
}

// A network has one indexer enclave at a time. One that ended keeps its designation until another takes its place, which
// retires it first; one still running keeps it.
func TestCloudEnclaveReplacesAnEndedIndexer(t *testing.T) {
	for _, running := range []bool{false, true} {
		world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
		net, before := world.admit.net, testConfigId("the enclave before")
		net.mustPost(world.admit.device, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
			Header: net.header(), EnclaveId: before.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, SealedServices: []byte("sealed services"),
		})
		if running {
			net.mustPost(world.admit.device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(net.incarnation("an incarnation before"), before))
		}
		t.Cleanup(world.admit.sidecar.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(1)}))
		err := world.provider.DesignateIndexer(context.Background(), &CloudEnclaveDesignateArgs{
			Bootstrap: world.bootstrap, Services: []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}, Origin: SidecarActConfirmed,
		})
		if err != nil {
			t.Fatal(err)
		}
		retired := [][]byte{}
		for _, post := range world.admit.delta.postsSoFar() {
			signed, designation := &bridge.Signed{}, &protocol.IndexerSet{}
			if err := proto.Unmarshal(post, signed); err != nil {
				t.Fatal(err)
			}
			postedBody(t, signed, designation)
			if designation.GetRetire() {
				retired = append(retired, designation.GetEnclaveId())
			} else if !bytes.Equal(designation.GetEnclaveId(), world.enclaveId.Bytes()) {
				t.Errorf("a designation of %x", designation.GetEnclaveId())
			}
		}
		if (running && len(retired) != 0) || (!running && (len(retired) != 1 || !bytes.Equal(retired[0], before.Bytes()))) {
			t.Errorf("running %t retired %x", running, retired)
		}
	}
}

// A verified cloud incarnation of the world whose P the test holds: what SealSettings reads of step 6's pass, with the
// guest of the same B and enrolled sidecar serving ENCLAVE_SETTINGS over P's seed.
func (self *testCloudEnclaveWorld) settingsIncarnation(t *testing.T, takes *testEnclaveSettingsTakes) (*CloudEnclaveVerified, *EnclaveSettingsServer) {
	t.Helper()
	parsed, err := ParseEnclaveBootstrap(self.bootstrap, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	cryptorand.Read(seed)
	provisioningKey, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	verified := &CloudEnclaveVerified{
		Enclave: &EnclaveVerified{
			Keys:            &protocol.EnclavePublicKeys{ProvisioningPublicKey: provisioningKey.PublicKey().Bytes()},
			Bootstrap:       parsed,
			BootstrapSha256: EnclaveBootstrapSha256(self.bootstrap),
		},
		Bootstrap: self.bootstrap,
		SidecarId: self.enrolled.SidecarId,
	}
	open, err := NewEnclaveSettingsOpener(seed, self.bootstrap, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewEnclaveSettingsServer(&EnclaveSettingsServerArgs{
		Bootstrap: self.bootstrap, SidecarId: self.enrolled.SidecarId, Open: open, Take: takes.take,
	})
	if err != nil {
		t.Fatal(err)
	}
	return verified, server
}

// The overlay call from the world's device, the maker B names, to server.
func (self *testCloudEnclaveWorld) settingsCall(server *EnclaveSettingsServer) CloudEnclaveCall {
	maker := &SubprotocolPeerIdentity{SidecarId: self.admit.sidecar.currentIdentity().SidecarId, Admission: &AclSidecar{}}
	return func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
		return server.handle(ctx, &SubprotocolRequest{Peer: maker, MessageType: messageType, Body: body})
	}
}

// Once admitted, the incarnation's settings go sealed to the P its evidence bound, with the anchor and head this
// device admits at and no auth key, and are taken once: a retry of the same bytes is answered the same, while a second
// sealing of the same settings is refused. An indexer enclave takes no harness config, and an answer that is not the
// one encoding naming the bytes sent is refused.
func TestCloudEnclaveSettingsSealedToTheVerifiedP(t *testing.T) {
	world := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	takes := &testEnclaveSettingsTakes{}
	verified, server := world.settingsIncarnation(t, takes)
	call := world.settingsCall(server)
	args := &CloudEnclaveSettingsArgs{EnclaveSettings: []byte(`{"version":1}`), HarnessConfig: []byte(`{"models":{}}`)}
	sealed, err := world.provider.SealSettings(verified, args)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := world.provider.SendSettings(context.Background(), sealed, call); err != nil {
			t.Fatal(err)
		}
	}
	state := world.admit.net.log.State()
	seen := takes.seen()
	if len(seen) != 1 || seen[0].GetAuthKey() != "" || !bytes.Equal(seen[0].GetGenesisSha256(), state.genesisChain[:]) ||
		!proto.Equal(seen[0].GetHead(), state.Pin()) || string(seen[0].GetEnclaveSettings()) != `{"version":1}` ||
		string(seen[0].GetHarnessConfig()) != `{"models":{}}` || !bytes.Equal(seen[0].GetSidecarId(), world.enrolled.SidecarId.Bytes()) {
		t.Fatalf("the takes %v", seen)
	}
	resealed, err := world.provider.SealSettings(verified, args)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.provider.SendSettings(context.Background(), resealed, call); !errors.Is(err, ErrCloudEnclaveSettings) {
		t.Fatalf("a second sealing: %v", err)
	}

	// what refuses before anything is sealed or sent
	indexer := newTestCloudEnclaveWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	indexerVerified, _ := indexer.settingsIncarnation(t, &testEnclaveSettingsTakes{})
	if _, err := indexer.provider.SealSettings(indexerVerified, args); !errors.Is(err, ErrCloudEnclaveInvalid) {
		t.Errorf("an indexer's harness config: %v", err)
	}
	if _, err := indexer.provider.SealSettings(indexerVerified, &CloudEnclaveSettingsArgs{EnclaveSettings: []byte(`{"version":1}`)}); err != nil {
		t.Errorf("an indexer's settings: %v", err)
	}
	other := *verified
	other.Bootstrap = append(slices.Clone(verified.Bootstrap), 0)
	if _, err := world.provider.SealSettings(&other, args); !errors.Is(err, ErrCloudEnclaveInvalid) {
		t.Errorf("B not the one verified: %v", err)
	}
	if err := world.provider.SendSettings(context.Background(), sealed, nil); !errors.Is(err, ErrCloudEnclaveInvalid) {
		t.Errorf("no call: %v", err)
	}

	// answers that are not the incarnation's taking of these bytes
	sealedSha256 := sha256.Sum256(sealed)
	answer := func(result *protocol.EnclaveSettingsResult, extra []byte) CloudEnclaveCall {
		return func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
			encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(result)
			return append(encoded, extra...), err
		}
	}
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 9, protowire.VarintType), 1)
	for _, refusal := range []struct {
		name string
		call CloudEnclaveCall
	}{
		{name: "other bytes", call: answer(&protocol.EnclaveSettingsResult{SealedBundleSha256: bytes.Repeat([]byte{1}, sha256.Size)}, nil)},
		{name: "no digest", call: answer(&protocol.EnclaveSettingsResult{}, nil)},
		{name: "an unknown field", call: answer(&protocol.EnclaveSettingsResult{SealedBundleSha256: sealedSha256[:]}, unknown)},
		{name: "the call failed", call: func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
		}},
	} {
		if err := world.provider.SendSettings(context.Background(), sealed, refusal.call); !errors.Is(err, ErrCloudEnclaveSettings) {
			t.Errorf("%s: %v", refusal.name, err)
		}
	}
}
