//go:build !js

package computetest

// CTEST-M14-02's tests (DESIGN-COMPUTE §18's Enclaves and Setup over SSH rows, §11.3, §11.6, §11.7): the fake provider
// through PROV's reference adapter, its VMs' lifecycle and failures, and its guests' evidence in each of EPC-1's forms
// verified by ATTEST's own front door; setup over SSH through the broker's real tunnel and a direct dial; and each of
// §11.6's states held past its timeout.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A provider of args on a fake clock, its VMs' evidence verified under a policy that pins the fake's roots and lists
// its profiles, and one enclave of a test network.
type testEnclaveWorld struct {
	t         *testing.T
	clock     *sidecartest.FakeClock
	tee       *FakeTeeEvidence
	provider  *FakeEnclaveProvider
	adapter   computeservice.ComputeProvider
	policies  *FakeComputePolicy
	policy    *sidecar.ComputePolicy
	enclaveId sidecar.Id
	networkId sidecar.Id
	sidecarId sidecar.Id
	role      protocol.EnclaveRole
}

func newTestEnclaveWorld(t *testing.T, args *FakeEnclaveProviderArgs) *testEnclaveWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tee, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: "enclave test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tee.Close)
	policies, err := NewFakeComputePolicy(&FakeComputePolicyArgs{Seed: "enclave test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	if args == nil {
		args = &FakeEnclaveProviderArgs{}
	}
	copied := *args
	copied.Tee = tee
	if copied.Seed == "" {
		copied.Seed = "enclave test"
	}
	provider, err := NewFakeEnclaveProvider(&copied)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	world := &testEnclaveWorld{
		t:        t,
		clock:    clock,
		tee:      tee,
		provider: provider,
		adapter:  provider.Provider(),
		policies: policies,
		policy:   policies.NewPolicy(1),
		role:     protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
	}
	for label, id := range map[string]*sidecar.Id{"enclave": &world.enclaveId, "network": &world.networkId, "sidecar": &world.sidecarId} {
		copy(id[:], fakeBytes("enclave test", label+" id", len(id)))
	}
	tee.ApplyPolicy(world.policy)
	provider.ApplyPolicy(world.policy)
	// the policy is one a device takes once it is signed, its profiles' ids and registers in the format's own terms
	document, err := policies.Document(world.policy)
	if err != nil {
		t.Fatal(err)
	}
	// Only the synthetic reader has upgraded to the fake's SNP floors.
	reader := sidecar.DefaultComputePolicyBuildSettings()
	reader.SellerPolicySignable = true
	if _, err := sidecar.NewComputePolicyBuilder(&sidecar.ComputePolicyBuilderArgs{Clock: clock, Settings: reader}).CheckSignable(document); err != nil {
		t.Fatalf("a policy listing the provider: %v", err)
	}
	return world
}

// B of incarnation, its payload root the image's.
func (self *testEnclaveWorld) bootstrap(incarnation uint64) []byte {
	self.t.Helper()
	root := self.provider.Image("computetest-1").PayloadRootSha256()
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId:         self.enclaveId,
		Incarnation:       incarnation,
		NetworkId:         self.networkId,
		Role:              self.role,
		ImageVersion:      "computetest-1",
		PayloadRootSha256: root[:],
		BrokerUrl:         "https://compute.broker.example",
		SidecarId:         self.sidecarId,
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	return bootstrap
}

// What a broker asks of the provider for B, with setupKey under setup over SSH.
func (self *testEnclaveWorld) spec(incarnation uint64, bootstrap []byte, setupKey []byte) *computeservice.ComputeVmSpec {
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	return &computeservice.ComputeVmSpec{
		EnclaveId:         self.enclaveId,
		Incarnation:       incarnation,
		ShapeId:           "cpu-2",
		ImageVersion:      "computetest-1",
		Bootstrap:         bootstrap,
		BootstrapSha256:   bootstrapSha256[:],
		VmToken:           fakeBytes("enclave test", "vm token", 32),
		SetupSshPublicKey: setupKey,
	}
}

// A VM made to spec through the adapter, booted.
func (self *testEnclaveWorld) create(spec *computeservice.ComputeVmSpec) (*computeservice.ComputeVm, *FakeEnclaveGuest) {
	self.t.Helper()
	vm, err := self.adapter.CreateVm(context.Background(), spec)
	if err != nil {
		self.t.Fatal(err)
	}
	if vm.State != computeservice.ComputeVmCreating {
		self.t.Fatalf("a VM just made is %d", vm.State)
	}
	self.clock.Advance(self.provider.Settings().BootDelay)
	guest, err := self.provider.Guest(vm.VmId)
	if err != nil {
		self.t.Fatal(err)
	}
	return vm, guest
}

// A nonce of label.
func testEnclaveNonce(label string) []byte {
	return fakeBytes("enclave test", "nonce "+label, 32)
}

// The state the adapter reads of a VM.
func (self *testEnclaveWorld) state(vmId string) computeservice.ComputeVmState {
	self.t.Helper()
	vm, err := self.adapter.VmStatus(context.Background(), vmId)
	if err != nil {
		self.t.Fatal(err)
	}
	return vm.State
}

// Verifies evidence of the world's provider under scheme, through a new collateral client.
func (self *testEnclaveWorld) verify(evidence []byte, scheme sidecar.AttestScheme, expected *sidecar.AttestExpected) (*sidecar.AttestPass, error) {
	self.t.Helper()
	verifier, err := self.tee.Verifier(func() (*sidecar.ComputePolicy, error) { return self.policy, nil }, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return verifier.Verify(context.Background(), &sidecar.AttestEvidence{
		Provider:   string(self.adapter.Id()),
		Cpu:        self.provider.Cpu(),
		Quote:      evidence,
		InstanceId: "incarnation-1",
	}, scheme, expected)
}

// What a device expects of a VM's ur-enclave-v1 evidence: nonce, B and the answer's keys, as it reads the form.
func (self *testEnclaveWorld) expected(nonce []byte, bootstrap []byte, keys *protocol.EnclavePublicKeys) *sidecar.AttestExpected {
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	return &sidecar.AttestExpected{
		Nonce:             nonce,
		BootstrapSha256:   bootstrapSha256[:],
		LaunchData:        self.provider.Form() == FakeEnclaveFormLaunchData,
		ReplayedBootstrap: self.provider.Form() == FakeEnclaveFormRegister && self.provider.Cpu() == sidecar.ComputePolicyCpuTdx,
		EnclaveKeys: &sidecar.AttestEnclaveKeys{
			Provisioning: keys.GetProvisioningPublicKey(),
			SshHost:      keys.GetSshHostPublicKey(),
			Identity:     keys.GetIdentityPublicKey(),
			Client:       keys.GetClientPublicKey(),
			Reader:       keys.GetReaderPublicKey(),
		},
	}
}

// The adapter's evidence of a VM for nonce, read as the answer it carries.
func (self *testEnclaveWorld) evidence(vmId string, nonce []byte) *protocol.EnclaveEvidenceAnswer {
	self.t.Helper()
	evidence, err := self.adapter.VmEvidence(context.Background(), vmId, nonce)
	if err != nil {
		self.t.Fatal(err)
	}
	if evidence.Scheme != sidecar.ComputePolicySchemeEnclave {
		self.t.Fatalf("evidence of scheme %s", evidence.Scheme)
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(evidence.Document, answer); err != nil {
		self.t.Fatal(err)
	}
	return answer
}

// A VM through PROV's reference adapter: made creating and booted BootDelay later on the machine a test placed it on,
// running until it is stopped, started again with new keys, lost, past its lifetime or deleted; a delete of one already
// gone is no error, every call is kept, a suspended account makes and starts none, and what the provider does not take
// is refused by name.
func TestFakeEnclaveProviderVmLifecycle(t *testing.T) {
	world := newTestEnclaveWorld(t, nil)
	ctx := context.Background()
	provider := world.provider
	catalog, err := world.adapter.Catalog(ctx)
	if err != nil || len(catalog.Shapes) != 5 || catalog.Shapes[0].ShapeId != "cpu-2" || catalog.Provider != computeservice.ComputeProviderIdReference || len(catalog.Models) != 0 {
		t.Fatalf("the catalog %+v: %v", catalog, err)
	}
	bootstrap := world.bootstrap(1)
	provider.PlaceNext("machine-9")
	spec := world.spec(1, bootstrap, nil)
	vm, err := world.adapter.CreateVm(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if vm.VmId == "" || vm.State != computeservice.ComputeVmCreating || vm.SetupHost != "" || vm.SetupPort != 0 || !vm.ReadTime.Equal(world.clock.Now()) {
		t.Fatalf("the VM just made %+v", vm)
	}
	if _, err := provider.Guest(vm.VmId); !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("a guest before its boot: %v", err)
	}
	if _, err := world.adapter.VmEvidence(ctx, vm.VmId, testEnclaveNonce("early")); !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("evidence before its boot: %v", err)
	}
	world.clock.Advance(provider.Settings().BootDelay - time.Millisecond)
	if state := world.state(vm.VmId); state != computeservice.ComputeVmCreating {
		t.Fatalf("a millisecond before its boot it is %d", state)
	}
	world.clock.Advance(time.Millisecond)
	if state := world.state(vm.VmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("at its boot it is %d", state)
	}
	guest, err := provider.Guest(vm.VmId)
	if err != nil {
		t.Fatal(err)
	}
	if guest.Machine() != "machine-9" || !bytes.Equal(guest.Bootstrap(), bootstrap) || !bytes.Equal(guest.VmToken(), spec.VmToken) || guest.BootErr() != nil {
		t.Fatalf("the guest on %s: %v", guest.Machine(), guest.BootErr())
	}
	if guest.Image() != provider.Image("computetest-1") || provider.Tee() != world.tee || guest.InstalledEnclaveId() != (sidecar.Id{}) {
		t.Fatal("the guest booted another image, quotes with another fake, or had an enclave id installed")
	}
	firstKeys := guest.PublicKeys()
	world.clock.Advance(time.Hour)
	listed, err := provider.ListVms(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("the list %v: %v", listed, err)
	}
	if listed[0].VmId != vm.VmId || listed[0].EnclaveId != world.enclaveId || listed[0].Incarnation != 1 || listed[0].ShapeId != "cpu-2" ||
		listed[0].ImageVersion != "computetest-1" || listed[0].Machine != "machine-9" || listed[0].RunningFor != time.Hour || !listed[0].EndedAt.IsZero() {
		t.Fatalf("the list tells %+v", listed[0])
	}

	// a stop ends what runs in it and keeps its machine; a start boots afresh, with keys of its own
	if err := provider.StopVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	<-guest.Done()
	if state := world.state(vm.VmId); state != computeservice.ComputeVmStopped {
		t.Fatalf("stopped it is %d", state)
	}
	if _, err := guest.Quote([64]byte{}); !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("a quote of a stopped VM: %v", err)
	}
	if err := provider.StopVm(ctx, vm.VmId); !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("a second stop: %v", err)
	}
	world.clock.Advance(time.Hour)
	if err := provider.StartVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	if err := provider.StartVm(ctx, vm.VmId); !errors.Is(err, ErrFakeEnclaveInvalid) {
		t.Fatalf("a start of one starting: %v", err)
	}
	world.clock.Advance(provider.Settings().BootDelay)
	restarted, err := provider.Guest(vm.VmId)
	if err != nil {
		t.Fatal(err)
	}
	if proto.Equal(restarted.PublicKeys(), firstKeys) || restarted.Machine() != "machine-9" {
		t.Fatal("a VM started again holds its last keys, or another machine")
	}
	world.clock.Advance(time.Minute)
	if told, err := provider.Vm(vm.VmId); err != nil || told.RunningFor != time.Hour+time.Minute {
		t.Fatalf("its running time %+v: %v", told, err)
	}

	// two creates of one incarnation are two VMs, as a provider that knows no incarnation makes them
	second, _ := world.create(spec)
	if second.VmId == vm.VmId {
		t.Fatal("two creates answered one VM")
	}
	if told, err := provider.Vm(second.VmId); err != nil || told.Machine != "machine-2" {
		t.Fatalf("the second VM %+v: %v", told, err)
	}
	if err := provider.Lose(second.VmId); err != nil {
		t.Fatal(err)
	}
	if state := world.state(second.VmId); state != computeservice.ComputeVmLost {
		t.Fatalf("lost it is %d", state)
	}
	for range 2 {
		if err := world.adapter.DeleteVm(ctx, second.VmId); err != nil {
			t.Fatal(err)
		}
		if state := world.state(second.VmId); state != computeservice.ComputeVmDeleted {
			t.Fatalf("deleted it is %d", state)
		}
	}
	// deleted before its boot, it never boots
	third, err := world.adapter.CreateVm(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.adapter.DeleteVm(ctx, third.VmId); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Hour)
	if state := world.state(third.VmId); state != computeservice.ComputeVmDeleted {
		t.Fatalf("deleted before its boot it is %d", state)
	}

	// a suspended account makes and starts nothing, and stops what runs, and what is on its way, where the provider does
	fourth, err := world.adapter.CreateVm(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	provider.Suspend(false)
	if state := world.state(vm.VmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("under a suspension that stops nothing it is %d", state)
	}
	provider.Suspend(true)
	<-restarted.Done()
	for _, vmId := range []string{vm.VmId, fourth.VmId} {
		if state := world.state(vmId); state != computeservice.ComputeVmStopped {
			t.Fatalf("under a suspension it is %d", state)
		}
	}
	world.clock.Advance(provider.Settings().BootDelay)
	if state := world.state(fourth.VmId); state != computeservice.ComputeVmStopped {
		t.Fatalf("a VM stopped on its way booted: %d", state)
	}
	if state := world.state(second.VmId); state != computeservice.ComputeVmDeleted {
		t.Fatalf("a suspension took a deleted VM to %d", state)
	}
	if _, err := world.adapter.CreateVm(ctx, spec); !errors.Is(err, ErrFakeEnclaveSuspended) {
		t.Fatalf("a create under a suspension: %v", err)
	}
	if err := provider.StartVm(ctx, vm.VmId); !errors.Is(err, ErrFakeEnclaveSuspended) {
		t.Fatalf("a start under a suspension: %v", err)
	}
	provider.Unsuspend()
	if state := world.state(vm.VmId); state != computeservice.ComputeVmStopped {
		t.Fatalf("after a suspension it is %d", state)
	}
	for _, vmId := range []string{vm.VmId, fourth.VmId} {
		if err := provider.StartVm(ctx, vmId); err != nil {
			t.Fatal(err)
		}
	}
	world.clock.Advance(provider.Settings().BootDelay)
	if state := world.state(fourth.VmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("started after a suspension it is %d", state)
	}

	// no such VM
	for label, err := range map[string]error{
		"status": func() error { _, err := world.adapter.VmStatus(ctx, "no-such-vm"); return err }(),
		"evidence": func() error {
			_, err := world.adapter.VmEvidence(ctx, "no-such-vm", testEnclaveNonce("one"))
			return err
		}(),
		"delete":    world.adapter.DeleteVm(ctx, "no-such-vm"),
		"start":     provider.StartVm(ctx, "no-such-vm"),
		"stop":      provider.StopVm(ctx, "no-such-vm"),
		"vm":        func() error { _, err := provider.Vm("no-such-vm"); return err }(),
		"guest":     func() error { _, err := provider.Guest("no-such-vm"); return err }(),
		"failure":   provider.Failure("no-such-vm"),
		"lose":      provider.Lose("no-such-vm"),
		"faults":    provider.SetFaults("no-such-vm", FakeTeeFaultDebug),
		"a key":     provider.AddSshKey(ctx, "no-such-vm", testSetupKey("late").wire),
		"swap":      provider.SwapSetup(vm.VmId, "no-such-vm"),
		"interpose": provider.Interpose("no-such-vm", nil),
		"placement": func() error { _, err := provider.Placement(ctx, "no-such-vm"); return err }(),
	} {
		if !errors.Is(err, ErrFakeEnclaveVmUnknown) {
			t.Errorf("%s of no VM: %v", label, err)
		}
	}
	// specs the provider does not take
	for label, edit := range map[string]func(spec *computeservice.ComputeVmSpec){
		"no enclave":        func(spec *computeservice.ComputeVmSpec) { spec.EnclaveId = sidecar.Id{} },
		"no incarnation":    func(spec *computeservice.ComputeVmSpec) { spec.Incarnation = 0 },
		"an unknown shape":  func(spec *computeservice.ComputeVmSpec) { spec.ShapeId = "gpu-1" },
		"an unknown image":  func(spec *computeservice.ComputeVmSpec) { spec.ImageVersion = "computetest-2" },
		"no B":              func(spec *computeservice.ComputeVmSpec) { spec.Bootstrap = nil },
		"B past its bound":  func(spec *computeservice.ComputeVmSpec) { spec.Bootstrap = make([]byte, 1024*1024) },
		"no launch data":    func(spec *computeservice.ComputeVmSpec) { spec.BootstrapSha256 = nil },
		"a stray setup key": func(spec *computeservice.ComputeVmSpec) { spec.SetupSshPublicKey = testSetupKey("stray").wire },
	} {
		refused := *spec
		edit(&refused)
		if _, err := world.adapter.CreateVm(ctx, &refused); !errors.Is(err, ErrFakeEnclaveInvalid) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if _, err := world.adapter.CreateVm(ctx, nil); !errors.Is(err, ErrFakeEnclaveInvalid) {
		t.Errorf("no spec: %v", err)
	}

	creates := 0
	for _, call := range provider.Calls() {
		if call.Method == "create" && call.Err == nil {
			creates += 1
			if call.VmId == "" || call.EnclaveId != world.enclaveId || call.Incarnation != 1 {
				t.Fatalf("a create recorded as %+v", call)
			}
		}
	}
	if creates != 4 {
		t.Fatalf("%d creates passed", creates)
	}
	provider.Close()
	provider.Close()
	if _, err := world.adapter.CreateVm(ctx, spec); !errors.Is(err, ErrFakeEnclaveClosed) {
		t.Fatalf("a create of a closed provider: %v", err)
	}
}

// A call fails with nothing done, or takes effect with its answer lost, where a test says so: a create whose VM stands
// unseen, a delete that took effect; and the shapes offered are the test's to change.
func TestFakeProviderCallsFailAndLoseAnswers(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveWorld(t, nil)
	spec := world.spec(1, world.bootstrap(1), nil)
	outage := errors.New("the provider's outage")
	world.provider.FailNext("create", outage)
	world.provider.LoseNextAnswer("create")
	if _, err := world.adapter.CreateVm(ctx, spec); !errors.Is(err, outage) {
		t.Fatalf("a failed create: %v", err)
	}
	if vms, err := world.provider.ListVms(ctx); err != nil || len(vms) != 0 {
		t.Fatalf("a failed create made %v: %v", vms, err)
	}
	if vm, err := world.adapter.CreateVm(ctx, spec); vm != nil || !errors.Is(err, ErrFakeEnclaveAnswerLost) {
		t.Fatalf("a lost create: %+v %v", vm, err)
	}
	vms, err := world.provider.ListVms(ctx)
	if err != nil || len(vms) != 1 || vms[0].State != computeservice.ComputeVmCreating {
		t.Fatalf("a lost create left %v: %v", vms, err)
	}
	world.clock.Advance(world.provider.Settings().BootDelay)
	if state := world.state(vms[0].VmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("the VM of a lost create is %d", state)
	}
	for _, method := range []string{"catalog", "evidence", "status", "delete", "stop", "list"} {
		world.provider.FailNext(method, outage)
	}
	vmId := vms[0].VmId
	for label, err := range map[string]error{
		"catalog":  func() error { _, err := world.adapter.Catalog(ctx); return err }(),
		"evidence": func() error { _, err := world.adapter.VmEvidence(ctx, vmId, testEnclaveNonce("one")); return err }(),
		"status":   func() error { _, err := world.adapter.VmStatus(ctx, vmId); return err }(),
		"delete":   world.adapter.DeleteVm(ctx, vmId),
		"stop":     world.provider.StopVm(ctx, vmId),
		"list":     func() error { _, err := world.provider.ListVms(ctx); return err }(),
	} {
		if !errors.Is(err, outage) {
			t.Errorf("a failed %s: %v", label, err)
		}
	}
	if state := world.state(vmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("after failed calls the VM is %d", state)
	}
	// the failed evidence spent no nonce
	if answer := world.evidence(vmId, testEnclaveNonce("one")); len(answer.GetEvidence()) == 0 {
		t.Fatal("no evidence")
	}
	world.provider.LoseNextAnswer("delete")
	if err := world.adapter.DeleteVm(ctx, vmId); !errors.Is(err, ErrFakeEnclaveAnswerLost) {
		t.Fatalf("a lost delete: %v", err)
	}
	if state := world.state(vmId); state != computeservice.ComputeVmDeleted {
		t.Fatalf("after a lost delete the VM is %d", state)
	}
	if calls := world.provider.Calls(); calls[0].Method != "create" || !errors.Is(calls[0].Err, outage) || calls[0].VmId != "" || calls[2].VmId != vmId {
		t.Fatalf("the calls %+v %+v", calls[0], calls[2])
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := world.adapter.CreateVm(canceled, spec); !errors.Is(err, context.Canceled) {
		t.Fatalf("a create whose caller left: %v", err)
	}

	world.provider.SetShapes(&computeservice.ComputeProviderShape{ShapeId: "cpu-16", Label: sidecar.ComputeLabelAp, HourNanoGamma: 1})
	if catalog, err := world.adapter.Catalog(ctx); err != nil || len(catalog.Shapes) != 1 || catalog.Shapes[0].ShapeId != "cpu-16" {
		t.Fatalf("the catalog %+v: %v", catalog, err)
	}
	if _, err := world.adapter.CreateVm(ctx, spec); !errors.Is(err, ErrFakeEnclaveInvalid) {
		t.Fatalf("a shape no longer offered: %v", err)
	}

	// setup addresses run through the documentation blocks, and no further
	seen := map[string]bool{}
	for index := range 3 * 254 {
		addr, ok := fakeSetupAddr(index)
		if !ok || seen[addr.String()] {
			t.Fatalf("address %d is %s", index, addr)
		}
		seen[addr.String()] = true
	}
	if addr, ok := fakeSetupAddr(3 * 254); ok {
		t.Fatalf("past them, %s", addr)
	}
}

// A VM past the provider's own lifetime bound is lost without a delete, and a provider at its bound of VMs makes no more.
func TestFakeEnclaveProviderLifetimeAndCapacity(t *testing.T) {
	settings := DefaultFakeEnclaveProviderSettings()
	settings.VmLifetime = 6 * time.Hour
	settings.VmMaxCount = 1
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Settings: settings})
	spec := world.spec(1, world.bootstrap(1), nil)
	vm, guest := world.create(spec)
	if _, err := world.adapter.CreateVm(context.Background(), spec); !errors.Is(err, ErrFakeEnclaveCapacity) {
		t.Fatalf("a second VM: %v", err)
	}
	world.clock.Advance(6*time.Hour - time.Millisecond)
	if state := world.state(vm.VmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("before its bound it is %d", state)
	}
	world.clock.Advance(time.Millisecond)
	<-guest.Done()
	if state := world.state(vm.VmId); state != computeservice.ComputeVmLost {
		t.Fatalf("at its bound it is %d", state)
	}
	if told, err := world.provider.Vm(vm.VmId); err != nil || told.RunningFor != 6*time.Hour || told.EndedAt.IsZero() {
		t.Fatalf("the VM %+v: %v", told, err)
	}
}

// With no boot delay a VM runs as its create or start answers, but for a hold on creating; a machine that cannot launch
// its VM reports it lost; and the calls kept for a test to read are the newest, within their bound.
func TestFakeEnclaveProviderBootsAtOnce(t *testing.T) {
	ctx := context.Background()
	settings := DefaultFakeEnclaveProviderSettings()
	settings.BootDelay = 0
	settings.Formats = nil
	settings.CallKeptMaxCount = 2
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Settings: settings})
	spec := world.spec(1, world.bootstrap(1), nil)
	vm, err := world.adapter.CreateVm(ctx, spec)
	if err != nil || vm.State != computeservice.ComputeVmRunning {
		t.Fatalf("a VM with no boot delay %+v: %v", vm, err)
	}
	if answer := world.evidence(vm.VmId, testEnclaveNonce("one")); len(answer.GetEvidence()) == 0 {
		t.Fatal("no evidence")
	}
	if err := world.provider.StopVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	if err := world.provider.StartVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	if told, err := world.provider.Vm(vm.VmId); err != nil || told.State != computeservice.ComputeVmRunning {
		t.Fatalf("started with no boot delay %+v: %v", told, err)
	}
	if calls := world.provider.Calls(); len(calls) != 2 || calls[0].Method != "stop" || calls[1].Method != "start" {
		t.Fatalf("%d calls kept", len(calls))
	}
	state := protocol.EnclaveState_ENCLAVE_STATE_CREATING
	if err := world.provider.Hold(state); err != nil {
		t.Fatal(err)
	}
	held, err := world.adapter.CreateVm(ctx, spec)
	if err != nil || held.State != computeservice.ComputeVmCreating {
		t.Fatalf("a VM held creating %+v: %v", held, err)
	}
	world.provider.Release(state)
	if told, err := world.provider.Vm(held.VmId); err != nil || told.State != computeservice.ComputeVmRunning {
		t.Fatalf("released it is %+v: %v", told, err)
	}

	// no chip of the family is made, so an SVSM's VM cannot launch on the machine
	settings = DefaultFakeEnclaveProviderSettings()
	settings.SnpFamily = sidecar.ComputePolicyAmdTurin
	world = newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormRegister, Settings: settings})
	unlaunched, err := world.adapter.CreateVm(ctx, world.spec(1, world.bootstrap(1), nil))
	if err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(settings.BootDelay)
	if state := world.state(unlaunched.VmId); state != computeservice.ComputeVmLost {
		t.Fatalf("a VM its machine cannot launch is %d", state)
	}
}

// A clock whose next Now, once armed, waits until the test opens it: what stops a boot where it reads the time, with no
// sleep.
type testGateClock struct {
	sidecar.Clock

	stateLock sync.Mutex
	entered   chan struct{}
	opened    chan struct{}
}

// The time, after the wait where this is the Now armed for.
func (self *testGateClock) Now() time.Time {
	var opened chan struct{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.entered != nil {
			close(self.entered)
			self.entered = nil
			opened = self.opened
		}
	}()
	if opened != nil {
		<-opened
	}
	return self.Clock.Now()
}

// Arms the next Now: entered closes as it begins to wait, and open ends the wait, safe more than once.
func (self *testGateClock) arm() (entered chan struct{}, open func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entered, self.opened = make(chan struct{}), make(chan struct{})
	opened := self.opened
	return self.entered, sync.OnceFunc(func() { close(opened) })
}

// A provider with no boot delay whose VMs' vTPMs read a gated clock as they are made, and a VM of it stopped while its
// first boot waits there, as a suspension stops one: the provider, the settings it reads, the VM's id, what lets the boot
// go on, and what its create comes to then.
func newTestVmStoppedAsItBoots(t *testing.T) (provider *FakeEnclaveProvider, settings *FakeEnclaveProviderSettings, vmId string, open func(), created chan error) {
	t.Helper()
	ctx := context.Background()
	settings = DefaultFakeEnclaveProviderSettings()
	settings.BootDelay = 0
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormRegister})
	spec := world.spec(1, world.bootstrap(1), nil)
	gate := &testGateClock{Clock: world.clock}
	tee, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: "enclave test", Clock: gate})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tee.Close)
	provider, err = NewFakeEnclaveProvider(&FakeEnclaveProviderArgs{
		Tee:      tee,
		Seed:     "enclave test",
		Settings: settings,
		Clock:    world.clock,
		Cpu:      sidecar.ComputePolicyCpuSnp,
		Form:     FakeEnclaveFormRegister,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	entered, open := gate.arm()
	t.Cleanup(open)
	created = make(chan error, 1)
	go func() {
		_, err := provider.CreateVm(ctx, spec)
		created <- err
	}()
	<-entered
	vms, err := provider.ListVms(ctx)
	if err != nil || len(vms) != 1 || vms[0].State != computeservice.ComputeVmCreating {
		t.Fatalf("as it boots the VMs are %v: %v", vms, err)
	}
	vmId = vms[0].VmId
	provider.Suspend(true)
	provider.Unsuspend()
	if told, err := provider.Vm(vmId); err != nil || told.State != computeservice.ComputeVmStopped {
		t.Fatalf("stopped as it boots it is %+v: %v", told, err)
	}
	return provider, settings, vmId, open, created
}

// A VM stopped while its boot is under way and started again boots by the start, whatever the earlier boot then comes to:
// one that would have run launches nothing, over the newer boot or ahead of it, and one its machine cannot launch takes
// no VM with it.
func TestFakeEnclaveProviderStartsWhileAnEarlierBootRuns(t *testing.T) {
	ctx := context.Background()
	for label, change := range map[string]func(provider *FakeEnclaveProvider, settings *FakeEnclaveProviderSettings){
		"an earlier boot that would run": func(provider *FakeEnclaveProvider, settings *FakeEnclaveProviderSettings) {},
		// its vTPM holds no PCR of that index to extend, which it comes to once it goes on
		"an earlier boot that fails": func(provider *FakeEnclaveProvider, settings *FakeEnclaveProviderSettings) {
			settings.LaunchPcr = provider.Tee().Settings().VtpmPcrCount
		},
	} {
		provider, settings, vmId, open, created := newTestVmStoppedAsItBoots(t)
		if err := provider.StartVm(ctx, vmId); err != nil {
			t.Fatal(err)
		}
		if told, err := provider.Vm(vmId); err != nil || told.State != computeservice.ComputeVmRunning {
			t.Fatalf("%s: started again it is %+v: %v", label, told, err)
		}
		guest, err := provider.Guest(vmId)
		if err != nil {
			t.Fatal(err)
		}
		change(provider, settings)
		open()
		if err := <-created; err != nil {
			t.Fatal(err)
		}
		if told, err := provider.Vm(vmId); err != nil || told.State != computeservice.ComputeVmRunning {
			t.Fatalf("%s: once it ended the VM is %+v: %v", label, told, err)
		}
		if after, err := provider.Guest(vmId); err != nil || after != guest {
			t.Fatalf("%s: once it ended the guest is another: %v", label, err)
		}
		if _, err := guest.Quote([64]byte{}); err != nil {
			t.Fatalf("%s: once it ended the newer boot's guest quotes %v", label, err)
		}
	}

	// the newer boot still ahead, by the provider's clock
	provider, settings, vmId, open, created := newTestVmStoppedAsItBoots(t)
	settings.BootDelay = time.Minute
	if err := provider.StartVm(ctx, vmId); err != nil {
		t.Fatal(err)
	}
	open()
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	if told, err := provider.Vm(vmId); err != nil || told.State != computeservice.ComputeVmCreating {
		t.Fatalf("before the newer boot it is %+v: %v", told, err)
	}
	if _, err := provider.Guest(vmId); !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("before the newer boot its guest is %v", err)
	}
	provider.clock.(*sidecartest.FakeClock).Advance(time.Minute)
	if told, err := provider.Vm(vmId); err != nil || told.State != computeservice.ComputeVmRunning {
		t.Fatalf("at the newer boot it is %+v: %v", told, err)
	}
}

// A guest's evidence for a nonce passes ATTEST's front door in each of EPC-1's first three forms: the image's own
// measurement, launch data in MRCONFIGID and HOST_DATA, RTMR3's replay; and under an SVSM vTPM the PCR holds SHA-256(B),
// its quote the nonce's, which ATTEST refuses to pass on the report alone until ENC-M14-07's check. Each nonce is
// answered once; evidence for another nonce, B or keys is refused; and so is an attach's for another session, and a
// machine's the test gave a fault.
func TestFakeGuestEvidenceBindsTheLaunchData(t *testing.T) {
	for _, cpu := range []string{sidecar.ComputePolicyCpuTdx, sidecar.ComputePolicyCpuSnp} {
		for _, form := range []FakeEnclaveForm{FakeEnclaveFormImage, FakeEnclaveFormLaunchData, FakeEnclaveFormRegister} {
			label := cpu + " " + string(form)
			world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: cpu, Form: form})
			bootstrap := world.bootstrap(1)
			vm, guest := world.create(world.spec(1, bootstrap, nil))
			nonce := testEnclaveNonce("one")
			answer := world.evidence(vm.VmId, nonce)
			if !proto.Equal(answer.GetKeys(), guest.PublicKeys()) {
				t.Fatalf("%s: the answer's keys are not the guest's", label)
			}
			bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
			if launchData := guest.LaunchData(); (form == FakeEnclaveFormLaunchData) != bytes.Equal(launchData, bootstrapSha256[:]) {
				t.Fatalf("%s: its report shows launch data %x", label, launchData)
			}
			expected := world.expected(nonce, bootstrap, answer.GetKeys())
			vtpm := cpu == sidecar.ComputePolicyCpuSnp && form == FakeEnclaveFormRegister
			pass, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected)
			if vtpm {
				// a report shows no PCR, so ATTEST passes none of a profile that replays one
				requireTeeRefusal(t, err, sidecar.AttestTeeCheckReplay, "")
				requireVtpmBoots(t, world, guest, bootstrapSha256, nonce)
			} else {
				if err != nil {
					t.Fatalf("%s: %v", label, err)
				}
				if kind, chipId, err := world.provider.MachineChip(guest.Machine()); err != nil || pass.ChipKind != kind || pass.ChipId != chipId {
					t.Fatalf("%s: chip %s %s, the machine's %s %s: %v", label, pass.ChipKind, pass.ChipId, kind, chipId, err)
				}
				if pass.Result.GetProfileId() != world.provider.Profiles()[0].Id || pass.Result.GetProvider() != "reference" {
					t.Fatalf("%s: the result %+v", label, pass.Result)
				}
				// another B's hash, another nonce's answer and other keys are each another binding
				otherBootstrap := world.bootstrap(2)
				for what, other := range map[string]*sidecar.AttestExpected{
					"another B":     world.expected(nonce, otherBootstrap, answer.GetKeys()),
					"another nonce": world.expected(testEnclaveNonce("another"), bootstrap, answer.GetKeys()),
					"other keys":    world.expected(nonce, bootstrap, testOtherKeys(answer.GetKeys())),
				} {
					if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, other); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
						t.Errorf("%s: %s passed: %v", label, what, err)
					}
				}
			}
			if _, err := guest.Evidence(context.Background(), nonce); !errors.Is(err, ErrFakeEnclaveNonce) {
				t.Errorf("%s: a nonce answered twice: %v", label, err)
			}
			if _, err := guest.Evidence(context.Background(), nonce[:16]); !errors.Is(err, ErrFakeEnclaveNonce) {
				t.Errorf("%s: a short nonce answered: %v", label, err)
			}
			if vtpm {
				continue
			}
			// each attach's evidence binds its own session (§12.6)
			exchangeHash := sha256.Sum256([]byte("an attach's exchange hash"))
			attachNonce := testEnclaveNonce("attach")
			session, err := guest.SessionEvidence(attachNonce, exchangeHash[:])
			if err != nil {
				t.Fatal(err)
			}
			attach := world.expected(attachNonce, bootstrap, answer.GetKeys())
			attach.ExchangeHash = exchangeHash[:]
			if _, err := world.verify(session.Evidence, sidecar.AttestSchemeEnclaveSession, attach); err != nil {
				t.Fatalf("%s: an attach's evidence: %v", label, err)
			}
			otherSession := sha256.Sum256([]byte("another attach's"))
			attach.ExchangeHash = otherSession[:]
			if _, err := world.verify(session.Evidence, sidecar.AttestSchemeEnclaveSession, attach); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
				t.Fatalf("%s: another attach's evidence: %v", label, err)
			}
			// the provider's faults are the evidence's
			if err := world.provider.SetFaults(vm.VmId, FakeTeeFaultDebug); err != nil {
				t.Fatal(err)
			}
			nonce = testEnclaveNonce("debug")
			answer = world.evidence(vm.VmId, nonce)
			_, err = world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, world.expected(nonce, bootstrap, answer.GetKeys()))
			requireTeeRefusal(t, err, sidecar.AttestTeeCheckDebug, "")
			if err := world.provider.SetFaults(vm.VmId); err != nil {
				t.Fatal(err)
			}
			nonce = testEnclaveNonce("genuine again")
			answer = world.evidence(vm.VmId, nonce)
			if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, world.expected(nonce, bootstrap, answer.GetKeys())); err != nil {
				t.Fatalf("%s: without the fault: %v", label, err)
			}
		}
	}
}

// A guest above an SVSM that asks its own report at a VMPL of its own, as a real one's must, is refused there.
func TestFakeGuestAboveAnSvsmAtItsOwnVmplIsRefused(t *testing.T) {
	settings := DefaultFakeEnclaveProviderSettings()
	settings.SvsmGuestVmpl = 2
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormRegister, Settings: settings})
	bootstrap := world.bootstrap(1)
	vm, _ := world.create(world.spec(1, bootstrap, nil))
	nonce := testEnclaveNonce("one")
	answer := world.evidence(vm.VmId, nonce)
	_, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, world.expected(nonce, bootstrap, answer.GetKeys()))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckVmpl, "")
}

// keys with the incarnation's identity key another's.
func testOtherKeys(keys *protocol.EnclavePublicKeys) *protocol.EnclavePublicKeys {
	other := proto.Clone(keys).(*protocol.EnclavePublicKeys)
	other.IdentityPublicKey = fakeBytes("enclave test", "another identity", 32)
	return other
}

// The guest's vTPM holds the image's event and SHA-256(B) in its PCR, and its quote over it for nonce is its AK's.
func requireVtpmBoots(t *testing.T, world *testEnclaveWorld, guest *FakeEnclaveGuest, bootstrapSha256 [sha256.Size]byte, nonce []byte) {
	t.Helper()
	profile := world.provider.Profiles()[0]
	if len(profile.Replayed) != 1 || profile.Replayed[0].Register != "pcr15" || len(profile.Replayed[0].Events) != 1 {
		t.Fatalf("the profile replays %+v", profile.Replayed)
	}
	register := make([]byte, sha256.Size)
	event, err := hex.DecodeString(profile.Replayed[0].Events[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, digest := range [][]byte{event, bootstrapSha256[:]} {
		extended := sha256.Sum256(append(slices.Clone(register), digest...))
		register = extended[:]
	}
	quote, err := guest.Vtpm().Quote(nonce, world.provider.Settings().LaunchPcr)
	if err != nil {
		t.Fatal(err)
	}
	if len(quote.Pcrs) != 1 || !bytes.Equal(quote.Pcrs[0].Value[:], register) {
		t.Fatalf("the PCR is %x, not its replay", quote.Pcrs[0].Value)
	}
	if _, _, err := guest.Vtpm().SvsmReport(nonce); err != nil {
		t.Fatal(err)
	}
}

// The init refuses what the host hands it beside B, a B that is not the launch data's and a payload that is not B's; its
// VM powers off, saying why, and answers nothing. Where nothing sets the launch data, a rewritten B boots and its
// evidence binds another B, which a device refuses.
func TestFakeGuestRefusesARewrittenBootstrap(t *testing.T) {
	ctx := context.Background()
	refuses := func(form FakeEnclaveForm, prepare func(world *testEnclaveWorld) *computeservice.ComputeVmSpec) {
		t.Helper()
		world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: form})
		spec := prepare(world)
		vm, err := world.adapter.CreateVm(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(world.provider.Settings().BootDelay)
		if state := world.state(vm.VmId); state != computeservice.ComputeVmStopped {
			t.Fatalf("%s: a refused boot left the VM %d", form, state)
		}
		if err := world.provider.Failure(vm.VmId); !errors.Is(err, ErrFakeEnclaveBootRefused) {
			t.Fatalf("%s: it powered off saying %v", form, err)
		}
		if _, err := world.adapter.VmEvidence(ctx, vm.VmId, testEnclaveNonce("one")); !errors.Is(err, ErrFakeEnclaveVmDown) {
			t.Fatalf("%s: evidence of it: %v", form, err)
		}
	}
	// the launch data is the asked B's, and the host handed another
	refuses(FakeEnclaveFormLaunchData, func(world *testEnclaveWorld) *computeservice.ComputeVmSpec {
		other := world.bootstrap(2)
		world.provider.RewriteBootstrap(func(bootstrap []byte) []byte { return other })
		return world.spec(1, world.bootstrap(1), nil)
	})
	for _, form := range []FakeEnclaveForm{FakeEnclaveFormImage, FakeEnclaveFormLaunchData, FakeEnclaveFormRegister} {
		refuses(form, func(world *testEnclaveWorld) *computeservice.ComputeVmSpec {
			world.provider.AddHostInput("authorized_keys", testSetupKey("a miner's").wire)
			return world.spec(1, world.bootstrap(1), nil)
		})
		refuses(form, func(world *testEnclaveWorld) *computeservice.ComputeVmSpec {
			// bytes past the format's one encoding
			return world.spec(1, append(world.bootstrap(1), 0x00), nil)
		})
	}
	for _, form := range []FakeEnclaveForm{FakeEnclaveFormLaunchData, FakeEnclaveFormRegister} {
		refuses(form, func(world *testEnclaveWorld) *computeservice.ComputeVmSpec {
			root := sha256.Sum256([]byte("another payload"))
			bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
				EnclaveId: world.enclaveId, Incarnation: 1, NetworkId: world.networkId, Role: world.role, ImageVersion: "computetest-1",
				PayloadRootSha256: root[:], BrokerUrl: "https://compute.broker.example", SidecarId: world.sidecarId,
			}, sidecar.DefaultEnclaveFormatSettings())
			if err != nil {
				t.Fatal(err)
			}
			return world.spec(1, bootstrap, nil)
		})
	}

	// with no launch data the init has nothing to check B against, and the evidence says which B it read
	for _, form := range []FakeEnclaveForm{FakeEnclaveFormImage, FakeEnclaveFormRegister} {
		world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: form})
		rewritten := world.bootstrap(2)
		world.provider.RewriteBootstrap(func(bootstrap []byte) []byte { return rewritten })
		bootstrap := world.bootstrap(1)
		vm, guest := world.create(world.spec(1, bootstrap, nil))
		if !bytes.Equal(guest.Bootstrap(), rewritten) {
			t.Fatalf("%s: the guest read another B than the host's", form)
		}
		nonce := testEnclaveNonce("one")
		answer := world.evidence(vm.VmId, nonce)
		if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, world.expected(nonce, bootstrap, answer.GetKeys())); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
			t.Fatalf("%s: a rewritten B passed: %v", form, err)
		}
		world.provider.RewriteBootstrap(nil)
		world.provider.ClearHostInputs()
		vm, _ = world.create(world.spec(2, bootstrap, nil))
		answer = world.evidence(vm.VmId, nonce)
		if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, world.expected(nonce, bootstrap, answer.GetKeys())); err != nil {
			t.Fatalf("%s: B again: %v", form, err)
		}
	}
}

// A bundle sealed to the evidence's P opens once, its binding B's, and erases P; another incarnation's bundle, a changed
// one and a second are refused, and one for a VM that has ended is taken by nothing; and the role is ready from then on,
// for an agents' enclave and the indexer alike, in the EVIDENCE answer's health.
func TestFakeGuestProvisionOpensTheBundle(t *testing.T) {
	ctx := context.Background()
	for _, role := range []protocol.EnclaveRole{protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER} {
		world := newTestEnclaveWorld(t, nil)
		world.role = role
		bootstrap := world.bootstrap(1)
		vm, guest := world.create(world.spec(1, bootstrap, nil))
		answer := world.evidence(vm.VmId, testEnclaveNonce("one"))
		seal := func(bootstrap []byte, keys *protocol.EnclavePublicKeys) []byte {
			t.Helper()
			parsed, err := sidecar.ParseEnclaveBootstrap(bootstrap, sidecar.DefaultEnclaveFormatSettings())
			if err != nil {
				t.Fatal(err)
			}
			binding, err := sidecar.NewEnclaveBundleBinding(parsed, bootstrap)
			if err != nil {
				t.Fatal(err)
			}
			sealed, err := sidecar.SealEnclaveProvisionBundle(keys.GetProvisioningPublicKey(), &protocol.EnclaveProvisionBundle{
				AuthKey:       "a synthetic auth key",
				GenesisSha256: fakeBytes("enclave test", "genesis", 32),
				SidecarId:     fakeBytes("enclave test", "incarnation sidecar", 16),
			}, binding, sidecar.DefaultEnclaveFormatSettings())
			if err != nil {
				t.Fatal(err)
			}
			return sealed
		}
		health := func(label string) (bool, bool) {
			t.Helper()
			result, err := guest.EvidenceResult(ctx, testEnclaveNonce(label))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sidecar.CheckEnclaveEvidenceResult(result, sidecar.DefaultEnclaveFormatSettings()); err != nil {
				t.Fatal(err)
			}
			if role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
				return result.GetMailReceiverUp() && result.GetSearchUp(), result.GetHarnessServing() || result.GetCardsTakenOver()
			}
			return result.GetHarnessServing() && result.GetCardsTakenOver(), result.GetMailReceiverUp() || result.GetSearchUp()
		}
		if up, other := health("before"); up || other || guest.Ready() {
			t.Fatal("a role ready before it was provisioned")
		}
		if err := guest.Provision(ctx, seal(world.bootstrap(2), answer.GetKeys())); !errors.Is(err, ErrFakeEnclaveProvision) {
			t.Fatalf("another incarnation's bundle: %v", err)
		}
		sealed := seal(bootstrap, answer.GetKeys())
		changed := slices.Clone(sealed)
		changed[len(changed)-1] ^= 0x01
		if err := guest.Provision(ctx, changed); !errors.Is(err, ErrFakeEnclaveProvision) {
			t.Fatalf("a changed bundle: %v", err)
		}
		if err := guest.Provision(ctx, sealed); err != nil {
			t.Fatal(err)
		}
		if bundle := guest.Provisioned(); bundle.GetAuthKey() != "a synthetic auth key" || guest.PrivateKeys().Provisioning != nil {
			t.Fatalf("the bundle %+v, or P kept", bundle)
		}
		if err := guest.Provision(ctx, sealed); !errors.Is(err, ErrFakeEnclaveProvision) {
			t.Fatalf("a second bundle: %v", err)
		}
		if up, other := health("after"); !up || other || !guest.Ready() {
			t.Fatal("a provisioned role is not ready")
		}
		guest.SetHealthy(false)
		if up, _ := health("unhealthy"); up || guest.Ready() {
			t.Fatal("an unhealthy role is ready")
		}
		// the incarnation's keys are its own to sign with
		keys := guest.PrivateKeys()
		if identityKeySha256 := bridge.SigningKeyHash(keys.Identity.PublicKey()); !bytes.Equal(identityKeySha256[:], answer.GetKeys().GetIdentityPublicKey()) ||
			!bytes.Equal(keys.Reader.PublicKey().Bytes(), answer.GetKeys().GetReaderPublicKey()) {
			t.Fatal("the private keys are not the public ones'")
		}

		// a VM that has ended takes no bundle, its own included, whoever still holds its guest
		bootstrap = world.bootstrap(2)
		vm, guest = world.create(world.spec(2, bootstrap, nil))
		answer = world.evidence(vm.VmId, testEnclaveNonce("two"))
		if err := world.provider.Lose(vm.VmId); err != nil {
			t.Fatal(err)
		}
		if err := guest.Provision(ctx, seal(bootstrap, answer.GetKeys())); !errors.Is(err, ErrFakeEnclaveVmDown) || guest.Provisioned() != nil || guest.Ready() {
			t.Fatalf("a lost VM took its bundle: %v", err)
		}
		if _, err := guest.Evidence(ctx, testEnclaveNonce("three")); !errors.Is(err, ErrFakeEnclaveVmDown) {
			t.Fatalf("evidence of a lost VM: %v", err)
		}
	}
}

// One-use SSH keys, as a device makes one per incarnation.
type testSshKey struct {
	signer ssh.Signer
	// SSH's wire form
	wire []byte
}

func testSetupKey(label string) *testSshKey {
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(fakeBytes("enclave test", "setup key "+label, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return &testSshKey{signer: signer, wire: signer.PublicKey().Marshal()}
}

// An SSH session a device opened on conn with key, its exchange hash, and an exec on it. The host key is whatever the
// server has: the server-bound report is what a device checks (§11.7).
type testSetupClient struct {
	t            *testing.T
	client       *ssh.Client
	exchangeHash []byte
}

func openTestSetup(t *testing.T, conn net.Conn, key *testSshKey) (*testSetupClient, error) {
	t.Helper()
	clientConn, channels, requests, err := ssh.NewClientConn(conn, "setup", &ssh.ClientConfig{
		User:            "ur",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(key.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		conn.Close()
		return nil, err
	}
	client := ssh.NewClient(clientConn, channels, requests)
	t.Cleanup(func() { client.Close() })
	return &testSetupClient{t: t, client: client, exchangeHash: slices.Clone(clientConn.SessionID())}, nil
}

// command's output with input as its input.
func (self *testSetupClient) exec(command string, input []byte) ([]byte, error) {
	self.t.Helper()
	session, err := self.client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(input)
	return session.Output(command)
}

// What a device expects of the setup server's report: its key alone, its enclave and its own session.
func (self *testEnclaveWorld) setupExpected(key *testSshKey, exchangeHash []byte) *sidecar.AttestExpected {
	return &sidecar.AttestExpected{InstalledSshKeys: [][]byte{key.wire}, EnclaveId: self.enclaveId[:], ExchangeHash: exchangeHash}
}

// The broker's tunnel credentials of a test sidecar.
type testTunnelCredentials struct {
	sidecar *BrokerSidecar
}

func (self *testTunnelCredentials) Token(ctx context.Context) (string, error) {
	return self.sidecar.Token(), nil
}

func (self *testTunnelCredentials) Forget() {}

func (self *testTunnelCredentials) Proof(method string, url string, accessToken string) (string, error) {
	return "a synthetic proof", nil
}

// A setup server on port 22 alone is reached through the broker's real tunnel, by a sidecar of the enclave's network
// while the orchestrator admits the address, and one on a port from 1024 up by a direct dial: either way the device logs
// in with its one-use key, its report passes ATTEST under ur-enclave-ssh-setup-v1 for its session alone, and the payload
// it then runs answers evidence that binds the session's secret. Another network's sidecar reaches nothing through the
// tunnel, nor does anyone an address the orchestrator withdrew or cannot tell of, and nothing answers at the address
// after the payload's lockdown.
func TestFakeProviderSetupAddressOnPort22(t *testing.T) {
	ctx := context.Background()
	for _, cpu := range []string{sidecar.ComputePolicyCpuTdx, sidecar.ComputePolicyCpuSnp} {
		for _, port := range []int{22, 2222} {
			label := fmt.Sprintf("%s port %d", cpu, port)
			world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: cpu, Form: FakeEnclaveFormSetupSsh, SetupPort: port})
			// its image takes nothing from the host, a miner's key or script included
			world.provider.AddHostInput("authorized_keys", testSetupKey("a miner's").wire)
			key := testSetupKey("one use")
			bootstrap := world.bootstrap(1)
			vm, guest := world.create(world.spec(1, bootstrap, ssh.MarshalAuthorizedKey(key.signer.PublicKey())))
			if vm.SetupPort != port || !strings.HasPrefix(vm.SetupHost, "203.0.113.") {
				t.Fatalf("%s: the setup address %s %d", label, vm.SetupHost, vm.SetupPort)
			}
			if told, err := world.adapter.VmStatus(ctx, vm.VmId); err != nil || told.SetupHost != vm.SetupHost || told.SetupPort != port {
				t.Fatalf("%s: its status tells %+v: %v", label, told, err)
			}
			if guest.VmToken() != nil || guest.Bootstrap() != nil || guest.PublicKeys() != nil || len(guest.HostInputs()) != 0 {
				t.Fatalf("%s: the provider's image took an input from the host, or holds keys before its payload", label)
			}
			if guest.InstalledEnclaveId() != world.enclaveId || len(guest.InstalledSshKeys()) != 1 || !bytes.Equal(guest.InstalledSshKeys()[0], key.wire) {
				t.Fatalf("%s: the channel installed %s and %d keys", label, guest.InstalledEnclaveId(), len(guest.InstalledSshKeys()))
			}
			if _, err := guest.Evidence(ctx, testEnclaveNonce("early")); !errors.Is(err, ErrFakeEnclaveNoEvidence) {
				t.Fatalf("%s: evidence before the payload: %v", label, err)
			}
			if err := guest.Provision(ctx, []byte("a bundle")); !errors.Is(err, ErrFakeEnclaveNoEvidence) {
				t.Fatalf("%s: a bundle before the payload: %v", label, err)
			}
			address := fakeSetupAddress(vm)
			var conn net.Conn
			var err error
			if port == 22 {
				conn = dialTestTunnel(t, world, vm, address)
			} else if conn, err = world.provider.DialContext(ctx, "tcp", address); err != nil {
				t.Fatal(err)
			}
			client, err := openTestSetup(t, conn, key)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			report, err := client.exec(world.provider.Settings().SetupReportCommand, nil)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			if _, err := world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash)); err != nil {
				t.Fatalf("%s: the server-bound report: %v", label, err)
			}
			// the report is for this session, this key and this enclave alone
			otherSession := sha256.Sum256([]byte("another session"))
			otherEnclave := world.setupExpected(key, client.exchangeHash)
			otherEnclave.EnclaveId = fakeBytes("enclave test", "another enclave", 16)
			for what, expected := range map[string]*sidecar.AttestExpected{
				"another session": world.setupExpected(key, otherSession[:]),
				"another key":     world.setupExpected(testSetupKey("another"), client.exchangeHash),
				"another enclave": otherEnclave,
			} {
				if _, err := world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, expected); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
					t.Errorf("%s: %s passed: %v", label, what, err)
				}
			}
			secret := fakeBytes("enclave test", "secret", 32)
			if _, err := client.exec(world.provider.Settings().SetupRunCommand, FakeSetupFrames(bootstrap, world.provider.Image("computetest-1").Payload, secret)); err != nil {
				t.Fatalf("%s: the payload: %v", label, err)
			}
			if services := guest.ProviderServices(); len(services) != 0 || len(guest.InstalledSshKeys()) != 0 {
				t.Fatalf("%s: after the payload's lockdown %v and %d keys", label, services, len(guest.InstalledSshKeys()))
			}
			nonce := testEnclaveNonce("after setup")
			answer := world.evidence(vm.VmId, nonce)
			expected := world.expected(nonce, bootstrap, answer.GetKeys())
			if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
				t.Fatalf("%s: evidence without the session's secret passed: %v", label, err)
			}
			expected.SetupSecret = secret
			if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected); err != nil {
				t.Fatalf("%s: step 5's evidence: %v", label, err)
			}
			// the setup statement an indexer's sponsor signs is returned with the evidence from then on
			guest.SetSetupStatement(&bridge.Signed{Body: []byte("a synthetic statement")})
			if statement := world.evidence(vm.VmId, testEnclaveNonce("with the statement")).GetSetupStatement(); string(statement.GetBody()) != "a synthetic statement" {
				t.Fatalf("%s: the statement %v", label, statement)
			}
			// nothing answers at the setup address any more
			if _, err := world.provider.DialContext(ctx, "tcp", address); !errors.Is(err, ErrFakeEnclaveVmDown) {
				t.Fatalf("%s: a dial after the lockdown: %v", label, err)
			}
		}
	}
}

// A connection to vm's setup address through a broker's real tunnel, and the refusals the tunnel makes on the way.
func dialTestTunnel(t *testing.T, world *testEnclaveWorld, vm *computeservice.ComputeVm, address string) net.Conn {
	t.Helper()
	ctx := context.Background()
	allowlist := NewFakeSetupAllowlist()
	broker, err := NewBroker(&BrokerArgs{Clock: world.clock, TunnelAllowlist: allowlist, TunnelDialer: world.provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Stop)
	server := httptest.NewTLSServer(broker.Engine().Handler())
	t.Cleanup(server.Close)
	tunnelOf := func(label string) (*sidecar.AttestTunnel, sidecar.Id) {
		t.Helper()
		network, err := broker.AddNetwork(label, 0)
		if err != nil {
			t.Fatal(err)
		}
		memberId, err := network.AddMember(label+" member", bridge.MemberRole_MEMBER_ROLE_OWNER)
		if err != nil {
			t.Fatal(err)
		}
		device, err := network.AddSidecar(&BrokerSidecarArgs{Label: label + " laptop", MemberId: memberId, Consented: true})
		if err != nil {
			t.Fatal(err)
		}
		// a 503 is answered as it comes, not asked again on a clock nothing moves
		inferSettings := sidecar.DefaultInferSettings()
		inferSettings.ComputeServiceRetryCount = 0
		tunnel, err := sidecar.NewAttestTunnel(&sidecar.AttestTunnelArgs{
			BrokerUrl:        server.URL,
			BrokerHttpClient: server.Client(),
			Credentials:      &testTunnelCredentials{sidecar: device},
			InferSettings:    inferSettings,
			Clock:            world.clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tunnel, network.NetworkId
	}
	home, homeId := tunnelOf("home")
	away, _ := tunnelOf("away")
	refused := func(tunnel *sidecar.AttestTunnel, what string, code string) {
		t.Helper()
		conn, err := tunnel.DialRaw(ctx, address)
		if conn != nil {
			conn.Close()
		}
		serviceErr := &sidecar.ComputeServiceError{}
		if !errors.As(err, &serviceErr) || serviceErr.Code != code {
			t.Fatalf("%s: %v, want %s", what, err, code)
		}
	}
	refused(home, "an address no orchestrator admitted", string(computeservice.ComputeRefusalTunnelRefused))
	if err := allowlist.Admit(homeId, world.enclaveId, &computeservice.ComputeVm{VmId: vm.VmId}); !errors.Is(err, ErrFakeEnclaveInvalid) {
		t.Fatalf("a VM with no setup address admitted: %v", err)
	}
	if err := allowlist.Admit(homeId, world.enclaveId, vm); err != nil {
		t.Fatal(err)
	}
	refused(away, "another network's sidecar", string(computeservice.ComputeRefusalTunnelRefused))
	allowlist.SetUnknown(true)
	refused(home, "an orchestrator that cannot tell", string(computeservice.ComputeRefusalUnavailable))
	allowlist.SetUnknown(false)
	allowlist.Withdraw(vm)
	refused(home, "an address withdrawn", string(computeservice.ComputeRefusalTunnelRefused))
	if err := allowlist.Admit(homeId, world.enclaveId, vm); err != nil {
		t.Fatal(err)
	}
	if dials := world.provider.Dials(); len(dials) != 0 {
		t.Fatalf("a refused tunnel dialed %+v", dials[0])
	}
	conn, err := home.DialRaw(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	if dials := world.provider.Dials(); len(dials) != 1 || dials[0].Route != "tunnel" || dials[0].Address != address || dials[0].VmId != vm.VmId {
		t.Fatalf("the tunnel dialed %+v", dials)
	}
	return conn
}

// Each of §11.6's states before running is held past its timeout, whatever the clock says, and stays what it is until
// the VM is destroyed or the hold released: a create unanswered, a VM unbooted, evidence unanswered, a bundle untaken, a
// role unready. A state at or past running is not held.
func TestFakeProviderTimeoutsPerState(t *testing.T) {
	ctx := context.Background()
	timeouts := sidecar.DefaultEnclaveSettings()
	timeoutOf := func(state protocol.EnclaveState) time.Duration {
		t.Helper()
		timeout, ok := timeouts.StateTimeout(state)
		if !ok || timeout <= 0 {
			t.Fatalf("%s has no timeout", state)
		}
		return timeout + time.Second
	}
	held := func(state protocol.EnclaveState) *testEnclaveWorld {
		t.Helper()
		world := newTestEnclaveWorld(t, nil)
		if err := world.provider.Hold(state); err != nil {
			t.Fatal(err)
		}
		return world
	}
	// runs call to its end, with the error it answers; started once it waits at state
	start := func(world *testEnclaveWorld, state protocol.EnclaveState, call func() error) chan error {
		t.Helper()
		ended := make(chan error, 1)
		go func() {
			ended <- call()
		}()
		if err := world.provider.AwaitHeld(ctx, state, 1); err != nil {
			t.Fatal(err)
		}
		return ended
	}
	unanswered := func(ended chan error, what string) {
		t.Helper()
		select {
		case err := <-ended:
			t.Fatalf("%s was answered: %v", what, err)
		default:
		}
	}

	// requested: the create is unanswered, and no VM stands
	state := protocol.EnclaveState_ENCLAVE_STATE_REQUESTED
	world := held(state)
	spec := world.spec(1, world.bootstrap(1), nil)
	createCtx, cancel := context.WithCancel(ctx)
	ended := start(world, state, func() error { _, err := world.adapter.CreateVm(createCtx, spec); return err })
	world.clock.Advance(timeoutOf(state))
	unanswered(ended, "a held create")
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled create: %v", err)
	}
	if vms, err := world.provider.ListVms(ctx); err != nil || len(vms) != 0 {
		t.Fatalf("a canceled create left %v: %v", vms, err)
	}
	ended = start(world, state, func() error { _, err := world.adapter.CreateVm(ctx, spec); return err })
	world.provider.Release(state)
	if err := <-ended; err != nil {
		t.Fatalf("a released create: %v", err)
	}
	if err := world.provider.Hold(state); err != nil {
		t.Fatal(err)
	}
	ended = start(world, state, func() error { _, err := world.adapter.CreateVm(ctx, spec); return err })
	world.provider.Close()
	if err := <-ended; !errors.Is(err, ErrFakeEnclaveClosed) {
		t.Fatalf("a create held as its provider closed: %v", err)
	}
	if err := world.provider.AwaitHeld(createCtx, state, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("a wait whose caller left: %v", err)
	}

	// creating: the VM never boots, until a release, or ends with its delete
	state = protocol.EnclaveState_ENCLAVE_STATE_CREATING
	world = held(state)
	spec = world.spec(1, world.bootstrap(1), nil)
	vms := []string{}
	for range 2 {
		vm, err := world.adapter.CreateVm(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		vms = append(vms, vm.VmId)
	}
	world.clock.Advance(timeoutOf(state))
	for _, vmId := range vms {
		if got := world.state(vmId); got != computeservice.ComputeVmCreating {
			t.Fatalf("a VM held creating is %d", got)
		}
	}
	if err := world.adapter.DeleteVm(ctx, vms[0]); err != nil {
		t.Fatal(err)
	}
	world.provider.Release(state)
	if got := world.state(vms[0]); got != computeservice.ComputeVmDeleted {
		t.Fatalf("a VM deleted while held is %d", got)
	}
	if got := world.state(vms[1]); got != computeservice.ComputeVmRunning {
		t.Fatalf("a released VM is %d", got)
	}

	// attesting: its evidence is unanswered, until its VM is destroyed or a release
	state = protocol.EnclaveState_ENCLAVE_STATE_ATTESTING
	world = held(state)
	vm, _ := world.create(world.spec(1, world.bootstrap(1), nil))
	ended = start(world, state, func() error {
		_, err := world.adapter.VmEvidence(ctx, vm.VmId, testEnclaveNonce("one"))
		return err
	})
	world.clock.Advance(timeoutOf(state))
	unanswered(ended, "held evidence")
	if err := world.adapter.DeleteVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("evidence of a VM destroyed: %v", err)
	}
	vm, guest := world.create(world.spec(2, world.bootstrap(2), nil))
	ended = start(world, state, func() error { _, err := guest.Evidence(ctx, testEnclaveNonce("one")); return err })
	world.provider.Release(state)
	if err := <-ended; err != nil {
		t.Fatalf("released evidence: %v", err)
	}

	// provisioned: the bundle is untaken
	state = protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED
	world = held(state)
	vm, guest = world.create(world.spec(1, world.bootstrap(1), nil))
	world.evidence(vm.VmId, testEnclaveNonce("one"))
	ended = start(world, state, func() error { return guest.Provision(ctx, []byte("a bundle")) })
	world.clock.Advance(timeoutOf(state))
	unanswered(ended, "a held bundle")
	if guest.Provisioned() != nil {
		t.Fatal("a held bundle was opened")
	}
	if err := world.provider.Lose(vm.VmId); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("a bundle for a lost VM: %v", err)
	}

	// joining: provisioned, its role never ready
	state = protocol.EnclaveState_ENCLAVE_STATE_JOINING
	world = held(state)
	bootstrap := world.bootstrap(1)
	vm, guest = world.create(world.spec(1, bootstrap, nil))
	answer := world.evidence(vm.VmId, testEnclaveNonce("one"))
	parsed, err := sidecar.ParseEnclaveBootstrap(bootstrap, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	binding, err := sidecar.NewEnclaveBundleBinding(parsed, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sidecar.SealEnclaveProvisionBundle(answer.GetKeys().GetProvisioningPublicKey(), &protocol.EnclaveProvisionBundle{
		AuthKey:       "a synthetic auth key",
		GenesisSha256: fakeBytes("enclave test", "genesis", 32),
		SidecarId:     fakeBytes("enclave test", "incarnation sidecar", 16),
	}, binding, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	if err := guest.Provision(ctx, sealed); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(timeoutOf(state))
	if guest.Ready() {
		t.Fatal("a role held joining is ready")
	}
	world.provider.Release(state)
	if !guest.Ready() {
		t.Fatal("a released role is not ready")
	}

	for _, state := range []protocol.EnclaveState{
		protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED, protocol.EnclaveState_ENCLAVE_STATE_RUNNING, protocol.EnclaveState_ENCLAVE_STATE_STOPPING,
	} {
		if err := world.provider.Hold(state); !errors.Is(err, ErrFakeEnclaveInvalid) {
			t.Errorf("a hold at %s: %v", state, err)
		}
	}
}

// A key the provider's API adds after the server-bound report, or a console or command, is found by the payload's own
// check, and a measured key in the register, and the VM powers off with no keys made; a conforming provider gives no
// such way in at all, and neither does any once the payload stopped the provider's agent, or on an image that starts
// none.
func TestFakeProviderAddsAKeyAfterTheReport(t *testing.T) {
	ctx := context.Background()
	late := map[string]func(world *testEnclaveWorld, vmId string) error{
		"key": func(world *testEnclaveWorld, vmId string) error {
			return world.provider.AddSshKey(ctx, vmId, testSetupKey("late").wire)
		},
		"console": func(world *testEnclaveWorld, vmId string) error { return world.provider.OpenConsole(ctx, vmId) },
		"command": func(world *testEnclaveWorld, vmId string) error {
			return world.provider.RunCommand(ctx, vmId, "whoami")
		},
	}
	for _, measured := range []bool{false, true} {
		for what, way := range late {
			label := fmt.Sprintf("%s measured %v", what, measured)
			world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222, MeasureSetupKeys: measured})
			key := testSetupKey("one use")
			bootstrap := world.bootstrap(1)
			vm, guest := world.create(world.spec(1, bootstrap, key.wire))
			conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
			if err != nil {
				t.Fatal(err)
			}
			client, err := openTestSetup(t, conn, key)
			if err != nil {
				t.Fatal(err)
			}
			report, err := client.exec(world.provider.Settings().SetupReportCommand, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash))
			if measured {
				// a register the scheme gives no events for: ATTEST passes none until ENC-M14-18 gives it the installed keys'
				requireTeeRefusal(t, err, sidecar.AttestTeeCheckReplay, "")
			} else if err != nil {
				t.Fatalf("%s: before it: %v", label, err)
			}
			before := testQuoteRtmr3(t, report)

			// a conforming provider gives no way in, and the failure mode gives one
			if err := way(world, vm.VmId); !errors.Is(err, ErrFakeEnclaveNoWayIn) {
				t.Fatalf("%s: a conforming provider: %v", label, err)
			}
			world.provider.AllowLateAccess(true)
			if err := way(world, vm.VmId); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			if accesses := guest.LateAccess(); len(accesses) != 1 || string(accesses[0].Kind) != what {
				t.Fatalf("%s: the guest's late access %+v", label, accesses)
			}
			// the report now says which keys are installed, and a measuring image's register which were
			report, err = client.exec(world.provider.Settings().SetupReportCommand, nil)
			if err != nil {
				t.Fatal(err)
			}
			if what == "key" {
				if _, err := world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash)); !errors.Is(err, sidecar.ErrAttestTeeUnverified) {
					t.Fatalf("%s: a report over two keys passed for one: %v", label, err)
				}
			}
			if changed := testQuoteRtmr3(t, report) != before; changed != (measured && what == "key") {
				t.Fatalf("%s: RTMR3 changed %v", label, changed)
			}
			if measured && what == "key" {
				requireMeasuredInstalls(t, world, report, [][]byte{key.wire}, [][]byte{key.wire, testSetupKey("late").wire})
			}

			secret := fakeBytes("enclave test", "secret", 32)
			_, err = client.exec(world.provider.Settings().SetupRunCommand, FakeSetupFrames(bootstrap, world.provider.Image("computetest-1").Payload, secret))
			exitErr := &ssh.ExitError{}
			if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 1 {
				t.Fatalf("%s: the payload ran: %v", label, err)
			}
			<-guest.Done()
			found := "the provider gave a " + what
			if what == "key" {
				found = "2 keys installed"
			}
			if err := world.provider.Failure(vm.VmId); !errors.Is(err, ErrFakeEnclaveBootRefused) || !strings.Contains(err.Error(), found) {
				t.Fatalf("%s: the VM powered off saying %v", label, err)
			}
			if state := world.state(vm.VmId); state != computeservice.ComputeVmStopped || guest.PublicKeys() != nil {
				t.Fatalf("%s: the VM is %d, or holds keys", label, state)
			}
		}
	}

	// after the payload's lockdown nothing answers, and an image whose form starts no agent has none to ask
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222})
	world.provider.AllowLateAccess(true)
	key := testSetupKey("one use")
	bootstrap := world.bootstrap(1)
	vm, _ := world.create(world.spec(1, bootstrap, key.wire))
	conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
	if err != nil {
		t.Fatal(err)
	}
	client, err := openTestSetup(t, conn, key)
	if err != nil {
		t.Fatal(err)
	}
	frames := FakeSetupFrames(bootstrap, world.provider.Image("computetest-1").Payload, fakeBytes("enclave test", "secret", 32))
	if _, err := client.exec(world.provider.Settings().SetupRunCommand, frames); err != nil {
		t.Fatal(err)
	}
	for what, way := range late {
		if err := way(world, vm.VmId); !errors.Is(err, ErrFakeEnclaveNoWayIn) {
			t.Errorf("%s after the lockdown: %v", what, err)
		}
	}
	world = newTestEnclaveWorld(t, nil)
	world.provider.AllowLateAccess(true)
	vm, _ = world.create(world.spec(1, world.bootstrap(1), nil))
	for what, way := range late {
		if err := way(world, vm.VmId); !errors.Is(err, ErrFakeEnclaveNoWayIn) {
			t.Errorf("%s on URnetwork's image: %v", what, err)
		}
	}
	if err := world.provider.AddSshKey(ctx, vm.VmId, []byte("no key")); !errors.Is(err, ErrFakeEnclaveInvalid) {
		t.Errorf("a key that is none: %v", err)
	}
}

// A TDX quote's RTMR3.
func testQuoteRtmr3(t *testing.T, quote []byte) [48]byte {
	t.Helper()
	parsed, err := tdxabi.QuoteToProto(quote)
	if err != nil {
		t.Fatal(err)
	}
	var rtmr3 [48]byte
	copy(rtmr3[:], parsed.(*tdxpb.QuoteV4).GetTdQuoteBody().GetRtmrs()[3])
	return rtmr3
}

// RTMR3 of quote is the image's, extended at each install of installs.
func requireMeasuredInstalls(t *testing.T, world *testEnclaveWorld, quote []byte, installs ...[][]byte) {
	t.Helper()
	measurements := world.provider.tdxMeasurements("computetest-1")
	for _, installed := range installs {
		event, err := FakeEnclaveInstalledEvent(installed, world.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		measurements.ExtendRtmr3Event(event[:])
	}
	if rtmr3 := testQuoteRtmr3(t, quote); rtmr3 != measurements.Rtmrs[3] {
		t.Fatalf("RTMR3 is %x, not its installs'", rtmr3)
	}
}

// Under setup over SSH on an SVSM host, an image that measures its installs extends its vTPM's PCR at each, the enclave
// id with them, and at no removal; no report shows a PCR, so ATTEST passes none of its profile's until ENC-M14-18's
// check, and an image that measures none has no register.
func TestFakeProviderMeasuresInstalledKeysInAVtpm(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{
		Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormSetupSsh, SetupPort: 2222, MeasureSetupKeys: true,
	})
	key, late := testSetupKey("one use"), testSetupKey("late")
	vm, guest := world.create(world.spec(1, world.bootstrap(1), key.wire))
	requirePcr := func(installs ...[][]byte) {
		t.Helper()
		event := world.provider.vtpmImageEvent()
		register := sha256.Sum256(append(make([]byte, sha256.Size), event[:]...))
		for _, installed := range installs {
			event, err := FakeEnclaveInstalledEvent(installed, world.enclaveId)
			if err != nil {
				t.Fatal(err)
			}
			register = sha256.Sum256(append(slices.Clone(register[:]), event[:]...))
		}
		quote, err := guest.Vtpm().Quote(testEnclaveNonce("pcr"), world.provider.Settings().LaunchPcr)
		if err != nil {
			t.Fatal(err)
		}
		if quote.Pcrs[0].Value != register {
			t.Fatalf("after %d installs the PCR is %x", len(installs), quote.Pcrs[0].Value)
		}
	}
	requirePcr([][]byte{key.wire})
	conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
	if err != nil {
		t.Fatal(err)
	}
	client, err := openTestSetup(t, conn, key)
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.exec(world.provider.Settings().SetupReportCommand, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckReplay, "")
	world.provider.AllowLateAccess(true)
	if err := world.provider.AddSshKey(ctx, vm.VmId, ssh.MarshalAuthorizedKey(late.signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	requirePcr([][]byte{key.wire}, [][]byte{key.wire, late.wire})
	guest.RemoveSshKey(late.wire)
	requirePcr([][]byte{key.wire}, [][]byte{key.wire, late.wire})
	events := map[[sha256.Size]byte]bool{}
	for _, enclaveId := range []sidecar.Id{world.enclaveId, world.networkId} {
		event, err := FakeEnclaveInstalledEvent([][]byte{key.wire}, enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		events[event] = true
	}
	if len(events) != 2 {
		t.Fatal("two enclaves' installs of one key are one event")
	}

	unmeasured := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormSetupSsh, SetupPort: 2222})
	_, plain := unmeasured.create(unmeasured.spec(1, unmeasured.bootstrap(1), key.wire))
	if plain.Vtpm() != nil || !errors.Is(plain.ExtendRegister([sha256.Size]byte{}), ErrFakeEnclaveInvalid) {
		t.Fatal("an image that measures nothing has a register")
	}
}

// A genuine VM of the same image holding another key answers the address the broker gave: the device's login is refused,
// and the other key's holder, whose report passes for its own key and session, gives a device expecting its own no
// report that passes. A second VM of the image that never took the session's secret answers no evidence the device
// takes.
func TestFakeProviderGenuineVmHoldingOtherKeys(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222})
	key, brokers := testSetupKey("one use"), testSetupKey("the broker's")
	bootstrap := world.bootstrap(1)
	vm, _ := world.create(world.spec(1, bootstrap, key.wire))
	other, otherGuest := world.create(world.spec(1, bootstrap, brokers.wire))
	if err := world.provider.SwapSetup(vm.VmId, other.VmId); err != nil {
		t.Fatal(err)
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	if _, err := openTestSetup(t, dial(), key); err == nil {
		t.Fatal("the device's key logged into a VM that holds another")
	}
	client, err := openTestSetup(t, dial(), brokers)
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.exec(world.provider.Settings().SetupReportCommand, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(brokers, client.exchangeHash)); err != nil {
		t.Fatalf("the genuine VM's own report: %v", err)
	}
	_, err = world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash))
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckBinding, "")

	// the broker, root in the other VM, sets it up with a secret of its own and answers the device's nonce through it
	frames := FakeSetupFrames(bootstrap, world.provider.Image("computetest-1").Payload, fakeBytes("enclave test", "the broker's secret", 32))
	if _, err := client.exec(world.provider.Settings().SetupRunCommand, frames); err != nil {
		t.Fatal(err)
	}
	nonce := testEnclaveNonce("one")
	answer, err := otherGuest.Evidence(ctx, nonce)
	if err != nil {
		t.Fatal(err)
	}
	expected := world.expected(nonce, bootstrap, answer.GetKeys())
	expected.SetupSecret = fakeBytes("enclave test", "the device's secret", 32)
	_, err = world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected)
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckBinding, "")

	// its own server again, and the device's own key
	if err := world.provider.Interpose(vm.VmId, nil); err != nil {
		t.Fatal(err)
	}
	client, err = openTestSetup(t, dial(), key)
	if err != nil {
		t.Fatal(err)
	}
	if report, err = client.exec(world.provider.Settings().SetupReportCommand, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash)); err != nil {
		t.Fatal(err)
	}
	// a relay a test interposes answers whatever it dials
	relayed := errors.New("the relay's")
	if err := world.provider.Interpose(vm.VmId, func(ctx context.Context) (net.Conn, error) { return nil, relayed }); err != nil {
		t.Fatal(err)
	}
	if _, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm)); !errors.Is(err, relayed) {
		t.Fatalf("an interposed dial: %v", err)
	}
	// a VM that is gone answers at no address, its own or one swapped to it
	if err := world.provider.SwapSetup(vm.VmId, other.VmId); err != nil {
		t.Fatal(err)
	}
	if err := world.adapter.DeleteVm(ctx, other.VmId); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{fakeSetupAddress(vm), fakeSetupAddress(other)} {
		if _, err := world.provider.DialContext(ctx, "tcp", address); !errors.Is(err, ErrFakeEnclaveVmDown) {
			t.Errorf("%s after its VM is gone: %v", address, err)
		}
	}
	// an address no VM has reaches nothing, by name or number
	for _, address := range []string{"203.0.113.250:2222", fmt.Sprintf("%s:22", vm.SetupHost), "setup.example:2222", "setup.example:ssh"} {
		if _, err := world.provider.DialContext(ctx, "tcp", address); !errors.Is(err, ErrFakeHostUnserved) {
			t.Errorf("%s: %v", address, err)
		}
	}
	if _, err := world.provider.DialContext(ctx, "tcp", vm.SetupHost); err == nil {
		t.Error("an address with no port was dialed")
	}
	if addresses, err := world.provider.Resolve(ctx, "setup.example"); !errors.Is(err, ErrFakeHostUnserved) {
		t.Errorf("a name resolved to %v: %v", addresses, err)
	}
}

// What the setup server does not run, a command it has none of, a shell, frames that end early or run past their bound,
// and a second payload, is refused, and a payload refused for its B or secret powers the VM off.
func TestFakeProviderSetupServerRefuses(t *testing.T) {
	ctx := context.Background()
	open := func(world *testEnclaveWorld) (*computeservice.ComputeVm, *FakeEnclaveGuest, *testSetupClient) {
		t.Helper()
		key := testSetupKey("one use")
		vm, guest := world.create(world.spec(1, world.bootstrap(1), key.wire))
		conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
		if err != nil {
			t.Fatal(err)
		}
		client, err := openTestSetup(t, conn, key)
		if err != nil {
			t.Fatal(err)
		}
		return vm, guest, client
	}
	settings := DefaultFakeEnclaveProviderSettings()
	settings.SetupFrameMaxByteCount = 64 * 1024
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222, Settings: settings})
	vm, guest, client := open(world)
	exitStatus := func(command string, input []byte) int {
		t.Helper()
		_, err := client.exec(command, input)
		exitErr := &ssh.ExitError{}
		if errors.As(err, &exitErr) {
			return exitErr.ExitStatus()
		}
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		return 0
	}
	if status := exitStatus("cat /etc/shadow", nil); status != 1 {
		t.Fatalf("an unknown command exited %d", status)
	}
	if status := exitStatus(settings.SetupRunCommand, []byte{0, 0}); status != 1 {
		t.Fatalf("frames that end early exited %d", status)
	}
	if status := exitStatus(settings.SetupRunCommand, FakeSetupFrames(make([]byte, 128*1024), nil, nil)); status != 1 {
		t.Fatalf("a part past its bound exited %d", status)
	}
	session, err := client.client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Shell(); err == nil {
		t.Fatal("a shell was given")
	}
	session.Close()
	if _, err := client.client.Dial("tcp", "203.0.113.200:80"); err == nil {
		t.Fatal("a forward was given")
	}
	// none of those powered it off, and its payload runs once
	payload := world.provider.Image("computetest-1").Payload
	frames := FakeSetupFrames(world.bootstrap(1), payload, fakeBytes("enclave test", "secret", 32))
	if status := exitStatus(settings.SetupRunCommand, frames); status != 0 {
		t.Fatalf("the payload exited %d", status)
	}
	if status := exitStatus(settings.SetupRunCommand, frames); status != 1 {
		t.Fatalf("a second payload exited %d", status)
	}
	<-guest.Done()
	if err := world.provider.Failure(vm.VmId); !errors.Is(err, ErrFakeEnclaveBootRefused) || !strings.Contains(err.Error(), "a payload runs here already") {
		t.Fatalf("a second payload: %v", err)
	}

	otherRoot := sha256.Sum256([]byte("another payload"))
	for label, parts := range map[string]func(world *testEnclaveWorld) [][]byte{
		"a short secret": func(world *testEnclaveWorld) [][]byte { return [][]byte{world.bootstrap(1), payload, make([]byte, 16)} },
		"another payload": func(world *testEnclaveWorld) [][]byte {
			return [][]byte{world.bootstrap(1), otherRoot[:], make([]byte, 32)}
		},
		"no B": func(world *testEnclaveWorld) [][]byte { return [][]byte{nil, payload, make([]byte, 32)} },
		"another enclave's": func(world *testEnclaveWorld) [][]byte {
			other := *world
			copy(other.enclaveId[:], fakeBytes("enclave test", "another enclave", 16))
			return [][]byte{other.bootstrap(1), payload, make([]byte, 32)}
		},
	} {
		world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222})
		vm, guest, client := open(world)
		each := parts(world)
		_, err := client.exec(world.provider.Settings().SetupRunCommand, FakeSetupFrames(each[0], each[1], each[2]))
		exitErr := &ssh.ExitError{}
		if !errors.As(err, &exitErr) {
			t.Fatalf("%s: %v", label, err)
		}
		<-guest.Done()
		if err := world.provider.Failure(vm.VmId); !errors.Is(err, ErrFakeEnclaveBootRefused) {
			t.Errorf("%s: %v", label, err)
		}
	}
	// setup over SSH needs its one key
	world = newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh})
	for _, key := range [][]byte{nil, []byte("no key"), append(ssh.MarshalAuthorizedKey(testSetupKey("a").signer.PublicKey()), ssh.MarshalAuthorizedKey(testSetupKey("b").signer.PublicKey())...)} {
		if _, err := world.adapter.CreateVm(ctx, world.spec(1, world.bootstrap(1), key)); !errors.Is(err, ErrFakeEnclaveInvalid) {
			t.Errorf("a setup key %q: %v", key, err)
		}
	}
	// and its address is on SSH's own port where a test asks no other
	if vm, _ := world.create(world.spec(1, world.bootstrap(1), testSetupKey("one use").wire)); vm.SetupPort != 22 {
		t.Errorf("a setup address on port %d", vm.SetupPort)
	}
}

// A test's own software runs in the VM in the init's place, the real `ur` in enclave mode where it is what is tested: it
// takes its inputs and quotes as the init does and serves the provider's evidence calls, its context ending with the
// VM; and under setup over SSH it starts when the payload does, with B and the secret the session copied.
func TestFakeEnclaveBootRunsTheTestsSoftware(t *testing.T) {
	ctx := context.Background()
	started := make(chan *FakeEnclaveGuest, 1)
	var asked atomic.Int64
	software := func(ctx context.Context, guest *FakeEnclaveGuest) error {
		guest.ServeEvidence(func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			asked.Add(1)
			var reportData [64]byte
			copy(reportData[:], nonce)
			quote, err := guest.Quote(reportData)
			if err != nil {
				return nil, err
			}
			return &protocol.EnclaveEvidenceAnswer{Evidence: quote.Evidence}, nil
		})
		started <- guest
		<-ctx.Done()
		return ctx.Err()
	}
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Boot: software})
	bootstrap := world.bootstrap(1)
	vm, _ := world.create(world.spec(1, bootstrap, nil))
	guest := <-started
	if !bytes.Equal(guest.Bootstrap(), bootstrap) || guest.PublicKeys() != nil || guest.VmId() != vm.VmId {
		t.Fatal("the software's inputs, or keys the stand-in made")
	}
	nonce := testEnclaveNonce("one")
	answer := world.evidence(vm.VmId, nonce)
	parsed, err := tdxabi.QuoteToProto(answer.GetEvidence())
	if err != nil || !bytes.Equal(parsed.(*tdxpb.QuoteV4).GetTdQuoteBody().GetReportData()[:32], nonce) {
		t.Fatalf("the software's quote: %v", err)
	}
	if err := world.adapter.DeleteVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	<-guest.Done()
	if _, err := guest.Evidence(ctx, testEnclaveNonce("two")); !errors.Is(err, ErrFakeEnclaveVmDown) || asked.Load() != 1 {
		t.Fatalf("software whose VM has ended was asked %d times: %v", asked.Load(), err)
	}
	world.provider.Close()
	if err := guest.BootErr(); !errors.Is(err, context.Canceled) {
		t.Fatalf("the software ended with %v", err)
	}

	world = newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Boot: software, Form: FakeEnclaveFormSetupSsh, SetupPort: 2222})
	key := testSetupKey("one use")
	vm, setupGuest := world.create(world.spec(1, bootstrap, key.wire))
	select {
	case <-started:
		t.Fatal("the software started before the payload")
	default:
	}
	conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
	if err != nil {
		t.Fatal(err)
	}
	client, err := openTestSetup(t, conn, key)
	if err != nil {
		t.Fatal(err)
	}
	secret := fakeBytes("enclave test", "secret", 32)
	if _, err := client.exec(world.provider.Settings().SetupRunCommand, FakeSetupFrames(bootstrap, []byte("a payload"), secret)); err != nil {
		t.Fatal(err)
	}
	guest = <-started
	if guest != setupGuest || !bytes.Equal(guest.Bootstrap(), bootstrap) || !bytes.Equal(guest.SetupSecret(), secret) {
		t.Fatal("the software's B or secret")
	}
	// its lockdown is its own to make
	if services := guest.ProviderServices(); !slices.Equal(services, []string{FakeEnclaveServiceSsh, FakeEnclaveServiceAgent}) {
		t.Fatalf("the provider's services %v", services)
	}
	guest.StopProviderServices()
	guest.RemoveSshKey(key.wire)
	if len(guest.ProviderServices()) != 0 || len(guest.InstalledSshKeys()) != 0 {
		t.Fatal("the lockdown left a service or a key")
	}
}

// A peer that never speaks is dropped at the handshake's timeout, by the provider's clock, and one whose handshake is done
// stays, whatever the clock says.
func TestFakeSetupServerDropsAPeerThatNeverSpeaks(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222})
	key := testSetupKey("one use")
	vm, _ := world.create(world.spec(1, world.bootstrap(1), key.wire))
	dial := func() net.Conn {
		t.Helper()
		conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	client, err := openTestSetup(t, dial(), key)
	if err != nil {
		t.Fatal(err)
	}
	// a session's exec is served once its handshake is done with
	if _, err := client.exec(world.provider.Settings().SetupReportCommand, nil); err != nil {
		t.Fatal(err)
	}
	silent := dial()
	defer silent.Close()
	// the server's version line comes once its timeout is set
	reader := bufio.NewReader(silent)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
		t.Fatalf("the server's version %q: %v", line, err)
	}
	world.clock.Advance(world.provider.Settings().SetupHandshakeTimeout)
	// it sends no more and ends
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatalf("the peer that never spoke: %v", err)
	}
	if _, err := client.exec(world.provider.Settings().SetupReportCommand, nil); err != nil {
		t.Fatalf("the session after the timeout: %v", err)
	}
}

// Software that refuses, as the real init does of a rewritten B, powers its VM off, its provider saying why; any other
// error of it leaves the VM running, with nothing that answers.
func TestFakeEnclaveBootRefusalPowersOff(t *testing.T) {
	ctx := context.Background()
	refused := fmt.Errorf("%w: B is not the launch data's", ErrFakeEnclaveBootRefused)
	broken := errors.New("the software broke")
	for _, boot := range []error{refused, broken} {
		ended := make(chan *FakeEnclaveGuest, 1)
		world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Boot: func(ctx context.Context, guest *FakeEnclaveGuest) error {
			ended <- guest
			return boot
		}})
		vm, err := world.adapter.CreateVm(ctx, world.spec(1, world.bootstrap(1), nil))
		if err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(world.provider.Settings().BootDelay)
		guest := <-ended
		if boot == refused {
			<-guest.Done()
			if state, err := world.state(vm.VmId), world.provider.Failure(vm.VmId); state != computeservice.ComputeVmStopped || !errors.Is(err, refused) {
				t.Fatalf("a refused boot left the VM %d: %v", state, err)
			}
		} else if state, err := world.state(vm.VmId), world.provider.Failure(vm.VmId); state != computeservice.ComputeVmRunning || err != nil {
			t.Fatalf("software that broke left the VM %d: %v", state, err)
		}
		world.provider.Close()
		if err := guest.BootErr(); !errors.Is(err, boot) {
			t.Fatalf("the software's error is %v", err)
		}
		// software that served no evidence answers why
		if _, err := guest.Evidence(ctx, testEnclaveNonce("one")); !errors.Is(err, boot) || guest.PrivateKeys() != nil {
			t.Fatalf("evidence of it: %v", err)
		}
	}
}

// Two providers at once, one of another slug than the reference provider's: each behind PROV's interface under its own
// id, offering no inference, its VMs' evidence passing under its own entry of one policy and not under the other's.
func TestFakeEnclaveProviderOfAnotherSlug(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{ProviderId: computeservice.ComputeProviderIdHippius, Form: FakeEnclaveFormLaunchData})
	reference, err := NewFakeEnclaveProvider(&FakeEnclaveProviderArgs{Tee: world.tee, Seed: "enclave test reference"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reference.Close)
	reference.ApplyPolicy(world.policy)
	if world.adapter.Id() != computeservice.ComputeProviderIdHippius || reference.Provider().Id() != computeservice.ComputeProviderIdReference {
		t.Fatalf("the providers are %s and %s", world.adapter.Id(), reference.Provider().Id())
	}
	if catalog, err := world.adapter.Catalog(ctx); err != nil || catalog.Provider != computeservice.ComputeProviderIdHippius || len(catalog.Shapes) != 5 {
		t.Fatalf("the catalog %+v: %v", catalog, err)
	}
	if _, err := world.adapter.InstanceKeys(ctx, "a model"); !errors.Is(err, computeservice.ErrComputeNotOffered) {
		t.Fatalf("an enclave provider's inference: %v", err)
	}
	if payment := world.adapter.Payment(); payment.Method != computeservice.ComputeProviderPaymentNone {
		t.Fatalf("its payment %+v", payment)
	}
	bootstrap := world.bootstrap(1)
	vm, _ := world.create(world.spec(1, bootstrap, nil))
	nonce := testEnclaveNonce("one")
	answer := world.evidence(vm.VmId, nonce)
	expected := world.expected(nonce, bootstrap, answer.GetKeys())
	pass, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected)
	if err != nil || pass.Result.GetProvider() != "hippius" {
		t.Fatalf("its evidence under its own entry %+v: %v", pass, err)
	}
	if state := world.state(vm.VmId); state != computeservice.ComputeVmRunning {
		t.Fatalf("its VM is %d", state)
	}
	if err := world.adapter.DeleteVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	if state := world.state(vm.VmId); state != computeservice.ComputeVmDeleted {
		t.Fatalf("deleted its VM is %d", state)
	}
	world.adapter = reference.Provider()
	if _, err := world.adapter.VmStatus(ctx, vm.VmId); !errors.Is(err, ErrFakeEnclaveVmUnknown) {
		t.Fatalf("its VM at the other provider: %v", err)
	}
	_, err = world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected)
	requireTeeRefusal(t, err, sidecar.AttestTeeCheckMeasurement, "")
}

// A test's own commands run on the setup session, with its report and run beside them.
func TestFakeSetupExecIsTheTestsOwn(t *testing.T) {
	ctx := context.Background()
	sessions := make(chan *FakeSetupSession, 1)
	exec := func(ctx context.Context, session *FakeSetupSession, command string, stdin io.Reader, stdout io.Writer) error {
		if command != "report please" {
			return ErrFakeSetupCommand
		}
		sessions <- session
		quote, err := session.Report()
		if err != nil {
			return err
		}
		_, err = stdout.Write(quote.Evidence)
		return err
	}
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormSetupSsh, SetupPort: 2222, SetupExec: exec})
	key := testSetupKey("one use")
	vm, _ := world.create(world.spec(1, world.bootstrap(1), key.wire))
	conn, err := world.provider.DialContext(ctx, "tcp", fakeSetupAddress(vm))
	if err != nil {
		t.Fatal(err)
	}
	client, err := openTestSetup(t, conn, key)
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.exec("report please", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.verify(report, sidecar.AttestSchemeEnclaveSshSetup, world.setupExpected(key, client.exchangeHash)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.exec(world.provider.Settings().SetupReportCommand, nil); err == nil {
		t.Fatal("a command the test's own does not run")
	}

	// a session whose VM has ended reports and runs nothing
	session := <-sessions
	if err := world.adapter.DeleteVm(ctx, vm.VmId); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Report(); !errors.Is(err, ErrFakeEnclaveVmDown) {
		t.Fatalf("a report of a VM that has ended: %v", err)
	}
	payload := world.provider.Image("computetest-1").Payload
	if err := session.Run(world.bootstrap(1), payload, fakeBytes("enclave test", "secret", 32)); !errors.Is(err, ErrFakeEnclaveVmDown) || session.Guest.PublicKeys() != nil {
		t.Fatalf("a payload of a VM that has ended: %v", err)
	}
}

// A placement the provider signed names the VM, its enclave and incarnation, B's hash and the chip its evidence must
// show; a changed statement and another provider's key do not verify.
func TestFakeProviderPlacementIsSigned(t *testing.T) {
	ctx := context.Background()
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormLaunchData})
	world.role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	world.provider.PlaceNext("machine-7")
	bootstrap := world.bootstrap(1)
	vm, guest := world.create(world.spec(1, bootstrap, nil))
	signed, err := world.provider.Placement(ctx, vm.VmId)
	if err != nil {
		t.Fatal(err)
	}
	placement, err := VerifyFakePlacement(world.provider.PlacementPublicKey(), signed)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	nonce := testEnclaveNonce("one")
	answer, err := guest.Evidence(ctx, nonce)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, world.expected(nonce, bootstrap, answer.GetKeys()))
	if err != nil {
		t.Fatal(err)
	}
	if placement.VmId != vm.VmId || placement.EnclaveId != hex.EncodeToString(world.enclaveId[:]) || placement.Incarnation != 1 ||
		placement.BootstrapSha256 != hex.EncodeToString(bootstrapSha256[:]) || placement.ChipKind != pass.ChipKind || placement.ChipId != pass.ChipId ||
		placement.Provider != "reference" {
		t.Fatalf("the placement %+v", placement)
	}
	changed := &FakeSignedPlacement{Statement: bytes.Replace(signed.Statement, []byte(`"incarnation":1`), []byte(`"incarnation":2`), 1), Signature: signed.Signature}
	if bytes.Equal(changed.Statement, signed.Statement) {
		t.Fatal("nothing changed")
	}
	other := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Seed: "another enclave test"})
	for label, err := range map[string]error{
		"a changed placement":     func() error { _, err := VerifyFakePlacement(world.provider.PlacementPublicKey(), changed); return err }(),
		"another provider's key":  func() error { _, err := VerifyFakePlacement(other.provider.PlacementPublicKey(), signed); return err }(),
		"no placement":            func() error { _, err := VerifyFakePlacement(world.provider.PlacementPublicKey(), nil); return err }(),
		"a VM that was not asked": func() error { _, err := world.provider.Placement(ctx, "no-such-vm"); return err }(),
	} {
		if !errors.Is(err, ErrFakeEnclaveInvalid) && !errors.Is(err, ErrFakeEnclaveVmUnknown) {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// What the provider cannot be built of is refused by name.
func TestFakeEnclaveProviderArgs(t *testing.T) {
	tee, err := NewFakeTeeEvidence(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tee.Close()
	noMachines := DefaultFakeEnclaveProviderSettings()
	noMachines.Machines = nil
	for label, args := range map[string]*FakeEnclaveProviderArgs{
		"nothing":                    nil,
		"no evidence":                {},
		"a CPU type":                 {Tee: tee, Cpu: "sgx"},
		"a form":                     {Tee: tee, Form: "fifth"},
		"keys measured without them": {Tee: tee, MeasureSetupKeys: true},
		"a port":                     {Tee: tee, SetupPort: 70000},
		"no machine":                 {Tee: tee, Settings: noMachines},
		"an image without a payload": {Tee: tee, Images: []*FakeEnclaveImage{{Version: "v"}}},
		"an image twice":             {Tee: tee, Images: []*FakeEnclaveImage{{Version: "v", Payload: []byte{1}}, {Version: "v", Payload: []byte{2}}}},
	} {
		if _, err := NewFakeEnclaveProvider(args); !errors.Is(err, ErrFakeEnclaveInvalid) {
			t.Errorf("%s: %v", label, err)
		}
	}
	// a provider's policy entry replaces one of its slug, and lists a profile per image version
	provider, err := NewFakeEnclaveProvider(&FakeEnclaveProviderArgs{Tee: tee, Images: []*FakeEnclaveImage{
		{Version: "a", Payload: []byte{1}}, {Version: "b", Payload: []byte{2}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	policy := &sidecar.ComputePolicy{}
	provider.ApplyPolicy(policy)
	provider.ApplyPolicy(policy)
	if len(policy.Providers) != 1 || len(policy.Providers[0].Profiles) != 2 || policy.Providers[0].Profiles[0].GuestVersion != "a" ||
		policy.Providers[0].Profiles[0].Mrtd == policy.Providers[0].Profiles[1].Mrtd {
		t.Fatalf("the policy lists %+v", policy.Providers)
	}
}

// Both indexer setup choices must quote the room the broker can actually boot.
func TestFakeEnclaveProviderIndexerShapes(t *testing.T) {
	for _, setup := range []struct {
		mailboxCount  int
		shapeId       string
		vcpuCount     int64
		memoryGib     int64
		hourNanoGamma int64
	}{
		{5, "cpu-1", 1, 2, 5_000_000},
		{6, "cpu-2s", 2, 4, 10_000_000},
	} {
		t.Log(setup.shapeId)
		ctx := context.Background()
		world := newTestEnclaveWorld(t, nil)
		world.role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		offer := sidecar.EnclaveIndexerShapeFor(nil, setup.mailboxCount)
		if offer.ShapeId != setup.shapeId {
			t.Fatalf("offered %s to %d mailboxes", offer.ShapeId, setup.mailboxCount)
		}
		catalog, err := world.adapter.Catalog(ctx)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(catalog.Shapes, func(shape *computeservice.ComputeProviderShape) bool {
			return shape.ShapeId == offer.ShapeId
		})
		if index < 0 {
			t.Fatalf("missing shape %s", offer.ShapeId)
		}
		shape := catalog.Shapes[index]
		if shape.VcpuCount != setup.vcpuCount || shape.MemoryByteCount != setup.memoryGib<<30 || shape.DiskByteCount != 10<<30 ||
			shape.HourNanoGamma != setup.hourNanoGamma || catalog.GammaNanoUsd != 1_000_000_000 {
			t.Fatalf("unexpected indexer quote %+v at %d nano-USD per gamma", shape, catalog.GammaNanoUsd)
		}
		spec := world.spec(1, world.bootstrap(1), nil)
		spec.ShapeId = offer.ShapeId
		vm, guest := world.create(spec)
		if guest.BootErr() != nil || world.state(vm.VmId) != computeservice.ComputeVmRunning {
			t.Fatalf("failed to boot %s indexer: %v", offer.ShapeId, guest.BootErr())
		}
		vms, err := world.provider.ListVms(ctx)
		if err != nil || len(vms) != 1 || vms[0].VmId != vm.VmId || vms[0].ShapeId != offer.ShapeId {
			t.Fatalf("indexer placement %+v: %v", vms, err)
		}
	}
}
