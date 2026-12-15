// A scripted VM side for the reference adapter. Independent VM scripts allow
// concurrent callers to exercise provider calls without hardware or a network.

package computetest

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The operation names used in scripts and call records.
type FakeEnclaveOperation string

const (
	FakeEnclaveCatalog  FakeEnclaveOperation = "catalog"
	FakeEnclaveCreate   FakeEnclaveOperation = "create"
	FakeEnclaveStatus   FakeEnclaveOperation = "status"
	FakeEnclaveEvidence FakeEnclaveOperation = "evidence"
	FakeEnclaveDelete   FakeEnclaveOperation = "delete"
)

// The create fields a test can predict. A zero EnclaveId matches the id that
// the broker assigns, after any script that names that id explicitly.
type FakeEnclaveVmMatch struct {
	EnclaveId    sidecar.Id
	Incarnation  uint64
	ShapeId      string
	ImageVersion string
}

// A create and the subsequent calls to its provider-assigned VM id. Repeated
// creates for the same match consume scripts in the order they were supplied.
type FakeEnclaveVmScript struct {
	Match FakeEnclaveVmMatch
	Vm    *computeservice.ComputeVm
	Err   error
	Steps []FakeEnclaveVmStep
}

// One expected call after create. Nil Nonce accepts the device's nonce. A
// document is opaque to this fixture and can be supplied by an evidence fixture.
type FakeEnclaveVmStep struct {
	Operation FakeEnclaveOperation
	Nonce     []byte
	Vm        *computeservice.ComputeVm
	Evidence  *computeservice.ComputeEvidence
	Err       error
}

// A provider call and its outcome. Bootstrap data and credentials never enter
// the trace.
type FakeScriptedEnclaveCall struct {
	Operation FakeEnclaveOperation
	Match     FakeEnclaveVmMatch
	VmId      string
	Err       error
}

// The optional catalog, VM scripts and the clock for provider state reports.
type FakeScriptedEnclaveProviderArgs struct {
	Clock   sidecar.Clock
	Catalog *computeservice.ComputeProviderCatalog
	Scripts []FakeEnclaveVmScript
}

// Implements the reference adapter's VM side. Calls are safe concurrently.
type FakeScriptedEnclaveProvider struct {
	clock   sidecar.Clock
	catalog *computeservice.ComputeProviderCatalog

	stateLock     sync.Mutex
	createScripts map[FakeEnclaveVmMatch][]FakeEnclaveVmScript
	vmSteps       map[string][]FakeEnclaveVmStep
	calls         []FakeScriptedEnclaveCall
}

var _ computeservice.ComputeEnclaveSide = (*FakeScriptedEnclaveProvider)(nil)

// Takes ownership of copies of the supplied fixtures.
func NewFakeScriptedEnclaveProvider(args FakeScriptedEnclaveProviderArgs) *FakeScriptedEnclaveProvider {
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	self := &FakeScriptedEnclaveProvider{
		clock:         clock,
		catalog:       cloneFakeEnclaveCatalog(args.Catalog),
		createScripts: make(map[FakeEnclaveVmMatch][]FakeEnclaveVmScript),
		vmSteps:       make(map[string][]FakeEnclaveVmStep),
	}
	for _, script := range args.Scripts {
		script.Vm = cloneFakeEnclaveVm(script.Vm)
		script.Steps = slices.Clone(script.Steps)
		for i := range script.Steps {
			step := &script.Steps[i]
			step.Nonce = bytes.Clone(step.Nonce)
			step.Vm = cloneFakeEnclaveVm(step.Vm)
			step.Evidence = cloneFakeEnclaveEvidence(step.Evidence)
		}
		self.createScripts[script.Match] = append(self.createScripts[script.Match], script)
	}
	return self
}

// Returns a snapshot of all attempted calls.
func (self *FakeScriptedEnclaveProvider) Calls() []FakeScriptedEnclaveCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// Reads the scripted catalog.
func (self *FakeScriptedEnclaveProvider) Catalog(ctx context.Context) (catalog *computeservice.ComputeProviderCatalog, err error) {
	ctxErr := ctx.Err()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	defer func() {
		self.calls = append(self.calls, FakeScriptedEnclaveCall{Operation: FakeEnclaveCatalog, Err: err})
	}()
	if ctxErr != nil {
		return nil, ctxErr
	}
	if self.catalog == nil {
		return nil, fmt.Errorf("%w: enclave catalog", ErrFakeProviderUnscripted)
	}
	return cloneFakeEnclaveCatalog(self.catalog), nil
}

// Consumes a create script and makes its follow-up turns available by VM id.
func (self *FakeScriptedEnclaveProvider) CreateVm(ctx context.Context, spec *computeservice.ComputeVmSpec) (vm *computeservice.ComputeVm, err error) {
	ctxErr := ctx.Err()
	readTime := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	call := FakeScriptedEnclaveCall{Operation: FakeEnclaveCreate}
	if spec != nil {
		call.Match = FakeEnclaveVmMatch{
			EnclaveId: spec.EnclaveId, Incarnation: spec.Incarnation, ShapeId: spec.ShapeId, ImageVersion: spec.ImageVersion,
		}
	}
	defer func() {
		call.Err = err
		self.calls = append(self.calls, call)
	}()
	if ctxErr != nil {
		return nil, ctxErr
	}
	if spec == nil {
		return nil, fmt.Errorf("%w: nil enclave VM spec", ErrFakeProviderInvalid)
	}
	match := call.Match
	if len(self.createScripts[match]) == 0 {
		match.EnclaveId = sidecar.Id{}
	}
	scripts := self.createScripts[match]
	if len(scripts) == 0 {
		return nil, fmt.Errorf("%w: create enclave %s incarnation %d", ErrFakeProviderUnscripted, spec.EnclaveId, spec.Incarnation)
	}
	script := scripts[0]
	if script.Err == nil {
		if script.Vm == nil || script.Vm.VmId == "" {
			return nil, fmt.Errorf("%w: the create script needs a VM id", ErrFakeProviderInvalid)
		}
		if _, exists := self.vmSteps[script.Vm.VmId]; exists {
			return nil, fmt.Errorf("%w: duplicate VM id %q", ErrFakeProviderInvalid, script.Vm.VmId)
		}
		call.VmId = script.Vm.VmId
		self.vmSteps[call.VmId] = script.Steps
	}
	self.createScripts[match] = scripts[1:]
	if script.Err != nil {
		return nil, script.Err
	}
	return fakeEnclaveVmReport(script.Vm, readTime), nil
}

// Returns evidence from the VM's next turn. Evidence remains opaque.
func (self *FakeScriptedEnclaveProvider) VmEvidence(ctx context.Context, vmId string, nonce []byte) (*computeservice.ComputeEvidence, error) {
	step, err := self.step(ctx, vmId, FakeEnclaveEvidence, nonce)
	if err != nil {
		return nil, err
	}
	return cloneFakeEnclaveEvidence(step.Evidence), nil
}

// Returns the VM's next scripted status stamped by the fixture's clock.
func (self *FakeScriptedEnclaveProvider) VmStatus(ctx context.Context, vmId string) (*computeservice.ComputeVm, error) {
	step, err := self.step(ctx, vmId, FakeEnclaveStatus, nil)
	if err != nil {
		return nil, err
	}
	return fakeEnclaveVmReport(step.Vm, self.clock.Now()), nil
}

// Consumes the VM's next delete turn. Script repeated deletes explicitly.
func (self *FakeScriptedEnclaveProvider) DeleteVm(ctx context.Context, vmId string) error {
	_, err := self.step(ctx, vmId, FakeEnclaveDelete, nil)
	return err
}

// Checks and consumes one turn. An unexpected call leaves the turn available.
func (self *FakeScriptedEnclaveProvider) step(ctx context.Context, vmId string, operation FakeEnclaveOperation, nonce []byte) (step FakeEnclaveVmStep, err error) {
	ctxErr := ctx.Err()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	defer func() {
		self.calls = append(self.calls, FakeScriptedEnclaveCall{Operation: operation, VmId: vmId, Err: err})
	}()
	if ctxErr != nil {
		return FakeEnclaveVmStep{}, ctxErr
	}
	steps := self.vmSteps[vmId]
	if len(steps) == 0 || steps[0].Operation != operation || steps[0].Nonce != nil && !bytes.Equal(steps[0].Nonce, nonce) {
		return FakeEnclaveVmStep{}, fmt.Errorf("%w: enclave %s for %q", ErrFakeProviderUnscripted, operation, vmId)
	}
	step = steps[0]
	if step.Err == nil {
		switch {
		case operation == FakeEnclaveStatus && (step.Vm == nil || step.Vm.VmId != vmId):
			return FakeEnclaveVmStep{}, fmt.Errorf("%w: the status script needs a report for %q", ErrFakeProviderInvalid, vmId)
		case operation == FakeEnclaveEvidence && step.Evidence == nil:
			return FakeEnclaveVmStep{}, fmt.Errorf("%w: the evidence script needs a document for %q", ErrFakeProviderInvalid, vmId)
		}
	}
	self.vmSteps[vmId] = steps[1:]
	return step, step.Err
}

// Uses the response time from the test clock unless the script set one.
func fakeEnclaveVmReport(vm *computeservice.ComputeVm, readTime time.Time) *computeservice.ComputeVm {
	report := cloneFakeEnclaveVm(vm)
	if report != nil && report.ReadTime.IsZero() {
		report.ReadTime = readTime
	}
	return report
}

// Copies a VM report.
func cloneFakeEnclaveVm(vm *computeservice.ComputeVm) *computeservice.ComputeVm {
	if vm == nil {
		return nil
	}
	copy := *vm
	return &copy
}

// Copies a provider's opaque document and scheme.
func cloneFakeEnclaveEvidence(evidence *computeservice.ComputeEvidence) *computeservice.ComputeEvidence {
	if evidence == nil {
		return nil
	}
	copy := *evidence
	copy.Document = bytes.Clone(evidence.Document)
	return &copy
}

// Copies the enclave provider's catalog of shapes.
func cloneFakeEnclaveCatalog(catalog *computeservice.ComputeProviderCatalog) *computeservice.ComputeProviderCatalog {
	if catalog == nil {
		return nil
	}
	copy := *catalog
	copy.Shapes = slices.Clone(catalog.Shapes)
	for i, shape := range copy.Shapes {
		if shape != nil {
			copiedShape := *shape
			copy.Shapes[i] = &copiedShape
		}
	}
	copy.Models = slices.Clone(catalog.Models)
	for i, model := range copy.Models {
		if model != nil {
			copiedModel := *model
			copiedModel.Efforts = slices.Clone(model.Efforts)
			copiedModel.Modalities = slices.Clone(model.Modalities)
			copy.Models[i] = &copiedModel
		}
	}
	return &copy
}
