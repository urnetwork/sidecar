//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// Manual dispatch of an app's confirmed steps on the wizard's fake cloud and vault. The tests control exactly
// when each run can touch its record. No cloud, wall-clock sleep or stored credential is needed.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The first call leaves a readable record. A second cannot race it, a new id cannot overwrite it, and only the
// creator resumes it after a restart. The designated VM, its invite and the designation are each made once.
func TestCloudCreateProgressSurvivesRestart(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	stackId := NewId()
	params := testCloudCreateParams()
	params.NewStackId = &stackId
	var work func(context.Context)
	launch := func(run func(context.Context)) bool {
		if work != nil {
			t.Fatal("two creates were scheduled")
		}
		work = run
		return true
	}
	create, err := world.wizard.create(t.Context(), params, launch)
	if err != nil || !create.Running || create.Record.StackId != stackId || work == nil ||
		world.record(t, stackId).Step != CloudStepNone || world.minter.count() != 0 {
		t.Fatalf("before the first step: %+v, %v", create, err)
	}
	resume := &CloudCreateParams{StackId: &stackId}
	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := world.wizard.create(wait, resume, launch); !errors.Is(err, context.Canceled) {
		t.Fatalf("the waiting resume did not leave: %v", err)
	}
	work(t.Context())
	work = nil
	status, err := world.wizard.Status(t.Context(), stackId)
	if err != nil || status.Running || status.Pending != "admission" || status.Record.Step != CloudStepEvidence {
		t.Fatalf("the card: %+v, %v", status, err)
	}
	if _, err := world.wizard.create(t.Context(), params, launch); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a new stack tried to replace the old: %v", err)
	}
	world.rebuild(t, world.adapter)
	world.network.selfId = world.store.laptop
	if _, err := world.wizard.create(t.Context(), resume, launch); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("another device resumed the stack: %v", err)
	}
	world.network.selfId = world.store.phone
	world.network.admitted[world.adapter.vmSidecarId] = true
	create, err = world.wizard.create(t.Context(), resume, launch)
	if err != nil || !create.Running || create.Record.Step != CloudStepEvidence || work == nil {
		t.Fatalf("the restarted device: %+v, %v", create, err)
	}
	work(t.Context())
	work = nil
	status, err = world.wizard.Status(t.Context(), stackId)
	if err != nil || status.Running || status.Pending != "" || status.Record.Step != CloudStepDesignate {
		t.Fatalf("after the person's admission: %+v, %v", status, err)
	}
	done, err := world.wizard.create(t.Context(), resume, launch)
	if err != nil || work != nil || done.Running || world.adapter.count("create") != 1 ||
		world.minter.count() != 1 || !slices.Equal(world.network.designated, []Id{world.adapter.vmSidecarId}) {
		t.Fatalf("a completed stack was restarted: %+v, %v", done, err)
	}
}

// The fake cloud, holding each create, delete and resize once it is asked for until the test lets it go on.
type testCloudHeldAdapter struct {
	*testCloudAdapter
	creating chan struct{}
	deleting chan struct{}
	resizing chan struct{}
	goOn     chan struct{}
}

// Holds, then makes the stack.
func (self *testCloudHeldAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	self.creating <- struct{}{}
	<-self.goOn
	return self.testCloudAdapter.CreateStack(ctx, args)
}

// Holds, then deletes the stack.
func (self *testCloudHeldAdapter) Delete(ctx context.Context, stack *CloudStackResources) error {
	self.deleting <- struct{}{}
	<-self.goOn
	return self.testCloudAdapter.Delete(ctx, stack)
}

// Holds, then resizes the VM.
func (self *testCloudHeldAdapter) Resize(ctx context.Context, stack *CloudStackResources, machineType string, dataDiskGiB int64) error {
	self.resizing <- struct{}{}
	<-self.goOn
	return self.testCloudAdapter.Resize(ctx, stack, machineType, dataDiskGiB)
}

// A stack whose VM stands and whose create waits for the person's admission of it, on a device that reads it again over
// the held cloud.
func testCloudWaitingStack(t *testing.T) (*testCloudWizardWorld, *testCloudHeldAdapter, Id) {
	t.Helper()
	world := newTestCloudWizardWorld(t)
	created, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if err != nil || created.Pending != "admission" || created.Record.Resources == nil {
		t.Fatalf("the create: %+v, %v", created, err)
	}
	held := &testCloudHeldAdapter{testCloudAdapter: world.adapter, resizing: make(chan struct{}), goOn: make(chan struct{})}
	world.rebuild(t, held)
	return world, held, created.Record.StackId
}

// A stop, a start and a resize asked for while the stack's create goes on are refused and ask the cloud for nothing: the
// create boots the VM and writes the record itself. Once it only waits for the person, each is taken.
func TestCloudStopStartAndResizeWaitForTheStacksCreate(t *testing.T) {
	world, _, stackId := testCloudWaitingStack(t)
	var work func(context.Context)
	created, err := world.wizard.create(t.Context(), &CloudCreateParams{StackId: &stackId}, func(run func(context.Context)) bool {
		work = run
		return true
	})
	if err != nil || !created.Running || work == nil {
		t.Fatalf("the resumed create: %+v, %v", created, err)
	}
	stop := world.wizard.Stop(t.Context(), stackId)
	start := world.wizard.Start(t.Context(), stackId)
	if CloudErrorCode(stop) != CloudCodeConflict || CloudErrorCode(start) != CloudCodeConflict {
		t.Fatalf("while the stack's create ran: a stop %v, a start %v", stop, start)
	}
	// its cloud holds a resize for good, so the wizard must refuse it before it asks
	if _, resize := world.wizard.Resize(t.Context(), stackId, "cpu-4", 0); CloudErrorCode(resize) != CloudCodeConflict {
		t.Fatalf("a resize while the stack's create ran: %v", resize)
	}
	if asked := world.adapter.count("stop") + world.adapter.count("start") + world.adapter.count("resize"); asked != 0 {
		t.Fatalf("the cloud was asked %d times beside the running create", asked)
	}
	work(t.Context())
	status, err := world.wizard.Status(t.Context(), stackId)
	if err != nil || status.Running || status.Pending != "admission" {
		t.Fatalf("the create after the refusals: %+v, %v", status, err)
	}
	if err := errors.Join(world.wizard.Stop(t.Context(), stackId), world.wizard.Start(t.Context(), stackId)); err != nil {
		t.Fatalf("a stop and a start while the create waits for the person: %v", err)
	}
}

// While a stack's VM is being resized, neither its create nor another act on it begins; the resize ends with its record
// written, and each is then taken.
func TestCloudResizeHoldsTheStack(t *testing.T) {
	world, held, stackId := testCloudWaitingStack(t)
	resume := &CloudCreateParams{StackId: &stackId}
	scheduled := 0
	launch := func(func(context.Context)) bool {
		scheduled += 1
		return true
	}
	resized := make(chan error, 1)
	go func() {
		_, err := world.wizard.Resize(t.Context(), stackId, "cpu-4", 0)
		resized <- err
	}()
	<-held.resizing
	_, create := world.wizard.create(t.Context(), resume, launch)
	stop := world.wizard.Stop(t.Context(), stackId)
	start := world.wizard.Start(t.Context(), stackId)
	remove := world.wizard.Delete(t.Context(), stackId, false)
	held.goOn <- struct{}{}
	if err := <-resized; err != nil || world.record(t, stackId).Shape != "cpu-4" {
		t.Fatalf("the resize: %v, now %s", err, world.record(t, stackId).Shape)
	}
	for asked, err := range map[string]error{"create": create, "stop": stop, "start": start, "delete": remove} {
		if CloudErrorCode(err) != CloudCodeConflict {
			t.Errorf("a %s while the VM was being resized: %v", asked, err)
		}
	}
	if scheduled != 0 {
		t.Errorf("%d creates were scheduled beside the resize", scheduled)
	}
	if err := world.wizard.Start(t.Context(), stackId); err != nil {
		t.Errorf("the start once the resize ended: %v", err)
	}
	if created, err := world.wizard.create(t.Context(), resume, launch); err != nil || !created.Running || scheduled != 1 {
		t.Errorf("the create once the resize ended: %+v, %v", created, err)
	}
}

// A delete confirmed while the stack's create asks the cloud for its VM is refused and leaves the record, which then
// names the VM, so a delete once the create stopped takes both. While that delete runs, neither a create nor a second
// delete of the stack begins.
func TestCloudDeleteWaitsForTheStacksCreate(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	held := &testCloudHeldAdapter{
		testCloudAdapter: world.adapter, creating: make(chan struct{}), deleting: make(chan struct{}), goOn: make(chan struct{}),
	}
	world.rebuild(t, held)
	stackId := NewId()
	params := testCloudCreateParams()
	params.NewStackId = &stackId
	stopped := make(chan struct{})
	launch := func(run func(context.Context)) bool {
		go func() {
			defer close(stopped)
			run(t.Context())
		}()
		return true
	}
	if created, err := world.wizard.create(t.Context(), params, launch); err != nil || !created.Running {
		t.Fatalf("the create: %+v, %v", created, err)
	}
	<-held.creating
	refused := world.wizard.Delete(t.Context(), stackId, false)
	held.goOn <- struct{}{}
	<-stopped
	if CloudErrorCode(refused) != CloudCodeConflict || world.adapter.count("delete") != 0 {
		t.Fatalf("a delete while the VM was being made: %v", refused)
	}
	status, err := world.wizard.Status(t.Context(), stackId)
	if err != nil || status.Pending != "admission" || status.Record.Resources == nil || len(world.adapter.stacks) != 1 {
		t.Fatalf("the create after a refused delete: %+v, %v", status, err)
	}

	deleted := make(chan error, 1)
	go func() {
		deleted <- world.wizard.Delete(t.Context(), stackId, false)
	}()
	<-held.deleting
	_, created := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId})
	again := world.wizard.Delete(t.Context(), stackId, false)
	held.goOn <- struct{}{}
	if err := <-deleted; err != nil {
		t.Fatalf("the delete once the create stopped: %v", err)
	}
	if CloudErrorCode(created) != CloudCodeConflict || CloudErrorCode(again) != CloudCodeConflict {
		t.Fatalf("while the stack was being deleted: a create %v, a delete %v", created, again)
	}
	if len(world.adapter.stacks) != 0 || world.record(t, stackId) != nil {
		t.Fatalf("left after the delete: %d stacks", len(world.adapter.stacks))
	}
	if err := world.wizard.Delete(t.Context(), stackId, false); CloudErrorCode(err) != CloudCodeUnknownStack {
		t.Fatalf("a delete of the deleted stack: %v", err)
	}
}

// While one stack's create runs, for as long as its VM takes to boot, the device still answers at once about another: a
// stack another device began is refused, a new one is recorded and waits for its turn, and a second resume of that one
// follows it. The turn reads the record again, and one whose owner stops leaves the turn to the next.
func TestCloudCreateAnswersBesideARunningCreate(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	waits := []func(context.Context){}
	launch := func(run func(context.Context)) bool {
		waits = append(waits, run)
		return true
	}
	create := func(stackId Id) (*CloudCreateResult, error) {
		params := testCloudCreateParams()
		params.NewStackId = &stackId
		return world.wizard.create(t.Context(), params, launch)
	}
	// another device's stack, before the one that runs
	elsewhere, second, third := NewId(), NewId(), NewId()
	world.network.selfId = world.store.laptop
	if _, err := create(elsewhere); err != nil {
		t.Fatal(err)
	}
	waits = nil
	world.rebuild(t, world.adapter)
	world.network.selfId = world.store.phone

	world.wizard.createGate <- struct{}{}
	if _, err := world.wizard.create(t.Context(), &CloudCreateParams{StackId: &elsewhere}, launch); CloudErrorCode(err) != CloudCodeInvalid || len(waits) != 0 {
		t.Fatalf("a resume of another device's stack beside a running create: %v, %d scheduled", err, len(waits))
	}
	for _, stackId := range []Id{second, third} {
		made, err := create(stackId)
		if err != nil || !made.Running || made.Record.StackId != stackId || world.record(t, stackId).Step != CloudStepNone {
			t.Fatalf("a new stack beside a running create: %+v, %v", made, err)
		}
	}
	again, err := world.wizard.create(t.Context(), &CloudCreateParams{StackId: &second}, launch)
	if err != nil || !again.Running || again.Record.StackId != second || len(waits) != 2 {
		t.Fatalf("a resume of the waiting stack: %+v, %v, %d scheduled", again, err, len(waits))
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	waits[1](stopped)
	if status, err := world.wizard.Status(t.Context(), third); err != nil || status.Running || status.Record.Step != CloudStepNone || world.minter.count() != 0 {
		t.Fatalf("the create whose owner stopped in the queue: %+v, %v", status, err)
	}
	ran := make(chan struct{})
	go func() {
		defer close(ran)
		waits[0](t.Context())
	}()
	<-world.wizard.createGate
	<-ran
	status, err := world.wizard.Status(t.Context(), second)
	if err != nil || status.Running || status.Pending != "admission" || status.Record.Step != CloudStepEvidence || len(world.wizard.createGate) != 0 {
		t.Fatalf("the create after its turn: %+v, %v", status, err)
	}
}

// Neither a malformed request nor a refused launch mints an invite. A transport failure never sends raw text
// through a status read.
func TestCloudCreateProgressRefusesBadRequests(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	first, second := NewId(), NewId()
	for _, params := range []*CloudCreateParams{
		{NewStackId: &Id{}},
		{NewStackId: &first, StackId: &second},
	} {
		if _, err := world.wizard.BeginCreate(t.Context(), params); CloudErrorCode(err) != CloudCodeInvalid {
			t.Fatalf("invalid stack ids: %v", err)
		}
	}
	params := testCloudCreateParams()
	params.NewStackId = &first
	if _, err := world.wizard.create(t.Context(), params, func(func(context.Context)) bool { return false }); !errors.Is(err, context.Canceled) {
		t.Fatalf("a closing owner: %v", err)
	}
	status, err := world.wizard.Status(t.Context(), first)
	if err != nil || status.Running || status.Record.Step != CloudStepNone || world.minter.count() != 0 {
		t.Fatalf("a step ran after shutdown: %+v, %v", status, err)
	}
	world.minter.failOnce = errors.New("transport detail with synthetic-canary")
	var run func(context.Context)
	_, err = world.wizard.create(t.Context(), &CloudCreateParams{StackId: &first}, func(next func(context.Context)) bool {
		run = next
		return true
	})
	if err != nil || run == nil {
		t.Fatalf("the stopped create could not resume: %v", err)
	}
	run(t.Context())
	status, err = world.wizard.Status(t.Context(), first)
	if err != nil || status.Running || status.Code != CloudCodeUnavailable || strings.Contains(status.Message, "synthetic-canary") {
		t.Fatalf("the failed step: %+v, %v", status, err)
	}
}

// Empty, valid and malformed inventory keys. Read only the credential namespace in stable id order.
func TestCloudCredentialStackIds(t *testing.T) {
	secrets := newGkmTestSecrets()
	store := NewCloudCredentialStore(secrets)
	if err := secrets.Put("cloud_key/other", []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if ids, err := store.StackIds(); err != nil || len(ids) != 0 {
		t.Fatalf("no credentials: %v, %v", ids, err)
	}
	first := Id{1}
	second := Id{2}
	for _, id := range []Id{second, first} {
		if err := store.Put(&CloudCredential{StackId: id, Cloud: CloudGcp}); err != nil {
			t.Fatal(err)
		}
	}
	if ids, err := store.StackIds(); err != nil || !slices.Equal(ids, []Id{first, second}) {
		t.Fatalf("both credentials: %v, %v", ids, err)
	}
	for _, name := range []string{cloudCredentialRecordPrefix + "other", cloudCredentialRecordName(Id{}), cloudCredentialRecordPrefix + strings.Repeat("A", 32)} {
		if err := secrets.Put(name, []byte("synthetic")); err != nil {
			t.Fatal(err)
		}
		if ids, err := store.StackIds(); !errors.Is(err, ErrCloudCredentialUnreadable) || len(ids) != 0 {
			t.Fatalf("an invalid key returned a stack: %v, %v", ids, err)
		}
		if err := secrets.Delete(name); err != nil {
			t.Fatal(err)
		}
	}
}
