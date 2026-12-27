//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// A making that was cut off: where it was going is on its record before the cloud is asked to make anything, so it is
// listed and deleted whatever part of it stands, and it leaves the record only once the cloud, or where the cloud can't
// be asked the person, says that nothing is there.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// The wizard's test cloud, with a look at the world from within its making.
type testCloudCutOffAdapter struct {
	*testCloudAdapter
	// once the stack is made, before its answer: what it answers instead, nil for the answer
	made func() error
}

func (self *testCloudCutOffAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	resources, err := self.testCloudAdapter.CreateStack(ctx, args)
	if err == nil && self.made != nil {
		err = self.made()
	}
	return resources, err
}

// The wizard's test cloud with its stacks made by the person in a console.
type testCloudConsoleAdapter struct {
	*testCloudAdapter
	// as the page is made
	begun func()
}

func (self *testCloudConsoleAdapter) BeginConsoleCreate(ctx context.Context, args *CloudCreateArgs) (*CloudSignInStart, error) {
	if err := self.call("console_create"); err != nil {
		return nil, err
	}
	if self.begun != nil {
		self.begun()
	}
	return self.BeginSignIn(ctx, &CloudSignInBeginArgs{Cloud: self.cloud, StackId: args.StackId})
}

// The one stack listed, and that the first page's list names it just where it is unfinished.
func (self *testCloudWizardWorld) listed(t *testing.T) *CloudStackStatus {
	t.Helper()
	stacks, err := self.wizard.Stacks(t.Context())
	if err != nil || len(stacks) != 1 {
		t.Fatalf("%d stacks listed: %v", len(stacks), err)
	}
	unfinished, err := self.wizard.UnfinishedStacks(t.Context())
	if err != nil || (len(unfinished) == 1) != stacks[0].Unfinished || 1 < len(unfinished) {
		t.Fatalf("%d unfinished beside %+v: %v", len(unfinished), stacks[0], err)
	}
	return stacks[0]
}

// The record as it stands, to compare.
func (self *testCloudWizardWorld) recordText(t *testing.T, stackId Id) string {
	t.Helper()
	data, err := json.Marshal(self.record(t, stackId))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Another tab, or the same app started again, sees the making while its answer is still out: listed as being made and
// not to be deleted, then, once no making can run any more, as unfinished with its place. A delete goes by that place and
// takes the record with it, and the run that comes back late writes nothing.
func TestCloudMakingKeepsItsPlaceBeforeTheCloudAnswers(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	adapter := &testCloudCutOffAdapter{testCloudAdapter: world.adapter}
	world.rebuild(t, adapter)
	first := world.wizard
	adapter.made = func() error {
		world.rebuild(t, adapter)
		stackId := world.onlyStackId(t)
		record := world.record(t, stackId)
		if record.Planned == nil || record.Resources != nil || record.Planned.Account != "synthetic-project" || record.Planned.Region != "us-central1" ||
			record.Planned.Names[CloudNameInstance] == "" {
			t.Fatalf("the record while the cloud makes the stack: %+v", record)
		}
		if status := world.listed(t); status.Unfinished || status.Left != nil || status.Code != "" {
			t.Fatalf("a stack that is being made: %+v", status)
		}
		for name, remove := range map[string]func(context.Context, Id, bool) error{"delete": world.wizard.Delete, "delete removed": world.wizard.DeleteRemoved} {
			if err := remove(t.Context(), stackId, false); CloudErrorCode(err) != CloudCodeConflict || world.adapter.count("delete") != 0 {
				t.Fatalf("%s while it is being made: %v", name, err)
			}
		}
		world.clock.now = world.clock.now.Add(world.settings.StepTimeout)
		status := world.listed(t)
		if left := status.Left; !status.Unfinished || status.Vm != nil || left == nil || left.Account != "synthetic-project" || left.Region != "us-central1" ||
			left.Vm == "" || left.Disk == "" {
			t.Fatalf("a stack whose making was cut off: %+v", status)
		}
		if !strings.Contains(status.Message, "goes on charging you") || strings.Contains(status.Message, "synthetic-project") {
			t.Fatalf("what it says: %q", status.Message)
		}
		if err := world.wizard.Delete(t.Context(), stackId, false); err != nil {
			t.Fatal(err)
		}
		if len(world.adapter.stacks) != 0 || world.record(t, stackId) != nil {
			t.Fatal("the delete left the stack or its record")
		}
		return errors.New("the connection was lost")
	}
	if _, err := first.Create(t.Context(), testCloudCreateParams()); err == nil {
		t.Fatal("a create whose answer was lost went through")
	}
	if stacks, err := world.wizard.Stacks(t.Context()); err != nil || len(stacks) != 0 {
		t.Fatalf("%d stacks after the late answer: %v", len(stacks), err)
	}
}

// A create that goes on signed in to another project says so, and asks the cloud nothing, mints no invite and leaves the
// record as it was; signed in to its own project again it goes on.
func TestCloudCutOffMakingIsNotLookedForInAnotherProject(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.adapter.loseCreateAnswer = errors.New("the connection was lost")
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err == nil {
		t.Fatal("a create whose answer was lost went through")
	}
	stackId := world.onlyStackId(t)
	before, finds, creates, invites := world.recordText(t, stackId), world.adapter.count("find"), world.adapter.count("create"), world.minter.count()
	world.rebuild(t, world.adapter)
	world.adapter.account = "another-project"
	again := &CloudCreateParams{StackId: &stackId}
	_, err := world.wizard.Create(t.Context(), again)
	if CloudErrorCode(err) != CloudCodeOtherAccount || strings.Contains(err.Error(), "-project") {
		t.Fatalf("a create in another project: %v", err)
	}
	if world.recordText(t, stackId) != before || world.adapter.count("find") != finds || world.adapter.count("create") != creates || world.minter.count() != invites {
		t.Fatalf("it changed something: %s", world.recordText(t, stackId))
	}
	if !world.listed(t).Unfinished {
		t.Fatal("it is listed no longer")
	}
	world.adapter.account = ""
	if _, err := world.wizard.Create(t.Context(), again); err != nil {
		t.Fatal(err)
	}
	if record := world.record(t, stackId); record.Planned != nil || record.Resources == nil || record.MakingUntilMs != 0 || world.adapter.count("create") != creates {
		t.Fatalf("the finished stack: %+v", record)
	}
}

// Only the cloud's own word takes an unfinished stack's record away: not a cloud that can't be reached, and not one that
// doesn't let this device look. Of the latter the person may say that nothing is there; a finished stack's record stays
// even then.
func TestCloudUnfinishedStackStaysUntilItIsSurelyGone(t *testing.T) {
	unreached := errors.New("no route to the cloud")
	for _, test := range []struct {
		name     string
		finished bool
		removed  bool
		answer   error
		deleted  bool
	}{
		{name: "not reached", answer: unreached},
		{name: "not reached, removed by the person's word", answer: unreached, removed: true},
		{name: "not signed in", answer: cloudRefusal(CloudCodeSignIn, "synthetic")},
		{name: "not signed in, removed by the person's word", answer: cloudRefusal(CloudCodeSignIn, "synthetic"), removed: true, deleted: true},
		{name: "refused for its state, removed by the person's word", answer: cloudRefusal(CloudCodeConflict, "synthetic"), removed: true},
		{name: "a finished one, not signed in", finished: true, answer: cloudRefusal(CloudCodeSignIn, "synthetic"), removed: true},
		{name: "answered", deleted: true},
	} {
		world := newTestCloudWizardWorld(t)
		if !test.finished {
			world.adapter.loseCreateAnswer = errors.New("the connection was lost")
		}
		if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); (err == nil) != test.finished {
			t.Fatalf("%s: %v", test.name, err)
		}
		stackId := world.onlyStackId(t)
		if test.answer != nil {
			world.adapter.failOnce["delete"] = test.answer
		}
		remove := world.wizard.Delete
		if test.removed {
			remove = world.wizard.DeleteRemoved
		}
		err := remove(t.Context(), stackId, false)
		if (err == nil) != test.deleted || (world.record(t, stackId) == nil) != test.deleted || CloudErrorCode(err) != CloudErrorCode(test.answer) && !test.deleted {
			t.Errorf("%s: %v, its record %+v", test.name, err, world.record(t, stackId))
		}
		if err != nil && strings.Contains(err.Error(), "synthetic-project") {
			t.Errorf("%s: the refusal names the project: %v", test.name, err)
		}
		if refused := CloudErrorCode(err) != ""; refused && !test.finished && !strings.Contains(err.Error(), "goes on charging you") {
			t.Errorf("%s: it doesn't say what stays: %v", test.name, err)
		}
	}
}

// A console's page that the person was given may have been approved whatever became of the create: its stack is on record
// before the page is theirs, unfinished once the page lapsed or this process ended, and goes only by an answer of the
// cloud or by the person's word. Without the record there is no page.
func TestCloudConsoleMakingIsNotDroppedWithoutALook(t *testing.T) {
	signIn := cloudRefusal(CloudCodeSignIn, "synthetic")
	// ur's daemon has a runner for its creates, and its caller waits all the same where it gave no id
	runner := func(run func(context.Context)) bool {
		t.Error("a create without an id didn't wait for its result")
		return false
	}
	for _, c := range []struct {
		restarted bool
		launch    func(run func(context.Context)) bool
	}{{}, {restarted: true}, {launch: runner}} {
		restarted := c.restarted
		world := newTestCloudWizardWorld(t)
		adapter := &testCloudConsoleAdapter{testCloudAdapter: world.adapter}
		world.rebuild(t, adapter)
		result, err := world.wizard.create(t.Context(), testCloudCreateParams(), c.launch)
		if err != nil || result.Pending != CloudPendingSignIn || result.SignIn == nil || result.Record.Planned == nil {
			t.Fatalf("%+v, %v", result, err)
		}
		stackId := result.Record.StackId
		if world.listed(t).Unfinished {
			t.Fatal("unfinished while its page waits for the person")
		}
		if restarted {
			world.rebuild(t, adapter)
		} else {
			world.clock.now = world.clock.now.Add(world.settings.SignInLifetime)
		}
		if status := world.listed(t); !status.Unfinished || status.Left == nil {
			t.Fatalf("restarted %t: %+v", restarted, status)
		}
		for _, answer := range []error{signIn, errors.New("no route to the cloud")} {
			world.adapter.failOnce["delete"] = answer
			if err := world.wizard.Delete(t.Context(), stackId, false); err == nil || world.record(t, stackId) == nil {
				t.Fatalf("restarted %t: dropped without a look: %v", restarted, err)
			}
		}
		world.adapter.failOnce["delete"] = signIn
		if err := world.wizard.DeleteRemoved(t.Context(), stackId, false); err != nil || world.record(t, stackId) != nil {
			t.Fatalf("restarted %t: by the person's word: %v", restarted, err)
		}
	}

	world := newTestCloudWizardWorld(t)
	unwritten := errors.New("evs is away")
	world.rebuild(t, &testCloudConsoleAdapter{testCloudAdapter: world.adapter, begun: func() { world.store.vault.writeErr = unwritten }})
	result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if !errors.Is(err, unwritten) || result != nil && (result.SignIn != nil || result.Pending != "") {
		t.Fatalf("a page for a stack that is on no record: %+v, %v", result, err)
	}
}

// What a failed create left is told of at once, also by a daemon whose caller waited for the result and goes away with it.
func TestCloudFailedCreateIsToldOfAtOnce(t *testing.T) {
	for _, launch := range []func(run func(context.Context)) bool{nil, func(func(context.Context)) bool { return false }} {
		world := newTestCloudWizardWorld(t)
		world.adapter.failOnce["create"] = errors.New("the answer was lost")
		if _, err := world.wizard.create(t.Context(), testCloudCreateParams(), launch); err == nil {
			t.Fatal("the failure was lost")
		}
		if status := world.listed(t); !status.Unfinished || status.Left == nil || !strings.Contains(status.Message, "charging") {
			t.Fatalf("with a runner %t: %+v", launch != nil, status)
		}
	}
}

// A create that stopped before the cloud was asked for anything leaves a record that goes without any cloud.
func TestCloudMakingThatNeverBeganIsDeletedWithoutACloud(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.adapter.failOnce["plan_stack"] = cloudRefusal(CloudCodeSignIn, "synthetic")
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatal(err)
	}
	world.rebuild(t, world.adapter)
	status := world.listed(t)
	if !status.Unfinished || status.Left != nil || strings.Contains(status.Message, "charging") {
		t.Fatalf("it is listed as %+v", status)
	}
	if err := world.wizard.Delete(t.Context(), status.StackId, false); err != nil || world.adapter.count("delete") != 0 || world.record(t, status.StackId) != nil {
		t.Fatalf("the delete: %v, %d calls", err, world.adapter.count("delete"))
	}
}

// Another of the member's devices lists what was cut off once the one that began it can't be at it any more, and may sign
// in to look and delete; nothing of it goes into the stack, and nothing is kept.
func TestCloudCutOffMakingOfAnotherDevice(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	stackId := testConfigId("the laptop's half-made stack")
	record := testCloudStackRecord(stackId, world.store.laptop)
	record.InviteExpiresMs = world.clock.now.Add(world.settings.InviteLifetime).UnixMilli()
	record.Planned = &CloudStackResources{StackId: stackId, Cloud: CloudGcp, Account: "synthetic-project", Region: record.Region,
		Names: map[string]string{CloudNameInstance: "ur-half-made", CloudNameDisk: "ur-half-made-data"}}
	data, err := marshalCloudStackRecord(record, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.store.vault.put(CloudStackPath(stackId), world.store.laptop, data)
	if stacks, err := world.wizard.Stacks(t.Context()); err != nil || len(stacks) != 0 {
		t.Fatalf("%d stacks while the laptop may be at it: %v", len(stacks), err)
	}
	world.clock.now = world.clock.now.Add(world.settings.InviteLifetime)
	if status := world.listed(t); !status.Unfinished || status.StackId != stackId || status.Left == nil || status.Left.Disk != "ur-half-made-data" {
		t.Fatalf("%+v", status)
	}
	start, err := world.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{StackId: stackId})
	if err != nil || start.Cloud != CloudGcp {
		t.Fatalf("a sign-in by the stack's id alone: %+v, %v", start, err)
	}
	if _, err := world.wizard.SignInEnd(t.Context(), start.SignInId, "approved"); err != nil {
		t.Fatal(err)
	}
	if err := world.wizard.Delete(t.Context(), stackId, false); err != nil || world.adapter.count("delete") != 1 || world.record(t, stackId) != nil {
		t.Fatalf("the delete: %v", err)
	}
}

// A record's plan is for its own stack, cloud and region, and stands only until the stack's resources are known; a time
// that no making could end at counts for none.
func TestCloudStackRecordChecksItsPlan(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	stackId := NewId()
	planned := func() *CloudStackResources {
		return &CloudStackResources{StackId: stackId, Cloud: CloudGcp, Account: "synthetic-project", Region: "us-central1", Names: map[string]string{}}
	}
	for name, change := range map[string]func(record *CloudStackRecord){
		"another stack's": func(record *CloudStackRecord) { record.Planned.StackId = NewId() },
		"another cloud's": func(record *CloudStackRecord) { record.Planned.Cloud = CloudAws },
		"another region":  func(record *CloudStackRecord) { record.Planned.Region = "us-east4" },
		"finished":        func(record *CloudStackRecord) { record.Resources = planned() },
		"a negative time": func(record *CloudStackRecord) { record.MakingUntilMs = -1 },
	} {
		record := testCloudStackRecord(stackId, world.store.phone)
		record.Planned = planned()
		if err := record.check(stackId, world.settings); err != nil {
			t.Fatal(err)
		}
		if change(record); !errors.Is(record.check(stackId, world.settings), ErrCloudStackUnreadable) {
			t.Errorf("%s: taken", name)
		}
	}
	for left, making := range map[time.Duration]bool{-time.Second: false, 0: false, time.Second: true, world.settings.StepTimeout: true, 24 * time.Hour: false} {
		record := &CloudStackRecord{MakingUntilMs: world.clock.now.Add(left).UnixMilli()}
		if world.wizard.isMaking(record) != making {
			t.Errorf("%s left: making %v", left, !making)
		}
	}
}

// The wizard's test cloud, which holds a person's sign-in for its setups.
type testCloudSetupAdapter struct {
	*testCloudAdapter
	createErr error
	left      []Id
}

func (self *testCloudSetupAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	if self.createErr != nil {
		return nil, self.createErr
	}
	return self.testCloudAdapter.CreateStack(ctx, args)
}

func (self *testCloudSetupAdapter) LeaveSetup(stackId Id) {
	self.left = append(self.left, stackId)
}

// A making that fails lets go of the person's sign-in, one that goes through or waits doesn't.
func TestCloudFailedMakingLeavesItsSetup(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	adapter := &testCloudSetupAdapter{testCloudAdapter: world.adapter, createErr: cloudRefusal(CloudCodeNotOffered, "synthetic quota")}
	world.rebuild(t, adapter)
	result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if CloudErrorCode(err) != CloudCodeNotOffered || len(adapter.left) != 1 || adapter.left[0] != result.Record.StackId {
		t.Fatalf("a failed making: %v, left %v", err, adapter.left)
	}
	adapter.createErr = nil
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &result.Record.StackId}); err != nil || len(adapter.left) != 1 {
		t.Fatalf("a making that goes on: %v, left %v", err, adapter.left)
	}
}
