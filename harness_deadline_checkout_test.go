//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind

// Scripted container results exercise the registered tool and real plan
// gates. The fixture never starts a shell.
package sidecar

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// One synchronous scripted process per invocation, owned by the test loop.
type testDeadlineCheckout struct {
	tree             string
	changedTest      bool
	originalFails    bool
	writesDuringTest bool
	testCalls        int
	// The one file a later item added, extra.json unless set.
	added string
	// The copy holding the original tests, while there is one.
	original string
	// The copies in the container when the run begins.
	left     []string
	commands []string
	dirs     []string
}

// Emulate Git object receipts, test execution and one new-file change.
func (self *testDeadlineCheckout) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	command := spec.Argv[len(spec.Argv)-1]
	self.commands = append(self.commands, command)
	self.dirs = append(self.dirs, spec.Dir)
	process := &testHarnessBashProcess{exited: make(chan struct{})}
	status := 0
	added := self.added
	if added == "" {
		added = "extra.json"
	}
	switch {
	case command == "make test":
		if spec.Argv[1] != "-n" {
			self.testCalls++
			if self.writesDuringTest {
				self.tree = strings.Repeat("b", 40)
			}
			if self.originalFails && spec.Dir == self.original {
				status = 1
			}
		}
	case !strings.HasPrefix(command, harnessCheckoutStart):
		status = 1
	case strings.Contains(command, "Original checks"):
		fmt.Fprintln(spec.Stdout, strings.Repeat("a", 40))
		fmt.Fprintln(spec.Stdout, strings.Repeat("d", 40))
	case strings.Contains(command, "g update-ref") || strings.Contains(command, "/workspace update-ref"):
		fmt.Fprintln(spec.Stdout, strings.Repeat("e", 40))
	case strings.Contains(command, "g write-tree"):
		fmt.Fprintln(spec.Stdout, self.tree)
	case strings.Contains(command, "--diff-filter=a"):
		if !strings.Contains(command, harnessCheckoutTests) {
			status = 1
		}
		fmt.Fprintln(spec.Stdout, map[bool]int{false: 0, true: 1}[self.changedTest])
	case strings.Contains(command, "--diff-filter=A"):
		fmt.Fprintln(spec.Stdout, 0)
	case strings.Contains(command, "g checkout-index "):
		_, rest, _ := strings.Cut(command, " directory=")
		self.original, _, _ = strings.Cut(rest, "\n")
	case strings.Contains(command, "--name-status -z"):
		fmt.Fprint(spec.Stdout, "A\x00"+added+"\x00")
	case strings.Contains(command, "--raw "):
		fmt.Fprintln(spec.Stdout, ":000000 100644 0000000 ddddddd A\t"+added)
	case strings.HasSuffix(command, harnessCopyList):
		for _, left := range self.left {
			fmt.Fprintln(spec.Stdout, left)
		}
	case strings.Contains(command, "g clone ") || strings.Contains(command, "rm -rf -- /tmp/ur-"):
	default:
		status = 1
	}
	process.exit(status)
	return process, nil
}

// A first pass cannot borrow a success from a replaced test, or save
// different bytes from those that were checked.
func TestHarnessDeadlineCheckoutOriginalGate(t *testing.T) {
	container := &testDeadlineCheckout{tree: strings.Repeat("c", 40), changedTest: true}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		harnessToolBash:   harnessToolSpecs[harnessToolBash],
	}, &HarnessArgs{Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.enclaveDir = harnessAttemptSource
	agent.spec.Test = "make test"
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.startAmplifier()
	ctx := t.Context()
	if err := agent.freezeCheckout(ctx); err != nil || agent.delivery.checkout == nil {
		t.Fatalf("initial checkout: %v", err)
	}
	// The changed copy passes, and so does the original at first. The delivery
	// takes both, and the original alone can refuse it.
	if checks := agent.deliveryChecks(ctx, ""); checks.status != "passed" || !strings.HasSuffix(checks.detail, "the original tests pass") || container.testCalls != 2 {
		t.Fatalf("refused original tests that pass %+v", checks)
	}
	copied := container.original
	if !harnessCheckoutTemporary().MatchString(copied) || agent.enclaveDir != harnessAttemptSource || !strings.HasSuffix(container.commands[len(container.commands)-2], "rm -rf -- "+copied) {
		t.Fatalf("the original tests' copy was not removed: %q", copied)
	}
	container.originalFails = true
	if checks := agent.deliveryChecks(ctx, ""); checks.status != "failed" || !strings.Contains(checks.detail, "The original tests fail") {
		t.Fatalf("accepted changed test %+v", checks)
	}
	refused := container.original
	container.changedTest, container.testCalls = false, 0
	container.writesDuringTest = true
	if checks := agent.deliveryChecks(ctx, ""); checks.status != "failed" || container.testCalls != 1 {
		t.Fatalf("accepted changing output %+v", checks)
	}
	container.writesDuringTest = false
	if checks := agent.deliveryChecks(ctx, ""); checks.status != "passed" || container.testCalls != 2 {
		t.Fatalf("stable tree refused %+v", checks)
	}
	c := agent.delivery.checkout
	branch := agent.passBranch("first")
	if _, err := agent.checkpointOutputs(ctx, branch, nil); err != nil || c.candidate != strings.Repeat("e", 40) {
		t.Fatalf("branch %q, commit %q: %v", branch, c.candidate, err)
	}
	c.parent = c.candidate
	if err := agent.openLaterWorkspace(ctx); err != nil || c.directory == "" || c.directory != agent.enclaveDir {
		t.Fatalf("later checkout %q, %v", c.directory, err)
	}
	candidate := c.directory
	agent.delivery.laterStep = AgentWorkStep{Makes: []string{"extra.json"}}
	if checks := agent.deliveryChecks(ctx, ""); checks.status != "passed" || !agent.checkoutSlice(ctx) {
		t.Fatalf("new verified file: %+v", checks)
	}
	agent.delivery.laterStep.Makes = []string{"unrelated.json"}
	if agent.checkoutSlice(ctx) {
		t.Fatal("admitted unrelated file")
	}
	// an added test counts beside the originals and is kept, unless its name can't be a command's word
	for _, each := range []struct {
		name string
		kept bool
	}{
		{name: "auth/logout_test.go", kept: true},
		{name: "auth/it's_test.go", kept: false},
	} {
		container.added = each.name
		agent.delivery.laterStep.Makes = []string{each.name}
		if kept := agent.checkoutSlice(ctx); kept != each.kept {
			t.Fatalf("the added test %s: kept %t, want %t", each.name, kept, each.kept)
		}
	}
	container.added = ""
	agent.closeCheckout(ctx)
	if agent.enclaveDir != harnessAttemptSource || !strings.Contains(container.commands[len(container.commands)-1], "rm -rf -- "+candidate) {
		t.Fatal("checkout not restored")
	}
	before := len(container.commands)
	if _, err := agent.commitCheckout(ctx, "ur/unsafe/first; echo injected"); err == nil || len(container.commands) != before {
		t.Fatal("non-generated ref reached the container")
	}
	for _, dir := range container.dirs {
		if dir != harnessAttemptSource && dir != candidate && dir != copied && dir != refused {
			t.Fatalf("unexpected directory %q", dir)
		}
	}
}

// DUE-5. The item still open at the deadline is put aside on its own branch, however busy its host is. The run's limit has
// passed by then, and ends every wait but this one's.
func TestHarnessDeadlineCheckoutPutsOpenItemAside(t *testing.T) {
	container := &testDeadlineCheckout{tree: strings.Repeat("c", 40)}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		harnessToolBash:   harnessToolSpecs[harnessToolBash],
	}, &HarnessArgs{Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.enclaveDir = harnessAttemptSource
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.startAmplifier()
	if err := agent.freezeCheckout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := agent.openLaterWorkspace(t.Context()); err != nil {
		t.Fatal(err)
	}
	copied := agent.delivery.checkout.directory
	agent.delivery.laterActive = 1
	world.clock.Advance(2 * time.Hour)
	sample := testHarnessHostSample(world.clock, NewId())
	sample.Load = 1
	world.harness.hosts = testHarnessHostPool(t, world.clock, &sample).hosts
	if reading := agent.deadlineSnapshot(world.clock.Now()); reading.Phase != "stop" {
		t.Fatalf("the run's deadline has not passed: %+v", reading)
	}
	if err := agent.finishLater(t.Context(), "", true); err != nil {
		t.Fatalf("put the open item aside: %v", err)
	}
	results := agent.delivery.results
	if len(results) != 1 || results[0].Stage != "tried, not kept" || results[0].Checks != "failed" || results[0].Checkpoint == "" || !strings.Contains(results[0].Branch, "/tried/") {
		t.Fatalf("the open item came to %+v", results)
	}
	if last := container.commands[len(container.commands)-1]; copied == "" || !strings.HasSuffix(last, "rm -rf -- "+copied) || agent.enclaveDir != harnessAttemptSource {
		t.Fatalf("the item's copy %q was left behind after %q", copied, last)
	}
}

// Git output cannot insert a revision expression or a shell token. An
// ordinary local profile cannot borrow a container tool.
func TestHarnessDeadlineCheckoutRejectsAuthority(t *testing.T) {
	for _, raw := range []string{"", strings.Repeat("0", 40), strings.Repeat("f", 39) + ";", strings.Repeat("a", 40) + "\nextra"} {
		if _, err := harnessCheckoutOid(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.delivery.checkout = &harnessDeadlineCheckout{}
	agent.enclaveDir = harnessAttemptSource
	if _, err := agent.checkoutCommand(t.Context(), "g write-tree"); err == nil {
		t.Fatal("local shell was reachable")
	}
}

// An enclave run whose question the person answers after its time was up is held to the tree it started with, on a new
// clock: its first pass can pass, and a test it changed before it asked is run as it stood.
func TestHarnessDeadlineCheckoutAnsweredLate(t *testing.T) {
	container := &testDeadlineCheckout{tree: strings.Repeat("c", 40)}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		harnessToolBash:   harnessToolSpecs[harnessToolBash],
	}, &HarnessArgs{Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.enclaveDir = harnessAttemptSource
	agent.spec.Test = "make test"
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.startAmplifier()
	if err := agent.freezeCheckout(t.Context()); err != nil {
		t.Fatal(err)
	}
	pinned := *agent.delivery.checkout
	agent.delivery.checkout.verified = strings.Repeat("c", 40)
	world.clock.Advance(48 * time.Hour)
	answer := &harnessInput{requested: world.clock.Now(), wake: true, person: true}
	agent.startDeadline(answer)
	if c := agent.delivery.checkout; c == nil || *c != pinned || agent.deadlineSnapshot(world.clock.Now()).Phase == "stop" {
		t.Fatalf("the answered run is held to %+v, want %+v", c, pinned)
	}
	if checks := agent.deliveryChecks(t.Context(), ""); checks.status != "passed" {
		t.Fatalf("the answered run's work came to %+v", checks)
	}
	container.changedTest, container.originalFails = true, true
	if checks := agent.deliveryChecks(t.Context(), ""); checks.status != "failed" || !strings.Contains(checks.detail, "The original tests fail") {
		t.Fatalf("the answered run's changed test came to %+v", checks)
	}
}
