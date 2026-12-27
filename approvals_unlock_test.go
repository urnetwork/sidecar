//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Approving with the computer's unlock in an app that runs its Sidecar without a daemon (approvals_unlock.go; owner decision
// 1269), over a fake unlock: one yes for one request, one desk for every Sidecar of the app, and nobody but the app's page.

package sidecar

import (
	"context"
	"errors"
	"go/ast"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An open Sidecar of an app, with no daemon beside it.
func newTestAppSidecar(t *testing.T) *Sidecar {
	t.Helper()
	core, instance, _ := newIdentityTestSidecar(t)
	core.instance = instance
	return core
}

// Asks core, as the app's page does, over approver.
func testAppUnlock(ctx context.Context, core *Sidecar, approver *testUnlockApprover, desk *PersonUnlockDesk) chan testApprovalsUnlockAnswer {
	answers := make(chan testApprovalsUnlockAnswer, 1)
	params := &DaemonApprovalsUnlockParams{ApprovalId: approver.asked.ApprovalId, Review: approver.asked.Review}
	go func() {
		reply, err := core.approveWithUnlock(ctx, approver, desk, nil, params)
		answers <- testApprovalsUnlockAnswer{reply: reply, err: err}
	}()
	return answers
}

// The prompt says what ur daemon's says, a yes approves the one request, and a lock or a page that closes takes the prompt
// back and approves nothing. What a person turned down on one Sidecar counts on the next.
func TestAnAppApprovesWithTheUnlockWithoutADaemon(t *testing.T) {
	world := newTestApprovalsUnlockWorld(t)
	approver, desk := world.approver, world.desk
	core := newTestAppSidecar(t)

	answers := testAppUnlock(t.Context(), core, approver, desk)
	shown := world.prompt()
	if shown.Purpose != PersonUnlockApprove || shown.Act != approver.asked.Act || shown.Code != approver.asked.Code || !strings.Contains(shown.Words(), approver.asked.Code) {
		t.Errorf("the prompt: %+v", shown.PersonUnlockPrompt)
	}
	if _, approved := approver.counts(); approved != 0 {
		t.Fatal("approved before the person answered")
	}
	shown.answer <- nil
	if answer := world.answer("a yes", answers); answer.err != nil || !answer.reply.Approved || answer.reply.Refused != "" {
		t.Fatalf("a yes: %+v, %v", answer.reply, answer.err)
	}
	if _, approved := approver.counts(); approved != 1 {
		t.Fatalf("%d approvals of one yes", approved)
	}

	pageCtx, closePage := context.WithCancel(t.Context())
	answers = testAppUnlock(pageCtx, core, approver, desk)
	world.prompt()
	gone := world.standing()
	closePage()
	world.refused("a page that closed", answers, PersonUnlockEnded)
	testUnlockPromptGone(t, gone)

	answers = testAppUnlock(t.Context(), core, approver, desk)
	world.prompt()
	gone = world.standing()
	core.instance.Lock()
	world.refused("a lock", answers, PersonUnlockEnded)
	testUnlockPromptGone(t, gone)
	world.refused("asked while locked", testAppUnlock(t.Context(), core, approver, desk), PersonUnlockEnded)

	for i := range DefaultPersonUnlockSettings().DeclineMaxCount {
		// each on a Sidecar of its own, as an app that closed and opened again has
		answers = testAppUnlock(t.Context(), newTestAppSidecar(t), approver, desk)
		world.prompt().answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		world.refused("turned down", answers, PersonUnlockDeclined)
		if _, approved := approver.counts(); approved != 1 {
			t.Fatalf("approved though the person said no, the time %d", i+1)
		}
	}
	world.refused("after three of them", testAppUnlock(t.Context(), newTestAppSidecar(t), approver, desk), PersonUnlockTooMany)
	world.untouched("at the end", 1)
}

// What asks for nothing: a program that acts as itself, params that name a network or no request, and a computer without
// an unlock.
func TestAnAppsUnlockIsThePagesAlone(t *testing.T) {
	core := newTestAppSidecar(t)
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 16)}
	desk := NewPersonUnlockDesk(unlock, nil, nil)
	params := func() *DaemonApprovalsUnlockParams {
		return &DaemonApprovalsUnlockParams{ApprovalId: NewId(), Review: "the review of a synthetic request"}
	}
	if reply, err := core.ApproveWithUnlock(withSidecarProgramCaller(t.Context()), desk, params()); reply != nil || !errors.Is(err, ErrApprovalsUnlockPersonOnly) {
		t.Errorf("a program that acts as itself: %+v, %v", reply, err)
	}
	named, bare, unseen := params(), params(), params()
	named.Network, bare.ApprovalId, unseen.Review = "acme", Id{}, ""
	for name, params := range map[string]*DaemonApprovalsUnlockParams{"none": nil, "a network": named, "no request": bare, "no review": unseen} {
		if reply, err := core.ApproveWithUnlock(t.Context(), desk, params); reply != nil || !errors.Is(err, ErrApprovalsUnlockInvalid) {
			t.Errorf("params with %s: %+v, %v", name, reply, err)
		}
	}
	if reply, err := core.ApproveWithUnlock(t.Context(), nil, params()); err != nil || reply == nil || reply.Approved || reply.Refused != PersonUnlockUnsupported {
		t.Errorf("no desk: %+v, %v", reply, err)
	}
	if len(unlock.prompts) != 0 {
		t.Errorf("%d prompts opened", len(unlock.prompts))
	}
}

// Nothing but the app's page asks for the unlock and the key inside its process: in the core only the files that make them
// name them, and neither ur, whose daemon has a method that judges its caller, nor what an agent's tools are built of does.
func TestNothingButTheAppNamesItsUnlock(t *testing.T) {
	nameFiles := map[string][]string{
		"ApproveWithUnlock":       {"approvals_unlock.go"},
		"ApproveWithUnlockAndKey": {"approvals_unlock.go"},
		"ApproveUnlocked":         {"approvals_unlock.go", "record_approval_unlock.go"},
		"ApproveKeyed":            {"approvals_unlock.go", "record_approval_key.go"},
	}
	foundNames := map[string]bool{}
	for goFile, file := range parseRootFiles(t) {
		ast.Inspect(file, func(node ast.Node) bool {
			ident, ok := node.(*ast.Ident)
			if !ok {
				return true
			}
			for name, files := range nameFiles {
				if strings.EqualFold(ident.Name, name) {
					foundNames[name] = true
					if !slices.Contains(files, goFile) {
						t.Errorf("%s names %s", goFile, ident.Name)
					}
				}
			}
			return true
		})
	}
	if len(foundNames) != len(nameFiles) {
		t.Errorf("found %v of %v", foundNames, nameFiles)
	}
	named := regexp.MustCompile(`\bApprove(WithUnlock|WithUnlockAndKey|Unlocked|Keyed)\b`)
	readCount := 0
	for _, directory := range []string{"mcp", "cli"} {
		paths, err := filepath.Glob(filepath.Join(directory, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			// a test of theirs may stand in for the approver
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			readCount += 1
			if name := named.Find(text); name != nil {
				t.Errorf("%s names %s", path, name)
			}
		}
	}
	if readCount == 0 {
		t.Error("read no file of ur's or of the agents' tools")
	}
}

// The app's list says why the unlock approves a request not, before anybody tries, and what the network's rule takes
// instead. It says nothing of a request that the unlock approves, or that another device asked for.
func TestTheListSaysWhyNoUnlockApprovesARequest(t *testing.T) {
	const device, presence = "device", "presence"
	lasting := func(world *testUnlockWorld) *StoredCanonicalAction { return testKeyRepository(t, GitHostAskFirst) }
	once := func(world *testUnlockWorld) *StoredCanonicalAction { return testApproverDnsSet(t, "192.0.2.7") }
	for _, test := range []struct {
		name    string
		action  func(world *testUnlockWorld) *StoredCanonicalAction
		edit    func(world *testUnlockWorld)
		reason  PersonUnlockReason
		instead []string
	}{
		{name: "one act", action: once},
		{name: "what lasts", action: lasting, reason: ApprovalsUnlockNotSingle, instead: []string{device, presence}},
		{name: "a policy without the unlock", action: once, reason: ApprovalsUnlockPolicy, instead: []string{presence}, edit: func(world *testUnlockWorld) {
			world.states.rule.evidence = []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE}
		}},
		{name: "a policy nobody read", action: once, reason: ApprovalsUnlockPolicyUnread, edit: func(world *testUnlockWorld) { world.statesErr = errors.New("no policy reads") }},
	} {
		world := newTestUnlockWorld(t)
		if test.edit != nil {
			test.edit(world)
		}
		item := world.listed(world.remote, world.put(world.hostId, test.action(world), "a synthetic request").ApprovalId())
		if item.UnlockRefused != test.reason || !slices.Equal(item.Instead, test.instead) || (item.Channel == ApprovalChannelUnlock) != (test.reason == "") {
			t.Errorf("%s: %q, instead %v, on channel %d", test.name, item.UnlockRefused, item.Instead, item.Channel)
		}
		if other := world.listed(world.remote, world.put(world.requesterId, test.action(world), "another device's").ApprovalId()); other.UnlockRefused != "" || other.Instead != nil {
			t.Errorf("%s, asked by another device: %q, instead %v", test.name, other.UnlockRefused, other.Instead)
		}
	}
}
