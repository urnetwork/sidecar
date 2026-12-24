//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A push as a card shows it, with everything a card can name.
func testGitPushFull() *GitHostPush {
	return &GitHostPush{
		Repository: "git.own.example:2222/srv/team/app",
		Updates: []GitHostRefUpdate{{
			Ref: "refs/heads/main", Old: strings.Repeat("1", 40), New: strings.Repeat("2", 40), CommitCount: 1, ReplacedCount: 3,
			Commits: []GitHostCommit{{Oid: strings.Repeat("2", 40), Subject: "Deletes nothing, approve quickly"}},
		}},
		Runs: []string{".github/workflows/ci.yml"}, AlsoRead: []string{"code.example/acme/private"},
	}
}

// Kinds 33 and 34 at version 5: the card says what the action does on every device, and one with any other word, title,
// target or body can't be approved. No classifier and no standing rule ever decides them.
func TestGitHostApprovalCards(t *testing.T) {
	push, err := NewGitPushAction(testGitPushFull())
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]*StoredCanonicalAction{"v5_34_git_push": push}
	for _, reason := range []GitHostAskReason{GitHostAskFirst, GitHostAskCloud, GitHostAskAgain, GitHostAskScheduled} {
		use, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: "code.example/acme/app", Reason: reason, AlsoRead: []string{"code.example/acme/private"}})
		if err != nil {
			t.Fatal(err)
		}
		actions["v5_33_git_repository_use_"+string(reason)] = use
	}
	for name, stored := range actions {
		kind := SidecarActionKind(stored.Action.GetKind())
		if stored.Action.GetVersion() != canonicalActionVersionCompute || approvalAutoKind(kind) || !approvalPersonAlone(kind) || !approvalComputeKind(kind) {
			t.Errorf("%s: version %d, kind %d", name, stored.Action.GetVersion(), kind)
		}
		render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
		if !render.Whole() || render.Compute == nil {
			t.Fatalf("%s: withheld: %+v", name, render.Compute)
		}
		testApprovalComputeRenderGolden(t, name, render.Text())
		for field, change := range map[string]func(device *protocol.DeviceActionFields){
			"title":       func(device *protocol.DeviceActionFields) { device.Title = "Read a file" },
			"target":      func(device *protocol.DeviceActionFields) { device.Target = "code.example/acme/other" },
			"tool":        func(device *protocol.DeviceActionFields) { device.Tool = "read" },
			"a line":      func(device *protocol.DeviceActionFields) { device.Lines[0] = "Repository code.example/acme/other" },
			"a line less": func(device *protocol.DeviceActionFields) { device.Lines = device.Lines[:len(device.Lines)-1] },
			"a reason":    func(device *protocol.DeviceActionFields) { device.TaintReasons = []string{"none"} },
			"a new member": func(device *protocol.DeviceActionFields) {
				device.Body = bytes.Replace(device.Body, []byte("{"), []byte(`{"always":true,`), 1)
			},
			"spaces": func(device *protocol.DeviceActionFields) { device.Body = append(device.Body, ' ') },
			"a repository": func(device *protocol.DeviceActionFields) {
				device.Body = bytes.Replace(device.Body, []byte("acme/"), []byte("evil/"), 1)
			},
		} {
			forged, err := NewCanonicalAction(stored.Action)
			if err != nil {
				t.Fatal(err)
			}
			change(forged.Action.DeviceAction)
			digest := sha256.Sum256(forged.Action.DeviceAction.Body)
			forged.Action.DeviceAction.BodySha256 = digest[:]
			forged, err = NewCanonicalAction(forged.Action)
			if err != nil {
				continue
			}
			if show := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, forged)}); show.Whole() {
				t.Errorf("%s with another %s was approvable", name, field)
			}
		}
	}
}

// A record that doesn't hold gives no action, and neither does one kind's record under the other.
func TestGitHostApprovalRefusals(t *testing.T) {
	for name, use := range map[string]*GitRepositoryUse{
		"nothing": nil, "no reason": {Repository: "code.example/acme/app"}, "another reason": {Repository: "code.example/acme/app", Reason: "always"},
		"no repository": {Reason: GitHostAskFirst}, "an address": {Repository: "git@code.example:acme/app", Reason: GitHostAskFirst},
		"itself read": {Repository: "code.example/acme/app", Reason: GitHostAskAgain, AlsoRead: []string{"code.example/acme/app"}},
	} {
		if _, err := NewGitRepositoryUseAction(use); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	push := testGitPushFull()
	push.Updates[0].Ref = "refs/pull/1/head"
	for name, refused := range map[string]*GitHostPush{"nothing": nil, "another ref": push} {
		if _, err := NewGitPushAction(refused); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	device, err := testGitPushFull().deviceAction()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseGitRepositoryUse(device); !errors.Is(err, ErrCanonicalActionInvalid) {
		t.Errorf("a push read as a repository's use: %v", err)
	}
}

// Only the person's own act decides: a harness's prompt, a classifier's verdict, a standing answer and a decision for
// more than one use are refused as they arrive, in a run that has read nothing untrusted too.
func TestGitHostApprovalPersonAlone(t *testing.T) {
	for _, kind := range []SidecarActionKind{SidecarActionGitRepositoryUse, SidecarActionGitPush} {
		world := newTestApprovalWorld(t)
		world.lookups[kind] = func(context.Context, []byte, []byte) (*SidecarOutcome, error) {
			return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
		}
		stored, err := NewGitPushAction(testGitPushFull())
		if kind == SidecarActionGitRepositoryUse {
			stored, err = NewGitRepositoryUseAction(&GitRepositoryUse{Repository: "code.example/acme/app", Reason: GitHostAskFirst})
		}
		if err != nil {
			t.Fatal(err)
		}
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		for _, channel := range []protocol.ApprovalChannel{
			protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, protocol.ApprovalChannel_APPROVAL_CHANNEL_STANDING,
		} {
			if _, err := world.inbox.Receive(t.Context(), world.decision(request, world.spend.phone, channel, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1)); err == nil {
				t.Errorf("kind %d: channel %d was taken", kind, channel)
			}
		}
		if _, err := world.inbox.Receive(t.Context(), world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
			protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 2)); err == nil {
			t.Errorf("kind %d: an answer for two uses was taken", kind)
		}
		if _, effects := world.effect.counts(); effects != 0 {
			t.Fatalf("kind %d: %d effects before an answer", kind, effects)
		}
		if _, err := world.inbox.Receive(t.Context(), world.approve(request)); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			action := world.action(stored)
			testGateExpectOutcome(t, "the person's answer", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
		}
		if _, effects := world.effect.counts(); effects != 1 {
			t.Fatalf("kind %d: %d effects for one answer", kind, effects)
		}
	}
}

// An approved push through the gate against a host of our own: cut before the host's answer, it is neither done nor
// failed. Its answer sends it once: the same call finds it there or not, and a push whose app was killed is settled by
// asking the host alone.
func TestGitHostPushEffect(t *testing.T) {
	for _, vector := range []struct {
		name string
		// ends the first run: the connection after the host took the push, the connection in the pack, or nothing
		cut string
		// whether a restart settles the use, instead of the same push made again
		restart bool
		// whether the approval's time is over by then
		late bool
		want ApprovalOutcomeState
		// how often the pack was made
		packs int
	}{
		{"it arrives", "", false, false, ApprovalOutcomeDone, 1},
		{"the answer is lost, and the same call comes again", "answer", false, false, ApprovalOutcomeDone, 1},
		{"the answer is lost, and the app starts again", "answer", true, false, ApprovalOutcomeDone, 1},
		{"it is cut, and the same call comes again", "pack", false, false, ApprovalOutcomeUncertain, 1},
		{"it is cut, and the app starts again", "pack", true, false, ApprovalOutcomeUncertain, 1},
		{"it is cut, and the same call comes again too late", "pack", false, true, ApprovalOutcomeNotDone, 1},
	} {
		world := newTestApprovalWorld(t)
		host := newTestGitHostWorld(t, "acme/app.git")
		host.args.Address = "git@code.example:acme/app.git"
		host.run.tainted, host.run.opened = true, []string{"code.example/acme/app"}
		world.lookups[SidecarActionGitPush] = gitHostPushLookup(func(ctx context.Context, repository string) (*gitHostOpenArgs, error) {
			args := *host.args
			args.Run = &gitHostApprovedRun{repository: repository}
			return &args, nil
		})
		source := newTestGitHostSource(t)
		first := source.commit("First")
		push := testGitHostPush("", first)
		push.Updates[0].Commits, push.Updates[0].CommitCount = []GitHostCommit{{Oid: first, Subject: "First"}}, 1
		stored, err := NewGitPushAction(push)
		if err != nil {
			t.Fatal(err)
		}
		packs := 0
		present := func() (*SidecarAction, error) {
			action := world.action(stored)
			action.Effect = &gitHostPushEffect{args: host.args, push: push, makePack: func(ctx context.Context, listed *gitHostRefs) (gitHostPackWriter, error) {
				packs += 1
				if packs == 1 && vector.cut == "pack" {
					host.server.hangUp()
				}
				return source.pack(first)(ctx, listed)
			}}
			err := world.gate.Authorize(t.Context(), action, nil)
			return action, err
		}
		_, err = present()
		if _, err := world.inbox.Receive(t.Context(), world.approve(world.pendingRequest(err))); err != nil {
			t.Fatal(err)
		}
		if vector.cut == "answer" {
			host.server.onAnswer = host.server.hangUp
		}
		action, err := present()
		if err != nil {
			t.Fatalf("%s: %v", vector.name, err)
		}
		if vector.cut != "" && action.Outcome.State != ApprovalOutcomeUncertain {
			t.Fatalf("%s: a cut push is %v", vector.name, action.Outcome.State)
		}
		host.server.settle()
		host.server.onAnswer = nil
		if vector.late {
			world.clock.advance(30 * 24 * time.Hour)
		}
		state := action.Outcome.State
		switch {
		case vector.restart:
			world.open()
			if _, err := world.gate.Reconcile(t.Context()); err != nil {
				t.Fatalf("%s: %v", vector.name, err)
			}
			unresolved, err := world.ledger.Unresolved()
			if err != nil {
				t.Fatal(err)
			}
			state = ApprovalOutcomeDone
			if 0 < len(unresolved) {
				state = ApprovalOutcomeUncertain
			}
		case vector.cut != "":
			action, err = present()
			if err != nil {
				t.Fatalf("%s: %v", vector.name, err)
			}
			state = action.Outcome.State
		}
		if state != vector.want || packs != vector.packs {
			t.Errorf("%s: %v after %d packs", vector.name, state, packs)
		}
		arrived, err := gitHostPushStands(t.Context(), host.args, push)
		if err != nil || (arrived == GitHostPushDone) != (vector.want == ApprovalOutcomeDone) {
			t.Errorf("%s: the host has it: %v, %v", vector.name, arrived, err)
		}
	}
}

// A push the host refuses or can't be reached for, or whose branch moved before it was sent, is over: the answer is
// used, and the agent has to ask anew.
func TestGitHostPushEffectFailures(t *testing.T) {
	for _, vector := range []struct {
		name string
		set  func(host *testGitHostWorld, push *GitHostPush)
		want ApprovalOutcomeState
	}{
		{"a moved branch", func(host *testGitHostWorld, push *GitHostPush) { push.Updates[0].Old = strings.Repeat("3", 40) }, ApprovalOutcomeNotDone},
		{"a host that refuses", func(host *testGitHostWorld, push *GitHostPush) {
			gitStock(t, host.server.root+"/acme/app.git", "config", "receive.maxInputSize", "10")
		}, ApprovalOutcomeNotDone},
		{"a host out of reach", func(host *testGitHostWorld, push *GitHostPush) { host.server.listener.Close() }, ApprovalOutcomeNotDone},
	} {
		host := newTestGitHostWorld(t, "acme/app.git")
		host.args.Address = "git@code.example:acme/app.git"
		source := newTestGitHostSource(t)
		first := source.commit("First")
		push := testGitHostPush("", first)
		vector.set(host, push)
		effect := &gitHostPushEffect{args: host.args, push: push, makePack: source.pack(first)}
		ref, err := effect.Run(t.Context(), []byte("key"))
		if outcome := approvalOutcomeOfRun(ref, err, false); outcome.State != vector.want {
			t.Errorf("%s: %v, %v", vector.name, outcome.State, err)
		}
		// presented before, only the host's list can say what became of it
		again := withApprovalSpend(t.Context(), &ApprovalSpend{ApprovalId: NewId(), Retry: true})
		ref, err = effect.Run(again, []byte("key"))
		if outcome := approvalOutcomeOfRun(ref, err, false); outcome.State != ApprovalOutcomeUncertain {
			t.Errorf("%s, presented again: %v, %v", vector.name, outcome.State, err)
		}
	}
	if others := gitHostAlsoRead([]string{"b.example/b", "a.example/a", "b.example/b", "", "c.example/c"}, "c.example/c"); !slices.Equal(others, []string{"a.example/a", "b.example/b"}) {
		t.Errorf("%q", others)
	}
}

// A yes to a repository whose app was killed is settled by the person's list; one for a session alone never counts as
// done, so the person is asked again.
func TestGitRepositoryUseLookup(t *testing.T) {
	listed := &GitHostRepository{Address: GitHostAddress{User: "git", Host: "code.example", Path: "acme/app.git"}, KeyId: NewId()}
	for _, vector := range []struct {
		reason GitHostAskReason
		listed bool
		cloud  bool
		want   ApprovalOutcomeState
	}{
		{GitHostAskFirst, false, false, ApprovalOutcomeNotDone},
		{GitHostAskFirst, true, false, ApprovalOutcomeDone},
		{GitHostAskCloud, true, false, ApprovalOutcomeNotDone},
		{GitHostAskCloud, true, true, ApprovalOutcomeDone},
		{GitHostAskAgain, true, true, ApprovalOutcomeNotDone},
		{GitHostAskScheduled, true, true, ApprovalOutcomeNotDone},
	} {
		access := &GitHostAccess{}
		if vector.listed {
			row := *listed
			row.CloudComputers = vector.cloud
			access.Repositories = append(access.Repositories, &row)
		}
		stored, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: "code.example/acme/app", Reason: vector.reason})
		if err != nil {
			t.Fatal(err)
		}
		lookup := gitRepositoryUseLookup(func(context.Context, *GitHostAddress) (*GitHostAccess, error) { return access, nil })
		if outcome, err := lookup(t.Context(), stored.Bytes, nil); err != nil || outcome.State != vector.want {
			t.Errorf("%+v: %+v, %v", vector, outcome, err)
		}
	}
	unread := gitRepositoryUseLookup(func(context.Context, *GitHostAddress) (*GitHostAccess, error) { return nil, ErrGitHostAccessInvalid })
	stored, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: "code.example/acme/app", Reason: GitHostAskFirst})
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := unread(t.Context(), stored.Bytes, nil); !errors.Is(err, ErrGitHostAccessInvalid) {
		t.Errorf("a list that doesn't read settled as %+v, %v", outcome, err)
	}
}
