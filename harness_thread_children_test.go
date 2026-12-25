//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A child's open threads until its root ends (harness_thread_children.go).

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// What a child leaves goes to its parent in its answer: the person's review holds none of it while the root still works,
// and the root's end files what is still open, naming the child. A branch the lead cleared meanwhile is not filed, and a
// child that ends once the root has checked files its own.
func TestHarnessChildThreadsWaitForTheRoot(t *testing.T) {
	const question = "Should I raise the limit?"
	for _, variant := range []struct {
		name    string
		busy    bool
		cleared bool
	}{
		{name: "the root still works", busy: true},
		{name: "the lead pushed the branch", busy: true, cleared: true},
		{name: "the root has ended"},
	} {
		router := newHarnessScriptedRouter(t)
		store, _ := newThreadTestStore(nil)
		world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{Threads: store})
		lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		folder := lead.(*harnessAgent).workspace.HostPath()
		remote, clone := filepath.Join(t.TempDir(), "remote.git"), filepath.Join(folder, "client")
		threadTestGit(t, filepath.Dir(remote), "init", "-q", "--bare", "-b", "main", remote)
		threadTestGit(t, folder, "clone", "-q", remote, clone)
		git := func(args ...string) string { return threadTestGit(t, clone, args...) }
		git("commit", "-q", "--allow-empty", "-m", "main")
		git("push", "-q", "origin", "main")
		git("checkout", "-q", "-b", "client-timeout")
		git("commit", "-q", "--allow-empty", "-m", "bound the client")
		log := harnessCollect(t, lead)
		release := make(chan struct{})
		if variant.busy {
			router.script(&harnessScriptedCall{events: harnessTextCall("The lead's own work.").events, release: release})
			if err := lead.Prompt(ctx, "Bound the client's timeouts.", nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-router.called:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		child, err := world.harness.Launch(ctx, lead.Id(), &HarnessLaunchSpec{Name: "timeouts", Model: harnessTestModel,
			Workspace: "shared", Paths: []string{"client"}})
		if err != nil {
			t.Fatalf("%s: %v", variant.name, err)
		}
		router.script(harnessTextCall("The branch is ready.\n\n"+question), harnessTextCall("Noted."))
		if err := child.Prompt(ctx, "Bound them.", nil); err != nil {
			t.Fatal(err)
		}
		if err := child.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		counted := func() map[string]*Thread {
			versions, err := store.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			held := map[string]*Thread{}
			for _, version := range versions {
				if version.Thread.State.Counted() {
					held[version.Thread.Title] = version.Thread
				}
			}
			return held
		}
		answered := func() []*HarnessThreadView {
			agent := child.(*harnessAgent)
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			return agent.lastLeftOpen
		}()
		if len(answered) != 2 {
			t.Errorf("%s: the child's answer leaves open %+v, want its branch and its question", variant.name, answered)
		}
		want := 2
		if variant.busy {
			for _, view := range answered {
				if view.Why != "Left by its agent timeouts" || !view.Found || view.State != "open" {
					t.Errorf("%s: the child's answer names %+v", variant.name, view)
				}
			}
			if held := counted(); len(held) != 0 {
				t.Errorf("%s: the person's review holds a child's threads before the root ended: %v", variant.name, held)
			}
			if variant.cleared {
				git("push", "-q", "origin", "client-timeout:main")
				want = 1
			}
			close(release)
		}
		// the lead's listener hears its child too, whose end lists what it left to the lead
		last := child.Id().String()
		if variant.busy {
			last = lead.Id().String()
		}
		events := []*HarnessEvent{}
		for settled := false; !settled; {
			for _, event := range log.until(t, HarnessEventAgentSettled) {
				if event.Agent == last {
					events = append(events, event)
					settled = event.Type == HarnessEventAgentSettled
				}
			}
		}
		if err := lead.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		held := counted()
		if len(held) != want || held[question] == nil {
			t.Errorf("%s: the review holds %v, want %d", variant.name, held, want)
		}
		for title, thread := range held {
			if thread.Source.AgentId == nil || *thread.Source.AgentId != child.Id() || !thread.Found {
				t.Errorf("%s: %q names no child: %+v", variant.name, title, thread.Source)
			}
			if variant.busy && thread.Why != "Left by its agent timeouts" {
				t.Errorf("%s: %q says why %q", variant.name, title, thread.Why)
			}
		}
		if left := harnessThreadTestLeftOpen(t, events); variant.busy && len(left) != want {
			shown, _ := json.Marshal(left)
			t.Errorf("%s: the root's result leaves open %s, want %d", variant.name, shown, want)
		}
	}
}
