//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A child's open threads until its root ends (harness_thread_children.go).

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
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

// A writer child can be closed and its own copy removed while its root still works, as once its parent merged its branch.
// What it named as not committed is on EVS by then, so the root's end files no thread for a folder that is gone. A copy
// that went before its work was saved leaves the work open, as the child saw it, and so does one that still stands.
func TestHarnessChildThreadsOfAClosedCopy(t *testing.T) {
	for _, variant := range []struct {
		name string
		// whether its work reached the remote before the child closed, and whether its folder went without that
		saved, lost bool
		want        int
	}{
		{name: "its work was saved", saved: true},
		{name: "its work was not saved", want: 1},
		{name: "its folder is lost", lost: true, want: 1},
	} {
		router := newHarnessScriptedRouter(t)
		store, _ := newThreadTestStore(nil)
		world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{Threads: store})
		lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		release := make(chan struct{})
		router.script(&harnessScriptedCall{events: harnessTextCall("The lead's own work.").events, release: release})
		if err := lead.Prompt(ctx, "Write the hours.", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case <-router.called:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		launched, err := world.harness.Launch(ctx, lead.Id(), &HarnessLaunchSpec{Name: "hours", Model: harnessTestModel})
		if err != nil {
			t.Fatalf("%s: %v", variant.name, err)
		}
		child := launched.(*harnessAgent)
		folder := child.workspace.HostPath()
		remote, clone := filepath.Join(t.TempDir(), "remote.git"), filepath.Join(folder, "app")
		threadTestGit(t, filepath.Dir(remote), "init", "-q", "--bare", "-b", "main", remote)
		threadTestGit(t, folder, "clone", "-q", remote, clone)
		threadTestGit(t, clone, "commit", "-q", "--allow-empty", "-m", "main")
		threadTestGit(t, clone, "push", "-q", "origin", "main")
		threadTestWrite(t, clone, "hours.md", "Open at ten.\n")
		router.script(harnessTextCall("The hours are written."), harnessTextCall("Noted."))
		if err := child.Prompt(ctx, "Write them.", nil); err != nil {
			t.Fatal(err)
		}
		if err := child.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		held := func() []*Thread {
			lead := lead.(*harnessAgent)
			lead.stateLock.Lock()
			defer lead.stateLock.Unlock()
			findings := []*Thread{}
			for _, left := range lead.childThreads {
				findings = append(findings, left.findings...)
			}
			return findings
		}()
		if len(held) != 1 || held[0].What != ThreadWhatUncommitted {
			t.Fatalf("%s: the root holds %v of its child, want its file", variant.name, held)
		}
		if variant.saved {
			threadTestGit(t, clone, "add", "-A")
			threadTestGit(t, clone, "commit", "-q", "-m", "hours")
			threadTestGit(t, clone, "push", "-q", "origin", "main")
		}
		child.Close()
		if variant.lost {
			if err := os.RemoveAll(folder); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(folder); errors.Is(err, fs.ErrNotExist) != (variant.saved || variant.lost) {
			t.Fatalf("%s: the closed child's folder: %v", variant.name, err)
		}
		close(release)
		if err := lead.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		versions, err := store.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		open := []string{}
		for _, version := range versions {
			if version.Thread.State.Counted() {
				open = append(open, version.Thread.Title)
				if source := version.Thread.Source.AgentId; source == nil || *source != child.Id() || version.Thread.What != ThreadWhatUncommitted {
					t.Errorf("%s: the review holds %+v", variant.name, version.Thread)
				}
			}
		}
		if len(open) != variant.want {
			t.Errorf("%s: the review holds %q, want %d", variant.name, open, variant.want)
		}
	}
}

// A thread log whose versions cannot be read.
type threadTestLostLog struct {
	*threadTestLog
}

// See threadVersionLog.
func (self *threadTestLostLog) read(context.Context, *ThreadSettings) (map[Id]*ThreadVersion, error, error) {
	return nil, nil, errors.New("the log cannot be read")
}

// What a child left and no thread holds is told in this device's log by the child. A repository's folder is what its person
// calls it, which no log keeps (I-13).
func TestHarnessChildThreadsNotFiledAreLoggedByTheChild(t *testing.T) {
	test := newHarnessThreadTestWorld(t, false)
	log := &testApprovalLogger{}
	_, versions := newThreadTestStore(nil)
	test.world.harness.log, test.world.harness.threads.store = log, newThreadStoreOn(&threadTestLostLog{threadTestLog: versions}, nil, nil)
	agent := test.agent.(*harnessAgent)
	left := &harnessChildThreads{child: agent, runId: agent.run.Id(), findings: []*Thread{{
		Title: "The cache", What: ThreadWhatUnpushed, Where: ThreadWhere{Repository: test.clone},
	}}}
	agent.fileChildThreads(t.Context(), []*harnessChildThreads{left}, nil)
	if text := log.all(); !strings.Contains(text, "did not file what child "+agent.Id().String()) || strings.Contains(text, filepath.Base(filepath.Dir(test.clone))) {
		t.Fatalf("the log says %q", text)
	}
}
