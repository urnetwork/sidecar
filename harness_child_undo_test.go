//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a later child leaves in its parent's folder.
package sidecar

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// DUE-9. A later child that shares its parent's folder and is stopped by its
// deadline puts back what it changed, and its step is not called done. One
// that answers in time keeps its work.
func TestHarnessLaterChildUndoesUnfinishedWork(t *testing.T) {
	for _, late := range []bool{true, false} {
		specs := harnessAgentTestSpecs()
		specs["write"] = harnessToolSpecs["write"]
		world := newHarnessTestWorld(t, nil, specs, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		start := world.clock.Now()
		parent.startDeadline(&harnessInput{requested: start, text: "in 60 minutes", origin: HarnessPersonOrigin()})
		for name, content := range map[string]string{"menu.json": `{"menu":"soup"}`, "seats.json": `{"seats":4}`} {
			if _, err := parent.workspace.WriteFile(name, []byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		parent.deadline.lock.Lock()
		reading := parent.deadline.current
		reading.FirstReady = start
		parent.setDeadlineWithLock(reading, start)
		parent.deadline.lock.Unlock()
		last := harnessTextCall("The songs are picked.")
		last.release = make(chan struct{})
		world.router.script(harnessToolsCall(
			[3]string{"songs", "write", `{"path":"songs.json","content":"{}"}`},
			[3]string{"menu", "write", `{"path":"menu.json","content":"{}"}`},
			[3]string{"seats", "write", `{"path":"seats.json","content":"{}"}`}), last, harnessTextCall("Noted."))
		value, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "songs", Model: harnessTestModel,
			Instructions: "Pick the songs.", Workspace: "shared", Paths: []string{"songs.json"}, Tools: []string{"write"}})
		if err != nil {
			t.Fatal(err)
		}
		child := value.(*harnessAgent)
		for range 2 {
			// the child's answer waits on the second call, after its writes
			select {
			case <-world.router.called:
			case <-t.Context().Done():
				t.Fatal("the child never answered")
			}
		}
		// what the person changes after the child stays theirs
		if _, err := parent.workspace.WriteFile("seats.json", []byte(`{"seats":6}`)); err != nil {
			t.Fatal(err)
		}
		if late {
			world.clock.Advance(55 * time.Minute)
		}
		close(last.release)
		if err := child.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := parent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		held := func(name string) string {
			data, _, err := parent.workspace.ReadFile(name, 1024)
			if err != nil {
				return ""
			}
			return string(data)
		}
		menu, songs := `{}`, `{}`
		if late {
			menu, songs = `{"menu":"soup"}`, ""
		}
		if held("menu.json") != menu || held("songs.json") != songs || held("seats.json") != `{"seats":6}` {
			t.Fatalf("late %t left the menu %s, the songs %s and the seats %s", late, held("menu.json"), held("songs.json"), held("seats.json"))
		}
		branches := []string{}
		world.journal.stateLock.Lock()
		for _, node := range world.journal.runNodes[child.run.Id()] {
			var tried harnessCheckedFiles
			if json.Unmarshal(node.Entry.Field("data"), &tried) == nil && len(tried.Files) != 0 {
				branches = append(branches, tried.Branch)
				if string(tried.Files["songs.json"]) != "{}" || tried.Files["seats.json"] != nil {
					t.Errorf("the branch holds %v", tried.Files)
				}
			}
		}
		world.journal.stateLock.Unlock()
		if want := "ur/" + child.run.Id().String() + "/tried/1"; late != slices.Equal(branches, []string{want}) {
			t.Fatalf("late %t kept the branches %v", late, branches)
		}
		if late != child.cutShort([]*HarnessPiMessage{child.lastMessage}) {
			t.Fatalf("late %t was read as cut %t", late, !late)
		}
	}
}
