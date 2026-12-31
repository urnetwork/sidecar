//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

// HSTR-3, SKL-21. A search by a name that no file has was told at the run's end as one that found nothing, though its answer
// showed the file that holds each of its words and the run had answered from it. Such a one is no search in vain. One whose
// words stand in several files, in part or nowhere still is, and so is one in what files hold.
func TestASearchByNameThatFoundItsFileIsNotInVain(t *testing.T) {
	const left = "never looked in /evs/house, your person's mail (ur mail list)"
	for _, one := range []struct {
		pattern         string
		isVain, isShown bool
	}{
		{pattern: "*lamp*", isShown: true},
		{pattern: "*rope lamp*", isShown: true},
		{pattern: "*lamp*anchor*", isVain: true, isShown: true},
		{pattern: "*zebra*", isVain: true},
	} {
		world, _ := newTestUnsearchedWorld(t, &harnessMailbox{count: 2, newest: "2026-11-04"})
		world.repo.put("in/list.md", "# Boat\n\nold rope by the lamp\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		looks := testLastLooksAt(t, world, "Where did the light go?", []*harnessScriptedCall{harnessToolsCall(shellCall("s", "find")), harnessTextCall("By the rope."), harnessTextCall("By the rope.")}, func(script *testNoteScript) {
			watch := script.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{one.pattern}, Names: true, Places: []string{"/evs/shed"}})
			for _, name := range []string{"a.md", "in/b.md", "in/list.md"} {
				watch.File("/evs/shed/" + name)
			}
			watch.End(false)
		})
		if notes := strings.Join(looks, "\n"); strings.Contains(notes, left) != one.isVain || !one.isVain && len(looks) != 0 {
			t.Errorf("%s: the end says %q", one.pattern, notes)
		}
		answer := testHarnessAskToolText(t, world.router.made()[1], "s")
		if strings.Contains(answer, "Not searched: ") != one.isVain || strings.Contains(answer, "/evs/shed/in/list.md:3") != one.isShown {
			t.Errorf("%s: the answer says\n%s", one.pattern, answer)
		}
	}
}
