//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// A run for the tests of what each tool says that it changed (SKL-22): files in /evs/house, and the Git repository
// /evs/boat. call answers with what its model reads, and anew begins another run, with its own
// /tmp. writers are the names of all registered tools that may change something.
func RunEveryChangeForTest(t *testing.T) (call func(tool string, args any) string, anew func(), writers []string) {
	t.Helper()
	world := newTestCopiesWorldOf(t, false, &HarnessArgs{}, [2]string{"b.txt", "oak"})
	house, own := world.network.repos[world.network.repoNamed(t, "house")], world.network.identity.SidecarId
	house.put("note.md", "one lamp\ntwo ropes\n", own, &EvsPushProvenance{})
	house.putVersions("log.md", own, testEvsVersion("lamp\nrope\ntar\n", &EvsPushProvenance{}), testEvsVersion("lamp\n", &EvsPushProvenance{}))
	agent, count := (*testCopiesAgent)(nil), 0
	anew = func() {
		count += 1
		agent = world.worker(fmt.Sprintf("agent %d", count), append([]string{HarnessToolUrBash}, testCopiesTools...)...)
	}
	anew()
	for name, spec := range harnessToolSpecs {
		tool, err := spec.New(world.harness)
		if errors.Is(err, ErrHarnessToolOff) {
			continue
		}
		if err != nil || tool == nil || tool.Tier() != HarnessToolTierRead {
			writers = append(writers, name)
		}
	}
	slices.Sort(writers)
	return func(tool string, args any) string {
		t.Helper()
		answer := agent.call(tool, args)
		// the router tells of each request, and stops where nobody hears of the last 256
		for 0 < len(world.router.called) {
			<-world.router.called
		}
		return answer
	}, anew, writers
}
