//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// A run for the tests of what each tool says that it changed (SKL-22): files in /evs/house, and the Git repository
// /evs/boat. call answers with what its model reads. writers are the names of all registered tools that may change
// something.
func RunEveryChangeForTest(t *testing.T) (call func(tool string, args any) string, writers []string) {
	t.Helper()
	world := newTestCopiesWorldOf(t, false, &HarnessArgs{}, [2]string{"b.txt", "oak"})
	house, own := world.network.repos[world.network.repoNamed(t, "house")], world.network.identity.SidecarId
	house.put("note.md", "one lamp\ntwo ropes\n", own, &EvsPushProvenance{})
	house.putVersions("log.md", own, testEvsVersion("lamp\nrope\ntar\n", &EvsPushProvenance{}), testEvsVersion("lamp\n", &EvsPushProvenance{}))
	agent := world.worker("first", append([]string{HarnessToolUrBash}, testCopiesTools...)...)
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
		return agent.call(tool, args)
	}, writers
}
