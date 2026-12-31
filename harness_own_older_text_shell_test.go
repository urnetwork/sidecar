//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import "testing"

// The network of TestAMadeLineOfAnotherFileLeadsToTheFilesOwnPart for a program that has the real shell (package scriptevs): what
// a call of its agent is answered with, what boat.md holds, and what it is to hold once its own part is back.
func RunOwnOlderTextForTest(t *testing.T) (call func(tool string, args any) string, holds func() string, line string, back string) {
	t.Helper()
	world := newTestCopiesWorldOf(t, false, &HarnessArgs{}, [2]string{"b.txt", "oak"})
	house, own := world.network.repos[world.network.repoNamed(t, "house")], world.network.identity.SidecarId
	house.putVersions("boat.md", own, testOlderVersions(&EvsPushProvenance{})...)
	house.put("skiff.md", testOlderOther, own, &EvsPushProvenance{})
	agent := world.worker("first", append([]string{HarnessToolUrBash}, testCopiesTools...)...)
	return agent.call, func() string {
		house.stateLock.Lock()
		defer house.stateLock.Unlock()
		return string(house.files["boat.md"].content)
	}, testOlderLine, testOlderNow + testOlderPart
}
