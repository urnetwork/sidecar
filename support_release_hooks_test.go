//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The normal settings and skill list on a synthetic enabled release.
package sidecar

import (
	"slices"
	"testing"
)

// The Harness and installer take their skill list from these same defaults.
func TestSupportSwitchListsTheSkillInAnEnabledRelease(t *testing.T) {
	present := func(settings *SidecarSettings) bool {
		return slices.ContainsFunc(SkillSet(settings), func(skill *SidecarSkill) bool { return skill.Name == SupportSkillName })
	}
	if present(DefaultSidecarSettings()) {
		t.Fatal("skill listed by the source build")
	}
	UseInferReleaseManifestForTest(t, &InferManifest{Version: inferManifestVersion, Support: true, Engines: []*InferManifestEngine{}, Models: []*InferManifestModel{}})
	settings := DefaultSidecarSettings()
	if !settings.Support.ServiceEnabled || !present(settings) {
		t.Fatal("enabled release did not list the support skill")
	}
}
