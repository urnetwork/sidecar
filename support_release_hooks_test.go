//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The normal settings and skill list on this release and on a synthetic one with the switch off.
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
	for _, enabled := range []bool{true, false} {
		if !enabled {
			UseInferReleaseManifestForTest(t, &InferManifest{Version: inferManifestVersion, Engines: []*InferManifestEngine{}, Models: []*InferManifestModel{}})
		}
		settings := DefaultSidecarSettings()
		if settings.Support.ServiceEnabled != enabled || present(settings) != enabled {
			t.Fatalf("with the release's switch %t the settings say %t and the skill is listed %t", enabled, settings.Support.ServiceEnabled, present(settings))
		}
	}
}
