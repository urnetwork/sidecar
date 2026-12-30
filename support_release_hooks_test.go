//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The normal settings and skill list on this release and on a synthetic one with the switch off.
package sidecar

import (
	"encoding/json"
	"errors"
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

// A case's page takes a release's manifest with no test binary around it, and one a release could not carry changes
// nothing.
func TestSetInferReleaseManifestForTestTakesOnlyAReleasesOwn(t *testing.T) {
	previous := inferReleaseManifestForTest.Load()
	t.Cleanup(func() { inferReleaseManifestForTest.Store(previous) })
	supported := func() bool {
		t.Helper()
		manifest, err := InferReleaseManifest(DefaultInferSettings())
		if err != nil {
			t.Fatal(err)
		}
		return manifest.Support
	}
	// the release's own switch, whose opposite the case's manifest carries
	built := supported()
	data, err := json.Marshal(&InferManifest{Version: inferManifestVersion, Support: !built, Engines: []*InferManifestEngine{}, Models: []*InferManifestModel{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetInferReleaseManifestForTest([]byte(`{"version":0}`)); !errors.Is(err, ErrInferManifestInvalid) || supported() != built {
		t.Fatalf("a manifest no release carries: %v", err)
	}
	if err := SetInferReleaseManifestForTest(data); err != nil || supported() == built {
		t.Fatalf("the case's manifest: %v", err)
	}
	clear(data)
	if err := SetInferReleaseManifestForTest([]byte(`{}`)); err == nil || supported() == built {
		t.Fatalf("a refused manifest replaced the case's: %v", err)
	}
}
