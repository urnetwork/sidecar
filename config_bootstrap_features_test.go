//go:build !sidecar_http && !ios_extension && !js

package sidecar

import "testing"

// A feature this release implements is on from a network's first configuration, or it stands here with the act that turns
// it on later. So a new one is on for everybody or named, and none is left out unseen: without it a new network would
// start without what the feature brings, and nothing would say so.
func TestTheFirstHeadTurnsOnEveryFeatureButTheNamed(t *testing.T) {
	later := map[AuthFeature]string{
		AuthFeatureImplicitTagOwners: "an Owner's or Admin's reviewed activation, Sidecar.ActivateImplicitTagOwners",
		AuthFeatureAddressMoves:      "a save of the rules that changes a Team's own roles, AclSavePlan.moveAddresses",
	}
	implemented := AuthFeaturesImplemented()
	want := implemented
	for feature, act := range later {
		if implemented&feature == 0 {
			t.Errorf("%s is turned on by %s, and this build doesn't implement it", feature, act)
		}
		want &^= feature
	}
	if missing := want &^ authFeaturesFirstHead; missing != 0 {
		t.Errorf("a new network starts without %v, and nothing says what turns them on", missing.Names())
	}
	if more := authFeaturesFirstHead &^ want; more != 0 {
		t.Errorf("a new network starts with %v, which this build doesn't implement or an act of its own turns on", more.Names())
	}
}
