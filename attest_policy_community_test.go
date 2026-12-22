//go:build !ios_extension && !sidecar_http && !js

// The signed community_build mark (DESIGN-COMPUTE §5.4, QD-1882): a sitting may sign it only once every release in use
// reads it, a verified policy alone answers it, and it follows a model's pin.

package sidecar

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

// The default builder refuses a marked model at build, at signing and at a reissue. An opted-in one signs it, and the
// mark stays on the same pin until a change says otherwise and never follows onto another model.
func TestPolicyCommunityBuildIsSignedAndFollowsThePin(t *testing.T) {
	guarded, keys, clock := newTestAttestBuilder(t, false, testAttestNow)
	settings := DefaultComputePolicyBuildSettings()
	settings.CommunityBuildSignable = true
	enabled := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Settings: settings, ReleaseKeys: []ssh.PublicKey{keys.release.PublicKey()}, Clock: clock,
	})
	changes := testAttestFirstChanges()
	model := changes.Providers[0].Models[0]
	model.CommunityBuild = true
	refused, err := guarded.Build(&ComputePolicyBuildArgs{Changes: changes})
	testAttestWantBuildRefused(t, "build", err, errComputePolicyBuildCommunity)
	if refused != nil {
		t.Fatal("the default builder returned a marked policy")
	}
	first, err := enabled.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	_, err = guarded.CheckSignable(first.Document)
	testAttestWantBuildRefused(t, "sign", err, errComputePolicyBuildCommunity)
	_, err = guarded.Build(&ComputePolicyBuildArgs{Previous: first.Policy})
	testAttestWantBuildRefused(t, "reissue", err, errComputePolicyBuildCommunity)

	if first.Policy.CommunityBuild("teetest", model.ProviderModelId) {
		t.Fatal("an unsigned policy marks a community build")
	}
	verified, err := enabled.Verify(first.Document, testAttestSign(t, keys.policy, ComputePolicyNamespace, first.Document), testAttestCertificateOf(t, keys.policy))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		provider, id string
		want         bool
	}{{provider: "teetest", id: model.ProviderModelId, want: true}, {provider: "teetest", id: model.Model, want: false}, {provider: "directtest", id: "test/test-model-35b", want: false}} {
		if verified.CommunityBuild(tc.provider, tc.id) != tc.want {
			t.Errorf("%s of %s: a community build %t", tc.id, tc.provider, !tc.want)
		}
	}

	rebuild := func(previous *ComputePolicyBuild, change *ComputePolicyModelChange) *ComputePolicyBuild {
		t.Helper()
		change.Provider, change.Model = "teetest", model.Model
		built, err := enabled.Build(&ComputePolicyBuildArgs{Previous: previous.Policy, Changes: &ComputePolicyChangeSet{Models: []*ComputePolicyModelChange{change}}})
		if err != nil {
			t.Fatal(err)
		}
		return built
	}
	marked := func(build *ComputePolicyBuild) bool { return build.Policy.Provider("teetest").Models[0].CommunityBuild }
	off := false
	if held := rebuild(first, &ComputePolicyModelChange{ProviderModelId: model.ProviderModelId}); !marked(held) {
		t.Error("a change of nothing else dropped the mark")
	}
	if cleared := rebuild(first, &ComputePolicyModelChange{ProviderModelId: model.ProviderModelId, CommunityBuild: &off}); marked(cleared) {
		t.Error("the mark stayed after a change took it off")
	}
	if replaced := rebuild(first, &ComputePolicyModelChange{ProviderModelId: "chute-test-0002"}); marked(replaced) {
		t.Error("the mark followed onto another model")
	}
}
