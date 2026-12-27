//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// A device offers imports exactly while its enclaves' source names a signed image that says which skills it holds, one
// that holds none among them. A source alone, or an image that says nothing of imports, offers none.
func TestImportsProvidedFollowsTheSignedImage(t *testing.T) {
	launch := newTestEnclaveLaunch(t, true).launch
	device, client := launch.device, &EnclaveClient{}
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveClientComponentName}, component: client},
	}})
	if (*Sidecar)(nil).ImportsProvided() || device.ImportsProvided() {
		t.Error("a device with no source of enclaves imports")
	}
	client.launch = launch
	if device.ImportsProvided() {
		t.Error("a source that hosts no imports imports")
	}
	live := &EnclaveLifecycle{Sidecar: device, Store: launch.store}
	source := &testProgramImportProvisioner{}
	launch.host = &EnclaveProvisioner{device: device, store: launch.store, lifecycle: live, gate: &ComputePolicyGate{}, EnclaveProvisionSource: source}
	launch.lifecycle = live
	for _, sample := range []struct {
		name  string
		image *programImportImage
		want  bool
	}{
		{name: "no signed image"},
		{name: "an image that says nothing of imports", image: &programImportImage{root: ProgramSha256{1}}},
		{name: "an image with no payload root", image: &programImportImage{skills: []string{}}},
		{name: "an image with no skill of its own", image: &programImportImage{root: ProgramSha256{1}, skills: []string{}}, want: true},
		{name: "an image with a skill", image: &programImportImage{root: ProgramSha256{1}, skills: []string{"writing"}}, want: true},
		{name: "an image that the policy took back"},
	} {
		if source.image = sample.image; device.ImportsProvided() != sample.want {
			t.Errorf("%s: %t", sample.name, !sample.want)
		}
	}
}
