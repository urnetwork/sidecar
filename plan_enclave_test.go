//go:build !ios_extension && !sidecar_http

// A rented or cloud computer never holds a plan's login (§30.12): an agents' enclave may only be the exit that a person
// chose for their models' calls, and is told apart by its sponsor's settings file.
package sidecar

import "testing"

// The newest, running incarnation of the agents' enclave under its own tag, and no other device.
func TestPlanEnclaveIsAnExitForItsOwnIncarnationAlone(t *testing.T) {
	device := NewId()
	standing := func(change func(file *EnclaveSettingsFile)) (*EnclaveSettingsFile, Id) {
		file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
		file.Incarnations[0].SidecarId = &device
		if change != nil {
			change(file)
		}
		return file, EnclaveIdTagAtom(file.EnclaveId)
	}
	file, tag := standing(nil)
	if !planEnclaveIncarnation(file, tag, device) {
		t.Fatal("a running agents' enclave was refused")
	}
	if planEnclaveIncarnation(file, NewId(), device) || planEnclaveIncarnation(file, tag, NewId()) || planEnclaveIncarnation(nil, tag, device) {
		t.Fatal("another tag or another device passed for it")
	}
	for name, change := range map[string]func(file *EnclaveSettingsFile){
		"the mail and search enclave": func(file *EnclaveSettingsFile) { file.Role = "indexer" },
		"one not running":             func(file *EnclaveSettingsFile) { file.Incarnations[0].Step = EnclaveStepBootstrap },
		"an old incarnation": func(file *EnclaveSettingsFile) {
			file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: 2, Step: EnclaveStepBootstrap})
		},
		"one with no computer": func(file *EnclaveSettingsFile) { file.Incarnations = nil },
	} {
		if file, tag := standing(change); planEnclaveIncarnation(file, tag, device) {
			t.Errorf("%s was taken", name)
		}
	}
}
