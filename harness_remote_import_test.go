//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An import's name in a view of its enclave from another device (harness_remote_import.go).

import (
	"context"
	"encoding/json"
	"testing"
)

// The person reads and types an import's name, though its enclave's own name tells the broker nothing (IMP-7). An
// enclave's own name wins over an import's, and one two imports claim is left alone.
func TestRemoteHarnessNamesAnImportsEnclave(t *testing.T) {
	imported, studio, twice := NewEnclaveId(), NewEnclaveId(), NewEnclaveId()
	entry := func(name string, enclave Id, removed bool) *ProgramImportProgress {
		return &ProgramImportProgress{Reference: &ProgramImportReference{Name: name, Enclave: enclave.String(), Removed: removed}}
	}
	names := programImportEnclaveNames([]*ProgramImportProgress{nil, entry("stackpack", imported, false), entry("old", studio, true),
		entry("one", twice, false), entry("two", twice, false)})
	list := &RemoteHarnessList{}
	targets := map[string]RemoteHarnessTarget{}
	own := map[string]string{}
	for name, id := range map[string]Id{"pack-1": imported, "studio": studio, "pack-2": twice} {
		targets["enclave:"+name] = RemoteHarnessTarget{Name: "enclave:" + name, EnclaveId: id}
		own[id.String()] = name
		list.Harnesses = append(list.Harnesses, &RemoteHarnessListEntry{RemoteHarnessView: RemoteHarnessView{Id: "enclave:" + name, Name: name, Kind: "enclave"}})
	}
	nameImportHarnesses(list, targets, names)
	want := map[string]string{"enclave:pack-1": "stackpack", "enclave:studio": "studio", "enclave:pack-2": "pack-2"}
	for _, row := range list.Harnesses {
		if row.Name != want[row.Id] {
			t.Fatalf("%s is listed as %q, want %q", row.Id, row.Name, want[row.Id])
		}
	}
	for typed, name := range map[string]string{"stackpack": "pack-1", "studio": "studio", "pack-1": "pack-1", "old": "", "one": "", "nobody": ""} {
		if got := importEnclaveName(typed, own, names); got != name {
			t.Fatalf("%q opened %q, want %q", typed, got, name)
		}
	}
	own[studio.String()] = "stackpack"
	if got := importEnclaveName("stackpack", own, names); got != "stackpack" {
		t.Fatalf("an import's name hid the enclave that has it: %q", got)
	}
}

// A view opened by an import's name takes its enclave's events, and shows them under the name that was typed.
func TestHarnessRemoteControlViewKeepsTheTypedName(t *testing.T) {
	agent := NewId()
	view := &harnessRemoteControlView{control: &HarnessRemoteControl{settings: DefaultHarnessSettings()}, name: "enclave:stackpack",
		enclave: "enclave:pack-1", attached: agent, dialogs: map[string]*harnessRemoteDialog{}}
	event := NewHarnessUiRequestEvent(&HarnessUiRequest{Id: "remote", Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2})
	event.Seq, event.Agent = 1, agent.String()
	for _, enclave := range []string{"enclave:stackpack", "enclave:pack-1"} {
		event.Enclave = enclave
		view.deliver(&HarnessRemoteSession{}, event)
	}
	raw, _, err := view.read()
	if err != nil || len(raw) != 1 {
		t.Fatalf("%v %v", raw, err)
	}
	delivered := &HarnessEvent{}
	if err := json.Unmarshal(raw[0], delivered); err != nil {
		t.Fatal(err)
	}
	if delivered.Enclave != "enclave:stackpack" || event.Enclave != "enclave:pack-1" {
		t.Fatalf("the view showed %q, and the shared event became %q", delivered.Enclave, event.Enclave)
	}
}

// The name the member's list shows for the enclave of an import that record holds, which the enclave's host calls pack-1.
func ImportEnclaveRowFixture(t *testing.T, record *SidecarRecord, enclaveId Id) string {
	t.Helper()
	core, net := testRemoteHarnessController(t)
	core.settings.Program = DefaultProgramSettings()
	func() {
		core.records.stateLock.Lock()
		defer core.records.stateLock.Unlock()
		core.records.forNetworkWithLock(net.networkId)
		core.records.record = record
	}()
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "pack-1", EnclaveId: enclaveId, Incarnation: 1, State: "running"}}, nil
		},
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	list, _, _, err := core.remoteHarnessTargets(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Harnesses) != 1 || list.Harnesses[0].Id != "enclave:pack-1" {
		t.Fatalf("the member's list is %+v", list.Harnesses)
	}
	return list.Harnesses[0].Name
}
