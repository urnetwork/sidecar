//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The write scope of the import run belongs to, whose held calls and reads wait for host, as an enclave's daemon serves its
// own: for a test of a package that asks it.
func NewProgramImportWritesForTest(t testing.TB, run ProgramImportExecution, host ProgramImportWriteHost, clock Clock) *ProgramImportWrites {
	t.Helper()
	if !testing.Testing() {
		panic("NewProgramImportWritesForTest runs only in a test binary")
	}
	return &ProgramImportWrites{name: "import", entryId: run.EntryId, programId: run.ProgramId, enclaveId: run.EnclaveId, networkId: run.NetworkId, clock: clock, host: host}
}

// A daemon that follows a network whose verified state holds row for it, and that is a dedicated import's where imported.
func DaemonOfRowForTest(t testing.TB, networkId Id, row *bridge.SidecarRow, imported bool) *Sidecar {
	t.Helper()
	if !testing.Testing() {
		panic("DaemonOfRowForTest runs only in a test binary")
	}
	sidecarId, err := IdFromBytes(row.GetSidecarId())
	if err != nil {
		t.Fatal(err)
	}
	program := &ProgramSettings{}
	if imported {
		program.importWrites = func() *ProgramImportWrites { return nil }
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: networkId}, cancel: func() {}}
	log := &ConfigLog{networkId: networkId}
	log.state.Store(&ConfigState{networkId: networkId, sidecars: map[Id]*bridge.SidecarRow{sidecarId: row}})
	client.configLog.Store(log)
	device := &Sidecar{settings: &SidecarSettings{Program: program}, identity: &SidecarIdentity{NetworkId: networkId, SidecarId: sidecarId}}
	device.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, cancel: func() {}})
	return device
}
