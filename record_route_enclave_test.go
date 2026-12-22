//go:build !ios_extension && !sidecar_http && !js

// An agents' enclave's route into its sponsor's vault (DESIGN-COMPUTE §11.4, §24.5).
package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An admitted agents' enclave files its runs in its own stream of its sponsor's vault, and claims its sessions there,
// for as long as its admission grants it the vault. It takes none of its sponsor's authority with that: it ingests no
// deposits, edits no programs or threads and sets no retention.
func TestAgentsEnclaveRecordsInItsSponsorsVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	id := runner.sidecarId
	unrouted := func(name string, auth RecordAuthView) {
		t.Helper()
		if route, err := recordVaultRoute(auth, id); !errors.Is(err, errRecordUnrouted) || recordVaultWriter(auth, vaultId, id) {
			t.Errorf("%s: the vault still takes the enclave's stream: %+v, %v", name, route, err)
		}
		if _, err := recordRoutesFor(auth, id, RecordKindSessionEntry, false); err == nil {
			t.Errorf("%s: a session's entry still has a route", name)
		}
	}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		auth := newConfigRecordAuth(phase.state, time.UnixMilli(phase.state.TimeMs()))
		route, err := recordVaultRoute(auth, id)
		if err != nil || route.logId != vaultId || route.deposit || !recordVaultWriter(auth, vaultId, id) {
			t.Fatalf("%s: the enclave's route is %+v, %v", phase.name, route, err)
		}
		for _, kind := range []RecordKind{RecordKindSessionEntry, RecordKindSessionBlob, RecordKindModelCall, RecordKindApproval} {
			routes, err := recordRoutesFor(auth, id, kind, false)
			if err != nil || !routes.vaultEntry || routes.vault == nil || routes.vault.logId != vaultId || routes.vault.deposit {
				t.Errorf("%s: %s goes to %+v, %v", phase.name, kind, routes, err)
			}
		}
		if auth.Consented(vaultId, id) || recordIngests(auth, id, vaultId) || recordVaultWriter(auth, testConfigId("another vault"), id) {
			t.Errorf("%s: the grant reaches past the enclave's own stream", phase.name)
		}
		for _, kind := range []RecordKind{RecordKindProgram, RecordKindProgramSchedule, RecordKindProgramShare, RecordKindThread} {
			if _, err := recordRoutesFor(auth, id, kind, false); !errors.Is(err, ErrRecordRouteNoLog) {
				t.Errorf("%s: a public %s from the enclave: %v", phase.name, kind, err)
			}
		}
		if _, err := recordRoutesToLog(auth, id, RecordKindRetention, vaultId); !errors.Is(err, ErrRecordRouteNoLog) {
			t.Errorf("%s: the enclave sets its sponsor's retention: %v", phase.name, err)
		}
		for _, missing := range []string{"read", "write"} {
			unrouted(phase.name+" without "+missing, &testProgramRunnerAuth{RecordAuthView: auth, missing: missing})
		}
		expired := time.UnixMilli(phase.state.SidecarRow(id).GetNotAfter())
		unrouted(phase.name+" past its admission", newConfigRecordAuth(phase.state, expired))

		// the sponsor's own device is as before
		if route, err := recordVaultRoute(auth, net.sponsorDevice.sidecarId); err != nil || route.logId != vaultId || route.deposit ||
			!recordIngests(auth, net.sponsorDevice.sidecarId, vaultId) {
			t.Errorf("%s: the sponsor's device has the route %+v, %v", phase.name, route, err)
		}
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	state := net.log.State()
	unrouted("revoked", newConfigRecordAuth(state, time.UnixMilli(state.TimeMs())))
}

// The vault's disclosures come from the author's own devices alone: an admitted agents' enclave, which reads and writes
// the vault, makes no opening of its sponsor's entries and files no receipt of a file that left it.
func TestAgentsEnclaveDisclosesNothingOfItsSponsorsVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	hash := sha256.Sum256([]byte("synthetic"))
	receipt, err := proto.Marshal(&protocol.DisclosureBody{
		Act: RecordDisclosureActFile, Destination: 1, Target: "Mail",
		File: &protocol.FileLink{Where: 1, Kind: 8, Who: 1, Path: "name", FileId: NewId().Bytes(), RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Sha256: hash[:], Version: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	draft := &recordSpoolDraft{Kind: uint32(RecordKindDisclosure), NoSession: true, LogId: &vaultId, Body: receipt}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		auth := newConfigRecordAuth(phase.state, time.UnixMilli(phase.state.TimeMs()))
		writerOf := func(sidecarId Id) *recordWriter {
			return &recordWriter{sidecarId: sidecarId, authFunc: func() RecordAuthView { return auth }}
		}
		enclave := writerOf(runner.sidecarId)
		disclosure := &RecordDisclosure{record: &SidecarRecord{writer: enclave}}
		if disclosed, err := disclosure.Open(t.Context(), &RecordOpenArgs{EntryIds: []Id{NewId()}, Confirmed: true}); !errors.Is(err, ErrRecordNotReader) {
			t.Errorf("%s: the enclave opened its sponsor's entry: %+v, %v", phase.name, disclosed, err)
		}
		if routes, err := enclave.routesOf(draft); !errors.Is(err, ErrRecordRouteNoLog) {
			t.Errorf("%s: the enclave's file receipt goes to %+v, %v", phase.name, routes, err)
		}
		// the sponsor's own device does both
		if vault, ok := recordDisclosureVault(auth, net.sponsorDevice.sidecarId); !ok || vault.logId != vaultId {
			t.Errorf("%s: the sponsor's device opens %+v", phase.name, vault)
		}
		if routes, err := writerOf(net.sponsorDevice.sidecarId).routesOf(draft); err != nil || !routes.vaultEntry || routes.vault.logId != vaultId {
			t.Errorf("%s: the sponsor's file receipt goes to %+v, %v", phase.name, routes, err)
		}
	}
}
