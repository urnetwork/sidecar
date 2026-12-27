//go:build !ios_extension && !sidecar_http && !js

// An agents' enclave's route into its sponsor's vault (DESIGN-COMPUTE §11.4, §24.5).
package sidecar

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An admitted agents' enclave files its runs in its own stream of its sponsor's vault, and claims its sessions there,
// for as long as its admission grants it the vault. It takes none of its sponsor's authority with that: it ingests no
// deposits, edits no programs and sets no retention.
func TestAgentsEnclaveRecordsInItsSponsorsVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	id := runner.sidecarId
	unrouted := func(name string, auth RecordAuthView) {
		t.Helper()
		if route, err := recordVaultRoute(auth, id); !errors.Is(err, errRecordUnrouted) || recordVaultWriter(auth, vaultId, id) {
			t.Errorf("%s: the vault still takes the enclave's stream: %+v, %v", name, route, err)
		}
		for _, kind := range []RecordKind{RecordKindSessionEntry, RecordKindThread} {
			if _, err := recordRoutesFor(auth, id, kind, false); err == nil {
				t.Errorf("%s: a %s still has a route", name, kind)
			}
		}
	}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		auth := newConfigRecordAuth(phase.state, time.UnixMilli(phase.state.TimeMs()))
		route, err := recordVaultRoute(auth, id)
		if err != nil || route.logId != vaultId || route.deposit || !recordVaultWriter(auth, vaultId, id) {
			t.Fatalf("%s: the enclave's route is %+v, %v", phase.name, route, err)
		}
		for _, kind := range []RecordKind{RecordKindSessionEntry, RecordKindSessionBlob, RecordKindModelCall, RecordKindApproval, RecordKindThread} {
			routes, err := recordRoutesFor(auth, id, kind, false)
			if err != nil || !routes.vaultEntry || routes.vault == nil || routes.vault.logId != vaultId || routes.vault.deposit {
				t.Errorf("%s: %s goes to %+v, %v", phase.name, kind, routes, err)
			}
		}
		if auth.Consented(vaultId, id) || recordIngests(auth, id, vaultId) || recordVaultWriter(auth, testConfigId("another vault"), id) {
			t.Errorf("%s: the grant reaches past the enclave's own stream", phase.name)
		}
		for _, kind := range []RecordKind{RecordKindProgram, RecordKindProgramSchedule, RecordKindProgramShare} {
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

// An admitted agents' enclave keeps what its runs leave open in its sponsor's vault, where every device of theirs reads
// it (DESIGN-COMPUTE §36.18, D-THR-1): it files and reads threads by its admission's grant, every reader takes them from
// its own stream alone, and without the grant it neither writes nor reads one.
func TestAgentsEnclaveKeepsItsSponsorsThreads(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	state := net.log.State()
	at := time.UnixMilli(state.TimeMs())
	granted := newConfigRecordAuth(state, at)
	for _, row := range []struct {
		name string
		auth RecordAuthView
		kept bool
	}{
		{name: "granted", auth: granted, kept: true},
		{name: "no write", auth: &testProgramRunnerAuth{RecordAuthView: granted, missing: "write"}, kept: false},
		{name: "no read", auth: &testProgramRunnerAuth{RecordAuthView: granted, missing: "read"}, kept: false},
	} {
		record, err := NewSidecarRecord(&SidecarRecordArgs{
			SidecarId: runner.sidecarId, IdentityPublicKey: runner.publicKey(), Store: testRecordStore(t), Sign: testRecordSigner(runner.sidecarId, runner.key),
			Streams: &testProgramRunnerStreams{}, Auth: func() RecordAuthView { return row.auth }, Clock: RealClock{},
			Settings: defaultSidecarRecordSettings(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := record.PrepareDirectWrites(t.Context()); err != nil {
			t.Fatal(row.name, err)
		}
		// OPEN-8: its agents hear of the sponsor's saves from the same vault
		if saves, ok := record.fileSavesVault(); ok != row.kept || ok && saves != vaultId {
			t.Errorf("%s: the enclave follows the saves of %s, %t", row.name, saves, ok)
		}
		store, err := NewThreadStore(record, nil, nil)
		if err != nil {
			t.Fatal(row.name, err)
		}
		runId := NewId()
		_, err = store.File(t.Context(), &ThreadFileArgs{Source: RecordSourceObserved, Thread: &Thread{
			Kind: ThreadKindQuestion, What: ThreadWhatAsked, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson,
			Title: "Which release does the quince orchard ship?", Next: "answer the question",
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId}, Where: ThreadWhere{Message: "quince question"},
		}})
		if !row.kept {
			if !errors.Is(err, ErrThreadVaultUnavailable) {
				t.Errorf("%s: filing a thread: %v", row.name, err)
			}
			if _, err := store.List(t.Context()); !errors.Is(err, ErrThreadVaultUnavailable) {
				t.Errorf("%s: reading the threads: %v", row.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: filing a thread: %v", row.name, err)
		}
		// this vault answers no sync, which the list says beside the thread the enclave holds
		versions, err := store.List(t.Context())
		if !errors.Is(err, ErrRecordStreamsUnavailable) || len(versions) != 1 || versions[0].WriterSidecarId != runner.sidecarId || *versions[0].Thread.Source.RunId != runId {
			t.Errorf("%s: the enclave reads %+v, %v", row.name, versions, err)
		}
	}

	// what a device of the sponsor's makes of the entry the enclave pushed
	pin := granted.Pin()
	header, err := proto.Marshal(&protocol.RecordHeader{
		EntryId: NewId().Bytes(), LogId: vaultId.Bytes(), WriterSidecarId: runner.sidecarId.Bytes(), RunId: NewId().Bytes(),
		Seq: 1, PrevSha256: make([]byte, sha256.Size), TimeMillis: at.UnixMilli(), Kind: uint32(RecordKindThread),
		Source: uint32(RecordSourceObserved), BodyCommitment: make([]byte, sha256.Size), PolicyVersion: pin.GetVersion(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_RECORD_HEADER), SignerId: runner.sidecarId.Bytes(), Body: header,
		Signature: runner.signingKey().Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, header),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		auth   RecordAuthView
		stream Id
		taken  bool
	}{
		{name: "its own stream", auth: granted, stream: runner.sidecarId, taken: true},
		{name: "another device's stream", auth: granted, stream: net.sponsorDevice.sidecarId, taken: false},
		{name: "no write", auth: &testProgramRunnerAuth{RecordAuthView: granted, missing: "write"}, stream: runner.sidecarId, taken: false},
	} {
		verified, err := VerifyRecordEntry(row.auth, vaultId, signed, &RecordEntryArrival{StreamSidecarId: row.stream, PushPin: pin})
		if row.taken && (err != nil || verified == nil) || !row.taken && !errors.Is(err, ErrRecordEntryRefused) {
			t.Errorf("%s: a reader of the enclave's thread: %+v, %v", row.name, verified, err)
		}
	}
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

// The enclave's daemon claims a session in its sponsor's vault, where it then records the run, and takes in no deposits
// there: those stay the owner's devices' to ingest.
func TestAnAgentsEnclaveClaimsItsSessionsInItsSponsorsVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	state := net.log.State()
	auth := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs()))
	for _, device := range []struct {
		name    string
		id      Id
		ingests []Id
	}{{name: "the enclave", id: runner.sidecarId, ingests: []Id{}}, {name: "its sponsor's device", id: net.sponsorDevice.sidecarId, ingests: []Id{vaultId}}} {
		local := newSearchTestSidecar(t, nil)
		running := local.sidecar
		if _, err := local.instance.createKeychain(net.networkId); err != nil {
			t.Fatal(err)
		}
		running.networkId = &net.networkId
		running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: device.id, ClientId: NewId(), Generation: 1}
		evs := &EvsClient{args: &EvsClientArgs{NetworkId: net.networkId, Identity: func() *SidecarIdentity { return running.identity }}, http: &evsHttp{}}
		running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&EvsComponent{client: evs}}}
		record, err := running.Record()
		if err != nil {
			t.Fatal(err)
		}
		record.Bind(RecordStreamsUnavailable{}, func() RecordAuthView { return auth })
		if vault, err := running.sessionClaimVault(); err != nil || vault.repo.RepoId() != vaultId || !vault.current(true) {
			t.Errorf("%s may write no claim in the vault: %v", device.name, err)
		}
		if logIds := record.ingestedLogs(auth); !slices.Equal(logIds, device.ingests) {
			t.Errorf("%s ingests %v, want %v", device.name, logIds, device.ingests)
		}
	}
}
