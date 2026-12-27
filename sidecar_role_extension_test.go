//go:build ios_extension && !sidecar_http

// The forwarding role's shared call sites refuse app operations with no sidecar
// keystore, writer, stream store or search snapshot to consult.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A network id on an open host cannot start the sidecar or unlock a browser admission.
func TestForwardingLegKeepsTheSidecarUnenrolled(t *testing.T) {
	networkId := Id{1}
	host := &Sidecar{networkId: &networkId}
	host.lifecycle.state = SidecarStateUnenrolled
	if prepareCloudRevokeHost != nil {
		t.Fatal("the forwarding host installed cloud provider adapters")
	}
	if _, _, _, err := host.deviceRevokeState(); !errors.Is(err, ErrSidecarDevicesPrecondition) {
		t.Fatalf("forwarding admitted a device revocation: %v", err)
	}
	host.reconcileOpen()
	if host.lifecycleState() != SidecarStateUnenrolled || host.runningGeneration() != nil {
		t.Fatal("the forwarding host started a sidecar generation")
	}
	if err := sidecarDecideAdmission(t.Context(), host, nil, nil, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalAuthority) {
		t.Errorf("device admission returned %v", err)
	}
	if err := host.checkBrowserAdmissionDependency(t.Context(), &browserAdmissionDependency{}); !errors.Is(err, ErrSidecarActRefused) {
		t.Errorf("pending browser statement returned %v", err)
	}
	retained := sidecarRetainedNetwork{NetworkId: networkId, OldSidecarId: Id{2}}
	instance := &SidecarInstance{
		ctx:      t.Context(),
		state:    NewMonitorValue(SidecarInstanceOpen),
		document: &sidecarStateDocument{RetainedNetworks: []sidecarRetainedNetwork{retained}},
	}
	if err := instance.ConfirmNewNetworkDevice(networkId, SidecarSignIn{}); !errors.Is(err, ErrSidecarStartOverStore) {
		t.Errorf("confirming a lost device returned %v", err)
	}
	record := SidecarNetworkRecord{NetworkId: networkId, ClientId: Id{3}, SidecarId: Id{4}, ConnectInstanceId: Id{5}, Generation: 1}
	if err := instance.RecordNetwork(record); !errors.Is(err, ErrSidecarStartOverPending) {
		t.Errorf("recording metadata for a pending replacement returned %v", err)
	}
	if err := instance.commitNetworkRecord(record, false, func() error {
		t.Fatal("the forwarding host ran an enrollment check")
		return nil
	}); !errors.Is(err, ErrSidecarStartOverStore) {
		t.Errorf("committing a replacement returned %v", err)
	}
	pending := instance.PendingStartOverNetworks()
	if len(pending) != 1 || pending[0].NetworkId != networkId || pending[0].OldSidecarId != retained.OldSidecarId || len(instance.Networks()) != 0 {
		t.Fatal("the forwarding host changed the pending replacement")
	}
}

// Even an enabled search setting cannot retain a name or open a write checkpoint on the config reader's leg.
func TestForwardingLegReadsWithoutSearchOrWriteRecovery(t *testing.T) {
	repo := &EvsRepo{client: &EvsClient{}}
	repo.client.searchNames.Store(true)
	if observer := repo.searchReadObserver(&EvsReadArgs{}); observer != nil {
		t.Fatal("the extension installed a search observer")
	}
	if fields, err := repo.erasedBaseFields(t.Context(), nil, nil); fields != nil || !errors.Is(err, ErrEvsErased) {
		t.Errorf("opening an erased write base returned %v, %v", fields, err)
	}
}

// With no programs.share reader on this leg, even a well-formed share must fail
// the device policy before reaching the default gate (QD-1932).
func TestForwardingLegRefusesProgramShares(t *testing.T) {
	body := []byte("frozen program")
	digest := sha256.Sum256(body)
	canonical, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind:    uint32(SidecarActionProgramShare),
		Version: canonicalActionVersionCompute,
		DeviceAction: &protocol.DeviceActionFields{
			Tool: "program.share", Target: "programs.example", Title: "Share the program",
			Body: body, BodySha256: digest[:],
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	action, err := NewSidecarAction(canonical, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Sidecar{}).Authorize(t.Context(), action, nil); !errors.Is(err, ErrSidecarActionPolicy) {
		t.Errorf("sharing a program returned %v, want the device policy refusal", err)
	}
}

// Shared callers cannot open a record, recover a capture, advance a writer or allocate a peer stream id.
func TestForwardingLegRefusesRecordAndPeerStreamStores(t *testing.T) {
	if record, err := (&Sidecar{}).Record(); record != nil || !errors.Is(err, ErrRecordStreamsUnavailable) {
		t.Fatalf("opening a record returned %v, %v", record, err)
	}
	writer := &recordWriter{}
	if err := writer.finishCaptureWithLock(); !errors.Is(err, ErrRecordStreamsUnavailable) {
		t.Errorf("recovering a capture returned %v", err)
	}
	if refs, err := writer.sealRoutes(nil, nil, nil); refs != nil || !errors.Is(err, ErrRecordStreamsUnavailable) {
		t.Errorf("sealing a capture returned %v, %v", refs, err)
	}
	if err := (&SidecarRecord{}).PrepareDirectWrites(t.Context()); !errors.Is(err, ErrRecordStreamsUnavailable) {
		t.Errorf("preparing direct writes returned %v", err)
	}
	runId := Id{1}
	args := &RecordExportArgs{RunId: &runId, Bodies: true, Format: RecordExportFormatPi, Confirmed: true}
	if exported, err := (&RecordExport{}).Export(t.Context(), args); exported != nil || !errors.Is(err, ErrRecordExportArgs) {
		t.Errorf("exporting a Pi session returned %v, %v", exported, err)
	}
	body, err := proto.Marshal(&protocol.SessionEntryBody{Item: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	entry := &RecordReadEntry{
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindSessionEntry)}},
		Body:   body,
	}
	if fields, err := recordExportPrivateLine(nil, nil, entry, &Redactor{}, nil); fields != nil || !errors.Is(err, ErrRecordExportArgs) {
		t.Errorf("exporting a session body returned %v, %v", fields, err)
	}
	if id, err := reserveStoredStreamIds(nil); id != 0 || !errors.Is(err, errSubprotocolClosed) {
		t.Errorf("reserving a peer stream id returned %d, %v", id, err)
	}
}
