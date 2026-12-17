//go:build !ios_extension && !sidecar_http && !js

// A continuation on Community while the store's holder is away (session_continue.go's store row; D-HARN-17): a read of
// the run that this device's cache cannot answer answers EVS_HOLDER_OFFLINE naming the holder, and nothing is planned.

package sidecar

import (
	"errors"
	"fmt"
	"testing"
)

// Continue, fork, clone and the run's work history, read while the store's holder is away, each answer the
// holder-offline error naming the holder by its device name and sidecar_id and never the run; another read failure
// stays as it is.
func TestSessionContinueHolderOfflineNamesHolder(t *testing.T) {
	world := newTestRecordBodyWorld()
	holderId := NewId()
	streams := &testRunEntriesStreams{
		err: fmt.Errorf("record: sync: %w", &EvsHolderOfflineError{HolderId: holderId, Holder: "Office NAS"}),
	}
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId: world.writerId, IdentityPublicKey: testIdentityPublicKey(world.key), Store: evsTestDiskStore(t),
		Sign: testRecordSigner(world.writerId, world.key), Streams: streams,
		Auth: func() RecordAuthView { return world.auth }, Settings: defaultSidecarRecordSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	continuer, err := NewSessionContinue(&SessionContinueArgs{Reader: record.SessionReader()})
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	specs := []*SessionContinueSpec{
		{RunId: runId},
		{RunId: runId, Act: SessionContinueActFork, At: "0123456789abcdef"},
		{RunId: runId, Act: SessionContinueActClone},
	}
	for _, spec := range specs {
		plan, err := continuer.Plan(t.Context(), spec)
		if plan != nil {
			t.Fatalf("%s planned from a read the holder did not answer: %+v", spec.Act, plan)
		}
		harnessHolderOfflineTestAnswer(t, err, "Office NAS", holderId, runId.String())
	}
	history, err := continuer.WorkHistory(t.Context(), runId, 0)
	if history != nil {
		t.Fatalf("work history from a read the holder did not answer: %+v", history)
	}
	harnessHolderOfflineTestAnswer(t, err, "Office NAS", holderId, runId.String())
	if streams.calls != len(specs)+1 {
		t.Fatalf("the store was asked %d times, want %d", streams.calls, len(specs)+1)
	}

	fault := errors.New("listing interrupted")
	streams.err = fault
	if _, err := continuer.Plan(t.Context(), &SessionContinueSpec{RunId: runId}); !errors.Is(err, fault) ||
		errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("another read failure answered as the holder away: %v", err)
	}
}
