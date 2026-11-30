//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The verdict entry is durable before FileVerdict returns (safety_verdict_entry.go; SAFE-M13-08): held at
// safety.verdict.journaled, after the journal and before any decision could be signed, the entry already reaches the
// vault when the requester flushes, so a crash from there leaves a verdict for the retry path. External, on
// record_writer_test.go's world.

package sidecar_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestSafetyVerdictEntryJournaledBeforeItReturns(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	requesterRecord := requester.open()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionFetchUnlistedUrl), Host: "docs.example", Url: "https://docs.example/a",
		TaintReasons: []string{string(sidecar.RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := testRecordParsedRequest(t, world.approvalRequest(requester, action.Bytes, "fetch a page", nil))
	if _, err := requesterRecord.Approvals().FileRequest(request); err != nil {
		t.Fatal(err)
	}
	actionId := action.ActionId(request.ApprovalId())
	entry, err := sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), request.ApprovalId(), actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}

	reached := make(chan struct{})
	release := make(chan struct{})
	key := request.ApprovalId().String()
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, barrierKey string) {
		if name != "safety.verdict.journaled" || barrierKey != key {
			return
		}
		close(reached)
		<-release
	}})
	defer sidecar.SetTestHooks(nil)

	returned := make(chan error, 1)
	go func() {
		_, err := requesterRecord.Approvals().FileVerdict(entry, nil)
		returned <- err
	}()
	select {
	case <-reached:
	case <-time.After(60 * time.Second):
		t.Fatal("FileVerdict never reached its barrier")
	}
	select {
	case err := <-returned:
		t.Fatalf("FileVerdict returned past its barrier: %v", err)
	default:
	}
	// held after the journal: the entry is in the vault once flushed, before FileVerdict returns
	if err := requesterRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	found, err := requesterRecord.Approvals().Verdict(t.Context(), request.ApprovalId())
	if err != nil || found.Sha256 != sha256.Sum256(entry.Bytes) {
		t.Fatalf("the entry at the barrier: %v", err)
	}
	close(release)
	if err := <-returned; err != nil {
		t.Fatal(err)
	}
}
