//go:build !ios_extension

package sidecar

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// TestEvsReceiptChecksRequireIdentityForOwnerBoundRepo follows both receipt paths with a retired native identity.
func TestEvsReceiptChecksRequireIdentityForOwnerBoundRepo(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	repoId, refId := writer.world.repoId, writer.world.refId
	identity := client.args.Identity
	lookups := 0
	client.args.Identity = func() *SidecarIdentity {
		lookups++
		return nil
	}

	if err := client.preDecrypt(t.Context(), repoId, refId, nil); err != nil {
		t.Fatalf("default receipt check on an unbound repo: %v", err)
	}
	if needs, err := client.needsReceipt(repoId); err != nil || needs || lookups != 0 {
		t.Fatalf("unbound repo returned needs=%t with %d identity lookups: %v", needs, lookups, err)
	}

	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	if err := client.preDecrypt(t.Context(), repoId, refId, nil); !errors.Is(err, ErrEvsNoConfig) {
		t.Fatalf("default receipt check after identity loss: %v", err)
	}
	if needs, err := client.needsReceipt(repoId); !errors.Is(err, ErrEvsNoConfig) || needs {
		t.Fatalf("owner-bound repo returned needs=%t after identity loss: %v", needs, err)
	}

	client.args.Identity = identity
	if err := client.preDecrypt(t.Context(), repoId, refId, nil); err != nil {
		t.Fatalf("default receipt check with a writer identity: %v", err)
	}
	if needs, err := client.needsReceipt(repoId); err != nil || needs {
		t.Fatalf("the writer's vault returned needs=%t: %v", needs, err)
	}
}

// TestEvsEpochHeadWithoutIdentityWakesWaiters catches a missing native identity while noting an overdue head.
func TestEvsEpochHeadWithoutIdentityWakesWaiters(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	identity := client.args.Identity
	client.args.Identity = func() *SidecarIdentity { return nil }
	moved := client.epochs.moved(writer.world.repoId, writer.world.refId)
	head := &protocol.EvsHeadSummary{
		Version: 1, Generation: 2, RefKind: protocol.EvsRefKind_EVS_REF_SHARED,
		PathEpoch: &protocol.EvsPathEpoch{
			Current: 1, DueGeneration: 2, DueByMs: client.clock.Now().Add(-client.settings.EpochOverdueAfter - time.Minute).UnixMilli(),
		},
	}
	writer.noteHead(head)
	select {
	case <-moved:
	default:
		t.Fatal("the verified head did not wake its waiter")
	}
	if alarms := writer.overdueAlarms(); alarms != 0 {
		t.Fatalf("raised %d alarms without a writer identity", alarms)
	}

	client.args.Identity = identity
	writer.noteHead(head)
	if alarms := writer.overdueAlarms(); alarms != 1 {
		t.Fatalf("raised %d alarms with the writer identity restored", alarms)
	}
}

// TestEvsPlanWriteRefusesIdentityLossDuringRead retires the client's identity while its verified file read is in flight.
func TestEvsPlanWriteRefusesIdentityLossDuringRead(t *testing.T) {
	writer := newEvsTestWriter(t)
	const path = "note.txt"
	if _, err := writer.write(t, path, []byte("first")); err != nil {
		t.Fatal(err)
	}

	client := writer.test.client
	identity := client.args.Identity
	var identityLost atomic.Bool
	client.args.Identity = func() *SidecarIdentity {
		if identityLost.Load() {
			return nil
		}
		return identity()
	}
	writer.world.beforeRead = func(*protocol.EvsReadRequest) { identityLost.Store(true) }
	plan, err := writer.repo.PlanWrite(t.Context(), &EvsPlanArgs{
		RefName: EvsMainRefName, RefId: writer.world.refId, Generation: 1,
		Writes: []*EvsPathWrite{{Path: path, Content: strings.NewReader("second")}},
	})
	if plan != nil {
		plan.closeContents()
	}
	if !identityLost.Load() || plan != nil || !errors.Is(err, ErrEvsNoConfig) {
		t.Fatalf("planning after the file read and identity loss: %v, %v", plan, err)
	}
}
