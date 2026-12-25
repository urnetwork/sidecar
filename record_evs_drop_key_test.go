//go:build !sidecar_http

package sidecar_test

// A deposit into a log whose drop key waits for a rotation.

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A deposit into a log whose drop key waits for a rotation answers so at once: the record's one pump carries the
// vault's pushes too, a person's request to approve among them, and a deposit that waited in it would hold them for
// minutes (START-4). The same deposit goes once a rotation stands.
func TestRecordEvsDepositDoesNotWaitForARotation(t *testing.T) {
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	depositorId := sidecar.NewId()
	if err := world.Grant(repoId, depositorId, sidecartest.RecordStreamsScope{Deposit: true}); err != nil {
		t.Fatal(err)
	}
	streams := world.For(depositorId)
	deposit := func() error {
		_, err := streams.Deposit(t.Context(), repoId, &sidecar.RecordStreamDeposit{
			PushId: sidecar.NewEvsPushId(), DepositorSidecarId: depositorId, DepositId: sidecar.Id(sidecar.NewEvsRandomToken()),
			Batch: sidecar.BlobOf([]byte("a line of the team's record")), AuthPin: world.Pin(),
		})
		return err
	}
	if err := deposit(); err != nil {
		t.Fatal(err)
	}
	// the generation's drop key lapses
	world.clock.Advance(sidecartest.DefaultFakeGkmSettings().DropKeyLifetime + time.Hour)
	asked := world.clock.Now()
	if err := deposit(); !errors.Is(err, sidecar.ErrGkmWait) {
		t.Fatalf("a deposit whose drop key waits answers %v", err)
	}
	if waited := world.clock.Now().Sub(asked); waited != 0 {
		t.Fatalf("the deposit waited %s for a rotation", waited)
	}
	if _, err := world.gkmClient(world.ownerId).RotateRepo(t.Context(), repoId); err != nil {
		t.Fatal(err)
	}
	if err := deposit(); err != nil {
		t.Fatalf("a deposit under the new generation: %v", err)
	}
}
