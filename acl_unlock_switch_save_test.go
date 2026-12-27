//go:build !sidecar_http && !js

// The unlock's switch saved through a Team's writer on T2's fake api, the readers recompiling the head (owner decision
// 1151; D-CORE-13): off lands and leaves the rows as they were, on takes it back, and a network with no document, an
// origin that is not the person's confirmation and a head that moved save nothing.

package sidecar_test

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
)

func TestAclUnlockSwitchLands(t *testing.T) {
	world := newTestAclSaveWorld(t)
	head, _ := world.head()
	if _, _, err := sidecar.PlanAclUnlock(world.ctx, head, world.caughtUp(world.client), false, world.clock.Now(), nil); !errors.Is(err, sidecar.ErrAclUnlockNoPolicy) {
		t.Fatalf("a network with no document: %v", err)
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, world.plan(testAclSavePolicyA)); err != nil {
		t.Fatal(err)
	}
	turn := func(on bool) (*sidecar.AclSavePlan, bool) {
		t.Helper()
		head, _ := world.head()
		plan, unchanged, err := sidecar.PlanAclUnlock(world.ctx, head, world.caughtUp(world.client), on, world.clock.Now(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return plan, unchanged
	}
	reads := func() *sidecar.AclUnlockSwitch {
		t.Helper()
		head, _ := world.head()
		input, err := sidecar.NewAclCompileInput(head, sidecar.ConfigCompileRowsOf(world.caughtUp(world.client)))
		if err != nil {
			t.Fatal(err)
		}
		local, err := sidecar.CompileAclLocal(input)
		if err != nil {
			t.Fatal(err)
		}
		return local.UnlockSwitch()
	}
	if _, unchanged := turn(true); !unchanged || reads().State != sidecar.AclUnlockOn {
		t.Fatal("a policy that says nothing of it is not on")
	}

	before, err := world.caughtUp(world.client).Acl()
	if err != nil {
		t.Fatal(err)
	}
	off, unchanged := turn(false)
	stale, _ := turn(false)
	if unchanged || len(off.Preview.RulesAdded)+len(off.Preview.RulesRemoved)+len(off.Preview.Readers) != 0 {
		t.Fatalf("turning it off changes %+v", off.Preview)
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, off); err != nil {
		t.Fatal(err)
	}
	saved, _ := world.head()
	if document := saved.File(sidecar.ConfigHeadPolicyPath); reads().State != sidecar.AclUnlockOff ||
		!bytes.Equal(bytes.Replace(document, []byte(`, "evidenceUnlock": false`), nil, 1), []byte(testAclSavePolicyA)) {
		t.Fatalf("saved %s", document)
	}
	after, err := world.caughtUp(world.client).Acl()
	if err != nil || !proto.Equal(before.Rows(), after.Rows()) {
		t.Fatalf("the switch moved the rows: %v", err)
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, stale); !errors.Is(err, sidecar.ErrAclSaveStale) {
		t.Errorf("a plan whose head moved: %v", err)
	}

	on, unchanged := turn(true)
	if unchanged {
		t.Fatal("turning it back on changes nothing")
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, on); err != nil || reads().State != sidecar.AclUnlockOn {
		t.Fatalf("back on: %v, %+v", err, reads())
	}
}

func TestApprovalUnlockSwitchTakesThePersonsConfirmationAlone(t *testing.T) {
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed, 0} {
		if pin, err := (&sidecar.Sidecar{}).SaveApprovalUnlockSwitch(t.Context(), true, [32]byte{}, origin); !errors.Is(err, sidecar.ErrSidecarActMode) || pin != nil {
			t.Errorf("origin %d: %v, %v", origin, pin, err)
		}
	}
}
