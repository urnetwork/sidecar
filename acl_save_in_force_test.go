//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The preview of a policy stands on the records in force, as the save does (config_records_in_force.go).

package sidecar_test

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The preview of a policy reads the settings in force, as the save does: it names the record the save leaves out,
// signs none of it, and the save it confirms lands under the preview's digest.
func TestAPreviewReadsTheSettingsInForce(t *testing.T) {
	world := newTestLeftOutWorld(t)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	source := []byte(testAclSavePolicyA)
	plan, err := world.running.PlanAclPolicy(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if !world.names(plan.LeftOut) {
		t.Errorf("the preview leaves out %+v", plan.LeftOut)
	}
	for name, head := range map[string]*sidecar.ConfigHead{"stands on": plan.BaseHead, "makes": plan.Head} {
		if settings, _, err := head.ServiceSettings(); err != nil || settings.GetSelfAdmit() == protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF {
			t.Errorf("the head the preview %s holds the IT admin's settings: %v, %v", name, settings, err)
		}
	}
	leftOut, err := world.running.ConfigSaveLeftOut(func() error {
		_, err := world.running.SaveAclPolicy(ctx, source, plan.Digest, sidecar.SidecarActConfirmed)
		return err
	})
	if err != nil || !world.names(leftOut) {
		t.Errorf("the save leaves out %+v: %v", leftOut, err)
	}
	if !world.client.State().SelfAdmit() {
		t.Error("the save took the IT admin's self_admit")
	}
	if again, err := world.running.PlanAclPolicy(ctx, source); err != nil || len(again.LeftOut) != 0 {
		t.Errorf("a preview over the network's own records leaves out %+v: %v", again, err)
	}
}
