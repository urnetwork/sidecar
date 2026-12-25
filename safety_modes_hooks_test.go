//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person turns automatic approval on and, while that waits out a config that moves on, off again. The second choice
// asks for what the file still holds, yet it is the last one, so it is what stands.
func TestSafetyApprovalModeLastChoiceStands(t *testing.T) {
	world, _ := newTestSafetyApprovalWriter(t, `{"version":1,"approvals":{"mode":"ask"}}`)
	waits, ended := make(chan struct{}, 2), make(chan error, 1)
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "approvals.mode.turn" {
			waits <- struct{}{}
		}
	}})
	defer SetTestHooks(nil)
	choose := func(mode string) error {
		return world.core.SetSafetyApprovalSettings(world.core.ctx, testMemberConfigConfirmed, `{"mode":"`+mode+`"}`)
	}
	client := world.core.MemberReplica().evs
	sign, moved := client.args.Sign, 0
	client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
		signed, err := sign(purpose, kind, body, agentId)
		moved += 1
		if moved == 1 {
			world.config.admitMemberDevice("a device admitted while the mode was saved")
			// the first choice's own turn, which nothing of the old kind takes
			select {
			case <-waits:
			default:
			}
			go func() { ended <- choose("ask") }()
			select {
			case <-waits:
			case err := <-ended:
				ended <- err
			}
		}
		return signed, err
	}
	if err := choose("auto"); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if text, _ := testHarnessConfigText(t, world); !strings.Contains(text, `"mode":"ask"`) {
		t.Errorf("the choice taken back stands: %s", text)
	}
}
