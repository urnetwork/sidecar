// ur acl unlock: what the switch says, and a change that is shown, confirmed and saved by its digest or not at all.

package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrAclUnlockSavesWhatWasShown(t *testing.T) {
	state, noPolicy := sidecar.AclUnlockOn, false
	var change sidecar.DaemonApprovalsUnlockPolicyChange
	var saved []*sidecar.DaemonApprovalsUnlockPolicyParams
	world := newTestUrAclWorld(t, func(stand *testUrAclEditStand) []*sidecar.DaemonMethod {
		return []*sidecar.DaemonMethod{
			stand.method(sidecar.DaemonMethodApprovalsUnlockPolicy, false, func(call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonApprovalsUnlockPolicyParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				reply := &sidecar.DaemonApprovalsUnlockPolicyReply{State: state, NoPolicy: noPolicy}
				if params.On == nil {
					return reply, nil
				}
				if noPolicy {
					return nil, sidecar.ErrAclUnlockNoPolicy
				}
				planned := change
				planned.On, planned.Unchanged = *params.On, *params.On == (state == sidecar.AclUnlockOn)
				reply.Change = &planned
				return reply, nil
			}),
			stand.method(sidecar.DaemonMethodApprovalsUnlockSet, true, func(call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonApprovalsUnlockPolicyParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if params.On == nil || params.Digest != change.Digest {
					return nil, errors.New("not what was shown")
				}
				saved = append(saved, params)
				state = sidecar.AclUnlockOff
				if *params.On {
					state = sidecar.AclUnlockOn
				}
				return &sidecar.DaemonApprovalsUnlockPolicyReply{State: state}, nil
			}),
		}
	})
	change = sidecar.DaemonApprovalsUnlockPolicyChange{Digest: "d1", Pending: []*sidecar.ConfigLeftOutRecord{
		{Record: sidecar.ConfigHeadPolicyPath, ConfigVersion: 7, SignerId: sidecar.NewId()},
	}}
	// each step's exit, and what ur printed then
	step := func(lines []string, words ...string) (int, string) {
		t.Helper()
		world.out.Reset()
		world.errs.Reset()
		code := world.run(lines, append([]string{"unlock"}, words...)...)
		world.stand.sync()
		return code, world.out.String() + world.errs.String()
	}

	if code, text := step(nil); code != urExitOk || !strings.HasPrefix(text, "on: ") {
		t.Errorf("the switch: exit %d, %s", code, text)
	}
	if code, text := step([]string{"y"}, "on"); code != urExitOk || !strings.Contains(text, "Nothing changed") {
		t.Errorf("on where it is on: exit %d, %s", code, text)
	}
	if code, text := step(nil, "off"); code == urExitOk {
		t.Errorf("off without a terminal: %s", text)
	}
	if code, text := step([]string{"n"}, "off"); code != urExitOk || !strings.Contains(text, "nothing changed") || !strings.Contains(text, "config version 7") {
		t.Errorf("a no: exit %d, %s", code, text)
	}
	change.FailedTests = 1
	if code, text := step([]string{"y"}, "off"); code == urExitOk || !strings.Contains(text, "tests of the policy fail") {
		t.Errorf("a policy whose test fails: exit %d, %s", code, text)
	}
	change.FailedTests, change.PreviewOnly = 0, true
	if code, text := step([]string{"y"}, "off"); code == urExitOk {
		t.Errorf("a computer that saves no config: %s", text)
	}
	change.PreviewOnly = false
	if len(saved) != 0 {
		t.Fatalf("saved %+v", saved)
	}
	if code, text := step([]string{"y"}, "off"); code != urExitOk || len(saved) != 1 || *saved[0].On || saved[0].Digest != "d1" || !strings.Contains(text, "is off") {
		t.Errorf("off: exit %d, %s, saved %+v", code, text, saved)
	}
	noPolicy = true
	if code, text := step([]string{"y"}, "on"); code == urExitOk || !strings.Contains(text, "ur acl start") || len(saved) != 1 {
		t.Errorf("a network without rules: exit %d, %s", code, text)
	}
}
