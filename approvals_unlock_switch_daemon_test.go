//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The admins' switch for approving with a computer's unlock over ur daemon (owner decisions 1151, 1209), on a network
// with a signed policy and a config writer: what it says, the plan that a page shows, who may save it, and that a save
// is the plan that was shown or nothing.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestApprovalsUnlockSwitchOverTheDaemon(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, true)
	core := world.core
	methods := map[string]*DaemonMethod{}
	hosted := []DaemonNetwork{{NetworkId: core.Identity().NetworkId, Sidecar: core}}
	for _, method := range DaemonApprovalsUnlockPolicyMethods(func() []DaemonNetwork { return hosted }) {
		methods[method.Name] = method
	}
	policy, set := methods[DaemonMethodApprovalsUnlockPolicy], methods[DaemonMethodApprovalsUnlockSet]
	if len(methods) != 2 || policy == nil || policy.Confirm || !policy.Network || set == nil || !set.Confirm || !set.Network {
		t.Fatalf("the methods: %+v", methods)
	}
	ask := func(method *DaemonMethod, params string, change func(call *DaemonCall)) (*DaemonApprovalsUnlockPolicyReply, error) {
		call := &DaemonCall{
			Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(os.Getpid())}, Params: json.RawMessage(params), NetworkId: core.Identity().NetworkId,
			Sidecar: core, Confirmed: true, SessionDone: make(chan struct{}),
		}
		if change != nil {
			change(call)
		}
		result, err := method.Handler(t.Context(), call)
		reply, _ := result.(*DaemonApprovalsUnlockPolicyReply)
		return reply, err
	}
	document := func() string { return string(world.ref.tip.Head.File(ConfigHeadPolicyPath)) }

	// a policy this device has not compiled has no answer, and is not read as on
	if reply, err := ask(policy, `{}`, nil); !errors.Is(err, ErrComputePolicyUnread) || reply != nil {
		t.Fatalf("a policy not read yet: %+v, %v", reply, err)
	}
	compiled := func() {
		t.Helper()
		local, _ := testAutoMustLocal(t, document(), 0)
		core.ConfigFollower().aclFollower = &AclFollower{localInstalled: NewMonitorValue(local), cancel: func() {}}
	}
	compiled()
	if reply, err := ask(policy, `{}`, nil); err != nil || reply.State != AclUnlockOn || reply.NoPolicy || reply.Change != nil {
		t.Fatalf("a policy that says nothing of it: %+v, %v", reply, err)
	}
	shown, err := ask(policy, `{"on": false}`, nil)
	if err != nil || shown.State != AclUnlockOn || shown.Change == nil || shown.Change.On || shown.Change.Unchanged || shown.Change.PreviewOnly ||
		shown.Change.FailedTests != 0 || len(shown.Change.Digest) != 64 {
		t.Fatalf("the plan that turns it off: %+v, %v", shown, err)
	}
	if same, err := ask(policy, `{"on": true}`, nil); err != nil || same.Change == nil || !same.Change.Unchanged {
		t.Fatalf("the plan that leaves it on: %+v, %v", same, err)
	}

	// nothing but the person's own confirmed call saves, and only what was shown
	off := fmt.Sprintf(`{"on": false, "digest": %q}`, shown.Change.Digest)
	for name, change := range map[string]func(call *DaemonCall){
		"no confirmation": func(call *DaemonCall) { call.Confirmed = false },
		"an mcp session":  func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp },
		"an agent":        func(call *DaemonCall) { call.Hello.Agent = "lead" },
		"a container":     func(call *DaemonCall) { call.Hello.fromContainer = true },
	} {
		if reply, err := ask(set, off, change); !errors.Is(err, ErrSidecarActMode) || reply != nil {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
	}
	// nor one whose process can't be told from an agent's
	served := hosted
	hosted = nil
	if reply, err := ask(set, off, nil); !errors.Is(err, ErrSidecarActMode) || reply != nil {
		t.Errorf("a caller that no network vouches for: %+v, %v", reply, err)
	}
	hosted = served
	for params, want := range map[string]error{
		`{"on": false}`:               ErrApprovalsUnlockPolicyInvalid,
		`{"digest": "00"}`:            ErrApprovalsUnlockPolicyInvalid,
		`{"on": false, "digest": ""}`: ErrApprovalsUnlockPolicyInvalid,
		`{"on": false, "digest": "` + strings.Repeat("0", 64) + `"}`:                ErrAclSaveUnconfirmed,
		fmt.Sprintf(`{"on": true, "digest": %q}`, shown.Change.Digest):              ErrAclSaveUnconfirmed,
		fmt.Sprintf(`{"on": false, "digest": %q, "force": 1}`, shown.Change.Digest): ErrApprovalsUnlockPolicyInvalid,
	} {
		if reply, err := ask(set, params, nil); !errors.Is(err, want) || reply != nil {
			t.Errorf("%s: %+v, %v", params, reply, err)
		}
	}
	if reply, err := ask(policy, off, nil); !errors.Is(err, ErrApprovalsUnlockPolicyInvalid) || reply != nil {
		t.Errorf("the reading with a digest: %+v, %v", reply, err)
	}
	if world.ref.prepared != 0 || document() != "{}\n" {
		t.Fatalf("the refused calls prepared %d pushes, and the document is %s", world.ref.prepared, document())
	}

	if reply, err := ask(set, off, nil); err != nil || reply.State != AclUnlockOff || world.ref.prepared != 1 {
		t.Fatalf("turned off: %+v, %v, %d pushes", reply, err, world.ref.prepared)
	}
	if document() != "{\"evidenceUnlock\": false}\n" {
		t.Fatalf("saved %s", document())
	}
	compiled()
	if reply, err := ask(policy, `{}`, nil); err != nil || reply.State != AclUnlockOff {
		t.Errorf("after the save: %+v, %v", reply, err)
	}
	// the plan that was shown stood on the policy before
	if reply, err := ask(set, off, nil); !errors.Is(err, ErrAclSaveUnconfirmed) || reply != nil || world.ref.prepared != 1 {
		t.Errorf("the same plan again: %+v, %v, %d pushes", reply, err, world.ref.prepared)
	}
}
