//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What let a device in, as the log and the config's names say it (device_let_in.go), and the daemon's road to a key that
// lets devices in (daemon_auth_key_approvals.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The first device let itself in, a person's second one theirs, and a key's devices the key: by its name, its maker and
// its role, and whether it still lets others in. The name stays beside the key's statement when the key is renamed, and
// nothing is said where the log can't tell.
func TestWhatLetADeviceIn(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	args := world.args(2, time.Hour)
	text, err := world.preApprove(args)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle := authKey.Bundle()
	signingKey, err := bridge.NewSigningKey(bundle.DelegationSigningSeed)
	if err != nil {
		t.Fatal(err)
	}
	delegation := &testConfigDelegation{id: bundle.DelegationId, signingKey: signingKey, tagIds: []Id{world.ci}, notAfter: args.NotAfter.UnixMilli()}
	admit := func(name string) Id {
		t.Helper()
		agent := world.net.device(name, Id{})
		if verdict := world.net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		return agent.sidecarId
	}

	authKeyId, names := Id{3}, &protocol.ConfigNameTable{}
	head, err := testConfigHead(t, world.net).WithFile(ConfigHeadNamesPath, testConfigMarshal(t, names))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CI runners", "Build farm"} {
		var delegationId []byte
		if name == "CI runners" {
			delegationId = bundle.DelegationId
		}
		if head, err = head.withAuthKeyName(authKeyId, delegationId, name, DefaultConfigAuthKeyNameSettings()); err != nil {
			t.Fatal(err)
		}
	}
	if named, err := head.authKeysNamed(); err != nil || named[authKeyId] == nil || named[authKeyId].Name != "Build farm" || !bytes.Equal(named[authKeyId].DelegationId, bundle.DelegationId) {
		t.Fatalf("the config names %+v, %v", named, err)
	}

	first := admit("first runner")
	letIn := func(sidecarId Id) *DeviceLetIn {
		state := world.net.log.State()
		return state.deviceLetIns(head, world.clock.Now().UnixMilli())(state.SidecarRow(sidecarId))
	}
	if key := letIn(first); key == nil || key.Way != DeviceLetInKey || key.KeyName != "Build farm" || key.MemberId == nil || !key.KeyStands ||
		!bytes.Equal(key.DelegationId, bundle.DelegationId) {
		t.Errorf("the key's first device: %+v", key)
	}
	second := admit("second runner")
	for _, sidecarId := range []Id{first, second} {
		if key := letIn(sidecarId); key == nil || key.KeyStands {
			t.Errorf("a key with no use left still lets devices in: %+v", key)
		}
	}
	if own := letIn(world.net.owner.sidecarId); own == nil || own.Way != DeviceLetInFirst || own.MemberId != nil || own.KeyName != "" {
		t.Errorf("the network's first device: %+v", own)
	}
	state := world.net.log.State()
	if none := state.deviceLetIns(nil, 0)(nil); none != nil {
		t.Errorf("a device of no row: %+v", none)
	}
	if none := (*ConfigState)(nil).deviceLetIns(nil, 0)(state.SidecarRow(first)); none != nil {
		t.Errorf("without a log: %+v", none)
	}
}

// A computer whose person always unlocks it.
type testPersonYes struct{}

func (self testPersonYes) Unlock(ctx context.Context, prompt *PersonUnlockPrompt) error { return nil }

// Whoever shows the key makes its seeds: the daemon signs their public halves, no params or reply of it holds a seed, and
// the key that they make of the answer is the one that the device would have made itself.
func TestDaemonSignsAKeysStatementWithoutItsSecrets(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	daemon.SetPersonUnlock(testPersonYes{})
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonAuthKeyApproveMethods(daemon) {
		methods[method.Name] = method
		if !method.Network || method.Confirm != (method.Name != DaemonMethodAuthKeyApproveCheck) {
			t.Errorf("%s: network %t, confirm %t", method.Name, method.Network, method.Confirm)
		}
	}
	call := func(name string, params any) ([]byte, []byte, error) {
		t.Helper()
		sent, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := methods[name].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: sent, Sidecar: world.sidecar, Confirmed: true, daemon: daemon})
		if err != nil {
			return sent, nil, err
		}
		answered, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		return sent, answered, nil
	}
	for _, c := range []struct {
		tagIds []Id
		want   string
	}{{want: `{}`}, {tagIds: []Id{world.ci}, want: `{}`}} {
		if _, answered, err := call(DaemonMethodAuthKeyApproveCheck, &DaemonAuthKeyApproveCheckParams{TagIds: c.tagIds}); err != nil || string(answered) != c.want {
			t.Errorf("of %v it says %s, %v", c.tagIds, answered, err)
		}
	}
	check := &DaemonAuthKeyApproveCheckReply{}
	if _, answered, err := call(DaemonMethodAuthKeyApproveCheck, &DaemonAuthKeyApproveCheckParams{TagIds: []Id{testConfigId("tag nobody's")}}); err != nil ||
		json.Unmarshal(answered, check) != nil || check.Reason != AuthKeyApproveRole || check.Message == "" {
		t.Errorf("of a tag that nobody owns: %s, %v", answered, err)
	}

	args := world.args(1, time.Hour)
	approval, err := NewPreApproval(args)
	if err != nil {
		t.Fatal(err)
	}
	defer approval.Erase()
	statement := approval.Statement()
	sent, answered, err := call(DaemonMethodAuthKeyApprove, &DaemonAuthKeyApproveParams{SigningPublicKey: statement.SigningPublicKey, ReaderPublicKey: statement.ReaderPublicKey,
		TagIds: statement.TagIds, MaxUses: statement.MaxUses, NotAfterMs: statement.NotAfter.UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	reply := &DaemonAuthKeyApproveReply{}
	if err := json.Unmarshal(answered, reply); err != nil {
		t.Fatal(err)
	}
	signed, err := reply.Signed()
	if err != nil {
		t.Fatal(err)
	}
	text, err := approval.AuthKey(signed)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle, state := authKey.Bundle(), world.net.log.State()
	if row := state.Delegation(bundle.DelegationId); row == nil || row.GetMaxAdmits() != 1 || !bytes.Equal(row.GetReaderXwingPublicKey(), statement.ReaderPublicKey) {
		t.Errorf("the key names the statement %v", row)
	}
	if !bytes.Equal(bundle.GenesisSha256, state.genesisChain[:]) || bundle.HeadVersion != world.net.n {
		t.Errorf("the key's anchor is at %d", bundle.HeadVersion)
	}
	for _, secret := range [][]byte{bundle.DelegationSigningSeed, bundle.DelegationReaderSeed} {
		encoded, err := json.Marshal(secret)
		if err != nil {
			t.Fatal(err)
		}
		for _, crossed := range [][]byte{sent, answered} {
			if bytes.Contains(crossed, bytes.Trim(encoded, `"=`)) || bytes.Contains(crossed, secret) {
				t.Error("a seed of the key crossed the daemon's socket")
			}
		}
	}
	if _, _, err := call(DaemonMethodAuthKeyApprove, &DaemonAuthKeyApproveParams{SigningPublicKey: statement.SigningPublicKey, MaxUses: 1, NotAfterMs: 1}); err == nil {
		t.Error("a statement of no tag was signed")
	}
}

// A Go app's Delegation lets in what the app runs on: it is told apart from an auth key's, whose lists leave it out, and no
// key is said to have let its device in.
func TestAGoAppsDelegationIsNoAuthKeys(t *testing.T) {
	net, _, _ := newTestConfigTagNet(t)
	member, laptop := net.consentedMember("m")
	delegation := net.allowGoApp(laptop, "shop", member, 2)
	process := net.startGoApp(delegation, "shop 1")
	state := net.log.State()
	found := false
	for _, held := range state.DelegationStates() {
		if bytes.Equal(held.DelegationId, delegation.id) {
			found = held.GoApp
		} else if held.GoApp {
			t.Errorf("%x is no Go app's", held.DelegationId)
		}
	}
	if letIn := state.deviceLetIn(state.SidecarRow(process.sidecarId), net.timeMs); !found || letIn != nil {
		t.Errorf("told apart %t, let in %+v", found, letIn)
	}
}
