// ur devices, ur devices revoke and ur approve <proposal_id> against an in-process daemon (CORE-M3-04; D-CORE-20,
// D-CORE-13, FS-98's CLI rows): the plan on the terminal, a signature only after a yes on /dev/tty, never without a
// terminal, and the signing methods refused to a harness hook's session and an unconfirmed control call. The daemon
// here answers the devices methods as a test scripts them and records each call; the root's own handlers are tested
// in daemon_devices_test.go, and through a real daemon and Sidecar in sidecartest's FS-98 schedules.

package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One devices call the daemon took.
type testUrDevicesCall struct {
	method    string
	confirmed bool
	params    json.RawMessage
}

// The devices methods, scripted: each answers what a test set and records its call.
type testUrDevices struct {
	stateLock sync.Mutex
	calls     []*testUrDevicesCall
	list      *sidecar.DaemonDevicesListReply
	waiting   *sidecar.DaemonDevicesWaitingReply
	preview   *sidecar.DaemonDevicesPreviewReply
	named     *sidecar.DaemonDevicesNameReply
	revoke    *sidecar.DaemonDevicesRevokeReply
	refuse    sidecar.DaemonDevicesRefuseReply
	keep      sidecar.DaemonDevicesKeepReply
	proposal  *sidecar.DaemonDevicesProposalReply
	cosign    *sidecar.DaemonDevicesCosignReply
	// how long the person takes at a signing call's presence prompt
	promptTime time.Duration
}

func (self *testUrDevices) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, answer func() any) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrDevicesCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			if confirm {
				time.Sleep(self.promptTime)
			}
			return answer(), nil
		}}
	}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodDevicesList, false, func() any { return self.list }),
		{Name: sidecar.DaemonMethodDevicesWaiting, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if self.waiting == nil {
				return nil, errors.New("a synthetic failure")
			}
			return self.waiting, nil
		}},
		method(sidecar.DaemonMethodDevicesPreview, false, func() any { return self.preview }),
		method(sidecar.DaemonMethodDevicesKeep, false, func() any { return &self.keep }),
		method(sidecar.DaemonMethodDevicesName, true, func() any { return self.named }),
		method(sidecar.DaemonMethodDevicesRevoke, true, func() any { return self.revoke }),
		method(sidecar.DaemonMethodDevicesRefuse, true, func() any { return &self.refuse }),
		method(sidecar.DaemonMethodDevicesProposal, false, func() any { return self.proposal }),
		method(sidecar.DaemonMethodDevicesCosign, true, func() any { return self.cosign }),
		// what ur approve asks of an id that is no revocation's
		method(sidecar.DaemonMethodTeamAccess, false, func() any { return &sidecar.TeamAccess{} }),
	}
}

// The calls of method so far.
func (self *testUrDevices) callsOf(method string) []*testUrDevicesCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*testUrDevicesCall{}
	for _, call := range self.calls {
		if call.method == method {
			calls = append(calls, call)
		}
	}
	return calls
}

// A daemon serving the scripted devices methods, and a ur on its socket.
func startTestDevicesDaemon(t *testing.T, devices *testUrDevices) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range devices.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A plan of a lost revocation of deviceId under Presence, listing two keys the device registered.
func testDevicesPlan(deviceId sidecar.Id, keyIds ...string) *sidecar.DaemonDeviceRevokePlan {
	plan := &sidecar.DaemonDeviceRevokePlan{
		PlanId:     sidecar.NewId(),
		SidecarId:  deviceId,
		Reason:     sidecar.DeviceRevokeLost,
		Items:      []*sidecar.DaemonDeviceRevokeItem{},
		Signatures: 1,
		Presence:   true,
	}
	for _, keyId := range keyIds {
		plan.Items = append(plan.Items, &sidecar.DaemonDeviceRevokeItem{
			Effect: sidecar.DeviceRevokeEffectKey, Kind: sidecar.DeviceRevokeKindKey, Id: keyId, Name: "presence", Position: 8,
		})
	}
	return plan
}

// ur devices prints each device a line, this one first as the daemon lists them, and the removed ones of which something
// is still being saved or was not kept.
func TestDevicesListsEachDevice(t *testing.T) {
	thisId, phoneId, oldId, lostId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	devices := &testUrDevices{list: &sidecar.DaemonDevicesListReply{Devices: []*sidecar.DaemonDevice{
		{SidecarId: thisId, This: true, State: sidecar.MemberDeviceLive, AdmittedAtMs: 1_800_000_000_000},
		{SidecarId: phoneId, Name: "phone", State: sidecar.MemberDevicePending, ReadOnly: true},
	}, Saving: []sidecar.Id{oldId}, NotKept: []sidecar.Id{lostId}}}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "devices"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 || lines[2] != "what is kept of removed device "+oldId.String()+" is still being saved" ||
		!strings.HasPrefix(lines[3], "the notes and settings of removed device "+lostId.String()+" were not kept: another removal of it came first, or this device can't tell") {
		t.Fatalf("the list: %q", stdout.String())
	}
	if !strings.HasPrefix(lines[0], thisId.String()) || !strings.Contains(lines[0], "this device") ||
		!strings.Contains(lines[0], "admitted 2027-01-15T08:00:00Z") || !strings.HasPrefix(lines[1], phoneId.String()+"  phone  pending, read-only") {
		t.Errorf("the list: %q", stdout.String())
	}
}

// The devices that wait to be let in follow the ones that are in, with what ur approve device takes. A name is what the
// device says, so no control character of it reaches the terminal. Without the server the rest is listed still.
func TestDevicesListsWhatWaits(t *testing.T) {
	thisId, phoneId, tabletId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	devices := &testUrDevices{
		list: &sidecar.DaemonDevicesListReply{Devices: []*sidecar.DaemonDevice{{SidecarId: thisId, This: true, State: sidecar.MemberDeviceLive}}},
		waiting: &sidecar.DaemonDevicesWaitingReply{Devices: []*sidecar.SidecarWaitingDevice{
			{SidecarId: phoneId, DeviceName: "Pocket\x1b[2Jphone\nphone", CreateTime: time.UnixMilli(1_800_000_000_000)},
			{SidecarId: tabletId, CreateTime: time.UnixMilli(1_800_000_000_000)},
		}},
	}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "devices"}); code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], thisId.String()) || !strings.HasPrefix(lines[1], phoneId.String()+"  ") ||
		!strings.HasSuffix(lines[1], "  waits to be let in, set up 2027-01-15T08:00:00Z") || strings.Contains(stdout.String(), "\x1b") ||
		!strings.HasPrefix(lines[2], tabletId.String()+"  -  waits") || !strings.Contains(lines[3], "ur approve device <sidecar_id>") ||
		!strings.Contains(lines[4], "ur devices refuse <sidecar_id>") {
		t.Errorf("the list: %q", stdout.String())
	}

	devices.waiting = nil
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "devices"}); code != urExitOk || !strings.HasPrefix(stdout.String(), thisId.String()) ||
		strings.Contains(stdout.String(), "ur approve device") || !strings.Contains(stderr.String(), "can't be listed now") {
		t.Errorf("without the server: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
}

// ur devices refuse asks on the terminal, sends the one device, and says why nothing came of it.
func TestDevicesRefuse(t *testing.T) {
	phoneId := sidecar.NewId()
	for _, c := range []struct {
		name, device, answer, code, want string
		calls                            int
	}{
		{name: "a no", device: phoneId.String(), answer: "n", want: "the device still waits"},
		{name: "no id", device: "phone", answer: "y", want: "supply the sidecar ID"},
		{name: "a yes", device: phoneId.String(), answer: "y", calls: 1},
		{name: "in already", device: phoneId.String(), answer: "y", code: sidecar.SidecarRefuseSettled, want: "let in or taken out already", calls: 1},
		{name: "gone", device: phoneId.String(), answer: "y", code: sidecar.SidecarRefuseGone, want: "waits no more", calls: 1},
		{name: "another's", device: phoneId.String(), answer: "y", code: sidecar.SidecarRefuseForbidden, want: "an Owner, Admin or IT admin", calls: 1},
	} {
		devices := &testUrDevices{}
		if c.code != "" {
			devices.refuse.Refusal = &sidecar.DaemonDeviceRefusal{Code: c.code}
		}
		cli, stdout, stderr := newTestUrCli(startTestDevicesDaemon(t, devices).socketPath)
		tty := &testTty{lines: []string{c.answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), []string{"ur", "devices", "refuse", c.device})
		if (code == urExitOk) != (c.want == "") || !strings.Contains(stderr.String(), c.want) || c.want == "" && !strings.Contains(stdout.String(), "is refused") {
			t.Errorf("%s: exit %d: %q %q", c.name, code, stdout, stderr)
		}
		calls := devices.callsOf(sidecar.DaemonMethodDevicesRefuse)
		if len(calls) != c.calls || c.calls == 1 && (!calls[0].confirmed || !strings.Contains(string(calls[0].params), phoneId.String())) {
			t.Errorf("%s: %d calls", c.name, len(calls))
		}
	}
}

// ur approve lists a computer that joined with a key and waits, though no request of it is open here: "nothing waits" would
// leave both computers without a word. One whose item is open is listed once, by that item.
func TestApproveListsTheDevicesThatWait(t *testing.T) {
	laptopId, phoneId, approvalId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	devices := &testUrDevices{waiting: &sidecar.DaemonDevicesWaitingReply{Devices: []*sidecar.SidecarWaitingDevice{
		{SidecarId: laptopId, DeviceName: "laptop", CreateTime: time.UnixMilli(1_800_000_000_000)},
		{SidecarId: phoneId, DeviceName: "phone", CreateTime: time.UnixMilli(1_800_000_000_000)},
	}}}
	target := &testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{{ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmission, SidecarId: &phoneId, Decisions: []string{sidecar.SidecarDecisionApprove}}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, method := range devices.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	code := cli.main(t.Context(), []string{"ur", "approve"})
	out := stdout.String()
	if code != urExitOk || !strings.Contains(out, approvalId.String()) || !strings.Contains(out, laptopId.String()+"  laptop  waits to be let in") ||
		strings.Contains(out, phoneId.String()+"  phone  waits") || !strings.Contains(out, "ur approve device <sidecar_id>") || strings.Contains(out, "nothing waits") {
		t.Errorf("exit %d: %q", code, out)
	}

	target.items, devices.waiting = nil, &sidecar.DaemonDevicesWaitingReply{}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk || !strings.Contains(stdout.String(), "nothing waits") {
		t.Errorf("with none: exit %d: %q", code, stdout)
	}
}

// The presence prompt may stand longer than a call takes: ur devices revoke waits for the person and tells what was
// signed, never that it timed out.
func TestRevokeWaitsForThePersonAtThePrompt(t *testing.T) {
	phoneId := sidecar.NewId()
	devices := &testUrDevices{
		preview:    &sidecar.DaemonDevicesPreviewReply{Plan: testDevicesPlan(phoneId, strings.Repeat("ab", 32), strings.Repeat("cd", 32))},
		revoke:     &sidecar.DaemonDevicesRevokeReply{Position: 41, VaultRead: true},
		promptTime: 2 * time.Second,
	}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	code := cli.main(t.Context(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have"})
	if code != urExitOk || !strings.Contains(stdout.String(), "revoked at entry 41") {
		t.Errorf("exit %d: %q, %q", code, stdout.String(), stderr.String())
	}
}

// ur devices name sends the confirmed call only after a yes on the terminal, for a label a device may have, and prints the
// name the network shows for the device, a later admission's suffix included.
func TestDevicesNameAsksBeforeItNamesADevice(t *testing.T) {
	phoneId := sidecar.NewId()
	devices := &testUrDevices{named: &sidecar.DaemonDevicesNameReply{SidecarId: phoneId, Name: "phone-2"}}
	daemon := startTestDevicesDaemon(t, devices)
	for _, c := range []struct {
		arguments []string
		answer    string
		exit      int
		says      string
		params    string
	}{
		{arguments: []string{phoneId.String(), "phone"}, answer: "n", exit: urExitOk, says: "nothing changed"},
		{arguments: []string{phoneId.String(), "phone"}, exit: urExitFailed, says: errUrNoTty.Error()},
		{arguments: []string{phoneId.String(), "Dana's phone"}, answer: "y", exit: urExitFailed, says: sidecar.ErrConfigClientNameInvalid.Error()},
		{arguments: []string{phoneId.String(), "phone"}, answer: "y", exit: urExitOk, says: phoneId.String() + " is phone-2 now",
			params: fmt.Sprintf(`{"device":%q,"name":"phone"}`, phoneId)},
		{arguments: []string{"phone-2", "--clear"}, answer: "y", exit: urExitOk, says: phoneId.String() + " has no name now", params: `{"device":"phone-2"}`},
	} {
		before := len(devices.callsOf(sidecar.DaemonMethodDevicesName))
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) {
			if c.answer == "" {
				return nil, errors.New("no terminal")
			}
			return &testTty{lines: []string{c.answer}}, nil
		}
		code := cli.main(t.Context(), append([]string{"ur", "devices", "name"}, c.arguments...))
		if said := stdout.String() + stderr.String(); code != c.exit || !strings.Contains(said, c.says) {
			t.Errorf("ur devices name %q answered %q: exit %d, %q", c.arguments, c.answer, code, said)
		}
		calls := devices.callsOf(sidecar.DaemonMethodDevicesName)[before:]
		if c.params == "" && len(calls) != 0 || c.params != "" && (len(calls) != 1 || !calls[0].confirmed || string(calls[0].params) != c.params) {
			t.Errorf("ur devices name %q answered %q sent %d calls: %+v", c.arguments, c.answer, len(calls), calls)
		}
	}
}

// D-CORE-13: ur devices revoke signs only after a yes typed on the terminal. With no terminal it refuses and no
// signing call reaches the daemon, whatever stdin holds; a no changes nothing; a yes sends the confirmed call with the
// plan the person read and the keys they left selected.
func TestRevokeNeedsTty(t *testing.T) {
	phoneId := sidecar.NewId()
	keptKeyId, goneKeyId := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	plan := testDevicesPlan(phoneId, keptKeyId, goneKeyId)
	devices := &testUrDevices{
		preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan},
		revoke:  &sidecar.DaemonDevicesRevokeReply{Position: 41, RevokedKeyIds: []string{goneKeyId}, VaultRead: true},
	}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	args := []string{"ur", "devices", "revoke", phoneId.String(), "--still-have", "--keep-key=" + keptKeyId}

	// no terminal: stdin's yes counts for nothing
	cli.stdin = strings.NewReader("yes\n")
	if code := cli.main(context.Background(), args); code != urExitFailed || !strings.Contains(stderr.String(), "terminal") {
		t.Fatalf("with no terminal: exit %d: %q", code, stderr.String())
	}
	// a no
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), args); code != urExitOk || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	if calls := devices.callsOf(sidecar.DaemonMethodDevicesRevoke); len(calls) != 0 {
		t.Fatalf("%d signing calls reached the daemon before a yes", len(calls))
	}
	// the plan was on the terminal before the question
	shown := tty.written.String()
	if !strings.Contains(shown, phoneId.String()) || !strings.Contains(shown, "as an ordinary removal") || !strings.Contains(shown, keptKeyId+" (presence), entry 8: kept") ||
		!strings.Contains(shown, goneKeyId+" (presence), entry 8: revoked with the device") || !strings.Contains(shown, "authenticator") ||
		!strings.Contains(shown, "keeps what it had already downloaded") {
		t.Errorf("the terminal showed %q", shown)
	}
	// a yes
	tty = &testTty{lines: []string{"yes"}}
	stdout.Reset()
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("a yes: exit %d: %q", code, stderr.String())
	}
	calls := devices.callsOf(sidecar.DaemonMethodDevicesRevoke)
	if len(calls) != 1 || !calls[0].confirmed {
		t.Fatalf("the signing calls: %+v", calls)
	}
	params := &sidecar.DaemonDevicesRevokeParams{}
	if err := json.Unmarshal(calls[0].params, params); err != nil {
		t.Fatal(err)
	}
	if params.PlanId != plan.PlanId || len(params.RevokeKeyIds) != 1 || params.RevokeKeyIds[0] != goneKeyId {
		t.Errorf("the confirmed call: %+v", params)
	}
	if !strings.Contains(stdout.String(), "revoked at entry 41") || !strings.Contains(stdout.String(), "key "+goneKeyId+" revoked") ||
		strings.Contains(stdout.String(), "vault was not read") {
		t.Errorf("the result: %q", stdout.String())
	}
	// a key the device never registered is no key to keep
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have", "--keep-key=" + strings.Repeat("ef", 32)}); code != urExitFailed {
		t.Errorf("an unknown --keep-key: exit %d", code)
	}
}

// The plan says before the question that the device's app is signed out too, only where it is; and once our servers refused
// that, ur says that the device is still signed in and where to remove it.
func TestRevokeSaysWhetherTheAppIsSignedOut(t *testing.T) {
	phoneId := sidecar.NewId()
	for _, one := range []struct {
		signOut       string
		stillSignedIn bool
		said          string
	}{
		{sidecar.DeviceSignOutEnds, false, "It's also signed out of URnetwork. Its VPN and providing stop until you sign in there again."},
		{sidecar.DeviceSignOutUnless, true, "It's also signed out of URnetwork, unless you've set up Sidecar there again. Its VPN and providing then stop until you sign in there again."},
		{sidecar.DeviceSignOutNone, false, ""},
	} {
		plan := testDevicesPlan(phoneId)
		plan.SignOut = one.signOut
		daemon := startTestDevicesDaemon(t, &testUrDevices{
			preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan},
			revoke:  &sidecar.DaemonDevicesRevokeReply{Position: 41, VaultRead: true, StillSignedIn: one.stillSignedIn},
		})
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have"}); code != urExitOk {
			t.Fatalf("%+v: exit %d: %q", one, code, stderr.String())
		}
		if written := tty.written.String(); !strings.Contains(written, one.said) || strings.Contains(written, "signed out") != (one.said != "") {
			t.Errorf("%+v: the terminal showed %q", one, written)
		}
		if said := strings.Contains(stdout.String(), "still signed in to URnetwork"); said != one.stillSignedIn {
			t.Errorf("%+v: the result: %q", one, stdout.String())
		}
	}
}

// ur never picks how a device goes: with neither flag the terminal asks whether the person still has it, only a yes or a
// no counts, a no asks since when, and with no terminal the command names both flags. The daemon hears nothing before
// the answer.
func TestRevokeAsksWhetherThePersonStillHasTheDevice(t *testing.T) {
	phoneId := sidecar.NewId()
	devices := &testUrDevices{preview: &sidecar.DaemonDevicesPreviewReply{Plan: testDevicesPlan(phoneId)}}
	daemon := startTestDevicesDaemon(t, devices)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	args := []string{"ur", "devices", "revoke", phoneId.String()}
	cli.stdin = strings.NewReader("yes\nyes\n")
	if code := cli.main(context.Background(), args); code != urExitFailed ||
		!strings.Contains(stderr.String(), "--still-have") || !strings.Contains(stderr.String(), "--compromise") {
		t.Fatalf("with no terminal: exit %d: %q", code, stderr.String())
	}
	if code := cli.main(context.Background(), append(slices.Clone(args), "--still-have", "--compromise")); code != urExitFailed {
		t.Errorf("both flags: exit %d", code)
	}
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	for _, answer := range []string{"", "maybe"} {
		tty = &testTty{lines: []string{answer, "yes", "yes"}}
		if code := cli.main(context.Background(), args); code != urExitFailed {
			t.Errorf("%q: exit %d", answer, code)
		}
	}
	if calls := devices.callsOf(sidecar.DaemonMethodDevicesPreview); len(calls) != 0 {
		t.Fatalf("%d plans were asked for before an answer", len(calls))
	}

	tty = &testTty{lines: []string{"yes", "n"}}
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("one the person still has: exit %d: %q", code, stderr.String())
	}
	tty = &testTty{lines: []string{"no", "2027-01-15T08:00:00Z", "n"}}
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("one that is gone: exit %d: %q", code, stderr.String())
	}
	calls := devices.callsOf(sidecar.DaemonMethodDevicesPreview)
	if len(calls) != 2 {
		t.Fatalf("%d plans", len(calls))
	}
	for i, expected := range []sidecar.DaemonDevicesPreviewParams{
		{Device: phoneId.String(), Reason: sidecar.DeviceRevokeLost},
		{Device: phoneId.String(), Reason: sidecar.DeviceRevokeCompromise, LostAtMs: 1_800_000_000_000},
	} {
		params := sidecar.DaemonDevicesPreviewParams{}
		if err := json.Unmarshal(calls[i].params, &params); err != nil {
			t.Fatal(err)
		}
		if params != expected {
			t.Errorf("plan %d was asked for as %+v", i, params)
		}
	}
	if calls := devices.callsOf(sidecar.DaemonMethodDevicesRevoke); len(calls) != 0 {
		t.Errorf("%d signing calls after a no", len(calls))
	}
}

// With no presence key the plan sets no Presence, and no key is sent for revocation, selected or not.
func TestRevokeWithoutPresenceRevokesNoKey(t *testing.T) {
	phoneId := sidecar.NewId()
	plan := testDevicesPlan(phoneId, strings.Repeat("ab", 32))
	plan.Presence = false
	devices := &testUrDevices{preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan}, revoke: &sidecar.DaemonDevicesRevokeReply{Position: 12}}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	params := &sidecar.DaemonDevicesRevokeParams{}
	calls := devices.callsOf(sidecar.DaemonMethodDevicesRevoke)
	if len(calls) != 1 || json.Unmarshal(calls[0].params, params) != nil || len(params.RevokeKeyIds) != 0 {
		t.Fatalf("the confirmed call: %+v %+v", calls, params)
	}
	if !strings.Contains(tty.written.String(), "no key is revoked") {
		t.Errorf("the terminal showed %q", tty.written.String())
	}
	// the removal did not wait for the vault
	if !strings.Contains(stdout.String(), "your vault was not read before the removal") {
		t.Errorf("the result: %q", stdout.String())
	}
}

// Where the removal would leave notes or settings behind, the person says whether to keep them: only a yes or a no is an
// answer, the answer goes with the removal, and what was not kept is named. Nobody is asked about a device removed as
// compromised.
func TestRevokeAsksWhetherToKeepNotesAndSettings(t *testing.T) {
	phoneId := sidecar.NewId()
	plan := testDevicesPlan(phoneId)
	devices := &testUrDevices{
		preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan},
		keep:    sidecar.DaemonDevicesKeepReply{ConfigMs: 1_800_000_000_000},
		revoke: &sidecar.DaemonDevicesRevokeReply{
			Position: 12, VaultRead: true, Kept: &sidecar.DaemonDeviceRevokeKept{Config: true, SetAgain: []string{"approvals", "models.allow"}},
		},
	}
	daemon := startTestDevicesDaemon(t, devices)
	revoke := func(answers ...string) (string, string, *sidecar.DaemonDevicesRevokeParams) {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: answers}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := []string{"ur", "devices", "revoke", phoneId.String()}
		if plan.Reason == sidecar.DeviceRevokeCompromise {
			args = append(args, "--compromise", "--since=17")
		} else {
			args = append(args, "--still-have")
		}
		if code := cli.main(context.Background(), args); code != urExitOk {
			t.Fatalf("exit %d: %q", code, stderr.String())
		}
		calls := devices.callsOf(sidecar.DaemonMethodDevicesRevoke)
		params := &sidecar.DaemonDevicesRevokeParams{}
		if err := json.Unmarshal(calls[len(calls)-1].params, params); err != nil {
			t.Fatal(err)
		}
		return tty.written.String(), stdout.String(), params
	}
	shown, printed, params := revoke("", "maybe", "y", "yes")
	if strings.Count(shown, "Keep the notes and settings from") != 3 || !strings.Contains(shown, "2027-01-15T08:00:00Z") {
		t.Errorf("the terminal showed %q", shown)
	}
	if !params.Keep || !strings.Contains(printed, "notes were not kept") || strings.Contains(printed, "settings were not kept") ||
		!strings.Contains(printed, "to set again: approvals\n") || !strings.Contains(printed, "to set again: models.allow\n") {
		t.Errorf("a yes: keep %t, %q", params.Keep, printed)
	}
	devices.revoke.Kept = &sidecar.DaemonDeviceRevokeKept{Saving: true}
	if _, printed, _ = revoke("y", "yes"); !strings.Contains(printed, "still being saved") || strings.Contains(printed, "not kept") {
		t.Errorf("while it is saved: %q", printed)
	}
	if _, printed, params = revoke("n", "yes"); params.Keep || strings.Contains(printed, "kept") || strings.Contains(printed, "to set again") {
		t.Errorf("a no: keep %t, %q", params.Keep, printed)
	}
	plan.Reason, plan.SinceN = sidecar.DeviceRevokeCompromise, 17
	if shown, _, params = revoke("yes"); params.Keep || strings.Contains(shown, "Keep the notes") {
		t.Errorf("a compromised device: keep %t, %q", params.Keep, shown)
	}
}

// --compromise takes --since as a position or a loss time, asks the loss time on the terminal when none is given, and
// --since alone is refused.
func TestRevokeCompromiseTakesSince(t *testing.T) {
	phoneId := sidecar.NewId()
	plan := testDevicesPlan(phoneId)
	plan.Reason = sidecar.DeviceRevokeCompromise
	plan.SinceN = 17
	plan.Items = []*sidecar.DaemonDeviceRevokeItem{{Effect: sidecar.DeviceRevokeEffectPark, Kind: sidecar.DeviceRevokeKindDevice, Id: hex.EncodeToString(sidecar.NewId().Bytes()), Position: 19}}
	devices := &testUrDevices{preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan}, revoke: &sidecar.DaemonDevicesRevokeReply{Position: 30}}
	daemon := startTestDevicesDaemon(t, devices)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	previewParams := func(index int) *sidecar.DaemonDevicesPreviewParams {
		t.Helper()
		calls := devices.callsOf(sidecar.DaemonMethodDevicesPreview)
		params := &sidecar.DaemonDevicesPreviewParams{}
		if len(calls) <= index || json.Unmarshal(calls[index].params, params) != nil {
			t.Fatalf("preview %d of %d", index, len(calls))
		}
		return params
	}
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--since=17"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "--compromise") {
		t.Fatalf("--since alone: exit %d: %q", code, stderr.String())
	}
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--compromise", "--since=17"}); code != urExitOk {
		t.Fatalf("a position: exit %d: %q", code, stderr.String())
	}
	if params := previewParams(0); params.Reason != sidecar.DeviceRevokeCompromise || params.SinceN != 17 || params.LostAtMs != 0 {
		t.Errorf("a position: %+v", params)
	}
	if shown := tty.written.String(); !strings.Contains(shown, "as compromise, from entry 17 (older than the entries this device keeps") ||
		!strings.Contains(shown, "parks ") {
		t.Errorf("the terminal showed %q", shown)
	}
	// a plan that voids no recovery binding says nothing of one
	if shown := tty.written.String(); strings.Contains(shown, "ur keychain recovery-rotate") {
		t.Errorf("a plan voiding no binding showed %q", shown)
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--compromise", "--since=2027-01-15T08:00:00Z"}); code != urExitOk {
		t.Fatalf("a time: exit %d: %q", code, stderr.String())
	}
	if params := previewParams(1); params.SinceN != 0 || params.LostAtMs != 1_800_000_000_000 {
		t.Errorf("a time: %+v", params)
	}
	// none given: the terminal asks, then asks to confirm
	tty = &testTty{lines: []string{"2027-01-15T08:00:00Z", "yes"}}
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--compromise"}); code != urExitOk {
		t.Fatalf("asked: exit %d: %q", code, stderr.String())
	}
	if params := previewParams(2); params.LostAtMs != 1_800_000_000_000 {
		t.Errorf("asked: %+v", params)
	}
	if len(devices.callsOf(sidecar.DaemonMethodDevicesRevoke)) != 3 {
		t.Errorf("%d signing calls", len(devices.callsOf(sidecar.DaemonMethodDevicesRevoke)))
	}
}

// A plan's line has a device's and a repo's id with dashes (DESIGN-COMPUTE §31.5). A key's stays as --keep-key compares
// it, and a hash as it is.
func TestRevokePlanLineIds(t *testing.T) {
	id, hash := strings.Repeat("ab", 16), strings.Repeat("cd", 32)
	for _, test := range []struct{ effect, kind, id, want string }{
		{sidecar.DeviceRevokeEffectPark, sidecar.DeviceRevokeKindDevice, id, sidecar.ToolIdTextOf(id)},
		{sidecar.DeviceRevokeEffectLose, sidecar.DeviceRevokeKindMoved, id, sidecar.ToolIdTextOf(id)},
		{sidecar.DeviceRevokeEffectKey, sidecar.DeviceRevokeKindKey, id, id},
		{sidecar.DeviceRevokeEffectVoid, sidecar.DeviceRevokeKindKey, id, id},
		{sidecar.DeviceRevokeEffectVoid, "recovery_binding", hash, hash},
	} {
		if line := urDeviceRevokeItemLine(&sidecar.DaemonDeviceRevokeItem{Effect: test.effect, Kind: test.kind, Id: test.id}); !strings.HasSuffix(line, " "+test.kind+" "+test.want) {
			t.Errorf("%s %s reads %q, want %s", test.effect, test.kind, line, test.want)
		}
	}
}

// A plan that voids a member's recovery binding says what the void leaves (QD-1034; owner decision 126): the member
// has no code, a device of theirs outside the cascade binds a fresh one with ur keychain recovery-rotate, and an
// admin's admission reads no owner-bound repo until the owner's consented device approves it.
func TestRevokeSaysWhatAVoidedRecoveryCodeLeaves(t *testing.T) {
	phoneId := sidecar.NewId()
	plan := testDevicesPlan(phoneId)
	plan.Reason = sidecar.DeviceRevokeCompromise
	plan.SinceN = 17
	plan.Items = []*sidecar.DaemonDeviceRevokeItem{
		{Effect: sidecar.DeviceRevokeEffectPark, Kind: sidecar.DeviceRevokeKindDevice, Id: hex.EncodeToString(sidecar.NewId().Bytes()), Position: 19},
		{Effect: sidecar.DeviceRevokeEffectVoid, Kind: "recovery_binding", Id: strings.Repeat("ab", 32), Position: 21},
	}
	devices := &testUrDevices{preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan}, revoke: &sidecar.DaemonDevicesRevokeReply{Position: 30}}
	daemon := startTestDevicesDaemon(t, devices)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--compromise", "--since=17"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	shown := tty.written.String()
	for _, said := range []string{"voids   recovery_binding " + strings.Repeat("ab", 32), "leaves its member none", "ur keychain recovery-rotate", "this revocation does not cover",
		"an admin admits one", "no owner-bound repo until its owner's consented device approves it"} {
		if !strings.Contains(shown, said) {
			t.Errorf("the terminal did not say %q: %q", said, shown)
		}
	}
	if strings.Contains(shown, "restore") {
		t.Errorf("the terminal promised a restored code: %q", shown)
	}
}

// A removal after which files no longer open says how many and what keeps them, and names what it was shown to the daemon;
// ur approve <proposal_id> does the same.
func TestRevokeSaysWhichFilesNoLongerOpen(t *testing.T) {
	phoneId, digest := sidecar.NewId(), strings.Repeat("5e", 32)
	loses := &sidecar.DaemonDeviceRevokeLoses{Projects: 3, Vaults: 1, KeepsFromN: 18, KeepsFromMs: 1_800_000_000_001, Digest: digest}
	plan := testDevicesPlan(phoneId)
	plan.Reason, plan.SinceN, plan.Loses = sidecar.DeviceRevokeCompromise, 17, loses
	devices := &testUrDevices{
		preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan},
		revoke:  &sidecar.DaemonDevicesRevokeReply{Position: 30},
		proposal: &sidecar.DaemonDevicesProposalReply{Proposal: &sidecar.DaemonDeviceRevokeProposal{
			ProposalId: digest, SidecarId: phoneId, MemberId: sidecar.NewId(), Reason: sidecar.DeviceRevokeCompromise, SinceN: 17,
			Items: []*sidecar.DaemonDeviceRevokeItem{}, Loses: loses,
		}},
		cosign: &sidecar.DaemonDevicesCosignReply{Position: 33},
	}
	daemon := startTestDevicesDaemon(t, devices)
	for _, c := range []struct {
		args   []string
		method string
		keeps  string
	}{
		{[]string{"ur", "devices", "revoke", phoneId.String(), "--compromise", "--since=17"}, sidecar.DaemonMethodDevicesRevoke, "--since=2027-01-15T08:00:00.001Z or later keeps them"},
		{[]string{"ur", "approve", digest}, sidecar.DaemonMethodDevicesCosign, "a removal from 2027-01-15T08:00:00.001Z on would keep them"},
	} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), c.args); code != urExitOk {
			t.Fatalf("%v: exit %d: %q", c.args, code, stderr.String())
		}
		shown := tty.written.String()
		for _, said := range []string{"NO LONGER OPEN, on any device, for good: 3 projects, 1 vault that", c.keeps, "and never open these files again?"} {
			if !strings.Contains(shown, said) {
				t.Errorf("%v did not say %q: %q", c.args, said, shown)
			}
		}
		calls := devices.callsOf(c.method)
		if len(calls) != 1 || !strings.Contains(string(calls[0].params), `"loses":"`+digest+`"`) {
			t.Fatalf("%v: the calls: %+v", c.args, calls)
		}
	}
}

// ur approve <approval_id> --revoke of a device that brought files in: the alarm's plan with what it loses, no time that
// would spare the device, and the plan shown is what is signed, in place of the alarm's own answer.
func TestApproveRevokeThatLosesFilesSignsThePlanShown(t *testing.T) {
	approvalId, subject, planId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	loses := &sidecar.DeviceRevokeLoses{Projects: 1, KeepsFromN: 30, KeepsFrom: time.UnixMilli(1_800_000_000_000), Digest: [32]byte{0x5e}}
	target := &testUrApprovalsTarget{
		items: []*sidecar.SidecarApprovalItem{{ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmissionAlarm, SidecarId: &subject,
			Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionRevoke, sidecar.SidecarDecisionDeny}}},
		revokePlan: &sidecar.DeviceRevokePlan{PlanId: planId, SidecarId: subject, Reason: sidecar.DeviceRevokeCompromise, SinceN: 14, Signatures: 1, Loses: loses},
	}
	devices := &testUrDevices{revoke: &sidecar.DaemonDevicesRevokeReply{Position: 31}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, method := range devices.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", approvalId.String(), "--revoke"}); code != urExitOk || !strings.Contains(stdout.String(), "revoked at entry 31") {
		t.Fatalf("exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "for good: 1 project that") || !strings.Contains(shown, "If you didn't add this device, these aren't your files.") || strings.Contains(shown, "2027-01-15") {
		t.Errorf("the terminal showed %q", shown)
	}
	calls, params := devices.callsOf(sidecar.DaemonMethodDevicesRevoke), &sidecar.DaemonDevicesRevokeParams{}
	if len(calls) != 1 || json.Unmarshal(calls[0].params, params) != nil || params.PlanId != planId || params.Loses != hex.EncodeToString(loses.Digest[:]) || len(target.decisions) != 0 {
		t.Fatalf("signed %+v, decided %v", params, target.decisions)
	}
}

// §7.9. A lost device's revocation is never held for the keys of a shared inbox or of the Team's record, and confirming its
// plan confirms their loss, so the terminal says before the question what each row means.
func TestRevokeSaysWhatASharedInboxLoses(t *testing.T) {
	words := map[string]string{
		"admin " + sidecar.InboxKeysNobody:   "its mail becomes unreadable for everyone",
		"admin " + sidecar.InboxKeysWaiting:  "or the key server did not answer: its mail may become unreadable for everyone",
		"admin " + sidecar.InboxKeysOthers:   "this device doesn't read an inbox named others: it can't tell whether those who do have its keys",
		"record " + sidecar.InboxKeysNobody:  "nobody else reads the Team's record: what it holds becomes unreadable for everyone",
		"record " + sidecar.InboxKeysWaiting: "or the key server did not answer: what it holds may become unreadable for everyone",
		"record " + sidecar.InboxKeysOthers:  "this device doesn't read the Team's record: it can't tell whether those who do have its keys",
	}
	for name := range words {
		phoneId := sidecar.NewId()
		plan := testDevicesPlan(phoneId)
		plan.Items = []*sidecar.DaemonDeviceRevokeItem{
			{Effect: sidecar.DeviceRevokeEffectLose, Kind: sidecar.DeviceRevokeKindInbox, Id: hex.EncodeToString(sidecar.NewId().Bytes()), Name: name},
		}
		daemon := startTestDevicesDaemon(t, &testUrDevices{preview: &sidecar.DaemonDevicesPreviewReply{Plan: plan}})
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"n"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have"}); code != urExitOk {
			t.Fatalf("exit %d: %q", code, stderr.String())
		}
		shown := tty.written.String()
		for row, said := range words {
			if strings.Contains(shown, said) != (row == name) {
				t.Errorf("a plan with a row named %s: %q", name, shown)
			}
		}
	}
}

// A refusal ends the command with its code and what it means, REVOKE_PARKS_SELF naming its entry, before any question;
// a refused presence check after the yes is REVOKE_CANCELLED; and at k > 1 the command prints the proposal to approve.
func TestRevokePrintsRefusalsAndTheProposal(t *testing.T) {
	phoneId := sidecar.NewId()
	devices := &testUrDevices{preview: &sidecar.DaemonDevicesPreviewReply{
		Refusal: &sidecar.DaemonDeviceRefusal{Code: sidecar.DeviceRevokeCodeParksSelf, Position: 23},
	}}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "devices", "revoke", phoneId.String(), "--compromise", "--since=20"}
	if code := cli.main(context.Background(), args); code != urExitFailed || !strings.Contains(stderr.String(), "REVOKE_PARKS_SELF") ||
		!strings.Contains(stderr.String(), "entry 23") || tty.written.Len() != 0 {
		t.Fatalf("a plan that parks this device: exit %d: %q, terminal %q", code, stderr.String(), tty.written.String())
	}
	plan := testDevicesPlan(phoneId)
	plan.Signatures = 2
	devices.stateLock.Lock()
	devices.preview = &sidecar.DaemonDevicesPreviewReply{Plan: plan}
	devices.revoke = &sidecar.DaemonDevicesRevokeReply{Refusal: &sidecar.DaemonDeviceRefusal{Code: sidecar.DeviceRevokeCodeCancelled}}
	devices.stateLock.Unlock()
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "REVOKE_CANCELLED") {
		t.Fatalf("a refused presence check: exit %d: %q", code, stderr.String())
	}
	proposalId := strings.Repeat("9a", 32)
	devices.stateLock.Lock()
	devices.revoke = &sidecar.DaemonDevicesRevokeReply{ProposalId: proposalId}
	devices.stateLock.Unlock()
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phoneId.String(), "--still-have"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "authority_pending") || !strings.Contains(stdout.String(), "ur approve "+proposalId) {
		t.Fatalf("at k = 2: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(tty.written.String(), "it takes 2 admins") {
		t.Errorf("the terminal showed %q", tty.written.String())
	}
}

// A revocation or a cosign of one that the daemon did not finish in time may have landed all the same: ur says so, and
// what shows it, where a bare "the call timed out" told a person of a device that is gone that its removal failed.
func TestRevokeAndCosignSayWhatAnUnfinishedCallMayLeave(t *testing.T) {
	phoneId := sidecar.NewId()
	proposalId := strings.Repeat("ab", 32)
	devices := &testUrDevices{
		preview: &sidecar.DaemonDevicesPreviewReply{Plan: testDevicesPlan(phoneId)},
		proposal: &sidecar.DaemonDevicesProposalReply{Proposal: &sidecar.DaemonDeviceRevokeProposal{
			ProposalId: proposalId, SidecarId: phoneId, Reason: sidecar.DeviceRevokeLost, Signatures: 2, ProposedAt: 30,
		}},
	}
	local := sidecar.DefaultSidecarSettings().LocalSettings
	local.RequestTimeout = 200 * time.Millisecond
	release := make(chan struct{})
	daemon := startTestUrDaemonLocal(t, shortTestDirectory(t), local, func(daemon *sidecar.Daemon) {
		for _, method := range devices.methods() {
			if method.Confirm {
				method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					<-release
					return nil, errors.New("the call was given up")
				}
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	// before the daemon's own end, which waits for the calls
	defer close(release)
	for _, argv := range [][]string{{"ur", "devices", "revoke", phoneId.String()}, {"ur", "approve", proposalId}} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(context.Background(), argv); code != urExitFailed {
			t.Errorf("%v: exit %d", argv, code)
		}
		if want := "had not finished in time and may still do it: ur devices shows whether the device is revoked"; !strings.Contains(stderr.String(), want) {
			t.Errorf("%v: stderr %q names no %q", argv, stderr.String(), want)
		}
		if strings.Contains(stdout.String(), "revoked at") || strings.Contains(stdout.String(), "approved at") {
			t.Errorf("%v: stdout %q", argv, stdout.String())
		}
	}
}

// ur approve <proposal_id>: the proposal's plan on the terminal, then this device's cosign only after a yes there;
// with no terminal nothing is signed, --deny takes no proposal, and an id no open proposal has is said so.
func TestApproveProposalCosignsOnTheTerminal(t *testing.T) {
	phoneId, memberId := sidecar.NewId(), sidecar.NewId()
	proposalId := strings.Repeat("9a", 32)
	proposerId := hex.EncodeToString(sidecar.NewId().Bytes())
	devices := &testUrDevices{
		proposal: &sidecar.DaemonDevicesProposalReply{Proposal: &sidecar.DaemonDeviceRevokeProposal{
			ProposalId: proposalId, SidecarId: phoneId, MemberId: memberId, Reason: sidecar.DeviceRevokeLost, Items: []*sidecar.DaemonDeviceRevokeItem{},
			ProposedAt: 31, NotAfterMs: 1_800_000_000_000, Signers: []string{proposerId}, Suspended: true, Presence: true,
		}},
		cosign: &sidecar.DaemonDevicesCosignReply{Position: 33},
	}
	daemon := startTestDevicesDaemon(t, devices)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "approve", proposalId}); code != urExitFailed || !strings.Contains(stderr.String(), "terminal") {
		t.Fatalf("with no terminal: exit %d: %q", code, stderr.String())
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", proposalId}); code != urExitOk || len(devices.callsOf(sidecar.DaemonMethodDevicesCosign)) != 0 {
		t.Fatalf("a no: exit %d, %d cosigns", code, len(devices.callsOf(sidecar.DaemonMethodDevicesCosign)))
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "revoke device - "+phoneId.String()+" of member "+memberId.String()+" as an ordinary removal") || !strings.Contains(shown, "signed so far by "+sidecar.ToolIdTextOf(proposerId)+"\n") ||
		!strings.Contains(shown, "suspended while the proposal waits") || !strings.Contains(shown, "2027-01-15T08:00:00Z") {
		t.Errorf("the terminal showed %q", shown)
	}
	if code := cli.main(context.Background(), []string{"ur", "approve", proposalId, "--deny"}); code != urExitFailed {
		t.Errorf("--deny of a proposal: exit %d", code)
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", strings.ToUpper(proposalId)}); code != urExitOk {
		t.Fatalf("a yes: exit %d: %q", code, stderr.String())
	}
	calls := devices.callsOf(sidecar.DaemonMethodDevicesCosign)
	params := &sidecar.DaemonDevicesProposalParams{}
	if len(calls) != 1 || !calls[0].confirmed || json.Unmarshal(calls[0].params, params) != nil || params.ProposalId != proposalId {
		t.Fatalf("the cosign call: %+v %+v", calls, params)
	}
	if !strings.Contains(stdout.String(), "approved at entry 33") {
		t.Errorf("the result: %q", stdout.String())
	}
	devices.stateLock.Lock()
	devices.proposal = &sidecar.DaemonDevicesProposalReply{Unknown: true}
	devices.stateLock.Unlock()
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "approve", proposalId}); code != urExitFailed || !strings.Contains(stderr.String(), "no open proposal has that id") {
		t.Errorf("an unknown proposal: exit %d: %q", code, stderr.String())
	}
}

// An alarm's revoke answer shows the plan it signs before the person confirms.
func TestApproveRevokeShowsThePlan(t *testing.T) {
	approvalId, subject := sidecar.NewId(), sidecar.NewId()
	parkedId := sidecar.NewId()
	target := &testUrApprovalsTarget{
		items: []*sidecar.SidecarApprovalItem{{
			ApprovalId: approvalId,
			Kind:       sidecar.SidecarApprovalAdmissionAlarm,
			SidecarId:  &subject,
			Decisions:  []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionRevoke, sidecar.SidecarDecisionDeny},
		}},
		revokePlan: &sidecar.DeviceRevokePlan{
			PlanId: sidecar.NewId(), SidecarId: subject, Reason: sidecar.DeviceRevokeCompromise, SinceN: 14, Signatures: 1,
			Items: []sidecar.DeviceRevokeItem{{Effect: sidecar.DeviceRevokeEffectPark, Kind: sidecar.DeviceRevokeKindDevice, Id: parkedId.Bytes(), Position: 15}},
		},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId.String(), "--revoke"}); code != urExitOk ||
		len(target.decisions) != 1 || target.decisions[0] != approvalId.String()+" revoke" {
		t.Fatalf("exit %d, %v: %q", code, target.decisions, stderr.String())
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "compromise revocation of device "+subject.String()+" from entry 14") ||
		!strings.Contains(shown, "device "+sidecar.ToolIdText(parkedId)+", entry 15") {
		t.Errorf("the terminal showed %q", shown)
	}
	// a device that may sign no revocation is told so before any question
	target.revokePlan = nil
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId.String(), "--revoke"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "REVOKE_NOT_CAPABLE") || tty.written.Len() != 0 || len(target.decisions) != 1 {
		t.Errorf("a device that may not revoke: exit %d: %q", code, stderr.String())
	}
}

// A daemon target on a daemon, as ur daemon's is.
type testUrDevicesTarget struct {
	testUrDaemonTarget
	daemon *sidecar.Daemon
}

func (self *testUrDevicesTarget) devicesDaemon() *sidecar.Daemon {
	return self.daemon
}

// The methods ur daemon serves over a target with a daemon hold the root's devices methods and a remote-mode app's
// two-call methods (CORE-M8-03), every one that signs marked Confirm and only the three readers not; a harness hook's
// session and an unconfirmed control call are refused each signing one at the daemon, their confirmation flag set or
// not (D-CORE-13), and a target with no daemon serves none.
func TestDevicesSigningMethodsAreConfirmOnly(t *testing.T) {
	if methods := urDevicesMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no daemon serves the devices methods")
	}
	target := &testUrDevicesTarget{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		target.daemon = daemon
		for _, method := range urDevicesMethods(target) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	confirm := map[string]bool{}
	for _, method := range urDevicesMethods(target) {
		confirm[method.Name] = method.Confirm
	}
	readers := []string{
		sidecar.DaemonMethodDevicesList, sidecar.DaemonMethodDevicesPreview, sidecar.DaemonMethodDevicesKeep, sidecar.DaemonMethodDevicesProposal,
		sidecar.DaemonMethodDevicesWaiting,
	}
	signers := []string{
		sidecar.DaemonMethodDevicesName, sidecar.DaemonMethodDevicesRevoke, sidecar.DaemonMethodDevicesCosign, sidecar.DaemonMethodDevicesRefuse,
		sidecar.DaemonMethodDevicesRevokeBegin, sidecar.DaemonMethodDevicesRevokeFinish,
		sidecar.DaemonMethodDevicesCosignBegin, sidecar.DaemonMethodDevicesCosignFinish,
		sidecar.DaemonMethodApprovalsDecideBegin, sidecar.DaemonMethodApprovalsDecideFinish,
		sidecar.DaemonMethodKeysPresenceBegin, sidecar.DaemonMethodKeysPresenceProve, sidecar.DaemonMethodKeysPresenceFinish,
	}
	if len(confirm) != len(readers)+len(signers) {
		t.Fatalf("the devices methods: %v", confirm)
	}
	for _, name := range readers {
		if registered, ok := confirm[name]; !ok || registered {
			t.Errorf("%s: registered %t, Confirm %t", name, ok, registered)
		}
	}
	for _, name := range signers {
		if !confirm[name] {
			t.Errorf("%s is no Confirm method", name)
		}
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	for _, c := range []struct {
		mode      string
		confirmed bool
	}{
		{mode: sidecar.DaemonModeHook, confirmed: false},
		{mode: sidecar.DaemonModeHook, confirmed: true},
		{mode: sidecar.DaemonModeControl, confirmed: false},
	} {
		hello := cli.hello(c.mode)
		if c.mode == sidecar.DaemonModeHook {
			hello.Harness = "claude"
		}
		client, err := cli.connectDaemon(context.Background(), hello, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.mode, err)
		}
		for _, method := range signers {
			var rpcError *sidecar.DaemonRpcError
			err := client.Call(context.Background(), method, map[string]string{}, c.confirmed, nil)
			if !errors.As(err, &rpcError) || rpcError.Code != sidecar.DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s, confirmed %t: %v", method, c.mode, c.confirmed, err)
			}
		}
		client.Close()
	}
}

// FS-98's CLI row end to end on T2: ur itself, against a real daemon hosting a real Sidecar admitted in a log the fake
// api sequences and verifies (sidecartest.Fs98World). `ur devices` lists the member's devices; `ur devices revoke`
// signs nothing with no terminal or on a no, and after a yes on the terminal the revocation is one entry every reader
// applies.
func TestUrDevicesRevokeLandsInTheLog(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	world := sidecartest.NewFs98World(t, net, nil)
	defer world.Close()
	admission := world.Admission()
	memberId, first := admission.ConsentedMember("m")
	laptop := world.AddHost("laptop", memberId, first, 0)
	phone := admission.Device("m phone", memberId)
	admission.AdmitDevice(first, phone, 0)
	world.Settle()

	cli, stdout, stderr := newTestUrCli(laptop.SocketPath)
	if code := cli.main(context.Background(), []string{"ur", "devices"}); code != urExitOk {
		t.Fatalf("ur devices: exit %d: %q", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], laptop.Device.SidecarId.String()) || !strings.Contains(lines[0], "this device") ||
		!strings.Contains(stdout.String(), phone.SidecarId.String()) {
		t.Fatalf("ur devices: %q", stdout.String())
	}
	before := admission.Tip().GetVersion()
	args := []string{"ur", "devices", "revoke", phone.SidecarId.String(), "--still-have"}
	cli.stdin = strings.NewReader("yes\n")
	if code := cli.main(context.Background(), args); code != urExitFailed {
		t.Fatalf("with no terminal: exit %d", code)
	}
	tty := &testTty{lines: []string{"no"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("a no: exit %d: %q", code, stderr.String())
	}
	world.Settle()
	if admission.Tip().GetVersion() != before || !admission.Admitted(phone) {
		t.Fatalf("the log moved from %d to %d before a yes on the terminal", before, admission.Tip().GetVersion())
	}
	if shown := tty.written.String(); !strings.Contains(shown, "Revoke device - "+phone.SidecarId.String()+" as an ordinary removal") {
		t.Errorf("the terminal showed %q", shown)
	}
	// its own revocation is refused before any question
	tty = &testTty{lines: []string{"yes"}}
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", laptop.Device.SidecarId.String(), "--still-have"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "REVOKE_SELF") || tty.written.Len() != 0 {
		t.Errorf("this device's own revocation: exit %d: %q", code, stderr.String())
	}
	stdout.Reset()
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("a yes: exit %d: %q", code, stderr.String())
	}
	world.Settle()
	if admission.Tip().GetVersion() != before+1 || admission.Admitted(phone) {
		t.Fatalf("after a yes the tip is %d, from %d, the phone admitted %t", admission.Tip().GetVersion(), before, admission.Admitted(phone))
	}
	if !strings.Contains(stdout.String(), fmt.Sprintf("device %s revoked at entry %d", phone.SidecarId, before+1)) {
		t.Errorf("the result: %q", stdout.String())
	}
}

// FS-98's CLI row at k = 2 end to end on T2: the owner's `ur devices revoke` files the proposal and suspends the
// phone, printing the proposal's id; another admin's `ur approve <proposal_id>` shows the proposal and, after a yes on
// its terminal, revokes the phone.
func TestUrApproveProposalRevokesAtK2(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	world := sidecartest.NewFs98World(t, net, nil)
	defer world.Close()
	admission := world.Admission()
	owner := admission.Owner()
	memberB := admission.AdmitMember(owner, "admin b", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	memberC := admission.AdmitMember(owner, "admin c", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	adminB, adminC := admission.Device("admin b first device", memberB), admission.Device("admin c first device", memberC)
	admission.AdmitDevice(owner, adminB, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	admission.AdmitDevice(owner, adminC, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	laptop := world.AddHost("laptop", owner.MemberId, owner, 0)
	desk := world.AddHost("desk", memberB, adminB, 0)
	phone := admission.Device("phone", owner.MemberId)
	admission.AdmitDevice(owner, phone, 0)
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{owner.MemberId}, []sidecar.Id{memberB, memberC}, 0)))
	world.Settle()

	cli, stdout, stderr := newTestUrCli(laptop.SocketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "devices", "revoke", phone.SidecarId.String(), "--still-have"}); code != urExitOk {
		t.Fatalf("ur devices revoke: exit %d: %q", code, stderr.String())
	}
	world.Settle()
	_, proposalId, found := strings.Cut(stdout.String(), "ur approve ")
	proposalId = strings.TrimSpace(proposalId)
	if !found || len(proposalId) != 64 || !strings.Contains(tty.written.String(), "it takes 2 admins") {
		t.Fatalf("the proposal: %q, terminal %q", stdout.String(), tty.written.String())
	}
	if !admission.Admitted(phone) || !admission.State().Suspended(phone.SidecarId) {
		t.Fatal("the phone should stand admitted and suspended while the proposal waits")
	}

	deskCli, deskStdout, deskStderr := newTestUrCli(desk.SocketPath)
	if code := deskCli.main(context.Background(), []string{"ur", "approve", proposalId}); code != urExitFailed {
		t.Fatalf("ur approve with no terminal: exit %d", code)
	}
	world.Settle()
	if !admission.Admitted(phone) {
		t.Fatal("ur approve with no terminal revoked the phone")
	}
	deskTty := &testTty{lines: []string{"yes"}}
	deskCli.openTty = func() (urTty, error) { return deskTty, nil }
	if code := deskCli.main(context.Background(), []string{"ur", "approve", proposalId}); code != urExitOk {
		t.Fatalf("ur approve: exit %d: %q", code, deskStderr.String())
	}
	world.Settle()
	if shown := deskTty.written.String(); !strings.Contains(shown, "A proposal to revoke device - "+phone.SidecarId.String()) ||
		!strings.Contains(shown, "signed so far by "+sidecar.ToolIdText(laptop.Device.SidecarId)+"\n") || !strings.Contains(shown, "suspended while the proposal waits") {
		t.Errorf("the terminal showed %q", shown)
	}
	if admission.Admitted(phone) || !strings.Contains(deskStdout.String(), "approved at entry") {
		t.Fatalf("after the approval the phone is admitted %t: %q", admission.Admitted(phone), deskStdout.String())
	}
}
