// ur's keys whose devices come in with a role, by a name and without a question, against a fake api and a fake daemon: no
// key is real.

package cli

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon of a device in the network, as the commands call it: it signs what it is asked, or fails as a case says.
type testUrAuthKeyDaemon struct {
	stateLock sync.Mutex
	access    *sidecar.TeamAccess
	names     []*sidecar.DaemonAuthKeyName
	standing  []*urDelegationItem
	check     *sidecar.DaemonAuthKeyApproveCheckReply
	signErr   error
	refusal   *sidecar.DaemonDeviceRefusal
	// each call's method and params
	calls []string
}

func (self *testUrAuthKeyDaemon) methods(t *testing.T) []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, answer func(params json.RawMessage) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, name+" "+string(call.Params))
			return answer(call.Params)
		}}
	}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodTeamAccess, false, func(json.RawMessage) (any, error) { return self.access, nil }),
		method(sidecar.DaemonMethodAuthKeyNames, false, func(json.RawMessage) (any, error) { return &sidecar.DaemonAuthKeyNamesReply{Names: self.names}, nil }),
		method(sidecar.DaemonMethodAuthKeyName, true, func(json.RawMessage) (any, error) { return nil, nil }),
		method(sidecar.DaemonMethodAuthKeyApproveCheck, false, func(json.RawMessage) (any, error) { return self.check, nil }),
		method(sidecar.DaemonMethodAuthKeyApprove, true, func(json.RawMessage) (any, error) {
			if self.signErr != nil {
				return nil, self.signErr
			}
			if self.refusal != nil {
				return &sidecar.DaemonAuthKeyApproveReply{Refusal: self.refusal}, nil
			}
			return &sidecar.DaemonAuthKeyApproveReply{DelegationId: testUrStatementId, GenesisSha256: strings.Repeat("2", 64), HeadVersion: 12, HeadChain: strings.Repeat("3", 64)}, nil
		}),
		method(urMethodAdminDelegations, false, func(json.RawMessage) (any, error) { return &urDelegationsReply{Items: self.standing}, nil }),
		method(urMethodAdminDelegationRevoke, true, func(json.RawMessage) (any, error) { return nil, self.signErr }),
	}
}

// The params of the only call of method.
func (self *testUrAuthKeyDaemon) only(t *testing.T, method string) string {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found := []string{}
	for _, call := range self.calls {
		if name, params, _ := strings.Cut(call, " "); name == method {
			found = append(found, params)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s was called %d times", method, len(found))
	}
	return found[0]
}

const testUrStatementId = "1111111111111111111111111111111111111111111111111111111111111111"

func newTestUrAuthKeyDaemon() *testUrAuthKeyDaemon {
	roleId := sidecar.Id{0x52, 1}
	return &testUrAuthKeyDaemon{check: &sidecar.DaemonAuthKeyApproveCheckReply{}, access: &sidecar.TeamAccess{Roles: []*sidecar.TeamAccessRole{
		{Key: "role:" + roleId.String(), Kind: sidecar.TeamAccessRoleOwn, Name: "Build", RoleId: &roleId, Tag: "tag:build"},
		{Key: "tag:build", Kind: sidecar.TeamAccessRoleTag, Name: "build", TagId: "00112233445566778899aabbccddeeff", MayApply: true},
		{Key: "tag:db", Kind: sidecar.TeamAccessRoleTag, Name: "db", TagId: "ffeeddccbbaa99887766554433221100"},
	}}}
}

// A key of a role lets its devices in without a question: this device signs its two public keys, the person sees the
// whole key once, and its name goes into the network's config beside the statement. Where the signature doesn't come the
// key is ended, and nobody has seen it.
func TestAdminAuthKeysThatLetDevicesIn(t *testing.T) {
	const create, revoke = "POST /network/auth-keys", "POST /network/auth-key-revoke"
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	bearer := "ur-authkey-" + encoding.EncodeToString(bytes.Repeat([]byte{1}, 16)) + "-" + encoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	keyId, expire := sidecar.Id{0x4b, 2}, time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	answers := map[string]string{
		create: `{"auth_key_id":"` + keyId.String() + `","auth_key":"` + bearer + `","expire_time":"` + expire.Format(time.RFC3339) + `"}`,
		revoke: `{}`,
	}
	run := func(daemon *testUrAuthKeyDaemon, args ...string) (int, string, string, *testUrPersonApi) {
		t.Helper()
		api := newTestUrPersonApi(answers)
		cli, stdout, stderr := startTestUrSocketCli(t, daemon.methods(t)...)
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y")
		exit := testUrRun(cli, append([]string{"admin", "auth-keys", "create"}, args...)...)
		return exit, tty.written.String(), stdout.String() + stderr.String(), api
	}

	daemon := newTestUrAuthKeyDaemon()
	exit, shown, output, api := run(daemon, "--role=build", "--pre-approved", "--uses=2", "--name=CI runners")
	if exit != urExitOk || !strings.Contains(output, "made "+keyId.String()) {
		t.Fatalf("exit %d: %q %q", exit, shown, output)
	}
	checkTestUrAdminTeamText(t, "the question", shown, []string{"up to 2 devices", "They come in with the role build, and belong to no person.", "Nobody is asked"}, []string{"still waits for approval"})
	if sent := api.sent(create); len(sent) != 1 || !strings.Contains(sent[0].body, `"tags":["00112233445566778899aabbccddeeff"]`) || !strings.Contains(sent[0].body, `"pre_approved":true`) || strings.Contains(sent[0].body, "CI runners") {
		t.Errorf("the server got %+v", sent)
	}
	at := strings.Index(shown, bearer+"#")
	if at < 0 || strings.Contains(output, bearer) {
		t.Fatalf("the whole key isn't on the terminal alone: %q", output)
	}
	text, _, _ := strings.Cut(shown[at:], "\n")
	authKey, err := sidecar.ParseAuthKey(strings.TrimSpace(text), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bundle := authKey.Bundle(); hex.EncodeToString(bundle.DelegationId) != testUrStatementId || bundle.HeadVersion != 12 {
		t.Errorf("the key's bundle is of %x at %d", bundle.DelegationId, bundle.HeadVersion)
	}
	signed := &sidecar.DaemonAuthKeyApproveParams{}
	params := daemon.only(t, sidecar.DaemonMethodAuthKeyApprove)
	if err := json.Unmarshal([]byte(params), signed); err != nil || signed.MaxUses != 2 || signed.NotAfterMs != expire.UnixMilli() || len(signed.TagIds) != 1 || strings.Contains(params, bearer) {
		t.Errorf("signed for %s, %v", params, err)
	}
	named := &sidecar.DaemonAuthKeyNameParams{}
	if err := json.Unmarshal([]byte(daemon.only(t, sidecar.DaemonMethodAuthKeyName)), named); err != nil || named.AuthKeyId != keyId || named.Name != "CI runners" || named.DelegationId != testUrStatementId {
		t.Errorf("named %+v, %v", named, err)
	}

	daemon = newTestUrAuthKeyDaemon()
	daemon.signErr = errors.New("synthetic no")
	exit, shown, output, api = run(daemon, "--tag=build", "--pre-approved")
	if ends := api.sent(revoke); exit != urExitFailed || !strings.Contains(output, "no key was made") || strings.Contains(shown, bearer) || len(ends) != 1 || !strings.Contains(ends[0].body, keyId.String()) {
		t.Errorf("without a signature: exit %d, ended %+v: %q", exit, ends, output)
	}

	// the person didn't unlock the computer, or it has nothing to ask with: where the key can be made is said then alone
	for reason, elsewhere := range map[sidecar.PersonUnlockReason]bool{sidecar.PersonUnlockDeclined: false, sidecar.PersonUnlockNoDisplay: true} {
		daemon := newTestUrAuthKeyDaemon()
		daemon.refusal = &sidecar.DaemonDeviceRefusal{Code: sidecar.DaemonRecoveryUnlockPrefix + string(reason)}
		exit, shown, output, api := run(daemon, "--tag=build", "--pre-approved")
		if ends := api.sent(revoke); exit != urExitFailed || strings.Contains(shown, bearer) || len(ends) != 1 ||
			!strings.Contains(output, "no key was made: "+urKeyUnlockRefusalWords(reason)) || strings.Contains(output, "leave out --pre-approved") != elsewhere {
			t.Errorf("%s: exit %d, ended %+v: %q", reason, exit, ends, output)
		}
	}

	for name, c := range map[string]struct {
		args  []string
		check *sidecar.DaemonAuthKeyApproveCheckReply
		says  string
	}{
		"no such role":              {args: []string{"--role=nobody"}, says: "is called nobody"},
		"no such tag":               {args: []string{"--tag=nothing"}, says: "no tag called nothing"},
		"a tag of somebody else's":  {args: []string{"--tag=db"}, says: "the tag db isn't yours to give"},
		"no question, and no role":  {args: []string{"--pre-approved"}, says: "takes a role or a tag"},
		"a name of two lines":       {args: []string{"--name=two\nlines"}, says: "one line of text"},
		"storage on one device":     {args: []string{"--tag=build", "--pre-approved"}, check: &sidecar.DaemonAuthKeyApproveCheckReply{Reason: sidecar.AuthKeyApproveNoStorage}, says: "storage is on this device alone"},
		"a role that may not do it": {args: []string{"--tag=build", "--pre-approved"}, check: &sidecar.DaemonAuthKeyApproveCheckReply{Reason: sidecar.AuthKeyApproveRole, Message: "synthetic role"}, says: "synthetic role"},
	} {
		daemon := newTestUrAuthKeyDaemon()
		if c.check != nil {
			daemon.check = c.check
		}
		if exit, _, output, api := run(daemon, c.args...); exit != urExitFailed || !strings.Contains(output, c.says) || len(api.sent(create)) != 0 {
			t.Errorf("%s: exit %d, %d keys: %q", name, exit, len(api.sent(create)), output)
		}
	}
}

// The list says each key's name and what it still lets in, and revoke ends that by this device's signature before the
// server ends the key. Where the signature doesn't come the key stands.
func TestAdminAuthKeysEndWhatTheyLetIn(t *testing.T) {
	const list, revoke = "GET /network/auth-keys", "POST /network/auth-key-revoke"
	named, matched, tag := sidecar.Id{0x4b, 3}, sidecar.Id{0x4b, 4}, sidecar.Id{0x54}
	expire := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	row := func(keyId sidecar.Id) string {
		return `{"auth_key_id":"` + keyId.String() + `","tags":["` + hex.EncodeToString(tag.Bytes()) + `"],"create_time":"2026-12-01T00:00:00Z","expire_time":"` + expire.Format(time.RFC3339) + `","max_uses":5,"pre_approved":true}`
	}
	statement := func(digit string, early time.Duration) *urDelegationItem {
		return &urDelegationItem{DelegationId: strings.Repeat(digit, 64), TagIds: []sidecar.Id{tag}, At: 5, NotAfter: expire.Add(-early).UnixMilli(), AdmissionsLeft: 3, AgentIds: []sidecar.Id{}}
	}
	run := func(daemon *testUrAuthKeyDaemon, args ...string) (int, string, *testUrPersonApi) {
		t.Helper()
		api := newTestUrPersonApi(map[string]string{list: `{"auth_keys":[` + row(named) + `,` + row(matched) + `]}`, revoke: `{}`})
		cli, stdout, stderr := startTestUrSocketCli(t, daemon.methods(t)...)
		startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y")
		exit := testUrRun(cli, append([]string{"admin", "auth-keys"}, args...)...)
		return exit, stdout.String() + stderr.String(), api
	}
	daemon := newTestUrAuthKeyDaemon()
	daemon.names = []*sidecar.DaemonAuthKeyName{{AuthKeyId: named, Name: "CI runners", DelegationId: strings.Repeat("a", 64)}}
	stranger := statement("c", 0)
	stranger.TagIds = []sidecar.Id{{0x55}}
	daemon.standing = []*urDelegationItem{statement("a", 0), statement("b", 10*time.Minute), stranger, {DelegationId: strings.Repeat("e", 64), GoApp: true, TagIds: []sidecar.Id{tag}, AdmissionsLeft: 1, NotAfter: expire.UnixMilli()},
		{DelegationId: strings.Repeat("d", 64), EndedAt: 9, TagIds: []sidecar.Id{tag}, AdmissionsLeft: 1, NotAfter: expire.UnixMilli()}}
	exit, output, _ := run(daemon)
	if lines := strings.Split(strings.TrimSpace(output), "\n"); exit != urExitOk || len(lines) != 3 || !strings.HasPrefix(lines[0], named.String()+"  CI runners  made ") ||
		strings.Count(output, "lets in 3 more without a question until ") != 3 || !strings.Contains(lines[2], "ur admin delegations revoke "+strings.Repeat("c", 64)) {
		t.Errorf("exit %d: %q", exit, output)
	}

	// two that fit a key without a name could each be its own, so none is said to be, and both can be ended by their own id
	twice := newTestUrAuthKeyDaemon()
	twice.names, twice.standing = daemon.names, []*urDelegationItem{statement("a", 0), statement("b", 10*time.Minute), statement("f", 20*time.Minute)}
	if exit, output, _ := run(twice); exit != urExitOk || strings.Count(output, "A key that isn't in this list ") != 2 ||
		!strings.Contains(output, "revoke "+strings.Repeat("b", 64)) || !strings.Contains(output, "revoke "+strings.Repeat("f", 64)) {
		t.Errorf("two for one key: exit %d: %q", exit, output)
	}

	exit, output, api := run(daemon, "revoke", matched.String())
	if params := daemon.only(t, urMethodAdminDelegationRevoke); exit != urExitOk || !strings.Contains(params, strings.Repeat("b", 64)) || len(api.sent(revoke)) != 1 {
		t.Errorf("exit %d, ended %s: %q", exit, params, output)
	}
	daemon.signErr = errors.New("synthetic no")
	if exit, output, api := run(daemon, "revoke", named.String()); exit != urExitFailed || len(api.sent(revoke)) != 0 || !strings.Contains(output, "the key still stands") {
		t.Errorf("without a signature: exit %d: %q", exit, output)
	}
}

// What let a device in reads as a person says it, and a name with a line break stays on its line.
func TestUrDeviceLetIn(t *testing.T) {
	for want, letIn := range map[string]*sidecar.DeviceLetIn{
		"":                           nil,
		"the network's first device": {Way: sidecar.DeviceLetInFirst},
		"let in by another device of the same person":                     {Way: sidecar.DeviceLetInOwn},
		"let in by dana@team-test.example":                                {Way: sidecar.DeviceLetInPerson, Person: "dana@team-test.example"},
		"let in by somebody of the Team":                                  {Way: sidecar.DeviceLetInPerson},
		"let in by a key":                                                 {Way: sidecar.DeviceLetInKey},
		"let in by the key CI runners of dana@team-test.example as build": {Way: sidecar.DeviceLetInKey, KeyName: "CI runners", Person: "dana@team-test.example", Role: "build"},
	} {
		if got := urDeviceLetIn(letIn); got != want {
			t.Errorf("%+v reads %q, not %q", letIn, got, want)
		}
	}
	if got := urDeviceLetIn(&sidecar.DeviceLetIn{Way: sidecar.DeviceLetInKey, KeyName: "two\nlines"}); strings.Contains(got, "\n") {
		t.Errorf("two lines: %q", got)
	}
}
