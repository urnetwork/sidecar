// ur git-host over a scripted daemon: what each command sends once the person said yes, that a no and a missing
// terminal send nothing, and that a private key and its passphrase show up nowhere.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One call the scripted daemon got.
type testGitHostCall struct {
	method    string
	confirmed bool
	params    map[string]any
}

// A daemon that answers every git_hosts method by answer, and keeps what it was asked.
type testGitHostDaemon struct {
	*testUrDaemon
	stateLock sync.Mutex
	calls     []testGitHostCall
}

func startTestGitHostDaemon(t *testing.T, answer func(call *testGitHostCall) *sidecar.DaemonGitHostsReply) *testGitHostDaemon {
	t.Helper()
	started := &testGitHostDaemon{}
	started.testUrDaemon = startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range sidecar.DaemonGitHostMethods() {
			name := method.Name
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: method.Confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				got := testGitHostCall{method: strings.TrimPrefix(name, "git_hosts."), confirmed: call.Confirmed, params: map[string]any{}}
				if err := json.Unmarshal(call.Params, &got.params); err != nil {
					return nil, err
				}
				started.stateLock.Lock()
				defer started.stateLock.Unlock()
				started.calls = append(started.calls, got)
				return answer(&got), nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	return started
}

func (self *testGitHostDaemon) run(tty *testTty, args ...string) (code int, stdout string, stderr string, calls []testGitHostCall) {
	self.stateLock.Lock()
	self.calls = nil
	self.stateLock.Unlock()
	cli, out, failed := newTestUrCli(self.socketPath)
	if tty != nil {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	code = cli.main(context.Background(), append([]string{"ur", "git-host"}, args...))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return code, out.String(), failed.String(), slices.Clone(self.calls)
}

var (
	testGitHostKeyId      = sidecar.Id{0x31}
	testGitHostOtherKeyId = sidecar.Id{0x32}
	testGitHostUnreadId   = sidecar.Id{0x33}
)

func testGitHostView() *sidecar.GitHostSetupView {
	return &sidecar.GitHostSetupView{
		CanChange: true,
		Person:    &sidecar.GitPerson{Name: "Ada Synthetic", Email: "ada@example.com"},
		Keys: []*sidecar.GitHostKeyView{
			{KeyId: testGitHostKeyId, Name: "laptop", Public: "ssh-ed25519 AAAAsynthetic laptop", Type: "ssh-ed25519", Fingerprint: "SHA256:synthetic", Here: true, Repositories: []string{"git.example/team/app"},
				FormerDevices: []sidecar.GitHostFormerDevice{{SidecarId: sidecar.Id{0x21}, Name: "old phone"}}},
			{KeyId: testGitHostOtherKeyId, Name: "twin", Public: "ssh-ed25519 BBBBsynthetic", Fingerprint: "SHA256:other", Brought: true},
			{KeyId: sidecar.Id{0x34}, Name: "twin", Public: "ssh-ed25519 CCCCsynthetic", Fingerprint: "SHA256:third", Here: true},
		},
		Hosts: []*sidecar.GitHostView{
			{Host: "code.example", Known: true, KeysPage: "https://code.example/settings/ssh/new", Pins: []sidecar.GitHostKeyPin{{Type: "ssh-ed25519", Fingerprint: "SHA256:known"}}},
			{Host: "git.example:22", Pins: []sidecar.GitHostKeyPin{{Type: "ssh-ed25519", Fingerprint: "SHA256:pinned"}}, ConfirmedMs: 1800000000000, OwnConnection: true},
		},
		Repositories: []*sidecar.GitHostRepositoryView{{Repository: "git.example/team/app", Address: "git@git.example:team/app.git", Host: "git.example:22", KeyId: testGitHostKeyId}},
		UnreadCount:  1, UnreadKeyIds: []sidecar.Id{testGitHostUnreadId},
	}
}

func checkTestGitHostText(t *testing.T, name string, text string, says ...string) {
	t.Helper()
	for _, want := range says {
		if !strings.Contains(text, want) {
			t.Errorf("%s lacks %q: %q", name, want, text)
		}
	}
}

// ur git-host shows everything a person set up, and with nothing set up what to run.
func TestUrGitHostLists(t *testing.T) {
	view := testGitHostView()
	daemon := startTestGitHostDaemon(t, func(call *testGitHostCall) *sidecar.DaemonGitHostsReply {
		return &sidecar.DaemonGitHostsReply{View: view}
	})
	code, stdout, stderr, calls := daemon.run(nil)
	if code != urExitOk || len(calls) != 1 || calls[0].method != "show" || calls[0].confirmed {
		t.Fatalf("exit %d, %+v: %s", code, calls, stderr)
	}
	checkTestGitHostText(t, "the list", stdout, "Ada Synthetic <ada@example.com>", "ssh-ed25519 AAAAsynthetic laptop", "opens git.example/team/app", "old phone had this key",
		"key add --replaces="+testGitHostKeyId.String(), "You brought this key", "This device has no copy yet", "code.example  comes with URnetwork", "git.example:22  confirmed 2027-01-15",
		"SHA256:pinned", "reached by this device's own connection", "git@git.example:team/app.git  key laptop", "1 entries can't be read", "key rm "+testGitHostUnreadId.String())
	if strings.Contains(stdout, "SHA256:known") {
		t.Errorf("the keys that come with the release are listed: %q", stdout)
	}

	view = &sidecar.GitHostSetupView{Off: &sidecar.GitHostRefusal{Code: sidecar.GitHostCodeOff, Message: "Your team has turned off git hosts outside URnetwork."}}
	_, stdout, _, _ = daemon.run(nil)
	checkTestGitHostText(t, "the empty list", stdout, "turned off git hosts", "not set. ur git-host name", "none. ur git-host key add makes one", "none. An agent asks you before it uses one")
}

// Each change is asked first and sent as confirmed once; a no and a missing terminal send none of it.
func TestUrGitHostChangesAskFirst(t *testing.T) {
	shown := &sidecar.GitHostKeyPin{Type: "ssh-ed25519", Fingerprint: "SHA256:shown"}
	daemon := startTestGitHostDaemon(t, func(call *testGitHostCall) *sidecar.DaemonGitHostsReply {
		reply := &sidecar.DaemonGitHostsReply{View: testGitHostView()}
		switch call.method {
		case "key.save":
			reply.Key = &sidecar.GitHostKeyView{KeyId: sidecar.Id{0x35}, Public: "ssh-ed25519 NEWsynthetic"}
		case "host.check":
			reply.Check = &sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckNew, Shown: shown}
		}
		return reply
	})
	pin := map[string]any{"type": shown.Type, "fingerprint": shown.Fingerprint}
	for name, test := range map[string]struct {
		args []string
		// what runs without a yes
		before []string
		method string
		params map[string]any
		asks   []string
		says   string
	}{
		"name":       {args: []string{"name", "Ada", "ada@example.com"}, method: "name.set", params: map[string]any{"name": "Ada", "email": "ada@example.com"}, asks: []string{"Put Ada <ada@example.com> on your agents' commits?"}, says: "Ada <ada@example.com>"},
		"a new key":  {args: []string{"key", "add", "--name=desk"}, method: "key.save", params: map[string]any{"name": "desk"}, asks: []string{"Make a new SSH key for all your devices?"}, says: "ssh-ed25519 NEWsynthetic"},
		"a next key": {args: []string{"key", "add", "--replaces=laptop"}, before: []string{"show"}, method: "key.save", params: map[string]any{"replaces": testGitHostKeyId.String()}, asks: []string{"It opens what laptop opens now."}, says: "Then remove the old key there"},
		"key gone":   {args: []string{"key", "rm", "laptop"}, before: []string{"show"}, method: "key.rm", params: map[string]any{"key_id": testGitHostKeyId.String()}, asks: []string{"Remove the SSH key laptop from all your devices?", "git.example/team/app"}, says: "Remove its public half at each host too."},
		"unread key": {args: []string{"key", "rm", testGitHostUnreadId.String()}, before: []string{"show"}, method: "key.rm", params: map[string]any{"key_id": testGitHostUnreadId.String()}, says: "Key removed."},
		"host":       {args: []string{"add", "git.new"}, before: []string{"host.check"}, method: "host.confirm", params: map[string]any{"host": "git.new", "pin": pin}, asks: []string{"git.new shows this key for the first time", "SHA256:shown", "Does it match?"}, says: "Added git.new"},
		"host gone":  {args: []string{"rm", "git.example:22"}, method: "host.rm", params: map[string]any{"host": "git.example:22"}, asks: []string{"Remove the host git.example:22?"}, says: "Removed git.example:22"},
		"repository": {args: []string{"allow", "git@git.example:team/app.git", "--key=laptop"}, before: []string{"show"}, method: "repository.allow", params: map[string]any{"address": "git@git.example:team/app.git", "key_id": testGitHostKeyId.String()}, asks: []string{"without asking? Each push still asks you."}, says: "Added git@git.example:team/app.git"},
		"cloud":      {args: []string{"allow", "git@git.example:team/app.git", "--cloud"}, method: "repository.allow", params: map[string]any{"address": "git@git.example:team/app.git", "cloud_computers": true}, asks: []string{"also those on your cloud computers, read"}, says: "Added git@git.example:team/app.git"},
		"no cloud":   {args: []string{"allow", "git@git.example:team/app.git", "--no-cloud"}, method: "repository.allow", params: map[string]any{"address": "git@git.example:team/app.git", "cloud_computers": false}, asks: []string{"but none on your cloud computers, read"}, says: "Added git@git.example:team/app.git"},
		"off a list": {args: []string{"disallow", "git.example/team/app"}, method: "repository.rm", params: map[string]any{"repository": "git.example/team/app"}, asks: []string{"Take git.example/team/app off the list?"}, says: "Removed git.example/team/app"},
	} {
		methods := func(calls []testGitHostCall) []string {
			names := []string{}
			for _, call := range calls {
				names = append(names, call.method)
			}
			return names
		}
		for _, tty := range []*testTty{nil, {lines: []string{"n"}}} {
			code, stdout, stderr, calls := daemon.run(tty, test.args...)
			if code == urExitOk || !slices.Equal(methods(calls), test.before) && len(calls)+len(test.before) != 0 {
				t.Errorf("%s with no yes: exit %d, sent %q: %s%s", name, code, methods(calls), stdout, stderr)
			}
		}
		tty := &testTty{lines: []string{"y"}}
		code, stdout, stderr, calls := daemon.run(tty, test.args...)
		if code != urExitOk || !slices.Equal(methods(calls), append(slices.Clone(test.before), test.method)) {
			t.Errorf("%s: exit %d, sent %q: %s", name, code, methods(calls), stderr)
			continue
		}
		sent, err := json.Marshal(calls[len(calls)-1].params)
		if err != nil {
			t.Fatal(err)
		}
		wanted, err := json.Marshal(test.params)
		if err != nil {
			t.Fatal(err)
		}
		if !calls[len(calls)-1].confirmed || !bytes.Equal(sent, wanted) {
			t.Errorf("%s: confirmed %t with %s, want %s", name, calls[len(calls)-1].confirmed, sent, wanted)
		}
		checkTestGitHostText(t, name+" on the terminal", tty.written.String(), test.asks...)
		checkTestGitHostText(t, name, stdout, test.says)
	}
	// two keys of one name are told apart by their ids alone
	code, _, stderr, calls := daemon.run(&testTty{lines: []string{"y"}}, "key", "rm", "twin")
	if code == urExitOk || len(calls) != 1 || !strings.Contains(stderr, "2 of your SSH keys are named") {
		t.Errorf("a name two keys have: exit %d after %+v: %s", code, calls, stderr)
	}
}

// A host's state decides: one that comes with the release and one confirmed already are left alone, one that shows
// another key is refused, and the device's own connection is asked for before the host is dialed.
func TestUrGitHostAddByState(t *testing.T) {
	shown := &sidecar.GitHostKeyPin{Type: "ssh-ed25519", Fingerprint: "SHA256:shown"}
	check := &sidecar.GitHostCheck{}
	daemon := startTestGitHostDaemon(t, func(call *testGitHostCall) *sidecar.DaemonGitHostsReply {
		return &sidecar.DaemonGitHostsReply{Check: check}
	})
	for name, test := range map[string]struct {
		check sidecar.GitHostCheck
		args  []string
		lines []string
		code  int
		sent  int
		says  string
	}{
		"known":                    {check: sidecar.GitHostCheck{Host: "code.example", State: sidecar.GitHostCheckKnown}, sent: 1, says: "comes with URnetwork"},
		"confirmed":                {check: sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckConfirmed, Shown: shown}, sent: 1, says: "shows the key you confirmed"},
		"changed":                  {check: sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckChanged, Shown: shown}, lines: []string{"y"}, sent: 1, code: urExitFailed, says: "another key than the one you confirmed"},
		"no key":                   {check: sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckNew}, lines: []string{"y"}, sent: 1, code: urExitFailed, says: "didn't answer what the host shows"},
		"a state of a later build": {check: sidecar.GitHostCheck{Host: "git.new", State: "later", Shown: shown}, lines: []string{"y"}, sent: 1, code: urExitFailed, says: "didn't answer what the host shows"},
		"directly, no":             {check: sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckNew, Shown: shown}, args: []string{"--own-connection"}, lines: []string{"n"}, code: urExitFailed, says: "not changed"},
		"directly, yes":            {check: sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckNew, Shown: shown}, args: []string{"--own-connection"}, lines: []string{"y", "y"}, sent: 2, says: "Added git.new"},
		"directly from now on":     {check: sidecar.GitHostCheck{Host: "git.new", State: sidecar.GitHostCheckConfirmed, Shown: shown}, args: []string{"--own-connection"}, lines: []string{"y"}, sent: 2, says: "Added git.new"},
	} {
		check = &test.check
		tty := &testTty{lines: test.lines}
		code, stdout, stderr, calls := daemon.run(tty, append([]string{"add", "git.new"}, test.args...)...)
		if code != test.code || len(calls) != test.sent || !strings.Contains(stdout+stderr, test.says) {
			t.Errorf("%s: exit %d after %+v: %s%s", name, code, calls, stdout, stderr)
		}
		for _, call := range calls {
			if direct := call.params["own_connection"] == true; direct != (len(test.args) != 0) || direct && !call.confirmed {
				t.Errorf("%s: %+v", name, call)
			}
		}
		if len(test.args) != 0 {
			checkTestGitHostText(t, name, tty.written.String(), "Connect to git.new directly? The host may then see this device's own internet address.")
		}
	}
}

// A key of the person's comes from its file, and its passphrase from the terminal, once the daemon says that it has one.
// Neither is printed. A file larger than any key isn't sent.
func TestUrGitHostTakesAPersonsKey(t *testing.T) {
	const private, passphrase = "-----BEGIN SYNTHETIC KEY-----\nabc\n", "a synthetic passphrase"
	daemon := startTestGitHostDaemon(t, func(call *testGitHostCall) *sidecar.DaemonGitHostsReply {
		if call.params["passphrase"] == nil {
			return &sidecar.DaemonGitHostsReply{Refusal: &sidecar.GitHostRefusal{Code: sidecar.GitHostCodeKeyPassphrase, Message: "This key needs its passphrase."}}
		}
		return &sidecar.DaemonGitHostsReply{Key: &sidecar.GitHostKeyView{KeyId: testGitHostKeyId, Public: "ssh-ed25519 AAAAsynthetic"}, View: testGitHostView()}
	})
	path := filepath.Join(t.TempDir(), "id_synthetic")
	if err := os.WriteFile(path, []byte(private), 0o600); err != nil {
		t.Fatal(err)
	}
	tty := &testTty{lines: []string{"y", passphrase}}
	code, stdout, stderr, calls := daemon.run(tty, "key", "add", "--from="+path)
	if code != urExitOk || len(calls) != 2 {
		t.Fatalf("exit %d after %d calls: %s", code, len(calls), stderr)
	}
	want := []byte{}
	for _, call := range calls {
		encoded, err := json.Marshal(map[string]any{"private": call.params["private"], "passphrase": call.params["passphrase"]})
		if err != nil {
			t.Fatal(err)
		}
		sent := &sidecar.DaemonGitHostsKeySaveParams{}
		if err := json.Unmarshal(encoded, sent); err != nil {
			t.Fatal(err)
		}
		if string(sent.Private) != private || !bytes.Equal(sent.Passphrase, want) {
			t.Errorf("the daemon got the key %q with the passphrase %q", sent.Private, sent.Passphrase)
		}
		want = []byte(passphrase)
	}
	checkTestGitHostText(t, "key add", stdout, "ssh-ed25519 AAAAsynthetic", "https://code.example/settings/ssh/new")
	for _, secret := range []string{"SYNTHETIC KEY", passphrase} {
		if strings.Contains(stdout+stderr+tty.written.String(), secret) {
			t.Errorf("%q was printed", secret)
		}
	}

	if err := os.WriteFile(path, bytes.Repeat([]byte{'k'}, sidecar.DefaultGitHostSettings().KeyByteCount+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr, calls := daemon.run(&testTty{lines: []string{"y"}}, "key", "add", "--from="+path); code == urExitOk || len(calls) != 0 || !strings.Contains(stderr, "is no SSH key") {
		t.Errorf("a file too large: exit %d after %d calls: %s", code, len(calls), stderr)
	}
}

// A refusal is the daemon's own sentence and names the command that goes on from there.
func TestUrGitHostRefusalsSayWhatIsNext(t *testing.T) {
	code := ""
	daemon := startTestGitHostDaemon(t, func(call *testGitHostCall) *sidecar.DaemonGitHostsReply {
		return &sidecar.DaemonGitHostsReply{Refusal: &sidecar.GitHostRefusal{Code: code, Message: "A synthetic sentence."}}
	})
	for refused, next := range map[string]string{
		sidecar.GitHostCodeHostUnknown: "ur git-host add <host>", sidecar.GitHostCodeNoKey: "ur git-host key add", sidecar.GitHostCodeWhichKey: "--key=<key>",
		sidecar.GitHostCodeOwnConnection: "--own-connection", sidecar.GitHostCodeHostChanged: "ur git-host rm <host>", sidecar.GitHostCodeNotEnrolled: "ur login", sidecar.GitHostCodeOff: "",
	} {
		code = refused
		exit, _, stderr, _ := daemon.run(&testTty{lines: []string{"y"}}, "allow", "git@git.example:team/app.git")
		if exit == urExitOk || !strings.Contains(stderr, "A synthetic sentence.") || !strings.Contains(stderr, next) {
			t.Errorf("%s: exit %d: %q", refused, exit, stderr)
		}
	}
}
