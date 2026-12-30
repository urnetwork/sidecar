// ur burner's commands for logins (burner_login_cmd.go) against a fake daemon.

package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What the daemon's own login methods answer in a test, and what they were asked, each as "<method> <params>".
type testUrBurnerLogins struct {
	replies map[string]any
	asked   []string
}

func startTestUrBurnerLogins(t *testing.T, client *testUrMailAppClient, replies map[string]any, lines ...string) (*urCli, *testTty, func() (string, string), *testUrBurnerLogins) {
	t.Helper()
	logins := &testUrBurnerLogins{replies: replies}
	target := &testUrBurnerPasswordTarget{testUrMailAppTarget{client: client}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{
			sidecar.DaemonMethodMailPasswordGenerate, sidecar.DaemonMethodMailPasswordRotate, sidecar.DaemonMethodMailLoginEndReview,
			sidecar.DaemonMethodMailLoginEnd, sidecar.DaemonMethodMailLoginTrash, sidecar.DaemonMethodMailLoginPutBack,
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				scope := &sidecar.MemberReviewScope{}
				if err := json.Unmarshal(call.Params, scope); err != nil {
					return nil, err
				}
				if *scope != (sidecar.MemberReviewScope{Network: sidecar.Id{0x11}.String(), SidecarId: sidecar.Id{0x12}, Generation: 7, MemberId: sidecar.Id{0x41}}) {
					return nil, sidecar.ErrMailSecretPersonOnly
				}
				logins.asked = append(logins.asked, method+" "+string(call.Params))
				return logins.replies[method], nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	return cli, tty, func() (string, string) {
		out, err := stdout.String(), stderr.String()
		stdout.Reset()
		stderr.Reset()
		return out, err
	}, logins
}

// The list names each login and what it holds, and no value of it.
func TestUrBurnerLoginsShowNoSecret(t *testing.T) {
	cli, _, output, _ := startTestUrBurnerLogins(t, newTestUrMailAppClient(), nil)
	if code := testUrRun(cli, "burner", "logins"); code != urExitOk {
		_, stderr := output()
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if stdout, _ := output(); stdout != (sidecar.Id{0x31}).String()+"  shop.example  shop@otter-4821.acme.root.example  (password, code, notes)\n" {
		t.Errorf("printed %q", stdout)
	}
	if code := testUrRun(cli, "burner", "logins", "--json"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, _ := output(); !json.Valid([]byte(stdout)) || strings.Contains(stdout, "synthetic") || strings.Contains(stdout, testUrMailTotpSecret) {
		t.Errorf("printed %q", stdout)
	}
}

// A new password is saved after a yes and shown on the terminal alone. The old one goes to the notes with the day.
func TestUrBurnerNewPassword(t *testing.T) {
	client := newTestUrMailAppClient()
	cli, tty, output, logins := startTestUrBurnerLogins(t, client, map[string]any{
		sidecar.DaemonMethodMailPasswordGenerate: &sidecar.DaemonMailSecretReply{Value: []byte("drawn-for-a-test")},
		sidecar.DaemonMethodMailPasswordRotate:   &sidecar.DaemonMailPasswordRotateReply{},
	}, "n", "y")
	if code := testUrRun(cli, "burner", "password", "shop.example", "--new"); code != urExitOk || len(logins.asked) != 0 {
		t.Fatalf("a no: exit %d, asked %v", code, logins.asked)
	}
	output()
	if code := testUrRun(cli, "burner", "password", "shop.example", "--new", "--length=16"); code != urExitOk || len(logins.asked) != 2 {
		_, stderr := output()
		t.Fatalf("a yes: exit %d, asked %v: %s", code, logins.asked, stderr)
	}
	stdout, stderr := output()
	if !strings.HasSuffix(tty.written.String(), "drawn-for-a-test\n") || strings.Contains(stdout+stderr, "drawn-for-a-test") {
		t.Errorf("the terminal %q, stdout %q, stderr %q", tty.written.String(), stdout, stderr)
	}
	if !strings.Contains(logins.asked[0], `"length":16`) || !strings.Contains(logins.asked[1], `"password":"drawn-for-a-test"`) || !strings.Contains(logins.asked[1], `"note":"Old password, replaced 20`) {
		t.Errorf("asked %v", logins.asked)
	}
	for _, length := range []string{"3", "65", "many"} {
		if code := testUrRun(cli, "burner", "password", "shop.example", "--new", "--length="+length); code != urExitFailed || len(logins.asked) != 2 {
			t.Errorf("a length of %s: exit %d", length, code)
		}
	}
	// a login that has none yet has nothing to keep
	client.entries[0].Password = ""
	tty.lines = []string{"y"}
	if code := testUrRun(cli, "burner", "password", "shop.example", "--new"); code != urExitOk || len(logins.asked) != 3 {
		_, stderr := output()
		t.Fatalf("a login without one: exit %d, asked %v: %s", code, logins.asked, stderr)
	}
}

// A login's end shows its steps, sends the review the person said yes to, and tells what became of each step.
func TestUrBurnerDone(t *testing.T) {
	review := &sidecar.MailLoginEndReview{EntryId: sidecar.Id{0x31}, Site: "shop.example\x1b[2J", Address: "shop@otter-4821.acme.root.example", ListCount: 2, Review: "seen",
		State: sidecar.MailLoginEndState{Unsubscribe: sidecar.MailLoginEndWaiting, Burn: sidecar.MailLoginEndWaiting, Delete: sidecar.MailLoginEndWaiting}}
	done := &sidecar.MailLoginEndState{Unsubscribe: sidecar.MailLoginEndFailed, UnsubscribeReason: sidecar.MailLoginEndNoAnswer, Burn: sidecar.MailLoginEndDone, Delete: sidecar.MailLoginEndDone}
	cli, tty, output, logins := startTestUrBurnerLogins(t, newTestUrMailAppClient(), map[string]any{
		sidecar.DaemonMethodMailLoginEndReview: &sidecar.DaemonMailLoginEndReply{Review: review},
		sidecar.DaemonMethodMailLoginEnd:       &sidecar.DaemonMailLoginEndReply{State: done},
	}, "n", "y", "y", "y")
	if code := testUrRun(cli, "burner", "done", "shop.example"); code != urExitOk || len(logins.asked) != 1 {
		t.Fatalf("a no: exit %d, asked %v", code, logins.asked)
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "lists: 2\n") || !strings.Contains(shown, "Burn shop@otter-4821.acme.root.example.") || !strings.Contains(shown, "still there") || strings.ContainsRune(shown, '\x1b') {
		t.Errorf("shown %q", shown)
	}
	output()
	if code := testUrRun(cli, "burner", "done", "shop.example"); code != urExitOk || len(logins.asked) != 3 || !strings.Contains(logins.asked[2], `"review":"seen"`) {
		t.Fatalf("a yes: exit %d, asked %v", code, logins.asked)
	}
	if stdout, _ := output(); !strings.Contains(stdout, "didn't answer") || !strings.Contains(stdout, "address burned") || !strings.Contains(stdout, "in Trash") {
		t.Errorf("printed %q", stdout)
	}
	logins.replies[sidecar.DaemonMethodMailLoginEnd] = &sidecar.DaemonMailLoginEndReply{Refused: sidecar.PersonUnlockDeclined}
	if code := testUrRun(cli, "burner", "done", "shop.example"); code != urExitFailed {
		t.Errorf("no unlock: exit %d", code)
	}
	if _, stderr := output(); !strings.Contains(stderr, urUnlockReasonWords[sidecar.PersonUnlockDeclined]) {
		t.Errorf("printed %q", stderr)
	}
	logins.replies[sidecar.DaemonMethodMailLoginEnd] = &sidecar.DaemonMailLoginEndReply{Failed: true, State: &sidecar.MailLoginEndState{Burn: sidecar.MailLoginEndFailed}}
	if code := testUrRun(cli, "burner", "done", "shop.example"); code != urExitFailed {
		t.Errorf("a step that failed: exit %d", code)
	}
	output()
	// an end that was cut off, and an answer that can't be read: neither passes for nothing done
	for _, lost := range []any{&sidecar.DaemonMailLoginEndReply{}, "no reply"} {
		logins.replies[sidecar.DaemonMethodMailLoginEnd] = lost
		tty.lines = append(tty.lines, "y")
		code := testUrRun(cli, "burner", "done", "shop.example")
		if _, stderr := output(); code != urExitFailed || !strings.Contains(stderr, "it may have") && !strings.Contains(stderr, "It may have") || !strings.Contains(stderr, "ur burner trash show it") {
			t.Errorf("no answer: exit %d, %q", code, stderr)
		}
	}
}

// Trash lists its logins, and one of them is put back by its name where one has it.
func TestUrBurnerPutBack(t *testing.T) {
	trash := &sidecar.DaemonMailLoginTrashReply{Logins: []*sidecar.MailTrashedLogin{
		{EntryId: sidecar.Id{0x31}, Name: "shop.example", Address: "shop@otter-4821.acme.root.example", Burned: true, EndsMillis: 1794312000000},
		{EntryId: sidecar.Id{0x32}, Name: "bank.example", Address: "bank@kite-0042.acme.root.example", EndsMillis: 1794312000000},
		{EntryId: sidecar.Id{0x33}, Name: "Bank.example", EndsMillis: 1794312000000},
	}}
	cli, _, output, logins := startTestUrBurnerLogins(t, newTestUrMailAppClient(), map[string]any{
		sidecar.DaemonMethodMailLoginTrash: trash, sidecar.DaemonMethodMailLoginPutBack: &sidecar.DaemonMailLoginTrashReply{},
	})
	if code := testUrRun(cli, "burner", "trash"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, _ := output(); strings.Count(stdout, "\n") != 3 || strings.Count(stdout, "address burned") != 1 {
		t.Errorf("printed %q", stdout)
	}
	for _, testCase := range []struct {
		name string
		id   sidecar.Id
		word string
	}{
		{name: "shop.example", id: sidecar.Id{0x31}, word: "stays burned"}, {name: (sidecar.Id{0x32}).String(), id: sidecar.Id{0x32}, word: "the login is back\n"},
		{name: "bank.example"}, {name: "nobody"},
	} {
		logins.asked = nil
		code := testUrRun(cli, "burner", "put-back", testCase.name)
		stdout, _ := output()
		put := slices.IndexFunc(logins.asked, func(asked string) bool { return strings.HasPrefix(asked, sidecar.DaemonMethodMailLoginPutBack+" ") })
		if testCase.word == "" {
			if code != urExitFailed || 0 <= put {
				t.Errorf("%s: exit %d, asked %v", testCase.name, code, logins.asked)
			}
		} else if code != urExitOk || put < 0 || !strings.Contains(logins.asked[put], testCase.id.String()) || !strings.Contains(stdout, testCase.word) {
			t.Errorf("%s: exit %d, asked %v, printed %q", testCase.name, code, logins.asked, stdout)
		}
	}
}

// The address a login moves to is its category's latest, and none where it has that one.
func TestUrBurnerAddressNow(t *testing.T) {
	burners := []*urBurnerItem{
		{Label: "one", Name: "shop", Successor: "two"},
		{Label: "two", Predecessor: "one", Successor: "three"},
		{Label: "three", Predecessor: "two"},
	}
	for address, want := range map[string]string{
		"shop@one.zone.example":   "shop@three.zone.example",
		"shop@three.zone.example": "",
		"shop@other.zone.example": "",
		"":                        "",
	} {
		if got := urBurnerAddressNow(burners, address); got != want {
			t.Errorf("%q moved to %q, not %q", address, got, want)
		}
	}
}
