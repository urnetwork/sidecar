// ur mail address (cmd_mail_address.go), and what ur mail says where no ur runs, against a fake mailbox.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One command gives a new network an address: mail goes on first, once, the address alone is on stdout, and stderr says
// what mail from outside still waits for.
func TestUrMailAddressAddTurnsMailOnFirst(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	approvalId := sidecar.Id{0x5a, 7}
	for _, step := range []struct {
		status  *sidecar.MailClientStatus
		args    []string
		stdout  string
		stderr  []string
		enables int
	}{
		{
			status: nil, args: []string{"bo"}, stdout: "bo@acme.root.example\n", enables: 1,
			stderr: []string{"mail is on for the network\n", "can't arrive yet"},
		},
		{
			status: &sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{ApprovalId: &approvalId}},
			args:   []string{"cy"}, stdout: "cy@acme.root.example\n", enables: 1,
			stderr: []string{"ur approve " + approvalId.String(), urMailAwayWords},
		},
		{
			status: &sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{Running: true, Serving: true}},
			args:   []string{"di"}, stdout: "di@acme.root.example\n", enables: 1, stderr: []string{urMailAwayWords + "\n"},
		},
		{
			status: &sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{Running: true, Serving: true}},
			args:   []string{"ed", "--json"}, stdout: `{"address":"ed@acme.root.example","receiving":true}` + "\n", enables: 1,
		},
	} {
		client.setStatus(step.status)
		code := cli.main(t.Context(), append([]string{"ur", "mail", "address", "add"}, step.args...))
		stdout, stderr := terminal.output()
		if code != urExitOk || stdout != step.stdout || client.enables != step.enables {
			t.Errorf("%v: exit %d, turned on %d times, printed %q and %q", step.args, code, client.enables, stdout, stderr)
		}
		for _, words := range step.stderr {
			if !strings.Contains(stderr, words) {
				t.Errorf("%v does not say %q: %q", step.args, words, stderr)
			}
		}
	}
	if !slices.Equal(client.created, []string{"bo", "cy", "di", "ed"}) {
		t.Errorf("made %v", client.created)
	}
}

// A daemon that just started has no mail to work on for a moment. A mail command waits for that, a computer that isn't
// signed in is told at once, and one that waited in vain says that nothing was done.
func TestUrMailWaitsForADaemonThatJustStarted(t *testing.T) {
	calls, unready := 0, 2
	refusal := sidecar.ErrMailUnbound
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodMailList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if calls += 1; calls <= unready {
				return nil, refusal
			}
			return &sidecar.MailInboxPage{}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.SpawnRetryInterval = time.Millisecond
	list := func(wants int, code int, says string) {
		t.Helper()
		calls = 0
		stderr.Reset()
		if got := cli.main(t.Context(), []string{"ur", "mail", "ls"}); got != code || !strings.Contains(stderr.String(), says) || 0 < wants && calls != wants {
			t.Errorf("exit %d after %d calls: %q", got, calls, stderr)
		}
		if cli.waitsForMail {
			t.Error("a later command would wait too")
		}
	}
	list(3, urExitOk, "")
	refusal = fmt.Errorf("%w: %w", sidecar.ErrMailUnbound, sidecar.ErrSidecarNoIdentity)
	list(1, urExitFailed, sidecar.ErrSidecarNoIdentity.Error())
	refusal, unready = sidecar.ErrMailUnbound, 1<<30
	cli.settings.CallTimeout = 2 * time.Second
	list(0, urExitFailed, errUrMailUnready.Error())
}

// Mail that gets ready near the end of the wait still has a whole call's time for what was asked: an act that was done
// is never told as nothing done.
func TestUrMailWaitGivesTheActItsWholeTime(t *testing.T) {
	callTimeout, started := 4*time.Second, time.Now()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodMailList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if time.Since(started) < callTimeout*3/4 {
				return nil, sidecar.ErrMailUnbound
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(callTimeout / 2):
			}
			return &sidecar.MailInboxPage{}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = callTimeout
	if code := cli.main(t.Context(), []string{"ur", "mail", "ls"}); code != urExitOk {
		t.Errorf("exit %d: %q", code, stderr)
	}
}

// Where another device began to turn mail on and never finished, and this one may not start again, the person reads what
// to do, and no address is made.
func TestUrMailAddressAddNamesTheDeviceThatBeganMail(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.enableErr = fmt.Errorf("%w: %w", sidecar.ErrMailBegunElsewhere, sidecar.ErrMailConfigUnseated)
	client.setStatus(&sidecar.MailClientStatus{Unfinished: &sidecar.MailUnfinished{RepoId: sidecar.Id{0x5a, 9}, Device: "Ada's phone"}})
	cli, terminal := startTestUrMailTerminal(t, client, nil, "yes", "yes")
	for _, args := range [][]string{{"ur", "mail", "enable"}, {"ur", "mail", "address", "add", "bo"}} {
		code := cli.main(t.Context(), args)
		if stdout, stderr := terminal.output(); code != urExitFailed || stdout != "" || len(client.created) != 0 ||
			!strings.Contains(stderr, "turn mail on again on that device") || strings.Contains(stderr, "holds no key") {
			t.Errorf("%v: exit %d, made %v: %q %q", args, code, client.created, stdout, stderr)
		}
	}
}

// Mail that an Owner or Admin turned off for the whole network: whoever tries to turn it on here reads who can, nobody is
// asked anything, no address is made, and the status says the same.
func TestUrMailEnableAfterTheNetworksOffNamesWhoTurnsItOn(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.enableErr = sidecar.ErrMailTurnedOff
	status := &sidecar.MailClientStatus{DisabledHere: true, Network: &sidecar.MailNetworkStatus{TurnedOffTime: time.UnixMilli(1798156800000)}}
	client.setStatus(status)
	cli, terminal := startTestUrMailTerminal(t, client, nil, "yes", "yes")
	for _, args := range [][]string{{"ur", "mail", "enable"}, {"ur", "mail", "address", "add", "bo"}} {
		code := cli.main(t.Context(), args)
		if _, stderr := terminal.output(); code != urExitFailed || len(client.created) != 0 || terminal.tty.written.Len() != 0 || !strings.Contains(stderr, "ur admin mail enable") {
			t.Errorf("%v: exit %d, made %v, asked %q: %q", args, code, client.created, terminal.tty.written.String(), stderr)
		}
	}
	reply := urMailStatusReplyOf(status)
	if line := formatUrMailStatus(reply, "")[0]; reply.TurnedOffTimeMillis != 1798156800000 || !strings.Contains(line, "off (an Owner or Admin turned it off") || strings.Contains(line, "on this device") {
		t.Errorf("the status says %q", line)
	}
}

// Another device began to turn mail on and is gone. ur names it and asks, and only a yes at the terminal starts again
// here: a no, a program's --json and a shell with no terminal change nothing. An address is made only once mail is on.
func TestUrMailEnableStartsAgainOnAYes(t *testing.T) {
	left := sidecar.Id{0x5a, 9}
	begun := fmt.Errorf("%w: %w", sidecar.ErrMailBegunElsewhere, sidecar.ErrMailConfigUnseated)
	noTty := func() (urTty, error) { return nil, errors.New("no such device") }
	for _, step := range []struct {
		name    string
		args    []string
		answer  string
		noTty   bool
		device  string
		code    int
		asked   string
		stderr  string
		over    bool
		created []string
	}{
		{name: "a no", args: []string{"enable"}, answer: "n", device: "Ada's phone", code: urExitFailed, asked: "Ada's phone began to turn mail on", stderr: "mail stays off"},
		{name: "a yes", args: []string{"enable"}, answer: "yes", device: "Ada's phone", code: urExitOk, asked: "No mail was kept there", over: true},
		{name: "no name", args: []string{"enable"}, answer: "yes", code: urExitOk, asked: "Another of the network's devices began", over: true},
		{name: "no terminal", args: []string{"enable"}, noTty: true, code: urExitFailed, stderr: errUrNoTty.Error()},
		{name: "an address, no terminal", args: []string{"address", "add", "bo"}, noTty: true, code: urExitFailed, stderr: "run ur mail enable in a terminal here"},
		{name: "an address, a no", args: []string{"address", "add", "bo"}, answer: "", code: urExitFailed, asked: "Start again on this device?", stderr: "mail stays off"},
		{name: "an address, a yes", args: []string{"address", "add", "bo"}, answer: "y", code: urExitOk, asked: "Start again on this device?", over: true, created: []string{"bo"}},
		{name: "a program", args: []string{"address", "add", "bo", "--json"}, answer: "yes", code: urExitFailed, stderr: "run ur mail enable in a terminal here"},
	} {
		t.Log(step.name)
		client := newTestUrMailTerminalClient()
		client.enableErr = begun
		client.setStatus(&sidecar.MailClientStatus{Unfinished: &sidecar.MailUnfinished{RepoId: left, Device: step.device, MayReplace: true}})
		lines := []string{step.answer}
		if step.args[0] == "enable" {
			// whether mail is to be on at all comes first
			lines = []string{"yes", step.answer}
		}
		cli, terminal := startTestUrMailTerminal(t, client, nil, lines...)
		if step.noTty {
			cli.openTty = noTty
		}
		code := cli.main(t.Context(), append([]string{"ur", "mail"}, step.args...))
		_, stderr := terminal.output()
		asked := terminal.tty.written.String()
		if code != step.code || !strings.Contains(stderr, step.stderr) || !strings.Contains(asked, step.asked) || step.asked == "" && asked != "" {
			t.Errorf("exit %d, asked %q, printed %q", code, asked, stderr)
		}
		if over := slices.Equal(client.overs, []sidecar.Id{left}); over != step.over || !over && len(client.overs) != 0 {
			t.Errorf("started again over %v", client.overs)
		}
		if !slices.Equal(client.created, step.created) {
			t.Errorf("made %v", client.created)
		}
	}

	// what was left can have changed since the person was asked, and more than one repo can have been left: each is
	// asked about by itself
	for _, step := range []struct {
		err   error
		code  int
		words string
		overs int
	}{
		{err: sidecar.ErrMailNotUnfinished, code: urExitFailed, words: "has changed, so nothing was done", overs: 1},
		{err: begun, code: urExitOk, overs: 2},
	} {
		client := newTestUrMailTerminalClient()
		client.enableErr, client.overErrs = begun, []error{step.err}
		client.setStatus(&sidecar.MailClientStatus{Unfinished: &sidecar.MailUnfinished{RepoId: left, Device: "Ada's phone", MayReplace: true}})
		cli, terminal := startTestUrMailTerminal(t, client, nil, "yes", "yes", "yes")
		code := cli.main(t.Context(), []string{"ur", "mail", "enable"})
		if _, stderr := terminal.output(); code != step.code || !strings.Contains(stderr, step.words) || len(client.overs) != step.overs {
			t.Errorf("%v: exit %d, started again over %v, printed %q", step.err, code, client.overs, stderr)
		}
	}

	// one that was finished is only waited for: nobody is asked about it, and nothing says it was left
	client := newTestUrMailTerminalClient()
	client.enableErr = fmt.Errorf("a synthetic cause: %w", sidecar.ErrMailConfigUnseated)
	cli, terminal := startTestUrMailTerminal(t, client, nil, "yes")
	code := cli.main(t.Context(), []string{"ur", "mail", "enable"})
	if _, stderr := terminal.output(); code != urExitFailed || strings.Count(terminal.tty.written.String(), "?") != 1 || len(client.overs) != 0 ||
		!strings.Contains(stderr, "waits for the key") || strings.Contains(stderr, "didn't finish") {
		t.Errorf("while the key is waited for: exit %d, asked %q, printed %q", code, terminal.tty.written.String(), stderr)
	}
}

// ur mail status names what was left, and offers to start again only to a device that may.
func TestUrMailStatusNamesWhatWasLeft(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	for mayReplace, want := range map[bool]string{
		true:  "unfinished: Ada's phone began to turn mail on and didn't finish; turn mail on again there, or start again here: ur mail enable\n",
		false: "unfinished: Ada's phone began to turn mail on and didn't finish; turn mail on again there\n",
	} {
		client.setStatus(&sidecar.MailClientStatus{Unfinished: &sidecar.MailUnfinished{RepoId: sidecar.Id{0x5a, 9}, Device: "Ada's phone", MayReplace: mayReplace}})
		code := cli.main(t.Context(), []string{"ur", "mail", "status"})
		if stdout, _ := terminal.output(); code != urExitOk || !strings.Contains(stdout, want) {
			t.Errorf("may start again %t: exit %d, printed %q", mayReplace, code, stdout)
		}
	}
}

// An address that waits for an approval is never printed as made, in words or as JSON.
func TestUrMailAddressAddWaitsForItsApproval(t *testing.T) {
	client := newTestUrMailTerminalClient()
	approvalId := sidecar.Id{0x5a, 8}
	client.pending = &approvalId
	client.setStatus(&sidecar.MailClientStatus{Enabled: true})
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	code := cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo"})
	if stdout, _ := terminal.output(); code != urExitFailed || strings.Contains(stdout, "@") || !strings.Contains(stdout, "ur approve "+approvalId.String()) {
		t.Errorf("exit %d, printed %q", code, stdout)
	}
	code = cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo", "--json"})
	stdout, _ := terminal.output()
	reply := &urMailAddressReply{}
	if err := json.Unmarshal([]byte(stdout), reply); err != nil || code != urExitFailed || reply.Address != "" || reply.ApprovalId == nil || *reply.ApprovalId != approvalId {
		t.Errorf("exit %d, printed %q, %v", code, stdout, err)
	}
}

// Nothing is removed without a yes that names the whole address, or where the network has no such address.
func TestUrMailAddressRemoveAsksFirst(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.addresses = []*sidecar.MailAddressLookup{
		{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Address: "bo@acme.root.example"},
		{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_GROUP, Address: "desk@acme.root.example"},
	}
	cli, terminal := startTestUrMailTerminal(t, client, nil, "n", "y", "yes")
	for _, step := range []struct {
		name    string
		code    int
		removed []string
	}{
		{name: "nobody", code: urExitFailed, removed: []string{}},
		{name: "bo@other.root.example", code: urExitFailed, removed: []string{}},
		{name: "bo", code: urExitOk, removed: []string{}},
		{name: "Bo", code: urExitOk, removed: []string{"bo"}},
		{name: "desk@acme.root.example", code: urExitOk, removed: []string{"bo", "desk"}},
	} {
		if code := cli.main(t.Context(), []string{"ur", "mail", "address", "rm", step.name}); code != step.code || !slices.Equal(client.removed, step.removed) {
			_, stderr := terminal.output()
			t.Errorf("%s: exit %d, removed %v: %s", step.name, code, client.removed, stderr)
		}
	}
	asked := terminal.tty.written.String()
	if strings.Count(asked, "Remove the address bo@acme.root.example?") != 2 || !strings.Contains(asked, "Remove the group's address desk@acme.root.example?") ||
		strings.Contains(asked, "nobody") {
		t.Errorf("asked %q", asked)
	}
}

// Where no ur runs and none starts, a mail command says that nothing arrives and that senders try again. Where it
// started one, it says so once and then does what was asked.
func TestUrMailSaysThatNoUrRan(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	stateDirectory := t.TempDir()
	cli.stateDirectory = func(instance string) (string, error) { return stateDirectory, nil }
	dial := cli.dialDaemon
	running := false
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		if !running {
			return nil, errors.New("nothing listens")
		}
		return dial(ctx, socketPath, hello)
	}
	code := cli.main(t.Context(), []string{"ur", "mail", "ls"})
	if stdout, stderr := terminal.output(); code != urExitFailed || stdout != "" || !strings.Contains(stderr, "ur isn't running on this computer") ||
		!strings.Contains(stderr, "Senders try again later") {
		t.Errorf("exit %d, printed %q and %q", code, stdout, stderr)
	}
	cli.spawnDaemon = func(args []string) error {
		running = true
		return nil
	}
	for _, started := range []int{1, 0} {
		code := cli.main(t.Context(), []string{"ur", "mail", "ls"})
		if stdout, stderr := terminal.output(); code != urExitOk || stdout == "" || strings.Count(stderr, "ur wasn't running on this computer") != started {
			t.Errorf("exit %d, printed %q and %q", code, stdout, stderr)
		}
	}
	if cli.daemonStarted != nil {
		t.Error("a later command would speak of mail")
	}
}

// Every example that --help shows is a command ur takes.
func TestUrMailExamplesParse(t *testing.T) {
	cli, stdout, _ := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "mail", "--help"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	_, examples, ok := strings.Cut(stdout.String(), "\nExamples:\n")
	lines := strings.Split(strings.TrimSpace(examples), "\n")
	if !ok || len(lines) < 5 {
		t.Fatalf("the help shows %q", stdout.String())
	}
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	for _, line := range lines {
		command, words, ok := strings.Cut(strings.TrimSpace(line), "  ")
		// a quoted argument is one word
		parts := strings.Split(command, `"`)
		args := strings.Fields(parts[0])
		if len(parts) == 3 {
			args = append(append(args, parts[1]), strings.Fields(parts[2])...)
		}
		if !ok || strings.TrimSpace(words) == "" || len(args) < 2 || args[0] != "ur" {
			t.Errorf("no example: %q", line)
			continue
		}
		if _, err := parser.ParseArgs("Usage:\n"+urCommands["mail"].usage+"\n", args[1:], ""); err != nil {
			t.Errorf("%q does not parse: %v", command, err)
		}
	}
}

// Where nothing starts ur with the computer, the person who just made an address is told what does, and no longer once
// the unit stands.
func TestUrMailAddressAddSaysHowMailArrivesAfterARestart(t *testing.T) {
	home := t.TempDir()
	client := newTestUrMailTerminalClient()
	client.setStatus(&sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{Running: true, Serving: true}})
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	cli.unitEnv = func() (*unitEnv, error) { return &unitEnv{goos: "linux", home: home}, nil }
	add := func(says bool) {
		t.Helper()
		code := cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo"})
		if _, stderr := terminal.output(); code != urExitOk || strings.Contains(stderr, urMailRestartWords) != says {
			t.Errorf("exit %d: %q", code, stderr)
		}
	}
	add(true)
	plan, err := unitPlanFor(&unitEnv{goos: "linux", home: home}, cli.instance, "/ur", 0)
	if err != nil {
		t.Fatal(err)
	}
	link := systemdEnabledPath(plan.path)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(plan.path, link); err != nil {
		t.Fatal(err)
	}
	add(false)
}

// On Community one device has the network's mail. ur asks whether it is gone, and only a yes at the terminal has this
// device receive in its place: a no and a shell with no terminal change nothing, and a refusal of the core's says why.
func TestUrMailEnableTakesOverFromAGoneReceiverOnAYes(t *testing.T) {
	for _, step := range []struct {
		name      string
		args      []string
		answer    string
		noTty     bool
		chosenErr error
		code      int
		asked     string
		stderr    string
		chosen    int
	}{
		{name: "a no", answer: "n", code: urExitFailed, asked: "gone for good", stderr: "nothing was changed"},
		{name: "a yes", answer: "yes", code: urExitOk, asked: "don't come along", chosen: 1},
		{name: "no terminal", noTty: true, code: urExitFailed, stderr: errUrNoTty.Error()},
		{name: "an address, no terminal", args: []string{"address", "add", "bo"}, noTty: true, code: urExitFailed, stderr: "run ur mail enable in a terminal here"},
		{name: "another device still receives", answer: "yes", chosenErr: fmt.Errorf("%w: another device of the network receives", sidecar.ErrMailReceiverChoice),
			code: urExitFailed, asked: "Receive mail here?", stderr: "another of its devices still receives", chosen: 1},
	} {
		client := newTestUrMailTerminalClient()
		client.enableErr, client.chosenErr = sidecar.ErrMailOnReceiver, step.chosenErr
		// whether mail is to be on at all comes first
		cli, terminal := startTestUrMailTerminal(t, client, nil, "yes", step.answer)
		if step.noTty {
			cli.openTty = func() (urTty, error) { return nil, errors.New("no such device") }
		}
		if step.args == nil {
			step.args = []string{"enable"}
		}
		code := cli.main(t.Context(), append([]string{"ur", "mail"}, step.args...))
		_, stderr := terminal.output()
		asked := terminal.tty.written.String()
		if code != step.code || !strings.Contains(stderr, step.stderr) || !strings.Contains(asked, step.asked) || step.asked == "" && asked != "" {
			t.Errorf("%s: exit %d, asked %q, printed %q", step.name, code, asked, stderr)
		}
		if client.chosen != step.chosen {
			t.Errorf("%s: chosen %d times, not %d", step.name, client.chosen, step.chosen)
		}
	}
}
