// ur mail address (cmd_mail_address.go), and what ur mail says where no ur runs, against a fake mailbox.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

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

// Where another device began to turn mail on and never finished, the person reads what to do, and no address is made.
func TestUrMailAddressAddNamesTheDeviceThatBeganMail(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.enableErr = fmt.Errorf("%w: a synthetic cause", sidecar.ErrMailConfigUnseated)
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	for _, args := range [][]string{{"ur", "mail", "enable"}, {"ur", "mail", "address", "add", "bo"}} {
		code := cli.main(t.Context(), args)
		if stdout, stderr := terminal.output(); code != urExitFailed || stdout != "" || len(client.created) != 0 ||
			!strings.Contains(stderr, "turn mail on again on that device") || strings.Contains(stderr, "holds no key") {
			t.Errorf("%v: exit %d, made %v: %q %q", args, code, client.created, stdout, stderr)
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
