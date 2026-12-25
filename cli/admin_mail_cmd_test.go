package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type testUrAdminMailTarget struct {
	testUrMailTarget
	harness bool
}

func (self *testUrAdminMailTarget) harnessCaller(ctx context.Context, pid int) bool {
	return self.harness || pid <= 0
}

// ur admin mail disable (owner decision 1166): it runs its one command only after a yes on the terminal to what stops,
// the custom domains by name, and never under a harness or where mail is off or can't be read; and it says so where the
// network the browser approved is another one than this device's.
func TestUrAdminMailDisableAsksThenRunsOneCommand(t *testing.T) {
	network := func(enabled bool, domains ...string) *sidecar.MailClientStatus {
		return &sidecar.MailClientStatus{Enabled: enabled, Network: &sidecar.MailNetworkStatus{Enabled: enabled, VerifiedDomains: domains}}
	}
	for _, c := range []struct {
		name    string
		status  *sidecar.MailClientStatus
		harness bool
		answer  string
		// what the daemon reads once the command ran
		after  *sidecar.MailClientStatus
		code   int
		run    bool
		tty    []string
		notTty string
		print  string
	}{
		{name: "yes", status: network(true, "shop.example"), answer: "yes", after: network(false), code: urExitOk, run: true,
			tty: []string{"codes sent to them don't arrive", "work again when you turn it on", "Custom domains: shop.example"}, print: "mail is off for the whole network"},
		{name: "no custom domain", status: network(true), answer: "yes", after: network(false), code: urExitOk, run: true, notTty: "Custom domains", print: "mail is off for the whole network"},
		{name: "no", status: network(true), answer: "no", code: urExitOk, print: "nothing changed"},
		{name: "off already", status: network(false), code: urExitOk, print: "off already"},
		{name: "not readable", status: &sidecar.MailClientStatus{Enabled: true}, code: urExitFailed},
		{name: "a harness", status: network(true), harness: true, answer: "yes", code: urExitFailed},
		{name: "another network's approval", status: network(true), answer: "yes", after: network(true), code: urExitFailed, run: true},
		{name: "not read since", status: network(true), answer: "yes", after: &sidecar.MailClientStatus{Enabled: true}, code: urExitOk, run: true, print: "has not read that yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := &testUrMailClient{status: c.status}
			target := &testUrAdminMailTarget{testUrMailTarget: testUrMailTarget{client: client}, harness: c.harness}
			runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
				client.stateLock.Lock()
				defer client.stateLock.Unlock()
				client.status = c.after
				return `{"disabled":true}`
			})
			cli, stdout, _ := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
			tty := &testTty{lines: []string{c.answer}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			if code := cli.main(context.Background(), []string{"ur", "admin", "mail", "disable", "--network=acme", "--device"}); code != c.code {
				t.Fatalf("exit %d: %s", code, stdout.String())
			}
			if ran := 0 < len(*runs); ran != c.run {
				t.Fatalf("the command ran: %t", ran)
			}
			for _, run := range *runs {
				if run.command.Method != "POST" || run.command.Path != "/mail/disable" || run.command.Body != nil || !run.device {
					t.Errorf("it ran %+v", run)
				}
			}
			if slices.ContainsFunc(target.networks, func(network string) bool { return network != "acme" }) {
				t.Errorf("it read %v", target.networks)
			}
			if !strings.Contains(stdout.String(), c.print) {
				t.Errorf("it printed %q, not %q", stdout.String(), c.print)
			}
			written := tty.written.String()
			for _, text := range c.tty {
				if !strings.Contains(written, text) {
					t.Errorf("the question leaves out %q: %q", text, written)
				}
			}
			if c.notTty != "" && strings.Contains(written, c.notTty) {
				t.Errorf("the question names %q", c.notTty)
			}
		})
	}
}

// ur admin mail enable (owner decision 1257): on again, by the same yes and the same kind of command as off, and only
// where an Owner or Admin turned mail off. The first time stays ur mail enable's.
func TestUrAdminMailEnableTakesTheOffBack(t *testing.T) {
	network := func(enabled bool, off bool) *sidecar.MailClientStatus {
		status := &sidecar.MailNetworkStatus{Enabled: enabled, VerifiedDomains: []string{"shop.example"}}
		if off {
			status.TurnedOffTime = time.UnixMilli(1798156800000)
		}
		return &sidecar.MailClientStatus{Enabled: enabled, Network: status}
	}
	here := network(true, false)
	here.DisabledHere = true
	for _, c := range []struct {
		name    string
		status  *sidecar.MailClientStatus
		harness bool
		answer  string
		after   *sidecar.MailClientStatus
		code    int
		run     bool
		print   string
		stderr  string
	}{
		{name: "yes", status: network(false, true), answer: "yes", after: network(true, false), code: urExitOk, run: true, print: "mail is on again for the whole network"},
		{name: "off here too", status: network(false, true), answer: "yes", after: here, code: urExitOk, run: true, print: "still off on this computer"},
		{name: "no", status: network(false, true), answer: "no", code: urExitOk, print: "nothing changed"},
		{name: "on already", status: network(true, false), code: urExitOk, print: "on already"},
		{name: "never on", status: network(false, false), answer: "yes", code: urExitFailed, stderr: "ur mail enable turns it on"},
		{name: "a harness", status: network(false, true), harness: true, answer: "yes", code: urExitFailed},
		{name: "another network's approval", status: network(false, true), answer: "yes", after: network(false, true), code: urExitFailed, run: true, stderr: "still off for this network"},
		{name: "not read since", status: network(false, true), answer: "yes", after: &sidecar.MailClientStatus{}, code: urExitOk, run: true, print: "has not read that yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := &testUrMailClient{status: c.status}
			target := &testUrAdminMailTarget{testUrMailTarget: testUrMailTarget{client: client}, harness: c.harness}
			runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
				client.stateLock.Lock()
				defer client.stateLock.Unlock()
				client.status = c.after
				return `{"enabled_time":1798160400000}`
			})
			cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
			tty := &testTty{lines: []string{c.answer}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			if code := cli.main(context.Background(), []string{"ur", "admin", "mail", "enable", "--network=acme", "--device"}); code != c.code {
				t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
			}
			if ran := 0 < len(*runs); ran != c.run {
				t.Fatalf("the command ran: %t", ran)
			}
			for _, run := range *runs {
				if run.command.Method != "POST" || run.command.Path != "/mail/enable-again" || run.command.Body != nil || !run.device {
					t.Errorf("it ran %+v", run)
				}
				if written := tty.written.String(); !strings.Contains(written, "asks once more whether it may") || !strings.Contains(written, "Custom domains: shop.example") {
					t.Errorf("it asked %q", written)
				}
			}
			if !strings.Contains(stdout.String(), c.print) || !strings.Contains(stderr.String(), c.stderr) {
				t.Errorf("it printed %q and %q, not %q and %q", stdout.String(), stderr.String(), c.print, c.stderr)
			}
		})
	}
}

// With no terminal nothing is asked and nothing runs.
func TestUrAdminMailNeedsATerminal(t *testing.T) {
	for word, enabled := range map[string]bool{"disable": true, "enable": false} {
		status := &sidecar.MailNetworkStatus{Enabled: enabled}
		if !enabled {
			status.TurnedOffTime = time.UnixMilli(1798156800000)
		}
		target := &testUrAdminMailTarget{testUrMailTarget: testUrMailTarget{client: &testUrMailClient{status: &sidecar.MailClientStatus{Enabled: enabled, Network: status}}}}
		runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
		cli, _, _ := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
		if code := cli.main(context.Background(), []string{"ur", "admin", "mail", word}); code != urExitFailed || len(*runs) != 0 {
			t.Fatalf("%s: exit %d, %d commands", word, code, len(*runs))
		}
	}
}
