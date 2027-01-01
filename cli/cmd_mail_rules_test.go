// ur mail status in a network whose own policy gives the person no address: who can change it and how, and nothing where
// all is well.

package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrMailStatusSaysTheRulesAreMissing(t *testing.T) {
	for _, c := range []struct {
		name  string
		rules *sidecar.MailRulesStatus
		says  []string
		not   string
	}{
		{name: "an Owner", rules: &sidecar.MailRulesStatus{Admin: true}, says: []string{"mail:autogroup:self", "ur acl rule add"}},
		{name: "a Member", rules: &sidecar.MailRulesStatus{}, says: []string{"an Owner or Admin adds a rule for mail:autogroup:self"}, not: "ur acl rule add"},
		{name: "nothing missing"},
	} {
		lines := formatUrMailStatus(nil, urMailStatusReplyOf(&sidecar.MailClientStatus{Enabled: true, Rules: c.rules}), "")
		said := ""
		for _, line := range lines {
			if strings.HasPrefix(line, "rules:") {
				said = line
			}
		}
		if (said != "") != (c.rules != nil) || c.not != "" && strings.Contains(said, c.not) {
			t.Errorf("%s: %q", c.name, said)
		}
		for _, part := range c.says {
			if !strings.Contains(said, part) {
				t.Errorf("%s: %q lacks %q", c.name, said, part)
			}
		}
	}
}

// Where the rules give the person no address, ur mail address add says so before it turns mail on or files a request.
func TestUrMailAddressAddSaysThatTheRulesAreMissing(t *testing.T) {
	approvalId := sidecar.Id{0x5a, 12}
	client := newTestUrMailTerminalClient()
	client.pending = &approvalId
	client.setStatus(&sidecar.MailClientStatus{Rules: &sidecar.MailRulesStatus{Admin: true}})
	cli, terminal := startTestUrMailTerminal(t, client, nil, "y", "y")
	code := cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo"})
	stdout, stderr := terminal.output()
	if code != urExitFailed || stdout != "" || !strings.Contains(stderr, "no address was made") || !strings.Contains(stderr, "mail:autogroup:self") ||
		strings.Contains(stderr, "mail is on") || terminal.tty.written.Len() != 0 {
		t.Errorf("exit %d: %q %q, asked %q", code, stdout, stderr, terminal.tty.written.String())
	}
}
