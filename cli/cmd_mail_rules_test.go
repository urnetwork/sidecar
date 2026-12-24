// ur mail status in a network made before mail's rules: who can change it and how, and nothing where all is well.

package main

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
		{name: "an Owner", rules: &sidecar.MailRulesStatus{Admin: true, MayTurnOn: true, PausingSidecarIds: []sidecar.Id{sidecar.NewId(), sidecar.NewId()}},
			says: []string{"ur admin settings --feature mail_rules", "stop until they are updated: 2"}},
		{name: "a Member", rules: &sidecar.MailRulesStatus{}, says: []string{"an Owner or Admin turns them on"}, not: "--feature"},
		{name: "older servers", rules: &sidecar.MailRulesStatus{ServicesLack: true}, says: []string{"try again later"}, not: "--feature"},
		{name: "a policy of its own", rules: &sidecar.MailRulesStatus{On: true}, says: []string{"mail:autogroup:self"}, not: "--feature"},
		{name: "nothing missing"},
	} {
		lines := formatUrMailStatus(urMailStatusReplyOf(&sidecar.MailClientStatus{Enabled: true, Rules: c.rules}), "")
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
