package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon that never enabled mail says, of a mail it queued for another device, with which command it sends itself.
func TestUrMailSendNamesTheEnableWhereTheDaemonDoesNotSend(t *testing.T) {
	status := &urMailStatusReply{Sender: &urMailSenderReply{Problem: sidecar.MailSenderNotEnabledHere}}
	if words := status.waitingWords(); !strings.Contains(words, "ur mail enable") {
		t.Errorf("not enabled here: %q", words)
	}
	for _, other := range []*urMailStatusReply{{}, {Sender: &urMailSenderReply{Running: true}}} {
		if words := other.waitingWords(); words != "" {
			t.Errorf("%+v says %q", other.Sender, words)
		}
	}
}
