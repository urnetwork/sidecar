// Check the daemon's caller and confirmation requirements for inbox blocking.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Provide the local blocking operation on the synthetic mail client.
func (self *testUrMailUnsubscribeClient) BlockRequest(ctx context.Context, request *sidecar.MailBlockRequest) (*sidecar.MailBlockResult, error) {
	if request.Action != "history" {
		return nil, sidecar.ErrMailBlockChoice
	}
	return &sidecar.MailBlockResult{History: &sidecar.MailBlockHistory{Count: 1}}, nil
}

// A request must come from a confirmed owner before the inbox receives it.
func TestUrMailBlockOnlyConfirmedOwner(t *testing.T) {
	target := &testUrMailUnsubscribeTarget{client: &testUrMailUnsubscribeClient{}}
	methods := urMailBlockMethods(target)
	if len(methods) != 1 || !methods[0].Confirm || methods[0].Name != "mail.block" {
		t.Fatalf("methods %+v", methods)
	}
	method := methods[0]
	args, _ := json.Marshal(map[string]string{"action": "history"})
	call := &sidecar.DaemonCall{Params: args, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}
	if _, err := method.Handler(t.Context(), call); !errors.Is(err, errUrMailFlagsPersonOnly) || len(target.checked) > 0 {
		t.Fatalf("unconfirmed %v", err)
	}
	call.Confirmed = true
	target.callerErr = errUrMailFlagsPersonOnly
	if _, err := method.Handler(t.Context(), call); !errors.Is(err, errUrMailFlagsPersonOnly) {
		t.Fatalf("agent %v", err)
	}
	target.callerErr = nil
	answer, err := method.Handler(t.Context(), call)
	if err != nil || answer.(*sidecar.MailBlockResult).History.Count != 1 {
		t.Fatalf("owner %v", err)
	}
	call.Params, _ = json.Marshal(map[string]string{"action": "batch", "url": "https://example.org/"})
	if _, err := method.Handler(t.Context(), call); err == nil {
		t.Fatal("untrusted URL passed")
	}
}
