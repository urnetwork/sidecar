// mail.attachment (daemon_mail_attachment.go) over a fake MailClient: a Confirm method that takes only a confirmed call
// from a caller the host checks against its runs, hands the core the message, the attachment's index and the folder, and
// answers the file the core wrote; a refused caller, an unconfirmed call or malformed params write nothing.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A MailClient with SaveAttachment, as a test sets it: what it answers, and what it was asked.
type testUrMailAttachmentClient struct {
	testUrMailInboxClient
	saved       *sidecar.MailAttachmentSaved
	err         error
	args        []*sidecar.MailAttachmentArgs
	directories []string
}

// See urMailAttachmentClient; it keeps what it was asked.
func (self *testUrMailAttachmentClient) SaveAttachment(ctx context.Context, args *sidecar.MailAttachmentArgs, directory string) (*sidecar.MailAttachmentSaved, error) {
	self.args, self.directories = append(self.args, args), append(self.directories, directory)
	return self.saved, self.err
}

// A daemon target whose person check answers callerErr, else the client.
type testUrMailAttachmentTarget struct {
	testUrDaemonTarget
	client    urMailInboxClient
	callerErr error
	checked   []testUrMailFlagCall
}

// See urMailFlagsTarget; it keeps who was checked.
func (self *testUrMailAttachmentTarget) mailFlagsClient(_ context.Context, network string, pid int) (urMailInboxClient, error) {
	self.checked = append(self.checked, testUrMailFlagCall{network: network, pid: pid})
	if self.callerErr != nil {
		return nil, self.callerErr
	}
	return self.client, nil
}

// The method saves for a confirmed caller outside every harness alone, asks the core for just what it was sent, and refuses
// params it does not know before the mail is opened.
func TestUrMailAttachmentSavesForAPersonAlone(t *testing.T) {
	saved := &sidecar.MailAttachmentSaved{Path: "/synthetic/report.pdf", Name: "report.pdf", Type: "application/pdf", ByteCount: 7}
	client := &testUrMailAttachmentClient{saved: saved}
	target := &testUrMailAttachmentTarget{client: client}
	methods := urMailAttachmentMethods(target)
	if len(methods) != 1 || methods[0].Name != "mail.attachment" || !methods[0].Confirm || !methods[0].Long {
		t.Fatalf("the methods %+v", methods)
	}
	handler := methods[0].Handler
	id := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id
	params, err := json.Marshal(map[string]any{"network": "acme", "id": id, "index": 2, "directory": "/synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	hello := func(pid int64) *sidecar.DaemonHello {
		return &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: pid}
	}
	for name, call := range map[string]*sidecar.DaemonCall{
		"unconfirmed": {Params: params, Hello: hello(int64(os.Getpid()))},
		"no pid":      {Params: params, Confirmed: true, Hello: hello(0)},
		"no hello":    {Params: params, Confirmed: true},
	} {
		if reply, err := handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailAttachmentPersonOnly) {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
	}
	if len(target.checked) != 0 {
		t.Fatalf("a refused call was checked as %+v", target.checked)
	}
	confirmed := func(params string) *sidecar.DaemonCall {
		return &sidecar.DaemonCall{Params: json.RawMessage(params), Confirmed: true, Hello: hello(int64(os.Getpid()))}
	}
	target.callerErr = errUrMailFlagsPersonOnly
	if reply, err := handler(t.Context(), confirmed(string(params))); reply != nil || !errors.Is(err, errUrMailAttachmentPersonOnly) {
		t.Errorf("a harness's caller: %+v, %v", reply, err)
	}
	target.callerErr = nil
	for _, bad := range []string{`{"id":"not a ref","index":0,"directory":"/synthetic"}`, `{"id":"` + id + `","index":0,"directory":"/synthetic","name":"x"}`} {
		if reply, err := handler(t.Context(), confirmed(bad)); reply != nil || err == nil {
			t.Errorf("%s: %+v, %v", bad, reply, err)
		}
	}
	if len(client.args) != 0 {
		t.Fatalf("a refused call saved %+v", client.args)
	}

	target.checked = nil
	reply, err := handler(t.Context(), confirmed(string(params)))
	if err != nil || reply != any(saved) {
		t.Fatalf("saved: %+v, %v", reply, err)
	}
	if len(client.args) != 1 || (sidecar.MailMessageRef{Month: client.args[0].Month, Id: client.args[0].Id}).String() != id ||
		client.args[0].Index != 2 || client.directories[0] != "/synthetic" {
		t.Errorf("the core was asked %+v in %v", client.args, client.directories)
	}
	if len(target.checked) != 1 || target.checked[0].network != "acme" || target.checked[0].pid != os.Getpid() {
		t.Errorf("the caller checked %+v", target.checked)
	}
	// a daemon whose mail predates the call says so
	target.client = &testUrMailInboxClient{}
	if reply, err := handler(t.Context(), confirmed(string(params))); reply != nil || err == nil {
		t.Errorf("a mail client with no attachments: %+v, %v", reply, err)
	}
}
