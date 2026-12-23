// ur id admin-create and the daemon's id.admin and id.admin_create (daemon_mail_admin_inbox.go) over a fake MailClient:
// the act runs only after a yes on the terminal, files by that yes's poster, prints ur approve while a person's decision
// is awaited, and the read says how far the inbox is.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A MailClient with an admin inbox, as a test sets it. Used under the daemon's one call at a time.
type testUrIdAdminClient struct {
	testUrMailClient
	inbox *sidecar.MailAdminInbox
	err   error
	args  []*sidecar.MailCreateAdminInboxArgs
	files sidecar.EvsFileStatementFunction
}

func (self *testUrIdAdminClient) AdminInbox(ctx context.Context) (*sidecar.MailAdminInbox, error) {
	return self.inbox, self.err
}

func (self *testUrIdAdminClient) CreateAdminInbox(ctx context.Context, args *sidecar.MailCreateAdminInboxArgs, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailAddressLookup, error) {
	self.args, self.files = append(self.args, args), fileStatement
	if self.err != nil {
		return nil, self.err
	}
	return &sidecar.MailAddressLookup{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, Address: "admin@acme.root.example"}, nil
}

// A daemon target whose hosted network runs that client.
type testUrIdAdminTarget struct {
	testUrMailStatementTarget
	admin *testUrIdAdminClient
}

func (self *testUrIdAdminTarget) mailClient(network string) (urMailClient, error) {
	self.networks = append(self.networks, network)
	return self.admin, nil
}

func TestUrIdAdminCreateIsConfirmedOnTheTerminal(t *testing.T) {
	target := &testUrIdAdminTarget{admin: &testUrIdAdminClient{}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	command := []string{"ur", "id", "admin-create", "--network=acme"}
	if code := cli.main(t.Context(), command); code == urExitOk || len(target.admin.args) != 0 {
		t.Fatalf("with no terminal to ask on: exit %d", code)
	}
	for _, answer := range []string{"no", "yes"} {
		stdout.Reset()
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		if code := cli.main(t.Context(), command); code != urExitOk || (len(target.admin.args) == 1) != (answer == "yes") ||
			strings.Contains(stdout.String(), "admin@acme.root.example") != (answer == "yes") {
			t.Fatalf("answered %s: exit %d, %d acts, printed %q", answer, code, len(target.admin.args), stdout.String())
		}
	}
	if !target.admin.args[0].Confirmed || target.admin.files == nil || !slices.Equal(target.networks, []string{"acme"}) {
		t.Fatalf("the act %+v on %q", target.admin.args[0], target.networks)
	}
	// a daemon's own evs client files nothing, so the statements go by the yes
	if err := target.admin.files(t.Context(), bridge.SignedType_SIGNED_REPO_GRANT, nil); err != nil || !slices.Equal(target.filedOn, []string{"acme"}) {
		t.Fatalf("the statements went to %q: %v", target.filedOn, err)
	}
	approvalId := sidecar.NewId()
	target.admin.err = &sidecar.ApprovalPendingError{ApprovalId: approvalId}
	stdout.Reset()
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(t.Context(), command); code != urExitFailed || !strings.Contains(stdout.String(), "ur approve "+approvalId.String()) {
		t.Fatalf("waiting on a person: exit %d, printed %q", code, stdout.String())
	}
}

func TestUrIdAdminReadsHowFarTheInboxIs(t *testing.T) {
	repoId := sidecar.NewId()
	client := &testUrIdAdminClient{inbox: &sidecar.MailAdminInbox{Address: "admin@acme.root.example", State: sidecar.MailAdminInboxAbsent, MayCreate: true}}
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urIdAdminMethods(&testUrIdAdminTarget{admin: client}) {
		methods[method.Name] = method
	}
	read, create := methods[urMethodIdAdmin], methods[urMethodIdAdminCreate]
	if len(methods) != 2 || read == nil || create == nil || read.Confirm || !create.Confirm {
		t.Fatalf("the methods %v", methods)
	}
	answer := func(want string) {
		t.Helper()
		reply, err := read.Handler(t.Context(), &sidecar.DaemonCall{Params: json.RawMessage(`{"network":"acme"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if encoded, err := json.Marshal(reply); err != nil || string(encoded) != want {
			t.Fatalf("answered %s, want %s: %v", encoded, want, err)
		}
	}
	answer(`{"address":"admin@acme.root.example","state":"absent","reads":false,"may_create":true}`)
	client.inbox = &sidecar.MailAdminInbox{Address: "admin@acme.root.example", State: sidecar.MailAdminInboxStanding, RepoId: repoId, Reads: true}
	answer(`{"address":"admin@acme.root.example","state":"standing","repo_id":"` + repoId.String() + `","reads":true,"may_create":false}`)

	client.err = sidecar.ErrMailAdminInboxAuthority
	for name, method := range methods {
		if _, err := method.Handler(t.Context(), &sidecar.DaemonCall{Confirmed: true, Params: json.RawMessage(`{}`)}); !errors.Is(err, sidecar.ErrMailAdminInboxAuthority) {
			t.Errorf("%s, refused by the core: %v", name, err)
		}
		if _, err := method.Handler(t.Context(), &sidecar.DaemonCall{Confirmed: true, Params: json.RawMessage(`{"member_id":"x"}`)}); err == nil {
			t.Errorf("%s took a field it does not have", name)
		}
	}
	if methods := urIdAdminMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Errorf("%d methods on a target with no mail", len(methods))
	}
	// a client that predates the inbox
	for _, method := range urIdAdminMethods(&testUrMailTarget{client: &testUrMailClient{}}) {
		if _, err := method.Handler(t.Context(), &sidecar.DaemonCall{Confirmed: true, Params: json.RawMessage(`{}`)}); err == nil {
			t.Errorf("%s answered for a mail with no admin inbox", method.Name)
		}
	}
}
