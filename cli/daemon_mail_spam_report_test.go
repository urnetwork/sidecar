// mail.report_spam and mail.report_settings (daemon_mail_spam_report.go) over a fake MailClient: Confirm methods that
// take only a person's confirmed call, hand the core the message's ref confirmed, and answer its states and notice; a
// refused caller, an unconfirmed call, a malformed id or an unknown field reaches no core.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A MailClient with spam reports, as a test sets it: what it answers, and what it was asked. Used from one goroutine.
type testUrMailSpamReportClient struct {
	testUrMailInboxClient
	result     *sidecar.MailSpamReportResult
	err        error
	preference *sidecar.MailSpamReportPreference
	refs       []sidecar.MailMessageRef
	args       []*sidecar.MailSpamReportArgs
	updates    []*sidecar.MailSpamReportPreferenceUpdate
	reads      int
}

func (self *testUrMailSpamReportClient) ReportSpam(ctx context.Context, ref sidecar.MailMessageRef, args *sidecar.MailSpamReportArgs) (*sidecar.MailSpamReportResult, error) {
	self.refs, self.args = append(self.refs, ref), append(self.args, args)
	return self.result, self.err
}

func (self *testUrMailSpamReportClient) SpamReportPreference(ctx context.Context) (*sidecar.MailSpamReportPreference, error) {
	self.reads += 1
	return self.preference, self.err
}

func (self *testUrMailSpamReportClient) SetSpamReportPreference(ctx context.Context, update *sidecar.MailSpamReportPreferenceUpdate) error {
	self.updates = append(self.updates, update)
	return self.err
}

// A daemon target whose person check answers callerErr, else the client.
type testUrMailSpamReportTarget struct {
	testUrDaemonTarget
	client    *testUrMailSpamReportClient
	callerErr error
}

func (self *testUrMailSpamReportTarget) mailFlagsClient(_ context.Context, network string, pid int) (urMailInboxClient, error) {
	if self.callerErr != nil {
		return nil, self.callerErr
	}
	return self.client, nil
}

// The target's methods by name, each a Confirm method.
func testUrMailSpamReportMethods(t *testing.T, target urDaemonTarget) map[string]*sidecar.DaemonMethod {
	t.Helper()
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urMailSpamReportMethods(target) {
		if !method.Confirm {
			t.Errorf("%s is not a Confirm method", method.Name)
		}
		methods[method.Name] = method
	}
	for _, name := range []string{urMethodMailReportSpam, urMethodMailReportSettings, urMethodMailReportSettingsSet} {
		if methods[name] == nil {
			t.Fatalf("no %s", name)
		}
	}
	return methods
}

// A person's confirmed call.
func testUrMailSpamReportCall(params string) *sidecar.DaemonCall {
	return &sidecar.DaemonCall{
		Params: json.RawMessage(params), Confirmed: true,
		Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())},
	}
}

func TestUrMailReportSpamAnswersTheCoresStates(t *testing.T) {
	approvalId := sidecar.Id{0xa7}
	client := &testUrMailSpamReportClient{
		result:     &sidecar.MailSpamReportResult{Network: sidecar.MailSpamReportStateNotCarried, Provider: sidecar.MailSpamReportStatePending, ApprovalId: &approvalId},
		preference: &sidecar.MailSpamReportPreference{ToNetwork: true, Notice: sidecar.MailSpamReportNotice},
	}
	methods := testUrMailSpamReportMethods(t, &testUrMailSpamReportTarget{client: client})
	id := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id

	reply, err := methods[urMethodMailReportSpam].Handler(t.Context(), testUrMailSpamReportCall(`{"network":"acme","id":"`+id+`","notice_seen":true}`))
	if err != nil || reply != any(client.result) {
		t.Fatalf("a report: %+v, %v", reply, err)
	}
	if len(client.refs) != 1 || client.refs[0].String() != id || !client.args[0].Confirmed || !client.args[0].NoticeSeen {
		t.Fatalf("the core was asked %v, %+v", client.refs, client.args)
	}
	reply, err = methods[urMethodMailReportSettings].Handler(t.Context(), testUrMailSpamReportCall(`{"network":"acme"}`))
	if err != nil || reply != any(client.preference) {
		t.Fatalf("the settings: %+v, %v", reply, err)
	}
	if _, err := methods[urMethodMailReportSettingsSet].Handler(t.Context(), testUrMailSpamReportCall(`{"network":"acme","to_provider":true}`)); err != nil {
		t.Fatal(err)
	}
	if len(client.updates) != 1 || client.updates[0].ToProvider == nil || !*client.updates[0].ToProvider || client.updates[0].ToNetwork != nil || client.updates[0].NoticeSeen {
		t.Fatalf("the change %+v", client.updates)
	}
	client.err = sidecar.ErrMailSpamReportScope
	if _, err := methods[urMethodMailReportSpam].Handler(t.Context(), testUrMailSpamReportCall(`{"id":"`+id+`"}`)); !errors.Is(err, sidecar.ErrMailSpamReportScope) {
		t.Errorf("a refusal: %v", err)
	}
}

func TestUrMailReportSpamTakesOnlyAPersonsConfirmedCall(t *testing.T) {
	client := &testUrMailSpamReportClient{result: &sidecar.MailSpamReportResult{}, preference: &sidecar.MailSpamReportPreference{}}
	target := &testUrMailSpamReportTarget{client: client}
	methods := testUrMailSpamReportMethods(t, target)
	id := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id
	params := map[string]string{
		urMethodMailReportSpam: `{"id":"` + id + `"}`, urMethodMailReportSettings: `{}`, urMethodMailReportSettingsSet: `{"network_reports":true}`,
	}
	for name, method := range methods {
		unconfirmed := testUrMailSpamReportCall(params[name])
		unconfirmed.Confirmed = false
		unknown := testUrMailSpamReportCall(params[name])
		unknown.Hello = nil
		for kind, call := range map[string]*sidecar.DaemonCall{"unconfirmed": unconfirmed, "no caller": unknown} {
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, errUrMailSpamReportPersonOnly) {
				t.Errorf("%s, %s: %v", name, kind, err)
			}
		}
	}
	// a field the settings do not have, and an id out of shape
	if _, err := methods[urMethodMailReportSettingsSet].Handler(t.Context(), testUrMailSpamReportCall(params[urMethodMailReportSettingsSet])); err == nil {
		t.Error("an unknown setting was taken")
	}
	if _, err := methods[urMethodMailReportSpam].Handler(t.Context(), testUrMailSpamReportCall(`{"id":"not a ref"}`)); err == nil {
		t.Error("an id out of shape was taken")
	}
	target.callerErr = errUrMailFlagsPersonOnly
	for name, params := range map[string]string{urMethodMailReportSpam: `{"id":"` + id + `"}`, urMethodMailReportSettings: `{}`, urMethodMailReportSettingsSet: `{"network":"acme","to_provider":true}`} {
		if _, err := methods[name].Handler(t.Context(), testUrMailSpamReportCall(params)); !errors.Is(err, errUrMailSpamReportPersonOnly) {
			t.Errorf("%s from a harness: %v", name, err)
		}
	}
	if len(client.refs)+len(client.updates)+client.reads != 0 {
		t.Errorf("the core was asked %d reports, %d changes, %d reads", len(client.refs), len(client.updates), client.reads)
	}
}
