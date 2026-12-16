// mail.unsubscribe (daemon_mail_unsubscribe.go) over a fake MailClient: a Confirm method that takes only a confirmed
// call from a caller the host checks against its runs, hands the core the message's ref confirmed, and answers the
// list's result or the approval a person decides, never a URL; a refused caller, an unconfirmed call or a malformed id
// reaches no core.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A MailClient with Unsubscribe, as a test sets it: what it answers, and what it was asked.
type testUrMailUnsubscribeClient struct {
	testUrMailInboxClient
	stateLock sync.Mutex
	result    *sidecar.MailUnsubscribeResult
	err       error
	refs      []sidecar.MailMessageRef
	args      []*sidecar.MailUnsubscribeArgs
}

func (self *testUrMailUnsubscribeClient) Unsubscribe(ctx context.Context, ref sidecar.MailMessageRef, args *sidecar.MailUnsubscribeArgs) (*sidecar.MailUnsubscribeResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refs = append(self.refs, ref)
	self.args = append(self.args, args)
	return self.result, self.err
}

// What Unsubscribe was asked.
func (self *testUrMailUnsubscribeClient) calls() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.refs)
}

// A daemon target whose person check answers callerErr, else the client.
type testUrMailUnsubscribeTarget struct {
	testUrDaemonTarget
	client    *testUrMailUnsubscribeClient
	callerErr error
	checked   []testUrMailFlagCall
}

func (self *testUrMailUnsubscribeTarget) mailFlagsClient(_ context.Context, network string, pid int) (urMailInboxClient, error) {
	self.checked = append(self.checked, testUrMailFlagCall{network: network, pid: pid})
	if self.callerErr != nil {
		return nil, self.callerErr
	}
	return self.client, nil
}

// The method the target registers.
func testUrMailUnsubscribeMethod(t *testing.T, target urDaemonTarget) *sidecar.DaemonMethod {
	t.Helper()
	for _, method := range urMailUnsubscribeMethods(target) {
		if method.Name == urMethodMailUnsubscribe {
			return method
		}
	}
	t.Fatal("no mail.unsubscribe")
	return nil
}

// A confirmed call from a known caller reaches the core with the ref and confirmed set, and answers sent, refused or
// the pending approval's id; the reply names no URL.
func TestUrMailUnsubscribeAnswersTheCoresResult(t *testing.T) {
	client := &testUrMailUnsubscribeClient{result: &sidecar.MailUnsubscribeResult{State: sidecar.MailUnsubscribeStateSent, Status: 200}}
	target := &testUrMailUnsubscribeTarget{client: client}
	method := testUrMailUnsubscribeMethod(t, target)
	if !method.Confirm {
		t.Fatal("mail.unsubscribe is not a Confirm method")
	}
	id := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id
	params, err := json.Marshal(map[string]any{"network": "acme", "id": id})
	if err != nil {
		t.Fatal(err)
	}
	call := &sidecar.DaemonCall{Params: params, Confirmed: true, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}

	reply, err := method.Handler(t.Context(), call)
	sent, ok := reply.(*urMailUnsubscribeReply)
	if err != nil || !ok || sent.State != sidecar.MailUnsubscribeStateSent || sent.Status != 200 || sent.ApprovalId != nil {
		t.Fatalf("sent: %+v, %v", reply, err)
	}
	if client.calls() != 1 || client.refs[0].String() != id || !client.args[0].Confirmed || client.args[0].Decision != nil {
		t.Fatalf("the core was asked %v, %+v", client.refs, client.args)
	}
	if len(target.checked) != 1 || target.checked[0].network != "acme" || target.checked[0].pid != os.Getpid() {
		t.Errorf("the caller checked %+v", target.checked)
	}
	encoded, err := json.Marshal(reply)
	if err != nil || strings.Contains(string(encoded), "https") || string(encoded) != `{"state":"sent","status":200}` {
		t.Errorf("the reply %s, %v", encoded, err)
	}

	approvalId := sidecar.Id{0xa7}
	client.result, client.err = nil, &sidecar.ApprovalPendingError{ApprovalId: approvalId}
	reply, err = method.Handler(t.Context(), call)
	pending, ok := reply.(*urMailUnsubscribeReply)
	if err != nil || !ok || pending.ApprovalId == nil || *pending.ApprovalId != approvalId || pending.State != "" {
		t.Fatalf("pending: %+v, %v", reply, err)
	}

	client.err = sidecar.ErrMailUnsubscribeSignature
	if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, sidecar.ErrMailUnsubscribeSignature) {
		t.Errorf("a refusal: %+v, %v", reply, err)
	}
}

// An unconfirmed call, a caller with no pid, one the host's ancestry check refuses, and an id out of shape reach no
// core.
func TestUrMailUnsubscribeTakesOnlyAPersonsConfirmedCall(t *testing.T) {
	client := &testUrMailUnsubscribeClient{result: &sidecar.MailUnsubscribeResult{State: sidecar.MailUnsubscribeStateSent}}
	target := &testUrMailUnsubscribeTarget{client: client}
	method := testUrMailUnsubscribeMethod(t, target)
	id := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id
	params, _ := json.Marshal(map[string]any{"id": id})
	hello := func(pid int64) *sidecar.DaemonHello {
		return &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: pid}
	}
	for name, call := range map[string]*sidecar.DaemonCall{
		"unconfirmed": {Params: params, Hello: hello(int64(os.Getpid()))},
		"no pid":      {Params: params, Confirmed: true, Hello: hello(0)},
		"no hello":    {Params: params, Confirmed: true},
	} {
		if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailUnsubscribePersonOnly) {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
	}
	if len(target.checked) != 0 || client.calls() != 0 {
		t.Fatalf("checked %d callers, %d unsubscribes", len(target.checked), client.calls())
	}

	target.callerErr = errUrMailFlagsPersonOnly
	call := &sidecar.DaemonCall{Params: params, Confirmed: true, Hello: hello(int64(os.Getpid()))}
	if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailUnsubscribePersonOnly) {
		t.Errorf("a harness's caller: %+v, %v", reply, err)
	}
	target.callerErr = nil
	for _, bad := range []string{`{"id":"not a ref"}`, `{"id":"` + id + `","url":"https://example.com"}`} {
		badCall := &sidecar.DaemonCall{Params: json.RawMessage(bad), Confirmed: true, Hello: hello(int64(os.Getpid()))}
		if reply, err := method.Handler(t.Context(), badCall); reply != nil || err == nil {
			t.Errorf("%s: %+v, %v", bad, reply, err)
		}
	}
	if client.calls() != 0 {
		t.Errorf("%d unsubscribes reached the core", client.calls())
	}
}
