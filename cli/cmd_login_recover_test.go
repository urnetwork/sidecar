// ur login --recover: the 12 words come from the terminal alone and reach the daemon's recovery once, never stdout;
// a daemon with no client logs in first, and one with no ur-cli says how to enroll; each phase prints what it waits on;
// a stop exits non-zero; a recovered device is offered a new code; and recovery.recover is a Confirm method.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon target that recovers by code, as a test scripts it.
type testUrRecoverTarget struct {
	testUrDaemonTarget
	words    []string
	recovery *sidecar.SidecarRecovery
	err      error
}

func (self *testUrRecoverTarget) recoveryMethods() []*sidecar.DaemonMethod {
	return testUrRecoveryMethods(self)
}

// The recovery methods over target, each telling named which network a call names before it runs.
func testUrNamedRecoveryMethods(target sidecar.DaemonRecoveryTarget, named func(call string, network string)) []*sidecar.DaemonMethod {
	calls := map[string]string{
		sidecar.DaemonMethodRecoveryAnchor: "recovery anchor", sidecar.DaemonMethodRecoveryBind: "recovery bind", sidecar.DaemonMethodRecoveryRecover: "recover",
	}
	methods := testUrRecoveryMethods(target)
	for _, method := range methods {
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			named(calls[method.Name], params.Network)
			return handler(ctx, call)
		}
	}
	return methods
}

func (self *testUrRecoverTarget) Enrollment() sidecar.SidecarEnrollment {
	return sidecar.SidecarEnrollment{}
}

func (self *testUrRecoverTarget) RecoveryAnchor() (sidecar.Id, []byte, error) {
	return sidecar.Id{}, nil, sidecar.ErrRecoveryBindingNotReady
}

func (self *testUrRecoverTarget) IslandRecoveryBindOffer() (bool, error) {
	return false, nil
}

func (self *testUrRecoverTarget) BindRecovery(ctx context.Context, binding *sidecar.RecoveryBinding, compromise bool, origin sidecar.SidecarActOrigin,
	check sidecar.SidecarPresenceCheck) (*sidecar.RecoveryRotation, error) {
	return nil, sidecar.ErrRecoveryBindingNotReady
}

func (self *testUrRecoverTarget) RecoverWithCode(ctx context.Context, code *sidecar.RecoveryCode, origin sidecar.SidecarActOrigin) (*sidecar.SidecarRecovery, error) {
	words, err := code.Words()
	code.Erase()
	if err != nil || origin != sidecar.SidecarActConfirmed {
		return nil, sidecar.ErrSidecarActMode
	}
	self.words = append(self.words, strings.Join(words, " "))
	return self.recovery, self.err
}

// A code's words, from synthetic entropy.
func testUrRecoveryWords(t *testing.T) string {
	t.Helper()
	code, err := sidecar.NewRecoveryCode(strings.NewReader("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	words, err := code.Words()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(words, " ")
}

func TestLoginRecoverReadsTheCodeFromTheTerminalAlone(t *testing.T) {
	words := testUrRecoveryWords(t)
	target := &testUrRecoverTarget{
		testUrDaemonTarget: testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: sidecar.SidecarStateOnline, Generation: 1}},
		recovery: &sidecar.SidecarRecovery{
			Phase: sidecar.SidecarRecoveryPending, Proposal: true, StatementId: []byte{0xab, 0xcd},
			ActivatesAfter: time.Date(2027, time.January, 4, 5, 6, 7, 0, time.UTC), Waiting: "the admission waits out the recovery window",
		},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	loginCount := 0
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		loginCount += 1
		return "", nil, errors.New("no login in this test")
	}
	// with no terminal nothing is read, whatever stdin holds
	cli.stdin = strings.NewReader(words + "\n")
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code == urExitOk || len(target.words) != 0 {
		t.Fatalf("with no terminal: exit %d, %d recoveries", code, len(target.words))
	}

	tty := &testTty{lines: []string{words}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if len(target.words) != 1 || target.words[0] != words {
		t.Fatalf("the daemon got %d codes", len(target.words))
	}
	if !strings.Contains(stdout.String(), "proposal abcd") || !strings.Contains(stdout.String(), "2027-01-04T05:06:07Z") ||
		!strings.Contains(stdout.String(), "ur login --recover again") {
		t.Errorf("stdout: %q", stdout.String())
	}
	for _, word := range strings.Fields(words) {
		if strings.Contains(stdout.String(), word) || strings.Contains(tty.written.String(), word) {
			t.Errorf("a word of the code was written back: %q", word)
		}
	}
	if loginCount != 0 {
		t.Error("a daemon with a client logged in again")
	}
}

// A daemon holding no client logs in first, so the device holds an unadmitted client of the member; with no ur-cli it
// says to enroll with ur connect --token, and reads no code.
func TestLoginRecoverLogsInFirstWhenUnenrolled(t *testing.T) {
	target := &testUrRecoverTarget{
		testUrDaemonTarget: testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled}},
		recovery:           &sidecar.SidecarRecovery{Phase: sidecar.SidecarRecoveryPending, Waiting: "the admission is filed and not yet landed"},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.login = nil
	tty := &testTty{lines: []string{testUrRecoveryWords(t)}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code == urExitOk || !strings.Contains(stderr.String(), "ur connect --token") {
		t.Fatalf("with no ur-cli: exit %d, %q", code, stderr.String())
	}
	if len(target.words) != 0 || len(target.authKeys) != 0 {
		t.Fatal("a code was read with no client to recover")
	}
	dropped := false
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		return "ur-authkey-synthetic", func() { dropped = true }, nil
	}
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if !dropped || len(target.authKeys) != 1 || target.authKeys[0] != "ur-authkey-synthetic" || len(target.words) != 1 {
		t.Errorf("the login before the recovery: dropped %v, keys %v, %d codes", dropped, target.authKeys, len(target.words))
	}
}

// A recovered device is offered a new code on the terminal; a no names the command, and a stop exits non-zero.
func TestLoginRecoverOffersANewCodeAndReportsAStop(t *testing.T) {
	target := &testUrRecoverTarget{
		testUrDaemonTarget: testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: sidecar.SidecarStateOnline, Generation: 1}},
		recovery: &sidecar.SidecarRecovery{
			Phase: sidecar.SidecarRecoveryAnchored, OfferRotate: true,
			Repos: []*sidecar.GkmRecoveryRepo{{RepoId: sidecar.NewId(), Waiting: errors.New("the key of this repo is on its way")}},
		},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{testUrRecoveryWords(t), "n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stdout.String(), "recovered") || !strings.Contains(stdout.String(), "the key of this repo is on its way") ||
		!strings.Contains(stdout.String(), "ur keychain recovery-rotate") || !strings.Contains(tty.written.String(), "set a new recovery code now?") {
		t.Errorf("stdout %q, terminal %q", stdout.String(), tty.written.String())
	}

	target.recovery = &sidecar.SidecarRecovery{Phase: sidecar.SidecarRecoveryStopped}
	target.err = sidecar.ErrSidecarRecoveryStopped
	tty.lines = []string{testUrRecoveryWords(t)}
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code == urExitOk {
		t.Error("a stopped recovery exited ok")
	}
}

// A member with no code in effect, as once a compromise revocation voided it (QD-1034): the refusal says no code
// admits a device now, that a device of the member's outside the revocation binds a fresh one, and that an admin's
// admission stays parked for owner-bound repos (owner decision 126). A code that is merely not the one in effect
// gets no such advice.
func TestLoginRecoverSaysWhatAVoidedCodeLeaves(t *testing.T) {
	target := &testUrRecoverTarget{
		testUrDaemonTarget: testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: sidecar.SidecarStateOnline, Generation: 1}},
		err:                sidecar.ErrSidecarRecoveryNoBinding,
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{testUrRecoveryWords(t)}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code == urExitOk {
		t.Fatalf("a voided code recovered: %q", stdout.String())
	}
	for _, said := range []string{"the member has none", "ur keychain recovery-rotate binds a fresh code", "the revocation does not cover",
		"an admin admits this device", "no owner-bound repo until a consented device of the repo's owner approves it"} {
		if !strings.Contains(stderr.String(), said) {
			t.Errorf("the refusal did not say %q: %q", said, stderr.String())
		}
	}
	if strings.Contains(tty.written.String(), "set a new recovery code now?") {
		t.Error("a refused recovery offered a rotation")
	}

	target.err = sidecar.ErrSidecarRecoveryUnbound
	stderr.Reset()
	tty.lines = []string{testUrRecoveryWords(t)}
	if code := cli.main(context.Background(), []string{"ur", "login", "--recover"}); code == urExitOk ||
		!strings.Contains(stderr.String(), "not the member's recovery code in effect") || strings.Contains(stderr.String(), "an admin admits") {
		t.Errorf("another code: exit %d: %q", code, stderr.String())
	}
}

// recovery.recover is a Confirm method: only a confirmed control call runs it, never MCP or an unconfirmed call.
func TestRecoveryRecoverIsConfirmOnly(t *testing.T) {
	found := false
	for _, method := range urRecoveryMethods(&testUrRecoverTarget{}) {
		if method.Name == sidecar.DaemonMethodRecoveryRecover {
			found = true
			if !method.Confirm {
				t.Error("recovery.recover runs unconfirmed")
			}
		}
	}
	if !found {
		t.Error("ur serves no recovery.recover")
	}
	if methods := urRecoveryMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar serves recovery.recover")
	}
}
