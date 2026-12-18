// A control daemon on the local test socket exercises grant, revoke,
// no terminal, no confirmation and refusal before review.

package main

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One synthetic member with a proposed mailbox review.
type testUrMailIndexer struct {
	testUrDaemonTarget
	review  sidecar.EnclaveMailboxPlan
	harness bool

	stateLock sync.Mutex
	previews  int
	writes    int
}

// Refuse a harness before returning access to the review.
func (self *testUrMailIndexer) mailIndexerGrant(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailIndexerGrant, error) {
	if network != "work" || self.harness {
		return nil, sidecar.ErrHarnessConfigRefused
	}
	return self, nil
}

// A revocation can proceed without a running reader.
func (self *testUrMailIndexer) Plan(ctx context.Context, revoke bool, harnessAncestor bool) (*sidecar.EnclaveMailboxPlan, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.previews++
	if revoke != self.review.Revoke || harnessAncestor {
		return nil, sidecar.ErrEnclaveIndexerGrant
	}
	review := self.review
	return &review, nil
}

// The exact terminal review and confirmed origin must arrive.
func (self *testUrMailIndexer) Confirm(ctx context.Context, plan sidecar.EnclaveMailboxPlan, actor *sidecar.MemberHarnessConfigUpdateArgs) error {
	if plan != self.review || actor == nil || actor.Origin != sidecar.SidecarActConfirmed || actor.HarnessAncestor {
		return sidecar.ErrHarnessConfigRefused
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writes++
	return nil
}

// Count only complete calls on the local daemon.
func (self *testUrMailIndexer) calls() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.previews, self.writes
}

// The network's id, member and saved decision suffice to withdraw.
func newTestUrMailIndexer(revoke bool) *testUrMailIndexer {
	target := &testUrMailIndexer{review: sidecar.EnclaveMailboxPlan{
		NetworkId: sidecar.NewId(), MemberId: sidecar.NewId(), Revoke: revoke,
		Consent: sidecar.EnclaveIndexerConsent{EnclaveId: sidecar.NewId(), Provider: sidecar.EnclaveProviderCathedral},
	}}
	if !revoke {
		target.review.DisclosureVersion = 2
		target.review.SidecarId, target.review.MailboxId = sidecar.NewId(), sidecar.NewId()
	}
	return target
}

// Neither act accepts stdin. A declined question writes nothing. A yes
// confirms exactly the review on the person's terminal.
func TestUrMailIndexerGrantAndRevokeOnTty(t *testing.T) {
	for _, act := range []string{"grant", "revoke"} {
		target := newTestUrMailIndexer(act == "revoke")
		daemon := startTestControlDaemon(t, target, nil)
		args := []string{"ur", "mail", "indexer", act, "--network=work"}
		cli, _, _ := newTestUrCli(daemon.socketPath)
		cli.stdin = strings.NewReader("yes\n")
		if code := cli.main(t.Context(), args); code == urExitOk {
			t.Fatal(act, "accepted stdin")
		}
		for _, answer := range []string{"n", "yes"} {
			cli, _, stderr := newTestUrCli(daemon.socketPath)
			tty := &testTty{lines: []string{answer}}
			cli.openTty = func() (urTty, error) { return tty, nil }
			if code := cli.main(t.Context(), args); code != urExitOk {
				t.Fatal(act, code, stderr.String())
			}
			prompt := tty.written.String()
			if !strings.Contains(prompt, target.review.Consent.EnclaveId.String()) ||
				(act == "grant" && (!strings.Contains(prompt, "password reset") || !strings.Contains(prompt, target.review.MailboxId.String()))) ||
				(act == "revoke" && !strings.Contains(prompt, "Existing copies")) {
				t.Fatal(act, prompt)
			}
			_, writes := target.calls()
			if (answer == "n" && writes != 0) || (answer == "yes" && writes != 1) {
				t.Fatal(act, answer, writes)
			}
		}
	}
}

// A harness never reaches a mailbox read or a disclosure prompt.
func TestUrMailIndexerGrantRefusedToHarnessAncestor(t *testing.T) {
	target := newTestUrMailIndexer(false)
	target.harness = true
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "mail", "indexer", "grant", "--network=work"}
	if code := cli.main(t.Context(), args); code == urExitOk || !strings.Contains(stderr.String(), sidecar.ErrHarnessConfigRefused.Error()) {
		t.Fatal(code, stderr.String())
	}
	if previews, writes := target.calls(); previews != 0 || writes != 0 || tty.written.Len() != 0 {
		t.Fatal("harness reached the mailbox review", previews, writes, tty.written.String())
	}
}

// A saved withdrawal can outlive its provider text. The signed mailbox
// and indexer identify the remaining work. Ask again before retrying it.
func TestUrMailIndexerRevokePendingReader(t *testing.T) {
	target := newTestUrMailIndexer(true)
	target.review.Consent.Provider = ""
	target.review.MailboxId = sidecar.NewId()
	daemon := startTestControlDaemon(t, target, nil)
	args := []string{"ur", "mail", "indexer", "revoke", "--network=work"}
	for _, answer := range []string{"n", "yes"} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatal(code, stderr.String())
		}
		prompt := tty.written.String()
		for _, field := range []string{target.review.Consent.EnclaveId.String(), target.review.MailboxId.String(), "pending withdrawal", "Existing copies"} {
			if !strings.Contains(prompt, field) {
				t.Fatal(field, prompt)
			}
		}
		_, writes := target.calls()
		if (answer == "n" && writes != 0) || (answer == "yes" && writes != 1) {
			t.Fatal(answer, writes)
		}
	}
}

// Losing the provider text without a mailbox does not identify a retry.
func TestUrMailIndexerRevokeMissingReader(t *testing.T) {
	target := newTestUrMailIndexer(true)
	target.review.Consent.Provider = ""
	target.review.MailboxId = sidecar.Id{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "mail", "indexer", "revoke", "--network=work"}); code == urExitOk {
		t.Fatal("missing mailbox and provider accepted")
	}
	if _, writes := target.calls(); writes != 0 || tty.written.Len() != 0 {
		t.Fatal("incomplete withdrawal reached confirmation")
	}
}
