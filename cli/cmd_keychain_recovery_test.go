// ur keychain recovery-rotate: a no changes nothing; a yes hands the daemon a binding's public half whose genesis_sig
// verifies, and shows on the terminal alone the 12 words that derive exactly that binding; --compromise rides the
// call and lists the member's other devices; and the bind method is a Confirm one (D-CORE-13).

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that runs a Sidecar's recovery binding, as a test sets it.
type testUrRecoveryTarget struct {
	testUrDaemonTarget
	networkId     sidecar.Id
	genesisSha256 []byte
	bindings      []*sidecar.RecoveryBinding
	compromises   []bool
	devices       []sidecar.MemberDevice
	// What the rotation answers beside the new binding's name: the binding it replaced, and a post still going.
	previousKeySha256 []byte
	pending           bool
	// D-CORE-25's offer
	offer bool
	// Why the person did not unlock for the code, empty where they did.
	unlockRefused sidecar.PersonUnlockReason
	// where others have to sign the binding first
	proposalId []byte
}

// The daemon's own methods over a target.
func testUrRecoveryMethods(target sidecar.DaemonRecoveryTarget) []*sidecar.DaemonMethod {
	return sidecar.DaemonRecoveryMethods(&sidecar.DaemonRecoveryArgs{Target: target})
}

func (self *testUrRecoveryTarget) recoveryMethods() []*sidecar.DaemonMethod {
	return testUrRecoveryMethods(self)
}

func (self *testUrRecoveryTarget) Enrollment() sidecar.SidecarEnrollment {
	return sidecar.SidecarEnrollment{}
}

func (self *testUrRecoveryTarget) RecoveryAnchor() (sidecar.Id, []byte, error) {
	return self.networkId, self.genesisSha256, nil
}

func (self *testUrRecoveryTarget) IslandRecoveryBindOffer() (bool, error) {
	return self.offer, nil
}

func (self *testUrRecoveryTarget) RecoverWithCode(ctx context.Context, code *sidecar.RecoveryCode, origin sidecar.SidecarActOrigin) (*sidecar.SidecarRecovery, error) {
	code.Erase()
	return nil, errors.New("no recovery in this test")
}

func (self *testUrRecoveryTarget) BindRecovery(ctx context.Context, binding *sidecar.RecoveryBinding, compromise bool, origin sidecar.SidecarActOrigin,
	check sidecar.SidecarPresenceCheck) (*sidecar.RecoveryRotation, error) {
	if origin != sidecar.SidecarActConfirmed {
		return nil, sidecar.ErrSidecarActMode
	}
	if self.unlockRefused != "" {
		return nil, &sidecar.PersonUnlockRefusal{Reason: self.unlockRefused}
	}
	self.bindings = append(self.bindings, binding)
	self.compromises = append(self.compromises, compromise)
	return &sidecar.RecoveryRotation{
		KeySha256:         sidecar.RecoveryKeySha256(binding.SigningPublicKey),
		PreviousKeySha256: self.previousKeySha256,
		Pending:           self.pending,
		ProposalId:        self.proposalId,
		Devices:           self.devices,
	}, nil
}

// Nobody unlocked the computer: no code is bound and none is shown, and ur says why, and what to do when this computer
// has nothing to ask with (owner decisions 1151 and 1475).
func TestKeychainRecoveryRotateWithoutTheUnlock(t *testing.T) {
	genesisSha256 := sha256.Sum256([]byte("a synthetic Signed Genesis"))
	ways := []string{"on another device of yours", "Install it, then", "Set one, then"}
	for reason, way := range map[sidecar.PersonUnlockReason]string{sidecar.PersonUnlockDeclined: "", sidecar.PersonUnlockNoAgent: ways[0],
		sidecar.PersonUnlockNotInstalled: ways[1], sidecar.PersonUnlockNotSetUp: ways[2]} {
		target := &testUrRecoveryTarget{networkId: sidecar.NewId(), genesisSha256: genesisSha256[:], unlockRefused: reason}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate"}); code != urExitFailed || len(target.bindings) != 0 {
			t.Errorf("%s: exit %d, %d bindings", reason, code, len(target.bindings))
		}
		said := stderr.String()
		if !strings.Contains(said, "no recovery code was bound: "+urUnlockReasonWords[reason]) {
			t.Errorf("%s: %q", reason, said)
		}
		for _, other := range ways {
			if strings.Contains(said, other) != (other == way) {
				t.Errorf("%s: %q", reason, said)
			}
		}
		if strings.Contains(tty.written.String(), "new recovery code, shown") || stdout.Len() != 0 {
			t.Errorf("%s: a code that binds nothing was shown", reason)
		}
	}
}

func TestKeychainRecoveryRotateShowsTheCodeOnce(t *testing.T) {
	genesisSha256 := sha256.Sum256([]byte("a synthetic Signed Genesis"))
	otherId := sidecar.NewId()
	target := &testUrRecoveryTarget{
		networkId:     sidecar.NewId(),
		genesisSha256: genesisSha256[:],
		devices:       []sidecar.MemberDevice{{SidecarId: sidecar.NewId(), This: true, State: "live"}, {SidecarId: otherId, State: "live"}},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)

	// with no terminal nothing is asked of the daemon's signer
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate"}); code == urExitOk || len(target.bindings) != 0 {
		t.Fatalf("with no terminal: exit %d, %d bindings", code, len(target.bindings))
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate"}); code != urExitOk || len(target.bindings) != 0 {
		t.Fatalf("a no bound: exit %d, %d bindings", code, len(target.bindings))
	}
	if !strings.Contains(tty.written.String(), sidecar.RecoveryBackupRule) {
		t.Errorf("the terminal showed no backup rule: %q", tty.written.String())
	}

	tty = &testTty{lines: []string{"yes"}}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate", "--compromise"}); code != urExitOk || len(target.bindings) != 1 || !target.compromises[0] {
		t.Fatalf("a yes: exit %d, %d bindings", code, len(target.bindings))
	}
	binding := target.bindings[0]
	if err := sidecar.VerifyRecoveryGenesisSig(binding.SigningPublicKey, target.networkId, target.genesisSha256, binding.GenesisSig); err != nil {
		t.Fatal(err)
	}
	// the words on the terminal are the binding's code
	written := tty.written.String()
	_, after, found := strings.Cut(written, "shown this once.")
	if !found {
		t.Fatalf("the terminal showed no code: %q", written)
	}
	lines := strings.Split(after, "\n")
	words := []string{}
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "  ") && !strings.Contains(line, "ur devices") {
			words = append(words, strings.Fields(line)...)
		}
	}
	code, err := sidecar.ParseRecoveryCode(strings.Join(words, " "))
	if err != nil {
		t.Fatalf("the terminal's words are no code: %v: %q", err, words)
	}
	keys, err := code.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.SigningPublicKey(), binding.SigningPublicKey) || !bytes.Equal(keys.XwingPublicKey(), binding.XwingPublicKey) {
		t.Error("the words shown do not derive the binding signed")
	}
	// stdout holds no word of it, as a whole word: a code word can sit inside one of stdout's own ("cover" in "recovery")
	printed := map[string]bool{}
	for _, field := range strings.Fields(stdout.String()) {
		printed[field] = true
	}
	for _, word := range words {
		if 4 < len(word) && printed[word] && word != "recovery" && word != "rotate" {
			t.Errorf("stdout holds the code's word %q: %q", word, stdout.String())
		}
	}
	if !strings.Contains(written, "ur devices revoke "+otherId.String()+" --compromise") {
		t.Errorf("a compromise rotation listed no device to review: %q", written)
	}
}

// A code bound where the member has none in effect, a first one or one after a compromise revocation voided the last
// (QD-1034), replaces no code, and the terminal says so in place of asking the person to keep an old one; a rebind
// still says to keep the old code until it lands. Before either, the terminal says what a void leaves.
func TestKeychainRecoveryRotateSaysWhenItReplacesNoCode(t *testing.T) {
	genesisSha256 := sha256.Sum256([]byte("a synthetic Signed Genesis"))
	target := &testUrRecoveryTarget{
		networkId:     sidecar.NewId(),
		genesisSha256: genesisSha256[:],
		devices:       []sidecar.MemberDevice{{SidecarId: sidecar.NewId(), This: true, State: "live"}},
		pending:       true,
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate"}); code != urExitOk || len(target.bindings) != 1 {
		t.Fatalf("exit %d, %d bindings", code, len(target.bindings))
	}
	written := tty.written.String()
	if !strings.Contains(written, "Where a compromise revocation voided your code, you have none in effect until this one lands.") {
		t.Errorf("the terminal did not say what a void leaves: %q", written)
	}
	if !strings.Contains(written, "It replaces no code: you have none in effect until ur status shows it landed.") || strings.Contains(written, "Keep the old code") {
		t.Errorf("a code that replaces none: %q", written)
	}

	previous := sha256.Sum256([]byte("a synthetic earlier binding"))
	target.previousKeySha256 = previous[:]
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate"}); code != urExitOk || len(target.bindings) != 2 {
		t.Fatalf("a rebind: exit %d, %d bindings", code, len(target.bindings))
	}
	if written := tty.written.String(); !strings.Contains(written, "Keep the old code until ur status shows it landed.") || strings.Contains(written, "It replaces no code") {
		t.Errorf("a rebind: %q", written)
	}
}

// keychain.recovery_bind is a Confirm method: only a confirmed control call runs it, never MCP or an unconfirmed call.
func TestKeychainRecoveryBindIsConfirmOnly(t *testing.T) {
	methods := urRecoveryMethods(&testUrRecoveryTarget{})
	for _, method := range methods {
		if method.Name == sidecar.DaemonMethodRecoveryBind && !method.Confirm {
			t.Error("keychain.recovery_bind runs unconfirmed")
		}
	}
	if len(methods) != 3 {
		t.Errorf("%d methods", len(methods))
	}
	if methods := urRecoveryMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar serves the recovery methods")
	}
}

// A code that an Owner or Admin has to approve is said not to count yet, with what they run, and whether an old one works
// until then.
func TestKeychainRecoveryRotateSaysThatTheCodeDoesNotCountYet(t *testing.T) {
	genesisSha256, proposalId, previous := sha256.Sum256([]byte("a synthetic Signed Genesis")), sha256.Sum256([]byte("a synthetic proposal")), sha256.Sum256([]byte("a synthetic earlier binding"))
	for _, replaced := range [][]byte{nil, previous[:]} {
		target := &testUrRecoveryTarget{
			networkId: sidecar.NewId(), genesisSha256: genesisSha256[:], proposalId: proposalId[:], previousKeySha256: replaced,
			devices: []sidecar.MemberDevice{{SidecarId: sidecar.NewId(), This: true, State: "live"}},
		}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, _ := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "keychain", "recovery-rotate"}); code != urExitOk || len(target.bindings) != 1 {
			t.Fatalf("exit %d, %d bindings", code, len(target.bindings))
		}
		written := tty.written.String()
		if !strings.Contains(written, "This code doesn't count yet. An Owner or Admin has to approve it, and nobody approves their own:") || !strings.Contains(written, fmt.Sprintf("ur admin changes sign %x", proposalId)) ||
			strings.Contains(written, "Keep the old code until they do.") != (replaced != nil) || strings.Contains(written, "you have none in effect until they do.") != (replaced == nil) {
			t.Errorf("replaces %t: %q", replaced != nil, written)
		}
		if printed := stdout.String(); !strings.Contains(printed, "recovery code change pending") || strings.Contains(printed, "recovery code rotated") {
			t.Errorf("replaces %t: %q", replaced != nil, printed)
		}
	}
}
