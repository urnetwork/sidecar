package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An account's first device, whose storage is set up while ur login watches.
type testUrFirstDeviceTarget struct {
	testUrRecoveryTarget
	readLock sync.Mutex
	// one for each status read, the last staying
	standings []*urNetworkStanding
}

func (self *testUrFirstDeviceTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	credential.Erase()
	return &urEnrollReply{Generation: 1, NetworkId: &sidecar.Id{0x11}}, nil
}

func (self *testUrFirstDeviceTarget) networkStatuses() []urNetworkStatus {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	return []urNetworkStatus{{NetworkId: sidecar.Id{0x11}, State: "online", Standing: testUrNext(&self.standings)}}
}

func (self *testUrFirstDeviceTarget) localListeners() []sidecar.DaemonLocalListenerStatus { return nil }

// A person who starts with ur alone is offered their 12 words as soon as their storage is set up, as in the apps. Any
// answer leaves the login standing, and only a yes and the computer's unlock bind a code and show its words.
func TestUrLoginOffersTheTwelveWordsOnAFirstDevice(t *testing.T) {
	genesisSha256 := sha256.Sum256([]byte("a synthetic Signed Genesis"))
	first := &urNetworkStanding{State: sidecar.SidecarWaitNoFirstDevice}
	noCode, ownStore := &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true}, &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true, OwnStore: true}
	const later, words, export = "you have no 12 words yet: ur keychain recovery-rotate makes them", "Your new recovery code, shown this once.", "ur storage export"
	for _, test := range []struct {
		name       string
		standings  []*urNetworkStanding
		bindOffer  bool
		refused    sidecar.PersonUnlockReason
		lines      []string
		noTerminal bool
		bindings   int
		says       string
		shows      []string
		never      string
	}{
		{name: "a yes", standings: []*urNetworkStanding{first, first, noCode}, lines: []string{"y"}, bindings: 1, says: "setting up its storage", shows: []string{"get your 12 words now?", words}, never: export},
		{name: "a no", standings: []*urNetworkStanding{noCode}, lines: []string{"n"}, says: later, shows: []string{"get your 12 words now?"}, never: words},
		{name: "storage of its own", standings: []*urNetworkStanding{first, ownStore}, bindOffer: true, lines: []string{"n", "y"}, bindings: 1, shows: []string{"bind your existing recovery code?", export, words}},
		{name: "no unlock", standings: []*urNetworkStanding{noCode}, refused: sidecar.PersonUnlockDeclined, lines: []string{"y"}, says: later, never: words},
		{name: "a code that counts", standings: []*urNetworkStanding{{State: sidecar.SidecarWaitAdmitted}}, never: "12 words"},
		{name: "no terminal", standings: []*urNetworkStanding{noCode}, noTerminal: true},
	} {
		target := &testUrFirstDeviceTarget{testUrRecoveryTarget: testUrRecoveryTarget{networkId: sidecar.Id{0x11}, genesisSha256: genesisSha256[:], offer: test.bindOffer, unlockRefused: test.refused}, standings: test.standings}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.settings.LoginStandingTimeout = urTestTimeout
		cli.offerPresenceKey = nil
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			return "ur-authkey-synthetic", nil, nil
		}
		tty := &testTty{lines: test.lines}
		cli.openTty = func() (urTty, error) {
			if test.noTerminal {
				return nil, errors.New("no terminal")
			}
			return tty, nil
		}
		if code := cli.main(t.Context(), []string{"ur", "login"}); code != urExitOk || len(target.bindings) != test.bindings {
			t.Errorf("%s: exit %d, %d bindings: %q %q", test.name, code, len(target.bindings), stdout, stderr)
		}
		shown := tty.written.String()
		if !strings.Contains(stdout.String(), test.says) || test.never != "" && strings.Contains(shown, test.never) || strings.Contains(stdout.String()+stderr.String(), words) {
			t.Errorf("%s: printed %q, the terminal shows %q", test.name, stdout, shown)
		}
		for _, want := range test.shows {
			if !strings.Contains(shown, want) {
				t.Errorf("%s: the terminal doesn't show %q: %q", test.name, want, shown)
			}
		}
	}
}

// ur status names the command for a person without 12 words, and what else storage on this computer needs.
func TestUrStatusSaysThatThereAreNoTwelveWords(t *testing.T) {
	for name, test := range map[string]struct {
		standing *urNetworkStanding
		words    bool
		export   bool
		waits    string
	}{
		"one that waits":     {standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true, CodeWaits: true}, waits: "an Owner or Admin other than you has to approve them. Until then you have none that work"},
		"another that waits": {standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, CodeWaits: true}, waits: "an Owner or Admin other than you has to approve them. Your old ones work until then"},
		"not known":          {},
		"a code that counts": {standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted}},
		"none":               {standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true}, words: true},
		"none, own storage":  {standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true, OwnStore: true}, words: true, export: true},
	} {
		out := &bytes.Buffer{}
		printUrNoRecoveryCode(out, &urNetworkStatus{Standing: test.standing})
		if strings.Contains(out.String(), "ur keychain recovery-rotate") != test.words || strings.Contains(out.String(), "ur storage export") != test.export ||
			strings.Contains(out.String(), "don't count yet") != (test.waits != "") || !strings.Contains(out.String(), test.waits) {
			t.Errorf("%s: %q", name, out)
		}
	}
}

// ur connect with a key says on a terminal what a sign-in says, and asks nothing. A script's goes on at once.
func TestUrConnectSaysOnATerminalWhatThePersonStillNeeds(t *testing.T) {
	for _, test := range []struct {
		name     string
		standing *urNetworkStanding
		terminal bool
		says     string
	}{
		{name: "waits", standing: &urNetworkStanding{State: sidecar.SidecarWaitWaiting, SafetyNumber: testUrSafetyNumber, By: sidecar.SidecarAdmitterDevice}, terminal: true, says: "01234 56789 01234 56789"},
		{name: "no words", standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true}, terminal: true, says: "ur keychain recovery-rotate"},
		{name: "a script", standing: &urNetworkStanding{State: sidecar.SidecarWaitAdmitted, NoCode: true}},
	} {
		target := &testUrFirstDeviceTarget{standings: []*urNetworkStanding{test.standing}}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.settings.LoginStandingTimeout = urTestTimeout
		cli.stdoutIsTerminal = func() bool { return test.terminal }
		if code := cli.main(t.Context(), []string{"ur", "connect", "--token=ur-authkey-synthetic"}); code != urExitOk || len(target.bindings) != 0 {
			t.Errorf("%s: exit %d: %q", test.name, code, stderr)
		}
		if lines := strings.Count(stdout.String(), "\n"); !strings.Contains(stdout.String(), test.says) || (test.says == "") != (lines == 1) {
			t.Errorf("%s: %q", test.name, stdout)
		}
	}
}
