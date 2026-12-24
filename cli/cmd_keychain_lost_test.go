// ur keychain recover and start-over against a fake daemon: which network they act on and for whom, that the code comes
// from the terminal alone and is never shown, that a no changes nothing, and what each refusal says.

package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's side of a computer whose networks lost their keys.
type testUrKeysLost struct {
	networks []urNetworkStatus
	memberId string
	refusal  error

	stateLock sync.Mutex
	recovered []*sidecar.DaemonKeychainRecoverParams
	started   []*sidecar.DaemonKeychainStartOverParams
}

func (self *testUrKeysLost) register(t *testing.T) func(daemon *sidecar.Daemon) {
	return func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urStatusReply{Instance: "test", Networks: self.networks}, nil
			}},
			{Name: sidecar.DaemonMethodSidecarEnrollment, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.SidecarEnrollment{Version: sidecar.SidecarEnrollmentVersion, Enrolled: true, MemberId: self.memberId}, nil
			}},
			{Name: sidecar.DaemonMethodKeychainRecover, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonKeychainRecoverParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.recovered = append(self.recovered, params)
				return &sidecar.DaemonKeychainRecoverReply{State: "online"}, self.refusal
			}},
			{Name: sidecar.DaemonMethodKeychainStartOver, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonKeychainStartOverParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.started = append(self.started, params)
				return &sidecar.DaemonKeychainStartOverReply{NetworkId: sidecar.Id{0x11}, OldSidecarId: sidecar.Id{0x12}}, self.refusal
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Runs ur keychain with lines typed at the terminal: its exit code, and what stdout, stderr and the terminal show.
func (self *testUrKeysLost) run(t *testing.T, lines []string, args ...string) (int, string, string, string) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), self.register(t))
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	code := cli.main(t.Context(), append([]string{"ur", "keychain"}, args...))
	return code, stdout.String(), stderr.String(), tty.written.String()
}

func testUrKeysLostNetworks(reasons ...sidecar.SidecarStateReason) []urNetworkStatus {
	networks := []urNetworkStatus{}
	for index, reason := range reasons {
		networks = append(networks, urNetworkStatus{NetworkId: sidecar.Id{0x11 + byte(index)}, State: "unenrolled", Reason: string(reason)})
	}
	return networks
}

func TestUrKeychainRecoverTypesTheCodeForTheLostNetwork(t *testing.T) {
	member := sidecar.Id{0x41}.String()
	lost := &testUrKeysLost{networks: testUrKeysLostNetworks("", sidecar.SidecarReasonKeystoreLost), memberId: member}
	words := testUrRecoveryWords(t)
	code, stdout, stderr, shown := lost.run(t, []string{words}, "recover")
	if code != urExitOk || stdout != "your keys are back, and this computer is the same device as before\n" {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr+shown, strings.Fields(words)[0]) {
		t.Error("the code was shown")
	}
	scope := sidecar.DaemonRecoveryScope{Network: sidecar.Id{0x12}.String(), ExpectedMemberId: member}
	if len(lost.recovered) != 1 || lost.recovered[0].DaemonRecoveryScope != scope || string(lost.recovered[0].Words) != words || len(lost.started) != 0 {
		t.Errorf("recovered %+v, started over %+v", lost.recovered, lost.started)
	}
	if code, _, _, _ := lost.run(t, []string{words}, "recover", "--network=home"); code != urExitOk || lost.recovered[1].Network != "home" {
		t.Errorf("--network: exit %d, %+v", code, lost.recovered)
	}
}

func TestUrKeychainStartOverAsksFirst(t *testing.T) {
	lost := &testUrKeysLost{networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost), memberId: sidecar.Id{0x41}.String()}
	code, stdout, _, shown := lost.run(t, []string{"n"}, "start-over")
	if code != urExitOk || stdout != "nothing changed\n" || len(lost.started) != 0 {
		t.Fatalf("a no: exit %d, %q, %d started over", code, stdout, len(lost.started))
	}
	for _, want := range []string{"ur keychain recover", "can't be read again", "until you revoke it"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the question lacks %q: %q", want, shown)
		}
	}
	code, stdout, stderr, _ := lost.run(t, []string{"y"}, "start-over")
	if code != urExitOk || !strings.Contains(stdout, "ur login") || !strings.Contains(stdout, "ur devices revoke "+sidecar.Id{0x12}.String()) {
		t.Fatalf("a yes: exit %d, %q, %q", code, stdout, stderr)
	}
	scope := sidecar.DaemonRecoveryScope{Network: sidecar.Id{0x11}.String(), ExpectedMemberId: sidecar.Id{0x41}.String()}
	if len(lost.started) != 1 || lost.started[0].DaemonRecoveryScope != scope || len(lost.recovered) != 0 {
		t.Errorf("started over %+v, recovered %+v", lost.started, lost.recovered)
	}
}

// Nothing is asked and no call is made where there is no one network to act on, or nobody to act for.
func TestUrKeychainLostKeysNamesWhatIsMissing(t *testing.T) {
	member := sidecar.Id{0x41}.String()
	for name, testCase := range map[string]struct {
		lost *testUrKeysLost
		err  error
	}{
		"nothing lost": {lost: &testUrKeysLost{networks: testUrKeysLostNetworks(""), memberId: member}, err: errUrKeysNotLost},
		"several lost": {
			lost: &testUrKeysLost{networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost, sidecar.SidecarReasonKeystoreLost), memberId: member},
			err:  errUrKeysLostSeveral,
		},
		"nobody named": {lost: &testUrKeysLost{networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost)}, err: errUrKeysNoMember},
	} {
		for _, command := range []string{"recover", "start-over"} {
			code, _, stderr, shown := testCase.lost.run(t, []string{"y"}, command)
			if code == urExitOk || !strings.Contains(stderr, testCase.err.Error()) || shown != "" {
				t.Errorf("%s, %s: exit %d, %q, asked %q", name, command, code, stderr, shown)
			}
		}
		if len(testCase.lost.recovered)+len(testCase.lost.started) != 0 {
			t.Errorf("%s: a call was made", name)
		}
	}
}

func TestUrKeychainLostKeysRefusals(t *testing.T) {
	words := testUrRecoveryWords(t)
	for refusal, says := range map[error]error{
		sidecar.ErrRecoveryCodeWords:                errUrRecoveryCodeWrong,
		sidecar.ErrRecoveryCodeChecksum:             errUrRecoveryCodeWrong,
		sidecar.ErrRecoveryCopyKey:                  errUrRecoveryCodeWrong,
		sidecar.ErrRecoveryCopyAbsent:               errUrRecoveryCodeNone,
		sidecar.ErrSidecarKeystoreLost:              errUrRecoveryCodeNone,
		sidecar.ErrSidecarOtherMember:               errUrKeysOtherMember,
		sidecar.ErrSidecarRecoveryUnlockUnavailable: errUrKeysNotLost,
		sidecar.ErrSidecarStartOverNothingLost:      errUrKeysNotLost,
		sidecar.ErrSidecarStoreLocked:               sidecar.ErrSidecarStoreLocked,
		sidecar.ErrSidecarStartOverCommitPending:    sidecar.ErrSidecarStartOverCommitPending,
	} {
		lost := &testUrKeysLost{networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost), memberId: sidecar.Id{0x41}.String(), refusal: refusal}
		code, stdout, stderr, shown := lost.run(t, []string{words}, "recover")
		if code == urExitOk || stdout != "" || !strings.Contains(stderr, says.Error()) {
			t.Errorf("%v: exit %d, %q, %q", refusal, code, stdout, stderr)
		}
		if slices.ContainsFunc(strings.Fields(words), func(word string) bool { return strings.Contains(" "+shown+" ", " "+word+" ") }) {
			t.Errorf("%v: the code was shown", refusal)
		}
	}
}
