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
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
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
	// a no gives nothing up, and names the way back and what stays closed without it
	code, stdout, _, shown := lost.run(t, []string{"n", "y"}, "start-over")
	if code != urExitOk || len(lost.started) != 0 || !strings.HasPrefix(stdout, "nothing changed\nIf you have your recovery code, run ur keychain recover") ||
		!strings.Contains(stdout, "Without it, the mail and agents") || strings.Contains(stdout, "ur unlock") {
		t.Fatalf("with nobody to let it in: exit %d, %q, %d started over", code, stdout, len(lost.started))
	}
	for _, want := range []string{"ur keychain recover", "Another device of yours", "an admin of your Team", "Is there one that can?"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the question lacks %q: %q", want, shown)
		}
	}
	if strings.Contains(shown, "ur unlock") {
		t.Errorf("the question names a pass that opens nothing: %q", shown)
	}
	code, stdout, _, shown = lost.run(t, []string{"y", "n"}, "start-over")
	if code != urExitOk || stdout != "nothing changed\n" || len(lost.started) != 0 || !strings.Contains(shown, "can't be read again") {
		t.Fatalf("a no: exit %d, %q, %q, %d started over", code, stdout, shown, len(lost.started))
	}
	code, stdout, stderr, _ := lost.run(t, []string{"y", "y"}, "start-over")
	if code != urExitOk || !strings.Contains(stdout, "ur login") || !strings.Contains(stdout, "ur devices revoke "+sidecar.Id{0x12}.String()) {
		t.Fatalf("a yes: exit %d, %q, %q", code, stdout, stderr)
	}
	scope := sidecar.DaemonRecoveryScope{Network: sidecar.Id{0x11}.String(), ExpectedMemberId: sidecar.Id{0x41}.String()}
	if len(lost.started) != 1 || lost.started[0].DaemonRecoveryScope != scope || len(lost.recovered) != 0 {
		t.Errorf("started over %+v, recovered %+v", lost.started, lost.recovered)
	}
}

// The pass set before the loss is named first, in the question, in status and in doctor, for its own network alone.
func TestUrKeychainLostKeysNameThePassFirst(t *testing.T) {
	networks := testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost, sidecar.SidecarReasonKeystoreLost)
	networks[1].LostPassOpens = true
	lost := &testUrKeysLost{networks: networks, memberId: sidecar.Id{0x41}.String()}
	for index, wants := range []bool{false, true} {
		_, stdout, _, shown := lost.run(t, []string{"n"}, "start-over", "--network="+networks[index].NetworkId.String())
		passAt, codeAt := strings.Index(shown, "ur unlock"), strings.Index(shown, "ur keychain recover")
		if codeAt < 0 || (0 <= passAt) != wants || wants && codeAt < passAt {
			t.Errorf("network %d asks %q", index, shown)
		}
		if strings.HasPrefix(stdout, "nothing changed\nRun ur unlock") != wants || strings.Contains(stdout, "Without the pass or the code") != wants {
			t.Errorf("network %d answers a no with %q", index, stdout)
		}
	}
	findings := urDoctorIdentity(&urStatusReply{Networks: networks})
	if len(findings) != 2 || !strings.Contains(findings[0].message, "ur keychain start-over") || !strings.Contains(findings[1].message, "ur unlock") {
		t.Errorf("doctor finds %+v", findings)
	}
	cli, stdout, _ := newTestUrCli("")
	printUrStatus(cli, &urStatusReply{Networks: networks})
	first, second, _ := strings.Cut(stdout.String(), "network:    "+networks[1].NetworkId.String())
	if !strings.Contains(first, "ur keychain start-over") || strings.Contains(first, "ur unlock") || !strings.Contains(second, "ur unlock opens it with the pass you had then") {
		t.Errorf("status prints %q", stdout.String())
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
		sidecar.ErrSidecarPassLimited:               errUrKeysLimited,
		sidecar.ErrSidecarRestored:                  errUrKeysCopied,
		sidecar.ErrSidecarRecoveryUnlockUnavailable: errUrKeysNotLost,
		sidecar.ErrSidecarStartOverNothingLost:      errUrKeysNotLost,
		sidecar.ErrSidecarStoreLocked:               errUrKeysLocked,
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

func TestUrKeychainStartOverRefusals(t *testing.T) {
	for refusal, says := range map[error]error{
		sidecar.ErrSidecarOtherMember:            errUrKeysOtherMember,
		sidecar.ErrSidecarStartOverNothingLost:   errUrKeysNotLost,
		sidecar.ErrSidecarStoreLocked:            errUrKeysLocked,
		sidecar.ErrSidecarStartOverCommitPending: errUrStartOverUnsaved,
	} {
		lost := &testUrKeysLost{networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost), memberId: sidecar.Id{0x41}.String(), refusal: refusal}
		if code, stdout, stderr, _ := lost.run(t, []string{"y", "y"}, "start-over"); code == urExitOk || stdout != "" || !strings.Contains(stderr, says.Error()) {
			t.Errorf("%v: exit %d, %q, %q", refusal, code, stdout, stderr)
		}
	}
}

// The question's sentence against what the core does, over a real daemon: a start over, and then the lost device's own
// recovery code. Where the core learns to take a start over back (decision 1175), this fails until the sentence is gone.
func TestUrKeychainStartOverSaysWhetherItCanBeUndone(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	instance, err := net.StartInstance("start-over", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	engines.Api().SetPersonalOwner(networkId, memberId)
	if _, err := instance.AddSidecarIn(networkId, nil); err != nil {
		t.Fatal(err)
	}
	words := bindTestUrRecoveryCode(t, ctx, engines, instance.Sidecar(networkId), memberId)
	if err := instance.RestartWithoutKeys(); err != nil {
		t.Fatal(err)
	}
	methodCount := 0
	daemon := startTestUrDaemonWith(t, shortTestDirectory(t), testCallerTable{parent: "bash"}, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, instance.Sidecar(networkId)); err != nil {
			t.Fatal(err)
		}
		network := &urDaemonNetwork{instance: instance.Instance(), daemon: daemon, log: sidecar.NewNoopLogger()}
		if err := registerUrDaemonMethods(daemon, "test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		methodCount = len(daemon.KeysLostMethods())
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(ctx, []string{"ur", "keychain", "start-over"}); code != urExitOk || !strings.Contains(stdout.String(), "the old device is given up") {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	params := &sidecar.DaemonKeychainRecoverParams{
		DaemonRecoveryScope: sidecar.DaemonRecoveryScope{Network: networkId.String(), ExpectedMemberId: memberId.String()}, Words: []byte(words)}
	err = cli.callDaemon(ctx, sidecar.DaemonMethodKeychainRecover, params, true, &sidecar.DaemonKeychainRecoverReply{})
	if err != nil && !strings.Contains(err.Error(), sidecar.ErrSidecarRecoveryUnlockUnavailable.Error()) {
		t.Fatalf("the code after a start over: %v", err)
	}
	// a third act on lost keys is another way back
	undone, says := err == nil || methodCount != 2, strings.Contains(tty.written.String(), urStartOverFinalWords)
	if undone == says {
		t.Errorf("a start over can be undone: %t, and the question says it can't: %t", undone, says)
	}
}
