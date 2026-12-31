// ur keychain recover and start-over against a fake daemon: which network they act on and for whom, that the code comes
// from the terminal alone and is never shown, that a no changes nothing, and what each refusal says.

package cli

import (
	"context"
	"encoding/json"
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
	takenBack []*sidecar.DaemonKeychainTakeBackParams
	// the network's state in the answer to a take back
	backState string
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
			{Name: sidecar.DaemonMethodKeychainTakeBack, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonKeychainTakeBackParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.takenBack = append(self.takenBack, params)
				return &sidecar.DaemonKeychainTakeBackReply{NetworkId: sidecar.Id{0x11}, SidecarId: sidecar.Id{0x12}, State: self.backState}, self.refusal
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
	cli, stdout, _ := newTestUrCli("")
	findings := (&urDoctor{cli: cli}).identities(&urStatusReply{Networks: networks})
	if len(findings) != 2 || !strings.Contains(findings[0].message, "ur keychain start-over") || !strings.Contains(findings[1].message, "ur unlock") {
		t.Errorf("doctor finds %+v", findings)
	}
	printUrStatus(cli, &urStatusReply{Networks: networks})
	first, second, _ := strings.Cut(stdout.String(), "network:    "+networks[1].NetworkId.String())
	if !strings.Contains(first, "ur keychain start-over") || strings.Contains(first, "ur unlock") || !strings.Contains(second, "ur unlock opens it with the pass you had then") {
		t.Errorf("status prints %q", stdout.String())
	}
}

// ur unlock asks again while a pass opens some of the networks that wait for one, and stops at a pass that the daemon takes
// for another lost key and that opens none of them.
func TestUrUnlockStopsAtAPassThatOpensNothing(t *testing.T) {
	networks := testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost, sidecar.SidecarReasonKeystoreLost)
	networks[0].LostPassOpens, networks[1].LostPassOpens = true, true
	var passes []string
	daemon := &testUrSocketDaemon{}
	cli, _, stderr := startTestUrSocketCli(t,
		daemon.method(urMethodStatus, func(json.RawMessage) (any, error) { return &urStatusReply{Networks: networks}, nil }),
		daemon.method(urMethodUnlock, func(encoded json.RawMessage) (any, error) {
			params := &urPassParams{}
			if err := json.Unmarshal(encoded, params); err != nil {
				return nil, err
			}
			if 0 < len(params.Pass) {
				passes = append(passes, string(params.Pass))
			}
			if string(params.Pass) == "first" {
				networks = networks[1:]
			}
			return nil, nil
		}))
	tty := &testTty{lines: []string{"first", "other", "other", "other"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "unlock"}); code != urExitFailed || !strings.Contains(stderr.String(), errUrPassOpensNone.Error()) {
		t.Errorf("exit %d: %s", code, stderr.String())
	}
	if !slices.Equal(passes, []string{"first", "other"}) {
		t.Errorf("the passes asked for: %q", passes)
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

// A network that started over on this computer and waits for its new device, with what opens the old one.
func testUrKeptNetwork(code bool, pass bool) urNetworkStatus {
	return urNetworkStatus{NetworkId: sidecar.Id{0x11}, State: "unenrolled",
		KeptDevices: []sidecar.DaemonKeptDevice{{SidecarId: sidecar.Id{0x12}, CodeOpens: code, PassOpens: pass}}}
}

// --undo says what is deleted before it asks for anything, takes what opens the old device, and shows neither.
func TestUrKeychainStartOverUndoTakesTheCodeOrThePass(t *testing.T) {
	words, pass, member := testUrRecoveryWords(t), "a pass of long ago", sidecar.Id{0x41}.String()
	for name, testCase := range map[string]struct {
		code, pass bool
		lines      []string
		byCode     bool
	}{
		"the code":               {code: true, lines: []string{"y", words}, byCode: true},
		"the pass":               {pass: true, lines: []string{"y", pass}},
		"both, and has the code": {code: true, pass: true, lines: []string{"y", "y", words}, byCode: true},
		"both, and has the pass": {code: true, pass: true, lines: []string{"y", "n", pass}},
	} {
		lost := &testUrKeysLost{networks: append(testUrKeysLostNetworks("", ""), testUrKeptNetwork(testCase.code, testCase.pass))[1:], memberId: member, backState: "online"}
		lost.networks[0].NetworkId = sidecar.Id{0x21}
		code, stdout, stderr, shown := lost.run(t, testCase.lines, "start-over", "--undo")
		if code != urExitOk || stdout != "the old device is back, and this computer is the same device as before\n" {
			t.Errorf("%s: exit %d, %q, %q", name, code, stdout, stderr)
			continue
		}
		for _, want := range []string{"is deleted", "the mail that arrived since", "On Community that is everything the new device holds"} {
			if !strings.Contains(shown, want) {
				t.Errorf("%s: the question lacks %q: %q", name, want, shown)
			}
		}
		if all := stdout + stderr + shown; strings.Contains(all, strings.Fields(words)[0]+" "+strings.Fields(words)[1]) || strings.Contains(all, pass) {
			t.Errorf("%s: the secret was shown", name)
		}
		if len(lost.takenBack) != 1 {
			t.Errorf("%s: asked %d times", name, len(lost.takenBack))
			continue
		}
		params := lost.takenBack[0]
		scope := sidecar.DaemonRecoveryScope{Network: sidecar.Id{0x11}.String(), ExpectedMemberId: member}
		if params.DaemonRecoveryScope != scope || (string(params.Words) == words) != testCase.byCode || (string(params.Pass) == pass) == testCase.byCode ||
			len(params.Words) != 0 && len(params.Pass) != 0 {
			t.Errorf("%s: asked for %+v", name, params.DaemonRecoveryScope)
		}
	}

	// a no asks for no secret and deletes nothing
	lost := &testUrKeysLost{networks: []urNetworkStatus{testUrKeptNetwork(true, true)}, memberId: member}
	if code, stdout, _, shown := lost.run(t, []string{"n", words}, "start-over", "--undo"); code != urExitOk || stdout != "nothing changed\n" || len(lost.takenBack) != 0 || strings.Contains(shown, "12 words") {
		t.Errorf("a no: exit %d, %q, %q, %d taken back", code, stdout, shown, len(lost.takenBack))
	}
	// a network that opens with the daemon's next start says so
	if code, stdout, _, _ := lost.run(t, []string{"y", "y", words}, "start-over", "--undo"); code != urExitOk || !strings.Contains(stdout, "Restart ur to open the network.\n") {
		t.Errorf("with no state: exit %d, %q", code, stdout)
	}
}

// Which start over is meant, and when there is none that anything brings back: ur asks nothing then.
func TestUrKeychainStartOverUndoNeedsOneKeptDevice(t *testing.T) {
	second := testUrKeptNetwork(true, false)
	second.NetworkId = sidecar.Id{0x22}
	for name, testCase := range map[string]struct {
		networks []urNetworkStatus
		args     []string
		says     error
	}{
		"none kept":         {networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost), says: errUrUndoNothing},
		"another one named": {networks: []urNetworkStatus{testUrKeptNetwork(true, false)}, args: []string{"--network=" + sidecar.Id{0x33}.String()}, says: errUrUndoNothing},
		"several":           {networks: []urNetworkStatus{testUrKeptNetwork(true, false), second}, says: errUrUndoSeveral},
		"nothing opens it":  {networks: []urNetworkStatus{testUrKeptNetwork(false, false)}, says: errUrUndoClosed},
	} {
		lost := &testUrKeysLost{networks: testCase.networks, memberId: sidecar.Id{0x41}.String()}
		code, stdout, stderr, shown := lost.run(t, []string{"y", "y"}, append([]string{"start-over", "--undo"}, testCase.args...)...)
		if code == urExitOk || stdout != "" || shown != "" || !strings.Contains(stderr, testCase.says.Error()) || len(lost.takenBack) != 0 {
			t.Errorf("%s: exit %d, %q, %q, %q", name, code, stdout, stderr, shown)
		}
	}
	lost := &testUrKeysLost{networks: []urNetworkStatus{testUrKeptNetwork(true, false), second}, memberId: sidecar.Id{0x41}.String()}
	code, _, stderr, _ := lost.run(t, []string{"y", testUrRecoveryWords(t)}, "start-over", "--undo", "--network="+second.NetworkId.String())
	if code != urExitOk || len(lost.takenBack) != 1 || lost.takenBack[0].Network != second.NetworkId.String() {
		t.Errorf("one of several by its id: exit %d, %q, %d taken back", code, stderr, len(lost.takenBack))
	}
}

func TestUrKeychainStartOverUndoRefusals(t *testing.T) {
	words := testUrRecoveryWords(t)
	for refusal, says := range map[error]error{
		sidecar.ErrSidecarStartOverNothingKept: errUrUndoNothing,
		sidecar.ErrSidecarStartOverAdmitted:    errUrUndoAdmitted,
		sidecar.ErrSidecarStartOverUnchecked:   errUrUndoUnchecked,
		sidecar.ErrSidecarStartOverMachines:    errUrUndoMachines,
		sidecar.ErrSidecarStartOverRevoked:     errUrUndoRevoked,
		sidecar.ErrSidecarStartOverNoPass:      errUrUndoNoPass,
		sidecar.ErrRecoveryCopyAbsent:          errUrUndoNoCode,
		sidecar.ErrSidecarPassRefused:          errUrUndoPassWrong,
		sidecar.ErrSidecarKeystoreLost:         errUrUndoLostAgain,
		sidecar.ErrRecoveryCopyKey:             errUrRecoveryCodeWrong,
		sidecar.ErrSidecarPassLimited:          errUrKeysLimited,
		sidecar.ErrSidecarOtherMember:          errUrKeysOtherMember,
		sidecar.ErrSidecarRestored:             errUrKeysCopied,
	} {
		lost := &testUrKeysLost{networks: []urNetworkStatus{testUrKeptNetwork(true, false)}, memberId: sidecar.Id{0x41}.String(), refusal: refusal}
		code, stdout, stderr, _ := lost.run(t, []string{"y", words}, "start-over", "--undo")
		if code == urExitOk || stdout != "" || !strings.Contains(stderr, says.Error()) {
			t.Errorf("%v: exit %d, %q, %q", refusal, code, stdout, stderr)
		}
	}
}

// With several networks on the computer a bare ur login would add one more, so the next step names this one.
func TestUrKeychainStartOverNamesTheNetworkToLogInTo(t *testing.T) {
	named := "Now run ur login --network=" + sidecar.Id{0x11}.String() + " to"
	for count, want := range map[int]bool{1: false, 2: true} {
		lost := &testUrKeysLost{networks: testUrKeysLostNetworks(sidecar.SidecarReasonKeystoreLost, "")[:count], memberId: sidecar.Id{0x41}.String()}
		code, stdout, stderr, _ := lost.run(t, []string{"y", "y"}, "start-over")
		if code != urExitOk || strings.Contains(stdout, named) != want || !want && !strings.Contains(stdout, "Now run ur login to") {
			t.Errorf("%d networks: exit %d, %q, %q", count, code, stdout, stderr)
		}
	}
}

// ur status and ur doctor name the way back while the old device is kept.
func TestUrKeptDeviceIsNamedInStatusAndDoctor(t *testing.T) {
	kept := testUrKeptNetwork(true, false)
	lost := &testUrKeysLost{networks: []urNetworkStatus{kept}, memberId: sidecar.Id{0x41}.String()}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), lost.register(t))
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "status"}); !strings.Contains(stdout.String(), "ur keychain start-over --undo takes it back") {
		t.Errorf("status: exit %d, %q, %q", code, stdout, stderr)
	}
	findings := (&urDoctor{cli: cli}).identities(&urStatusReply{Networks: []urNetworkStatus{kept}})
	if len(findings) != 1 || !strings.Contains(findings[0].message, "ur login --network="+kept.NetworkId.String()) || !strings.Contains(findings[0].message, "ur keychain start-over --undo") {
		t.Errorf("doctor: %+v", findings)
	}
}

// Regression test for ur doctor, which said "no longer enrolled in network <id> ()" of a network that started over where
// nothing opens the old device: over a real daemon it names the sign-in that is left, and no way back.
func TestUrDoctorNamesTheSignInAfterAStartOverForGood(t *testing.T) {
	testUrDoctorAfterAStartOverForGood(t, false)
}

// The same where the network's own key file went too, so its recovery code opens nothing.
func TestUrDoctorNamesTheSignInAfterAStartOverWithoutTheKeyFile(t *testing.T) {
	testUrDoctorAfterAStartOverForGood(t, true)
}

func testUrDoctorAfterAStartOverForGood(t *testing.T, fileGone bool) {
	t.Helper()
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
	var gone []sidecar.Id
	if fileGone {
		bindTestUrRecoveryCode(t, ctx, engines, instance.Sidecar(networkId), memberId)
		gone = append(gone, networkId)
	}
	if err := instance.RestartWithoutKeys(gone...); err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemonWith(t, shortTestDirectory(t), testCallerTable{parent: "bash"}, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, instance.Sidecar(networkId)); err != nil {
			t.Fatal(err)
		}
		network := &urDaemonNetwork{instance: instance.Instance(), daemon: daemon, log: sidecar.NewNoopLogger()}
		if err := registerUrDaemonMethods(daemon, "test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y", "y"}}, nil }
	if code := cli.main(ctx, []string{"ur", "keychain", "start-over"}); code != urExitOk || !strings.Contains(stdout.String(), "the old device is given up") {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}

	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		t.Fatal(err)
	}
	want := "This computer started over in network " + networkId.String() + " and isn't in it yet. Run ur login --network=" + networkId.String() + "."
	if findings := (&urDoctor{cli: cli}).identities(status); len(findings) != 1 || findings[0].message != want {
		t.Errorf("doctor finds %+v, want %q", findings, want)
	}
	// why it names no --undo
	stderr.Reset()
	if code := cli.main(ctx, []string{"ur", "keychain", "start-over", "--undo"}); code == urExitOk || !strings.Contains(stderr.String(), errUrUndoNothing.Error()) {
		t.Errorf("--undo: exit %d, %q", code, stderr)
	}
}

// What the question says against what the core does, over a real daemon: a start over, taken back with the lost device's
// own recovery code.
func TestUrKeychainStartOverCanBeUndone(t *testing.T) {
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
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	sidecarId := running.Identity().SidecarId
	words := bindTestUrRecoveryCode(t, ctx, engines, instance.Sidecar(networkId), memberId)
	if err := instance.RestartWithoutKeys(); err != nil {
		t.Fatal(err)
	}
	stoppedCount := 0
	daemon := startTestUrDaemonWith(t, shortTestDirectory(t), testCallerTable{parent: "bash"}, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, instance.Sidecar(networkId)); err != nil {
			t.Fatal(err)
		}
		network := &urDaemonNetwork{instance: instance.Instance(), daemon: daemon, log: sidecar.NewNoopLogger(),
			start: func(networkId *sidecar.Id) (*sidecar.Sidecar, error) { return instance.HostAgain(*networkId) },
			stop: func(running *sidecar.Sidecar) {
				stoppedCount += 1
				running.Close()
			},
		}
		if err := registerUrDaemonMethods(daemon, "test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y", "y", "y", words}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(ctx, []string{"ur", "keychain", "start-over"}); code != urExitOk || !strings.Contains(stdout.String(), "the old device is given up") {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	if !strings.Contains(tty.written.String(), urStartOverUndoWords) {
		t.Errorf("the question doesn't say that it can be undone: %q", tty.written.String())
	}
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "keychain", "start-over", "--undo"}); code != urExitOk || !strings.Contains(stdout.String(), "the old device is back") {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	hosted, ok := daemon.daemon.SidecarForNetwork(networkId)
	if !ok || stoppedCount != 1 {
		t.Fatalf("the network runs: %t, after %d stops", ok, stoppedCount)
	}
	if err := sidecartest.AwaitSidecarState(ctx, hosted, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	if identity := hosted.Identity(); identity == nil || identity.SidecarId != sidecarId {
		t.Error("another device came back")
	}
	// nothing is left to take back
	stderr.Reset()
	if code := cli.main(ctx, []string{"ur", "keychain", "start-over", "--undo"}); code == urExitOk || !strings.Contains(stderr.String(), errUrUndoNothing.Error()) {
		t.Errorf("a second time: exit %d, %q", code, stderr)
	}
}
