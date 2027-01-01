package cli

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon's answers to one request, in turn, over one confirmed connection.
type testUrRequestControl struct {
	t       *testing.T
	device  sidecar.Id
	replies []*sidecar.HarnessManagementRequest
	asks    []sidecar.HarnessManagementAsk
	managed int
	// what opening the device answers, nil for its agents
	refused error
}

func (self *testUrRequestControl) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	p := params.(*sidecar.HarnessRemoteParams)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed || p.Network != "example" || p.View != "" {
		self.t.Fatal("the request left the person's control")
	}
	reply := result.(*sidecar.HarnessRemoteReply)
	if p.Operation == "manage" && p.Harness == "device:"+self.device.String() {
		self.managed += 1
		if self.refused != nil {
			return self.refused
		}
		reply.Agents = []sidecar.HarnessManageAgent{{Id: self.device, Status: "idle"}}
		return nil
	}
	ask := sidecar.HarnessManagementAsk{}
	if p.Operation != sidecar.HarnessRemoteRequestManage || p.Harness != "" || json.Unmarshal(p.Body, &ask) != nil || ask.Device != self.device.String() || len(self.replies) == 0 {
		self.t.Fatalf("the daemon was sent %+v", p)
	}
	self.asks = append(self.asks, ask)
	reply.Request, self.replies = self.replies[0], self.replies[1:]
	return nil
}

// The terminal is needed, a device is named by its id alone, and a duration has
// to be one.
func TestUrHarnessRequestInput(t *testing.T) {
	id := sidecar.NewId().String()
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--device=desktop"}, want: errUrHarnessRequestDevice.Error()},
		{args: []string{"--device=device:" + id}, want: errUrHarnessRequestDevice.Error()},
		{args: []string{"--device=" + id, "--for=soon"}, want: errUrHarnessRequestFor.Error()},
		{args: []string{"--device=" + id, "--for=-1h"}, want: errUrHarnessRequestFor.Error()},
		{args: []string{"--device=" + id}, want: errUrNoTty.Error()},
		// an id is one id in each of its forms (owner decision 1740)
		{args: []string{"--device=" + sidecar.ToolIdDigits(id)}, want: errUrNoTty.Error()},
		{args: []string{"--device=" + strings.ToUpper(id)}, want: errUrNoTty.Error()},
	} {
		cli, _, errOut := newTestUrCli("unreachable")
		cli.stdin = strings.NewReader("yes\n")
		cli.openTty = func() (urTty, error) { return nil, io.EOF }
		if exit := cli.main(t.Context(), append([]string{"ur", "harness", "request"}, test.args...)); exit != urExitFailed || !strings.Contains(errOut.String(), test.want) {
			t.Fatalf("%q exits %d: %s", test.args, exit, errOut.String())
		}
	}
}

// Only a request nobody has made yet asks the person, and only their yes files
// it. Each state is said in words, and a granted one lists the agents.
func TestUrHarnessRequestStates(t *testing.T) {
	device := sidecar.NewId()
	until := time.Now().Add(time.Hour).UnixMilli()
	state := func(state string) *sidecar.HarnessManagementRequest {
		return &sidecar.HarnessManagementRequest{Device: device.String(), State: state, ExpiresMs: until, ApprovalId: "approval-id"}
	}
	for _, test := range []struct {
		replies []*sidecar.HarnessManagementRequest
		answer  string
		status  bool
		asks    int
		says    string
	}{
		{replies: []*sidecar.HarnessManagementRequest{state("none"), state("waiting")}, answer: "y", asks: 2, says: "hasn't answered yet"},
		{replies: []*sidecar.HarnessManagementRequest{state("none"), state("no_rule")}, answer: "yes", asks: 2, says: "rules don't let you ask"},
		{replies: []*sidecar.HarnessManagementRequest{state("none")}, answer: "", asks: 1, says: "nothing was asked"},
		{replies: []*sidecar.HarnessManagementRequest{state("none")}, status: true, asks: 1, says: "no request"},
		{replies: []*sidecar.HarnessManagementRequest{state("waiting")}, asks: 1, says: "approval-id"},
		{replies: []*sidecar.HarnessManagementRequest{state("approved")}, asks: 1, says: "taking it in"},
		{replies: []*sidecar.HarnessManagementRequest{state("refused")}, asks: 1, says: "said no"},
		{replies: []*sidecar.HarnessManagementRequest{state("granted")}, asks: 1},
		{replies: []*sidecar.HarnessManagementRequest{state("by_session")}, asks: 1, says: "one session at a time"},
		{replies: []*sidecar.HarnessManagementRequest{state("by_session")}, status: true, asks: 1, says: "`ur agents ask`"},
		{replies: []*sidecar.HarnessManagementRequest{state("other")}, asks: 1, says: "refused"},
	} {
		cli, out, _ := newTestUrCli("unreachable")
		control := &testUrRequestControl{t: t, device: device, replies: test.replies}
		tty := &testUrRegisterKeyTty{testUrHarnessTty: &testUrHarnessTty{lines: make(chan string, 1)}}
		if test.asks == 2 || test.says == "nothing was asked" {
			tty.lines <- test.answer
		}
		close(tty.lines)
		remote := &urHarnessAttach{client: control, view: &urHarnessView{cli: cli, person: true, network: "example"}}
		before := time.Now()
		err := remote.requestManagement(t.Context(), tty, device, 30*time.Minute, test.status)
		if len(control.asks) != test.asks || control.asks[0].ExpiresMs != 0 {
			t.Fatalf("%q: the daemon was asked %+v", test.says, control.asks)
		}
		if test.asks == 2 {
			if ends := time.UnixMilli(control.asks[1].ExpiresMs).Sub(before); ends < 30*time.Minute-time.Second || 31*time.Minute < ends {
				t.Fatalf("the request ends in %s", ends)
			}
			if shown := tty.prompt.String(); !strings.Contains(shown, device.String()) || !strings.Contains(shown, "not read its work") {
				t.Fatalf("the person was asked %q", shown)
			}
		}
		if test.says == "" {
			if err != nil || control.managed != 1 || !strings.Contains(out.String(), "you may manage") || !strings.Contains(out.String(), "idle") {
				t.Fatalf("a granted request prints %q: %v", out.String(), err)
			}
		} else if err == nil || !strings.Contains(err.Error(), test.says) || control.managed != 0 {
			t.Fatalf("%q: the command says %v", test.says, err)
		}
	}
}

// A person who was just told that they may manage a device reads what keeps it closed: it doesn't know of that yet, or it
// doesn't answer.
func TestUrHarnessRequestGrantedAndNotOpen(t *testing.T) {
	device := sidecar.NewId()
	for _, test := range []struct {
		message string
		says    string
		isAway  bool
	}{
		{message: (&sidecar.HarnessLinkRefusal{Reason: sidecar.HarnessLinkConfigBehind}).Error(), says: "the network is taking it in"},
		{message: sidecar.ErrHarnessRpcRefused.Error(), says: "doesn't answer now", isAway: true},
	} {
		cli, out, _ := newTestUrCli("unreachable")
		control := &testUrRequestControl{t: t, device: device, refused: &sidecar.DaemonRpcError{Message: test.message}, replies: []*sidecar.HarnessManagementRequest{
			{Device: device.String(), State: sidecar.HarnessManagementGranted, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()},
		}}
		tty := &testUrRegisterKeyTty{testUrHarnessTty: &testUrHarnessTty{lines: make(chan string, 1)}}
		remote := &urHarnessAttach{client: control, view: &urHarnessView{cli: cli, person: true, network: "example"}}
		err := remote.requestManagement(t.Context(), tty, device, time.Hour, false)
		if err == nil || control.managed != 1 || !strings.Contains(out.String(), "you may manage") || !strings.Contains(err.Error(), test.says) ||
			strings.Contains(err.Error(), "answer") != test.isAway || strings.Contains(err.Error(), "refused") != test.isAway {
			t.Errorf("%q: the command says %q, then %v", test.message, out.String(), err)
		}
	}
}
