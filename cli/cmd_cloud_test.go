package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon's cloud methods over fixed rows and one server, and what they were sent.
type testUrCloudStand struct {
	stateLock sync.Mutex
	statuses  []*sidecar.CloudStackStatus
	facts     *sidecar.CloudStackFacts
	projects  []*sidecar.CloudProject
	signedIn  bool
	// what is answered to somebody who isn't signed in, CLOUD_SIGN_IN by default
	signInCode string
	// what a delete is answered until then, "" for none
	deleteCode string
	// a delete is refused until the person says that the store goes too
	holdsStore bool
	calls      []string
	answer     string
	deletes    []*sidecar.DaemonCloudDeleteParams
}

// One method that keeps its name and answers as handle does.
func testUrCloudMethod[P any](stand *testUrCloudStand, name string, confirm bool, handle func(params *P) (any, error)) *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		params := new(P)
		if err := json.Unmarshal(call.Params, params); err != nil {
			return nil, err
		}
		stand.stateLock.Lock()
		defer stand.stateLock.Unlock()
		stand.calls = append(stand.calls, name)
		return handle(params)
	}}
}

func (self *testUrCloudStand) cli(t *testing.T, ttyLines ...string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	done := &sidecar.DaemonCloudDoneReply{Done: true}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			testUrCloudMethod(self, sidecar.DaemonMethodCloudStacks, false, func(params *sidecar.DaemonCloudStackParams) (any, error) { return self.statuses, nil }),
			testUrCloudMethod(self, sidecar.DaemonMethodCloudFacts, false, func(params *sidecar.DaemonCloudFactsParams) (any, error) {
				if !self.signedIn {
					return nil, &sidecar.CloudError{Code: cmp.Or(self.signInCode, sidecar.CloudCodeSignIn), Reason: "sign in"}
				}
				if self.facts == nil {
					return nil, &sidecar.CloudError{Code: sidecar.CloudCodeNotThere, Reason: "no such server"}
				}
				return self.facts, nil
			}),
			testUrCloudMethod(self, sidecar.DaemonMethodCloudSignInBegin, false, func(params *sidecar.DaemonCloudSignInBeginParams) (any, error) {
				return &sidecar.CloudSignInStart{SignInId: sidecar.NewId(), Cloud: sidecar.CloudGcp, Url: "https://accounts.example/sign-in", ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}, nil
			}),
			testUrCloudMethod(self, sidecar.DaemonMethodCloudProjects, false, func(params *sidecar.DaemonCloudProjectsParams) (any, error) { return self.projects, nil }),
			testUrCloudMethod(self, sidecar.DaemonMethodCloudSignInEnd, false, func(params *sidecar.DaemonCloudSignInEndParams) (any, error) {
				self.signedIn, self.answer = true, params.Answer
				return &sidecar.CloudCredential{}, nil
			}),
			testUrCloudMethod(self, sidecar.DaemonMethodCloudDelete, true, func(params *sidecar.DaemonCloudDeleteParams) (any, error) {
				if self.deleteCode != "" && !self.signedIn {
					return nil, &sidecar.CloudError{Code: self.deleteCode, Reason: "sign in"}
				}
				self.deletes = append(self.deletes, params)
				if self.holdsStore && !params.DeleteStore {
					return nil, &sidecar.CloudError{Code: sidecar.CloudCodeHoldsStore, Reason: "it holds the store"}
				}
				return done, nil
			}),
			testUrCloudMethod(self, sidecar.DaemonMethodCloudForget, true, func(params *sidecar.DaemonCloudStackParams) (any, error) { return done, nil }),
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	var tty *testTty
	if ttyLines != nil {
		tty = &testTty{lines: ttyLines}
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, tty
}

// A server only a removed phone wrote down, and one of this device's own.
func newTestUrCloudStand(t *testing.T) (*testUrCloudStand, sidecar.Id, sidecar.Id) {
	t.Helper()
	openBrowser := urCloudOpenBrowser
	urCloudOpenBrowser = func(string) error { return nil }
	t.Cleanup(func() { urCloudOpenBrowser = openBrowser })
	claimed, own, phone := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	record := func(stackId sidecar.Id, project string) *sidecar.CloudStackRecord {
		return &sidecar.CloudStackRecord{StackId: stackId, Cloud: sidecar.CloudGcp, Kind: "indexer", Region: "us-central1",
			Resources: &sidecar.CloudStackResources{StackId: stackId, Cloud: sidecar.CloudGcp, Account: project}}
	}
	return &testUrCloudStand{
		statuses: []*sidecar.CloudStackStatus{
			{StackId: own, Record: record(own, "my-project"), Vm: &sidecar.CloudVmStatus{State: "running"}},
			{StackId: claimed, Code: sidecar.CloudCodeUnchecked, Message: "not checked",
				Claim: &sidecar.CloudStackClaim{Record: record(claimed, "second\x1b[2J"), SidecarId: phone}},
		},
		facts: &sidecar.CloudStackFacts{StackId: claimed, Cloud: sidecar.CloudGcp, Account: "second", Region: "us-central1", Zone: "us-central1-a",
			Name: "ur-vm", CreatedMillis: 1765800000000, Label: "ur-stack=1", State: "running", MachineType: "n2d-standard-2", DataDiskGiB: 10, Sha256: "the server shown"},
		projects: []*sidecar.CloudProject{{Id: "first"}, {Id: "second", Name: "Home"}},
	}, claimed, own
}

// ur cloud lists the person's own server, and the one of a removed device with where it comes from and what to do.
func TestUrCloudListsServersNobodyChecked(t *testing.T) {
	stand, claimed, own := newTestUrCloudStand(t)
	cli, output, _ := stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "cloud"}); code != urExitOk {
		t.Fatalf("%d %s", code, output.stderr)
	}
	for _, want := range []string{
		own.String() + "  Google Cloud  us-central1  indexer  running\n",
		claimed.String() + "  Google Cloud  us-central1  indexer  not checked\n    Set up on " + stand.statuses[1].Claim.SidecarId.String() +
			", which was removed. Nobody has checked it since, and it may still run and cost money.\n",
		"ur cloud delete " + claimed.String() + "\n", "ur cloud forget " + claimed.String() + "\n",
	} {
		if !strings.Contains(output.stdout.String(), want) {
			t.Errorf("without %q: %s", want, output.stdout)
		}
	}
	stand.statuses[1].Claim.ConsoleUrl = "https://console.example/x"
	cli, output, _ = stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "cloud"}); code != urExitOk || !strings.Contains(output.stdout.String(), "console: https://console.example/x\n") {
		t.Fatalf("%d %s", code, output.stdout)
	}
	stand.statuses = nil
	cli, output, _ = stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "cloud"}); code != urExitOk || output.stdout.String() != "No server of yours in a cloud.\n" {
		t.Fatalf("%d %s", code, output.stdout)
	}
}

// ur cloud tells of a refused enclave what is left of it and where, the project too, and how to delete it.
func TestUrCloudTellsWhatARefusedEnclaveLeft(t *testing.T) {
	stand, _, own := newTestUrCloudStand(t)
	stand.statuses[0].Code, stand.statuses[0].Message = sidecar.CloudCodeEvidence, "its evidence was refused"
	stand.statuses[0].Left = &sidecar.CloudStackLeft{Cloud: sidecar.CloudGcp, Account: "my-project", Region: "us-central1", Disk: "ur-one-data\x1b[2J"}
	cli, output, _ := stand.cli(t)
	if code := cli.main(t.Context(), []string{"ur", "cloud"}); code != urExitOk {
		t.Fatalf("%d %s", code, output.stderr)
	}
	for _, want := range []string{
		own.String() + "  Google Cloud  us-central1  indexer  its evidence was refused\n    Left in Google Cloud, my-project, us-central1: ur-one-data",
		"\n    Delete it: ur cloud delete " + own.String() + "\n",
	} {
		if !strings.Contains(output.stdout.String(), want) {
			t.Errorf("%q is not in %q", want, output.stdout)
		}
	}
	if strings.Contains(output.stdout.String(), "\x1b") {
		t.Errorf("a name's control bytes reach the terminal: %q", output.stdout)
	}
}

// The delete signs in, has the person pick the project, shows the cloud's word on the terminal and sends the digest of
// what was shown. The store needs its own yes.
func TestUrCloudDeletesWhatTheCloudShowed(t *testing.T) {
	stand, claimed, _ := newTestUrCloudStand(t)
	stand.holdsStore = true
	cli, output, tty := stand.cli(t, "2", "y", "yes")
	if code := cli.main(t.Context(), []string{"ur", "cloud", "delete", claimed.String()}); code != urExitOk || output.stdout.String() != "deleted\n" {
		t.Fatalf("%d %s %s", code, output.stdout, output.stderr)
	}
	shown := tty.written.String()
	for _, want := range []string{
		"https://accounts.example/sign-in", "  2  second  Home", "What Google Cloud says of this server:\n", "  name     ur-vm\n", "  project  second\n",
		"  zone     us-central1-a\n", "  made     2025-12-15 12:00 UTC\n", "  label    ur-stack=1, sidecar's own for this server\n",
		"  state    running, n2d-standard-2, 10 GiB disk\n", "which was removed", "delete this server and its disk? [y/N]", "delete the network's store with it",
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("without %q: %s", want, shown)
		}
	}
	if stand.answer != `{"project":"second"}` || len(stand.deletes) != 2 || stand.deletes[0].FactsSha256 != "the server shown" ||
		stand.deletes[0].DeleteStore || !stand.deletes[1].DeleteStore || stand.deletes[1].StackId != claimed {
		t.Fatalf("%s, %+v", stand.answer, stand.deletes)
	}
}

// A sign-in that Google ended is asked for again like a missing one, for a server and for what a cut-off making left.
func TestUrCloudDeleteSignsInAgainAfterGoogleEndedIt(t *testing.T) {
	for _, code := range []string{sidecar.CloudCodeSignIn, sidecar.CloudCodeSignInEnded} {
		stand, claimed, _ := newTestUrCloudStand(t)
		stand.signInCode = code
		cli, output, _ := stand.cli(t, "2", "y")
		if exit := cli.main(t.Context(), []string{"ur", "cloud", "delete", claimed.String()}); exit != urExitOk || len(stand.deletes) != 1 || !stand.signedIn {
			t.Errorf("%s: %d %s, %d deleted", code, exit, output.stderr, len(stand.deletes))
		}

		stand, _, own := newTestUrCloudStand(t)
		stand.deleteCode = code
		record := stand.statuses[0].Record
		record.Planned, record.Resources = record.Resources, nil
		stand.statuses[0].Unfinished = true
		cli, output, _ = stand.cli(t, "y")
		if exit := cli.main(t.Context(), []string{"ur", "cloud", "delete", own.String()}); exit != urExitOk || len(stand.deletes) != 1 || stand.deletes[0].Removed {
			t.Errorf("%s, unfinished: %d %s, %+v", code, exit, output.stderr, stand.deletes)
		}
	}
}

// Without a terminal, without a yes, without the label or without a server nothing is deleted, and no terminal means no
// sign-in either.
func TestUrCloudDeletesNothingUnasked(t *testing.T) {
	for _, reason := range []string{"no terminal", "no", "no label", "no server", "console"} {
		stand, claimed, _ := newTestUrCloudStand(t)
		lines, want := []string{"1", "n"}, ""
		switch reason {
		case "no terminal":
			lines, want = nil, "terminal"
		case "no label":
			stand.facts.Label, want = "", "doesn't carry sidecar's label"
		case "no server":
			stand.facts, want = nil, "ur cloud forget "+claimed.String()
		case "console":
			stand.statuses[1].Claim.ConsoleUrl, want = "https://console.example/x", "https://console.example/x"
		}
		cli, output, _ := stand.cli(t, lines...)
		code := cli.main(t.Context(), []string{"ur", "cloud", "delete", claimed.String()})
		if (code == urExitOk) != (want == "") || !strings.Contains(output.stderr.String(), want) {
			t.Errorf("%s: %d %s", reason, code, output.stderr)
		}
		if len(stand.deletes) != 0 || (reason == "no terminal" || reason == "console") && !slices.Equal(stand.calls, []string{sidecar.DaemonMethodCloudStacks}) {
			t.Errorf("%s: called %q", reason, stand.calls)
		}
	}
}

// Taking a server off the list needs a yes on the terminal too, and is refused for one that is checked.
func TestUrCloudForgets(t *testing.T) {
	stand, claimed, own := newTestUrCloudStand(t)
	for _, test := range []struct {
		stackId sidecar.Id
		answer  string
		isDone  bool
	}{{claimed, "n", false}, {own, "y", false}, {claimed, "y", true}} {
		stand.calls = nil
		cli, output, _ := stand.cli(t, test.answer)
		cli.main(t.Context(), []string{"ur", "cloud", "forget", test.stackId.String()})
		if slices.Contains(stand.calls, sidecar.DaemonMethodCloudForget) != test.isDone {
			t.Errorf("%+v: called %q, %s", test, stand.calls, output.stderr)
		}
	}
}

// The daemon has the facts as a read and the forget as the person's act, and the native host relays neither.
func TestUrDaemonRegistersCloudFacts(t *testing.T) {
	confirms := map[string]bool{}
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{}, osKeyStoreKeyFile, nil) {
		if method.Name == sidecar.DaemonMethodCloudFacts || method.Name == sidecar.DaemonMethodCloudForget {
			confirms[method.Name] = method.Confirm
			if !method.Network || slices.Contains(nativeHostRelayedMethods, method.Name) {
				t.Errorf("%s: %+v", method.Name, method)
			}
		}
	}
	if len(confirms) != 2 || confirms[sidecar.DaemonMethodCloudFacts] || !confirms[sidecar.DaemonMethodCloudForget] {
		t.Fatalf("registered: %v", confirms)
	}
}
