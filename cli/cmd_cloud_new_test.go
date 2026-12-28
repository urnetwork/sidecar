package cli

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A stand of the making: the two clouds, a price, and a server that goes from step to step at each look.
type testUrCloudMaking struct {
	offers  []*sidecar.CloudOffer
	steps   []sidecar.CloudCreateResult
	creates []*sidecar.DaemonCloudCreateParams
	plans   []*sidecar.DaemonCloudPlanParams
	acts    []string
	answers []string
	hosted  bool
}

func newTestUrCloudMaking(t *testing.T) *testUrCloudMaking {
	t.Helper()
	openBrowser, wait := urCloudOpenBrowser, urCloudLookWait
	urCloudOpenBrowser, urCloudLookWait = func(string) error { return nil }, time.Millisecond
	t.Cleanup(func() { urCloudOpenBrowser, urCloudLookWait = openBrowser, wait })
	kinds := []string{sidecar.CloudKindIndexer, sidecar.CloudKindIndexerEnclave, sidecar.CloudKindAgentsEnclave}
	regions := map[string][]string{}
	for _, kind := range kinds {
		regions[kind] = []string{"us-east-2", "eu-west-1"}
	}
	return &testUrCloudMaking{offers: []*sidecar.CloudOffer{
		{Cloud: sidecar.CloudGcp, Kinds: kinds, KindRegions: regions, Shapes: []string{"cpu-4", "cpu-2"}, SignIn: true},
		{Cloud: sidecar.CloudAws, Kinds: kinds, KindRegions: regions, Shapes: []string{"cpu-4", "cpu-2"}, SignIn: true},
	}}
}

// The next step of the making, about the server that was asked for.
func (self *testUrCloudMaking) next() *sidecar.CloudCreateResult {
	step := self.steps[0]
	if 1 < len(self.steps) {
		self.steps = self.steps[1:]
	}
	record := *step.Record
	if id := self.creates[0].NewStackId; id != nil {
		record.StackId = *id
	} else {
		record.StackId = *self.creates[0].StackId
	}
	step.Record = &record
	return &step
}

func (self *testUrCloudMaking) cli(t *testing.T, ttyLines ...string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	stand := &testUrCloudStand{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		act := func(name string) *sidecar.DaemonMethod {
			return testUrCloudMethod(stand, name, true, func(params *sidecar.DaemonCloudResizeParams) (any, error) {
				self.acts = append(self.acts, strings.TrimSpace(name+" "+params.Shape))
				return &sidecar.DaemonCloudDoneReply{Done: true}, nil
			})
		}
		for _, method := range []*sidecar.DaemonMethod{
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudClouds, false, func(params *sidecar.DaemonCloudStackParams) (any, error) { return self.offers, nil }),
			testUrCloudMethod(stand, sidecar.DaemonMethodStorageStatus, false, func(params *sidecar.DaemonStorageStatusParams) (any, error) {
				mode := "holder"
				if self.hosted {
					mode = "hosted"
				}
				return &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: mode}}, nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudPlan, false, func(params *sidecar.DaemonCloudPlanParams) (any, error) {
				self.plans = append(self.plans, params)
				return &sidecar.CloudPlan{Cloud: params.Cloud, Kind: params.Kind, Shape: params.Shape, Region: params.Region, MachineType: "m6a.large", DataDiskGiB: max(params.DataDiskGiB, 10),
					Price: &sidecar.CloudPrice{VmNanoUsdPerHour: 100_000_000, DiskNanoUsdPerHour: 10_000_000, AddressNanoUsdPerHour: 5_000_000, Source: sidecar.CloudPriceSourceTable, TableDate: "2026-12-24"}}, nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudSignInBegin, false, func(params *sidecar.DaemonCloudSignInBeginParams) (any, error) {
				return &sidecar.CloudSignInStart{SignInId: sidecar.NewId(), Cloud: params.Cloud, Url: "https://accounts.example/sign-in", ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}, nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudProjects, false, func(params *sidecar.DaemonCloudProjectsParams) (any, error) {
				return []*sidecar.CloudProject{{Id: "home"}}, nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudSignInEnd, false, func(params *sidecar.DaemonCloudSignInEndParams) (any, error) {
				self.answers = append(self.answers, params.Answer)
				return &sidecar.CloudCredential{}, nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudCreate, true, func(params *sidecar.DaemonCloudCreateParams) (any, error) {
				self.creates = append(self.creates, params)
				return self.next(), nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudStatus, false, func(params *sidecar.DaemonCloudStackParams) (any, error) {
				step := self.next()
				return &sidecar.CloudStackStatus{StackId: params.StackId, Record: step.Record, Running: step.Running, Pending: step.Pending}, nil
			}),
			testUrCloudMethod(stand, sidecar.DaemonMethodCloudStacks, false, func(params *sidecar.DaemonCloudStackParams) (any, error) {
				record := &sidecar.CloudStackRecord{StackId: testUrCloudMadeId, Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Region: "us-east-2", Shape: "cpu-2", DataDiskGiB: 10,
					Step: sidecar.CloudStepDesignate, Resources: &sidecar.CloudStackResources{StackId: testUrCloudMadeId, Cloud: sidecar.CloudAws}}
				return []*sidecar.CloudStackStatus{{StackId: testUrCloudMadeId, Record: record, Vm: &sidecar.CloudVmStatus{State: "stopped"}}}, nil
			}),
			act(sidecar.DaemonMethodCloudStart), act(sidecar.DaemonMethodCloudStop), act(sidecar.DaemonMethodCloudResize),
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

var testUrCloudMadeId = sidecar.NewId()

func testUrCloudStep(step string, running bool, pending string) sidecar.CloudCreateResult {
	return sidecar.CloudCreateResult{Record: &sidecar.CloudStackRecord{Step: step}, Running: running, Pending: pending}
}

// A server at AWS from the first question to the one that runs: asked for by its price, made on AWS's page, whose link the
// person pastes, and followed through the approval.
func TestUrCloudMakesAServerAtAws(t *testing.T) {
	making := newTestUrCloudMaking(t)
	page := testUrCloudStep(sidecar.CloudStepInvite, false, sidecar.CloudPendingSignIn)
	page.SignIn = &sidecar.CloudSignInStart{SignInId: sidecar.NewId(), Cloud: sidecar.CloudAws, Url: "https://console.example/make", ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}
	// a look says that the making waits for the page, and only going on with the making hands the page out (CloudStackStatus)
	making.steps = []sidecar.CloudCreateResult{testUrCloudStep(sidecar.CloudStepNone, true, ""), testUrCloudStep(sidecar.CloudStepInvite, false, sidecar.CloudPendingSignIn), page,
		testUrCloudStep(sidecar.CloudStepCreate, true, ""),
		testUrCloudStep(sidecar.CloudStepEvidence, false, "admission"), testUrCloudStep(sidecar.CloudStepDesignate, false, "")}
	cli, output, tty := making.cli(t, "1", "3", "2", "1", "y", "https://console.example/outputs", "ur://cloud/aws#stack=ur-1")
	if code := cli.main(t.Context(), []string{"ur", "cloud", "new"}); code != urExitOk {
		t.Fatalf("%d %s", code, output.stderr)
	}
	shown := tty.written.String()
	for _, want := range []string{
		"  1  AWS, which bills you directly", "  3  run agents, sealed", "  2  us-east-2\n", "  1  2 processors\n", "AWS, us-east-2, m6a.large, 10 GiB disk\n",
		"about $83.95 a month: server $73.00, disk $7.30, address $3.65\n", "AWS's list prices of 2026-12-24.", "https://console.example/make", "That isn't the link.",
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("without %q: %s", want, shown)
		}
	}
	for _, want := range []string{"making a one-time invite\n", "starting URnetwork's image\n", "waits for your approval: ur approve", "it runs\n"} {
		if !strings.Contains(output.stdout.String(), want) {
			t.Errorf("without %q: %s", want, output.stdout)
		}
	}
	first := making.creates[0]
	if first.NewStackId == nil || first.Plan != (sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindAgentsEnclave, Shape: "cpu-2", Region: "us-east-2", DataDiskGiB: 10}) ||
		len(first.Services) != 0 || !slices.Equal(making.answers, []string{"ur://cloud/aws#stack=ur-1"}) {
		t.Fatalf("%+v, %q", first, making.answers)
	}
	for _, create := range making.creates[1:] {
		if create.NewStackId != nil || create.StackId == nil || *create.StackId != *first.NewStackId {
			t.Fatalf("it went on with another server: %+v", create)
		}
	}
}

// At Google the person signs in and picks the project before the price. What the server does for the network goes by who
// holds the network's storage, and is an enclave's own.
func TestUrCloudMakesAServerAtGoogle(t *testing.T) {
	for _, test := range []struct {
		args     []string
		hosted   bool
		services []string
	}{
		{[]string{"--kind=indexer"}, false, []string{"mirror", "search"}},
		{[]string{"--kind=indexer"}, true, []string{"mail", "mirror", "search"}},
		{[]string{"--kind=indexer_enclave"}, true, []string{"mirror", "search"}},
		{[]string{"--kind=indexer", "--services=search"}, true, []string{"search"}},
	} {
		making := newTestUrCloudMaking(t)
		making.hosted = test.hosted
		making.steps = []sidecar.CloudCreateResult{testUrCloudStep(sidecar.CloudStepDesignate, false, "")}
		cli, output, _ := making.cli(t, "y")
		args := append([]string{"ur", "cloud", "new", "--cloud=gcp", "--region=us-east-2", "--size=cpu-4", "--disk=40"}, test.args...)
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v: %d %s", test.args, code, output.stderr)
		}
		if create := making.creates[0]; !slices.Equal(create.Services, test.services) || create.Plan.DataDiskGiB != 40 || !slices.Equal(making.answers, []string{`{"project":"home"}`}) {
			t.Errorf("%v: %+v, %q", test.args, create, making.answers)
		}
	}
}

// Nothing is made without a terminal, without a yes or in a build that no cloud knows; and a making that was refused says
// how to go on and how to delete what it left, but not to go on with one whose evidence was refused.
func TestUrCloudMakesNothingUnasked(t *testing.T) {
	args := []string{"ur", "cloud", "new", "--cloud=aws", "--kind=agents_enclave", "--region=us-east-2", "--size=cpu-2"}
	making := newTestUrCloudMaking(t)
	cli, output, _ := making.cli(t)
	if code := cli.main(t.Context(), args); code == urExitOk || !strings.Contains(output.stderr.String(), "terminal") {
		t.Errorf("no terminal: %d %s", code, output.stderr)
	}
	cli, output, _ = making.cli(t, "n")
	if code := cli.main(t.Context(), args); code != urExitOk || output.stdout.String() != "nothing was made\n" {
		t.Errorf("no: %d %s", code, output.stdout)
	}
	making.offers = nil
	cli, output, _ = making.cli(t, "y")
	if code := cli.main(t.Context(), args); code == urExitOk || !strings.Contains(output.stderr.String(), "a test version") {
		t.Errorf("a test version: %d %s", code, output.stderr)
	}
	if len(making.creates) != 0 {
		t.Fatalf("made %+v", making.creates)
	}
	if !urCloudMakingEnds(sidecar.CloudCodeEvidence) || urCloudMakingEnds(sidecar.CloudCodeEnroll) {
		t.Error("which makings can go on")
	}
}

// A server is started, stopped and resized after a yes, a resize after its price too; its disk never shrinks.
func TestUrCloudRunsAServer(t *testing.T) {
	making := newTestUrCloudMaking(t)
	for _, test := range []struct {
		args []string
		act  string
		says string
	}{
		{[]string{"start"}, sidecar.DaemonMethodCloudStart, ""},
		{[]string{"stop"}, sidecar.DaemonMethodCloudStop, ""},
		{[]string{"resize", "--size=cpu-4"}, sidecar.DaemonMethodCloudResize + " cpu-4", ""},
		{[]string{"resize", "--disk=5"}, "", "a disk only grows"},
		{[]string{"resize"}, "", "name what changes"},
	} {
		making.acts = nil
		cli, output, _ := making.cli(t, "y")
		args := append([]string{"ur", "cloud", test.args[0], testUrCloudMadeId.String()}, test.args[1:]...)
		code := cli.main(context.Background(), args)
		if (code == urExitOk) != (test.says == "") || !strings.Contains(output.stderr.String(), test.says) || strings.Join(making.acts, ",") != test.act {
			t.Errorf("%v: %d %s, %q", test.args, code, output.stderr, making.acts)
		}
	}
}
