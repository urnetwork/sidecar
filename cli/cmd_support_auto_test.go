package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The person's grants, kept in memory.
type testUrSupportAuto struct {
	stateLock sync.Mutex
	grants    []*sidecar.SupportAutoGrant
}

func (self *testUrSupportAuto) SupportAutoGrants(ctx context.Context) ([]*sidecar.SupportAutoGrant, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grants, nil
}

func (self *testUrSupportAuto) ChangeSupportAutoGrants(ctx context.Context, change func(grants []*sidecar.SupportAutoGrant) []*sidecar.SupportAutoGrant) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grants = change(self.grants)
	return nil
}

func (self *testUrSupportAuto) SupportAgentRefKey(ctx context.Context) (*sidecar.SupportAgentRefKey, error) {
	return nil, sidecar.ErrSupportAutoUnavailable
}

func (self *testUrSupportAuto) SupportAutoAgent(name string) (sidecar.Id, error) {
	if name != "release-bot" {
		return sidecar.Id{}, sidecar.ErrSupportAutoAgent
	}
	return sidecar.Id{7}, nil
}

func (self *testUrSupportAuto) SupportAutoAgentRevoked(agentId sidecar.Id) (bool, error) {
	return false, nil
}

func (self *testUrSupportAuto) SupportAutoSelf() (sidecar.Id, error) {
	return sidecar.Id{5}, nil
}

// The network's grant for its indexer enclave as an admin's device holds it, kept in memory.
type testUrSupportIndexer struct {
	stateLock sync.Mutex
	settable  bool
	grant     *sidecar.SupportAutoGrant
}

func (self *testUrSupportIndexer) SupportIndexerSelf() bool {
	return false
}

func (self *testUrSupportIndexer) SupportIndexerGrant() (*sidecar.SupportAutoGrant, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grant, nil
}

func (self *testUrSupportIndexer) SupportIndexerSettable() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settable
}

func (self *testUrSupportIndexer) SupportIndexerDisclosure(ctx context.Context) error {
	return nil
}

func (self *testUrSupportIndexer) SetSupportIndexerGrant(ctx context.Context, grant *sidecar.SupportAutoGrant) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grant = grant
	return nil
}

// Whether the grant stands, and whether this device may change it from now on.
func (self *testUrSupportIndexer) let(settable bool) *sidecar.SupportAutoGrant {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.settable = settable
	return self.grant
}

// The disclosure as its person acknowledged it.
type testUrSupportDisclosure struct{}

func (self testUrSupportDisclosure) SupportDisclosure() (*sidecar.SupportDisclosureState, error) {
	return &sidecar.SupportDisclosureState{Current: 1, Acknowledged: 1}, nil
}

// ur support auto turns the grants on and off through the daemon after a yes, says what stands, and is no agent's.
func TestUrSupportAutoIsThePersonsConfirmedAct(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	running, _ := newTestUrSupportReading(t, ctx)
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	auto := &testUrSupportAuto{}
	network := &testUrSupportNetwork{Egress: sidecar.SupportEgressOn, Agents: true}
	indexer := &testUrSupportIndexer{}
	client.SetSources(&sidecar.SupportSources{Network: network, Auto: auto, Indexer: indexer, Disclosures: testUrSupportDisclosure{}})
	started := startTestUrDaemon(t, shortTestDirectory(t), nil)
	if err := started.daemon.AddSidecar(running.Identity().NetworkId, running); err != nil {
		t.Fatal(err)
	}
	if err := registerUrDaemonMethods(started.daemon, "test", &urDaemonNetwork{daemon: started.daemon}, osKeyStoreKeyFile,
		func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	run := func(answer string, args ...string) (int, string, string) {
		stdout.Reset()
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(ctx, append(append([]string{"ur", "support", "auto"}, args...), "--network="+running.Identity().NetworkId.String()))
		return code, stdout.String(), tty.written.String()
	}
	if code, out, _ := run("yes"); code != urExitOk || out != "automatic reports: off\n" {
		t.Fatalf("at first: exit %d: %s%s", code, out, stderr.String())
	}
	// with the release's switch off nothing turns on
	if code, _, _ := run("yes", "on"); code != urExitFailed || len(auto.grants) != 0 {
		t.Fatalf("on in a release without support: exit %d, %v", code, auto.grants)
	}
	client.Settings().ServiceEnabled = true
	if code, out, asked := run("no", "on"); code != urExitOk || out != "nothing changed\n" || len(auto.grants) != 0 || !strings.Contains(asked, "for 30 days? A report holds a failure's code") {
		t.Fatalf("a no: exit %d: %s, %s", code, out, asked)
	}
	// the question names the days the daemon gives where the person names none
	client.Settings().AutoGrantDefaultPeriod = 14 * 24 * time.Hour
	if code, out, asked := run("no", "on"); code != urExitOk || out != "nothing changed\n" || !strings.Contains(asked, "for 14 days?") {
		t.Fatalf("another default: exit %d: %s, %s", code, out, asked)
	}
	if code, out, _ := run("yes", "on"); code != urExitOk || !strings.HasPrefix(out, "automatic reports: on until ") || len(auto.grants) != 1 || auto.grants[0].AgentId != nil {
		t.Fatalf("on: exit %d: %s%s", code, out, stderr.String())
	}
	if code, out, asked := run("yes", "on", "--agent=release-bot", "--days=7"); code != urExitOk || !strings.Contains(out, "agent release-bot: on until ") || len(auto.grants) != 2 ||
		time.Duration(auto.grants[1].ExpiresSeconds-auto.grants[1].GrantedSeconds)*time.Second != 7*24*time.Hour || !strings.Contains(asked, "agent release-bot's reports to URnetwork's support for 7 days?") {
		t.Fatalf("on for an agent: exit %d: %s, %s%s", code, out, asked, stderr.String())
	}
	for _, refused := range [][]string{{"on", "--days=0"}, {"on", "--days=91"}, {"on", "--days=soon"}, {"on", "--agent=unknown"}} {
		if code, _, _ := run("yes", refused...); code != urExitFailed || len(auto.grants) != 2 {
			t.Errorf("%v: exit %d, %v", refused, code, auto.grants)
		}
	}
	if code, out, _ := run("yes", "off", "--agent=release-bot"); code != urExitOk || strings.Contains(out, "release-bot") || len(auto.grants) != 1 {
		t.Fatalf("off for the agent: exit %d: %s", code, out)
	}
	// the network's indexer enclave is an admin's to turn on, apart from the person's own
	if code, out, _ := run("yes", "on", "--indexer"); code != urExitFailed || strings.Contains(out, "indexer") || indexer.let(true) != nil {
		t.Fatalf("on for the indexer enclave by no admin: exit %d: %s", code, out)
	}
	if code, out, _ := run("yes"); code != urExitOk || !strings.Contains(out, "the network's indexer enclave: off\n") {
		t.Fatalf("an admin sees the indexer enclave's as %d: %s", code, out)
	}
	if code, out, asked := run("yes", "on", "--indexer", "--days=7"); code != urExitOk || !strings.Contains(out, "the network's indexer enclave: on until ") || len(auto.grants) != 1 ||
		!strings.Contains(asked, "the failures of your network's indexer enclave to URnetwork's support for 7 days?") {
		t.Fatalf("on for the indexer enclave: exit %d: %s, %s%s", code, out, asked, stderr.String())
	}
	if grant := indexer.let(true); grant == nil || grant.ExpiresSeconds-grant.GrantedSeconds != 7*24*60*60 {
		t.Fatalf("the network's grant for its indexer enclave: %+v", grant)
	}
	if code, _, asked := run("yes", "on", "--indexer", "--agent=release-bot"); code == urExitOk || asked != "" {
		t.Fatalf("one agent and the indexer enclave at once: exit %d after %q", code, asked)
	}
	if code, out, asked := run("yes", "off", "--indexer"); code != urExitOk || indexer.let(false) != nil || len(auto.grants) != 1 ||
		!strings.Contains(out, "automatic reports: on until ") || !strings.Contains(asked, "stop automatic reports of the failures of your network's indexer enclave") {
		t.Fatalf("off for the indexer enclave: exit %d: %s, %s", code, out, asked)
	}
	network.Agents = false
	if code, out, _ := run("yes"); code != urExitOk || !strings.Contains(out, "let no agent's go now\n") {
		t.Fatalf("where the network lets no agent's go: exit %d: %s", code, out)
	}
	if code, out, _ := run("yes", "off"); code != urExitOk || out != "automatic reports: off\nthe network's support settings let no agent's go now\n" || len(auto.grants) != 0 {
		t.Fatalf("off: exit %d: %s", code, out)
	}

	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urSupportConversationMethods(nil) {
		methods[method.Name] = method
	}
	for name, confirm := range map[string]bool{urMethodSupportAuto: false, urMethodSupportAutoSet: true, urMethodSupportAutoPreview: false} {
		method := methods[name]
		if method == nil || !method.Network || method.Confirm != confirm {
			t.Fatalf("%s registration = %+v", name, method)
		}
		// no hello names the caller, read as under a harness
		if _, err := method.Handler(ctx, &sidecar.DaemonCall{Sidecar: running}); !errors.Is(err, errUrSupportPersonOnly) {
			t.Errorf("%s from an unnamed caller: %v", name, err)
		}
	}
	person := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}
	if _, err := methods[urMethodSupportAutoSet].Handler(ctx, &sidecar.DaemonCall{Sidecar: running, Hello: person, Params: []byte(`{"auto":"yes"}`)}); err == nil {
		t.Error("auto_set took a switch that is neither on nor off")
	}
}

// The preview prints each report whole and says that nothing went.
func TestUrSupportAutoPreviewPrintsTheReport(t *testing.T) {
	out := &bytes.Buffer{}
	report := &sidecar.SupportReportBody{Report: &sidecar.SupportReportFields{Component: "app", Code: "failed", Severity: "failed", Occurrences: "2-9"}}
	if err := renderUrSupportAutoPreview(out, &sidecar.SupportAutoPreview{V: 1, Reports: []*sidecar.SupportReportBody{report}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"component": "app"`, `"occurrences": "2-9"`, "Nothing was sent."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the preview lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := renderUrSupportAutoPreview(out, &sidecar.SupportAutoPreview{V: 1}); err != nil || !strings.Contains(out.String(), "holds no failure") {
		t.Fatalf("with no failure: %q, %v", out.String(), err)
	}
}
