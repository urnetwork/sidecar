//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// The person at a browser: what they were asked, and what they say.
type testCloudPerson struct {
	acts []*cloudAct
	says error
	// at each question, as the cloud and the vault are then
	asked func(act *cloudAct)
}

func (self *testCloudPerson) confirm(act *cloudAct) error {
	self.acts = append(self.acts, act)
	if self.asked != nil {
		self.asked(act)
	}
	return self.says
}

// The questions since the last take, as "<word> passkey" or "<word> press".
func (self *testCloudPerson) take() string {
	words := []string{}
	for _, act := range self.acts {
		how := "passkey"
		if act.isPress {
			how = "press"
		}
		words = append(words, act.word+" "+how)
	}
	self.acts = nil
	return strings.Join(words, ", ")
}

// A line of an act as "id: values".
func testCloudFactTexts(act *cloudAct) map[string]string {
	texts := map[string]string{}
	for _, line := range act.facts(nil) {
		values := []string{}
		for _, value := range line.Values {
			switch value.Kind {
			case ApprovalValueWord:
				values = append(values, value.Id)
			case ApprovalValueAmount, ApprovalValueSize, ApprovalValueCount:
				values = append(values, fmt.Sprint(value.Number))
			default:
				values = append(values, value.Text)
			}
		}
		texts[line.Id] = strings.Trim(texts[line.Id]+" "+strings.Join(values, " "), " ")
	}
	return texts
}

// A making is written down and begun only after the person's passkey, over what it makes, where, and for how much. Without it
// there is no record that a later press could go on from.
func TestCloudBrowserMakingWaitsForThePasskey(t *testing.T) {
	world, person := newTestCloudWizardWorld(t), &testCloudPerson{says: ErrSidecarActPresence}
	world.network.confirms = person.confirm
	person.asked = func(act *cloudAct) {
		if len(world.store.vault.paths) != 0 || world.adapter.count("create") != 0 || world.minter.count() != 0 {
			t.Error("the making began before the answer")
		}
	}
	params := testCloudCreateParams()
	params.Plan.DataDiskGiB = 50
	if _, err := world.wizard.Create(t.Context(), params); !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("a making that nobody confirmed: %v", err)
	}
	if len(world.store.vault.paths) != 0 || world.adapter.count("create") != 0 {
		t.Fatal("a refused making left something")
	}
	facts := testCloudFactTexts(person.acts[0])
	if want := map[string]string{
		HarnessSaveFactAct: HarnessSaveWordCloudMade, HarnessSaveFactCloud: "Google Cloud", HarnessSaveFactCloudAccount: "synthetic-project",
		HarnessSaveFactCloudKind: "cloud_kind_indexer", HarnessSaveFactCloudRegion: "us-central1", HarnessSaveFactCloudSize: person.acts[0].record.MachineType,
		HarnessSaveFactCloudDisk: "50", HarnessSaveFactCloudMonth: fmt.Sprint(71_000_000 * 730),
	}; !maps.Equal(facts, want) || facts[HarnessSaveFactCloudSize] == "" {
		t.Fatalf("lines %v, want %v", facts, want)
	}
	if asked := person.take(); asked != "cloud_made passkey" {
		t.Fatalf("asked %q", asked)
	}

	person.says = nil
	if _, err := world.wizard.Create(t.Context(), params); err != nil {
		t.Fatal(err)
	}
	if asked := person.take(); asked != "cloud_made passkey" || world.adapter.count("create") != 1 {
		t.Fatalf("asked %q, %d made", asked, world.adapter.count("create"))
	}
}

// Going on with a making: no question within the run that was confirmed, a press after it failed or in another run, and
// never without a record.
func TestCloudBrowserMakingGoesOnByAPress(t *testing.T) {
	world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
	world.network.confirms = person.confirm
	world.adapter.failOnce["create"] = errors.New("a synthetic transient failure")
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err == nil {
		t.Fatal("the failure was lost")
	}
	stackId := world.onlyStackId(t)
	person.take()
	person.says = ErrSidecarActPresence
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); !errors.Is(err, ErrSidecarActPresence) || world.adapter.count("create") != 1 {
		t.Fatalf("went on without the press: %v", err)
	}
	if asked := person.take(); asked != "cloud_goes_on press" {
		t.Fatalf("asked %q", asked)
	}
	person.says = nil
	result, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId})
	if err != nil {
		t.Fatal(err)
	}
	if asked := person.take(); asked != "cloud_goes_on press" {
		t.Fatalf("asked %q", asked)
	}
	// what the run waits for comes in, and nobody is asked again
	if result.Pending == "" {
		t.Fatalf("the making waits for nothing: %+v", result.Record)
	}
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil {
		t.Fatal(err)
	}
	if asked := person.take(); asked != "" {
		t.Fatalf("asked %q within one run", asked)
	}
	// the page loaded again
	world.rebuild(t, world.adapter)
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil {
		t.Fatal(err)
	}
	if asked := person.take(); asked != "cloud_goes_on press" {
		t.Fatalf("asked %q after a reload", asked)
	}
	unknown := testConfigId("no stack")
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &unknown}); CloudErrorCode(err) != CloudCodeUnknownStack || person.take() != "" {
		t.Fatalf("a stack that nobody made: %v", err)
	}
}

// Each act on a machine that stands: its question, its lines, and no call of the cloud's without the yes.
func TestCloudBrowserActsWaitForThePerson(t *testing.T) {
	world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err != nil {
		t.Fatal(err)
	}
	stackId := world.onlyStackId(t)
	world.network.confirms = person.confirm
	if sidecarId := world.record(t, stackId).SidecarId; sidecarId != nil {
		world.network.holder = sidecarId
	}
	for _, c := range []struct {
		call  string
		asked string
		act   func() error
		lines map[string]string
	}{
		{call: "stop", asked: "cloud_stopped press", act: func() error { return world.wizard.Stop(t.Context(), stackId) }},
		{call: "start", asked: "cloud_started passkey", act: func() error { return world.wizard.Start(t.Context(), stackId) },
			lines: map[string]string{HarnessSaveFactCloudMonth: fmt.Sprint(71_000_000 * 730)}},
		{call: "resize", asked: "cloud_resized passkey", act: func() error {
			_, err := world.wizard.Resize(t.Context(), stackId, "cpu-4", 100)
			return err
		}, lines: map[string]string{HarnessSaveFactCloudDisk: "100", HarnessSaveFactCloudMonth: fmt.Sprint(71_000_000 * 730)}},
		{call: "delete", asked: "cloud_deleted passkey", act: func() error { return world.wizard.Delete(t.Context(), stackId, true) },
			lines: map[string]string{HarnessSaveFactCloudLoses: HarnessSaveWordCloudStore}},
	} {
		before, record := world.adapter.count(c.call), world.recordText(t, stackId)
		person.says = ErrSidecarActPresence
		if err := c.act(); !errors.Is(err, ErrSidecarActPresence) {
			t.Fatalf("%s without the person's yes: %v", c.call, err)
		}
		if world.adapter.count(c.call) != before || world.recordText(t, stackId) != record {
			t.Fatalf("%s was done without the person's yes", c.call)
		}
		person.says = nil
		person.asked = func(act *cloudAct) {
			if world.adapter.count(c.call) != before {
				t.Errorf("%s was done before the answer", c.call)
			}
			facts := testCloudFactTexts(act)
			for id, want := range c.lines {
				if facts[id] != want {
					t.Errorf("%s: line %s is %q, want %q", c.call, id, facts[id], want)
				}
			}
			if facts[HarnessSaveFactCloudAccount] != "synthetic-project" || facts[HarnessSaveFactCloudRegion] != "us-central1" {
				t.Errorf("%s: lines %v", c.call, facts)
			}
		}
		if err := c.act(); err != nil {
			t.Fatalf("%s: %v", c.call, err)
		}
		if asked := person.take(); asked != c.asked+", "+c.asked || world.adapter.count(c.call) != before+1 {
			t.Fatalf("%s: asked %q, done %d times", c.call, asked, world.adapter.count(c.call)-before)
		}
		person.asked = nil
	}
}

// "I deleted it in the cloud's console" is a press only where the cloud lets this browser in no more, and then deletes
// nothing there. Where it does, it deletes, and takes the passkey like any delete.
func TestCloudBrowserDeletedInTheConsoleIsNoWayRoundThePasskey(t *testing.T) {
	for _, isShutOut := range []bool{false, true} {
		world, person := newTestCloudWizardWorld(t), &testCloudPerson{says: ErrSidecarActPresence}
		if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err != nil {
			t.Fatal(err)
		}
		stackId := world.onlyStackId(t)
		world.network.confirms = person.confirm
		shut := func() {
			if isShutOut {
				world.adapter.failOnce["status"] = cloudRefusal(CloudCodeAccessRemoved, "the synthetic cloud lets nobody in")
			}
		}
		shut()
		if err := world.wizard.DeleteRemoved(t.Context(), stackId, false); !errors.Is(err, ErrSidecarActPresence) {
			t.Fatalf("shut out %v, without the yes: %v", isShutOut, err)
		}
		want := "cloud_deleted passkey"
		if isShutOut {
			want = "cloud_dropped press"
		}
		if asked := person.take(); asked != want || world.record(t, stackId) == nil || world.adapter.count("delete") != 0 {
			t.Fatalf("shut out %v: asked %q, %d deleted", isShutOut, asked, world.adapter.count("delete"))
		}
		person.says = nil
		shut()
		if err := world.wizard.DeleteRemoved(t.Context(), stackId, false); err != nil {
			t.Fatal(err)
		}
		deleted := 1
		if isShutOut {
			deleted = 0
		}
		if world.record(t, stackId) != nil || world.adapter.count("delete") != deleted {
			t.Fatalf("shut out %v: %d deleted in the cloud", isShutOut, world.adapter.count("delete"))
		}
	}
}

// A machine that only a removed device wrote down: its delete takes the passkey over what the cloud says of it, taking it off
// the list a press.
func TestCloudBrowserServerOfARemovedDevice(t *testing.T) {
	world, person := newTestCloudClaimWorld(t), &testCloudPerson{says: ErrSidecarActPresence}
	world.network.confirms = person.confirm
	facts := world.shown(t)
	if err := world.deleteAs(t, facts.Sha256, false); !errors.Is(err, ErrSidecarActPresence) || len(world.cloud.deleted) != 0 {
		t.Fatalf("deleted %d without the yes: %v", len(world.cloud.deleted), err)
	}
	if lines := testCloudFactTexts(person.acts[0]); lines[HarnessSaveFactCloudAccount] != "synthetic-project" || lines[HarnessSaveFactCloudLoses] == "" {
		t.Fatalf("lines %v", lines)
	}
	if err := world.wizard.Forget(t.Context(), world.stackId); !errors.Is(err, ErrSidecarActPresence) || len(world.rows(t)) != 1 {
		t.Fatalf("forgotten without the press: %v", err)
	}
	if asked := person.take(); asked != "cloud_deleted passkey, cloud_dropped press" {
		t.Fatalf("asked %q", asked)
	}
	person.says = nil
	if err := world.deleteAs(t, facts.Sha256, false); err != nil || len(world.cloud.deleted) != 1 {
		t.Fatalf("%d deleted: %v", len(world.cloud.deleted), err)
	}
}

// Every line of an act has an id, a value and a text, and no act's lines are another's.
func TestCloudActLinesSayTheAct(t *testing.T) {
	record := &CloudStackRecord{StackId: testConfigId("a stack"), Cloud: CloudAws, Kind: CloudKindAgentsEnclave, Region: "eu-west-1", MachineType: "m7i.large", DataDiskGiB: 20}
	contents := map[string]string{}
	for _, word := range slices.Sorted(maps.Keys(cloudActTexts)) {
		saving, err := (&cloudAct{word: word, record: record}).saving(nil)
		if err != nil || checkHarnessSaveFacts(saving.save, saving.facts) != nil || saving.save != HarnessSaveOwnCloud {
			t.Fatalf("%s: %+v %v", word, saving, err)
		}
		if other, ok := contents[string(saving.content)]; ok {
			t.Fatalf("%s and %s are one content", word, other)
		}
		contents[string(saving.content)] = word
	}
	// an account that is known nowhere yet has no line, and an unknown price says so
	lines := testCloudFactTexts(&cloudAct{word: HarnessSaveWordCloudMade, record: record, isPriced: true})
	if _, ok := lines[HarnessSaveFactCloudAccount]; ok || lines[HarnessSaveFactCloudMonth] != HarnessSaveWordCloudNoPrice || lines[HarnessSaveFactCloud] != "AWS" {
		t.Fatalf("lines %v", lines)
	}
	// a removed device's word for a kind is a text, never a word of ours
	record.Kind = "machine\nnetwork"
	if lines := testCloudFactTexts(&cloudAct{word: HarnessSaveWordCloudDropped, record: record}); strings.Contains(lines[HarnessSaveFactCloudKind], "\n") || lines[HarnessSaveFactCloudKind] == "" {
		t.Fatalf("lines %v", lines)
	}
}

// What the sheet said must hold still once the answer comes: a machine that was admitted, or got the network's store, while
// the question stood is not deleted.
func TestCloudBrowserDeleteChecksAgainAfterTheAnswer(t *testing.T) {
	for _, c := range []struct {
		code   string
		change func(world *testCloudWizardWorld, sidecarId Id)
	}{
		{code: CloudCodeRevokeFirst, change: func(world *testCloudWizardWorld, sidecarId Id) {
			world.network.stateLock.Lock()
			defer world.network.stateLock.Unlock()
			world.network.admitted[sidecarId] = true
		}},
		{code: CloudCodeFactsChanged, change: func(world *testCloudWizardWorld, sidecarId Id) {
			world.network.stateLock.Lock()
			defer world.network.stateLock.Unlock()
			world.network.holder = &sidecarId
		}},
	} {
		world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
		if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err != nil {
			t.Fatal(err)
		}
		stackId := world.onlyStackId(t)
		sidecarId := world.record(t, stackId).SidecarId
		if sidecarId == nil {
			t.Fatal("the making ended before the machine was known")
		}
		world.network.confirms = person.confirm
		person.asked = func(act *cloudAct) { c.change(world, *sidecarId) }
		if err := world.wizard.Delete(t.Context(), stackId, true); CloudErrorCode(err) != c.code {
			t.Fatalf("%s: %v", c.code, err)
		}
		if world.adapter.count("delete") != 0 || world.record(t, stackId) == nil {
			t.Fatalf("%s: deleted after all", c.code)
		}
	}

	claimed, person := newTestCloudClaimWorld(t), &testCloudPerson{}
	claimed.network.confirms = person.confirm
	facts := claimed.shown(t)
	person.asked = func(act *cloudAct) { claimed.cloud.servers[claimed.stackId].Label = "" }
	if err := claimed.deleteAs(t, facts.Sha256, true); err == nil || len(claimed.cloud.deleted) != 0 {
		t.Fatalf("another server than the one in the sheet: %v", err)
	}
}

// The test cloud with somebody signed in to it.
type testCloudPersonAdapter struct {
	*testCloudAdapter
	person string
}

func (self *testCloudPersonAdapter) SignedInAs(ctx context.Context, stackId Id) (string, error) {
	if err := self.call("signed_in_as"); err != nil {
		return "", err
	}
	return self.person, nil
}

// The sheet names whose account and which project the machine goes to, and it goes nowhere else: a sign-in that came after
// the answer, to another project or of somebody else, makes nothing, and so does none at all.
func TestCloudBrowserMakingStaysWhereTheSheetSaid(t *testing.T) {
	for name, change := range map[string]func(adapter *testCloudPersonAdapter){
		"another project": func(adapter *testCloudPersonAdapter) { adapter.account = "another-project" },
		"another person":  func(adapter *testCloudPersonAdapter) { adapter.person = "eve@cloud.example" },
	} {
		world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
		adapter := &testCloudPersonAdapter{testCloudAdapter: world.adapter, person: "sam@cloud.example"}
		world.rebuild(t, adapter)
		world.network.confirms = person.confirm
		person.asked = func(act *cloudAct) {
			lines := testCloudFactTexts(act)
			if lines[HarnessSaveFactCloudPerson] != "sam@cloud.example" || lines[HarnessSaveFactCloudAccount] != "synthetic-project" {
				t.Errorf("%s: lines %v", name, lines)
			}
			change(adapter)
		}
		if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeOtherAccount || world.adapter.count("create") != 0 {
			t.Fatalf("%s: %d made: %v", name, world.adapter.count("create"), err)
		}
		// what comes next names the new place, and takes the passkey for it: no record holds that place
		person.take()
		person.asked = nil
		stackId := world.onlyStackId(t)
		person.says = ErrSidecarActPresence
		if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); !errors.Is(err, ErrSidecarActPresence) {
			t.Fatal(err)
		}
		lines := testCloudFactTexts(person.acts[0])
		if asked := person.take(); asked != "cloud_goes_on passkey" || lines[HarnessSaveFactCloudAccount] != adapter.account && adapter.account != "" ||
			lines[HarnessSaveFactCloudPerson] != adapter.person || world.adapter.count("create") != 0 {
			t.Fatalf("%s: asked %q, lines %v", name, asked, lines)
		}
	}

	world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
	world.network.confirms = person.confirm
	world.adapter.failOnce["plan_stack"] = cloudRefusal(CloudCodeSignIn, "synthetic")
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeSignIn || person.take() != "" || len(world.store.vault.paths) != 0 {
		t.Fatalf("a making without a sign-in: %v", err)
	}
}

// The test cloud whose price nobody knows, as Google's is so far.
type testCloudUnpricedAdapter struct {
	*testCloudAdapter
}

func (self *testCloudUnpricedAdapter) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	plan, err := self.testCloudAdapter.Plan(ctx, args)
	if err == nil {
		plan.Price = nil
	}
	return plan, err
}

// A press never goes on to a cost that the sheet can't name.
func TestCloudBrowserMakingAtAnUnknownPriceTakesThePasskeyAgain(t *testing.T) {
	world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
	world.rebuild(t, &testCloudUnpricedAdapter{testCloudAdapter: world.adapter})
	world.network.confirms = person.confirm
	world.adapter.failOnce["create"] = errors.New("a synthetic transient failure")
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err == nil {
		t.Fatal("the failure was lost")
	}
	stackId := world.onlyStackId(t)
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil {
		t.Fatal(err)
	}
	for _, act := range person.acts {
		if lines := testCloudFactTexts(act); lines[HarnessSaveFactCloudMonth] != HarnessSaveWordCloudNoPrice {
			t.Fatalf("lines %v", lines)
		}
	}
	if asked := person.take(); asked != "cloud_made passkey, cloud_goes_on passkey" {
		t.Fatalf("asked %q", asked)
	}
}

// A start costs money, and one that the cloud gives no price for says so and is still the person's to make.
func TestCloudBrowserStartsAMachineThatNobodyCanPrice(t *testing.T) {
	world, person := newTestCloudWizardWorld(t), &testCloudPerson{}
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err != nil {
		t.Fatal(err)
	}
	stackId := world.onlyStackId(t)
	world.network.confirms = person.confirm
	started := world.adapter.count("start")
	world.adapter.failOnce["plan"] = errors.New("a synthetic failure of the price list")
	if err := world.wizard.Start(t.Context(), stackId); err != nil {
		t.Fatal(err)
	}
	if lines := testCloudFactTexts(person.acts[0]); lines[HarnessSaveFactCloudMonth] != HarnessSaveWordCloudNoPrice {
		t.Fatalf("lines %v", lines)
	}
	if asked := person.take(); asked != "cloud_started passkey" || world.adapter.count("start") != started+1 {
		t.Fatalf("asked %q, started %d times", asked, world.adapter.count("start")-started)
	}
}

// A console's cloud: the account is known once the person came back from it.
type testCloudConsoleAccountAdapter struct {
	*testCloudConsoleAdapter
	isMade bool
}

func (self *testCloudConsoleAccountAdapter) PlanStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	planned, err := self.testCloudConsoleAdapter.PlanStack(ctx, args)
	if err == nil {
		planned.Account = ""
	}
	return planned, err
}

func (self *testCloudConsoleAccountAdapter) FindStack(ctx context.Context, stackId Id) (*CloudStackResources, error) {
	if !self.isMade {
		return nil, nil
	}
	return self.testCloudConsoleAdapter.FindStack(ctx, stackId)
}

// A world whose cloud is Amazon's, the one that makes a stack in its console and names the account only there: Google's
// project is known before anything is made, and a record without it does not read.
func newTestCloudConsoleAccountWorld(t *testing.T) (*testCloudWizardWorld, *testCloudConsoleAccountAdapter) {
	t.Helper()
	world := newTestCloudWizardWorld(t)
	world.adapter = newTestCloudAdapter(CloudAws)
	adapter := &testCloudConsoleAccountAdapter{testCloudConsoleAdapter: &testCloudConsoleAdapter{testCloudAdapter: world.adapter}}
	world.rebuild(t, adapter)
	return world, adapter
}

// A plain indexer's create on AWS.
func testCloudConsoleCreateParams() *CloudCreateParams {
	return &CloudCreateParams{Plan: CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-east-2"}}
}

// Amazon's account is named by its console's answer alone, so the machine is taken in only after the passkey over it, and
// an answer that came from another account is seen there.
func TestCloudBrowserConsoleMakingNamesItsAccountBeforeItIsTakenIn(t *testing.T) {
	person := &testCloudPerson{}
	world, adapter := newTestCloudConsoleAccountWorld(t)
	world.network.confirms = person.confirm
	result, err := world.wizard.Create(t.Context(), testCloudConsoleCreateParams())
	if err != nil || result.Pending != CloudPendingSignIn {
		t.Fatalf("%+v, %v", result, err)
	}
	if lines := testCloudFactTexts(person.acts[0]); lines[HarnessSaveFactCloudAccount] != "" {
		t.Fatalf("an account before the console: %v", lines)
	}
	if asked := person.take(); asked != "cloud_made passkey" {
		t.Fatalf("asked %q", asked)
	}
	stackId := result.Record.StackId
	// the person makes it in their console and comes back
	if _, err := world.adapter.CreateStack(t.Context(), &CloudCreateArgs{StackId: stackId, Plan: &CloudPlan{Cloud: CloudAws, Kind: CloudKindIndexer, Region: "us-east-2"}}); err != nil {
		t.Fatal(err)
	}
	adapter.isMade = true
	if _, err := world.wizard.SignInEnd(t.Context(), result.SignIn.SignInId, "approved"); err != nil {
		t.Fatal(err)
	}
	person.says = ErrSidecarActPresence
	reads := world.adapter.count("console")
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); !errors.Is(err, ErrSidecarActPresence) || world.adapter.count("console") != reads {
		t.Fatalf("taken in without the yes: %v", err)
	}
	if lines := testCloudFactTexts(person.acts[0]); lines[HarnessSaveFactCloudAccount] != "synthetic-project" {
		t.Fatalf("lines %v", lines)
	}
	if asked := person.take(); asked != "cloud_goes_on passkey" {
		t.Fatalf("asked %q", asked)
	}
	person.says = nil
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil {
		t.Fatal(err)
	}
	if asked := person.take(); asked != "cloud_goes_on passkey" || world.record(t, stackId).Resources == nil {
		t.Fatalf("asked %q", asked)
	}
}

// Amazon's console may be opened again by a press, but not at a price that the sheet can't name.
func TestCloudBrowserConsoleOpensAgainAtAPriceThatIsKnown(t *testing.T) {
	for asked, isPriced := range map[string]bool{"cloud_goes_on press": true, "cloud_goes_on passkey": false} {
		person := &testCloudPerson{}
		world, adapter := newTestCloudConsoleAccountWorld(t)
		if !isPriced {
			world.rebuild(t, &testCloudUnpricedConsoleAdapter{testCloudConsoleAccountAdapter: adapter})
		}
		world.network.confirms = person.confirm
		result, err := world.wizard.Create(t.Context(), testCloudConsoleCreateParams())
		if err != nil || result.Pending != CloudPendingSignIn {
			t.Fatalf("%+v, %v", result, err)
		}
		// the browser was closed and opened again
		stackId := result.Record.StackId
		world.wizard.dropConfirmed(stackId)
		person.take()
		if result, err = world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil || result.Pending != CloudPendingSignIn {
			t.Fatalf("%+v, %v", result, err)
		}
		if got := person.take(); got != asked {
			t.Fatalf("asked %q, not %q", got, asked)
		}
	}
}

// testCloudConsoleAccountAdapter without a price.
type testCloudUnpricedConsoleAdapter struct {
	*testCloudConsoleAccountAdapter
}

func (self *testCloudUnpricedConsoleAdapter) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	plan, err := self.testCloudConsoleAccountAdapter.Plan(ctx, args)
	if err == nil {
		plan.Price = nil
	}
	return plan, err
}
