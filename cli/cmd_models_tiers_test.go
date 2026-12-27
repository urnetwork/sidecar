package cli

// ur models tiers (cmd_models_tiers.go): the page in the terminal, its one yes, which names exactly the text printed, its
// switches, disclosure_required once without a terminal, and the tier written out on each line; on a stand-in of the
// daemon's page. Without that page the earlier questions stand, which cmd_run_test.go and cmd_infer_test.go hold.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's page, with what was done to it. The words of a tier are the core's own.
type testUrModelTiersStand struct {
	testUrModelsStand

	tiersLock sync.Mutex
	page      *sidecar.ModelTiersPage
	// the text changes under the person this many times, as each is accepted
	changes int
	done    []string
}

func newTestUrModelTiersStand() *testUrModelTiersStand {
	return &testUrModelTiersStand{page: &sidecar.ModelTiersPage{
		Title: "Who can read your work", Note: "A model reads what you send it.", CanAccept: true, CanSet: true,
		Text: &sidecar.ComputeDisclosureView{
			Id: sidecar.ComputeDisclosureIdModelTiers, Version: 2, Revision: 1, Locale: "en", Asks: true, Scope: sidecar.ComputeDisclosureScopePerson,
		},
		Tiers: []*sidecar.ModelTierState{
			{Tier: sidecar.ModelTierEnterprise, Text: "Nobody can read it.", On: true, Companies: []*sidecar.ModelTierCompany{
				{DisclosureId: "inference:local", Kind: "own_device"}, {DisclosureId: "enclave:google", Name: "Google Cloud", Kind: "own_cloud"},
			}},
			{Tier: sidecar.ModelTierLight, Text: "The holder of the machine could.", On: true, Companies: []*sidecar.ModelTierCompany{
				{DisclosureId: "inference:chutes", Name: "Chutes", Kind: "model", New: true, OffRule: "region"},
			}},
			{Tier: sidecar.ModelTierNotPrivate, Text: "The company\u001b can.", On: true, Companies: []*sidecar.ModelTierCompany{
				{DisclosureId: "plan:chatgpt", Name: "ChatGPT", Kind: "plan"}, {DisclosureId: "harness:claude", Name: "Claude Code", Kind: "harness"},
				{DisclosureId: "search:parallel", Name: "Parallel", Kind: "search"}, {DisclosureId: "key:custom", Kind: "key"},
			}},
		},
	}}
}

func (self *testUrModelTiersStand) did(format string, args ...any) {
	self.done = append(self.done, fmt.Sprintf(format, args...))
}

func (self *testUrModelTiersStand) take() []string {
	self.tiersLock.Lock()
	defer self.tiersLock.Unlock()
	done := self.done
	self.done = nil
	return done
}

func (self *testUrModelTiersStand) set(change func(page *sidecar.ModelTiersPage)) {
	self.tiersLock.Lock()
	defer self.tiersLock.Unlock()
	change(self.page)
}

func (self *testUrModelTiersStand) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, handle func(call *sidecar.DaemonCall) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.tiersLock.Lock()
			defer self.tiersLock.Unlock()
			return handle(call)
		}}
	}
	shown := func(name string, handle func(params *sidecar.DaemonComputeDisclosureShownParams) any) *sidecar.DaemonMethod {
		return method(name, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonComputeDisclosureShownParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			return handle(params), nil
		})
	}
	methods := slices.DeleteFunc(self.testUrModelsStand.methods(), func(method *sidecar.DaemonMethod) bool {
		return method.Name == sidecar.DaemonMethodModelsSet
	})
	return append(methods,
		method(sidecar.DaemonMethodModelTiersPage, false, func(call *sidecar.DaemonCall) (any, error) { return self.page, nil }),
		method(sidecar.DaemonMethodComputeDisclosureList, false, func(call *sidecar.DaemonCall) (any, error) {
			search := &sidecar.ComputeDisclosureView{Id: "search:parallel", Version: 1, OnPage: true, Covered: self.page.Accepted, Scope: sidecar.ComputeDisclosureScopePerson}
			return &sidecar.ComputeDisclosureList{Disclosures: []*sidecar.ComputeDisclosureView{self.page.Text, search}}, nil
		}),
		shown(sidecar.DaemonMethodComputeDisclosureOpenShown, func(params *sidecar.DaemonComputeDisclosureShownParams) any {
			self.did("opened %d.%d %s", params.Version, *params.Revision, params.Locale)
			return &sidecar.DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}
		}),
		shown(sidecar.DaemonMethodComputeDisclosureAckShown, func(params *sidecar.DaemonComputeDisclosureShownParams) any {
			self.did("accept %s %d.%d %s", params.Id, params.Version, *params.Revision, params.Locale)
			if 0 < self.changes {
				self.changes -= 1
				self.page.Text.Version += 1
				return &sidecar.DaemonComputeDisclosureActReply{Id: params.Id, Refusal: sidecar.ComputeDisclosureCodeChanged}
			}
			self.page.Accepted = true
			return &sidecar.DaemonComputeDisclosureActReply{Id: params.Id, Version: params.Version}
		}),
		method(sidecar.DaemonMethodModelsSet, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonModelsSetParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			if params.Tiers == nil {
				return nil, errors.New("no tiers")
			}
			self.did("set %v", *params.Tiers)
			for _, tier := range self.page.Tiers {
				tier.On = slices.Contains(*params.Tiers, tier.Tier)
			}
			return &sidecar.InferModelsSettings{Tiers: *params.Tiers}, nil
		}),
	)
}

// A ur over stand's daemon, at a terminal where lines are given.
func testUrModelTiersCli(t *testing.T, stand *testUrModelTiersStand, ttyLines ...string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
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

// The page prints whole, with each tier in words, the companies by what they are to the person, and nothing accepted
// or opened by reading it.
func TestUrModelTiersPage(t *testing.T) {
	stand := newTestUrModelTiersStand()
	stand.page.Tiers[2].NetworkOff, stand.page.Tiers[2].NetworkOffBy = true, "Ada"
	cli, output, _ := testUrModelTiersCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "models", "tiers"}); code != urExitOk {
		t.Fatalf("ur models tiers: %d %s", code, output.stderr)
	}
	printed := output.stdout.String()
	for _, want := range []string{
		"Who can read your work\n",
		sidecar.ModelTierEnterprise.Words() + "  [on]\n    Nobody can read it.\n    Local models · Your own Google Cloud\n",
		sidecar.ModelTierLight.Words() + "  [on]\n    The holder of the machine could.\n    Chutes (new)\n    Chutes isn't available for your network, because",
		sidecar.ModelTierNotPrivate.Words() + "  [off: Ada turned this off for your team]\n",
		"    Your ChatGPT plan · Your connected Claude Code · Web search by Parallel · Your own provider keys\n",
		"A model reads what you send it.\n",
		"not accepted yet",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("the page lacks %q:\n%s", want, printed)
		}
	}
	if strings.Contains(printed, "\u001b") {
		t.Error("the page holds a terminal control")
	}
	if done := stand.take(); len(done) != 0 {
		t.Errorf("reading the page did %v", done)
	}
}

// At a terminal the page takes one yes, after a switch the person turned first, and names the text it printed. A text
// that changed under them prints again.
func TestUrModelTiersAccept(t *testing.T) {
	stand := newTestUrModelTiersStand()
	stand.changes = 1
	cli, output, tty := testUrModelTiersCli(t, stand, "3", "y", "yes")
	if code := cli.main(t.Context(), []string{"ur", "models", "tiers", "accept"}); code != urExitOk {
		t.Fatalf("ur models tiers accept: %d %s", code, output.stderr)
	}
	want := []string{
		"opened 2.1 en", "set [enterprise light]", "opened 2.1 en", "accept models:tiers 2.1 en",
		"opened 3.1 en", "accept models:tiers 3.1 en",
	}
	if done := stand.take(); !slices.Equal(done, want) {
		t.Fatalf("it did %v, want %v", done, want)
	}
	if written := tty.written.String(); strings.Count(written, "Who can read your work\n") != 3 || !strings.Contains(written, "This page changed. Please read it again.") {
		t.Fatalf("the terminal shows:\n%s", written)
	}
	// accepted once: no more is asked
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if code := cli.main(t.Context(), []string{"ur", "models", "tiers", "accept"}); code != urExitOk || len(stand.take()) != 0 {
		t.Fatalf("asked again: %d %s", code, output.stderr)
	}
}

// Anything but a yes is Not now, and accepts nothing. Without a terminal the answer is disclosure_required, once, with
// what the person can do.
func TestUrModelTiersNotNow(t *testing.T) {
	stand := newTestUrModelTiersStand()
	cli, _, _ := testUrModelTiersCli(t, stand, "")
	if err := urAcceptModelTiers(t.Context(), cli, ""); !errors.Is(err, errUrModelTiersNotNow) {
		t.Fatalf("an empty line: %v", err)
	}
	if done := stand.take(); !slices.Equal(done, []string{"opened 2.1 en"}) {
		t.Fatalf("it did %v", done)
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	for _, id := range []string{sidecar.ComputeDisclosureIdModelTiers, "search:parallel"} {
		// a page that doesn't ask by its own flag, search's, waits for the same page
		err := urAskDisclosureOnTty(t.Context(), cli, "", id)
		if err == nil || strings.Count(err.Error(), sidecar.ComputeDisclosureCodeRequired) != 1 || !strings.Contains(err.Error(), "ur models tiers accept") {
			t.Fatalf("%s without a terminal: %v", id, err)
		}
	}
	// a tagged sidecar has no person: its network's Owner or Admin accepts
	stand.set(func(page *sidecar.ModelTiersPage) { page.Text.Scope = sidecar.ComputeDisclosureScopeNetwork })
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if err := urAcceptModelTiers(t.Context(), cli, ""); err == nil || !strings.Contains(err.Error(), "ur disclosures ack models:tiers --network") {
		t.Fatalf("on a tagged sidecar: %v", err)
	}
	if done := stand.take(); len(done) != 0 {
		t.Fatalf("it did %v", done)
	}
	stand.set(func(page *sidecar.ModelTiersPage) { page.Accepted = true })
	if err := urAskDisclosureOnTty(t.Context(), cli, "", "search:parallel"); err != nil {
		t.Fatalf("after the page: %v", err)
	}
}

// One switch changes one tier. The last that is in use stays on, and what the network turned off is not the person's
// to turn on, while their own choice under it is kept.
func TestUrModelTiersSwitches(t *testing.T) {
	stand := newTestUrModelTiersStand()
	cli, output, tty := testUrModelTiersCli(t, stand, "y", "n", "y", "y")
	run := func(args ...string) int {
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		cli.stdout, cli.stderr, output.stdout, output.stderr = stdout, stderr, stdout, stderr
		return cli.main(t.Context(), append([]string{"ur", "models", "tiers"}, args...))
	}
	if run("off", "not-private") != urExitOk || !slices.Equal(stand.take(), []string{"set [enterprise light]"}) {
		t.Fatalf("off: %s", output.stderr)
	}
	if !strings.Contains(tty.written.String(), sidecar.ModelTierNotPrivate.Words()) {
		t.Fatalf("the question is %q", tty.written.String())
	}
	if run("off", "light") != urExitOk || len(stand.take()) != 0 || !strings.Contains(output.stdout.String(), "nothing changed") {
		t.Fatalf("declined: %s %s", output.stdout, output.stderr)
	}
	if run("off", "not_private") != urExitOk || len(stand.take()) != 0 || !strings.Contains(output.stdout.String(), "already") {
		t.Fatalf("off twice: %s", output.stderr)
	}
	if run("off", "friends") == urExitOk || !strings.Contains(output.stderr.String(), errUrModelTiersName.Error()) {
		t.Fatalf("a tier not known: %s", output.stderr)
	}
	stand.set(func(page *sidecar.ModelTiersPage) { page.Tiers[1].NetworkOff = true })
	if run("on", "light") == urExitOk || !strings.Contains(output.stderr.String(), errUrModelTiersTeam.Error()) {
		t.Fatalf("on over the network: %s", output.stderr)
	}
	if run("off", "enterprise") == urExitOk || len(stand.take()) != 0 || !strings.Contains(output.stderr.String(), errUrModelTiersLast.Error()) {
		t.Fatalf("the last one: %s", output.stderr)
	}
	if run("on", "not_private") != urExitOk || !slices.Equal(stand.take(), []string{"set [enterprise light not_private]"}) {
		t.Fatalf("on: %s", output.stderr)
	}
}

// However many models a gateway is given, the page is asked once, and a refusal is one line.
func TestUrGatewayAsksThePageOnce(t *testing.T) {
	stand := newTestUrModelTiersStand()
	cli, _, tty := testUrModelTiersCli(t, stand, "n", "y")
	notes := urGatewayAskDisclosures(t.Context(), cli, "", []string{"search:parallel"})
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "privacy tiers: ") {
		t.Fatalf("declined: %v", notes)
	}
	if notes := urGatewayAskDisclosures(t.Context(), cli, "", nil); len(notes) != 0 || strings.Count(tty.written.String(), "Who can read your work\n") != 2 {
		t.Fatalf("accepted: %v\n%s", notes, tty.written.String())
	}
	if notes := urGatewayAskDisclosures(t.Context(), cli, "", nil); len(notes) != 0 || strings.Count(tty.written.String(), "Who can read your work\n") != 2 {
		t.Fatalf("asked again: %v", notes)
	}
}

// A page that is not whole is none: the caller keeps its earlier question, and ur draws no half of it.
func TestUrModelTiersPageIsWholeOrNone(t *testing.T) {
	for name, change := range map[string]func(page *sidecar.ModelTiersPage){
		"two tiers":     func(page *sidecar.ModelTiersPage) { page.Tiers = page.Tiers[:2] },
		"another order": func(page *sidecar.ModelTiersPage) { slices.Reverse(page.Tiers) },
		"no words":      func(page *sidecar.ModelTiersPage) { page.Tiers[1].Text = "" },
		"no text":       func(page *sidecar.ModelTiersPage) { page.Text = nil },
	} {
		stand := newTestUrModelTiersStand()
		change(stand.page)
		cli, _, _ := testUrModelTiersCli(t, stand, "y")
		if err := urAcceptModelTiers(t.Context(), cli, ""); !errors.Is(err, errUrModelTiersNone) {
			t.Errorf("%s: %v", name, err)
		}
	}
	stand := &testUrModelsStand{}
	cli, _, _ := testUrModelsCli(t, stand, "y")
	if err := urAcceptModelTiers(t.Context(), cli, ""); !errors.Is(err, errUrModelTiersNone) {
		t.Errorf("an older daemon: %v", err)
	}
}

// A task for the person's own harness waits for the page alone, and says the harness's tier beside its name. No yes to
// the page is a yes to the task.
func TestUrRunWaitsForTheTiers(t *testing.T) {
	id := strings.Repeat("a", 32)
	stand := newTestUrModelTiersStand()
	stand.replies = map[string][]any{
		"runs.offers": {[]any{testUrRunOffer()}},
		"runs.start":  {map[string]string{"run": id}},
		"runs.list":   {[]any{map[string]string{"id": id, "state": "finished", "result": "done"}}},
	}
	cli, output, tty := testUrModelTiersCli(t, stand, "n", "y", "no", "yes")
	args := []string{"ur", "run", "--model", "opus 5.5", "the task"}
	if cli.main(t.Context(), args) == urExitOk || !strings.Contains(output.stderr.String(), "not now") {
		t.Fatalf("not now: %s", output.stderr)
	}
	if cli.main(t.Context(), args) == urExitOk {
		t.Fatal("the page's yes sent the task")
	}
	if names, _, _ := stand.recorded(); !slices.Equal(names, []string{"runs.offers", "runs.offers"}) {
		t.Fatal(names)
	}
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatal(code, output.stderr)
	}
	names, _, data := stand.recorded()
	params, start := &sidecar.DaemonRunsParams{}, &sidecar.DaemonRunStart{}
	if !slices.Equal(names[2:], []string{"runs.offers", "runs.start", "runs.list"}) || json.Unmarshal(data[3], params) != nil ||
		json.Unmarshal(params.Request, start) != nil || start.Disclosure != nil || start.Offer != "chosen" {
		t.Fatal(names, string(data[3]))
	}
	if written := tty.written.String(); !strings.Contains(written, " · "+sidecar.ModelTierNotPrivate.Words()+"?") || strings.Contains(written, "Accept this disclosure") {
		t.Fatalf("the terminal shows:\n%s", written)
	}
}

// Every line that names a model, web search or an enclave has its tier in words, as the daemon says it. A line of an
// older daemon has none, and a tier that is off is a line of its own.
func TestUrModelTierColumn(t *testing.T) {
	listing := testUrModelsListing()
	listing.Entries[0].Tier, listing.Entries[1].Tier = sidecar.ModelTierEnterprise, sidecar.ModelTierLight
	listing.Search = []sidecar.InferModelsSearchEntry{{Name: "Parallel", Provider: "parallel", Tier: sidecar.ModelTierNotPrivate}}
	listing.TiersOff = []sidecar.ModelTier{sidecar.ModelTierNotPrivate}
	printed := strings.Join(urModelsListingLines(listing), "\n") + "\n"
	for _, want := range []string{
		"local-gemma-4-e4b-off  " + sidecar.ModelTierEnterprise.Words() + "  local",
		"chutes-qwen3.8-27b-tee-high  " + sidecar.ModelTierLight.Words() + "  AP",
		"web search  Parallel  " + sidecar.ModelTierNotPrivate.Words() + "\n",
		"1 tier is off (" + sidecar.ModelTierNotPrivate.Words() + ")",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("the list lacks %q:\n%s", want, printed)
		}
	}
	if line := printed[strings.Index(printed, "engy-glm-5.2-high"):]; strings.Contains(line[:strings.Index(line, "\n")], sidecar.ModelTierNotPrivate.Words()) {
		t.Errorf("ur worked a tier out: %s", line)
	}

	entry := func(id string, tier sidecar.ModelTier, refused sidecar.ComputeModelRule) *sidecar.InferPickerRow {
		return &sidecar.InferPickerRow{Id: id, Name: id, Group: "Elsewhere", Tier: tier, Worker: &sidecar.InferModelsEntry{Name: id, Signed: true, RefusedBy: refused}}
	}
	view := &sidecar.InferPicker{Title: "Chat", Pick: "picked", Rows: []*sidecar.InferPickerRow{
		entry("low", sidecar.ModelTierNotPrivate, ""), entry("off", sidecar.ModelTierLight, sidecar.ComputeModelRuleTier),
		entry("picked", sidecar.ModelTierLight, sidecar.ComputeModelRuleTier), entry("high", sidecar.ModelTierEnterprise, ""),
	}}
	names := []string{}
	for _, row := range urPickerRows(view) {
		names = append(names, row.Id)
	}
	if !slices.Equal(names, []string{"high", "picked", "low"}) {
		t.Errorf("the rows are %v", names)
	}
	for _, row := range view.Rows {
		row.Tier, row.Worker.RefusedBy = "", ""
	}
	if rows := urPickerRows(view); rows[0].Id != "low" || urPickerGroup(rows[0]) != "Elsewhere" {
		t.Error("an older daemon's rows moved")
	}

	card := &sidecar.EnclaveSummary{Name: "studio", Label: "AP", Tier: sidecar.ModelTierLight, TierOff: true}
	if lines := strings.Join(urEnclaveSummaryLines(card), "\n"); !strings.Contains(lines, "label AP, "+sidecar.ModelTierLight.Words()+" (this tier is off, so it gets no new work)") {
		t.Errorf("the enclave is %s", lines)
	}
}
