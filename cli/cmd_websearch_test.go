package cli

// ur web-search (cmd_websearch.go; SRCH-M13-11): the daemon's asks put to the person on /dev/tty once, search:parallel
// acknowledged by CTRUST's flow before the search is asked again; refused without a terminal, and shown nothing where
// the daemon answers a refusal, as under a harness; personal data confirmed on /dev/tty and sent confirmed; --json and
// text printed as the daemon made them. On stand-ins of the daemon's methods: the disclosure stand over a real registry
// built from the root's fixture line, and a web_search stand that answers as the root's method does.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A web_search stand: an ask while search:parallel is not acknowledged in the disclosure stand, one while the terms
// stand, where it has one, recorded no acceptance, an ask for personal data no confirmed call confirmed, else the output it is given; or the refusal it is given.
type testUrWebSearchStand struct {
	disclosures *testUrDisclosureStand
	terms       *testUrComputeTermsStand
	output      string
	refusal     error

	stateLock sync.Mutex
	params    []*sidecar.DaemonWebSearchParams
	confirmed []bool
}

func (self *testUrWebSearchStand) method() *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{
		Name: sidecar.DaemonMethodWebSearch,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonWebSearchParams{}
			decoder := json.NewDecoder(bytes.NewReader(call.Params))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			self.params = append(self.params, params)
			self.confirmed = append(self.confirmed, call.Confirmed)
			refusal := self.refusal
			self.stateLock.Unlock()
			if refusal != nil {
				return nil, refusal
			}
			acknowledged := func() uint32 {
				self.disclosures.stateLock.Lock()
				defer self.disclosures.stateLock.Unlock()
				return self.disclosures.acknowledged["search:parallel"]
			}()
			if acknowledged < 1 {
				return &sidecar.DaemonWebSearchReply{Ask: &sidecar.DaemonWebSearchAsk{Code: sidecar.DaemonWebSearchAskDisclosure,
					DisclosureId: "search:parallel", DisclosureVersion: 1, Summary: "Parallel reads this search"}}, nil
			}
			if self.terms != nil {
				if calls, _, _ := self.terms.recorded(); !slices.Contains(calls, sidecar.DaemonMethodComputeTermsAccept) {
					return &sidecar.DaemonWebSearchReply{Ask: &sidecar.DaemonWebSearchAsk{Code: sidecar.DaemonWebSearchAskTerms, TermsVersion: 3}}, nil
				}
			}
			if strings.Contains(strings.Join(params.Queries, " "), "@") && !(params.PersonalConfirmed && call.Confirmed) {
				return &sidecar.DaemonWebSearchReply{Ask: &sidecar.DaemonWebSearchAsk{Code: sidecar.DaemonWebSearchAskPersonalData,
					Kinds: []string{"an email address"}, Engines: []string{"Brave", "Parallel"}}}, nil
			}
			return &sidecar.DaemonWebSearchReply{Output: self.output, Results: 2, PriceNanoUsd: 12_000_000}, nil
		},
	}
}

func (self *testUrWebSearchStand) recorded() ([]*sidecar.DaemonWebSearchParams, []bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.params), slices.Clone(self.confirmed)
}

// A ur over a daemon serving the disclosure stand's methods and web's, with no terminal.
func testUrWebSearchCli(t *testing.T, web *testUrWebSearchStand) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := append(web.disclosures.methods(), web.method())
		if web.terms != nil {
			methods = append(methods, web.terms.methods()...)
		}
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.getenv = func(name string) string { return "" }
	return cli, stdout, stderr
}

// A stand over the fixture policy, search:parallel unacknowledged.
func newTestUrWebSearchStand(t *testing.T, output string) *testUrWebSearchStand {
	t.Helper()
	return &testUrWebSearchStand{disclosures: newTestUrDisclosureStand(t, &testUrDisclosureSource{policy: testUrDisclosurePolicy(t)}), output: output}
}

// A first search at a terminal shows search:parallel's whole text on /dev/tty, and "I understand" acknowledges it by
// CTRUST's Confirm method before the search is asked again; the output prints as the daemon made it, the queries,
// objective and mode as given, under the network named.
func TestUrWebSearchAcknowledgesOnTty(t *testing.T) {
	web := newTestUrWebSearchStand(t, "[1] One — https://one.search.example/a\nfirst excerpt\n")
	cli, stdout, stderr := testUrWebSearchCli(t, web)
	tty := &testTty{lines: []string{"I understand"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	code := cli.main(t.Context(), []string{"ur", "web-search", "synthetic keyword query", "second query", "--objective=synthetic objective",
		"--mode=advanced", "--engine=parallel", "--network=acme"})
	if code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != web.output {
		t.Errorf("stdout %q", stdout.String())
	}
	if !strings.Contains(tty.written.String(), "search:parallel · version 1") || !strings.Contains(tty.written.String(), "I understand") {
		t.Errorf("the terminal was shown %q", tty.written.String())
	}
	calls, _, confirmed := web.disclosures.recorded()
	if !slices.Contains(calls, sidecar.DaemonMethodComputeDisclosureAck) || !confirmed[slices.Index(calls, sidecar.DaemonMethodComputeDisclosureAck)] {
		t.Fatalf("the acknowledgment %v %v", calls, confirmed)
	}
	params, searchConfirmed := web.recorded()
	if len(params) != 2 || searchConfirmed[0] || searchConfirmed[1] {
		t.Fatalf("the searches %+v %v", params, searchConfirmed)
	}
	want := &sidecar.DaemonWebSearchParams{Network: "acme", Objective: "synthetic objective", Queries: []string{"synthetic keyword query", "second query"}, Mode: "advanced", Engine: "parallel"}
	for _, sent := range params {
		if sent.Network != want.Network || sent.Objective != want.Objective || !slices.Equal(sent.Queries, want.Queries) || sent.Mode != want.Mode || sent.Engine != want.Engine ||
			sent.Format != "" || sent.PersonalConfirmed {
			t.Errorf("the params %+v", sent)
		}
	}

	// anything but "I understand" acknowledges nothing and searches nothing more
	web = newTestUrWebSearchStand(t, "unused\n")
	cli, stdout, stderr = testUrWebSearchCli(t, web)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"not now"}}, nil }
	if code := cli.main(t.Context(), []string{"ur", "web-search", "synthetic keyword query"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "not acknowledged") || stdout.Len() != 0 {
		t.Fatalf("not now: exit %d %q %q", code, stdout.String(), stderr.String())
	}
	if params, _ := web.recorded(); len(params) != 1 {
		t.Fatalf("searches after not now: %d", len(params))
	}
}

// Without a terminal, a first search answers disclosure_required naming ur disclosures ack search:parallel, and
// nothing is acknowledged or searched again.
func TestUrWebSearchDisclosureWithoutTerminal(t *testing.T) {
	web := newTestUrWebSearchStand(t, "unused\n")
	cli, stdout, stderr := testUrWebSearchCli(t, web)
	if code := cli.main(t.Context(), []string{"ur", "web-search", "synthetic keyword query"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "disclosure_required") || !strings.Contains(stderr.String(), "ur disclosures ack search:parallel") {
		t.Errorf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
	if calls, _, _ := web.disclosures.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeDisclosureAck) {
		t.Fatalf("acknowledged without a terminal: %v", calls)
	}
}

// A search of a network that hasn't accepted the terms published now shows them on /dev/tty, and goes only once the
// person said yes, by the Confirm method with the version shown; the results alone are on stdout. A no, and no terminal,
// accept nothing and search nothing more, and without a terminal, or for a person who may not accept them, the refusal says who
// accepts the terms where.
func TestUrWebSearchAsksForTheTermsOnTty(t *testing.T) {
	underHarness := urComputeUnderHarness
	urComputeUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return false }
	t.Cleanup(func() { urComputeUnderHarness = underHarness })
	for label, test := range map[string]struct {
		lines    []string
		member   bool
		accepts  bool
		searches int
		says     string
	}{
		"yes":         {lines: []string{"yes"}, accepts: true, searches: 2},
		"no":          {lines: []string{"no"}, searches: 1, says: "not accepted: nothing was recorded"},
		"no terminal": {searches: 1, says: "terms_required: this network hasn't accepted version 3"},
		"a member":    {lines: []string{"yes"}, member: true, searches: 1, says: "terms_required: this network hasn't accepted version 3"},
	} {
		web := newTestUrWebSearchStand(t, "[1] One — https://one.search.example/a\n")
		web.disclosures.acknowledged = map[string]uint32{"search:parallel": 1}
		web.terms = newTestUrComputeTermsStand(!test.member)
		cli, stdout, stderr := testUrWebSearchCli(t, web)
		tty := &testTty{lines: test.lines}
		cli.openTty = func() (urTty, error) {
			if test.lines == nil {
				return nil, errUrNoTty
			}
			return tty, nil
		}
		code := cli.main(t.Context(), []string{"ur", "web-search", "synthetic keyword query"})
		calls, confirmed, _ := web.terms.recorded()
		accept := slices.Index(calls, sidecar.DaemonMethodComputeTermsAccept)
		if (code == urExitOk) != test.accepts || (0 <= accept) != test.accepts || test.accepts && !confirmed[accept] {
			t.Fatalf("%s: exit %d, the terms' calls %v %v: %s", label, code, calls, confirmed, stderr.String())
		}
		if test.lines != nil && !test.member && !strings.Contains(tty.written.String(), "Searches run under Parallel's terms.") {
			t.Errorf("%s: the terminal was shown %q", label, tty.written.String())
		}
		if searches, _ := web.recorded(); len(searches) != test.searches {
			t.Errorf("%s: asked for %d searches, want %d", label, len(searches), test.searches)
		}
		output := ""
		if test.accepts {
			output = web.output
		}
		if stdout.String() != output || !strings.Contains(stderr.String(), test.says) {
			t.Errorf("%s: stdout %q, stderr %q", label, stdout.String(), stderr.String())
		}
	}
}

// Where the daemon answers a refusal, as it does under a harness (websearch_daemon.go), ur shows nothing on /dev/tty
// and prints the refusal, which names ur disclosures.
func TestUrWebSearchUnderHarnessShowsNothing(t *testing.T) {
	web := newTestUrWebSearchStand(t, "unused\n")
	web.refusal = errors.New("disclosure_required: search:parallel version 1 is not acknowledged (Parallel reads this search); " +
		"the person acknowledges it in the app's settings, or with ur disclosures ack search:parallel")
	cli, stdout, stderr := testUrWebSearchCli(t, web)
	asked := false
	cli.openTty = func() (urTty, error) { asked = true; return &testTty{lines: []string{"I understand"}}, nil }
	if code := cli.main(t.Context(), []string{"ur", "web-search", "synthetic keyword query"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if asked || stdout.Len() != 0 || !strings.Contains(stderr.String(), "ur disclosures ack search:parallel") {
		t.Fatalf("asked %t, stdout %q, stderr %q", asked, stdout.String(), stderr.String())
	}
}

// Personal data at a terminal: the search and what it holds shown on /dev/tty, and on yes the search is sent again
// confirmed, saying the person confirmed it; anything else sends nothing, and no terminal refuses.
func TestUrWebSearchPersonalOnTty(t *testing.T) {
	web := newTestUrWebSearchStand(t, "[1] One — https://one.search.example/a\n")
	web.disclosures.acknowledged = map[string]uint32{"search:parallel": 1}
	cli, stdout, stderr := testUrWebSearchCli(t, web)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "web-search", "builder@example.com newsletter"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != web.output || !strings.Contains(tty.written.String(), "an email address, and leaves for Brave or Parallel in plaintext") ||
		!strings.Contains(tty.written.String(), "builder@example.com newsletter") {
		t.Fatalf("stdout %q, the terminal %q", stdout.String(), tty.written.String())
	}
	params, confirmed := web.recorded()
	if len(params) != 2 || params[0].PersonalConfirmed || confirmed[0] || !params[1].PersonalConfirmed || !confirmed[1] {
		t.Fatalf("the searches %+v %v", params, confirmed)
	}

	for _, answer := range []string{"no", ""} {
		web = newTestUrWebSearchStand(t, "unused\n")
		web.disclosures.acknowledged = map[string]uint32{"search:parallel": 1}
		cli, stdout, stderr = testUrWebSearchCli(t, web)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		if code := cli.main(t.Context(), []string{"ur", "web-search", "builder@example.com newsletter"}); code != urExitFailed ||
			!strings.Contains(stderr.String(), "query_refused") || stdout.Len() != 0 {
			t.Fatalf("%q: exit %d %q %q", answer, code, stdout.String(), stderr.String())
		}
		if params, _ := web.recorded(); len(params) != 1 {
			t.Fatalf("%q: searches %d", answer, len(params))
		}
	}
	web = newTestUrWebSearchStand(t, "unused\n")
	web.disclosures.acknowledged = map[string]uint32{"search:parallel": 1}
	cli, _, stderr = testUrWebSearchCli(t, web)
	if code := cli.main(t.Context(), []string{"ur", "web-search", "builder@example.com newsletter"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "only a person at a terminal can confirm") {
		t.Fatalf("no terminal: exit %d %q", code, stderr.String())
	}
}

// --json asks the daemon for the details' form and prints its bytes as they are.
func TestUrWebSearchJson(t *testing.T) {
	output := `{"kind":"web_search","keep":false,"queries":["synthetic keyword query"],"mode":"fast","results":[{"title":"One","url":"https://one.search.example/a","site":"one.search.example"}],"price_nano_usd":12000000}` + "\n"
	web := newTestUrWebSearchStand(t, output)
	web.disclosures.acknowledged = map[string]uint32{"search:parallel": 1}
	cli, stdout, stderr := testUrWebSearchCli(t, web)
	if code := cli.main(t.Context(), []string{"ur", "web-search", "synthetic keyword query", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != output {
		t.Errorf("stdout %q", stdout.String())
	}
	if params, _ := web.recorded(); len(params) != 1 || params[0].Format != sidecar.DaemonWebSearchFormatJson {
		t.Fatalf("the params %+v", params)
	}
}

// The command is web-search beside the index search's search, and the method is registered only on a daemon that hosts
// Sidecars.
func TestUrWebSearchRegistered(t *testing.T) {
	if urCommands["web-search"] == nil || urCommands["search"] == nil || urCommands["web-search"] == urCommands["search"] {
		t.Fatal("ur web-search and ur search are not two commands")
	}
	if !strings.Contains(urCommands["search"].usage, "ur search <query>") || strings.Contains(urCommands["search"].usage, "--objective") {
		t.Error("ur search is no longer the index search")
	}
	if methods := urWebSearchMethods(&urDaemonNetwork{}); len(methods) != 1 || methods[0].Name != sidecar.DaemonMethodWebSearch || methods[0].Confirm {
		t.Fatalf("the methods %+v", methods)
	}
	if methods := urWebSearchMethods(nil); len(methods) != 0 {
		t.Fatalf("a target hosting no Sidecars got %+v", methods)
	}
}
