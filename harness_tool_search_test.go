//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The search tools as a test scripts them: the result a search answers, the env and arguments it was called with, and
// the hits a session opens.
type harnessTestSearch struct {
	result *SearchToolResult
	// called inside Search with the env, as SearchTools runs the env's taint, fence and admit
	during func(env *SearchToolEnv) error

	stateLock sync.Mutex
	envs      []*SearchToolEnv
	args      []*SearchToolArgs
	// hits by session and id
	sessionHits map[Id]map[string]*SearchHitRef
}

func (self *harnessTestSearch) Search(ctx context.Context, env *SearchToolEnv, args *SearchToolArgs) (*SearchToolResult, error) {
	self.stateLock.Lock()
	self.envs = append(self.envs, env)
	copied := *args
	self.args = append(self.args, &copied)
	during := self.during
	self.stateLock.Unlock()
	if during != nil {
		if err := during(env); err != nil {
			return nil, err
		}
	}
	return self.result, nil
}

func (self *harnessTestSearch) OpenHit(session Id, hitId string) (*SearchHitRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ref, ok := self.sessionHits[session][hitId]
	if !ok {
		return nil, ErrSearchHitUnknown
	}
	return ref, nil
}

// The Harness's search answers SearchTools.Search's result as MCP's search tool does: the same arguments, decoded from
// the same JSON into SearchToolArgs and passed whole; the same data, the result whole in the envelope's data; the
// envelope's source search and its trust member where the result shows a member's data; the env's session the run's
// own, its fence MCP's markers, its taint the run's, write-ahead, and its admit the guard on each hit's whole path.
func TestHarnessSearchMatchesMcpResults(t *testing.T) {
	network := newHarnessTestNetwork()
	mailboxId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_MAILBOX)
	repoId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	want := &SearchToolResult{
		Hits: []*SearchToolHit{{HitId: "h1", RepoId: repoId.String(), Network: testNetworkId.String(), Doc: SearchToolDoc{Type: "file", Key: "00"},
			Version: 3, Match: "confirmed", By: "text", Partition: "current", Trust: "member", Source: "index", Snippet: "the plan",
			Open: &SearchToolOpen{Tool: "evs_read", Arguments: map[string]any{"repo": repoId.String(), "path": "plan.md", "version": float64(3)}}}},
		Coverage: []*SearchToolCoverage{{RepoId: repoId.String(), State: "searched"}},
		Counts:   SearchToolCounts{Confirmed: 1, Repos: 1},
		Status:   SearchToolStatus{Complete: true, Trust: "member"},
	}
	search := &harnessTestSearch{result: want}
	network.search = search
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	arguments := `{"query":"plan","repos":["` + repoId.String() + `"],"filters":{"path_prefix":"docs/","kind":["file"]},"group_by":"none","limit":5,"wait_ms":100}`
	result, err := world.call(t, HarnessToolSearch, arguments)
	if err != nil {
		t.Fatal(err)
	}
	mcpArgs := &SearchToolArgs{}
	if err := json.Unmarshal([]byte(arguments), mcpArgs); err != nil {
		t.Fatal(err)
	}
	gotArgs, _ := json.Marshal(search.args[0])
	wantArgs, _ := json.Marshal(mcpArgs)
	if string(gotArgs) != string(wantArgs) {
		t.Fatalf("the arguments: %s, MCP's %s", gotArgs, wantArgs)
	}
	envelope := harnessDesignTestEnvelope(t, result, nil)
	wantData, _ := json.Marshal(want)
	if string(envelope.Data) != string(wantData) || envelope.Source != "search" || envelope.Trust != harnessDesignTrustMember ||
		result.Trust != HarnessToolTrusted || world.run.Tainted() {
		t.Fatalf("the envelope: %+v\n data %s\n want %s", envelope, envelope.Data, wantData)
	}
	env := search.envs[0]
	if env.Session != world.run.Id() || env.Fence("x") != HarnessUntrustedBegin+"\nx\n"+HarnessUntrustedEnd {
		t.Fatalf("the env's session %s, fence %q", env.Session, env.Fence("x"))
	}
	if env.Admit(mailboxId, "vault/ab/entry") || env.Admit(mailboxId, "vault") || !env.Admit(repoId, "docs/plan.md") {
		t.Fatalf("the env's admit does not hold the guard")
	}

	// include: the env's taint lands, fsynced, before the search keeps untrusted text, and the result is untrusted
	search.during = func(env *SearchToolEnv) error {
		if err := env.Taint(context.Background()); err != nil {
			return err
		}
		if !world.run.Tainted() {
			return errors.New("the taint had not landed")
		}
		env.Fence("an outsider's words")
		return nil
	}
	tainted := *want
	tainted.Status.Tainted, tainted.Status.Trust = true, "untrusted"
	search.result = &tainted
	result, err = world.call(t, HarnessToolSearch, `{"query":"plan","untrusted":"include"}`)
	if err != nil {
		t.Fatal(err)
	}
	if envelope := harnessDesignTestEnvelope(t, result, nil); envelope.Trust != harnessDesignTrustUntrusted || result.Trust != HarnessToolUntrusted || !world.run.Tainted() {
		t.Fatalf("an include: %+v", envelope)
	}
}

// The guard runs on a search's named repos and path_prefix before the search does, and §8's read on each: a mailbox's
// vault/ prefix and a secret repo are refused, and a repo the sidecar may not read is refused, none reaching the
// engine; an argument outside SearchToolArgs is refused with constant text.
func TestHarnessSearchGuardsNamedRepos(t *testing.T) {
	network := newHarnessTestNetwork()
	mailboxId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_MAILBOX)
	secretId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_SECRET)
	closedId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.refused[protocol.AclAction_ACL_ACTION_READ] = map[Id]bool{closedId: true}
	search := &harnessTestSearch{result: &SearchToolResult{}}
	network.search = search
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	for _, test := range []struct {
		args string
		row  string
	}{
		{args: `{"query":"x","repos":["` + mailboxId.String() + `"],"filters":{"path_prefix":"vault/"}}`, row: harnessGuardRowMailboxVault},
		{args: `{"query":"x","repos":["` + secretId.String() + `"]}`, row: harnessGuardRowSecret},
	} {
		_, err := world.call(t, HarnessToolSearch, test.args)
		if row := harnessDesignTestRow(t, err); row != test.row {
			t.Fatalf("%s: row %q", test.args, row)
		}
	}
	if _, err := world.call(t, HarnessToolSearch, `{"query":"x","repos":["`+closedId.String()+`"]}`); !errors.Is(err, errHarnessDesignNotAllowed) {
		t.Fatalf("an unreadable repo: %v", err)
	}
	if _, err := world.call(t, HarnessToolSearch, `{"query":"x","network":"`+testNetworkId.String()+`"}`); !errors.Is(err, errHarnessSearchArguments) ||
		strings.Contains(err.Error(), testNetworkId.String()) {
		t.Fatalf("an unknown argument: %v", err)
	}
	if len(search.envs) != 0 {
		t.Fatalf("a refused search reached the engine")
	}
}

// A document id that the envelope's check takes for a token is left out of its hit, grouped or not, and the answer is
// delivered: the hit still opens, and an id the check passes stays. A token anywhere else refuses the answer as ever.
func TestHarnessSearchLeavesOutDocumentIdsReadAsTokens(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	const key = "9f2c4b7e1d6a8053c4e7b19d02f6a83e"
	network.secret = `"key":"` + key + `"`
	hit := func(id string, key string) *SearchToolHit {
		return &SearchToolHit{HitId: id, RepoId: repoId.String(), Doc: SearchToolDoc{Type: "file", Key: key}, Match: "confirmed", Snippet: "the quay opens at dawn",
			Open: &SearchToolOpen{Tool: HarnessToolEvsRead, Arguments: map[string]any{"path": "harbor.txt"}}}
	}
	search := &harnessTestSearch{result: &SearchToolResult{Hits: []*SearchToolHit{hit("h1", key), hit("h2", "00")}, Groups: []*SearchToolGroup{{Top: []*SearchToolHit{hit("h3", key)}}}}}
	network.search = search
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	result, err := world.call(t, HarnessToolSearch, `{"query":"quay"}`)
	if err != nil {
		t.Fatalf("a search that found a plain file: %v", err)
	}
	got := &SearchToolResult{}
	harnessDesignTestEnvelope(t, result, got)
	if len(got.Hits) != 2 || len(got.Groups) != 1 || len(got.Groups[0].Top) != 1 {
		t.Fatalf("the answer: %s", result.Text)
	}
	for index, want := range []*SearchToolHit{hit("h1", ""), hit("h2", "00"), hit("h3", "")} {
		shown := append(got.Hits, got.Groups[0].Top...)[index]
		if shown.HitId != want.HitId || shown.Doc != want.Doc || shown.Open == nil || shown.Open.Arguments["path"] != "harbor.txt" {
			t.Errorf("hit %d is %+v, want %+v", index+1, shown, want)
		}
	}

	network.secret = "opens at dawn"
	search.result = &SearchToolResult{Hits: []*SearchToolHit{hit("h4", "00")}}
	if refused, err := world.call(t, HarnessToolSearch, `{"query":"quay"}`); refused != nil || !errors.Is(err, errHarnessDesignSecret) {
		t.Fatalf("an answer that holds a token: %+v, %v", refused, err)
	}
}

// A hit opens only in the run whose search named it: evs_read by a file's hit reads what it names, a hit standing
// with its arguments is refused, and another run's hit id opens nothing.
func TestHarnessSearchHitOpensInItsRunOnly(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	repo.put("plan.md", "the plan", network.identity.SidecarId, &EvsPushProvenance{State: EvsProvenanceUnattributed})
	search := &harnessTestSearch{result: &SearchToolResult{}, sessionHits: map[Id]map[string]*SearchHitRef{}}
	network.search = search
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	search.sessionHits[world.run.Id()] = map[string]*SearchHitRef{"h1": {RepoId: repoId, Path: "plan.md", DocKind: int(IndexDocFile)}}
	result, err := world.call(t, HarnessToolEvsRead, `{"hit":"h1"}`)
	if err != nil {
		t.Fatal(err)
	}
	out := &harnessEvsReadOut{}
	harnessDesignTestEnvelope(t, result, out)
	if out.Content != "the plan" || out.Path != "plan.md" {
		t.Fatalf("the hit's file: %+v", out)
	}
	if _, err := world.call(t, HarnessToolEvsRead, `{"hit":"h1","path":"plan.md"}`); !errors.Is(err, errHarnessHitAlone) {
		t.Fatalf("a hit with its arguments: %v", err)
	}
	other, err := NewHarnessRun(context.Background(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: world.runs})
	if err != nil {
		t.Fatal(err)
	}
	world.run = other
	if _, err := world.call(t, HarnessToolEvsRead, `{"hit":"h1"}`); !errors.Is(err, errHarnessHitUnknown) {
		t.Fatalf("another run's hit: %v", err)
	}
}

// A network that reads the person's sign_in_mail switch, as the Sidecar's does (harnessSignInMailNetwork).
type harnessSignInTestNetwork struct {
	*harnessTestNetwork
	signInMail HarnessSignInMail
}

func (self *harnessSignInTestNetwork) SignInMail(ctx context.Context) HarnessSignInMail {
	return self.signInMail
}

// QD-1617 in the Harness, over the search tools themselves: a hit that shows sign-in mail is withheld as mail_list
// withholds a listing, its code nowhere in the result, unless the network reads the person's sign_in_mail as allow,
// whatever the run's model; a network that reads no switch withholds; other mail is the same either way.
func TestHarnessSearchWithholdsSignInMail(t *testing.T) {
	search := newTestSignInSearch(t, false)
	notes := map[bool]string{}
	for _, c := range []struct {
		reads      bool
		signInMail HarnessSignInMail
		whole      bool
	}{
		{},
		{reads: true, signInMail: HarnessSignInMailWithhold},
		{reads: true, signInMail: HarnessSignInMailAllow, whole: true},
	} {
		inner := newHarnessTestNetwork()
		inner.search = search.tools
		// the guard admits a mailbox's m/ to a search, as it judges every hit
		inner.repoKinds[search.repoId] = protocol.RepoKind_REPO_KIND_MAILBOX
		var network harnessDesignNetwork = inner
		if c.reads {
			network = &harnessSignInTestNetwork{harnessTestNetwork: inner, signInMail: c.signInMail}
		}
		harnessWorld := newHarnessTestWorld(t, nil, harnessDesignTestSpecs(), &HarnessArgs{Network: network})
		run, err := NewHarnessRun(context.Background(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: harnessWorld.runs})
		if err != nil {
			t.Fatal(err)
		}
		world := &harnessDesignTestWorld{harnessTestWorld: harnessWorld, network: inner, run: run}
		result, err := world.call(t, HarnessToolSearch, `{"query":"lisbon"}`)
		if err != nil {
			t.Fatal(err)
		}
		out := &SearchToolResult{}
		harnessDesignTestEnvelope(t, result, out)
		hits := testSignInHits(out)
		code, link, note := hits[search.codeKey], hits[search.linkKey], hits[search.noteKey]
		if len(out.Hits) != 3 || code == nil || link == nil || note == nil {
			t.Fatalf("switch %q: %s", c.signInMail, result.Text)
		}
		withheld := code.Snippet == "a sign-in code from accounts.example (withheld)" && link.Snippet == "a sign-in link from shop.example (withheld)" &&
			code.Fields["subject"] == "[withheld] is your Example verification code"
		if withheld == c.whole || search.shows(t, result.Text) != c.whole || run.Tainted() {
			t.Fatalf("switch %q: %s", c.signInMail, result.Text)
		}
		shown, _ := json.Marshal(map[string]any{"snippet": note.Snippet, "fields": note.Fields})
		notes[c.whole] = string(shown)
	}
	if notes[false] != notes[true] {
		t.Fatalf("other mail differs: %s against %s", notes[false], notes[true])
	}
}

// A network whose secret check is the product's own.
type harnessScreenedTestNetwork struct {
	*harnessTestNetwork
	matcher *SecretMatcher
}

func (self *harnessScreenedTestNetwork) SecretMatcher() (func(text []byte) bool, error) {
	return self.matcher.Matches, nil
}

// The Harness's search answers though the check of a tool's whole result takes most document ids for a secret's value:
// it refused every search that found such a document. A hit leaves out such an id and keeps every other, and still
// opens by its hit id. A credential in a hit's text is withheld as ever (ATTACH-12).
func TestHarnessSearchLeavesOutDocumentIdsReadAsSecrets(t *testing.T) {
	for _, outside := range []bool{false, true} {
		search := newTestSignInSearch(t, outside)
		inner := newHarnessTestNetwork()
		inner.search = search.tools
		inner.repoKinds[search.repoId] = protocol.RepoKind_REPO_KIND_MAILBOX
		matcher := NewSecretMatcher(nil, nil)
		network := &harnessScreenedTestNetwork{harnessTestNetwork: inner, matcher: matcher}
		harnessWorld := newHarnessTestWorld(t, nil, harnessDesignTestSpecs(), &HarnessArgs{Network: network})
		run, err := NewHarnessRun(context.Background(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: harnessWorld.runs})
		if err != nil {
			t.Fatal(err)
		}
		world := &harnessDesignTestWorld{harnessTestWorld: harnessWorld, network: inner, run: run}
		want, left := []string{}, 0
		for _, key := range []string{search.codeKey, search.linkKey, search.noteKey} {
			if matcher.Matches([]byte(`"key":"` + key + `"`)) {
				key = ""
				left += 1
			}
			want = append(want, key)
		}
		if left == 0 {
			t.Fatal("the check no longer takes a document id for a secret, so this test shows nothing")
		}
		slices.Sort(want)
		const arguments = `{"query":"lisbon","untrusted":"include"}`
		result, err := world.call(t, HarnessToolSearch, arguments)
		if err != nil {
			t.Fatalf("outside mail %t: %v", outside, err)
		}
		out := &SearchToolResult{}
		harnessDesignTestEnvelope(t, result, out)
		keys := []string{}
		for _, hit := range out.Hits {
			keys = append(keys, hit.Doc.Key)
			if hit.HitId == "" || hit.Open == nil {
				t.Errorf("outside mail %t: a hit has the id %q and opens with %+v", outside, hit.HitId, hit.Open)
			}
		}
		slices.Sort(keys)
		if !slices.Equal(keys, want) {
			t.Errorf("outside mail %t: the hits name the documents %q, want %q", outside, keys, want)
		}
		const credential = "ferry from Lisbon"
		if !strings.Contains(result.Text, credential) {
			t.Errorf("outside mail %t: the note's words are missing, so the next check shows nothing", outside)
		}
		network.matcher = NewSecretMatcher([][]byte{[]byte(credential)}, nil)
		screened, err := world.call(t, HarnessToolSearch, arguments)
		if err != nil {
			t.Fatalf("outside mail %t: a note that holds a credential: %v", outside, err)
		}
		withheld := &SearchToolResult{}
		harnessDesignTestEnvelope(t, screened, withheld)
		if len(withheld.Hits) != len(out.Hits) || strings.Contains(screened.Text+string(screened.Details), credential) {
			t.Errorf("outside mail %t: the search shows a credential, or loses a hit for it: %s", outside, screened.Text)
		}
	}
}

// mail_read's withholding is the same for a message a search hit names as for one its id names: a sign-in message
// opened by its hit is withheld unless the person allows it.
func TestHarnessMailReadByHitWithholdsSignInMail(t *testing.T) {
	for _, allow := range []bool{false, true} {
		mail := newTestHarnessMail(t, nil)
		if allow {
			mail.tools.signInMail = func(ctx context.Context) HarnessSignInMail { return HarnessSignInMailAllow }
		}
		mail.deposit(testMailIngestMessage("482913 is your verification code", "Your verification code is 482913."))
		run := newTestHarnessMailRun()
		id := testHarnessMailListed(t, mustHarnessMail(t)(mail.tools.List(context.Background(), run.env, []byte(`{}`)))).Messages[0].Id
		month, messageId, err := harnessMailParseId(id)
		if err != nil {
			t.Fatal(err)
		}
		run.env.OpenHit = func(hitId string) (*SearchHitRef, error) {
			if hitId != "h1" {
				return nil, errHarnessHitUnknown
			}
			return &SearchHitRef{RepoId: mail.mailboxId, Path: MailMessagePath(month, messageId), DocKind: int(IndexDocMail)}, nil
		}
		byHit := mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"hit":"h1"}`)))
		byId := mustHarnessMail(t)(mail.tools.Read(context.Background(), run.env, []byte(`{"id":"`+id+`"}`)))
		for _, read := range []*HarnessToolResult{byHit, byId} {
			if strings.Contains(read.Text, "482913") != allow || testHarnessMailRead(t, read).SignIn != string(MailSignInCode) {
				t.Errorf("allow %v: %s", allow, read.Text)
			}
		}
	}
}
