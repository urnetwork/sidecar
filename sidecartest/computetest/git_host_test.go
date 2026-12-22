//go:build !js

package computetest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The people and the repository most of these tests share.
const (
	testGitDana   = "dana"
	testGitMarc   = "marc"
	testGitReader = "rita"
	testGitApp    = "acme/app"
)

// A host with acme, its owner dana, and marc and rita, who may write to acme/app and read it.
func newTestGitHost(t *testing.T, args *FakeGitHostArgs) *FakeGitHost {
	t.Helper()
	host, err := NewFakeGitHost(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	for _, account := range []*FakeGitAccountArgs{
		{Login: testGitDana, Name: "Dana Example"},
		{Login: testGitMarc, Name: "Marc Example"},
		{Login: testGitReader},
		{Login: "stranger"},
		{Login: "dependabot", Bot: true},
		{Login: "acme", Organization: true, Owners: []string{testGitDana}},
	} {
		if err := host.AddAccount(account); err != nil {
			t.Fatal(err)
		}
	}
	return host
}

// Adds acme/app with files, private or public.
func addTestGitApp(t *testing.T, host *FakeGitHost, args *FakeGitRepositoryArgs) {
	t.Helper()
	copied := *args
	copied.Owner, copied.Name = "acme", "app"
	if copied.Files == nil {
		copied.Files = map[string]string{"README.md": "# app\n", "main.go": "package main\n\nfunc main() {}\n"}
	}
	copied.Collaborators = map[string]FakeGitRole{testGitMarc: FakeGitRoleWrite, testGitReader: FakeGitRoleRead, "dependabot": FakeGitRoleWrite}
	if err := host.AddRepository(t.Context(), &copied); err != nil {
		t.Fatal(err)
	}
}

func addTestGitToken(t *testing.T, host *FakeGitHost, args *FakeGitTokenArgs) string {
	t.Helper()
	token, err := host.AddToken(args)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// The machine's git client with one token and its own home.
type testGitClient struct {
	t    *testing.T
	host *FakeGitHost
	home string
	env  []string
}

func newTestGitClient(t *testing.T, host *FakeGitHost, token string) *testGitClient {
	t.Helper()
	home := t.TempDir()
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LC_ALL=C"}, host.ClientEnv(token)...)
	for _, who := range []string{"AUTHOR", "COMMITTER"} {
		env = append(env, "GIT_"+who+"_NAME=Dana Example", "GIT_"+who+"_EMAIL=dana@users.example", "GIT_"+who+"_DATE=1767225600 +0000")
	}
	return &testGitClient{t: t, host: host, home: home, env: env}
}

// Runs git in dir, a folder of the client's home, and answers what it said and how it ended.
func (self *testGitClient) try(dir string, args ...string) (string, error) {
	self.t.Helper()
	command := exec.CommandContext(self.t.Context(), "git", args...)
	command.Dir = filepath.Join(self.home, dir)
	command.Env = self.env
	out, err := command.CombinedOutput()
	return string(out), err
}

func (self *testGitClient) git(dir string, args ...string) string {
	self.t.Helper()
	out, err := self.try(dir, args...)
	if err != nil {
		self.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

// Writes files in dir and commits them.
func (self *testGitClient) commit(dir string, message string, files map[string]string) string {
	self.t.Helper()
	for name, body := range files {
		file := filepath.Join(self.home, dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(body), 0o644)); err != nil {
			self.t.Fatal(err)
		}
	}
	self.git(dir, "add", "--all")
	self.git(dir, "commit", "--quiet", "--message="+message)
	return self.git(dir, "rev-parse", "HEAD")
}

// One API call as token, decoded into answer where that isn't nil.
func testGitApi(t *testing.T, host *FakeGitHost, token string, method string, address string, body any, answer any) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, address, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := host.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	read, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body = io.NopCloser(bytes.NewReader(read))
	if answer != nil {
		if err := json.Unmarshal(read, answer); err != nil {
			t.Fatalf("%s %s: %d %s", method, address, response.StatusCode, read)
		}
	}
	return response
}

func testGitHead(t *testing.T, host *FakeGitHost, ref string) string {
	t.Helper()
	commit, err := host.Head(t.Context(), testGitApp, ref)
	if err != nil {
		t.Fatal(err)
	}
	return commit
}

// Holds that the host served nothing it was not scripted for and git did all it was asked.
func checkTestGitHost(t *testing.T, host *FakeGitHost) {
	t.Helper()
	if err := host.Err(); err != nil {
		t.Error(err)
	}
}

// A real git client clones a public repository from either site with no token, pushes a branch with one, and fetches
// what a colleague pushed; the log names every request, the token's owner and the refs moved.
func TestFakeGitHostCloneAndPush(t *testing.T) {
	for _, sha256 := range []bool{false, true} {
		host := newTestGitHost(t, nil)
		addTestGitApp(t, host, &FakeGitRepositoryArgs{Sha256: sha256})
		visitor := newTestGitClient(t, host, "")
		for i, web := range []string{FakeGitHostName, FakeGitGithubWebHost} {
			dir := fmt.Sprintf("clone%d", i)
			visitor.git("", "clone", "--quiet", "https://"+web+"/"+testGitApp+".git", dir)
			if head := visitor.git(dir, "rev-parse", "HEAD"); head != testGitHead(t, host, "main") {
				t.Fatal(web, head)
			}
		}
		if out, err := visitor.try("clone0", "push", "origin", "HEAD:refs/heads/visitor"); err == nil {
			t.Fatal("a push with no token was taken", out)
		}
		token := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Name: "dana's connection", Scopes: []string{"contents:write"}})
		dana := newTestGitClient(t, host, token)
		dana.git("", "clone", "--quiet", host.CloneUrl(testGitApp), "app")
		pushed := dana.commit("app", "Add the date format", map[string]string{"format.go": "package main\n"})
		dana.git("app", "push", "--quiet", "origin", "HEAD:refs/heads/dana/format")
		if testGitHead(t, host, "dana/format") != pushed {
			t.Fatal("the branch is not where it was pushed")
		}
		// a colleague's branch, as they pushed it, reaches a later fetch
		colleagues, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Branch: "marc/fix", Author: testGitMarc, Message: "Fix", Files: map[string]string{"fix.go": "package main\n"}})
		if err != nil {
			t.Fatal(err)
		}
		dana.git("app", "fetch", "--quiet", "origin")
		if fetched := dana.git("app", "rev-parse", "origin/marc/fix"); fetched != colleagues {
			t.Fatal(fetched)
		}
		if author := dana.git("app", "log", "-1", "--format=%an <%ae>", "origin/marc/fix"); author != "Marc Example <marc@users.example>" {
			t.Fatal(author)
		}
		pushes := host.Pushes()
		if len(pushes) != 1 || pushes[0].Ref != "refs/heads/dana/format" || pushes[0].New != pushed || pushes[0].Login != testGitDana ||
			pushes[0].Token != "dana's connection" || pushes[0].Refused != "" || !slices.Equal(pushes[0].Commits, []string{pushed}) {
			t.Fatalf("%+v", pushes)
		}
		writes := host.Writes()
		if len(writes) != 1 || writes[0].Operation != "git.push" || writes[0].Index != pushes[0].Request || writes[0].Repository != testGitApp {
			t.Fatalf("%+v", writes)
		}
		for _, dial := range host.Dials() {
			if dial.By != "proxy" || dial.Refused {
				t.Fatalf("%+v", dial)
			}
		}
		checkTestGitHost(t, host)
	}
}

// The fetches a tool asks for beyond a plain clone: one commit deep, with no blobs, by a commit's id, a tag, a pull
// request's head, and a repository's empty one.
func TestFakeGitHostFetchForms(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	first := testGitHead(t, host, "main")
	for i := range 3 {
		if _, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Message: fmt.Sprint("Change ", i), Files: map[string]string{"count": fmt.Sprint(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(host.Tag(t.Context(), testGitApp, "v1", first, ""), host.Tag(t.Context(), testGitApp, "v2", "main", "The second")); err != nil {
		t.Fatal(err)
	}
	if err := host.AddRepository(t.Context(), &FakeGitRepositoryArgs{Owner: testGitDana, Name: "empty"}); err != nil {
		t.Fatal(err)
	}
	client := newTestGitClient(t, host, "")
	client.git("", "clone", "--quiet", "--depth=1", host.CloneUrl(testGitApp), "shallow")
	if count := client.git("shallow", "rev-list", "--count", "HEAD"); count != "1" {
		t.Fatal(count)
	}
	client.git("", "clone", "--quiet", "--filter=blob:none", host.CloneUrl(testGitApp), "partial")
	if body := client.git("partial", "show", "HEAD:count"); body != "2" {
		t.Fatal(body)
	}
	client.git("", "init", "--quiet", "byid")
	client.git("byid", "fetch", "--quiet", host.CloneUrl(testGitApp), first)
	if fetched := client.git("byid", "rev-parse", "FETCH_HEAD"); fetched != first {
		t.Fatal(fetched)
	}
	client.git("", "clone", "--quiet", "--branch=v2", host.CloneUrl(testGitApp), "tagged")
	if head := client.git("tagged", "rev-parse", "HEAD"); head != testGitHead(t, host, "main") {
		t.Fatal(head)
	}
	// the refs advertised without protocol 2, which the import's own reader asks for
	lines := client.git("tagged", "-c", "protocol.version=0", "ls-remote", "origin")
	for _, line := range []string{first + "\trefs/tags/v1", testGitHead(t, host, "main") + "\trefs/tags/v2^{}", testGitHead(t, host, "main") + "\trefs/heads/main"} {
		if !strings.Contains(lines, line) {
			t.Fatal(line, "\n", lines)
		}
	}
	client.git("", "clone", "--quiet", host.CloneUrl("dana/empty"), "empty")
	checkTestGitHost(t, host)
}

// Who may do what: a private repository isn't there for a stranger, a reader doesn't push, and a token opens only its
// scopes, its repositories and its time.
func TestFakeGitHostAccess(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := newTestGitHost(t, &FakeGitHostArgs{Clock: clock, TokenCheck: func(token string) (string, []string, bool) {
		return testGitDana, []string{"repo"}, token == "issued-elsewhere"
	}})
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Private: true})
	if err := host.AddRepository(t.Context(), &FakeGitRepositoryArgs{Owner: testGitDana, Name: "notes", Private: true, Files: map[string]string{"a.md": "a\n"}}); err != nil {
		t.Fatal(err)
	}
	revoked := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana})
	host.RevokeToken(revoked)
	for _, attempt := range []struct {
		name  string
		token string
		// the words the client prints; empty for a clone or push that works
		clone string
		push  string
	}{
		{name: "none", clone: "terminal prompts disabled"},
		{name: "revoked", token: revoked, clone: "Authentication failed"},
		{name: "stranger", token: addTestGitToken(t, host, &FakeGitTokenArgs{Login: "stranger"}), clone: "not found"},
		{name: "reader", token: addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitReader}), push: "Must have push access"},
		{name: "reads alone", token: addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Scopes: []string{"contents:read"}}), push: "not accessible by personal access token"},
		{name: "another repository", token: addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Repositories: []string{"dana/notes"}}), clone: "not found"},
		{name: "writes", token: addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitMarc, Scopes: []string{"repo"}})},
		{name: "another issuer's", token: "issued-elsewhere"},
	} {
		client := newTestGitClient(t, host, attempt.token)
		out, err := client.try("", "clone", host.CloneUrl(testGitApp), "app")
		if (err == nil) != (attempt.clone == "") || !strings.Contains(out, attempt.clone) {
			t.Fatal(attempt.name, err, out)
		}
		if err != nil {
			continue
		}
		client.commit("app", "Change", map[string]string{"by": attempt.name})
		out, err = client.try("app", "push", "origin", "HEAD:refs/heads/"+strings.ReplaceAll(attempt.name, " ", "-"))
		if (err == nil) != (attempt.push == "") || !strings.Contains(out, attempt.push) {
			t.Fatal(attempt.name, err, out)
		}
	}
	expires := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, ExpiresAt: clock.Now().Add(time.Hour)})
	repository := "https://" + FakeGitGithubApiHost + "/repos/" + testGitApp
	if response := testGitApi(t, host, expires, "GET", repository, nil, nil); response.StatusCode != 200 {
		t.Fatal(response.StatusCode)
	}
	clock.Advance(time.Hour)
	if response := testGitApi(t, host, expires, "GET", repository, nil, nil); response.StatusCode != 401 {
		t.Fatal(response.StatusCode)
	}
	if response := testGitApi(t, host, "", "GET", repository, nil, nil); response.StatusCode != 404 {
		t.Fatal(response.StatusCode)
	}
	checkTestGitHost(t, host)
}

// A push that writes a workflow file needs the token to hold that scope, whichever commit of it does.
func TestFakeGitHostWorkflowScope(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	host.ScriptCi("", "", FakeGitCiAnswer(&FakeGitCiResult{}))
	workflow := map[string]string{".github/workflows/gate.yml": "on: push\njobs:\n  gate:\n    steps: []\n"}
	client := newTestGitClient(t, host, addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Scopes: []string{"contents:write", "pull_requests:write"}}))
	client.git("", "clone", "--quiet", host.CloneUrl(testGitApp), "app")
	client.commit("app", "Add the gate", workflow)
	client.commit("app", "Change something else", map[string]string{"other": "x\n"})
	out, err := client.try("app", "push", "origin", "HEAD:refs/heads/gate")
	if err == nil || !strings.Contains(out, "refusing to allow a Personal Access Token to create or update workflow `.github/workflows/gate.yml` without `workflow` scope") {
		t.Fatal(err, out)
	}
	if pushes := host.Pushes(); len(pushes) != 1 || pushes[0].Refused == "" || len(host.Writes()) != 0 {
		t.Fatalf("%+v", pushes)
	}
	client.env = append(client.env, host.ClientEnv(addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Scopes: []string{"contents:write", "workflows:write"}}))...)
	client.git("app", "push", "--quiet", "origin", "HEAD:refs/heads/gate")
	if _, err := host.AwaitCi(t.Context(), testGitApp, "gate"); err != nil {
		t.Fatal(err)
	}
	checkTestGitHost(t, host)
}

// A protected main takes no push, no rewrite and no deletion, says why as a forge does, and a push of several refs moves
// those it may, or none where it was atomic.
func TestFakeGitHostProtectedPush(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	if err := host.Protect(testGitApp, "main", testGitMarc, &FakeGitProtection{}); !errors.Is(err, ErrFakeGitRefused) {
		t.Fatal("a writer changed the protection:", err)
	}
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequirePullRequest: true, EnforceAdmins: true}); err != nil {
		t.Fatal(err)
	}
	before := testGitHead(t, host, "main")
	client := newTestGitClient(t, host, addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana}))
	client.git("", "clone", "--quiet", host.CloneUrl(testGitApp), "app")
	head := client.commit("app", "Change main", map[string]string{"README.md": "# changed\n"})
	for _, push := range []struct {
		args []string
		says []string
		// where the feature branch ends
		feature string
	}{
		{args: []string{"push", "origin", "HEAD:main"}, says: []string{"GH006: Protected branch update failed for refs/heads/main", "Changes must be made through a pull request.", "protected branch hook declined"}},
		{args: []string{"push", "--atomic", "origin", "HEAD:main", "HEAD:feature"}, says: []string{"atomic transaction failed"}},
		{args: []string{"push", "origin", "HEAD:main", "HEAD:feature"}, says: []string{"protected branch hook declined"}, feature: head},
		{args: []string{"push", "origin", ":main"}, says: []string{"refusing to delete the current branch"}, feature: head},
		{args: []string{"push", "origin", "HEAD:refs/pull/1/head"}, says: []string{"deny updating a hidden ref"}, feature: head},
	} {
		out, err := client.try("app", push.args...)
		if err == nil {
			t.Fatal(push.args, out)
		}
		for _, says := range push.says {
			if !strings.Contains(out, says) {
				t.Fatalf("%v lacks %q:\n%s", push.args, says, out)
			}
		}
		branches, err := host.Branches(t.Context(), testGitApp)
		if err != nil || branches["main"] != before || branches["feature"] != push.feature {
			t.Fatal(push.args, branches, err)
		}
	}
	// unprotected, the same push is taken, and a rewrite is one the log calls forced
	if err := host.Protect(testGitApp, "main", testGitDana, nil); err != nil {
		t.Fatal(err)
	}
	client.git("app", "push", "--quiet", "origin", "HEAD:main")
	client.git("app", "commit", "--quiet", "--amend", "--message=Rewritten")
	if out, err := client.try("app", "push", "origin", "HEAD:main"); err == nil {
		t.Fatal(out)
	}
	client.git("app", "push", "--quiet", "--force", "origin", "HEAD:main")
	pushes := host.Pushes()
	if last := pushes[len(pushes)-1]; !last.Forced || last.Refused != "" || last.Old != head {
		t.Fatalf("%+v", last)
	}
	checkTestGitHost(t, host)
}

// The page a link leads to, robots.txt, and the calls it doesn't serve, which Err names.
func TestFakeGitHostUnscripted(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Description: "An <app>"})
	for address, holds := range map[string]string{
		"https://git.example/acme/app":                          "An &lt;app&gt;",
		"https://api.github.example/robots.txt":                 "Allow: /",
		"https://api.github.example/repos/acme/app?token=known": `"full_name":"acme/app"`,
	} {
		response := testGitApi(t, host, "", "GET", address, nil, nil)
		body, _ := io.ReadAll(response.Body)
		if response.StatusCode != 200 || !strings.Contains(string(body), holds) {
			t.Fatal(address, response.StatusCode, string(body))
		}
	}
	checkTestGitHost(t, host)
	if last := host.Requests()[2]; last.Status != 200 {
		t.Fatalf("%+v", last)
	}
	if !slices.ContainsFunc(host.Requests(), func(request *FakeGitRequest) bool { return request.RawQuery == "token=known" }) {
		t.Fatal("the log lacks a request's query")
	}
	if response := testGitApi(t, host, "", "GET", "https://api.github.example/repos/acme/app/releases", nil, nil); response.StatusCode != http.StatusNotImplemented {
		t.Fatal(response.StatusCode)
	}
	if err := host.Err(); !errors.Is(err, ErrFakeGitUnscripted) || !strings.Contains(err.Error(), "GET https://api.github.example/repos/acme/app/releases") {
		t.Fatal(err)
	}
	if _, err := host.DialContext(t.Context(), "tcp", "elsewhere.example:443"); !errors.Is(err, ErrFakeHostUnserved) {
		t.Fatal(err)
	}
}

// Each fault acts on the requests it names, where it says, and counts them there.
func TestFakeGitHostFaults(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	token := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana})
	arm := func(fault *FakeGitFault) *FakeGitFault {
		armed, err := host.AddFault(fault)
		if err != nil {
			t.Fatal(err)
		}
		return armed
	}
	client := newTestGitClient(t, host, token)
	client.git("", "clone", "--quiet", host.CloneUrl(testGitApp), "app")
	client.commit("app", "Change", map[string]string{"changed": "x\n"})

	refused := arm(&FakeGitFault{Kind: FakeGitFaultRefuse, Operation: "git.push", Status: 503, Message: "Try later", RetryAfter: time.Minute})
	if out, err := client.try("app", "push", "origin", "HEAD:refs/heads/a"); err == nil {
		t.Fatal(out)
	}
	if acted := refused.Acted(); len(acted) != 1 || host.Requests()[acted[0]].Status != 503 || host.Requests()[acted[0]].Applied {
		t.Fatal(acted)
	}
	// a push whose answer is lost moved the ref all the same
	lost := arm(&FakeGitFault{Kind: FakeGitFaultDropAfter, Operation: "git.push"})
	if out, err := client.try("app", "push", "origin", "HEAD:refs/heads/a"); err == nil {
		t.Fatal(out)
	}
	if acted := lost.Acted(); len(acted) != 1 || !host.Requests()[acted[0]].Applied || host.Requests()[acted[0]].Status != 0 {
		t.Fatal(acted)
	}
	testGitHead(t, host, "a")
	// one dropped before it did nothing, however often the client asked again
	dropped := arm(&FakeGitFault{Kind: FakeGitFaultDropBefore, Operation: "git.push", Count: -1})
	if out, err := client.try("app", "push", "origin", "HEAD:refs/heads/b"); err == nil {
		t.Fatal(out)
	}
	dropped.Remove()
	if _, err := host.Head(t.Context(), testGitApp, "b"); dropped.ActedCount() == 0 || err == nil {
		t.Fatal(dropped.ActedCount(), err)
	}
	// a clone cut in its pack fails, the second after one let past
	cut := arm(&FakeGitFault{Kind: FakeGitFaultCut, Operation: "git.fetch", SkipCount: 1, CutByteCount: 100})
	client.git("app", "fetch", "--quiet", "origin")
	if out, err := client.try("", "clone", "--no-local", host.CloneUrl(testGitApp), "cut"); err == nil {
		t.Fatal(out)
	}
	if cut.ActedCount() != 1 {
		t.Fatal(cut.ActedCount())
	}
	for kind, status := range map[FakeGitFaultKind]int{FakeGitFaultHoldBefore: 0, FakeGitFaultHoldAfter: 0} {
		held := arm(&FakeGitFault{Kind: kind, Operation: "pulls.create"})
		ended := make(chan *http.Response, 1)
		branch := "held-" + strings.ReplaceAll(string(kind), "_", "-")
		client.git("app", "push", "--quiet", "origin", "HEAD:refs/heads/"+branch)
		go func() {
			request, _ := http.NewRequestWithContext(t.Context(), "POST", "https://api.github.example/repos/acme/app/pulls", strings.NewReader(`{"title":"Held","head":"`+branch+`","base":"main"}`))
			request.Header.Set("Authorization", "token "+token)
			response, err := host.HttpClient().Do(request)
			if err == nil {
				response.Body.Close()
			}
			ended <- response
		}()
		<-held.Reached()
		pulls, err := host.Pulls(testGitApp)
		if err != nil || slices.ContainsFunc(pulls, func(pull *FakeGitPull) bool { return pull.Head == branch }) != (kind == FakeGitFaultHoldAfter) {
			t.Fatal(kind, pulls, err)
		}
		if got := host.Requests()[held.Acted()[0]].Status; got != status {
			t.Fatal(kind, got)
		}
		held.Release()
		if response := <-ended; response == nil || response.StatusCode != http.StatusCreated {
			t.Fatal(kind, response)
		}
	}
	if _, err := host.AddFault(&FakeGitFault{Kind: FakeGitFaultRefuse, Status: 500, Operation: "pull.create"}); !errors.Is(err, ErrFakeGitArgs) {
		t.Fatal("a fault for no operation was armed:", err)
	}
	checkTestGitHost(t, host)
}

// The product's own ways out reach the host: a connection's egress, a fetch's session, and another listener.
func TestFakeGitHostProductEgress(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	fetch, err := sidecar.NewFetchClient(&sidecar.FetchClientArgs{RootCAs: host.RootCAs()})
	if err != nil {
		t.Fatal(err)
	}
	page, err := fetch.Get(t.Context(), "https://"+FakeGitGithubWebHost+"/"+testGitApp, host.FetchSession())
	if err != nil {
		t.Fatal(err)
	}
	if page.Status != 200 || !strings.Contains(page.Text, testGitApp) || len(host.Calls("robots")) != 1 || len(host.Calls("page")) != 1 {
		t.Fatalf("%+v", page)
	}
	window, err := host.Egress().Session(t.Context(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressAuto, Country: "de"})
	if err != nil {
		t.Fatal(err)
	}
	if clientId, country := window.Exit(); clientId == (sidecar.Id{}) || country != "de" || len(host.EgressWindows()) != 1 {
		t.Fatal(clientId, country)
	}
	addrs, err := window.Resolve(t.Context(), FakeGitGithubApiHost)
	if err != nil || !slices.Equal(addrs, []netip.Addr{FakeGitAddr(FakeGitGithubApiHost)}) {
		t.Fatal(addrs, err)
	}
	if _, err := window.DialPinned(t.Context(), FakeGitGithubApiHost, 443, nil); !errors.Is(err, sidecar.ErrServiceEgressAddressRefused) {
		t.Fatal(err)
	}
	if _, err := window.Resolve(t.Context(), "elsewhere.example"); !errors.Is(err, ErrFakeHostUnserved) {
		t.Fatal(err)
	}
	checkTestGitHost(t, host)
}
