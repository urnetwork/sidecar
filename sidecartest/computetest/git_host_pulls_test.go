//go:build !js

package computetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testGitGithubRepo  = "https://" + FakeGitGithubApiHost + "/repos/" + testGitApp
	testGitForgejoRepo = "https://" + FakeGitHostName + "/api/v1/repos/" + testGitApp
)

// Commits a branch of one file as login.
func addTestGitBranch(t *testing.T, host *FakeGitHost, login string, branch string, files map[string]string) string {
	t.Helper()
	commit, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Branch: branch, Author: login, Message: "Work on " + branch, Files: files})
	if err != nil {
		t.Fatal(err)
	}
	return commit
}

func testGitPull(t *testing.T, host *FakeGitHost, number int) *FakeGitPull {
	t.Helper()
	pull, err := host.Pull(testGitApp, number)
	if err != nil {
		t.Fatal(err)
	}
	return pull
}

// What the tests read of a pull request's answer.
type testGitPullAnswer struct {
	Number         int    `json:"number"`
	NodeId         string `json:"node_id"`
	State          string `json:"state"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	Draft          bool   `json:"draft"`
	Merged         bool   `json:"merged"`
	Mergeable      *bool  `json:"mergeable"`
	MergeableState string `json:"mergeable_state"`
	MergeCommit    string `json:"merge_commit_sha"`
	Commits        int    `json:"commits"`
	ChangedFiles   int    `json:"changed_files"`
	Additions      int    `json:"additions"`
	User           struct {
		Login string `json:"login"`
	} `json:"user"`
	MergedBy *struct {
		Login string `json:"login"`
	} `json:"merged_by"`
	Head struct {
		Ref string `json:"ref"`
		Sha string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
	RequestedReviewers []struct {
		Login string `json:"login"`
	} `json:"requested_reviewers"`
}

// A pull request from its draft to its merge through GitHub's calls, each by the person whose token made it.
func TestFakeGitHostPullLifecycle(t *testing.T) {
	settings := DefaultFakeGitHostSettings()
	settings.FirstPullNumber = 12
	host := newTestGitHost(t, &FakeGitHostArgs{Settings: settings})
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	dana := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Scopes: []string{"repo"}})
	marc := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitMarc, Scopes: []string{"contents:write", "pull_requests:write"}})
	head := addTestGitBranch(t, host, testGitDana, "dana/format", map[string]string{"format.go": "package main\n", "main.go": "package main\n\nfunc main() { format() }\n"})
	opened := &testGitPullAnswer{}
	response := testGitApi(t, host, dana, "POST", testGitGithubRepo+"/pulls", map[string]any{"title": "Fix the date format", "body": "What changed", "head": "dana/format", "base": "main", "draft": true}, opened)
	if response.StatusCode != 201 || opened.Number != 12 || !opened.Draft || opened.State != "open" || opened.User.Login != testGitDana || opened.Head.Sha != head ||
		opened.MergeableState != "draft" || opened.Commits != 1 || opened.ChangedFiles != 2 || opened.Additions != 2 {
		t.Fatalf("%d %+v", response.StatusCode, opened)
	}
	pull := testGitGithubRepo + "/pulls/12"
	if response := testGitApi(t, host, dana, "PUT", pull+"/merge", nil, nil); response.StatusCode != 405 {
		t.Fatal("a draft merged:", response.StatusCode)
	}
	files := []map[string]any{}
	testGitApi(t, host, dana, "GET", pull+"/files", nil, &files)
	if len(files) != 2 || files[0]["filename"] != "format.go" || files[0]["status"] != "added" || files[1]["patch"] != "@@ -1,3 +1,3 @@\n package main\n \n-func main() {}\n+func main() { format() }" {
		t.Fatal(files)
	}
	// ready, by the one call REST has no form of
	ready := map[string]any{}
	testGitApi(t, host, dana, "POST", "https://"+FakeGitGithubApiHost+"/graphql", map[string]any{
		"query": "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { isDraft } } }", "variables": map[string]any{"id": opened.NodeId},
	}, &ready)
	if ready["errors"] != nil || testGitPull(t, host, 12).Draft {
		t.Fatal(ready)
	}
	testGitApi(t, host, dana, "PATCH", pull, map[string]any{"title": "Fix every date format", "body": "More"}, opened)
	if opened.Title != "Fix every date format" || opened.Body != "More" || opened.Draft {
		t.Fatalf("%+v", opened)
	}
	testGitApi(t, host, dana, "POST", pull+"/requested_reviewers", map[string]any{"reviewers": []string{testGitMarc}}, opened)
	if len(opened.RequestedReviewers) != 1 || opened.RequestedReviewers[0].Login != testGitMarc {
		t.Fatalf("%+v", opened)
	}
	if response := testGitApi(t, host, dana, "POST", pull+"/reviews", map[string]any{"event": "APPROVE"}, nil); response.StatusCode != 422 {
		t.Fatal("an author approved their own:", response.StatusCode)
	}
	// a review one of whose comments names no line is taken in no part
	if response := testGitApi(t, host, marc, "POST", pull+"/reviews", map[string]any{"event": "APPROVE", "comments": []map[string]any{{"path": "format.go", "body": "Where"}}}, nil); response.StatusCode != 422 || len(testGitPull(t, host, 12).Reviews) != 0 {
		t.Fatal(response.StatusCode)
	}
	review := map[string]any{}
	testGitApi(t, host, marc, "POST", pull+"/reviews", map[string]any{"event": "APPROVE", "body": "Good", "comments": []map[string]any{{"path": "format.go", "line": 1, "body": "Here"}}}, &review)
	if view := testGitPull(t, host, 12); review["state"] != "APPROVED" || len(view.RequestedReviewers) != 0 || len(view.Reviews) != 1 || view.Reviews[0].Login != testGitMarc || len(view.Comments) != 1 {
		t.Fatalf("%v %+v", review, view)
	}
	testGitApi(t, host, dana, "POST", testGitGithubRepo+"/issues/12/comments", map[string]any{"body": "Thanks"}, nil)
	listed := []*testGitPullAnswer{}
	testGitApi(t, host, dana, "GET", testGitGithubRepo+"/pulls?state=open&head=acme:dana/format", nil, &listed)
	if len(listed) != 1 || listed[0].Number != 12 {
		t.Fatal(listed)
	}
	if response := testGitApi(t, host, marc, "PUT", pull+"/merge", map[string]any{"sha": strings.Repeat("0", 40)}, nil); response.StatusCode != 409 {
		t.Fatal("a moved head merged:", response.StatusCode)
	}
	merged := map[string]any{}
	testGitApi(t, host, marc, "PUT", pull+"/merge", map[string]any{"sha": head, "merge_method": "merge"}, &merged)
	if merged["merged"] != true || merged["sha"] != testGitHead(t, host, "main") {
		t.Fatal(merged)
	}
	testGitApi(t, host, dana, "GET", pull, nil, opened)
	if !opened.Merged || opened.State != "closed" || opened.MergedBy.Login != testGitMarc || opened.MergeCommit != merged["sha"] || opened.Commits != 1 || opened.ChangedFiles != 2 {
		t.Fatalf("%+v", opened)
	}
	log, err := host.Log(t.Context(), testGitApp, "main", 1)
	if err != nil || len(log[0].Parents) != 2 || !strings.HasPrefix(log[0].Message, "Merge pull request #12 from acme/dana/format") || log[0].CommitterName != "Marc Example" {
		t.Fatalf("%+v %v", log[0], err)
	}
	operations := []string{}
	for _, request := range host.Writes() {
		operations = append(operations, request.Login+" "+request.Operation)
	}
	if !slices.Equal(operations, []string{"dana pulls.create", "dana graphql", "dana pulls.change", "dana reviewers.change", "marc reviews.create", "dana comments.create", "marc pulls.merge"}) {
		t.Fatal(operations)
	}
	checkTestGitHost(t, host)
}

// Forgejo's calls: a draft is its title, a merge a POST with its own words, and the check runs GitHub has are statuses.
func TestFakeGitHostForgejoPull(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	dana := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana})
	head := addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "a\n"})
	opened := &testGitPullAnswer{}
	// the flag alone makes no draft here
	testGitApi(t, host, dana, "POST", testGitForgejoRepo+"/pulls", map[string]any{"title": "Work", "head": "work", "base": "main", "draft": true}, opened)
	if opened.Draft || opened.Number != 1 {
		t.Fatalf("%+v", opened)
	}
	testGitApi(t, host, dana, "PATCH", testGitForgejoRepo+"/pulls/1", map[string]any{"title": "WIP: Work"}, opened)
	if !opened.Draft || opened.Title != "WIP: Work" || testGitPull(t, host, 1).Title != "Work" {
		t.Fatalf("%+v", opened)
	}
	testGitApi(t, host, dana, "PATCH", testGitForgejoRepo+"/pulls/1", map[string]any{"title": "Work"}, opened)
	if err := host.SetStatus(t.Context(), testGitApp, "work", &FakeGitStatus{Context: "lint", State: "success"}); err != nil {
		t.Fatal(err)
	}
	status := map[string]any{}
	testGitApi(t, host, dana, "GET", testGitForgejoRepo+"/commits/"+head+"/status", nil, &status)
	if status["state"] != "success" || status["total_count"] != 1.0 {
		t.Fatal(status)
	}
	if response := testGitApi(t, host, dana, "POST", testGitForgejoRepo+"/pulls/1/merge", map[string]any{"Do": "squash", "head_commit_id": head}, nil); response.StatusCode != 200 {
		t.Fatal(response.StatusCode)
	}
	log, err := host.Log(t.Context(), testGitApp, "main", 0)
	if err != nil || len(log) != 2 || log[0].Message != "Work (#1)" || testGitPull(t, host, 1).MergeMethod != FakeGitMergeSquash {
		t.Fatalf("%+v %v", log, err)
	}
	checkTestGitHost(t, host)
}

// What a pull request becomes by others' hands: merged each way, merged by a push to the base, closed by a colleague or
// a bot, closed with its branch, and brought up to date.
func TestFakeGitHostPullEndings(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	open := func(branch string, files map[string]string) *FakeGitPull {
		addTestGitBranch(t, host, testGitDana, branch, files)
		pull, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: "Open " + branch, Head: branch})
		if err != nil {
			t.Fatal(err)
		}
		return pull
	}
	for _, method := range []FakeGitMergeMethod{FakeGitMergeCommit, FakeGitMergeSquash, FakeGitMergeRebase} {
		branch := "by-" + string(method)
		pull := open(branch, map[string]string{branch: "one\n"})
		addTestGitBranch(t, host, testGitDana, branch, map[string]string{branch: "one\ntwo\n"})
		before := testGitHead(t, host, "main")
		commit, err := host.MergePull(t.Context(), &FakeGitMergeArgs{Repository: testGitApp, Number: pull.Number, Login: testGitMarc, Method: method})
		if err != nil {
			t.Fatal(method, err)
		}
		added, err := host.Log(t.Context(), testGitApp, "main", 3)
		if err != nil || added[0].Id != commit {
			t.Fatal(method, err)
		}
		files, err := host.Files(t.Context(), testGitApp, "main")
		if err != nil || files[branch] != "one\ntwo\n" {
			t.Fatal(method, files, err)
		}
		switch method {
		case FakeGitMergeCommit:
			if !slices.Equal(added[0].Parents, []string{before, testGitPull(t, host, pull.Number).HeadCommit}) {
				t.Fatalf("%+v", added[0])
			}
		case FakeGitMergeSquash:
			if !slices.Equal(added[0].Parents, []string{before}) || !strings.Contains(added[0].Message, "* Work on by-squash") {
				t.Fatalf("%+v", added[0])
			}
		case FakeGitMergeRebase:
			if !slices.Equal(added[1].Parents, []string{before}) || added[0].AuthorName != "Dana Example" || added[0].CommitterName != "Marc Example" || added[0].Id == testGitPull(t, host, pull.Number).HeadCommit {
				t.Fatalf("%+v", added[0])
			}
		}
		if view := testGitPull(t, host, pull.Number); !view.Merged || view.Open || view.MergedBy != testGitMarc || view.MergeCommit != commit {
			t.Fatalf("%+v", view)
		}
	}
	// a colleague merges on their own machine and pushes main
	pushed := open("pushed", map[string]string{"pushed": "x\n"})
	marc := newTestGitClient(t, host, addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitMarc}))
	marc.git("", "clone", "--quiet", host.CloneUrl(testGitApp), "app")
	marc.git("app", "merge", "--quiet", "--no-edit", "--no-ff", "origin/pushed")
	marc.git("app", "push", "--quiet", "origin", "main")
	if view := testGitPull(t, host, pushed.Number); !view.Merged || view.MergedBy != testGitMarc || view.MergeCommit != testGitHead(t, host, "main") {
		t.Fatalf("%+v", view)
	}
	// its diff is still what it brought, though main holds it now
	request, err := http.NewRequestWithContext(t.Context(), "GET", fmt.Sprintf("%s/pulls/%d", testGitGithubRepo, pushed.Number), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/vnd.github.diff")
	response, err := host.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if diff, err := io.ReadAll(response.Body); err != nil || !strings.HasSuffix(string(diff), "+++ b/pushed\n@@ -0,0 +1 @@\n+x\n") || strings.Count(string(diff), "diff --git") != 1 {
		t.Fatalf("%q %v", diff, err)
	}
	// closed unmerged: by a bot, whose issue names it, and with its branch
	closed := open("stale", map[string]string{"stale": "x\n"})
	if err := host.ClosePull(testGitApp, closed.Number, "dependabot"); err != nil {
		t.Fatal(err)
	}
	issue := struct {
		State    string `json:"state"`
		ClosedBy struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"closed_by"`
	}{}
	testGitApi(t, host, "", "GET", fmt.Sprintf("%s/issues/%d", testGitGithubRepo, closed.Number), nil, &issue)
	if issue.State != "closed" || issue.ClosedBy.Login != "dependabot" || issue.ClosedBy.Type != "Bot" {
		t.Fatalf("%+v", issue)
	}
	gone := open("gone", map[string]string{"gone": "x\n"})
	if err := host.DeleteBranch(t.Context(), testGitApp, "gone", testGitMarc); err != nil {
		t.Fatal(err)
	}
	if view := testGitPull(t, host, gone.Number); view.Open || view.Merged || view.ClosedBy != testGitMarc {
		t.Fatalf("%+v", view)
	}
	// a rename and a removal, as the files' list tells them
	renamed := open("renamed", nil)
	if _, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Branch: "renamed", Author: testGitDana, Message: "Move", Removes: []string{"main.go", "pushed"}, Files: map[string]string{"cmd/main.go": "package main\n\nfunc main() {}\n"}}); err != nil {
		t.Fatal(err)
	}
	files := []map[string]any{}
	testGitApi(t, host, "", "GET", fmt.Sprintf("%s/pulls/%d/files", testGitGithubRepo, renamed.Number), nil, &files)
	if len(files) != 2 || files[0]["status"] != "renamed" || files[0]["previous_filename"] != "main.go" || files[0]["filename"] != "cmd/main.go" || files[1]["status"] != "removed" || files[1]["deletions"] != 1.0 || len(fmt.Sprint(files[1]["sha"])) != 40 {
		t.Fatal(files)
	}
	// a conflict, seen before the merge and refused by it
	conflict := open("conflict", map[string]string{"README.md": "# ours\n"})
	if _, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Author: testGitMarc, Message: "Theirs", Files: map[string]string{"README.md": "# theirs\n"}}); err != nil {
		t.Fatal(err)
	}
	answer := &testGitPullAnswer{}
	testGitApi(t, host, "", "GET", fmt.Sprintf("%s/pulls/%d", testGitGithubRepo, conflict.Number), nil, answer)
	if answer.Mergeable == nil || *answer.Mergeable || answer.MergeableState != "dirty" {
		t.Fatalf("%+v", answer)
	}
	refusal := &FakeGitRefusal{}
	if _, err := host.MergePull(t.Context(), &FakeGitMergeArgs{Repository: testGitApp, Number: conflict.Number, Login: testGitDana}); !errors.As(err, &refusal) || refusal.Status != http.StatusMethodNotAllowed {
		t.Fatal(err)
	}
	// behind, then brought up to date
	behind := open("behind", map[string]string{"behind": "x\n"})
	addTestGitBranch(t, host, testGitMarc, "main", map[string]string{"later": "x\n"})
	updated, err := host.UpdatePull(t.Context(), testGitApp, behind.Number, testGitDana)
	if err != nil || testGitPull(t, host, behind.Number).HeadCommit != updated {
		t.Fatal(updated, err)
	}
	if _, err := host.UpdatePull(t.Context(), testGitApp, behind.Number, testGitDana); !errors.Is(err, ErrFakeGitRefused) {
		t.Fatal(err)
	}
	checkTestGitHost(t, host)
}

// The refusals a pull request meets as it is opened, and a host whose repository takes none.
func TestFakeGitHostPullRefusals(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "a\n"})
	pages := &FakeGitCommitArgs{Repository: testGitApp, Branch: "gh-pages", Orphan: true, Message: "The site", Files: map[string]string{"index.html": "x\n"}}
	if _, err := host.Commit(t.Context(), pages); err != nil {
		t.Fatal(err)
	}
	if files, err := host.Files(t.Context(), testGitApp, "gh-pages"); err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if _, err := host.Commit(t.Context(), pages); !errors.Is(err, ErrFakeGitArgs) {
		t.Fatal("a branch started twice:", err)
	}
	dana := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana})
	rita := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitReader})
	reads := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana, Scopes: []string{"contents:write", "pull_requests:read"}})
	for _, attempt := range []struct {
		token  string
		body   map[string]any
		status int
		says   string
	}{
		{token: dana, body: map[string]any{"title": "x", "head": "missing", "base": "main"}, status: 422, says: "Validation Failed"},
		{token: dana, body: map[string]any{"title": "x", "head": "main", "base": "main"}, status: 422, says: "No commits between main and main"},
		{token: dana, body: map[string]any{"title": "x", "head": "gh-pages", "base": "main"}, status: 422, says: "The gh-pages branch has no history in common with main"},
		{token: dana, body: map[string]any{"head": "work", "base": "main"}, status: 422, says: "title is missing"},
		{token: "", body: map[string]any{"title": "x", "head": "work", "base": "main"}, status: 401, says: "Requires authentication"},
		{token: rita, body: map[string]any{"title": "x", "head": "work", "base": "main"}, status: 403, says: "push access"},
		{token: reads, body: map[string]any{"title": "x", "head": "work", "base": "main"}, status: 403, says: "Resource not accessible by personal access token"},
		{token: dana, body: map[string]any{"title": "x", "head": "work", "base": "main"}, status: 201},
		{token: dana, body: map[string]any{"title": "x", "head": "work", "base": "main"}, status: 422, says: "A pull request already exists for acme:work."},
	} {
		answer := map[string]any{}
		response := testGitApi(t, host, attempt.token, "POST", testGitGithubRepo+"/pulls", attempt.body, &answer)
		if response.StatusCode != attempt.status || !strings.Contains(fmt.Sprint(answer), attempt.says) {
			t.Fatal(attempt, response.StatusCode, answer)
		}
	}
	if err := host.AddRepository(t.Context(), &FakeGitRepositoryArgs{Owner: testGitDana, Name: "notes", PullsDisabled: true, Files: map[string]string{"a": "a\n"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: "dana/notes", Branch: "work", Message: "b", Files: map[string]string{"b": "b\n"}}); err != nil {
		t.Fatal(err)
	}
	if response := testGitApi(t, host, dana, "POST", "https://"+FakeGitGithubApiHost+"/repos/dana/notes/pulls", map[string]any{"title": "x", "head": "work", "base": "main"}, nil); response.StatusCode != 404 {
		t.Fatal(response.StatusCode)
	}
	checkTestGitHost(t, host)
}

// The reads a template or an import makes, none of which writes: the repository, its
// tree, files and history, compared and paged.
func TestFakeGitHostReads(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{License: "MIT", Stars: 42, Files: map[string]string{
		"LICENSE": "MIT\n", "main.go": "package main\n", "web/app.ts": "export {}\n", "docs/a b.md": "spaced\n",
	}})
	first := testGitHead(t, host, "main")
	for i := range 4 {
		addTestGitBranch(t, host, testGitMarc, "main", map[string]string{"count": fmt.Sprint(i)})
	}
	if err := errors.Join(host.Tag(t.Context(), testGitApp, "v1.0.0", first, "One"), host.RenameRepository(testGitApp, "acme/web"), host.RenameRepository("acme/web", "acme/product")); err != nil {
		t.Fatal(err)
	}
	head, err := host.Head(t.Context(), "acme/product", "main")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, answer any) *http.Response {
		return testGitApi(t, host, "", "GET", "https://"+FakeGitGithubApiHost+"/repos/acme/product"+path, nil, answer)
	}
	object := map[string]any{}
	get("", &object)
	if object["full_name"] != "acme/product" || object["stargazers_count"] != 42.0 || object["default_branch"] != "main" || object["private"] != false {
		t.Fatal(object)
	}
	moved := testGitApi(t, host, "", "GET", testGitGithubRepo+"/languages", nil, nil)
	if moved.StatusCode != 301 || moved.Header.Get("Location") != "https://api.github.example/repos/acme/product/languages" {
		t.Fatal(moved.StatusCode, moved.Header)
	}
	languages := map[string]any{}
	get("/languages", &languages)
	if languages["Go"] != 13.0 || languages["TypeScript"] != 10.0 {
		t.Fatal(languages)
	}
	tree := struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}{}
	get("/git/trees/main?recursive=1", &tree)
	paths := []string{}
	for _, entry := range tree.Tree {
		paths = append(paths, entry.Type+" "+entry.Path)
	}
	if !slices.Equal(paths, []string{"blob LICENSE", "blob count", "tree docs", "blob docs/a b.md", "blob main.go", "tree web", "blob web/app.ts"}) {
		t.Fatal(paths)
	}
	contents := map[string]any{}
	get("/contents/docs/a%20b.md?ref=v1.0.0", &contents)
	if contents["encoding"] != "base64" || contents["content"] != "c3BhY2VkCg==" {
		t.Fatal(contents)
	}
	folder := []map[string]any{}
	get("/contents/web", &folder)
	if len(folder) != 1 || folder[0]["path"] != "web/app.ts" {
		t.Fatal(folder)
	}
	if response := get("/contents/missing", nil); response.StatusCode != 404 {
		t.Fatal(response.StatusCode)
	}
	compared := struct {
		Status     string `json:"status"`
		Total      int    `json:"total_commits"`
		BaseCommit struct {
			Sha string `json:"sha"`
		} `json:"base_commit"`
		Commits []struct {
			Sha    string `json:"sha"`
			Commit struct {
				Author struct {
					Name string `json:"name"`
					Date string `json:"date"`
				} `json:"author"`
			} `json:"commit"`
		} `json:"commits"`
	}{}
	get("/compare/"+first+"..."+head, &compared)
	if compared.Status != "ahead" || compared.Total != 4 || compared.BaseCommit.Sha != first || len(compared.Commits) != 4 || compared.Commits[3].Sha != head || compared.Commits[0].Commit.Author.Name != "Marc Example" {
		t.Fatalf("%+v", compared)
	}
	page := []map[string]any{}
	response := get("/commits?per_page=2&page=2", &page)
	if len(page) != 2 || !strings.Contains(response.Header.Get("Link"), `page=3&per_page=2>; rel="next"`) {
		t.Fatal(len(page), response.Header.Get("Link"))
	}
	tags := []map[string]any{}
	get("/tags", &tags)
	if len(tags) != 1 || fmt.Sprint(tags[0]["commit"]) != "map[sha:"+first+"]" {
		t.Fatal(tags)
	}
	// what the client already holds is not sent again
	held, err := http.NewRequestWithContext(t.Context(), "GET", "https://"+FakeGitGithubApiHost+"/repos/acme/product/tags", nil)
	if err != nil {
		t.Fatal(err)
	}
	held.Header.Set("If-None-Match", get("/tags", nil).Header.Get("ETag"))
	if response, err := host.HttpClient().Do(held); err != nil || response.StatusCode != 304 {
		t.Fatal(response, err)
	}
	if writes := host.Writes(); len(writes) != 0 {
		t.Fatalf("%+v", writes)
	}
	checkTestGitHost(t, host)
}

// A branch that needs an approval: a reader's doesn't count, a later objection holds it again, and an administrator
// passes unless the rule holds them too.
func TestFakeGitHostRequiredReview(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{DeleteBranchOnMerge: true})
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredApprovals: 1}); err != nil {
		t.Fatal(err)
	}
	merge := func(number int, login string) error {
		_, err := host.MergePull(t.Context(), &FakeGitMergeArgs{Repository: testGitApp, Number: number, Login: login})
		return err
	}
	for number := 1; number <= 2; number += 1 {
		branch := fmt.Sprint("work-", number)
		addTestGitBranch(t, host, "dependabot", branch, map[string]string{branch: "x\n"})
		if _, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: "dependabot", Title: branch, Head: branch}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		login string
		state FakeGitReviewState
		held  bool
	}{
		{login: testGitReader, state: FakeGitReviewApproved, held: true},
		{login: testGitDana, state: FakeGitReviewChangesRequested, held: true},
		{login: testGitDana, state: FakeGitReviewApproved},
	} {
		if err := host.ReviewPull(testGitApp, 1, step.login, step.state, ""); err != nil {
			t.Fatal(err)
		}
		if err := merge(1, testGitMarc); errors.Is(err, ErrFakeGitRefused) != step.held || (err != nil) != step.held {
			t.Fatal(step, err)
		}
	}
	if branches, err := host.Branches(t.Context(), testGitApp); err != nil || branches["work-1"] != "" || branches["work-2"] == "" {
		t.Fatal(branches, err)
	}
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredApprovals: 1, EnforceAdmins: true}); err != nil {
		t.Fatal(err)
	}
	if err := merge(2, testGitDana); !errors.Is(err, ErrFakeGitRefused) {
		t.Fatal(err)
	}
	if err := host.Protect(testGitApp, "main", testGitDana, &FakeGitProtection{RequiredApprovals: 1}); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(merge(2, testGitMarc), merge(2, testGitDana)); !errors.Is(err, ErrFakeGitRefused) || !testGitPull(t, host, 2).Merged {
		t.Fatal(err)
	}
	checkTestGitHost(t, host)
}

// A pull request over another's branch: it takes that one's base once that is merged and its branch deleted, and closes
// where the branch goes unmerged.
func TestFakeGitHostPullStack(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{DeleteBranchOnMerge: true})
	open := func(branch string, base string) *FakeGitPull {
		if _, err := host.Commit(t.Context(), &FakeGitCommitArgs{Repository: testGitApp, Branch: branch, From: base, Author: testGitDana, Message: "Add " + branch, Files: map[string]string{branch: "x\n"}}); err != nil {
			t.Fatal(err)
		}
		pull, err := host.OpenPull(t.Context(), &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: branch, Head: branch, Base: base})
		if err != nil {
			t.Fatal(err)
		}
		return pull
	}
	lower := open("lower", "main")
	upper := open("upper", "lower")
	left := open("left", "main")
	stranded := open("stranded", "left")
	if _, err := host.MergePull(t.Context(), &FakeGitMergeArgs{Repository: testGitApp, Number: lower.Number, Login: testGitDana}); err != nil {
		t.Fatal(err)
	}
	if view := testGitPull(t, host, upper.Number); !view.Open || view.Base != "main" || view.BaseCommit != testGitHead(t, host, "main") {
		t.Fatalf("%+v", view)
	}
	answer := &testGitPullAnswer{}
	testGitApi(t, host, "", "GET", fmt.Sprintf("%s/pulls/%d", testGitGithubRepo, upper.Number), nil, answer)
	if answer.Base.Ref != "main" || answer.MergeableState != "clean" || answer.Commits != 1 || answer.ChangedFiles != 1 {
		t.Fatalf("%+v", answer)
	}
	if err := host.DeleteBranch(t.Context(), testGitApp, "left", testGitMarc); err != nil {
		t.Fatal(err)
	}
	for _, number := range []int{left.Number, stranded.Number} {
		if view := testGitPull(t, host, number); view.Open || view.Merged || view.ClosedBy != testGitMarc {
			t.Fatalf("%+v", view)
		}
	}
	checkTestGitHost(t, host)
}

// A closed pull request opens again only where its branches allow it, and a change refused leaves none of itself.
func TestFakeGitHostPullReopen(t *testing.T) {
	host := newTestGitHost(t, nil)
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: map[string]string{".github/workflows/again.yml": "on:\n  pull_request:\n    types: [reopened]\njobs:\n  again:\n    steps: []\n"}})
	host.ScriptCi("", "", FakeGitCiAnswer(&FakeGitCiResult{}))
	dana := addTestGitToken(t, host, &FakeGitTokenArgs{Login: testGitDana})
	addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "a\n"})
	pull := &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: "Work", Head: "work"}
	if _, err := host.OpenPull(t.Context(), pull); err != nil {
		t.Fatal(err)
	}
	change := func(number int, body map[string]any, status int, says string) {
		t.Helper()
		answer := map[string]any{}
		response := testGitApi(t, host, dana, "PATCH", fmt.Sprintf("%s/pulls/%d", testGitGithubRepo, number), body, &answer)
		if response.StatusCode != status || !strings.Contains(fmt.Sprint(answer), says) {
			t.Fatal(body, response.StatusCode, answer)
		}
	}
	change(1, map[string]any{"state": "closed", "title": ""}, 422, "title is missing")
	if view := testGitPull(t, host, 1); !view.Open || view.ClosedBy != "" {
		t.Fatalf("%+v", view)
	}
	change(1, map[string]any{"state": "closed"}, 200, "closed")
	// pushed to while it was closed, it opens at the new commit and starts what waits for that
	head := addTestGitBranch(t, host, testGitDana, "work", map[string]string{"a": "b\n"})
	if runs, err := host.CiRuns(t.Context(), testGitApp, ""); err != nil || len(runs) != 0 {
		t.Fatal(runs, err)
	}
	change(1, map[string]any{"state": "open", "title": "Work again"}, 200, "Work again")
	if view := testGitPull(t, host, 1); !view.Open || view.HeadCommit != head || testGitHead(t, host, "refs/pull/1/head") != head {
		t.Fatalf("%+v", view)
	}
	if runs, err := host.AwaitCi(t.Context(), testGitApp, head); err != nil || len(runs) != 1 || runs[0].Pull != 1 {
		t.Fatal(runs, err)
	}
	// a second one from the same branch keeps the first closed
	change(1, map[string]any{"state": "closed"}, 200, "closed")
	if _, err := host.OpenPull(t.Context(), pull); err != nil {
		t.Fatal(err)
	}
	change(1, map[string]any{"state": "open"}, 422, "There is already an open pull request from work to main.")
	// so does a branch deleted, and one of that name made anew
	if err := host.DeleteBranch(t.Context(), testGitApp, "work", testGitDana); err != nil {
		t.Fatal(err)
	}
	change(2, map[string]any{"state": "open"}, 422, "The work branch has been deleted.")
	addTestGitBranch(t, host, testGitDana, "work", map[string]string{"other": "x\n"})
	change(2, map[string]any{"state": "open"}, 422, "The work branch was force-pushed or recreated.")
	if view := testGitPull(t, host, 2); view.Open || view.ClosedBy != testGitDana {
		t.Fatalf("%+v", view)
	}
	checkTestGitHost(t, host)
}

// A clock at one of whose readings a caller leaves.
type testGitLeavingClock struct {
	*sidecartest.FakeClock
	leaves atomic.Pointer[testGitLeave]
}

type testGitLeave struct {
	// readings before it, the caller's own among them
	left  atomic.Int64
	leave context.CancelFunc
}

func (self *testGitLeavingClock) Now() time.Time {
	if leaves := self.leaves.Load(); leaves != nil && leaves.left.Add(-1) == 0 {
		leaves.leave()
	}
	return self.FakeClock.Now()
}

// A caller that leaves partway, at each point of a merge and of a pull request's opening in turn, gets the whole of it or
// none, and leaves the host nothing to report.
func TestFakeGitHostCallerLeaves(t *testing.T) {
	clock := &testGitLeavingClock{FakeClock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())}
	host := newTestGitHost(t, &FakeGitHostArgs{Clock: clock})
	addTestGitApp(t, host, &FakeGitRepositoryArgs{})
	// whether the caller had left by the end
	during := func(point int64, act func(ctx context.Context) error) (bool, error) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		leave := &testGitLeave{leave: cancel}
		leave.left.Store(point)
		clock.leaves.Store(leave)
		defer clock.leaves.Store(nil)
		err := act(ctx)
		return ctx.Err() != nil, err
	}
	merged, refused := 0, 0
	for point, left := int64(1), true; left; point += 1 {
		branch := fmt.Sprint("work-", point)
		head := addTestGitBranch(t, host, testGitDana, branch, map[string]string{branch: "x\n"})
		number := 0
		leftOpening, err := during(point, func(ctx context.Context) error {
			pull, err := host.OpenPull(ctx, &FakeGitPullArgs{Repository: testGitApp, Author: testGitDana, Title: branch, Head: branch})
			if err == nil {
				number = pull.Number
			}
			return err
		})
		if err != nil || testGitHead(t, host, fmt.Sprintf("refs/pull/%d/head", number)) != head {
			t.Fatal(point, err)
		}
		before := testGitHead(t, host, "main")
		commit := ""
		left, err = during(point, func(ctx context.Context) error {
			var err error
			commit, err = host.MergePull(ctx, &FakeGitMergeArgs{Repository: testGitApp, Number: number, Login: testGitDana})
			return err
		})
		view, after := testGitPull(t, host, number), testGitHead(t, host, "main")
		switch {
		case err == nil && view.Merged && view.MergeCommit == commit && after == commit && after != before:
			merged += 1
		case err != nil && left && view.Open && !view.Merged && after == before:
			refused += 1
		default:
			t.Fatalf("%d: %v left %v, %+v, main %s then %s", point, err, left, view, before, after)
		}
		left = left || leftOpening
	}
	if merged < 2 || refused == 0 {
		t.Fatal("the caller never left at a point that mattered:", merged, refused)
	}
	checkTestGitHost(t, host)
}
