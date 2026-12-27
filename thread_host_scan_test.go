//go:build !ios_extension && !sidecar_http

// A scan's read of a repository on the person's git host, through their own connection (DESIGN-COMPUTE §36.7, §36.8):
// every page of heads, only their own pull requests, whose move each is, and who closed one.

package sidecar_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A commit's name made of one digit.
func testThreadHostCommit(digit string) string {
	return strings.Repeat(digit, 40)
}

// One of the host's pull requests as its list gives it, open and dana's unless a change says otherwise.
func testThreadHostPull(number int, branch string, change func(pull map[string]any)) map[string]any {
	pull := map[string]any{
		"number": number, "title": "Change " + branch, "state": "open", "draft": false, "user": map[string]any{"login": "dana"},
		"head":       map[string]any{"ref": branch, "sha": testThreadHostCommit("a"), "repo": map[string]any{"full_name": "acme/app"}},
		"base":       map[string]any{"ref": "main", "sha": testThreadHostCommit("b"), "repo": map[string]any{"full_name": "acme/app"}},
		"updated_at": "2026-11-20T09:00:00Z", "merged_at": nil, "merge_commit_sha": nil, "requested_reviewers": []any{},
	}
	if change != nil {
		change(pull)
	}
	return pull
}

// One look at a git host's repository gives each pull request the state its person has to act on, by their reviews, the
// checks and who asked for what.
func TestThreadHostSnapshot(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	calls.connectOwn(calls.desktop)
	answers := map[string]any{
		"/pulls": []any{
			testThreadHostPull(1, "asked", func(pull map[string]any) { pull["requested_reviewers"] = []any{map[string]any{"login": "marc"}} }),
			testThreadHostPull(2, "answered", nil),
			testThreadHostPull(3, "failed", func(pull map[string]any) { pull["head"].(map[string]any)["sha"] = testThreadHostCommit("3") }),
			testThreadHostPull(4, "running", func(pull map[string]any) { pull["head"].(map[string]any)["sha"] = testThreadHostCommit("4") }),
			testThreadHostPull(5, "ready", nil),
			testThreadHostPull(6, "theirs", func(pull map[string]any) { pull["user"] = map[string]any{"login": "marc"} }),
			testThreadHostPull(7, "merged", func(pull map[string]any) {
				pull["state"], pull["merged_at"], pull["merge_commit_sha"] = "closed", "2026-11-20T09:00:00Z", testThreadHostCommit("c")
			}),
			testThreadHostPull(8, "refused", func(pull map[string]any) { pull["state"] = "closed" }),
			testThreadHostPull(9, "asked", func(pull map[string]any) {
				pull["head"].(map[string]any)["repo"] = map[string]any{"full_name": "stranger/app"}
			}),
			testThreadHostPull(10, "draft", func(pull map[string]any) { pull["draft"] = true }),
			testThreadHostPull(11, "guarded", nil),
			testThreadHostPull(12, "forgotten", func(pull map[string]any) { pull["state"] = "closed" }),
		},
		// marc asked for changes, then only commented
		"/pulls/2/reviews": []any{
			map[string]any{"user": map[string]any{"login": "marc"}, "state": "CHANGES_REQUESTED"},
			map[string]any{"user": map[string]any{"login": "marc"}, "state": "COMMENTED"},
		},
		"/commits/" + testThreadHostCommit("3") + "/check-runs": map[string]any{"check_runs": []any{map[string]any{"status": "completed", "conclusion": "failure"}}},
		"/commits/" + testThreadHostCommit("4") + "/status":     map[string]any{"statuses": []any{map[string]any{"state": "pending", "status": "pending"}}},
		"/pulls/5":  map[string]any{"mergeable_state": "clean"},
		"/pulls/11": map[string]any{"mergeable_state": "blocked"},
		"/issues/8": map[string]any{"closed_by": map[string]any{"login": "marc", "type": "User"}},
	}
	const root = "/repos/acme/app"
	calls.api.handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := strings.TrimPrefix(r.URL.Path, root)
		answer := answers[path]
		switch {
		case path == "/branches" && r.URL.Query().Get("page") == "1":
			w.Header().Set("Link", fmt.Sprintf(`<https://%s%s/branches?page=2>; rel="next"`, testServiceOwnHost, root))
			answer = []any{map[string]any{"name": "asked", "commit": map[string]any{"sha": testThreadHostCommit("a")}}}
		case path == "/branches":
			// Forgejo names a commit id
			answer = []any{map[string]any{"name": "main", "commit": map[string]any{"id": testThreadHostCommit("b")}}}
		case answer == nil && strings.HasSuffix(path, "/reviews"):
			answer = []any{}
		case answer == nil:
			answer = map[string]any{}
		}
		if err := json.NewEncoder(w).Encode(answer); err != nil {
			t.Error(err)
		}
	})
	threads := []*sidecar.Thread{{Kind: sidecar.ThreadKindWork, What: sidecar.ThreadWhatUnmerged, State: sidecar.ThreadStateOpen, Where: sidecar.ThreadWhere{Branch: "refused"}}}
	snapshot, err := sidecar.ThreadSnapshotForTest(testConnectContext(t), calls.world.Component, "own", "https://"+testServiceOwnHost, "acme/app", "dana", threads)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Heads) != 2 || snapshot.Heads["asked"].String() != testThreadHostCommit("a") || snapshot.Heads["main"].String() != testThreadHostCommit("b") ||
		snapshot.HeadsCut || !snapshot.PushedByMember["refused"] || snapshot.Repository != "acme/app" {
		t.Fatalf("the heads: %+v", snapshot)
	}
	read := map[string]sidecar.ThreadPullRequest{}
	for _, pull := range snapshot.PullRequests {
		read[pull.Id] = pull
	}
	if len(read) != 10 || len(snapshot.PullRequests) != 10 {
		t.Fatalf("read %d pull requests: %+v", len(read), snapshot.PullRequests)
	}
	for id, want := range map[string]struct {
		waitsOn sidecar.ThreadWaitsOn
		next    string
	}{
		"#1":  {waitsOn: sidecar.ThreadWaitsOnReviewer, next: "wait for the review"},
		"#2":  {waitsOn: sidecar.ThreadWaitsOnPerson, next: "answer the review"},
		"#3":  {waitsOn: sidecar.ThreadWaitsOnPerson, next: "fix the failed checks"},
		"#4":  {waitsOn: sidecar.ThreadWaitsOnCi, next: "wait for the checks"},
		"#5":  {waitsOn: sidecar.ThreadWaitsOnPerson, next: "merge the pull request"},
		"#10": {waitsOn: sidecar.ThreadWaitsOnPerson, next: "finish the draft pull request"},
		"#11": {waitsOn: sidecar.ThreadWaitsOnReviewer, next: "wait for a review"},
	} {
		if pull, found := read[id]; !found || pull.Merged || pull.Closed || pull.WaitsOn != want.waitsOn || pull.Next != want.next {
			t.Errorf("%s: %+v, want %+v", id, pull, want)
		}
	}
	if merged := read["#7"]; !merged.Merged || merged.MergeCommit == nil || merged.MergeCommit.String() != testThreadHostCommit("c") || merged.Base != "main" {
		t.Errorf("the merged one: %+v", merged)
	}
	if closed := read["#8"]; !closed.Closed || closed.By != sidecar.ThreadCloserSomeoneElse || closed.Who != "marc" {
		t.Errorf("the refused one: %+v", closed)
	}
	// who closed one that no thread names is not asked
	if closed := read["#12"]; !closed.Closed || closed.By != sidecar.ThreadCloserUnknown || closed.Who != "" {
		t.Errorf("the forgotten one: %+v", closed)
	}
	for _, request := range calls.api.taken() {
		if request.method != http.MethodGet || request.host != testServiceOwnHost || request.path == root+"/issues/12" {
			t.Errorf("a scan sent %s %s%s", request.method, request.host, request.path)
		}
	}
	if !slices.ContainsFunc(calls.api.taken(), func(request *testServiceApiRequest) bool { return request.path == root+"/issues/8" }) {
		t.Error("the host was never asked who closed #8")
	}
}
