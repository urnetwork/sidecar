package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur search --verify fetch opens the possible hits alone, and no stub; says so on stderr before it does; confirms one
// with a line of its text, leaves a false one out of the page and its counts, and keeps one that nobody opened, saying
// why. The search itself is asked for a local check.
func TestUrSearchVerifyFetchOpensPossibleHits(t *testing.T) {
	fake, cli, stdout, stderr := testUrSearchWorld(t, false)
	result := testUrSearchResult()
	for _, id := range []string{"yes", "no", "large"} {
		result.Hits = append(result.Hits, &sidecar.SearchToolHit{
			HitId: id, RepoId: "repo-a", Network: "net", Doc: sidecar.SearchToolDoc{Type: "file", Key: id}, Version: 1,
			Time: "2026-11-05T07:12:09Z", Match: "possible", Partition: "current", Trust: "member", Source: "index",
			Open: &sidecar.SearchToolOpen{Tool: "evs_read", Arguments: map[string]any{"repo": "repo-a", "path": "notes/" + id + ".md", "version": 1}},
		})
	}
	result.Counts.Possible = 4
	fake.results = []*sidecar.SearchToolResult{result}
	fake.verified = map[string]*sidecar.SearchVerifyHit{
		"yes":   {HitId: "yes", State: sidecar.SearchVerifyConfirmed, Snippet: "we rotate keys monthly"},
		"no":    {HitId: "no", State: sidecar.SearchVerifyDropped},
		"large": {HitId: "large", State: sidecar.SearchVerifyUnopened, Reason: sidecar.SearchUnopenedLarge},
	}
	// a call answers what it read in its time: the rest is asked again
	fake.verifyCount = 2
	if code := testUrRun(cli, "search", "rotate keys", "--verify", "fetch"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if asked := testUrSearchParams[urSearchParams](t, fake, sidecar.DaemonMethodSearch); len(asked) != 1 || asked[0].Verify != "local" {
		t.Fatalf("the search asked %+v", asked)
	}
	opened := testUrSearchParams[sidecar.DaemonSearchVerifyParams](t, fake, sidecar.DaemonMethodSearchVerify)
	if len(opened) != 2 || opened[0].Network != "net" || opened[0].Untrusted != "withhold" ||
		!slices.Equal(opened[0].Hits, []string{"yes", "no", "large"}) || !slices.Equal(opened[1].Hits, []string{"large"}) {
		t.Fatalf("opened %+v", opened)
	}
	out := stdout.String()
	if !strings.Contains(out, "notes/yes.md  | we rotate keys monthly") || strings.Contains(out, "notes/no.md") || !strings.Contains(out, "notes/large.md") ||
		!strings.Contains(out, "2 confirmed, 2 possible") {
		t.Fatalf("the output %q", out)
	}
	if said := stderr.String(); !strings.Contains(said, "opening 3 possible matches") || !strings.Contains(said, "leaves its owner a read receipt") || !strings.Contains(said, "1 not opened: "+sidecar.SearchUnopenedLarge) {
		t.Fatalf("stderr %q", said)
	}
}

// A page whose only hit was false finds nothing, and a group that loses its last hit goes.
func TestUrSearchVerifyFetchLeavesNothing(t *testing.T) {
	hit := &sidecar.SearchToolHit{
		HitId: "no", RepoId: "repo-a", Network: "net", Doc: sidecar.SearchToolDoc{Type: "file", Key: "no"}, Version: 1,
		Time: "2026-11-05T07:12:09Z", Match: "possible", Partition: "current", Trust: "member", Source: "index",
	}
	for _, grouped := range []bool{false, true} {
		fake, cli, stdout, stderr := testUrSearchWorld(t, false)
		shown := *hit
		result := &sidecar.SearchToolResult{Counts: sidecar.SearchToolCounts{Possible: 1}, Status: sidecar.SearchToolStatus{Complete: true, Trust: "member"}}
		args := []string{"search", "rotate keys", "--verify", "fetch"}
		if grouped {
			result.Groups = []*sidecar.SearchToolGroup{{Key: "repo-a", Trust: "member", HitCount: 1, Top: []*sidecar.SearchToolHit{&shown}}}
			args = append(args, "--group", "repo")
		} else {
			result.Hits = []*sidecar.SearchToolHit{&shown}
		}
		fake.results = []*sidecar.SearchToolResult{result}
		fake.verified = map[string]*sidecar.SearchVerifyHit{"no": {HitId: "no", State: sidecar.SearchVerifyDropped}}
		if code := testUrRun(cli, args...); code != urSearchExitNone {
			t.Fatalf("grouped %t: exit %d: %s", grouped, code, stderr.String())
		}
		if strings.Contains(stdout.String(), "repo-a") || !strings.Contains(stdout.String(), "0 possible") {
			t.Fatalf("grouped %t: the output %q", grouped, stdout.String())
		}
	}
}
