//go:build !ios_extension && !sidecar_http

package sidecar

// The lines that say what a run left open (harness_thread_left.go).

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The closing lines count the questions first, name each item's next step, and never ask the last message's question a
// second time. A run that left nothing, or only a problem, says nothing.
func TestHarnessThreadsLeftOpenLines(t *testing.T) {
	question := &HarnessThreadView{Kind: "question", What: "last message", Title: "Should I rename the cache?", Next: "answer in a new prompt"}
	asked := &HarnessThreadView{Kind: "question", What: "asked", Title: "Which cache?", Next: "answer the question"}
	branch := &HarnessThreadView{Kind: "work", What: "unmerged", Title: "Bound the cache", Next: "merge fix-cache"}
	unread := &HarnessThreadView{Kind: "work", What: "unreadable", Title: "client", Unverified: true}
	tainted := &HarnessThreadView{Kind: "work", What: "unmerged", Title: "Raise the limit", Untrusted: true}
	problem := &HarnessThreadView{Kind: "problem", Title: "Tests cannot run"}
	for _, item := range []struct {
		name  string
		views []*HarnessThreadView
		want  []string
	}{
		{name: "nothing", want: nil},
		{name: "a problem alone", views: []*HarnessThreadView{problem, nil}, want: nil},
		{name: "the last message's question alone", views: []*HarnessThreadView{question}, want: []string{"Left open: 1 question"}},
		{name: "a branch before its question", views: []*HarnessThreadView{branch, question, problem},
			want: []string{"Left open: 1 question, 1 branch not merged", "Bound the cache · merge fix-cache"}},
		{name: "several", views: []*HarnessThreadView{branch, tainted, question, asked, unread},
			want: []string{"Left open: 2 questions, 2 branches not merged, 1 repository not checked", "Bound the cache · merge fix-cache",
				"Raise the limit (untrusted text)", "Which cache? · answer the question", "client (not verified)"}},
	} {
		if got := HarnessThreadsLeftOpenLines(item.views); !slices.Equal(got, item.want) {
			t.Errorf("%s: %q, want %q", item.name, got, item.want)
		}
	}
}

// Every kind of open work a run can leave has its own words in the line. The questions, a check's finding among them, are
// one count there.
func TestHarnessThreadLeftNamesCoverEveryWhat(t *testing.T) {
	apart := []ThreadWhat{ThreadWhatAsked, ThreadWhatProse, ThreadWhatAsk, ThreadWhatRedacted, ThreadWhatEditorDraft, ThreadWhatFinding}
	for what, name := range harnessThreadWhatNames {
		held := slices.ContainsFunc(harnessThreadLeftNames, func(left harnessThreadLeftName) bool { return slices.Contains(left.whats, name) })
		if held == slices.Contains(apart, what) {
			t.Errorf("%q in the closing line: %t", name, held)
		}
	}
}

// The terminal prints the lines once the result has ended, and a thread's own line leaves the last message's question to
// the message that asked it.
func TestHarnessTerminalLeftOpen(t *testing.T) {
	out := &strings.Builder{}
	renderer := NewHarnessTerminalRenderer(&HarnessTerminalRendererArgs{Out: out})
	question := &HarnessThreadView{Kind: "question", What: "last message", State: "open", Title: "Should I rename the cache?"}
	branch := &HarnessThreadView{Kind: "work", What: "unmerged", State: "open", Title: "Bound the cache", Next: "merge fix-cache"}
	for _, view := range []*HarnessThreadView{question, branch} {
		renderer.Render(t.Context(), newHarnessEventOf(HarnessEventThread, "thread", view))
	}
	ended := NewHarnessAgentEndEvent([]*HarnessPiMessage{NewHarnessPiUserMessage("Bound the cache.", nil, time.Now().UnixMilli())}, false)
	ended.SetField(harnessThreadsLeftOpenMember, []*HarnessThreadView{question, branch})
	renderer.Render(t.Context(), ended)
	want := "thread open: Bound the cache\nLeft open: 1 question, 1 branch not merged\nBound the cache · merge fix-cache\n"
	if out.String() != want {
		t.Fatalf("the terminal shows %q, want %q", out, want)
	}
}
