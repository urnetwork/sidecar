package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The review opens at the first thread of the folder the console runs in, below another repository's (§36.14's "2 open
// threads here"): Enter opens that thread, and a review with none here opens at its top.
func TestUrHarnessConsoleReviewOpensAtItsFolder(t *testing.T) {
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	row := func(id string, title string, repository string) *sidecar.ThreadReviewRow {
		return &sidecar.ThreadReviewRow{HarnessThreadView: sidecar.HarnessThreadView{
			Id: strings.Repeat(id, 32), State: "open", Kind: "work", Title: title, Repository: repository,
		}}
	}
	review := &sidecar.ThreadReview{Cursor: "open", Work: 3, Groups: []sidecar.ThreadReviewGroup{
		{Kind: "repository", Name: "elsewhere", Rows: []*sidecar.ThreadReviewRow{row("1", "Elsewhere", here+"-other")}},
		{Kind: "repository", Name: "here", Rows: []*sidecar.ThreadReviewRow{row("2", "First here", here), row("3", "Second here", here)}},
	}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(d *sidecar.Daemon) {
		if err := d.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.ThreadDaemonList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return review, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	screen := &urHarnessLiveScreen{view: &urHarnessView{cli: cli, person: true, agent: &sidecar.HarnessAgentReply{Run: "run"}}, settings: defaultUrHarnessConsoleSettings()}
	for _, want := range []string{"First here", ""} {
		if err := screen.threadOpen(t.Context()); err != nil {
			t.Fatal(err)
		}
		title := ""
		if row := screen.threadPage.actions[screen.input.selection.choice].row; row != nil {
			title = row.Title
		}
		if title != want {
			t.Fatalf("the review opened at %q, want %q", title, want)
		}
		review.Groups = review.Groups[:1]
	}
}
