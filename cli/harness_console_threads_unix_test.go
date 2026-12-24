//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
)

// Use a private daemon and real controlling terminal. The review comes from the same source as
// the independent line command. All content, ids and state transitions here are synthetic.
func TestUrHarnessConsoleThreadsPty(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessBareConsoleChild(t, path)
		return
	}
	row := func(id, kind, title, folder string) *sidecar.ThreadReviewRow {
		return &sidecar.ThreadReviewRow{
			HarnessThreadView: sidecar.HarnessThreadView{Id: strings.Repeat(id, 32), Kind: kind, Title: title, Repository: folder, Next: "Check the change", State: "open", WaitsOn: "person"},
			Source:            "local session", Revision: strings.Repeat(id, 32),
		}
	}
	waiting := row("1", "question", "Pick a release", "")
	app := row("2", "question", "Which color", "app")
	work := row("3", "work", "Update the landing page", "app")
	work.Amber, work.AgeMillis = true, (8 * 24 * time.Hour).Milliseconds()
	web := row("4", "work", "Update the status page", "web")
	pull := row("5", "work", "Review the font", "app")
	pull.WaitsOn = "reviewer"
	closed := row("6", "work", "Remove banner", "web")
	closed.State = "finished"
	dropped := row("7", "work", "Remove old test", "app")
	dropped.State = "dropped"
	review := &sidecar.ThreadReview{Cursor: strings.Repeat("a", 64), Work: 3, Questions: 2, Amber: true, Groups: []sidecar.ThreadReviewGroup{
		{Kind: "waiting", Name: "Waiting on you", Rows: []*sidecar.ThreadReviewRow{waiting}},
		{Kind: "repository", Name: "app", Rows: []*sidecar.ThreadReviewRow{app, work}},
		{Kind: "repository", Name: "web", Rows: []*sidecar.ThreadReviewRow{web}},
		{Kind: "others", Name: "Waiting on others", Rows: []*sidecar.ThreadReviewRow{pull}},
		{Kind: "closed", Name: "Recently closed", Rows: []*sidecar.ThreadReviewRow{closed}},
		{Kind: "dropped", Name: "Dropped", Rows: []*sidecar.ThreadReviewRow{dropped}},
	}}
	fake := newTestUrHarnessDaemon()
	var latest atomic.Pointer[sidecar.ThreadReview]
	latest.Store(review)
	updates := make(chan struct{}, 1)
	stop := make(chan struct{})
	defer close(stop)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(d *sidecar.Daemon) {
		fake.register(d)
		if err := d.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodKeptCount, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.DaemonKeptReply{}, nil
		}}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{sidecar.ThreadDaemonList, sidecar.ThreadDaemonWatch, sidecar.ThreadDaemonPreview, sidecar.ThreadDaemonApply} {
			err := d.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var p sidecar.ThreadDaemonParams
				if json.Unmarshal(call.Params, &p) != nil {
					return nil, sidecar.ErrThreadInvalid
				}
				if name == sidecar.ThreadDaemonApply {
					fake.record(name, call)
					return nil, sidecar.ErrThreadInvalid
				}
				if call.Confirmed {
					return nil, sidecar.ErrThreadInvalid
				}
				switch name {
				case sidecar.ThreadDaemonPreview:
					if p.Choice == nil || p.Choice.Id != work.Id || p.Choice.Verb != sidecar.ThreadFinish {
						return nil, sidecar.ErrThreadInvalid
					}
					return &sidecar.ThreadPreview{Title: "Review merge", Lines: []string{"Merge this revision"}, Digest: strings.Repeat("e", 64)}, nil
				case sidecar.ThreadDaemonWatch:
					for latest.Load().Cursor == p.After {
						select {
						case <-updates:
						case <-stop:
							return nil, context.Canceled
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
				}
				return latest.Load(), nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	line, out, stderr := newTestUrCli(daemon.socketPath)
	if code := line.main(t.Context(), []string{"ur", "threads"}); code != urExitOk {
		t.Fatalf("line review %d %s", code, stderr)
	}
	cursor := out.String()
	for _, group := range review.Groups {
		for _, entry := range group.Rows {
			_, rest, ok := strings.Cut(cursor, entry.Id)
			if !ok || !strings.Contains(rest, entry.Title) {
				t.Fatal("missing or reordered thread", entry.Id, out.String())
			}
			cursor = rest
		}
	}
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 142, Rows: 30}); err != nil {
		t.Fatal(err)
	}
	child := testUrHarnessConsoleUnixStart(t, master, slave, daemon.socketPath)
	fd := int(master.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	show := func(want ...string) string {
		t.Helper()
		text := ""
		for {
			poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(child.report.Fd()), Events: unix.POLLIN}}
			n, err := unix.Poll(poll, int(urTestTimeout.Milliseconds()))
			if err == unix.EINTR {
				continue
			}
			if err != nil || n == 0 || poll[1].Revents != 0 {
				t.Fatalf("expected %q on terminal: %v, got %q", want, err, text)
			}
			text += string(testUrHarnessConsoleUnixRead(t, fd))
			rest, found := text, true
			for _, label := range want {
				_, rest, found = strings.Cut(rest, label)
				if !found {
					break
				}
			}
			if found {
				return text
			}
		}
	}
	send := func(keys string) {
		t.Helper()
		if _, err := master.WriteString(keys); err != nil {
			t.Fatal(err)
		}
	}
	const down = "\x1b[B"
	const right = "\x1b[C"
	const badge = "2 questions · 3 unmerged"
	const amber = "\x1b[38;5;214m"
	show("[Balance]", amber+badge)
	send("keep my draft" + down + strings.Repeat(right, 5) + "\r")
	groups := []string{"Waiting on you (1)", waiting.Title, "app (2)", app.Title, amber + "192h0m0s", work.Title, "web (1)", web.Title, "Waiting on others (1)", pull.Title, "Recently closed (1)", closed.Title, "Dropped (1)", dropped.Title}
	show(groups...)
	send(strings.Repeat(down, 4) + "\r")
	show(work.Title, work.Next, work.Repository, work.Source, "Finish", "Drop")
	send(strings.Repeat(down, 3) + "\r")
	show("Review merge", "Merge this revision", "Confirm finish")
	send("\x1b")
	show("Get more from your AI", "> keep my draft")
	send("\x03/threads\r")
	show(groups...)
	recent := *review
	recent.Cursor, recent.Amber = strings.Repeat("b", 64), false
	recent.Groups = append([]sidecar.ThreadReviewGroup{}, review.Groups...)
	newWork := *work
	newWork.AgeMillis, newWork.Amber = 0, false
	recent.Groups[1].Rows = []*sidecar.ThreadReviewRow{app, &newWork}
	latest.Store(&recent)
	updates <- struct{}{}
	show("The review changed.", "["+badge+"]")
	latest.Store(&sidecar.ThreadReview{Cursor: strings.Repeat("c", 64), Groups: []sidecar.ThreadReviewGroup{}})
	updates <- struct{}{}
	show("[Nothing left behind]")
	send("\x04")
	child.wait(t)
	if len(fake.callsOf(sidecar.ThreadDaemonApply)) != 0 || len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 {
		t.Fatal("navigation sent a choice or submitted the draft")
	}
}
