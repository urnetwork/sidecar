// The person is asked about each file an attached harness keeps itself, every time (DESIGN-COMPUTE §37.13; D-SCRUB-8):
// what they read, what they are asked, and what alone reaches the daemon. Synthetic paths, and no harness's folder.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon that answers for harnesses' files as a test says, and records what it was asked to rewrite.
type testUrStoresDaemon struct {
	*testUrDaemon
	// each redactions.stores answer in order, the last one again after it
	views []*sidecar.RedactionStoresView
	// how many searches came, and the ids of each answer
	searches int
	accepted [][]string
}

// Starts it with what a redaction's own answer names.
func startTestUrStoresDaemon(t *testing.T, decided *sidecar.RedactionStoresView, views ...*sidecar.RedactionStoresView) *testUrStoresDaemon {
	t.Helper()
	started := &testUrStoresDaemon{views: views}
	entryIds := []string{strings.Repeat("ab", 32)}
	started.testUrDaemon = startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, handler := range map[string]func(call *sidecar.DaemonCall) (any, error){
			sidecar.RedactionsDaemonMethodPreview: func(call *sidecar.DaemonCall) (any, error) {
				return &sidecar.RedactionPreview{Length: 16, PlacesCounted: true}, nil
			},
			sidecar.RedactionsDaemonMethodRedact: func(call *sidecar.DaemonCall) (any, error) {
				return &sidecar.RedactionDecided{EntryIds: entryIds, Stores: decided}, nil
			},
			sidecar.RedactionsDaemonMethodStores: func(call *sidecar.DaemonCall) (any, error) {
				params := sidecar.RedactionsStoresParams{}
				if json.Unmarshal(call.Params, &params) != nil || !slices.Equal(params.EntryIds, entryIds) || call.Confirmed {
					return nil, errors.New("incorrect search")
				}
				view := started.views[min(started.searches, len(started.views)-1)]
				started.searches += 1
				return view, nil
			},
			sidecar.RedactionsDaemonMethodStoresRedact: func(call *sidecar.DaemonCall) (any, error) {
				params := sidecar.RedactionsStoresRedactParams{}
				if json.Unmarshal(call.Params, &params) != nil || !slices.Equal(params.EntryIds, entryIds) || !call.Confirmed {
					return nil, errors.New("incorrect answer")
				}
				started.accepted = append(started.accepted, params.StoreIds)
				view := *started.views[len(started.views)-1]
				stores := []*sidecar.RedactionStore{}
				for _, store := range view.Stores {
					copied := *store
					if slices.Contains(params.StoreIds, store.Id) {
						copied.State = sidecar.RedactionStoreRedacted
						if store.Kind == sidecar.RedactionStoreHistory {
							copied.State, copied.Reason = sidecar.RedactionStoreWaiting, sidecar.RedactionStoreReasonOpen
						}
					}
					stores = append(stores, &copied)
				}
				return &sidecar.RedactionStoresView{Stores: stores}, nil
			},
		} {
			confirm := name == sidecar.RedactionsDaemonMethodRedact || name == sidecar.RedactionsDaemonMethodStoresRedact
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return handler(call)
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	return started
}

// One offered store.
func testUrStore(id string, name string, kind string, path string) *sidecar.RedactionStore {
	return &sidecar.RedactionStore{Id: id, Harness: strings.ToLower(name), Name: name, Kind: kind, Path: path, Count: 2, State: sidecar.RedactionStoreOffered}
}

// `ur redact` goes on until every file was looked through, names each store, asks about each one, and sends the ids the
// person said yes to and no other.
func TestUrRedactAsksAboutEachStore(t *testing.T) {
	refused := testUrStore("s4", "Codex", sidecar.RedactionStoreDatabase, "/h/state_5.sqlite")
	refused.State, refused.Reason = sidecar.RedactionStoreRefused, sidecar.RedactionStoreReasonDatabase
	stores := []*sidecar.RedactionStore{
		testUrStore("s1", "Claude Code", sidecar.RedactionStoreTranscript, "/h/projects/app/one.jsonl"),
		testUrStore("s2", "Claude Code", sidecar.RedactionStoreHistory, "/h/history.jsonl"),
		testUrStore("s3", "Codex", sidecar.RedactionStoreTranscript, "/h/rollout.jsonl"),
		refused,
	}
	stores[2].Left, stores[2].Sealed = 1, true
	daemon := startTestUrStoresDaemon(t, &sidecar.RedactionStoresView{Stores: stores[:1], Remaining: 9},
		&sidecar.RedactionStoresView{Stores: stores[:2], Remaining: 4},
		&sidecar.RedactionStoresView{Stores: stores, Checked: true, Unsearched: []string{"Gemini CLI"}})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testUrRedactTty{testTty: &testTty{lines: []string{"yes", "yes", "y", "no"}}, secret: []byte("synthetic-phrase")}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "redact"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if daemon.searches != 2 || len(daemon.accepted) != 1 || !slices.Equal(daemon.accepted[0], []string{"s1", "s2"}) {
		t.Errorf("%d searches, and the daemon was asked to rewrite %q", daemon.searches, daemon.accepted)
	}
	if asked := strings.Count(tty.written.String(), "Redact there too, in "); asked != 3 {
		t.Errorf("%d stores were asked about: %s", asked, tty.written.String())
	}
	for _, want := range []string{
		`Also in Claude Code's session transcript "/h/projects/app/one.jsonl": 2 places.`,
		`1 place will keep it, in ids, paths or numbers the harness reads itself.`,
		`so that session may not resume.`,
		`Not changed: Codex's database "/h/state_5.sqlite" still holds it, and ur can't mask a database.`,
		`Gemini CLI keeps its own session files, which ur can't search here.`,
		`Redacted in Claude Code's session transcript "/h/projects/app/one.jsonl": 2 places.`,
		`Waiting: Claude Code's prompt history "/h/history.jsonl" is in use.`,
		`Not changed: Codex's session transcript "/h/rollout.jsonl" still holds it.`,
		`Backups of these files may still hold it.`,
	} {
		if strings.Count(stdout.String(), want) != 1 {
			t.Errorf("not said once: %s\n%s", want, stdout)
		}
	}
	if strings.Count(stdout.String(), "Looking through") != 1 {
		t.Errorf("each search is told of: %s", stdout)
	}
	if strings.Contains(stdout.String(), "could not be read") {
		t.Errorf("a whole search reads as one cut short: %s", stdout)
	}
}

// Many files of one harness are listed one by one and asked about once, and a no sends nothing.
func TestUrRedactionsStoresAsksOnceForMany(t *testing.T) {
	stores := []*sidecar.RedactionStore{}
	ids := []string{}
	for i := range sidecar.DefaultScrubStoreSettings().QuestionCount + 1 {
		ids = append(ids, fmt.Sprintf("s%d", i))
		stores = append(stores, testUrStore(ids[i], "Claude Code", sidecar.RedactionStoreSpill, fmt.Sprintf("/h/tool-results/%d.txt", i)))
	}
	daemon := startTestUrStoresDaemon(t, nil, &sidecar.RedactionStoresView{Stores: stores})
	for _, answer := range []string{"no", "yes"} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), []string{"ur", "redactions", "stores", strings.Repeat("ab", 32)}); code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if strings.Count(stdout.String(), "Also in Claude Code's saved tool output") != len(stores) || !strings.Contains(tty.written.String(), fmt.Sprintf("in all %d of Claude Code's files above?", len(stores))) {
			t.Errorf("the question does not name its files: %s%s", stdout, tty.written.String())
		}
		if !strings.Contains(stdout.String(), "Some of the harnesses' files could not be read") {
			t.Errorf("a search that missed files does not say so: %s", stdout)
		}
		if answer == "no" && (len(daemon.accepted) != 0 || !strings.Contains(stdout.String(), "No harness's file was changed.")) {
			t.Errorf("a no reached the daemon: %q", daemon.accepted)
		}
	}
	if len(daemon.accepted) != 1 || !slices.Equal(daemon.accepted[0], ids) {
		t.Errorf("the one yes sent %q", daemon.accepted)
	}
}

// Every state, kind and reason a store may have has its words, and `ur redactions` lists what was accepted.
func TestUrRedactionStoreWords(t *testing.T) {
	for kind, word := range urRedactionStoreWords {
		for state, want := range map[string]string{
			sidecar.RedactionStoreOffered: "Also in ", sidecar.RedactionStoreRedacted: "Redacted in ", sidecar.RedactionStoreRefused: "Not changed: ",
		} {
			store := testUrStore("s", "Codex", kind, "/h/file")
			store.State, store.Reason = state, sidecar.RedactionStoreReasonVersion
			if line := urRedactionStoreLine(store); !strings.HasPrefix(line, want) || !strings.Contains(line, word) {
				t.Errorf("a %s %s reads: %s", state, kind, line)
			}
		}
	}
	for reason, want := range map[string]string{
		sidecar.RedactionStoreReasonGone:   `Not changed: Codex's session transcript "/h/file" was moved or removed before it could be rewritten. If it was moved, it still holds it: run ur redactions stores abababababab to look again.`,
		sidecar.RedactionStoreReasonSealed: `so that session may not resume once it is masked. To answer for that, run ur redactions stores abababababab.`,
		sidecar.RedactionStoreReasonSize:   `Not changed: Codex's session transcript "/h/file" still holds it, and it is too large.`,
	} {
		store := testUrStore("s", "Codex", sidecar.RedactionStoreTranscript, "/h/file")
		store.State, store.Reason, store.EntryIds = sidecar.RedactionStoreRefused, reason, []string{strings.Repeat("ab", 32)}
		if line := urRedactionStoreLine(store); !strings.HasSuffix(line, want) {
			t.Errorf("a file refused as %s reads: %s", reason, line)
		}
	}
	waiting := testUrStore("s", "Codex", sidecar.RedactionStoreTranscript, "/h/rollout.jsonl")
	waiting.State, waiting.Reason = sidecar.RedactionStoreWaiting, sidecar.RedactionStoreReasonOpen
	cli, stdout, _ := newTestUrCli("")
	printUrRedactions(cli, &sidecar.RedactionListView{Stores: []*sidecar.RedactionStore{waiting}})
	if !strings.Contains(stdout.String(), `Waiting: Codex's session transcript "/h/rollout.jsonl" is in use. It will be rewritten once its session ends.`) {
		t.Errorf("the list does not say what waits: %s", stdout)
	}
	if command := urRedactionStoresCommand([]string{strings.Repeat("ab", 32), "short"}); command != "ur redactions stores abababababab short" {
		t.Errorf("the command to look again is %s", command)
	}
}

// A copy the harness's vendor keeps is named as one, and never as gone for sure where ur can't know (SCRUB-8).
func TestUrRedactNamesTheVendorsCopies(t *testing.T) {
	run := sidecar.NewId()
	for want, sent := range map[string]*sidecar.RedactionSentTo{
		`May have been synced by "Copilot CLI" to your "GitHub" account on `: sidecar.RedactionSentToVendor(sidecar.RedactionSentToSync, "copilot", run, 1796428800000, true),
		`Synced by "Claude Code" to your "Anthropic" account on `:            sidecar.RedactionSentToVendor(sidecar.RedactionSentToSync, "claude", run, 1796428800000, false),
		`May have been sent to "Anthropic" with "Claude Code"'s feedback `:   sidecar.RedactionSentToVendor(sidecar.RedactionSentToFeedback, "claude", run, 1796428800000, true),
	} {
		entry := &sidecar.RedactionEntry{Class: sidecar.ScrubClassVendor, SentTo: []sidecar.RedactionSentTo{*sent}}
		caveats := entry.Caveats()
		if len(caveats) != 1 || caveats[0].Possible != sent.Possible {
			t.Fatalf("%+v has the caveats %+v", sent, caveats)
		}
		if line := urRedactionCaveat(caveats[0]); !strings.HasPrefix(line, want) || !strings.Contains(line, "Redaction cannot remove it there.") {
			t.Errorf("a caveat reads %s", line)
		}
	}
}
