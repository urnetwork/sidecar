//go:build darwin || linux

// Connects a disposable terminal gesture to the existing member-scoped run search.
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const testUrConsoleMemberQuery = "heldconsoleprompt"

// A real Ctrl-R from the admitted slave selects one held run. Ctrl-D leaves the view.
func TestUrHarnessConsoleLocalMemberSearch(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessConsoleMemberChild(t, path)
		return
	}
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 40, Rows: 6}); err != nil {
		t.Fatal(err)
	}
	fd := int(master.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	child := testUrHarnessConsoleUnixStart(t, master, slave, "member-search")
	send := func(ready byte, input string) {
		t.Helper()
		child.step(t, ready)
		if n, err := unix.Write(fd, []byte(input)); err != nil || n != len(input) {
			t.Fatalf("PTY wrote %d of %d bytes: %v", n, len(input), err)
		}
	}
	send('R', "\x12"+testUrConsoleMemberQuery)
	send('S', "\x04")
	child.wait(t)
	// Search returns metadata only. No typed query or private record body is echoed.
	child.screen(t, urConsoleEnterScreen+urConsoleEnablePaste+
		urConsoleDisablePaste+urConsoleResetStyle+urConsoleShowCursor+urConsoleLeaveScreen)
}

// Records one prompt in the synthetic member's actual signed vault and opens it before the local search.
func testUrHarnessConsoleMemberDaemon(t *testing.T) (*urCli, string, sidecar.Id) {
	t.Helper()
	member := newTestUrHarnessMember(t)
	return member.cli, member.running.Identity().NetworkId.String(), member.runId
}

// A daemon hosting one member's device, whose vault holds a run of one prompt.
type testUrHarnessMember struct {
	cli      *urCli
	daemon   *sidecar.Daemon
	world    *testUrFollowWorld
	running  *sidecar.Sidecar
	record   *sidecar.SidecarRecord
	vaultId  sidecar.Id
	runId    sidecar.Id
	memberId sidecar.Id
}

func newTestUrHarnessMember(t *testing.T) *testUrHarnessMember {
	t.Helper()
	world, running, _, record, vault, _ := hostedRecordNote(t, false)
	run := &sidecar.SessionRun{RunId: sidecar.NewId()}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(world.ctx, &sidecar.RunFile{RunId: run.RunId, Harness: sidecar.HarnessRunHarnessName}); err != nil {
		t.Fatal(err)
	}
	journal, err := running.SessionJournal()
	if err != nil {
		t.Fatal(err)
	}
	now := world.net.Clock().Now()
	item := sidecar.NewHarnessPiMessageEntry(sidecar.NewHarnessPiEntryId(), "", now,
		sidecar.NewHarnessPiUserMessage(testUrConsoleMemberQuery, nil, now.UnixMilli()))
	encoded, err := item.Json()
	if err != nil {
		t.Fatal(err)
	}
	// the mark the Harness puts on what the person typed
	encoded = bytes.Replace(encoded, []byte(`"role":"user"`), []byte(`"role":"user","personMessage":true`), 1)
	if _, err := journal.Journal(world.ctx, run, &sidecar.SessionNode{Key: item.Id(), Type: sidecar.SessionNodeMessage, Item: encoded}); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(world.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := record.SessionReader().Open(world.ctx, vault, run.RunId); err != nil {
		t.Fatal(err)
	}
	network := running.Identity().NetworkId
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(network, running); err != nil {
			t.Fatal(err)
		}
		if err := registerUrDaemonMethods(daemon, "test", &urDaemonNetwork{daemon: daemon}, osKeyStoreKeyFile,
			func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	return &testUrHarnessMember{cli: cli, daemon: started.daemon, world: world, running: running, record: record, vaultId: vault, runId: run.RunId,
		memberId: world.networks[0].Owner().MemberId}
}

// Supplies the display and a test-only consumer of exactly one completed search intent.
func testUrHarnessConsoleMemberChild(t *testing.T, path string) {
	ctx, _, report := testUrHarnessConsoleUnixChildContext(t, path)
	output := testUrHarnessConsoleLocalOpen(t, path, os.O_WRONLY)
	info, err := os.Stdin.Stat()
	if err != nil {
		t.Fatal(err)
	}
	fd := int(os.Stdin.Fd())
	before, err := term.GetState(fd)
	if err != nil {
		t.Fatal(err)
	}
	cli, network, run := testUrHarnessConsoleMemberDaemon(t)
	cli.stdin, cli.stdout = os.Stdin, output
	cli.stdinIsTerminal = func() bool { return isTerminal(os.Stdin) }
	cli.stdoutIsTerminal = func() bool { return isTerminal(output) }
	searched, detached := false, false
	cli.harnessConsole = newUrHarnessConsoleLocal(
		func(ctx context.Context, input, display *os.File) bool {
			read, errRead := input.Stat()
			write, errWrite := display.Stat()
			return ctx.Err() == nil && errRead == nil && errWrite == nil && os.SameFile(read, info) && os.SameFile(write, info)
		},
		func(ctx context.Context, _ *urHarnessConsoleTerminal, _ urHarnessConsoleSize, args urHarnessConsoleArgs, input <-chan []byte) error {
			if args.instance != "test" || args.network != network {
				t.Fatal("the command selected a different instance or network")
			}
			decoder := newUrHarnessConsoleDecoder(64)
			defer decoder.close()
			view := urHarnessConsoleInputView{lifetime: decoder.lifetime}
			testUrHarnessConsoleUnixReport(t, report, 'R')
			for !detached {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case data, open := <-input:
					if !open {
						return io.ErrUnexpectedEOF
					}
					decoder.feed(data, func(event *urHarnessConsoleInputEvent) {
						intent := view.apply(event)
						if intent.lifetime != decoder.lifetime {
							t.Fatal("lost current input owner")
						}
						switch intent.kind {
						case urHarnessIntentSearch:
							if searched || !strings.HasPrefix(testUrConsoleMemberQuery, intent.text) {
								t.Fatal("unexpected search")
							}
							if intent.text != testUrConsoleMemberQuery {
								return
							}
							params := &sidecar.HarnessRunsSearchParams{Network: args.network,
								SessionSearchFilter: sidecar.SessionSearchFilter{Query: intent.text}}
							var result sidecar.SessionSearchResult
							if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsSearch, params, true, &result); err != nil ||
								len(result.Runs) != 1 || result.Runs[0].RunId != run || result.Incomplete != nil {
								t.Fatalf("selected member search returned %d runs: %v", len(result.Runs), err)
							}
							params.Network = sidecar.NewId().String()
							var denied sidecar.SessionSearchResult
							err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRunsSearch, params, true, &denied)
							var refusal *sidecar.DaemonRpcError
							if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcFailedPrecondition ||
								len(denied.Runs) != 0 || strings.Contains(err.Error(), intent.text) {
								t.Fatal("a different network did not refuse the search privately")
							}
							searched = true
							testUrHarnessConsoleUnixReport(t, report, 'S')
						case urHarnessIntentDetach:
							if !searched || intent.text != "" {
								t.Fatal("detached early or moved the search query into the draft")
							}
							detached = true
						default:
							t.Fatalf("unexpected intent %d", intent.kind)
						}
					})
				}
			}
			return nil
		})
	if exit := cli.main(ctx, []string{"ur", "--instance=test", "harness", "--network=" + network}); exit != urExitOk || !searched || !detached {
		t.Fatalf("exit %d, searched %v, detached %v", exit, searched, detached)
	}
	after, err := term.GetState(fd)
	if err != nil || !testUrHarnessConsolePtyAttributesRestored(before, after) {
		t.Fatalf("terminal attributes were not restored: %v", err)
	}
}
