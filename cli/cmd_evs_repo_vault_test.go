package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// ur evs delete says what a vault holds before it asks, and restore what happens to the newer one; a repo of another
// kind is asked about as before. On a no nothing is sent.
func TestEvsDeleteSaysWhatAVaultHolds(t *testing.T) {
	stateLock := sync.Mutex{}
	calls := []string{}
	kind := protocol.RepoKind_REPO_KIND_VAULT
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{urMethodEvsHolds, urMethodEvsDelete, urMethodEvsRestore} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: name != urMethodEvsHolds, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEvsRepoParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				stateLock.Lock()
				defer stateLock.Unlock()
				calls = append(calls, name)
				if name == urMethodEvsHolds {
					return &urEvsRepoReply{Lines: urEvsHoldsLines(kind, params.Restore)}, nil
				}
				return &urEvsRepoReply{Lines: []string{"done"}}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	repoId := sidecar.NewId().String()
	ask := func(command string, answer string) (string, []string) {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "evs", command, repoId}); code != urExitOk {
			t.Fatalf("ur evs %s: exit %d: %s", command, code, stderr.String())
		}
		stateLock.Lock()
		defer stateLock.Unlock()
		sent := calls
		calls = nil
		return tty.written.String(), sent
	}
	question, sent := ask("delete", "no")
	for _, held := range []string{"chats", "programs", "settings", "delete repo " + repoId} {
		if !strings.Contains(question, held) {
			t.Errorf("the question names no %s: %q", held, question)
		}
	}
	if slices.Contains(sent, urMethodEvsDelete) {
		t.Fatal("a no deleted the vault")
	}
	if _, sent := ask("delete", "yes"); !slices.Equal(sent, []string{urMethodEvsHolds, urMethodEvsDelete}) {
		t.Fatalf("on a yes it sent %v", sent)
	}
	if question, sent := ask("restore", "yes"); !strings.Contains(question, "newer vault") || !slices.Contains(sent, urMethodEvsRestore) {
		t.Fatalf("a restore asked %q and sent %v", question, sent)
	}
	stateLock.Lock()
	kind = protocol.RepoKind_REPO_KIND_GENERAL
	stateLock.Unlock()
	if question, _ := ask("delete", "no"); question != "delete repo "+repoId+" for every member? [y/N] " {
		t.Fatalf("another repo's question: %q", question)
	}
}
