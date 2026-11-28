//go:build !ios_extension && !sidecar_http

// GIT-M13-03's journal tests (DESIGN-DETAILS 8.2.8's journal, as the bundled git keeps it in .git/ur/journal): an
// attempt is written before its POST and reads back whole, a journal that does not read is refused rather than
// repaired, and an attempt whose head never moved is pending until its statement's time bound and the client's margin
// have passed, then dead. git_push_test.go's TestJournalResolvesAfterKill holds the committed and passed outcomes
// against evs.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

// A repository on a fresh directory.
func newGitJournalRepository(t *testing.T) *GitRepository {
	t.Helper()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFileSystem() })
	repository, err := InitGitRepository(context.Background(), &GitInitArgs{FileSystem: fileSystem})
	if err != nil {
		t.Fatal(err)
	}
	return repository
}

func TestJournalRecordsBeforeThePost(t *testing.T) {
	repository := newGitJournalRepository(t)
	journal := repository.journal()
	refId, other := NewId(), NewId()
	newTip := EvsGitOid{1, 2, 3}
	attempt := &EvsGitPublishAttempt{
		PushId: NewId(), StatementSha256: sha256.Sum256([]byte("statement")), BaseVersion: 7,
		BaseChain: sha256.Sum256([]byte("chain")), New: &newTip, TimeMs: 1767225600000, Parts: true,
	}
	if err := journal.record(refId, []byte("main"), attempt); err != nil {
		t.Fatal(err)
	}
	if err := journal.record(other, []byte("feature"), &EvsGitPublishAttempt{PushId: NewId(), BaseVersion: 1}); err != nil {
		t.Fatal(err)
	}
	held, err := repository.PendingPushes()
	if err != nil || len(held) != 2 {
		t.Fatalf("the journal holds %d attempts, %v", len(held), err)
	}
	first := held[0]
	if first.RefId != refId || string(first.RefName) != "main" || first.PushId != attempt.PushId || first.StatementSha256 != attempt.StatementSha256 ||
		first.BaseVersion != 7 || first.BaseChain != attempt.BaseChain || first.Old != nil || first.New == nil || *first.New != newTip ||
		first.TimeMs != attempt.TimeMs || !first.Parts {
		t.Fatalf("the attempt reads back as %+v", first)
	}
	if holds, err := journal.holds(refId); err != nil || !holds {
		t.Fatalf("holds: %v %v", holds, err)
	}
	if err := journal.drop(refId); err != nil {
		t.Fatal(err)
	}
	if held, _ := repository.PendingPushes(); len(held) != 1 || held[0].RefId != other {
		t.Fatalf("after the drop: %+v", held)
	}
	if err := journal.drop(other); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.fileSystem.Lstat(gitJournalName); err == nil {
		t.Fatal("an empty journal left its file")
	}
	// a journal that does not read is refused, never repaired
	if err := gitWriteFile(repository.fileSystem, gitJournalName, []byte(`{"version":1,"attempts":[{"ref_id":"nope"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.PendingPushes(); !errors.Is(err, ErrGitJournalInvalid) {
		t.Fatalf("a journal that does not read: %v", err)
	}
}

// An attempt whose base the head still holds is pending until its time bound and the margin pass, then dead; one in
// parts waits for the longer bound.
func TestJournalPendingUntilItsBound(t *testing.T) {
	repository := newGitJournalRepository(t)
	settings := DefaultEvsSettings()
	repo := &EvsRepo{client: &EvsClient{settings: settings}}
	head := &EvsVerifiedHead{Version: 5}
	sent := time.Unix(1767225600, 0)
	for _, attempt := range []struct {
		parts bool
		bound time.Duration
	}{{parts: false, bound: repository.settings.PushPostBound}, {parts: true, bound: repository.settings.PushSealBound}} {
		journaled := &GitJournalAttempt{BaseVersion: 5, TimeMs: sent.UnixMilli(), Parts: attempt.parts}
		before := sent.Add(attempt.bound + settings.JournalResolveMargin)
		pending, err := repository.judgeAttempt(context.Background(), repo, head, journaled, before)
		if err != nil || pending.Outcome != GitJournalPending {
			t.Fatalf("parts %v at its bound: %+v, %v", attempt.parts, pending, err)
		}
		dead, err := repository.judgeAttempt(context.Background(), repo, head, journaled, before.Add(time.Second))
		if err != nil || dead.Outcome != GitJournalDead {
			t.Fatalf("parts %v past its bound: %+v, %v", attempt.parts, dead, err)
		}
	}
}
