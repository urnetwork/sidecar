//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// A clock that says once, at its first reading, that it is read.
type testSearchReadClock struct {
	Clock
	read func()
}

// The time, once read has been told.
func (self *testSearchReadClock) Now() time.Time {
	if read := self.read; read != nil {
		self.read = nil
		read()
	}
	return self.Clock.Now()
}

// A mail store that says once, at its first listing, that it is read.
type testSearchReadStore struct {
	*mailTestStore
	read func()
}

// The names in directory, once read has been told.
func (self *testSearchReadStore) List(ctx context.Context, directory string) ([]string, error) {
	if read := self.read; read != nil {
		self.read = nil
		read()
	}
	return self.mailTestStore.List(ctx, directory)
}

// A member's device whose mailbox holds one message, and an engine that searches everything it reads.
func newTestMailSearchStart(t *testing.T) (*testMemberMailSearch, func() ([]string, error)) {
	t.Helper()
	mail := newTestMemberMailSearch(t, func(month MailYearMonth) []*indexPendingDocument {
		return []*indexPendingDocument{testMailSearchDocument(t, 1, month, 1, "Harbor fees", "the fee rises in May")}
	})
	if err := mail.source.mailJoin().Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	engine, err := NewSearchEngine(&SearchEngineArgs{
		Settings: mail.world.cache.settings, Cache: mail.world.cache.cache, Sync: mail.world.sync, Scope: mail.source, Join: mail.source,
		Gkm: &evsTestReadGkm{newest: 1}, Clock: mail.world.cache.clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	return mail, func() ([]string, error) {
		t.Helper()
		stream, err := engine.Search(t.Context(), &SearchRequest{Text: "harbor", Scope: SearchLatest})
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		paths := []string{}
		for {
			page, progress, done, err := stream.Next()
			if err != nil {
				return nil, err
			}
			for _, hit := range page {
				paths = append(paths, hit.Path)
			}
			if done {
				t.Logf("the search left out %+v", progress.Excluded)
				return paths, nil
			}
		}
	}
}

// A search of everything that starts within the age of the mail table finds mail, also where the table comes of age as
// the search opens the rest of what it searches: the whole mailbox was left out of it then, and only the search's list
// of excluded repos said so (FIND-1).
func TestMemberSearchJudgesTheMailTablesAgeOnce(t *testing.T) {
	mail, search := newTestMailSearchStart(t)
	running, message := mail.source.host.running, MailMessagePath(mail.month, testMailId(1))
	clock := running.clock.(*searchTestClock)
	clock.advance(mail.settings.Search.RefreshInterval - time.Nanosecond)
	join := mail.source.mailJoin()
	if !join.fresh() {
		t.Fatal("the table is old before its age")
	}
	// the clock is first read as the search lists the repos, once it has judged the table
	running.clock = &testSearchReadClock{Clock: clock, read: func() { clock.advance(time.Nanosecond) }}
	paths, err := search()
	if join.fresh() {
		t.Fatal("the table did not come of age beside the search")
	}
	if err != nil || !slices.Equal(paths, []string{message}) {
		t.Fatalf("the search found %q: %v", paths, err)
	}

	// a write at the same moment ends the search, which says so, and the next one finds the message
	if paths, err := search(); err != nil || !slices.Equal(paths, []string{message}) {
		t.Fatalf("a search past the table's age found %q: %v", paths, err)
	}
	running.clock = &testSearchReadClock{Clock: clock, read: join.Invalidate}
	if paths, err := search(); !errors.Is(err, ErrSearchCursorExpired) {
		t.Fatalf("a message that landed as the search opened: it found %q: %v", paths, err)
	}
	if paths, err := search(); err != nil || !slices.Equal(paths, []string{message}) {
		t.Fatalf("the search after it found %q: %v", paths, err)
	}
}

// A message that lands while a search waits for the mail table is in the table's next read: the search waits for that
// one too, within its one wait, and finds mail.
func TestMemberSearchReadsTheMailTableAgainAfterAWrite(t *testing.T) {
	mail, search := newTestMailSearchStart(t)
	client := mail.source.mailClient()
	store := &testSearchReadStore{mailTestStore: mail.mailbox}
	client.views[mail.mailboxId] = NewMailView(&MailViewArgs{MailboxId: mail.mailboxId, Mailbox: store, Settings: DefaultMailStoreSettings()})
	join := mail.source.mailJoin()
	store.read = join.Invalidate
	paths, err := search()
	if store.read != nil {
		t.Fatal("the search did not read the mail table")
	}
	if err != nil || !slices.Equal(paths, []string{MailMessagePath(mail.month, testMailId(1))}) {
		t.Fatalf("the search found %q: %v", paths, err)
	}
}
