//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

package sidecar

// What the daemon's IMAP reads ahead, reads again and keeps.

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// A mailbox that tells a reader where it stands, as evs does, and counts what is read of it.
type testMailImapMovingStore struct {
	*mailTestStore

	stateLock sync.Mutex
	// what its head was moved by beside its writes, and where alone it moved since any mark, nil for anywhere
	moves     int
	moveSpots []string
	// a change of this device waits for the store's holder
	queued bool
	// the lists read
	listReadCount int
	// the bodies being read, and the most at once; each waits while gate is open
	bodyCount    int
	bodyMaxCount int
	gate         chan struct{}
	// what the read of the body at a path fails with
	bodyErrs map[string]error
}

// Counts the reads of an index list.
func (self *testMailImapMovingStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if strings.HasPrefix(path, mailIndexFamily+"/") {
		self.stateLock.Lock()
		self.listReadCount += 1
		self.stateLock.Unlock()
	}
	return self.mailTestStore.Read(ctx, path, maxByteCount)
}

// Holds a body's read at the gate, counts how many run together, and fails those the test names.
func (self *testMailImapMovingStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	gate, bodyErr := func() (chan struct{}, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.bodyCount += 1
		self.bodyMaxCount = max(self.bodyMaxCount, self.bodyCount)
		return self.gate, self.bodyErrs[path]
	}()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.bodyCount -= 1
	}()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	if bodyErr != nil {
		return nil, 0, bodyErr
	}
	return mailTestReadBlob(ctx, self.mailTestStore, path, maxByteCount)
}

// The directory's list, with the spots the test moved since the mark.
func (self *testMailImapMovingStore) listMoves(ctx context.Context, directory string, since *evsHeadMark, own func(version uint64) bool) ([]string, func(path string) bool, *evsHeadMark, error) {
	names, err := self.List(ctx, directory)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mailTestStore.stateLock.Lock()
	defer self.mailTestStore.stateLock.Unlock()
	spots := self.moveSpots
	return names, func(path string) bool {
		return since == nil || spots == nil || slices.Contains(spots, path)
	}, &evsHeadMark{version: uint64(1 + self.moves + self.mailTestStore.writeCount)}, err
}

// The same store, which is its own holder.
func (self *testMailImapMovingStore) readAtHolder(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	return self.Read(ctx, path, maxByteCount)
}

// The same store, which is its own holder.
func (self *testMailImapMovingStore) writeAtHolder(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	return self.Write(ctx, writes)
}

// The same store, which is its own holder.
func (self *testMailImapMovingStore) listAtHolder(ctx context.Context, directory string) ([]string, error) {
	return self.List(ctx, directory)
}

// One flag that waits, where the test queued it.
func (self *testMailImapMovingStore) queuedPaths(ctx context.Context, directory string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.queued && directory == mailFlagFamily {
		return []string{mailFlagFamily + "/waiting"}, nil
	}
	return nil, nil
}

// Makes change under the store's lock.
func (self *testMailImapMovingStore) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

// The lists read since the last call.
func (self *testMailImapMovingStore) listReads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := self.listReadCount
	self.listReadCount = 0
	return count
}

// A world whose one mailbox is a testMailImapMovingStore of count messages, with groups where wanted.
func newTestMailImapMovingWorld(t *testing.T, settings *MailImapServerSettings, count uint64, groups func(ctx context.Context, repoId Id) (mailStore, error)) (*testMailImapWorld, *testMailImapMovingStore) {
	t.Helper()
	world := newTestMailImapWorld(t, settings)
	network := world.networks[0]
	moving := &testMailImapMovingStore{mailTestStore: newMailTestStore()}
	for n := uint64(1); n <= count; n += 1 {
		testMailImapDeliver(t, moving.mailTestStore, n, testMailImapBaseMillis+n*1000)
	}
	store, err := NewMailImapStore(&MailImapStoreArgs{
		MailboxId: testMailMailboxId, Mailbox: moving, Groups: groups, Hlc: NewMailHlc(world.clock), SidecarId: testMailImapSidecarId,
		State: newTestMemoryStore(), Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	network.mailbox, network.store = moving.mailTestStore, store
	network.account.Store = func() (*MailImapStore, error) { return store, nil }
	return world, moving
}

// A client signed in with INBOX selected.
func (self *testMailImapWorld) signedIn(handler *imapclient.UnilateralDataHandler) *imapclient.Client {
	self.t.Helper()
	client := self.client(handler)
	if err := client.Login(MailLocalCredentialUser, self.networks[0].secret).Wait(); err != nil {
		self.t.Fatal(err)
	}
	if _, err := client.Select("INBOX", nil).Wait(); err != nil {
		self.t.Fatal(err)
	}
	return client
}

// A folder is read again only once its mailbox moved: a command, and another connection, after nothing moved read no
// list, and what another device wrote shows at the next command.
func TestMailImapReadsAFolderAgainOnceItMoved(t *testing.T) {
	world, moving := newTestMailImapMovingWorld(t, nil, 3, nil)
	counts := make(chan uint32, 16)
	client := world.signedIn(&imapclient.UnilateralDataHandler{Mailbox: func(data *imapclient.UnilateralDataMailbox) {
		if data.NumMessages != nil {
			counts <- *data.NumMessages
		}
	}})
	if reads := moving.listReads(); reads == 0 {
		t.Fatal("the first look read no list")
	}
	noop := func(step string, want bool) {
		t.Helper()
		if err := client.Noop().Wait(); err != nil {
			t.Fatal(err)
		}
		if reads := moving.listReads(); (0 < reads) != want {
			t.Errorf("%s: the next command read %d lists", step, reads)
		}
	}
	noop("nothing moved", false)
	if messages, err := client.Fetch(imap.SeqSetNum(1, 2, 3), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{{Peek: true}}}).Collect(); err != nil || len(messages) != 3 {
		t.Fatalf("%d messages, %v", len(messages), err)
	}
	world.signedIn(nil)
	if reads := moving.listReads(); reads != 0 {
		t.Errorf("a fetch and a second connection read %d lists of a mailbox that stood", reads)
	}

	testMailImapDeliver(t, moving.mailTestStore, 4, testMailImapBaseMillis+4000)
	moving.set(func() { moving.moves += 1 })
	noop("a message came", true)
	select {
	case count := <-counts:
		if count != 4 {
			t.Errorf("the client was told of %d messages", count)
		}
	default:
		t.Error("the client was told of no new message")
	}
	noop("after it showed", false)

	if _, err := client.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Collect(); err != nil {
		t.Fatal(err)
	}
	// the folder may be read for the flag it wrote
	if err := client.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	moving.listReads()
	noop("after its own flag", false)
	if err := world.networks[0].store.PurgeMail(context.Background(), testMailMailboxId, []Id{testMailId(2)}); err != nil {
		t.Fatal(err)
	}
	noop("a message was purged here", true)
	moving.set(func() { moving.queued = true })
	noop("a change waits", true)
	noop("a change still waits", true)
	moving.set(func() { moving.queued = false })
	// which may find the snapshot from before the change waited, the mailbox standing where it stood then
	if err := client.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	moving.listReads()
	noop("it waits no more and nothing moved", false)
}

// Beside months that stand, a folder's moved month alone is read again: its new message and another device's flag show,
// the other months' messages staying as they were.
func TestMailImapReadsTheMovedMonthAlone(t *testing.T) {
	world, moving := newTestMailImapMovingWorld(t, nil, 0, nil)
	const month = uint64(31 * 24 * 3600 * 1000)
	for n := range uint64(3) {
		testMailImapDeliver(t, moving.mailTestStore, n+1, testMailImapBaseMillis+n*month)
	}
	store := world.networks[0].store
	first, err := store.Select(t.Context(), "INBOX")
	if err != nil || len(first.Messages) != 3 {
		t.Fatalf("%+v, %v", first, err)
	}
	whole := moving.listReads()
	middle := MailYearMonthOf(testMailImapBaseMillis + month)

	testMailImapDeliver(t, moving.mailTestStore, 4, testMailImapBaseMillis+month+1000)
	moving.set(func() {
		moving.moves += 1
		moving.moveSpots = []string{MailIndexDirectory(middle)}
	})
	second, err := store.Select(t.Context(), "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	if reads := moving.listReads(); reads == 0 || whole <= reads {
		t.Errorf("a message in one month read %d lists, the whole folder %d", reads, whole)
	}
	held := []string{}
	for _, message := range second.Messages {
		held = append(held, fmt.Sprintf("%d:%d", message.Uid, slices.IndexFunc([]Id{testMailId(1), testMailId(2), testMailId(3), testMailId(4)}, func(id Id) bool { return id == message.Key.Id })+1))
	}
	if want := "1:1 2:2 3:3 4:4"; strings.Join(held, " ") != want {
		t.Errorf("the folder holds %q, not %q", held, want)
	}
	if second.Messages[0] != first.Messages[0] || second.Messages[2] != first.Messages[2] {
		t.Error("a month that stood was read again")
	}

	// flags another device set in the first month, which its own directory tells of
	other, err := NewMailImapStore(&MailImapStoreArgs{
		MailboxId: testMailMailboxId, Mailbox: moving.mailTestStore, Hlc: NewMailHlc(world.clock), SidecarId: testMailId(0xee), State: newTestMemoryStore(), Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.SetFlags(t.Context(), "INBOX", first.Messages[:1], []*MailImapFlagChange{{Flag: string(imap.FlagFlagged), Set: true}}); err != nil {
		t.Fatal(err)
	}
	moving.set(func() { moving.moveSpots = []string{MailFlagDirectory(first.Messages[0].Key.Month)} })
	third, err := store.Select(t.Context(), "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	if len(third.Messages) != 4 || !third.Messages[0].Flags.Flagged || first.Messages[0].Flags.Flagged || third.Messages[3] != second.Messages[3] {
		t.Errorf("after another device's flag the folder holds %d messages, the first flagged %t", len(third.Messages), third.Messages[0].Flags.Flagged)
	}
	runtime.KeepAlive(first)
	runtime.KeepAlive(second)
}

// Sessions that ask for a folder together read it once.
func TestMailImapSessionsReadAFolderOnce(t *testing.T) {
	world, moving := newTestMailImapMovingWorld(t, nil, 3, nil)
	store := world.networks[0].store
	snapshots := make([]*MailImapSnapshot, 8)
	var selects sync.WaitGroup
	for index := range snapshots {
		selects.Go(func() {
			snapshot, err := store.Select(t.Context(), "INBOX")
			if err != nil {
				t.Error(err)
			}
			snapshots[index] = snapshot
		})
	}
	selects.Wait()
	reads := moving.listReads()
	for _, snapshot := range snapshots {
		if snapshot != snapshots[0] {
			t.Error("two sessions hold a folder each")
		}
	}
	single, alone := newTestMailImapMovingWorld(t, nil, 3, nil)
	if _, err := single.networks[0].store.Select(t.Context(), "INBOX"); err != nil {
		t.Fatal(err)
	}
	if want := alone.listReads(); reads != want {
		t.Errorf("eight sessions read %d lists, one %d", reads, want)
	}
}

// A mailbox that references a group's message is read at each command, since the group's own repo moves by itself.
func TestMailImapReadsAGroupsFolderEachTime(t *testing.T) {
	group := newMailTestStore()
	world, moving := newTestMailImapMovingWorld(t, nil, 1, func(ctx context.Context, repoId Id) (mailStore, error) { return group, nil })
	client := world.signedIn(nil)
	moving.listReads()
	if err := client.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	if reads := moving.listReads(); reads != 0 {
		t.Errorf("with no reference yet a command read %d lists", reads)
	}
	moving.mailTestStore.put(MailGroupRefPath(MailYearMonthOf(testMailImapBaseMillis), testMailId(9)), testMailId(8).Bytes())
	moving.set(func() { moving.moves += 1 })
	for range 2 {
		if err := client.Noop().Wait(); err != nil {
			t.Fatal(err)
		}
		if reads := moving.listReads(); reads == 0 {
			t.Error("a command read no list beside a group's message")
		}
	}
}

// The store of a test, which reads bodies together too and keeps what each read took.
type testMailImapTogetherStore struct {
	*testMailImapMovingStore
	togethers  [][]string
	closeCount int
	// the paths it leaves to a read of their own
	alone map[string]bool
}

// The store itself, which reads together.
func (self *testMailImapTogetherStore) together() mailTogether {
	return self
}

// Counts the close.
func (self *testMailImapTogetherStore) close() {
	self.set(func() { self.closeCount += 1 })
}

// Records the paths, and reads them all but those the test leaves for a read alone.
func (self *testMailImapTogetherStore) read(ctx context.Context, paths []string, maxByteCount int64) []*Blob {
	self.set(func() { self.togethers = append(self.togethers, paths) })
	blobs := make([]*Blob, len(paths))
	for index, path := range paths {
		if !self.alone[path] {
			blobs[index], _, _ = mailTestReadBlob(ctx, self.mailTestStore, path, maxByteCount)
		}
	}
	return blobs
}

// A FETCH takes small messages together, in order and each its own; a large one by itself, and one the store leaves
// out by itself too.
func TestMailImapFetchReadsSmallMessagesTogether(t *testing.T) {
	const count = 11
	for _, each := range []struct {
		togetherByteCount int64
		want              [][2]int
	}{
		{togetherByteCount: 8 * 1024, want: [][2]int{{0, 4}, {4, 8}, {8, 11}}},
		// none is small
		{togetherByteCount: 1},
	} {
		func() {
			defer nameTestCase(t, fmt.Sprint(each.togetherByteCount))()
			settings := DefaultMailImapServerSettings()
			settings.FetchTogetherCount, settings.FetchTogetherByteCount = 4, each.togetherByteCount
			world, moving := newTestMailImapMovingWorld(t, settings, count, nil)
			together := &testMailImapTogetherStore{testMailImapMovingStore: moving, alone: map[string]bool{}}
			store, err := NewMailImapStore(&MailImapStoreArgs{
				MailboxId: testMailMailboxId, Mailbox: together, Hlc: NewMailHlc(world.clock), SidecarId: testMailImapSidecarId,
				State: newTestMemoryStore(), Clock: world.clock,
			})
			if err != nil {
				t.Fatal(err)
			}
			world.networks[0].account.Store = func() (*MailImapStore, error) { return store, nil }
			snapshot, err := store.Select(t.Context(), "INBOX")
			if err != nil || len(snapshot.Messages) != count {
				t.Fatalf("%+v, %v", snapshot, err)
			}
			paths := []string{}
			for _, message := range snapshot.Messages {
				paths = append(paths, MailMessagePath(message.Key.Month, message.Key.Id))
			}
			together.alone[paths[1]] = true

			client := world.signedIn(nil)
			all := imap.SeqSet{}
			all.AddRange(1, 0)
			messages, err := client.Fetch(all, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}}}).Collect()
			if err != nil || len(messages) != count {
				t.Fatalf("%d messages, %v", len(messages), err)
			}
			for index, message := range messages {
				want, _, err := moving.mailTestStore.Read(t.Context(), paths[index], 1024*1024)
				if err != nil || message.UID != imap.UID(index+1) || len(message.BodySection) != 1 || string(message.BodySection[0].Bytes) != string(want) {
					t.Errorf("message %d is another's: %v", index+1, err)
				}
			}
			taken, want := [][]string{}, [][]string{}
			closeCount := 0
			moving.set(func() { taken, closeCount = append(taken, together.togethers...), together.closeCount })
			for _, bounds := range each.want {
				want = append(want, paths[bounds[0]:bounds[1]])
			}
			if fmt.Sprint(taken) != fmt.Sprint(want) {
				t.Errorf("the reads took %v, not %v", taken, want)
			}
			if closed := closeCount == 1; closed != (0 < len(want)) {
				t.Errorf("%d readers were closed", closeCount)
			}
		}()
	}
}

// A FETCH reads up to FetchAheadCount messages at once, within FetchAheadByteCount, and answers them in order; one cut
// short leaves no read running.
func TestMailImapFetchReadsAhead(t *testing.T) {
	const count = 20
	for _, each := range []struct {
		aheadCount     int
		aheadByteCount int64
		want           int
	}{
		{aheadCount: 4, aheadByteCount: 1024 * 1024, want: 4},
		{aheadCount: 1, aheadByteCount: 1024 * 1024, want: 1},
		{aheadCount: 0, aheadByteCount: 1024 * 1024, want: 1},
		{aheadCount: 4, aheadByteCount: 0, want: 1},
	} {
		func() {
			defer nameTestCase(t, fmt.Sprintf("%d in %d", each.aheadCount, each.aheadByteCount))()
			settings := DefaultMailImapServerSettings()
			settings.FetchAheadCount, settings.FetchAheadByteCount = each.aheadCount, each.aheadByteCount
			world, moving := newTestMailImapMovingWorld(t, settings, count, nil)
			client := world.signedIn(nil)
			store := world.networks[0].store
			snapshot, err := store.Select(t.Context(), "INBOX")
			if err != nil {
				t.Fatal(err)
			}
			// every read that may begin has begun before one ends
			gate := make(chan struct{})
			moving.set(func() { moving.gate = gate })
			bodies := newMailImapBodies(world.server, store, snapshot.Messages)
			taken := make(chan error, 1)
			go func() {
				raw, err := bodies.Take(0)
				if raw != nil {
					raw.Close()
				}
				taken <- err
			}()
			for {
				begun := 0
				moving.set(func() { begun = moving.bodyCount })
				if begun == each.want {
					break
				}
				select {
				case err := <-taken:
					t.Fatalf("the first body came with %d reads begun, not %d: %v", begun, each.want, err)
				case <-t.Context().Done():
					t.Fatal("the reads never began")
				default:
				}
			}
			close(gate)
			if err := <-taken; err != nil {
				t.Fatal(err)
			}
			bodies.Close()
			moving.set(func() {
				if moving.bodyCount != 0 || moving.bodyMaxCount != each.want {
					t.Errorf("%d reads run on, %d ran at once", moving.bodyCount, moving.bodyMaxCount)
				}
				moving.gate = nil
			})

			all := imap.SeqSet{}
			all.AddRange(1, 0)
			messages, err := client.Fetch(all, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}}}).Collect()
			if err != nil || len(messages) != count {
				t.Fatalf("%d messages, %v", len(messages), err)
			}
			if !slices.IsSortedFunc(messages, func(a *imapclient.FetchMessageBuffer, b *imapclient.FetchMessageBuffer) int {
				return int(a.UID) - int(b.UID)
			}) {
				t.Error("the messages came out of order")
			}
			for index, message := range messages {
				want, _, err := moving.mailTestStore.Read(t.Context(), MailMessagePath(snapshot.Messages[index].Key.Month, snapshot.Messages[index].Key.Id), 1024*1024)
				if err != nil || len(message.BodySection) != 1 || string(message.BodySection[0].Bytes) != string(want) {
					t.Errorf("message %d is another's: %v", index+1, err)
				}
			}
		}()
	}
}

// A message whose bytes cannot be read now is named by a NO after the ones that were read, so a mail program asks again
// and does not take it as gone; the next FETCH gives it. One that is lost for good is left out of an answer that ends OK,
// so no program asks for ever.
func TestMailImapFetchTellsAnUnreadMessageFromALostOne(t *testing.T) {
	const count = 5
	world, moving := newTestMailImapMovingWorld(t, DefaultMailImapServerSettings(), count, nil)
	client := world.signedIn(nil)
	if _, err := client.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		t.Fatal(err)
	}
	path := MailMessagePath(MailYearMonthOf(testMailImapBaseMillis+3000), testMailId(3))
	fetch := func(failure error) (int, error) {
		t.Helper()
		moving.set(func() { moving.bodyErrs = map[string]error{path: failure} })
		all := imap.SeqSet{}
		all.AddRange(1, count)
		messages, err := client.Fetch(all, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}}}).Collect()
		return len(messages), err
	}
	for _, failure := range []error{
		errors.New("the store is away"), context.DeadlineExceeded, ErrEvsObjectMissing, ErrEvsUnauthorized,
		fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable),
	} {
		read, err := fetch(failure)
		var imapErr *imap.Error
		if read != count-1 || !errors.As(err, &imapErr) || imapErr.Type != imap.StatusResponseTypeNo || imapErr.Code != imap.ResponseCodeUnavailable {
			t.Errorf("%v: %d messages, %v", failure, read, err)
		}
		if read, err := fetch(nil); read != count || err != nil {
			t.Errorf("after %v: %d messages, %v", failure, read, err)
		}
	}
	for _, failure := range []error{
		ErrEvsPathAbsent, ErrMailImapMessagePurged, ErrMailStoreTooLarge, ErrEvsErased, fmt.Errorf("%w: the seal does not open", ErrEvsSealInvalid),
	} {
		if read, err := fetch(failure); read != count-1 || err != nil {
			t.Errorf("%v: %d messages, %v", failure, read, err)
		}
	}
}
