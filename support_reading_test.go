//go:build !ios_extension && !sidecar_http && !js

// Exercises the person's paged reading and read mark through an enrolled Sidecar's sealed support store.
package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

const (
	supportReadingSentRef    = "03030303030303030303030303030303"
	supportReadingOtherRef   = "04040404040404040404040404040404"
	supportReadingAwaitedRef = "05050505050505050505050505050505"
	supportReadingPendingRef = "06060606060606060606060606060606"
	supportReadingGivenUpRef = "07070707070707070707070707070707"
	// no other wait of the Sidecar's is this long, so the fixture's clock answers the scope's retries alone
	supportReadingRetryInterval = 1234567 * time.Nanosecond
)

// Counts the support state's reads and durable writes, and runs an armed call after one read.
type supportReadingProbe struct {
	SidecarStoreBackend
	statePath      string
	stateOpens     atomic.Int64
	stateWrites    atomic.Int64
	afterStateOpen atomic.Pointer[func()]
}

// Counts a read of the state, then runs the armed call.
func (self *supportReadingProbe) Open(path string) (io.ReadCloser, error) {
	reader, err := self.SidecarStoreBackend.Open(path)
	if err == nil && path == self.statePath {
		self.stateOpens.Add(1)
		if call := self.afterStateOpen.Swap(nil); call != nil {
			(*call)()
		}
	}
	return reader, err
}

// Counts a durable write of the state.
func (self *supportReadingProbe) SyncDirectory(path string) error {
	if err := self.SidecarStoreBackend.SyncDirectory(path); err != nil {
		return err
	}
	if path == self.statePath {
		self.stateWrites.Add(1)
	}
	return nil
}

// A clock that stays at one time and fires only the scope's retry waits, at once, each after the armed call.
type supportReadingClock struct {
	at     time.Time
	waits  atomic.Int64
	onWait atomic.Pointer[func()]
}

func (self *supportReadingClock) Now() time.Time {
	return self.at
}

func (self *supportReadingClock) After(timeout time.Duration) <-chan time.Time {
	if timeout != supportReadingRetryInterval {
		return make(chan time.Time)
	}
	self.waits.Add(1)
	if call := self.onWait.Load(); call != nil {
		(*call)()
	}
	fired := make(chan time.Time, 1)
	fired <- self.at
	return fired
}

func (self *supportReadingClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	return func() bool { return true }
}

// An enrolled Sidecar, its support client, and the probe and clock under it.
type supportReadingFixture struct {
	backend    *supportReadingProbe
	clock      *supportReadingClock
	enrollment *testEnrollment
	running    *Sidecar
	client     *SupportClient
}

// Opens an enrolled Sidecar on a probed memory backend whose scope retries the fixture's clock answers.
func newSupportReadingFixture(t *testing.T) *supportReadingFixture {
	t.Helper()
	enrollment := &testEnrollment{networkId: NewId(), sidecarId: NewId()}
	backend := &supportReadingProbe{
		SidecarStoreBackend: NewSidecarMemoryBackend(),
		statePath:           networkFilePath(enrollment.networkId, supportStoreName+"/"+supportStateFileName),
	}
	settings := DefaultSupportSettings()
	settings.ScopeRetryInterval = supportReadingRetryInterval
	clock := &supportReadingClock{at: time.Now()}
	_, running := newSupportEnrolledSidecar(t, enrollment, backend, clock, settings)
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	return &supportReadingFixture{backend: backend, clock: clock, enrollment: enrollment, running: running, client: client}
}

// Writes items as the view.
func (self *supportReadingFixture) seed(t *testing.T, items []*supportItem) {
	t.Helper()
	if err := self.client.changeState(func(state *supportState) error {
		state.Items = items
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A page of the fixture's network, which must answer.
func (self *supportReadingFixture) page(t *testing.T, args *SupportPageArgs) *SupportPage {
	t.Helper()
	page, err := self.running.SupportPageForNetwork(t.Context(), self.enrollment.networkId, args)
	if err != nil || page == nil || page.V != 1 {
		t.Fatalf("page %+v answered %+v, %v", args, page, err)
	}
	return page
}

// The badge: the person's unread replies.
func (self *supportReadingFixture) requireBadge(t *testing.T, want int) {
	t.Helper()
	if unread, err := self.client.UnreadReplies(); err != nil || unread != want {
		t.Fatalf("%d unread replies, %v; want %d", unread, err, want)
	}
}

// count items, oldest first a second apart, each the person's message and support's reply to it, none read.
func supportReadingItems(count int, at time.Time) []*supportItem {
	items := make([]*supportItem, count)
	for i := range count {
		millis := at.UnixMilli() - int64(count-i)*1000
		items[i] = &supportItem{
			Entry: strconv.Itoa(100001 + i), Status: "answered", FirstMillis: millis, UpdatedMillis: millis,
			Messages: []*supportItemMessage{
				{Seq: 1, Tier: SupportTierHuman, Text: "Synthetic question.", Millis: millis},
				{Seq: 2, Reply: true, Text: "Synthetic reply.", Millis: millis},
			},
		}
	}
	return items
}

// A thousand items page newest first, each page one read of the state, and paging marks nothing read.
func TestSupportPageReadsTheStateOncePerPage(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	const count = 1000
	const limit = 64
	fixture.seed(t, supportReadingItems(count, fixture.clock.at))
	pages, entries := func() (int, []string) {
		// the state watch reads the state too, at its own marks: held off while the pages are counted
		fixture.client.stateWatchLock.Lock()
		defer fixture.client.stateWatchLock.Unlock()
		pages, entries, cursor := 0, []string{}, ""
		for {
			before := fixture.backend.stateOpens.Load()
			page := fixture.page(t, &SupportPageArgs{After: cursor, Limit: limit})
			if reads := fixture.backend.stateOpens.Load() - before; reads != 1 {
				t.Fatalf("page %d read the state %d times", pages+1, reads)
			}
			pages += 1
			for _, item := range page.Items {
				entries = append(entries, item.Stub.Entry)
				if item.Stub.UnreadReplies != 1 || len(item.Messages) != 2 || item.Messages[0].Unread || !item.Messages[1].Unread {
					t.Fatalf("item %s paged as %+v", item.Stub.Entry, item.Stub)
				}
			}
			if cursor = page.Cursor; cursor == "" {
				return pages, entries
			}
			if count < pages {
				t.Fatal("the pages never ended")
			}
		}
	}()
	if pages != (count+limit-1)/limit || len(entries) != count {
		t.Fatalf("%d pages of %d items, want %d of %d", pages, len(entries), (count+limit-1)/limit, count)
	}
	for i, entry := range entries {
		if want := strconv.Itoa(100001 + count - 1 - i); entry != want {
			t.Fatalf("item %d is %s, want %s", i, entry, want)
		}
	}
	fixture.requireBadge(t, count)
	state, err := fixture.client.loadState()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range state.Items {
		if 0 < item.ReadThrough[""] {
			t.Fatalf("paging marked item %s read", item.Entry)
		}
	}
}

// The mark is the screen's own call: it reads one item through the seq the person saw, the badge counts what is
// left, and a mark never moves back, past what the device holds, nor the agents' marks.
func TestSupportMarkReadMovesTheBadge(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	items := supportReadingItems(3, fixture.clock.at)
	items[0].ReadThrough = map[string]uint32{"agent": 2}
	fixture.seed(t, items)
	networkId := fixture.enrollment.networkId
	fixture.page(t, &SupportPageArgs{Limit: 10})
	fixture.requireBadge(t, 3)

	if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2); err != nil {
		t.Fatal(err)
	}
	fixture.requireBadge(t, 2)
	page := fixture.page(t, &SupportPageArgs{Limit: 10})
	marked := page.Items[slices.IndexFunc(page.Items, func(item *SupportPageItem) bool { return item.Stub.Entry == "100001" })]
	if marked.Stub.UnreadReplies != 0 || marked.Messages[1].Unread {
		t.Fatalf("the marked item paged as %+v", marked.Stub)
	}

	// past the newest the device holds marks through the newest, so a reply that comes later is unread
	if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100002", 99); err != nil {
		t.Fatal(err)
	}
	fixture.requireBadge(t, 1)
	if err := fixture.client.changeState(func(state *supportState) error {
		item := state.item("100002")
		item.Messages = append(item.Messages, &supportItemMessage{Seq: 3, Reply: true, Text: "Synthetic follow-up.", Millis: item.UpdatedMillis})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fixture.requireBadge(t, 2)

	// a mark that would move back writes nothing
	writes := fixture.backend.stateWrites.Load()
	if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 1); err != nil {
		t.Fatal(err)
	}
	if fixture.backend.stateWrites.Load() != writes {
		t.Fatal("a mark that moved nothing wrote the state")
	}
	state, err := fixture.client.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if read := state.item("100001").ReadThrough; read[""] != 2 || read["agent"] != 2 {
		t.Fatalf("the marks are %v", read)
	}
	for _, test := range []struct {
		entry string
		seq   uint32
	}{
		{entry: "999999", seq: 1},
		{entry: "abc", seq: 1},
		{entry: "100003", seq: 0},
	} {
		if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, test.entry, test.seq); SupportRefusalOf(err) != SupportRefusalNotFound {
			t.Fatalf("a mark of %s through %d answered %v", test.entry, test.seq, err)
		}
	}
	fixture.requireBadge(t, 2)
}

// Each message carries what this device holds of what it sent: its client_ref, where its agent ran, its files and its
// bundle, kept while the bundle's attachment is; one from another device carries its client_ref alone. The first page
// lists what still waits.
func TestSupportPageCarriesWhatTheDeviceSent(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	client := fixture.client
	at := fixture.clock.at.UnixMilli()
	log, err := OpenSupportLog(&SupportLogArgs{Directory: t.TempDir(), Settings: client.Settings(), Deferred: true})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	bundle, err := log.Bundle(&SupportLogBundleArgs{Host: &SupportLogBundleHost{Version: supportSentReadVersion}})
	if err != nil {
		t.Fatal(err)
	}
	file := []byte("Synthetic notes.")
	fileHash := sha256.Sum256(file)
	body, err := json.Marshal(&SupportBody{
		V: 1, Product: SupportProductUrnetwork, ClientRef: supportReadingSentRef, Entry: "100001", Tier: SupportTierAgent,
		Text: "Synthetic report.", Sender: &SupportBodySender{Agent: "builder", Where: "device"},
		Bundle: &SupportBodyAttachment{Sha256: hex.EncodeToString(bundle.Manifest.Sha256), Bytes: bundle.Manifest.ByteCount},
		Files:  []*SupportBodyAttachment{{Type: "text", Name: "notes.txt", Sha256: hex.EncodeToString(fileHash[:]), Bytes: int64(len(file))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sent := &supportOutboxItem{
		ClientRef: supportReadingSentRef, Body: body, Entry: "100001", Seq: 1, Agent: "builder", Tier: SupportTierAgent,
		Logs: true, FileCount: 1, Manifest: bundle.Manifest, State: supportOutboxPosted, CreatedMillis: at - 4000,
	}
	if err := client.storeOutboxItem(sent, [][]byte{bundle.Bytes, file}, bundle); err != nil {
		t.Fatal(err)
	}
	approvalId := Id{0x61}
	for _, waiting := range []*supportOutboxItem{
		{ClientRef: supportReadingAwaitedRef, Entry: "100001", State: supportOutboxAwaiting, ApprovalId: &approvalId, CreatedMillis: at - 3000},
		{ClientRef: supportReadingPendingRef, State: supportOutboxPending, CreatedMillis: at - 2000},
		{ClientRef: supportReadingGivenUpRef, State: supportOutboxGivenUp, CreatedMillis: at - 1000},
	} {
		waiting.Body, waiting.Tier = []byte(`{}`), SupportTierHuman
		if err := client.storeOutboxItem(waiting, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	fixture.seed(t, []*supportItem{{
		Entry: "100001", Status: "answered", FirstMillis: at - 4000, UpdatedMillis: at - 4000, Agents: []string{"builder"},
		Messages: []*supportItemMessage{
			{Seq: 1, ClientRef: supportReadingSentRef, Agent: "builder", Tier: SupportTierAgent, Text: "Synthetic report.", Millis: at - 4000},
			{Seq: 2, Reply: true, Text: "Synthetic reply.", Millis: at - 4000},
			{Seq: 3, ClientRef: supportReadingOtherRef, Tier: SupportTierHuman, Text: "Synthetic follow-up.", Millis: at - 4000},
		},
	}})

	page := fixture.page(t, &SupportPageArgs{Limit: 10})
	if len(page.Items) != 1 || len(page.Items[0].Messages) != 3 {
		t.Fatalf("the page is %+v", page)
	}
	messages := page.Items[0].Messages
	wantBundle := SupportPageBundle{
		Events: bundle.Manifest.Events, First: bundle.Manifest.First, Last: bundle.Manifest.Last, Bytes: bundle.Manifest.ByteCount, Kept: true,
	}
	if message := messages[0]; message.ClientRef != supportReadingSentRef || message.Where != "device" || len(message.Files) != 1 ||
		*message.Files[0] != (SupportPageFile{Name: "notes.txt", Type: "text", Bytes: int64(len(file))}) ||
		message.Bundle == nil || *message.Bundle != wantBundle {
		t.Fatalf("the sent message paged as %+v, files %v, bundle %+v", message, message.Files, message.Bundle)
	}
	if reply := messages[1]; reply.ClientRef != "" || reply.Where != "" || reply.Files != nil || reply.Bundle != nil || !reply.Unread {
		t.Fatalf("the reply paged as %+v", reply)
	}
	if other := messages[2]; other.ClientRef != supportReadingOtherRef || other.Where != "" || other.Files != nil || other.Bundle != nil {
		t.Fatalf("another device's message paged as %+v", other)
	}
	wantOutbox := []SupportPageOutbox{
		{ClientRef: supportReadingGivenUpRef, State: "not_sent", CreatedMillis: at - 1000},
		{ClientRef: supportReadingPendingRef, State: "sending", CreatedMillis: at - 2000},
		{ClientRef: supportReadingAwaitedRef, Entry: "100001", State: "awaiting_approval", CreatedMillis: at - 3000, ApprovalId: &approvalId},
	}
	if len(page.Outbox) != len(wantOutbox) {
		t.Fatalf("the outbox paged as %+v", page.Outbox)
	}
	for i, want := range wantOutbox {
		got := *page.Outbox[i]
		if got.ApprovalId != nil && want.ApprovalId != nil && *got.ApprovalId == *want.ApprovalId {
			got.ApprovalId = want.ApprovalId
		}
		if got != want {
			t.Fatalf("outbox %d paged as %+v, want %+v", i, got, want)
		}
	}
	if page := fixture.page(t, &SupportPageArgs{Limit: 10, Status: "answered"}); page.Outbox != nil {
		t.Fatalf("a page of one status listed the outbox: %+v", page.Outbox)
	}

	// the bundle's attachment gone, its message still says what it carried
	store, err := client.supportStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(supportOutboxName(supportReadingSentRef, ".0")); err != nil {
		t.Fatal(err)
	}
	wantBundle.Kept = false
	if message := fixture.page(t, &SupportPageArgs{Limit: 10}).Items[0].Messages[0]; message.Bundle == nil || *message.Bundle != wantBundle {
		t.Fatalf("a message whose bundle is gone paged as %+v", message.Bundle)
	}
}

// A cursor past the last item, and one whose later items left the view, answer an empty page and no cursor; a page
// that names no count takes PageItemCount.
func TestSupportPageAnswersNothingPastTheEnd(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(2, fixture.clock.at))
	first := fixture.page(t, &SupportPageArgs{Limit: 1})
	if len(first.Items) != 1 || first.Items[0].Stub.Entry != "100002" || first.Cursor == "" {
		t.Fatalf("the first page is %+v", first)
	}
	last := fixture.page(t, &SupportPageArgs{After: first.Cursor, Limit: 1})
	if len(last.Items) != 1 || last.Items[0].Stub.Entry != "100001" || last.Cursor != "" || last.Outbox != nil {
		t.Fatalf("the last page is %+v", last)
	}
	if err := fixture.client.changeState(func(state *supportState) error {
		state.Items = state.Items[1:]
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if past := fixture.page(t, &SupportPageArgs{After: first.Cursor, Limit: 1}); len(past.Items) != 0 || past.Cursor != "" {
		t.Fatalf("a page past the end is %+v", past)
	}
	if all := fixture.page(t, &SupportPageArgs{}); len(all.Items) != 1 || all.Items[0].Stub.Entry != "100002" || all.Cursor != "" {
		t.Fatalf("a page of no count named is %+v", all)
	}
}

// A page read across its enrollment's replacement answers from the new enrollment alone: the old enrollment's cursor
// is refused cursor_refused, and the first page reads again.
func TestSupportPageRefusesACursorOfAnEndedEnrollment(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(3, fixture.clock.at))
	first := fixture.page(t, &SupportPageArgs{Limit: 1})
	rebind := func() {
		fixture.enrollment.bind(t, 2, fixture.enrollment.keys)
		fixture.enrollment.commitReplacement(t, fixture.running)
	}
	fixture.backend.afterStateOpen.Store(&rebind)
	awaitReplacement := func() {
		awaitSupportSentReadGeneration(t, fixture.running, 2)
	}
	fixture.clock.onWait.Store(&awaitReplacement)
	page, err := fixture.running.SupportPageForNetwork(t.Context(), fixture.enrollment.networkId, &SupportPageArgs{After: first.Cursor, Limit: 1})
	if page != nil || SupportRefusalOf(err) != SupportRefusalCursorRefused {
		t.Fatalf("the old cursor across the replacement answered %+v, %v", page, err)
	}
	if fixture.backend.afterStateOpen.Load() != nil || fixture.clock.waits.Load() == 0 {
		t.Fatal("the page did not read across the replacement")
	}
	fixture.clock.onWait.Store(nil)
	again := fixture.page(t, &SupportPageArgs{Limit: 1})
	next := fixture.page(t, &SupportPageArgs{After: again.Cursor, Limit: 1})
	if again.Items[0].Stub.Entry != "100003" || len(next.Items) != 1 || next.Items[0].Stub.Entry != "100002" {
		t.Fatalf("the new enrollment paged %+v then %+v", again.Items, next.Items)
	}
}

// A scope a step holds is tried again on the client's clock, ScopeAttemptCount times in all, and then refused
// ErrSupportUnavailable; a step that ends between two attempts lets the next answer.
func TestSupportPageTriesABusyScopeAgain(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	networkId := fixture.enrollment.networkId
	fixture.running.enrollLock.Lock()
	release := func() {
		fixture.running.enrollLock.Unlock()
		fixture.clock.onWait.Store(nil)
	}
	fixture.clock.onWait.Store(&release)
	if page := fixture.page(t, &SupportPageArgs{Limit: 1}); len(page.Items) != 1 || fixture.clock.waits.Load() != 1 {
		t.Fatalf("a page after one busy attempt answered %+v after %d waits", page, fixture.clock.waits.Load())
	}

	attemptCount := fixture.client.Settings().ScopeAttemptCount
	fixture.running.enrollLock.Lock()
	waits := fixture.clock.waits.Load()
	page, pageErr := fixture.running.SupportPageForNetwork(t.Context(), networkId, &SupportPageArgs{Limit: 1})
	markErr := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2)
	fixture.running.enrollLock.Unlock()
	if page != nil || !errors.Is(pageErr, ErrSupportUnavailable) || !errors.Is(markErr, ErrSupportUnavailable) {
		t.Fatalf("a scope held throughout answered %+v, %v and %v", page, pageErr, markErr)
	}
	if waited := fixture.clock.waits.Load() - waits; waited != int64(2*(attemptCount-1)) {
		t.Fatalf("waited %d times for two calls of %d attempts", waited, attemptCount)
	}
	fixture.requireBadge(t, 1)
}
