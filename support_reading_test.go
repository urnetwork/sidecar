//go:build !ios_extension && !sidecar_http && !js

// Exercises the person's paged reading and read mark through an enrolled Sidecar's sealed support store.
package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	supportReadingSentRef    = "03030303030303030303030303030303"
	supportReadingOtherRef   = "04040404040404040404040404040404"
	supportReadingAwaitedRef = "05050505050505050505050505050505"
	supportReadingPendingRef = "06060606060606060606060606060606"
	supportReadingGivenUpRef = "07070707070707070707070707070707"
	// no other wait of the Sidecar's is this long, so the fixture's clock answers the scope's retries alone
	supportReadingRetryInterval = 1234567 * time.Nanosecond
	// the fixture scope's attempts: its clock fires each retry at once, and the Sidecar's start and the connection
	// lifecycle's loop, which an authority's install wakes (oauth_lifecycle.go), may hold a scope lock a moment, so a
	// few would end before such a step does; a test that holds a lock throughout counts them from the settings
	supportReadingAttemptCount = 100_000
)

// Counts the support state's reads and durable writes, and runs an armed call after one read.
type supportReadingProbe struct {
	SidecarStoreBackend
	statePath      string
	stateOpens     atomic.Int64
	stateWrites    atomic.Int64
	afterStateOpen atomic.Pointer[func()]
	afterFileSync  atomic.Pointer[func()]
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

// Wraps a real sealed temporary file at the last stage before its owner-checked rename.
func (self *supportReadingProbe) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &supportReadingProbeFile{SidecarStoreBackendFile: file, probe: self}, nil
}

type supportReadingProbeFile struct {
	SidecarStoreBackendFile
	probe *supportReadingProbe
}

// Runs the armed ownership change after the staged state is complete and synced. The network's other stores write files of
// their own meanwhile, which name no path yet, so the writer decides.
func (self *supportReadingProbeFile) Sync() error {
	if err := self.SidecarStoreBackendFile.Sync(); err != nil {
		return err
	}
	if self.probe.afterFileSync.Load() == nil || !supportStateWriting() {
		return nil
	}
	if call := self.probe.afterFileSync.Swap(nil); call != nil {
		(*call)()
	}
	return nil
}

// Whether the caller runs inside a change of the support state, or inside a read mark, which writes the state by itself.
func supportStateWriting() bool {
	return supportCalledFrom("changeStateForWithStoreLock", "markReadIn")
}

// Whether the caller runs inside one of the named methods of the support client.
func supportCalledFrom(methods ...string) bool {
	callers := make([]uintptr, 64)
	frames := runtime.CallersFrames(callers[:runtime.Callers(1, callers)])
	for {
		frame, more := frames.Next()
		if slices.ContainsFunc(methods, func(method string) bool {
			return strings.HasSuffix(frame.Function, ".(*SupportClient)."+method)
		}) {
			return true
		}
		if !more {
			return false
		}
	}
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

// An enrolled Sidecar, its support client, the verified config it installed, and the probe and clock under it.
type supportReadingFixture struct {
	backend    *supportReadingProbe
	clock      *supportReadingClock
	enrollment *testEnrollment
	running    *Sidecar
	client     *SupportClient
	config     *ConfigClient
	person     testConfigDevice
	other      testConfigDevice
}

// Opens an enrolled Sidecar on a probed memory backend whose scope retries the fixture's clock answers.
func newSupportReadingFixture(t *testing.T) *supportReadingFixture {
	t.Helper()
	net := newTestConfigNet(t)
	_, other := net.consentedMember("other support member")
	fixture := newSupportReadingFixtureWithNetwork(t, net, net.owner, time.Now())
	fixture.other = other
	return fixture
}

// Opens the keychain with an identity that the fixture's actual signed config admitted.
func newSupportReadingFixtureWithNetwork(t *testing.T, net *testConfigNet, device testConfigDevice, now time.Time) *supportReadingFixture {
	t.Helper()
	return newSupportReadingFixtureWithAttempts(t, net, device, now, supportReadingAttemptCount)
}

// The same with the scope's attempts a test sets.
func newSupportReadingFixtureWithAttempts(t *testing.T, net *testConfigNet, device testConfigDevice, now time.Time, attemptCount int) *supportReadingFixture {
	t.Helper()
	clock := &supportReadingClock{at: now}
	fixture := newSupportReadingFixtureOnClock(t, net, device, clock, attemptCount)
	fixture.clock = clock
	return fixture
}

// The same on a host's clock, nil for a host that sets none.
func newSupportReadingFixtureOnClock(t *testing.T, net *testConfigNet, device testConfigDevice, clock Clock, attemptCount int) *supportReadingFixture {
	t.Helper()
	enrollment := &testEnrollment{networkId: net.networkId, sidecarId: device.sidecarId, keys: supportReadingKeys(t, device)}
	backend := &supportReadingProbe{
		SidecarStoreBackend: NewSidecarMemoryBackend(),
		statePath:           networkFilePath(enrollment.networkId, supportStoreName+"/"+supportStateFileName),
	}
	settings := DefaultSupportSettings()
	settings.ScopeRetryInterval = supportReadingRetryInterval
	settings.ScopeAttemptCount = attemptCount
	_, running := newSupportEnrolledSidecar(t, enrollment, backend, clock, settings)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	config := &ConfigClient{ctx: ctx, args: &ConfigClientArgs{NetworkId: net.networkId}, callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()}
	config.configLog.Store(net.log)
	t.Cleanup(running.InstallAuthority(config.Authority()))
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	return &supportReadingFixture{backend: backend, enrollment: enrollment, running: running, client: client, config: config, person: device}
}

// Turns support on for a person who agreed to its notice. The service's calls end inside the test, unanswered, so a pass
// that a message wakes posts nothing to the host it names.
func (self *supportReadingFixture) openService() {
	unreachable := supportReadingEventTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("the test's support service answers nobody")
	})
	self.client.service = newSupportService(&http.Client{Transport: unreachable}, self.client.settings)
	sources := &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2}
	self.client.SetSources(sources.all())
	self.client.settings.ServiceEnabled = true
}

// Holds the config client's lock as a follow of the network's log does, until end. The tries are a device's own
// meanwhile: the fixture's many each read the config anew.
func (self *supportReadingFixture) follow() (end func()) {
	settings := self.client.settings
	attemptCount := settings.ScopeAttemptCount
	settings.ScopeAttemptCount = DefaultSupportSettings().ScopeAttemptCount
	self.config.followLock.Lock()
	return func() {
		self.config.followLock.Unlock()
		settings.ScopeAttemptCount = attemptCount
	}
}

// Uses the signed member device's test identity and a freshly generated synthetic client key.
func supportReadingKeys(t *testing.T, device testConfigDevice) *sidecarIdentityKeys {
	t.Helper()
	keys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear(keys.identitySeed)
	keys.identitySeed = device.key.Seed()
	t.Cleanup(keys.erase)
	return keys
}

// Commits and adopts the next signed binding on the same network and intentionally retained store.
func (self *supportReadingFixture) selectPerson(t *testing.T, person testConfigDevice, generation int64) {
	t.Helper()
	self.enrollment.sidecarId = person.sidecarId
	self.enrollment.keys = supportReadingKeys(t, person)
	self.enrollment.bind(t, generation, self.enrollment.keys)
	record, ok := self.running.networkRecordOf(self.enrollment.networkId)
	if !ok {
		t.Fatal("the synthetic member has no enrollment")
	}
	record.SidecarId, record.ClientId, record.Generation = person.sidecarId, self.enrollment.clientId, generation
	if err := self.running.instance.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	self.running.wake()
	awaitSupportSentReadGeneration(t, self.running, generation)
}

// Removes the fixture's verified config, as a device whose config does not stand (not followed yet, forked,
// unconfirmed or rederiving) has none, until the answer installs it again.
func (self *supportReadingFixture) unverify(t *testing.T) (reinstall func()) {
	t.Helper()
	self.running.InstallAuthority(nil)
	return func() {
		t.Cleanup(self.running.InstallAuthority(self.config.Authority()))
	}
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
	owner, err := client.captureSupportWriteOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.storeOutboxItem(t.Context(), owner, sent, [][]byte{bundle.Bytes, file}, bundle); err != nil {
		t.Fatal(err)
	}
	approvalId := Id{0x61}
	for _, waiting := range []*supportOutboxItem{
		{ClientRef: supportReadingAwaitedRef, Entry: "100001", State: supportOutboxAwaiting, ApprovalId: &approvalId, CreatedMillis: at - 3000},
		{ClientRef: supportReadingPendingRef, State: supportOutboxPending, CreatedMillis: at - 2000},
		{ClientRef: supportReadingGivenUpRef, State: supportOutboxGivenUp, CreatedMillis: at - 1000},
	} {
		waiting.Body, waiting.Tier = []byte(`{}`), SupportTierHuman
		if err := client.storeOutboxItem(t.Context(), owner, waiting, nil, nil); err != nil {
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
		// the whole message's slices compare by value (AN-41)
		if !reflect.DeepEqual(got, want) {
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

// A page that was already reading when the enrollment changed refuses, its check after the read trying again only a
// lock the replacement's next start holds, never the scope that moved. A new call refuses the old cursor.
func TestSupportPageRefusesACursorOfAnEndedEnrollment(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(3, fixture.clock.at))
	first := fixture.page(t, &SupportPageArgs{Limit: 1})
	rebind := func() {
		fixture.enrollment.bind(t, 2, fixture.enrollment.keys)
		fixture.enrollment.commitReplacement(t, fixture.running)
	}
	fixture.backend.afterStateOpen.Store(&rebind)
	page, err := fixture.running.SupportPageForNetwork(t.Context(), fixture.enrollment.networkId, &SupportPageArgs{After: first.Cursor, Limit: 1})
	if page != nil || !errors.Is(err, ErrSupportBusy) {
		t.Fatalf("the in-flight page across the replacement answered %+v, %v", page, err)
	}
	if fixture.backend.afterStateOpen.Load() != nil {
		t.Fatal("the page did not read across the replacement")
	}
	awaitSupportSentReadGeneration(t, fixture.running, 2)
	page, err = fixture.running.SupportPageForNetwork(t.Context(), fixture.enrollment.networkId, &SupportPageArgs{After: first.Cursor, Limit: 1})
	if page != nil || SupportRefusalOf(err) != SupportRefusalCursorRefused {
		t.Fatalf("the old cursor across the replacement answered %+v, %v", page, err)
	}
	again := fixture.page(t, &SupportPageArgs{Limit: 1})
	next := fixture.page(t, &SupportPageArgs{After: again.Cursor, Limit: 1})
	if again.Items[0].Stub.Entry != "100003" || len(next.Items) != 1 || next.Items[0].Stub.Entry != "100002" {
		t.Fatalf("the new enrollment paged %+v then %+v", again.Items, next.Items)
	}
}

// A normal first page belongs to the member that opened it even when the network and sealed store stay the same.
func TestSupportFirstPageKeepsItsSignedMember(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(2, fixture.clock.at))
	networkId := fixture.enrollment.networkId
	first := fixture.page(t, &SupportPageArgs{Limit: 1})
	fixture.client.stateWatchLock.Lock()
	defer fixture.client.stateWatchLock.Unlock()
	selectOther := func() { fixture.selectPerson(t, fixture.other, 2) }
	fixture.backend.afterStateOpen.Store(&selectOther)
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), networkId, &SupportPageArgs{Limit: 1}); page != nil || !errors.Is(err, ErrSupportBusy) {
		t.Fatalf("a page across the signed member change answered %+v, %v", page, err)
	}
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), networkId, &SupportPageArgs{Limit: 1}); page != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("another signed member read the retained state: %+v, %v", page, err)
	}
	fixture.selectPerson(t, fixture.person, 3)
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), networkId, &SupportPageArgs{After: first.Cursor, Limit: 1}); page != nil || SupportRefusalOf(err) != SupportRefusalCursorRefused {
		t.Fatalf("the returned member reused a previous opening's cursor: %+v, %v", page, err)
	}
	fixture.page(t, &SupportPageArgs{Limit: 1})
	fixture.requireBadge(t, 2)
}

// Changing signed members after the mark is staged leaves the original badge and file intact, including after return.
func TestSupportMarkReadChecksSignedMemberBeforeRename(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(2, fixture.clock.at))
	networkId := fixture.enrollment.networkId
	first := fixture.running.Identity()
	binding, err := fixture.running.SupportReadingScopeForNetwork(t.Context(), networkId, first.SidecarId, first.Generation, fixture.person.memberId)
	if err != nil {
		t.Fatal(err)
	}
	fixture.client.stateWatchLock.Lock()
	defer fixture.client.stateWatchLock.Unlock()
	before := fixture.backend.stateWrites.Load()
	selectOther := func() { fixture.selectPerson(t, fixture.other, 2) }
	fixture.backend.afterFileSync.Store(&selectOther)
	if err := fixture.running.SupportMarkReadInScopeForNetwork(t.Context(), networkId, binding, "100001", 2, nil); !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the staged mark survived the signed member change: %v", err)
	}
	if fixture.backend.afterFileSync.Load() != nil || fixture.backend.stateWrites.Load() != before {
		t.Fatal("the old scope's staged mark reached the state file")
	}
	if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2); !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the current member marked another member's retained state: %v", err)
	}
	fixture.selectPerson(t, fixture.person, 3)
	if err := fixture.running.SupportMarkReadInScopeForNetwork(t.Context(), networkId, binding, "100001", 2, nil); SupportRefusalOf(err) != SupportRefusalCursorRefused {
		t.Fatalf("the returned member reused the old mark scope: %v", err)
	}
	fixture.requireBadge(t, 2)
	if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2); err != nil {
		t.Fatal(err)
	}
	fixture.requireBadge(t, 1)
}

// Older populated snapshots with no signed owner still use the legacy Read behavior.
func TestSupportPageKeepsUnattributedLegacyStatePrivate(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	state, err := json.Marshal(&supportState{Items: supportReadingItems(1, fixture.clock.at)})
	if err != nil {
		t.Fatal(err)
	}
	store, err := fixture.client.supportStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := supportWriteStoreFile(store, supportStateFileName, state); err != nil {
		t.Fatal(err)
	}
	networkId := fixture.enrollment.networkId
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), networkId, nil); page != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("unattributed state answered a page: %+v, %v", page, err)
	}
	if err := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2); !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("unattributed state accepted a mark: %v", err)
	}
	fixture.requireBadge(t, 1)
	if answer, err := fixture.client.Read(t.Context(), &SupportReadArgs{Entry: "100001"}); err != nil || len(answer.Messages) != 2 {
		t.Fatalf("the legacy Read changed: %+v, %v", answer, err)
	}
	fixture.requireBadge(t, 0)
}

type supportReadingEventTransport func(*http.Request) (*http.Response, error)

func (self supportReadingEventTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// A service response started by the original signed member cannot populate or advance a retained store after a switch.
func TestSupportEventFetchKeepsOriginalMemberAndCursor(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	if err := fixture.client.changeState(func(state *supportState) error {
		state.Cursor = "100001.2"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := fixture.client.captureSupportWriteOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	service := &testSupportService{events: []*SupportServiceEvent{
		{Entry: "100001", Seq: 3, Type: "note", Note: "Synthetic response for the opening member."},
	}}
	read := false
	transport := supportReadingEventTransport(func(request *http.Request) (*http.Response, error) {
		if supportCalledFrom("pass") {
			// The client's own loop reads the events too, beside the fetch below, and is answered with none. A second
			// change of the member at once would write one keychain from two enrollments, which a Sidecar's enrollLock never
			// allows: their keys, binding, token and network record then name different clients, and no generation starts.
			return httptest.NewRecorder().Result(), nil
		}
		if request.URL.Host != "support.example" || request.URL.Path != "/v1/events" ||
			request.URL.Query().Get("cursor") != "100001.2" {
			t.Fatal("the fetch did not use the original service cursor")
		}
		read = true
		recorder := httptest.NewRecorder()
		service.eventStream(recorder, request)
		fixture.selectPerson(t, fixture.other, 2)
		return recorder.Result(), nil
	})
	// before the sources, which wake the loop that reads it
	fixture.client.service = newSupportService(&http.Client{Transport: transport}, fixture.client.settings)
	sources := &testSupportSources{host: "support.example"}
	fixture.client.SetSources(sources.all())
	if err := fixture.client.readEvents(owner); !errors.Is(err, ErrSupportUnavailable) || !read {
		t.Fatalf("the delayed service response survived its writer's scope: %v", err)
	}
	fixture.selectPerson(t, fixture.person, 3)
	state, err := fixture.client.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Cursor != "100001.2" || len(state.Items[0].Messages) != 2 {
		t.Fatalf("the canceled fetch changed the original cursor or conversation: %q, %d messages", state.Cursor, len(state.Items[0].Messages))
	}
	fixture.requireBadge(t, 1)
}

// A signed tagged device keeps its service writer's attribution and the human paging gate stays closed.
func TestSupportTaggedWriterKeepsItsOwnOutbox(t *testing.T) {
	net, tag, _ := newTestConfigTagNet(t)
	delegation := net.delegate(net.owner, "support writer", []Id{tag}, 1, net.timeMs+int64(time.Hour/time.Millisecond))
	device := net.device("tagged support writer", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.agentAdmission(delegation, device, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	owner, err := fixture.client.captureSupportWriteOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	item := &supportOutboxItem{ClientRef: supportReadingPendingRef, State: supportOutboxPending, Tier: SupportTierAgent}
	if err := fixture.client.storeOutboxItem(t.Context(), owner, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	stored, err := fixture.client.outboxItem(item.ClientRef)
	if err != nil || stored == nil || stored.supportDataAuthor != (supportDataAuthor{WriterId: device.sidecarId}) {
		t.Fatalf("the tagged writer's durable owner = %+v, %v", stored, err)
	}
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), net.networkId, nil); page != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the tagged writer obtained a human page: %+v, %v", page, err)
	}
}

// Another device or member joining makes a new config state while a message is on its way through this device: the
// person's page, a queued write and an agent's whole Send, whose look at the model settings leaves time for it, all go on.
// An entry that takes this device out refuses what was captured before it, with its reason for the log.
func TestSupportScopeOutlivesConfigEntriesAboutOthers(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, device := net.consentedMember("support member")
	fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	client := fixture.client
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	joined := 0
	// posts another member's admission, which must move the state
	join := func() {
		before := net.log.State()
		joined += 1
		net.admitMember(net.owner, testConfigId("support bystander "+strconv.Itoa(joined)), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		if net.log.State() == before {
			t.Fatal("the bystander's admission made no new config state")
		}
	}

	owner, err := client.captureSupportWriteOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	join()
	if err := owner.current(t.Context()); err != nil {
		t.Fatalf("a bystander's admission retired the writer: %v", err)
	}
	item := &supportOutboxItem{ClientRef: supportReadingPendingRef, Body: []byte(`{}`), State: supportOutboxPending, Tier: SupportTierHuman}
	if err := client.storeOutboxItem(t.Context(), owner, item, nil, nil); err != nil {
		t.Fatalf("the writer's message: %v", err)
	}
	fixture.backend.afterStateOpen.Store(&join)
	if page := fixture.page(t, nil); len(page.Items) != 1 || fixture.backend.afterStateOpen.Load() != nil {
		t.Fatalf("the page across a bystander's admission: %+v", page)
	}

	fixture.openService()
	// Send's own look, the first; the pass that its message wakes looks again on its own goroutine
	looked := sync.Once{}
	client.recordedReaders = func(context.Context, string, uint32) (supportReaderPair, error) {
		looked.Do(join)
		return supportReaderPair{}, nil
	}
	send := func() (*SupportSendResult, error) {
		return client.Send(t.Context(), &SupportSendArgs{
			Surface: SupportSurfaceHarness, Sender: &SupportSender{AgentName: "release-bot", Where: "this device"},
			Run: &SupportRun{RunId: NewId(), ToolCallId: "call_1", MarksKnown: true}, Text: "Synthetic report.", Kind: "bug",
		})
	}
	before := joined
	if sent, err := send(); err != nil || sent.Outcome != SupportOutcomeQueued || joined == before {
		t.Fatalf("an agent's message across a bystander's admission: %+v, %v", sent, err)
	}

	owner, err = client.captureSupportWriteOwner(t.Context())
	if err != nil || owner.author() != (supportDataAuthor{MemberId: memberId}) {
		t.Fatalf("the member took %+v, %v", owner.author(), err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if err := owner.current(t.Context()); !errors.Is(err, ErrSupportBusy) || supportUnavailableReason(err) != "the network no longer admits this device" {
		t.Fatalf("the removed device's writer: %v, %q", err, supportUnavailableReason(err))
	}
}

// An app, ur and ur.io's page set their sidecar no clock, and one whose admission ends, as a quick burner's page or a
// device let in for a time, reads real time: it writes to support until the admission's end, and is refused after it.
func TestSupportWriterOfAnAdmissionThatEndsNeedsNoClockOfItsHost(t *testing.T) {
	for _, admitted := range []struct {
		name string
		ago  time.Duration
		err  error
	}{
		{name: "standing", ago: time.Minute},
		{name: "ended", ago: 2 * time.Hour, err: ErrSupportUnavailable},
	} {
		t.Log(admitted.name)
		net := newTestConfigNetAt(t, "support on real time", testConfigLogSettings(), time.Now().Add(-admitted.ago).UnixMilli())
		tag := testConfigId("tag support")
		net.withTagOwner(tag, net.ownerMemberId)
		delegation := net.delegate(net.owner, "support writer", []Id{tag}, 1, net.timeMs+time.Hour.Milliseconds())
		device := net.device("support writer for a time", Id{})
		if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
			net.agentAdmission(delegation, device, false, delegation.notAfter)); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		fixture := newSupportReadingFixtureOnClock(t, net, device, nil, supportReadingAttemptCount)
		owner, err := fixture.client.captureSupportWriteOwner(t.Context())
		if !errors.Is(err, admitted.err) {
			t.Fatalf("the writer is answered %v, not %v", err, admitted.err)
		}
		if err == nil && owner.author() != (supportDataAuthor{WriterId: device.sidecarId}) {
			t.Fatalf("the writer is %+v", owner.author())
		}
	}
}

// A message of a tagged sidecar's agent, which its sponsor's conversation shows, does not name one of their own devices;
// a member's own device and another surface keep the place they name.
func TestSupportNamesATaggedSidecarsPlace(t *testing.T) {
	net, tag, _ := newTestConfigTagNet(t)
	delegation := net.delegate(net.owner, "support writer", []Id{tag}, 1, net.timeMs+int64(time.Hour/time.Millisecond))
	device := net.device("tagged support writer", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.agentAdmission(delegation, device, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	tagged := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	for _, place := range []struct {
		client       *SupportClient
		named, shown string
	}{
		{client: tagged.client, named: supportWhereDevice, shown: supportWhereTagged},
		{client: tagged.client, named: "mcp", shown: "mcp"},
		{client: newSupportReadingFixture(t).client, named: supportWhereDevice, shown: supportWhereDevice},
	} {
		owner, err := place.client.captureSupportWriteOwner(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if where := owner.where(place.named); where != place.shown {
			t.Fatalf("a sender in %q is named %q, not %q", place.named, where, place.shown)
		}
	}
}

// A scope a step holds is tried again on the client's clock, ScopeAttemptCount times in all, and then refused
// ErrSupportBusy; a step that ends between two attempts lets the next answer.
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
	if page := fixture.page(t, &SupportPageArgs{Limit: 1}); len(page.Items) != 1 || fixture.clock.waits.Load() < 1 {
		t.Fatalf("a page after one busy attempt answered %+v after %d waits", page, fixture.clock.waits.Load())
	}

	attemptCount := fixture.client.Settings().ScopeAttemptCount
	fixture.running.enrollLock.Lock()
	waits := fixture.clock.waits.Load()
	page, pageErr := fixture.running.SupportPageForNetwork(t.Context(), networkId, &SupportPageArgs{Limit: 1})
	markErr := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2)
	fixture.running.enrollLock.Unlock()
	if page != nil || !errors.Is(pageErr, ErrSupportBusy) || !errors.Is(markErr, ErrSupportBusy) {
		t.Fatalf("a scope held throughout answered %+v, %v and %v", page, pageErr, markErr)
	}
	if waited := fixture.clock.waits.Load() - waits; waited != int64(2*(attemptCount-1)) {
		t.Fatalf("waited %d times for two calls of %d attempts", waited, attemptCount)
	}
	fixture.requireBadge(t, 1)
}

// A client generation's start holds the scope's locks one after another, for longer than one keychain write: with the
// settings a device runs, a page tries for half a second at least before it says that it can't be read just now.
func TestSupportPageWaitsOutAStartByDefault(t *testing.T) {
	net, settings := newTestConfigNet(t), DefaultSupportSettings()
	fixture := newSupportReadingFixtureWithAttempts(t, net, net.owner, time.Now(), settings.ScopeAttemptCount)
	fixture.running.enrollLock.Lock()
	waits := fixture.clock.waits.Load()
	page, err := fixture.running.SupportPageForNetwork(t.Context(), fixture.enrollment.networkId, &SupportPageArgs{Limit: 1})
	waited := time.Duration(fixture.clock.waits.Load()-waits) * settings.ScopeRetryInterval
	fixture.running.enrollLock.Unlock()
	if page != nil || !errors.Is(err, ErrSupportBusy) {
		t.Fatalf("a scope held throughout answered %+v, %v", page, err)
	}
	if waited < 500*time.Millisecond {
		t.Fatalf("a page gave up after %s", waited)
	}
}

// A writer's scope is taken as a page's is: a step that ends between two attempts lets Send and the outbox's pass take
// the signed member's owner, and a step held throughout refuses it ErrSupportBusy after ScopeAttemptCount
// attempts, nothing written.
func TestSupportWriteOwnerTriesABusyScopeAgain(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	fixture.running.enrollLock.Lock()
	release := func() {
		fixture.running.enrollLock.Unlock()
		fixture.clock.onWait.Store(nil)
	}
	fixture.clock.onWait.Store(&release)
	owner, err := fixture.client.captureSupportWriteOwner(t.Context())
	if err != nil || owner.reading == nil || owner.author() != (supportDataAuthor{MemberId: fixture.person.memberId}) ||
		fixture.clock.waits.Load() < 1 {
		t.Fatalf("a writer after one busy attempt took %+v, %v after %d waits", owner.author(), err, fixture.clock.waits.Load())
	}
	if err := owner.current(t.Context()); err != nil {
		t.Fatalf("the writer's owner is not current: %v", err)
	}

	attemptCount := fixture.client.Settings().ScopeAttemptCount
	fixture.running.enrollLock.Lock()
	waits := fixture.clock.waits.Load()
	_, ownerErr := fixture.client.captureSupportWriteOwner(t.Context())
	fixture.running.enrollLock.Unlock()
	if !errors.Is(ownerErr, ErrSupportBusy) || errors.Is(ownerErr, errSupportScopeBusy) {
		t.Fatalf("a writer's scope held throughout answered %v", ownerErr)
	}
	if waited := fixture.clock.waits.Load() - waits; waited != int64(attemptCount-1) {
		t.Fatalf("waited %d times for a call of %d attempts", waited, attemptCount)
	}
	fixture.requireBadge(t, 1)
}

// A follow of the network's log holds its lock for as long as the log's holder takes to answer. Past the tries, the
// person's message is refused support_busy, and an agent's message, a page, a read mark and the outbox say the same: try
// again, never that this release has no support. Nothing is kept, so the same message goes once the follow ends.
func TestSupportSaysTryAgainWhileAFollowHoldsItsLock(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	client, networkId := fixture.client, fixture.enrollment.networkId
	fixture.openService()
	person := func() (*SupportSendAnswer, error) {
		result, err := client.Send(t.Context(), &SupportSendArgs{Surface: SupportSurfacePerson, Text: "Synthetic question.", Kind: "bug"})
		return client.SendAnswer(SupportSurfacePerson, result, err)
	}
	agent := func() error {
		_, err := client.Send(t.Context(), &SupportSendArgs{
			Surface: SupportSurfaceHarness, Sender: &SupportSender{AgentName: "release-bot", Where: "this device"},
			Run: &SupportRun{RunId: NewId(), ToolCallId: "call_1", MarksKnown: true}, Text: "Synthetic report.", Kind: "bug",
		})
		return err
	}

	end := fixture.follow()
	answer, answerErr := person()
	agentErr := agent()
	_, pageErr := fixture.running.SupportPageForNetwork(t.Context(), networkId, nil)
	markErr := fixture.running.SupportMarkReadForNetwork(t.Context(), networkId, "100001", 2)
	_, outboxErr := client.Outbox(t.Context())
	end()

	want := `{"refusal":"support_busy","detail":"this device's settings couldn't be checked just now, so nothing was done: try again",` +
		`"refused":{"code":"support_busy"}}`
	if answerErr != nil || testSupportAnswerJson(t, answer) != want {
		t.Errorf("the person's message: %s, %v", testSupportAnswerJson(t, answer), answerErr)
	}
	for name, err := range map[string]error{"an agent's message": agentErr, "a page": pageErr, "a read mark": markErr, "the outbox": outboxErr} {
		if !errors.Is(err, ErrSupportBusy) || err.Error() != ErrSupportBusy.Error() || strings.Contains(err.Error(), "release") ||
			supportUnavailableReason(err) != "another step held the support store throughout" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if items, err := client.outboxItems(); err != nil || len(items) != 0 {
		t.Fatalf("the outbox holds %d messages, %v", len(items), err)
	}
	if answer, err := person(); err != nil || answer.Result == nil || answer.Result.Outcome != SupportOutcomeQueued {
		t.Fatalf("the person's message after the follow: %+v, %v", answer, err)
	}
}

// A network that removes the device while a message is written: nothing is kept and the answer says to try again, and the
// next call is refused for good.
func TestSupportSaysTryAgainWhenItsConfigChangedMeanwhile(t *testing.T) {
	net := newTestConfigNet(t)
	_, device := net.consentedMember("support member")
	fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	client := fixture.client
	fixture.openService()
	removed := false
	client.recordedReaders = func(context.Context, string, uint32) (supportReaderPair, error) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		removed = true
		return supportReaderPair{}, nil
	}
	send := func() error {
		_, err := client.Send(t.Context(), &SupportSendArgs{
			Surface: SupportSurfaceHarness, Sender: &SupportSender{AgentName: "release-bot", Where: "this device"},
			Run: &SupportRun{RunId: NewId(), ToolCallId: "call_1", MarksKnown: true}, Text: "Synthetic report.", Kind: "bug",
		})
		return err
	}
	const reason = "the network no longer admits this device"
	if err := send(); !removed || !errors.Is(err, ErrSupportBusy) || err.Error() != ErrSupportBusy.Error() || supportUnavailableReason(err) != reason {
		t.Fatalf("a message across the removal: %v, %q", err, supportUnavailableReason(err))
	}
	if items, err := client.outboxItems(); err != nil || len(items) != 0 {
		t.Fatalf("the outbox holds %d messages, %v", len(items), err)
	}
	if err := send(); !errors.Is(err, ErrSupportUnavailable) || errors.Is(err, ErrSupportBusy) || supportUnavailableReason(err) != reason {
		t.Fatalf("a message after the removal: %v, %q", err, supportUnavailableReason(err))
	}
}

// A follow that takes its lock, or a network that removes the device, once the message stands in the outbox leaves the
// message there. So the call never says that nothing was done: "try again" would send it twice.
func TestSupportStepAfterTheOutboxHasAMessageLeavesItUncertain(t *testing.T) {
	for name, step := range map[string]func(net *testConfigNet, device testConfigDevice, fixture *supportReadingFixture) (end func()){
		"a follow": func(_ *testConfigNet, _ testConfigDevice, fixture *supportReadingFixture) func() {
			return fixture.follow()
		},
		"a removal": func(net *testConfigNet, device testConfigDevice, _ *supportReadingFixture) func() {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			return func() {}
		},
	} {
		t.Run(name, func(t *testing.T) {
			net := newTestConfigNet(t)
			_, device := net.consentedMember("support member")
			fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
			fixture.seed(t, supportReadingItems(1, fixture.clock.at))
			client := fixture.client
			fixture.openService()
			var end func()
			begin := func() { end = step(net, device, fixture) }
			// the view's change, after the message's own file
			fixture.backend.afterFileSync.Store(&begin)
			result, err := client.Send(t.Context(), &SupportSendArgs{Surface: SupportSurfacePerson, Text: "Synthetic question.", Kind: "bug"})
			if end == nil {
				t.Fatal("the step never began")
			}
			end()
			if result != nil || !errors.Is(err, ErrSupportSendUncertain) || errors.Is(err, ErrSupportBusy) {
				t.Fatalf("a message in the outbox: %+v, %v", result, err)
			}
			// no refusal, so an app looks for the message before the person sends it again
			if answer, err := client.SendAnswer(SupportSurfacePerson, result, err); answer != nil || !errors.Is(err, ErrSupportSendUncertain) {
				t.Fatalf("its answer: %+v, %v", answer, err)
			}
			if items, err := client.outboxItems(); err != nil || len(items) != 1 || items[0].State != supportOutboxPending {
				t.Fatalf("the outbox holds %+v, %v", items, err)
			}
		})
	}
}

// QD-1803: a device no verified config judges writes as its enrollment, so Send and the outbox's pass still work: the
// message and the empty view it starts carry the enrollment's sidecar id, and a page waits for a verified member. Once
// the config stands again, that enrollment's member pages and posts them as its own and takes the view at its first
// write. Another enrollment's message on the retained store is never the member's, and a view the member holds is
// refused to an unverified writer.
func TestSupportUnverifiedWriterQueuesAsItsEnrollment(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	client, networkId := fixture.client, fixture.enrollment.networkId
	enrollment := supportDataAuthor{WriterId: fixture.person.sidecarId}
	member := supportDataAuthor{MemberId: fixture.person.memberId}
	another := supportDataAuthor{WriterId: fixture.other.sidecarId}
	reinstall := fixture.unverify(t)

	owner, err := client.captureSupportWriteOwner(t.Context())
	if err != nil || owner.reading == nil || owner.reading.client != nil || owner.author() != enrollment {
		t.Fatalf("an unverified writer took %+v, %v", owner.author(), err)
	}
	if owner.accepts(member) || owner.accepts(another) || owner.accepts(supportDataAuthor{}) {
		t.Fatal("an unverified writer accepted a member's, another enrollment's or an unattributed message")
	}
	item := &supportOutboxItem{
		ClientRef: supportReadingPendingRef, Body: []byte(`{}`), Tier: SupportTierHuman, State: supportOutboxPending,
		CreatedMillis: fixture.clock.at.UnixMilli(),
	}
	if err := client.storeOutboxItem(t.Context(), owner, item, nil, nil); err != nil {
		t.Fatal(err)
	}
	if stored, err := client.outboxItem(item.ClientRef); err != nil || stored.supportDataAuthor != enrollment {
		t.Fatalf("the unverified message's owner = %+v, %v", stored, err)
	}
	state, err := client.loadState()
	if err != nil || state.supportDataAuthor != enrollment || len(state.Sends) != 1 {
		t.Fatalf("the unverified send left the view %+v, %v", state, err)
	}
	if _, waiting := state.Waiting[item.ClientRef]; !waiting {
		t.Fatal("the unverified message does not count as waiting")
	}
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), networkId, nil); page != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("an unverified device answered a page: %+v, %v", page, err)
	}

	// another enrollment's message, left on the retained store
	store, err := client.supportStore()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := json.Marshal(&supportOutboxItem{
		supportDataAuthor: another, ClientRef: supportReadingOtherRef, Body: []byte(`{}`), Tier: SupportTierHuman,
		State: supportOutboxPending, CreatedMillis: fixture.clock.at.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := supportWriteStoreFile(store, supportOutboxName(supportReadingOtherRef, ".json"), foreign); err != nil {
		t.Fatal(err)
	}

	reinstall()
	verified, err := client.captureSupportWriteOwner(t.Context())
	if err != nil || verified.author() != member || !verified.accepts(enrollment) || verified.accepts(another) {
		t.Fatalf("the verified member took %+v, %v", verified.author(), err)
	}
	page := fixture.page(t, nil)
	if len(page.Outbox) != 1 || page.Outbox[0].ClientRef != item.ClientRef || page.Outbox[0].State != "sending" {
		t.Fatalf("the member's first page listed %+v", page.Outbox)
	}
	if err := client.changeStateFor(t.Context(), verified, func(*supportState) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if state, err := client.loadState(); err != nil || state.supportDataAuthor != member || len(state.Sends) != 1 {
		t.Fatalf("the member's first write left the view %+v, %v", state, err)
	}

	fixture.unverify(t)
	unverified, err := client.captureSupportWriteOwner(t.Context())
	if err != nil || unverified.author() != enrollment {
		t.Fatalf("the writer took %+v, %v", unverified.author(), err)
	}
	if _, err := client.loadStateFor(t.Context(), unverified); !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("an unverified writer read the member's view: %v", err)
	}
	if err := client.changeStateFor(t.Context(), unverified, func(*supportState) error { return nil }); !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("an unverified writer changed the member's view: %v", err)
	}
	if state, err := client.loadState(); err != nil || state.supportDataAuthor != member {
		t.Fatalf("the refused writer left the view %+v, %v", state, err)
	}
}

// A verified config that has not admitted the device yet lets it write as its enrollment, that config held: the
// admission retires the enrollment's owner, and the next capture takes the admitted member, which accepts what its
// enrollment wrote.
func TestSupportUnadmittedWriterIsRetiredByItsAdmission(t *testing.T) {
	net := newTestConfigNet(t)
	memberId := testConfigId("support newcomer")
	net.admitMember(net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	device := net.device("support newcomer device", memberId)
	fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	enrollment := supportDataAuthor{WriterId: device.sidecarId}
	owner, err := fixture.client.captureSupportWriteOwner(t.Context())
	if err != nil || owner.reading == nil || owner.reading.client == nil || owner.author() != enrollment {
		t.Fatalf("the unadmitted device took %+v, %v", owner.author(), err)
	}
	if err := owner.current(t.Context()); err != nil {
		t.Fatalf("the enrollment's owner is not current: %v", err)
	}
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), net.networkId, nil); page != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("an unadmitted device answered a page: %+v, %v", page, err)
	}
	net.admitDevice(net.owner, device, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	if err := owner.current(t.Context()); !errors.Is(err, ErrSupportBusy) {
		t.Fatalf("the enrollment's owner outlived the admission: %v", err)
	}
	admitted, err := fixture.client.captureSupportWriteOwner(t.Context())
	if err != nil || admitted.author() != (supportDataAuthor{MemberId: memberId}) || !admitted.accepts(enrollment) {
		t.Fatalf("the admitted device took %+v, %v", admitted.author(), err)
	}
}

// A verified refusal is not an unverified device: once its admission is revoked the writer takes no owner at all,
// its enrollment's included, as a page takes none.
func TestSupportRevokedWriterTakesNoEnrollment(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, device := net.consentedMember("support member")
	fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	if owner, err := fixture.client.captureSupportWriteOwner(t.Context()); err != nil || owner.author() != (supportDataAuthor{MemberId: memberId}) {
		t.Fatalf("the admitted member took %+v, %v", owner.author(), err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if owner, err := fixture.client.captureSupportWriteOwner(t.Context()); !errors.Is(err, ErrSupportUnavailable) || errors.Is(err, ErrSupportBusy) || owner.reading != nil {
		t.Fatalf("the revoked device took %+v, %v", owner.author(), err)
	}
	if page, err := fixture.running.SupportPageForNetwork(t.Context(), net.networkId, nil); page != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("the revoked device answered a page: %+v, %v", page, err)
	}
}

// A follow that takes its lock while the person discards a message leaves the message and its place among the waiting,
// so "try again" holds: the next try discards both.
func TestSupportDiscardAcrossAFollowLeavesTheMessage(t *testing.T) {
	net := newTestConfigNet(t)
	_, device := net.consentedMember("support member")
	fixture := newSupportReadingFixtureWithNetwork(t, net, device, time.UnixMilli(net.timeMs))
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	client := fixture.client
	fixture.openService()
	sent, err := client.Send(t.Context(), &SupportSendArgs{Surface: SupportSurfacePerson, Text: "Synthetic question.", Kind: "bug"})
	if err != nil {
		t.Fatal(err)
	}
	counts := func() (messages int, waiting int) {
		items, err := client.outboxItems()
		if err != nil {
			t.Fatal(err)
		}
		state, err := client.loadState()
		if err != nil {
			t.Fatal(err)
		}
		return len(items), len(state.Waiting)
	}
	var end func()
	begin := func() { end = fixture.follow() }
	fixture.backend.afterFileSync.Store(&begin)
	err = client.Discard(t.Context(), sent.ClientRef)
	if end == nil {
		t.Fatal("the follow never began")
	}
	end()
	if !errors.Is(err, ErrSupportBusy) {
		t.Fatalf("a discard across the follow: %v", err)
	}
	if messages, waiting := counts(); messages != 1 || waiting != 1 {
		t.Fatalf("the outbox holds %d messages, %d waiting", messages, waiting)
	}
	if err := client.Discard(t.Context(), sent.ClientRef); err != nil {
		t.Fatal(err)
	}
	if messages, waiting := counts(); messages != 0 || waiting != 0 {
		t.Fatalf("after the next try the outbox holds %d messages, %d waiting", messages, waiting)
	}
}
