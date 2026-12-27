//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue's tests (evs_queue.go, evs_queue_read.go; §11.11's queue row, D-SDK-37, D-MCP-36; FS-130, FI-32;
// STORAGE-814 T46): a Community writer whose store the holder serves through a peer-authenticated stand-in for its
// evs/store link (evsQueueTestHolder), in front of the stand-in evs (evs_plan_test.go's push server). The holder goes
// away and comes back as a test says, every request while it is away answering EVS_HOLDER_OFFLINE naming it, as the
// device's link does (storage_current_remote.go).
//
//	queued   a write made away from the holder answers its queue_id and the queue's count and sends nothing; it reads
//	         back as `queued:<id>` with its content from the cache, QueueStatus says "N changes waiting for desk" and
//	         the storage status counts it with no migration bar, and QueueLookup finds it by its effect key
//	order    a write made while a change waits queues behind it, the holder back or not, so none overtakes one made
//	         before it
//	base     a write naming the path's newest queued change waits behind it and is held to the version that change
//	         lands at; one naming another, or naming a version while a change of the path waits, is a conflict at once
//	conflict a write held to the version this device last wrote meets PATH_CONFLICT where another device wrote the
//	         path meanwhile, kept against its queue_id and raising evs_conflict with it, and a change based on it ends
//	         in a conflict too
//	hosted   on the hosted store and on the holder's own nothing queues, a caller hearing every error as before
//	kept     a kill between a record and its content drops both at the next load; the queue's content is kept past
//	         the cache's cap and leaves the cache once delivered
//
// The delivery's kills, lost answers and outcomes are evs_queue_deliver_test.go's. Every wait of the test clock
// answers at once, so nothing sleeps.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The held store's link as a test drives it: the holder's hints name it, and while it is away every request answers
// EVS_HOLDER_OFFLINE naming it, nothing reaching evs.
type evsQueueTestHolder struct {
	next     http.RoundTripper
	holderId Id
	genesis  [32]byte

	stateLock sync.Mutex
	away      bool
	since     time.Time
	// pushes still to apply and then lose the answer of, the holder going away as each is applied (ApplyThenDrop)
	applyThenDrop int
	// the push posts that reached evs, by push id: a statement sent twice under one push id is one retry's
	pushes []string
}

// The error a caller meets for a request the holder applied and then went away from: the link dropped mid-answer.
var errEvsQueueTestLost = errors.New("the holder's link dropped before its answer")

func (self *evsQueueTestHolder) HintHolderId() Id {
	return self.holderId
}

func (self *evsQueueTestHolder) StorageGenesisSha256() [32]byte {
	return self.genesis
}

// Cache reads refer to the same store as queued writes.
func (self *evsQueueTestHolder) HintStoreGenesis() [32]byte {
	return self.StorageGenesisSha256()
}

func (self *evsQueueTestHolder) FeedHints(ctx context.Context, lane *PushHolderLane, opened func()) (func(), error) {
	return func() {}, nil
}

func (self *evsQueueTestHolder) RoundTrip(request *http.Request) (*http.Response, error) {
	push := request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push")
	self.stateLock.Lock()
	away, since := self.away, self.since
	drop := !away && push && 0 < self.applyThenDrop
	if drop {
		self.applyThenDrop -= 1
	}
	if !away && push {
		self.pushes = append(self.pushes, request.URL.Path)
	}
	self.stateLock.Unlock()
	if away {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, &EvsHolderOfflineError{HolderId: self.holderId, Holder: "desk", Since: since, Err: ErrStorageHolderOffline}
	}
	response, err := self.next.RoundTrip(request)
	if drop {
		// applied, the holder gone before its answer
		if response != nil {
			response.Body.Close()
		}
		self.goAway()
		return nil, errEvsQueueTestLost
	}
	return response, err
}

func (self *evsQueueTestHolder) goAway() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.away {
		self.away, self.since = true, time.Date(2026, time.November, 8, 9, 0, 0, 0, time.UTC)
	}
}

func (self *evsQueueTestHolder) comeBack() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = false
}

// Applies the next count pushes and loses each answer, the holder going away as each is applied.
func (self *evsQueueTestHolder) dropAfterApplying(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.applyThenDrop = count
}

// The push posts that reached evs so far.
func (self *evsQueueTestHolder) pushCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.pushes)
}

// The writer D of a Community network whose store the holder serves (the file header).
type evsQueueTestWriter struct {
	*evsTestWriter
	holder *evsQueueTestHolder
}

func newEvsQueueTestWriter(t *testing.T) *evsQueueTestWriter {
	t.Helper()
	writer := newEvsTestWriter(t)
	holder := &evsQueueTestHolder{
		next: &evsTestTransport{handler: writer.server}, holderId: evsTestId("holder"), genesis: [32]byte{1},
	}
	queueWriter := &evsQueueTestWriter{evsTestWriter: writer, holder: holder}
	queueWriter.hold(t)
	return queueWriter
}

// The client's store is the holder's from here on.
func (self *evsQueueTestWriter) hold(t *testing.T) {
	t.Helper()
	endpoint := StorageEndpoint{Url: "https://evs.example", Transport: self.holder, PeerAuthenticated: true}
	if err := self.test.client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
	if _, ok := self.test.client.cacheHolder(); !ok {
		t.Fatal("the writer's store is not another device's")
	}
}

// This device holds the store of genesis itself from here on, the same evs behind it, and answers its link to it.
func (self *evsQueueTestWriter) takeOver(t *testing.T, genesis [32]byte) *evsQueueTestHolder {
	t.Helper()
	client := self.test.client
	own := &evsQueueTestHolder{next: self.holder.next, holderId: client.args.Identity().SidecarId, genesis: genesis}
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: own, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.cacheHolder(); ok {
		t.Fatal("the writer's own store is another device's")
	}
	return own
}

// D killed and started again over the same store: a new client on the same clock, nothing of the old one's memory
// kept but what its store holds.
func (self *evsQueueTestWriter) restart(t *testing.T) {
	t.Helper()
	args := *self.test.client.args
	client, err := NewEvsClient(&args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	test := *self.test
	test.client = client
	self.test = &test
	self.repo = client.Repo(self.world.repoId)
	self.hold(t)
}

// Writes content to path through Write, or removes it with nil, with args changed by mutate where it is not nil.
func (self *evsQueueTestWriter) writeWith(t *testing.T, path string, content []byte, mutate func(args *EvsWriteArgs)) (*EvsWriteResult, error) {
	t.Helper()
	self.server.know(path)
	args := &EvsWriteArgs{Path: path, Remove: content == nil}
	if content != nil {
		args.Content = bytes.NewReader(content)
		args.Size = int64(len(content))
	}
	if mutate != nil {
		mutate(args)
	}
	return self.repo.Write(context.Background(), args)
}

// A write that must queue: its queue_id, and the queue's count, which must be count.
func (self *evsQueueTestWriter) queue(t *testing.T, path string, content []byte, count int, mutate func(args *EvsWriteArgs)) Id {
	t.Helper()
	result, err := self.writeWith(t, path, content, mutate)
	if err != nil || result.Queued == nil {
		t.Fatalf("a write of %s did not queue: %+v, %v", path, result, err)
	}
	if result.Queued.Count != count || result.PushId != (Id{}) || result.Version != 0 || result.PathVersion != 0 {
		t.Fatalf("the queued answer of %s: %+v, %+v", path, result, result.Queued)
	}
	return result.Queued.QueueId
}

// A write that must commit online.
func (self *evsQueueTestWriter) commit(t *testing.T, path string, content []byte) *EvsWriteResult {
	t.Helper()
	result, err := self.writeWith(t, path, content, nil)
	if err != nil || result.Queued != nil {
		t.Fatalf("a write of %s did not commit: %+v, %v", path, result, err)
	}
	return result
}

// The change queueId as the queue keeps it, which must be kept.
func (self *evsQueueTestWriter) entry(t *testing.T, queueId Id) *EvsQueueEntry {
	t.Helper()
	entry, ok, err := self.test.client.QueueEntry(queueId)
	if err != nil || !ok {
		t.Fatalf("change %s is not kept: %v", queueId, err)
	}
	return entry
}

// Requires change queueId committed, answering its entry.
func (self *evsQueueTestWriter) requireCommitted(t *testing.T, queueId Id) *EvsQueueEntry {
	t.Helper()
	entry := self.entry(t, queueId)
	if entry.State != EvsQueueCommitted || entry.PushId == nil || entry.CommitVersion == 0 || len(entry.PathVersions) != len(entry.Paths) {
		t.Fatalf("change %s: %+v", queueId, entry)
	}
	return entry
}

// The path as a fresh reader reads it from evs, which must stand with content.
func (self *evsQueueTestWriter) requireRead(t *testing.T, path string, content []byte) *EvsFileInfo {
	t.Helper()
	read, info, err := self.read(t, path)
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("%s reads %q, %v; want %q", path, read, err, content)
	}
	return info
}

// The ref's committed push ids in version order, from the world's statements.
func (self *evsQueueTestWriter) committedPushIds(t *testing.T) []Id {
	t.Helper()
	self.world.stateLock.Lock()
	statements := [][]byte{}
	for _, commit := range self.world.commits {
		statements = append(statements, commit.statement)
	}
	self.world.stateLock.Unlock()
	pushIds := []Id{}
	for _, statementBytes := range statements {
		statement, err := ParseEvsStatement(statementBytes)
		if err != nil {
			statement, err = ParseEvsStatementFormat2(statementBytes)
		}
		if err != nil {
			t.Fatal(err)
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			t.Fatal(err)
		}
		pushIds = append(pushIds, pushId)
	}
	return pushIds
}

// Requires every push id committed once, and each change of queueIds committed in that order at consecutive places
// among the ref's commits, after every other commit.
func (self *evsQueueTestWriter) requireCommittedOnceInOrder(t *testing.T, queueIds ...Id) {
	t.Helper()
	pushIds := self.committedPushIds(t)
	seen := map[Id]bool{}
	for _, pushId := range pushIds {
		if seen[pushId] {
			t.Fatalf("push %s committed twice", pushId)
		}
		seen[pushId] = true
	}
	if len(pushIds) < len(queueIds) {
		t.Fatalf("%d commits for %d changes", len(pushIds), len(queueIds))
	}
	tail := pushIds[len(pushIds)-len(queueIds):]
	for index, queueId := range queueIds {
		entry := self.requireCommitted(t, queueId)
		if *entry.PushId != tail[index] || entry.CommitVersion != uint64(len(pushIds)-len(queueIds)+index+1) {
			t.Fatalf("change %d of %d committed as push %s at %d, the history's %s at %d", index, len(queueIds), *entry.PushId, entry.CommitVersion, tail[index], len(pushIds)-len(queueIds)+index+1)
		}
	}
}

// Every statement the stand-in was posted so far, as bytes.
func (self *evsQueueTestWriter) postedStatementCount() int {
	posted, _ := self.server.sentCounts()
	return posted
}

// A write made away from the holder queues: its answer names its queue_id and the count and nothing is sent; it reads
// back as queued with its content from the cache; QueueStatus says "2 changes waiting for desk" and the storage status
// counts them with no migration bar; QueueLookup finds each by its effect key. Once the holder is back, one round
// delivers both in the order made, each committing once, and the queue is empty, the content gone from the cache.
func TestEvsQueueHoldsAWriteWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	writer.holder.goAway()
	posted := writer.postedStatementCount()

	first := evsTestContent("queued first", 3000)
	second := evsTestContent("queued second", 200)
	firstId := writer.queue(t, "notes/a.txt", first, 1, func(args *EvsWriteArgs) {
		args.EffectKey = "effect a"
		args.LimitedUse = true
	})
	secondId := writer.queue(t, "notes/b.txt", second, 2, func(args *EvsWriteArgs) { args.EffectKey = "effect b" })
	if firstId == secondId {
		t.Fatal("two changes share a queue_id")
	}
	if writer.postedStatementCount() != posted {
		t.Fatal("a queued write sent a statement")
	}
	// a device that knows it is out neither queues nor reads what waits
	client.args.Out = func() bool { return true }
	if result, err := writer.writeWith(t, "notes/c.txt", first, nil); !errors.Is(err, ErrSidecarServiceTokenNoClient) || result != nil {
		t.Fatalf("a removed device's write: %+v, %v", result, err)
	}
	if info, err := writer.repo.ReadHead(ctx, &EvsReadArgs{Path: "notes/a.txt", NoWait: true}, &bytes.Buffer{}); !errors.Is(err, ErrSidecarServiceTokenNoClient) || info != nil {
		t.Fatalf("a removed device's read of a waiting change: %+v, %v", info, err)
	}
	client.args.Out = nil

	// reads: the queued change is the path's newest, from the cache, checked
	out := &bytes.Buffer{}
	info, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "notes/a.txt", Provenance: true}, out)
	if err != nil || !bytes.Equal(out.Bytes(), first) || info.Queued == nil || info.Queued.QueueId != firstId || info.Queued.Count != 2 || info.Size != uint64(len(first)) || info.Version != 0 {
		t.Fatalf("the queued read: %+v, %v", info, err)
	}
	if !info.Provenance.MarksLimitedUse() || info.Provenance.State != 0 || info.Provenance.AgentId != nil || info.SignerSidecarId != (Id{}) {
		t.Fatalf("the queued read's provenance: %+v", info.Provenance)
	}
	if queued, ok, err := writer.repo.QueuedVersion(nil, "notes/b.txt"); err != nil || !ok || queued.QueueId != secondId {
		t.Fatalf("the queued version of b: %+v, %v, %v", queued, ok, err)
	}
	if base := EvsQueuedBase(firstId); !strings.HasPrefix(base, "queued:") {
		t.Fatalf("the base reads %q", base)
	} else if parsed, ok := ParseEvsQueuedBase(base); !ok || parsed != firstId {
		t.Fatalf("%q parses to %s", base, parsed)
	}
	if _, ok := ParseEvsQueuedBase("queued:not-an-id"); ok {
		t.Fatal("a base that names no id parsed")
	}
	if _, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "notes/a.txt", MaxByteCount: 10}, &bytes.Buffer{}); !errors.Is(err, ErrEvsReadTooLarge) {
		t.Fatalf("a queued read past its bound: %v", err)
	}

	// the status, quiet: never the migration bar
	status, err := client.QueueStatus()
	if err != nil || status.Count != 2 || status.Text != "2 changes waiting for desk" || status.HolderId == nil || *status.HolderId != writer.holder.holderId {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	state := &SidecarStorageState{}
	client.fillQueueStatus(state)
	if state.Queued != 2 || state.Migrations != 0 || state.MigrationBytes != 0 || state.Migration != "" {
		t.Fatalf("the storage status: %+v", state)
	}
	if entry, ok, err := client.QueueLookup("effect a"); err != nil || !ok || entry.QueueId != firstId || entry.State != EvsQueueWaiting || entry.Count != 2 || !slices.Equal(entry.Paths, []string{"notes/a.txt"}) {
		t.Fatalf("the lookup of a: %+v, %v, %v", entry, ok, err)
	}
	if _, ok, err := client.QueueLookup("no such effect"); err != nil || ok {
		t.Fatalf("a lookup of an effect never queued: %v, %v", ok, err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount < int64(len(first)+len(second)) {
		t.Fatalf("the cache holds %+v of the queue, %v", usage, err)
	}

	// back: one round delivers both, in the order made
	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId)
	if writer.postedStatementCount() != posted+2 {
		t.Fatalf("%d statements for 2 changes", writer.postedStatementCount()-posted)
	}
	writer.requireRead(t, "notes/a.txt", first)
	writer.requireRead(t, "notes/b.txt", second)
	if status, err := client.QueueStatus(); err != nil || status.Count != 0 || status.Text != "" {
		t.Fatalf("the status once delivered: %+v, %v", status, err)
	}
	if entry, ok, err := client.QueueLookup("effect b"); err != nil || !ok || entry.State != EvsQueueCommitted || entry.Count != 0 || entry.PushId == nil {
		t.Fatalf("the lookup of b once delivered: %+v, %v, %v", entry, ok, err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount != 0 {
		t.Fatalf("the cache still holds %+v of the queue, %v", usage, err)
	}
	// a read with none waiting is the holder's
	out.Reset()
	if info, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "notes/a.txt"}, out); err != nil || info.Queued != nil || !bytes.Equal(out.Bytes(), first) {
		t.Fatalf("a read once delivered: %+v, %v", info, err)
	}
	// nothing waits, so a write goes online at once
	if result := writer.commit(t, "notes/c.txt", []byte("online")); result.Version == 0 {
		t.Fatalf("an online write: %+v", result)
	}
}

// A write made while a change waits queues behind it even with the holder back, and a removal queues as a write does:
// one round delivers them in the order made, the removal last, and the path reads absent.
func TestEvsQueueWritesBehindAWaitingChange(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "order/seed.txt", []byte("seed"))
	writer.holder.goAway()
	firstId := writer.queue(t, "order/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	posted := writer.postedStatementCount()
	// the holder answers, but a change waits: this one goes behind it
	secondId := writer.queue(t, "order/b.txt", []byte("b"), 2, nil)
	removalId := writer.queue(t, "order/seed.txt", nil, 3, nil)
	if writer.postedStatementCount() != posted {
		t.Fatal("a write behind a waiting change was sent ahead of it")
	}
	out := &bytes.Buffer{}
	if _, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "order/seed.txt"}, out); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("a path a queued removal removes: %v", err)
	}
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId, removalId)
	if _, _, err := writer.read(t, "order/seed.txt"); err == nil {
		t.Fatal("the removed path still reads")
	}
	writer.requireRead(t, "order/b.txt", []byte("b"))
}

// A device that takes the store over itself, whole, has what it queued for the store's last holder in its own store: a push
// whose answer was lost once, and the rest in the order made, what it writes meanwhile behind them. A store with another
// Genesis, as its island is, gets none of it. With nothing left to wait the device writes to its store at once (§11.11's
// queue row).
func TestEvsQueueDeliversToItsOwnStoreWhatWaitedForTheLastHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "order/seed.txt", []byte("seed"))
	writer.holder.dropAfterApplying(1)
	lostId := writer.queue(t, "order/lost.txt", []byte("lost"), 1, nil)
	firstId := writer.queue(t, "order/a.txt", []byte("a"), 2, nil)
	posted := writer.postedStatementCount()

	writer.takeOver(t, [32]byte{2})
	if err := client.DeliverQueue(ctx); !errors.Is(err, errEvsQueueStoreChanged) || writer.postedStatementCount() != posted {
		t.Fatalf("a store with another Genesis: %v, %d statements", err, writer.postedStatementCount()-posted)
	}
	if client.queueWhereHeld() != nil {
		t.Fatal("a store that nothing waits for queues")
	}

	writer.takeOver(t, [32]byte{1})
	out := &bytes.Buffer{}
	if _, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "order/a.txt"}, out); err != nil || out.String() != "a" {
		t.Fatalf("a change that waits for this device's own store reads as %q: %v", out, err)
	}
	secondId := writer.queue(t, "order/a.txt", []byte("a again"), 3, func(args *EvsWriteArgs) { args.IfQueued = &firstId })
	removalId := writer.queue(t, "order/seed.txt", nil, 4, nil)
	if writer.postedStatementCount() != posted {
		t.Fatal("a write behind a waiting change was sent ahead of it")
	}
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, lostId, firstId, secondId, removalId)
	writer.requireRead(t, "order/lost.txt", []byte("lost"))
	writer.requireRead(t, "order/a.txt", []byte("a again"))
	if _, _, err := writer.read(t, "order/seed.txt"); err == nil {
		t.Fatal("the removed path still reads")
	}
	if client.QueueCount() != 0 || client.queueWhereHeld() != nil {
		t.Fatalf("%d changes wait for this device's own store", client.QueueCount())
	}
	writer.commit(t, "order/b.txt", []byte("b"))
}

// Once this device took the store over itself, the quiet status names the last holder no more: what waits goes to this
// device's own store. What waits for a store with another Genesis than this device's still waits for its last holder.
func TestEvsQueueStatusAfterThisDeviceTookTheStoreOver(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.holder.goAway()
	writer.queue(t, "status/a.txt", []byte("a"), 1, nil)
	writer.queue(t, "status/b.txt", []byte("b"), 2, nil)
	check := func(label string, holderId Id, holder string, text string) {
		t.Helper()
		status, err := client.QueueStatus()
		if err != nil || status.Count != 2 || status.HolderId == nil || *status.HolderId != holderId || status.Holder != holder || status.Text != text {
			t.Errorf("%s: %+v, %v, want %q", label, status, err, text)
		}
	}
	check("the holder away", writer.holder.holderId, "desk", "2 changes waiting for desk")
	writer.takeOver(t, [32]byte{2})
	check("a store with another Genesis", writer.holder.holderId, "desk", "2 changes waiting for desk")
	writer.takeOver(t, writer.holder.genesis)
	check("taken over", client.args.Identity().SidecarId, "", "2 changes waiting for the store's holder")
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 0 || status.Text != "" {
		t.Errorf("delivered: %+v, %v", status, err)
	}
}

// The base row: a write naming the path's newest queued change (`queued:<id>`) waits behind it and is held to the
// version that one lands at; naming an older one, or naming a version while a change of the path waits, is a conflict
// at once, sending nothing; naming both is refused; a write naming none waits behind the path's newest change. Off
// the queue, a write naming a queued change is a conflict at once.
func TestEvsQueueBasesAWriteOnAQueuedChange(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	written := writer.commit(t, "base/a.txt", []byte("one"))
	writer.holder.goAway()
	firstId := writer.queue(t, "base/a.txt", []byte("two"), 1, nil)
	secondId := writer.queue(t, "base/a.txt", []byte("three"), 2, func(args *EvsWriteArgs) { args.IfQueued = &firstId })
	// an older queued change than the path's newest: the path moved past it
	_, err := writer.writeWith(t, "base/a.txt", []byte("stale"), func(args *EvsWriteArgs) { args.IfQueued = &firstId })
	evsTestRequirePathConflict(t, err, "base/a.txt")
	// a version while a change waits: D-MCP-36's any other base_version
	_, err = writer.writeWith(t, "base/a.txt", []byte("by version"), func(args *EvsWriteArgs) { args.IfBaseVersion = &written.PathVersion })
	evsTestRequirePathConflict(t, err, "base/a.txt")
	_, err = writer.writeWith(t, "base/a.txt", []byte("both"), func(args *EvsWriteArgs) {
		args.IfQueued, args.IfBaseVersion = &secondId, &written.PathVersion
	})
	if !errors.Is(err, ErrEvsWriteInvalid) {
		t.Fatalf("a write on a queued change and a version: %v", err)
	}
	// none named: behind the newest
	thirdId := writer.queue(t, "base/a.txt", []byte("four"), 3, nil)
	if client.QueueCount() != 3 {
		t.Fatalf("%d changes wait", client.QueueCount())
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId, thirdId)
	first, second, third := writer.entry(t, firstId), writer.entry(t, secondId), writer.entry(t, thirdId)
	if first.PathVersions[0] != written.PathVersion+1 || second.PathVersions[0] != first.PathVersions[0]+1 || third.PathVersions[0] != second.PathVersions[0]+1 {
		t.Fatalf("the path's versions %d, %d, %d after %d", first.PathVersions[0], second.PathVersions[0], third.PathVersions[0], written.PathVersion)
	}
	writer.requireRead(t, "base/a.txt", []byte("four"))

	// nothing waits now: a base_version is an online write's, and a queued change names nothing
	if _, err := writer.writeWith(t, "base/a.txt", []byte("five"), func(args *EvsWriteArgs) { args.IfBaseVersion = &third.PathVersions[0] }); err != nil {
		t.Fatalf("a write on the standing version: %v", err)
	}
	_, err = writer.writeWith(t, "base/a.txt", []byte("stale"), func(args *EvsWriteArgs) { args.IfBaseVersion = &third.PathVersions[0] })
	if !errors.Is(err, ErrEvsPathMoved) {
		t.Fatalf("an online write on a version the path moved past: %v", err)
	}
	_, err = writer.writeWith(t, "base/a.txt", []byte("on a change"), func(args *EvsWriteArgs) { args.IfQueued = &thirdId })
	evsTestRequirePathConflict(t, err, "base/a.txt")
	if client.QueueCount() != 0 {
		t.Fatalf("%d changes wait after the online writes", client.QueueCount())
	}
}

// A queued write that names the push of the version it was made on is held to that push at delivery, whatever became of the
// queue meanwhile: the store may have been brought back since and hold another device's version of the number, which ends the
// change in a conflict with nothing written over it. One whose push is there lands.
func TestEvsQueueHoldsAWriteToThePushItNames(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	first := writer.commit(t, "base/a.txt", []byte("one"))
	second := writer.commit(t, "base/b.txt", []byte("one"))
	on := func(version uint64, pushId Id) func(args *EvsWriteArgs) {
		return func(args *EvsWriteArgs) { args.IfBaseVersion, args.IfPushId = &version, &pushId }
	}
	writer.holder.goAway()
	landsId := writer.queue(t, "base/a.txt", []byte("two"), 1, on(first.PathVersion, first.PushId))
	conflictId := writer.queue(t, "base/b.txt", []byte("two"), 2, on(second.PathVersion, first.PushId))
	// a write that joins the change takes its place under the push it was made on
	if _, err := writer.join(t, conflictId, "base/b.txt", []byte("three"), nil); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, landsId)
	if entry := writer.entry(t, conflictId); entry.State != EvsQueueConflict || entry.Code != "PATH_CONFLICT" || entry.PushId != nil {
		t.Fatalf("the change on another push: %+v", entry)
	}
	writer.requireRead(t, "base/a.txt", []byte("two"))
	if info := writer.requireRead(t, "base/b.txt", []byte("one")); info.PushId != second.PushId {
		t.Fatalf("the file stands by the push %s, not %s", info.PushId, second.PushId)
	}
}

// FS-130's conflict: D writes a path, the holder goes away, and D's next write of it queues held to the version D
// wrote; another device P writes the path meanwhile. Delivered, D's change meets PATH_CONFLICT: kept against its
// queue_id with the code, raising evs_conflict naming the path, the repo and the queue_id; a change D based on it ends
// in a conflict as well (EVS_QUEUE_BASE); P's content stands; a disjoint change behind them lands; and the status
// counts the conflicts, which QueueConflicts lists oldest first.
func TestEvsQueueConflictIsKeptAgainstItsQueueId(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	phone := writer.otherWriter(t, "phone")
	ctx := context.Background()
	writer.commit(t, "shared/c.txt", []byte("one"))
	writer.holder.goAway()
	conflictId := writer.queue(t, "shared/c.txt", []byte("D's"), 1, nil)
	basedId := writer.queue(t, "shared/c.txt", []byte("D's again"), 2, func(args *EvsWriteArgs) { args.IfQueued = &conflictId })
	disjointId := writer.queue(t, "shared/d.txt", []byte("D's own"), 3, nil)
	phone.server.know("shared/c.txt")
	if _, err := phone.write(t, "shared/c.txt", []byte("P's")); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	for _, queueId := range []Id{conflictId, basedId} {
		if entry := writer.entry(t, queueId); entry.State != EvsQueueConflict || entry.PushId != nil {
			t.Fatalf("change %s: %+v", queueId, entry)
		}
	}
	if code := writer.entry(t, conflictId).Code; code != "PATH_CONFLICT" {
		t.Fatalf("the conflict's code %q", code)
	}
	if code := writer.entry(t, basedId).Code; code != EvsQueueCodeBase {
		t.Fatalf("the change based on it ends %q", code)
	}
	writer.requireCommittedOnceInOrder(t, disjointId)
	writer.requireRead(t, "shared/c.txt", []byte("P's"))
	events := writer.test.eventsOf(SidecarEventEvsConflict)
	if len(events) != 2 {
		t.Fatalf("%d evs_conflict events", len(events))
	}
	for index, queueId := range []Id{conflictId, basedId} {
		event := events[index]
		if event.RequestId == nil || *event.RequestId != queueId || event.Path != "shared/c.txt" || event.RepoId == nil || *event.RepoId != writer.world.repoId {
			t.Fatalf("event %d: %+v", index, event)
		}
	}
	status, err := client.QueueStatus()
	if err != nil || status.Count != 0 || status.Conflicts != 2 || status.Refused != 0 {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	conflicts, err := client.QueueConflicts()
	if err != nil || len(conflicts) != 2 || conflicts[0].QueueId != conflictId || conflicts[1].QueueId != basedId {
		t.Fatalf("the conflicts listed: %d, %v", len(conflicts), err)
	}
	// the conflict resolved as online: D reads P's version and writes on it
	info := writer.requireRead(t, "shared/c.txt", []byte("P's"))
	if _, err := writer.writeWith(t, "shared/c.txt", []byte("merged"), func(args *EvsWriteArgs) { args.IfBaseVersion = &info.Version }); err != nil {
		t.Fatalf("the resolution: %v", err)
	}
	writer.requireRead(t, "shared/c.txt", []byte("merged"))
}

// On the hosted store, Pro's and Team's, and on the holder's own store nothing queues: a write meeting a failure
// hears it as before, and the queue reads empty with nothing written to it.
func TestEvsQueueQueuesNothingOnTheHostedStore(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	if result, err := writer.write(t, "hosted/a.txt", []byte("a")); err != nil || result.Queued != nil {
		t.Fatalf("a hosted write: %+v, %v", result, err)
	}
	// evs's own refusal, which no queue takes
	writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
		status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
	})
	if _, err := writer.write(t, "hosted/a.txt", []byte("refused")); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED) {
		t.Fatalf("a hosted write evs refused: %v", err)
	}
	if client.queueWhereHeld() != nil || client.QueueCount() != 0 {
		t.Fatal("the hosted store queues")
	}
	// the holder's own store: its hints name this device
	own := &evsQueueTestHolder{next: &evsTestTransport{handler: writer.server}, holderId: client.args.Identity().SidecarId}
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: own, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	own.goAway()
	if _, err := writer.write(t, "hosted/b.txt", []byte("b")); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("the holder's own write: %v", err)
	}
	if client.QueueCount() != 0 {
		t.Fatal("the holder's own store queues")
	}
	store, err := client.writeQueue().store()
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := store.List(""); err != nil || len(entries) != 0 {
		t.Fatalf("the queue's directory holds %d files: %v", len(entries), err)
	}
}

// A durable Community queue does not overlay reads from a subsequently selected hosted endpoint.
func TestEvsQueueKeepsLocalChangesOutOfHostedReads(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "a.txt", []byte("committed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "a.txt", []byte("waiting"), 1, nil)
	endpoint := StorageEndpoint{
		Url: client.args.EvsUrl, Transport: client.args.Transport,
		Token: client.args.ServiceToken, ForgetToken: client.args.ForgetServiceToken,
	}
	if err := client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	info, err := writer.repo.ReadQueued(t.Context(), &EvsReadArgs{Path: "a.txt"}, &out)
	if err != nil || info.Queued != nil || out.String() != "committed" {
		t.Fatalf("hosted read: %q %+v %v", out.String(), info, err)
	}
	if _, ok, err := writer.repo.QueuedVersion(nil, "a.txt"); err != nil || ok {
		t.Fatalf("hosted queue overlay: %v %v", ok, err)
	}
	if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
		t.Fatalf("durable change: %+v", entry)
	}
}

// If a repo now requires a read receipt, the local queue cannot substitute its uncommitted chunks.
func TestEvsQueueChecksReadAccessAfterAWriterLosesItsGrant(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_SECRET
	writer.holder.goAway()
	queueId := writer.queue(t, "a.txt", []byte("waiting"), 1, nil)
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	var out bytes.Buffer
	info, err := writer.repo.ReadQueued(t.Context(), args, &out)
	if err != nil || info.Queued == nil || info.Queued.QueueId != queueId {
		t.Fatalf("queued read before grant change: %+v %v", info, err)
	}
	writer.world.config.stateLock.Lock()
	writer.world.config.writers = nil
	writer.world.config.stateLock.Unlock()

	out.Reset()
	_, err = writer.repo.ReadQueued(t.Context(), args, &out)
	if !errors.Is(err, ErrEvsReceiptGate) || out.Len() != 0 {
		t.Fatalf("queued read after the grant ended: %d bytes, %v", out.Len(), err)
	}
}

// A kill between a change's record and its content, or before the record was cleared of filling: the caller heard
// nothing, so the next load drops the record and whatever content it kept, the count back where it was. A queue whose
// key is lost with changes kept does not load.
func TestEvsQueueDropsAChangeAKillLeftFilling(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	keptId := writer.queue(t, "fill/kept.txt", []byte("kept"), 1, nil)
	content := evsTestContent("filling", 9000)
	fillingId := writer.queue(t, "fill/lost.txt", content, 2, nil)
	queue := writer.test.client.writeQueue()
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	// the kill: the record as it stood before its content was cleared of filling
	record := func() *evsQueueRecord {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		record, err := queue.readRecord(store, evsQueueWaitingName(2))
		if err != nil || record.QueueId != fillingId {
			t.Fatalf("the second record: %v", err)
		}
		record.Filling = true
		if err := queue.writeRecord(store, record); err != nil {
			t.Fatal(err)
		}
		return record
	}()
	writer.restart(t)
	client := writer.test.client
	if client.QueueCount() != 1 {
		t.Fatalf("%d changes after the kill", client.QueueCount())
	}
	if _, ok, err := client.QueueEntry(fillingId); err != nil || ok {
		t.Fatalf("the filling change is kept: %v, %v", ok, err)
	}
	if usage, err := client.CacheUsage(); err != nil || int64(len(content)) <= usage.QueuedByteCount {
		t.Fatalf("the filling change's content stays: %+v, %v", usage, err)
	}
	if _, err := client.writeQueue().contentBlob(writer.world.repoId, fillingId, record.Writes[0].Content, client.newBlobBudget()); !errors.Is(err, ErrEvsQueueContent) {
		t.Fatalf("the dropped content reads back: %v", err)
	}
	// the next write of the path is no longer behind it
	out := &bytes.Buffer{}
	if _, err := writer.repo.ReadQueued(context.Background(), &EvsReadArgs{Path: "fill/lost.txt", NoWait: true}, out); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a read of the dropped change's path: %v", err)
	}
	againId := writer.queue(t, "fill/lost.txt", content, 2, nil)
	writer.holder.comeBack()
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, keptId, againId)

	// the queue's key lost with a change kept: nothing loads
	writer.holder.goAway()
	writer.queue(t, "fill/keyless.txt", []byte("keyless"), 1, nil)
	if err := store.Remove(evsQueueKeyName); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	if _, err := writer.test.client.QueueStatus(); !errors.Is(err, ErrEvsQueueInvalid) {
		t.Fatalf("a queue with no key: %v", err)
	}
}

// The evict row: a queued write's content is pinned, so a cap of one byte keeps it whole past the cap and the usage
// shows the excess; delivered, it is unpinned and leaves the cache. A chunked content (QueueChunkByteCount) reads back
// whole across its chunks, and a chunk that reads as other bytes for QueueFailureCount rounds ends the change refused
// (EVS_QUEUE_CONTENT), its content kept until the person has decided (owner decision 1480).
func TestEvsQueueContentStaysPastTheCacheCap(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueChunkByteCount = 4096
	ctx := context.Background()
	writer.commit(t, "cap/seed.txt", []byte("seed"))
	if err := client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	writer.holder.goAway()
	content := evsTestContent("past the cap", 3*4096+100)
	bigId := writer.queue(t, "cap/big.bin", content, 1, nil)
	brokenId := writer.queue(t, "cap/broken.bin", evsTestContent("broken", 5000), 2, nil)
	usage, err := client.CacheUsage()
	if err != nil || usage.QueuedByteCount < int64(len(content)) || usage.ByteCount <= usage.CapByteCount || usage.PinnedByteCount < usage.QueuedByteCount {
		t.Fatalf("the cache past its cap: %+v, %v", usage, err)
	}
	out := &bytes.Buffer{}
	if _, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "cap/big.bin"}, out); err != nil || !bytes.Equal(out.Bytes(), content) {
		t.Fatalf("the chunked content read back: %v", err)
	}
	// The online seed also took a sequence number. Find the second waiting change by path.
	record, count, err := writer.repo.queuedRecord(nil, "cap/broken.bin")
	if err != nil || count != 2 || record == nil || record.QueueId != brokenId {
		t.Fatalf("second waiting change %s: %+v, %d waiting, %v", brokenId, record, count, err)
	}
	if len(record.Writes) != 1 || record.Writes[0] == nil ||
		record.Writes[0].Content == nil || len(record.Writes[0].Content.Chunks) != 2 {
		t.Fatalf("expected a two-chunk write: %+v", record.Writes)
	}
	// Overwrite the second chunk with another's bytes.
	cacheStore, err := client.mirrorCache().repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	name := evsCacheSegmentName(record.Writes[0].Content.Chunks[1])
	if err := evsCacheWriteBytes(cacheStore, name, append(evsQueueChunkPrefix(brokenId, 1), evsTestContent("another's", 904)...)); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	for round := range client.settings.QueueFailureCount {
		err := client.DeliverQueue(ctx)
		if last := round == client.settings.QueueFailureCount-1; last != (err == nil) {
			t.Fatalf("round %d with the broken change: %v", round, err)
		}
	}
	writer.requireCommittedOnceInOrder(t, bigId)
	if entry := writer.entry(t, brokenId); entry.State != EvsQueueRefused || entry.Code != EvsQueueCodeContent {
		t.Fatalf("the broken change: %+v", entry)
	}
	writer.requireRead(t, "cap/big.bin", content)
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount < 5000 || int64(len(content)) <= usage.QueuedByteCount {
		t.Fatalf("the cache with the broken change alone: %+v, %v", usage, err)
	}
	if status, err := client.QueueStatus(); err != nil || status.Refused != 1 || status.Kept != 1 {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	if _, err := client.SettleChange(ctx, brokenId, EvsConflictDelete, nil); err != nil {
		t.Fatal(err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount != 0 {
		t.Fatalf("the queue's content stays in the cache: %+v, %v", usage, err)
	}
}

// The status's text: the holder's name, or the store's holder where none was heard; one change singular.
func TestEvsQueueStatusText(t *testing.T) {
	for _, each := range []struct {
		count  int
		holder string
		want   string
	}{
		{count: 0, holder: "I", want: ""},
		{count: 1, holder: "I", want: "1 change waiting for I"},
		{count: 10000, holder: "", want: "10000 changes waiting for the store's holder"},
	} {
		if text := evsQueueStatusText(each.count, each.holder); text != each.want {
			t.Errorf("%d for %q: %q", each.count, each.holder, text)
		}
	}
	if fmt.Sprint(EvsQueueCommitted) != "committed" {
		t.Error("the state's name")
	}
}
