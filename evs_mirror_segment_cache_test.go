//go:build !ios_extension && !js

// The segment cap follows real read order and protects both pending and pinned
// data. The test reopens the same disk without restoring eviction authority.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Physical pressure removes the oldest clean segment across repos. A complete
// read, a repo pin, and an unconfirmed put have distinct effects on eligibility.
func TestEvsMirrorSegmentCacheRetainsProtectedSegmentsOnDisk(t *testing.T) {
	root := t.TempDir()
	keyStore := newFakeKeyStore()
	open := func(enroll bool) (*SidecarInstance, *EvsClient, *EvsMirrorSegmentCache) {
		t.Helper()
		backend, err := NewSidecarOsBackend(root)
		if err != nil {
			t.Fatal(err)
		}
		instance := newInstanceOn(t, backend, keyStore)
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		if enroll {
			enrollTestNetwork(t, instance, testNetworkId)
		}
		client := newEvsTestClient(t, http.NotFoundHandler(), storeOf(t, instance, testNetworkId, evsComponentName)).client
		cache, err := client.MirrorSegmentCache()
		if err != nil {
			t.Fatal(err)
		}
		return instance, client, cache
	}
	instance, client, cache := open(true)

	type segment struct {
		repoId    Id
		id        [sha256.Size]byte
		body      string
		admission EvsMirrorSegmentAdmission
	}
	put := func(label string, clean bool) segment {
		t.Helper()
		body := strings.Repeat(label+"\n", 24)
		value := segment{repoId: evsTestId(label), id: sha256.Sum256([]byte(body)), body: body}
		admission, err := cache.PutSegment(value.repoId, value.id, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		value.admission = admission
		if clean {
			requireEvsMirrorCacheConfirmation(t, cache, admission, true)
		}
		return value
	}
	read := func(from *EvsMirrorSegmentCache, value segment, held bool) {
		t.Helper()
		var body bytes.Buffer
		err := from.ReadSegment(value.repoId, value.id, &body)
		if held && (err != nil || body.String() != value.body) {
			t.Fatalf("open the exact retained segment: %v", err)
		}
		if !held && (!errors.Is(err, ErrSidecarStoreAbsent) || body.Len() != 0) {
			t.Fatalf("read the evicted segment: %d bytes, %v", body.Len(), err)
		}
	}
	journal := func(admission EvsMirrorSegmentAdmission) string {
		t.Helper()
		name := filepath.Join(t.TempDir(), "queued-admission.json")
		data, err := json.Marshal(admission)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	restored := func(name string) EvsMirrorSegmentAdmission {
		t.Helper()
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var admission EvsMirrorSegmentAdmission
		if err := json.Unmarshal(data, &admission); err != nil {
			t.Fatal(err)
		}
		return admission
	}

	pinned := put("pinned", true)
	if err := cache.SetRepoPinned(pinned.repoId, true); err != nil {
		t.Fatal(err)
	}
	pending := put("queued", false)
	journalName := journal(pending.admission)
	pending.admission = EvsMirrorSegmentAdmission{}
	full := put("full mirror", true)
	if _, err := NewEvsMirror(client, full.repoId, nil); err != nil {
		t.Fatal(err)
	}
	older := put("opened again", true)
	newer := put("not opened again", true)
	read(cache, older, true)
	before, err := cache.Trim(0)
	if err != nil || before.ByteCount <= int64(len(pinned.body)+len(pending.body)+len(full.body)+len(older.body)+len(newer.body)) {
		t.Fatalf("measure the physical sealed segment lengths: %+v, %v", before, err)
	}
	trimmed, err := cache.Trim(before.ByteCount - 1)
	if err != nil || trimmed.EvictedSegmentCount != 1 || trimmed.EvictedByteCount <= int64(len(newer.body)) ||
		trimmed.ByteCount+trimmed.EvictedByteCount != before.ByteCount {
		t.Fatalf("trim the least recently read clean segment: %+v, %v", trimmed, err)
	}
	read(cache, newer, false)
	for _, value := range []segment{pinned, pending, full, older} {
		read(cache, value, true)
	}

	// An identical put can form part of a new, unsent write. The old clean
	// result cannot authorize removing it while the new write is pending.
	if _, err := cache.PutSegment(older.repoId, older.id, strings.NewReader(older.body)); err != nil {
		t.Fatal(err)
	}
	reconfirmed := put("currently clean", true)
	trimmed, err = cache.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 1 || trimmed.ByteCount <= 1 {
		t.Fatalf("count protected bytes above the cap: %+v, %v", trimmed, err)
	}
	read(cache, reconfirmed, false)
	for _, value := range []segment{pinned, pending, full, older} {
		read(cache, value, true)
	}
	retired := put("prior mirror contents", true)
	mirror, err := client.Mirror(retired.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if err := mirror.Forget(); err != nil {
		t.Fatal(err)
	}
	if err := mirror.Put(EvsMirrorSegmentKey(retired.id[:]), strings.NewReader(retired.body)); err != nil {
		t.Fatal(err)
	}
	trimmed, err = cache.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 0 {
		t.Fatalf("previous custody proof authorized eviction after explicit mirror removal: %+v, %v", trimmed, err)
	}
	read(cache, retired, true)
	rawReplacement := put("raw mirror replacement", false)
	retiredJournalName := journal(rawReplacement.admission)
	rawReplacement.admission = EvsMirrorSegmentAdmission{}
	raw, err := client.Mirror(rawReplacement.repoId)
	if err != nil {
		t.Fatal(err)
	}
	rawKey := EvsMirrorSegmentKey(rawReplacement.id[:])
	store := raw.store
	raw.store = evsMirrorCacheWriteRefusingStore{SidecarStore: store}
	err = raw.Remove(rawKey)
	raw.store = store
	if err != nil {
		t.Fatalf("an explicit removal must free space while writes are refused: %v", err)
	}
	if err := raw.Put(rawKey, strings.NewReader(rawReplacement.body)); err != nil {
		t.Fatal(err)
	}
	absentOnConfirm := put("confirmed while absent", false)
	absentMirror, err := client.Mirror(absentOnConfirm.repoId)
	if err != nil {
		t.Fatal(err)
	}
	absentKey := EvsMirrorSegmentKey(absentOnConfirm.id[:])
	if err := absentMirror.Remove(absentKey); err != nil {
		t.Fatal(err)
	}
	requireEvsMirrorCacheConfirmation(t, cache, absentOnConfirm.admission, true)
	if err := absentMirror.Put(absentKey, strings.NewReader(absentOnConfirm.body)); err != nil {
		t.Fatal(err)
	}
	trimmed, err = cache.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 0 {
		t.Fatalf("a confirmation while absent authorized evicting a later replacement: %+v, %v", trimmed, err)
	}
	read(cache, absentOnConfirm, true)
	prior := put("clean before restart", true)
	client.Close()
	instance.Close()

	_, _, reopened := open(false)
	requireEvsMirrorCacheConfirmation(t, reopened, prior.admission, false)
	trimmed, err = reopened.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 0 || trimmed.ByteCount <= 1 {
		t.Fatalf("the reopened disk did not protect the surviving segments: %+v, %v", trimmed, err)
	}
	read(reopened, newer, false)
	read(reopened, reconfirmed, false)
	for _, value := range []segment{pinned, pending, full, older, prior} {
		read(reopened, value, true)
	}
	requireEvsMirrorCacheConfirmation(t, reopened, restored(retiredJournalName), true)
	trimmed, err = reopened.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 0 {
		t.Fatalf("a retired admission authorized evicting an independently restored mirror object: %+v, %v", trimmed, err)
	}
	read(reopened, rawReplacement, true)

	// Custody for a new read of the same bytes cannot release the draft that
	// the old client left pending. Use only the fixture's persisted admission
	// value to release that exact draft once its own custody is confirmed.
	fresh, err := reopened.PutSegment(pending.repoId, pending.id, strings.NewReader(pending.body))
	if err != nil {
		t.Fatal(err)
	}
	requireEvsMirrorCacheConfirmation(t, reopened, fresh, true)
	trimmed, err = reopened.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 0 {
		t.Fatalf("a fresh confirmation released the pre-restart draft: %+v, %v", trimmed, err)
	}
	read(reopened, pending, true)
	restoredAdmission := restored(journalName)
	requireEvsMirrorCacheConfirmation(t, reopened, restoredAdmission, true)
	requireEvsMirrorCacheConfirmation(t, reopened, restoredAdmission, false)
	trimmed, err = reopened.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 1 {
		t.Fatalf("the old draft did not become eligible after its own confirmation: %+v, %v", trimmed, err)
	}
	read(reopened, pending, false)

	// Re-admitting a segment with current custody evidence must still respect
	// the original disk pin on this repo, which has no full mirror or ref.
	admission, err := reopened.PutSegment(pinned.repoId, pinned.id, strings.NewReader(pinned.body))
	if err != nil {
		t.Fatalf("readmit the pinned segment after reopening: %v", err)
	}
	requireEvsMirrorCacheConfirmation(t, reopened, admission, true)
	trimmed, err = reopened.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 0 {
		t.Fatalf("pressure reached a re-admitted pinned repo: %+v, %v", trimmed, err)
	}
	read(reopened, pinned, true)
	if err := reopened.SetRepoPinned(pinned.repoId, false); err != nil {
		t.Fatal(err)
	}
	trimmed, err = reopened.Trim(1)
	if err != nil || trimmed.EvictedSegmentCount != 1 {
		t.Fatalf("release the offline pin for a clean segment: %+v, %v", trimmed, err)
	}
	read(reopened, pinned, false)
}

func requireEvsMirrorCacheConfirmation(t *testing.T, cache *EvsMirrorSegmentCache, admission EvsMirrorSegmentAdmission, want bool) {
	t.Helper()
	cleared, err := cache.MarkClean(admission)
	if err != nil || cleared != want {
		t.Fatalf("clear the exact cache admission: %t, %v (want %t)", cleared, err, want)
	}
}

type evsMirrorCacheWriteRefusingStore struct {
	SidecarStore
}

func (self evsMirrorCacheWriteRefusingStore) Create(string) (SidecarStoreWriter, error) {
	return nil, ErrSidecarStoreFailed
}

// Confirms two same-digest admissions in both orders. One holder confirmation
// cannot release a different unsent write that depends on the same ciphertext.
func TestEvsMirrorSegmentCacheWaitsForEveryAdmission(t *testing.T) {
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	cache, err := client.MirrorSegmentCache()
	if err != nil {
		t.Fatal(err)
	}
	for _, example := range []struct {
		label     string
		firstDone int
	}{{label: "old confirmation first", firstDone: 0}, {label: "new confirmation first", firstDone: 1}} {
		repoId := evsTestId(example.label)
		body := strings.Repeat(example.label+"\n", 24)
		segmentId := sha256.Sum256([]byte(body))
		var admissions [2]EvsMirrorSegmentAdmission
		for index := range admissions {
			admissions[index], err = cache.PutSegment(repoId, segmentId, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
		}
		first := admissions[example.firstDone]
		requireEvsMirrorCacheConfirmation(t, cache, first, true)
		requireEvsMirrorCacheConfirmation(t, cache, first, false)
		usage, err := cache.Trim(1)
		if err != nil || usage.EvictedSegmentCount != 0 || usage.ByteCount <= 1 {
			t.Fatalf("%s: another live admission lost its segment: %+v, %v", example.label, usage, err)
		}
		var held bytes.Buffer
		if err := cache.ReadSegment(repoId, segmentId, &held); err != nil || held.String() != body {
			t.Fatalf("%s: reopen the segment still owed to the holder: %v", example.label, err)
		}
		requireEvsMirrorCacheConfirmation(t, cache, admissions[1-example.firstDone], true)
		usage, err = cache.Trim(1)
		if err != nil || usage.EvictedSegmentCount != 1 || usage.ByteCount != 0 {
			t.Fatalf("%s: the segment did not become eligible after both confirmations: %+v, %v", example.label, usage, err)
		}
		if err := cache.ReadSegment(repoId, segmentId, io.Discard); !errors.Is(err, ErrSidecarStoreAbsent) {
			t.Fatalf("%s: read the evicted segment: %v", example.label, err)
		}
	}
}

// Holds a real segment stream open across a trim, then completes the stream
// and verifies that the completed read moved the segment to the newest end.
func TestEvsMirrorSegmentCacheKeepsAnActiveRead(t *testing.T) {
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	cache, err := client.MirrorSegmentCache()
	if err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("active read")
	put := func(body string) [sha256.Size]byte {
		t.Helper()
		id := sha256.Sum256([]byte(body))
		admission, err := cache.PutSegment(repoId, id, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		requireEvsMirrorCacheConfirmation(t, cache, admission, true)
		return id
	}
	body := strings.Repeat("this segment is in use\n", 24)
	active := put(body)
	standby := put("this newer idle segment can leave while the other stream is open")
	before, err := cache.Trim(0)
	if err != nil || before.ByteCount <= 1 {
		t.Fatalf("measure the two clean segments: %+v, %v", before, err)
	}
	started, resume := make(chan struct{}), make(chan struct{})
	continueRead := sync.OnceFunc(func() { close(resume) })
	defer continueRead()
	sink := &evsMirrorCacheBlockedWriter{started: started, resume: resume}
	readErr := make(chan error, 1)
	go func() { readErr <- cache.ReadSegment(repoId, active, sink) }()
	select {
	case <-started:
	case err := <-readErr:
		t.Fatalf("read returned before the first chunk: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("wait for the segment stream's first chunk")
	}
	type trimResult struct {
		usage EvsMirrorSegmentCacheUsage
		err   error
	}
	trimmed := make(chan trimResult, 1)
	go func() {
		usage, err := cache.Trim(before.ByteCount - 1)
		trimmed <- trimResult{usage: usage, err: err}
	}()
	select {
	case result := <-trimmed:
		if result.err != nil || result.usage.EvictedSegmentCount != 1 {
			t.Fatalf("trim around the active reader: %+v, %v", result.usage, result.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("trim did not finish while the segment stream was open")
	}
	if err := cache.ReadSegment(repoId, standby, io.Discard); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("the idle segment survived instead of the active read: %v", err)
	}
	newer := put("a segment admitted before the active read finishes")
	continueRead()
	select {
	case err := <-readErr:
		if err != nil || sink.body.String() != body {
			t.Fatalf("finish reading the exact retained segment: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the retained read did not finish")
	}
	before, err = cache.Trim(0)
	if err != nil || before.ByteCount <= 1 {
		t.Fatalf("measure the segments after the read: %+v, %v", before, err)
	}
	usage, err := cache.Trim(before.ByteCount - 1)
	if err != nil || usage.EvictedSegmentCount != 1 {
		t.Fatalf("trim after the active read has refreshed recency: %+v, %v", usage, err)
	}
	if err := cache.ReadSegment(repoId, newer, io.Discard); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("completed read left the retained segment at the old position: %v", err)
	}
	var retained bytes.Buffer
	if err := cache.ReadSegment(repoId, active, &retained); err != nil || retained.String() != body {
		t.Fatalf("load the most recently used segment after trim: %v", err)
	}
}

type evsMirrorCacheBlockedWriter struct {
	started chan<- struct{}
	resume  <-chan struct{}
	once    sync.Once
	body    bytes.Buffer
}

func (self *evsMirrorCacheBlockedWriter) Write(data []byte) (int, error) {
	self.once.Do(func() {
		close(self.started)
		<-self.resume
	})
	return self.body.Write(data)
}
