//go:build !ios_extension

package sidecar

// DnsClient (DNS-M5-21), T2 on a fake dns block: the zone cached until a hint above its version or the hourly
// resync, a stale hint ignored, the label table fed; a decision's write whose answer was lost answers the stored
// result on its retry with one commit; a compare-and-swap conflict and a QuotaRefusal surfaced whole; a Lookup
// re-presenting a stored action reads done; and no error names the token.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A SidecarStore in memory, every leg's.
type testDnsMemoryStore struct {
	stateLock sync.Mutex
	files     map[string][]byte
}

func newTestDnsMemoryStore() *testDnsMemoryStore {
	return &testDnsMemoryStore{files: map[string][]byte{}}
}

func (self *testDnsMemoryStore) Open(name string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.files[name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(value))), nil
}

type testDnsMemoryWriter struct {
	store  *testDnsMemoryStore
	name   string
	buffer bytes.Buffer
}

func (self *testDnsMemoryWriter) Write(data []byte) (int, error) {
	return self.buffer.Write(data)
}

func (self *testDnsMemoryWriter) Commit() error {
	self.store.stateLock.Lock()
	defer self.store.stateLock.Unlock()
	self.store.files[self.name] = bytes.Clone(self.buffer.Bytes())
	return nil
}

func (self *testDnsMemoryWriter) Close() error {
	return nil
}

func (self *testDnsMemoryStore) Create(name string) (SidecarStoreWriter, error) {
	return &testDnsMemoryWriter{store: self, name: name}, nil
}

func (self *testDnsMemoryStore) Remove(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, name)
	return nil
}

func (self *testDnsMemoryStore) List(prefix string) ([]SidecarStoreEntry, error) {
	return nil, errors.New("not listed")
}

func (self *testDnsMemoryStore) Directory(name string, class string) (SidecarStore, error) {
	return self, nil
}

// A visibly synthetic bearer, which no error may repeat.
const testDnsClientToken = "synthetic-dns-token-never-in-errors"

// The dns block in memory: GET /dns/zone answers zone, POST /dns/records answers by its refusal or commits, keyed by
// Idempotency-Key, and may lose the first answer of a key.
type testDnsBlock struct {
	stateLock  sync.Mutex
	zone       *DnsZone
	zoneCount  int
	fetched    chan int
	refusal    *DnsApiError
	commits    map[string][]byte
	loseFirst  bool
	lost       map[string]bool
	writeCount int
	requests   []*DnsRecordsRequest
	bearers    []string
	// what the RRset a zone request names holds, and a block that answers no single RRset
	standing  []string
	tellsNone bool
}

func newTestDnsBlock(zone *DnsZone) *testDnsBlock {
	return &testDnsBlock{zone: zone, fetched: make(chan int, 16), commits: map[string][]byte{}, lost: map[string]bool{}}
}

func (self *testDnsBlock) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bearers = append(self.bearers, request.Header.Get("Authorization"))
	respond := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	}
	switch {
	case request.Method == http.MethodGet && request.URL.Path == DnsZonePath:
		self.zoneCount += 1
		select {
		case self.fetched <- self.zoneCount:
		default:
		}
		zone := *self.zone
		if name := request.URL.Query().Get(DnsZoneNameQuery); name != "" && !self.tellsNone {
			zone.Named = &DnsZoneNamed{Name: name, Type: request.URL.Query().Get(DnsZoneTypeQuery), Values: self.standing}
		}
		body, _ := json.Marshal(&zone)
		return respond(http.StatusOK, body)
	case request.Method == http.MethodPost && request.URL.Path == DnsRecordsPath:
		body, _ := io.ReadAll(request.Body)
		recordsRequest := &DnsRecordsRequest{}
		if err := json.Unmarshal(body, recordsRequest); err != nil {
			return respond(http.StatusBadRequest, nil)
		}
		self.requests = append(self.requests, recordsRequest)
		if self.refusal != nil {
			return respond(self.refusal.Status, mustJson(self.refusal.HttpErrorResultBody()))
		}
		key := request.Header.Get(DnsIdempotencyKeyHeader)
		if answer, ok := self.commits[key]; ok && key != "" {
			return respond(http.StatusOK, answer)
		}
		self.writeCount += 1
		self.zone.Version += 1
		answer := mustJson(&DnsRecordsAnswer{Version: self.zone.Version})
		if key != "" {
			self.commits[key] = answer
			if self.loseFirst && !self.lost[key] {
				self.lost[key] = true
				return nil, errors.New("connection reset after the commit")
			}
		}
		return respond(http.StatusOK, answer)
	}
	return respond(http.StatusNotFound, nil)
}

func mustJson(value any) []byte {
	data, _ := json.Marshal(value)
	return data
}

func (self *testDnsBlock) setZoneVersion(version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.zone.Version = version
}

// Whether the resolver says from here on that a name has no address.
func (self *testDnsBlock) setTellsNone(tellsNone bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tellsNone = tellsNone
}

func (self *testDnsBlock) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.zoneCount, self.writeCount
}

func newTestDnsClient(t *testing.T, block *testDnsBlock, clock Clock, networkId Id) *DnsClient {
	t.Helper()
	settings := DefaultDnsClientSettings()
	settings.HintRefetchMinInterval = 0
	client, err := NewDnsClient(&DnsClientArgs{
		DnsUrl:    "https://dns.test.example",
		Transport: block,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			return testDnsClientToken, nil
		},
		NetworkId: networkId,
		Settings:  settings,
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func testDnsClientZone(networkId Id, version uint64) *DnsZone {
	return &DnsZone{
		NetworkId: networkId,
		Root:      "root.example.",
		Label:     "lbl0000001",
		Version:   version,
		RecordSets: []DnsZoneRecordSet{
			{Name: "shop.lbl0000001.root.example.", Type: "A", Ttl: 60, Kind: "edge"},
		},
	}
}

// The zone is fetched once and served from the cache; a hint at or below its version is ignored, one above it
// refetches on the client's loop, and the next Zone answers the new version with no fetch of its own; the label
// table holds the zone's label.
func TestDnsClientZoneFollowsHints(t *testing.T) {
	networkId := NewId()
	initial := testDnsClientZone(networkId, 7)
	initial.CustomHosts = []DnsCustomHost{{Host: "app.customer.example", PendingInterfaces: []string{"edge-a"}}}
	block := newTestDnsBlock(initial)
	clock := newTokenTestClock()
	client := newTestDnsClient(t, block, clock, networkId)
	labels, err := OpenNetworkLabelTable(newTestDnsMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	client.FeedLabels(labels)
	var callback PushNoticeFunction
	err = client.SubscribeHints(context.Background(), func(topic string, function PushNoticeFunction) (func(), error) {
		if topic != PushTopicDns {
			t.Errorf("topic %s", topic)
		}
		callback = function
		return func() {}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		zone, err := client.Zone(context.Background())
		if err != nil || zone.Version != 7 || len(zone.CustomHosts) != 1 || zone.CustomHosts[0].PendingInterfaces[0] != "edge-a" {
			t.Fatalf("zone %+v %v", zone, err)
		}
		zone.CustomHosts[0].PendingInterfaces[0] = "edited"
	}
	if zones, _ := block.counts(); zones != 1 {
		t.Fatalf("%d fetches", zones)
	}
	if networkIdOf, kind, err := labels.ResolveNetworkLabel("root.example", "lbl0000001", false); err != nil || networkIdOf != networkId || kind != NetworkLabelKindLabel {
		t.Fatalf("the label table: %v %s %v", networkIdOf, kind, err)
	}
	<-block.fetched
	callback(PushNotice{Topic: PushTopicDns, Version: 7, Kind: uint32(protocol.MessageType_DNS_ZONE_CHANGED)})
	callback(PushNotice{Topic: PushTopicDns, Version: 5, Kind: uint32(protocol.MessageType_DNS_ZONE_CHANGED)})
	if zone, err := client.Zone(context.Background()); err != nil || zone.Version != 7 {
		t.Fatalf("after stale hints: %+v %v", zone, err)
	}
	if zones, _ := block.counts(); zones != 1 {
		t.Fatalf("a stale hint fetched: %d", zones)
	}
	block.setZoneVersion(9)
	callback(PushNotice{Topic: PushTopicDns, Version: 9, Kind: uint32(protocol.MessageType_DNS_ZONE_CHANGED)})
	if count := <-block.fetched; count != 2 {
		t.Fatalf("fetch %d", count)
	}
	// the loop's fetch lands before Zone reads: wait for the cache to hold it
	for {
		version, changed := client.WatchVersion()
		if version == 9 {
			break
		}
		<-changed
	}
	if zone, err := client.Zone(context.Background()); err != nil || zone.Version != 9 {
		t.Fatalf("after the hint: %+v %v", zone, err)
	}
	if zones, _ := block.counts(); zones != 2 {
		t.Fatalf("%d fetches", zones)
	}
}

// With no hint the zone is fetched again once ResyncInterval has passed (§6.8's hourly resync).
func TestDnsClientZoneResyncs(t *testing.T) {
	networkId := NewId()
	block := newTestDnsBlock(testDnsClientZone(networkId, 3))
	clock := newTokenTestClock()
	client := newTestDnsClient(t, block, clock, networkId)
	if _, err := client.Zone(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(DefaultDnsClientSettings().ResyncInterval - time.Second)
	if _, err := client.Zone(context.Background()); err != nil {
		t.Fatal(err)
	}
	if zones, _ := block.counts(); zones != 1 {
		t.Fatalf("%d fetches before the hour", zones)
	}
	clock.Advance(time.Second)
	if _, err := client.Zone(context.Background()); err != nil {
		t.Fatal(err)
	}
	if zones, _ := block.counts(); zones != 2 {
		t.Fatalf("%d fetches after the hour", zones)
	}
}

// A transport that keeps the block's first zone answer back, already read from the zone, until release closes.
type testDnsLateAnswer struct {
	block   *testDnsBlock
	once    sync.Once
	asked   chan struct{}
	release chan struct{}
}

func (self *testDnsLateAnswer) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.block.RoundTrip(request)
	if request.Method == http.MethodGet {
		self.once.Do(func() {
			close(self.asked)
			<-self.release
		})
	}
	return response, err
}

// A zone the block read before a change, whose answer lands after it, is asked for again at the next Zone: a write of
// this client's own, a hint above the version the answer holds, and a resync notice each leave it stale. Without that a
// client with no hint loop showed the zone from before its own write until the hourly resync. The answer after the
// change is served from the cache like any other.
func TestDnsClientZoneReadBeforeAChangeIsReadAgain(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(client *DnsClient, block *testDnsBlock) error
	}{
		{name: "a write", change: func(client *DnsClient, block *testDnsBlock) error {
			_, err := client.SetRecord(context.Background(), &DnsRecordUpsert{Name: "shop.lbl0000001.root.example.", Type: "A", Ttl: 300, Values: []string{"192.0.2.44"}}, nil)
			return err
		}},
		{name: "a hint", change: func(client *DnsClient, block *testDnsBlock) error {
			block.setZoneVersion(4)
			client.notice(&dnsHints{wake: make(chan struct{}, 1)}, PushNotice{Topic: PushTopicDns, Version: 4, Kind: uint32(protocol.MessageType_DNS_ZONE_CHANGED)})
			return nil
		}},
		{name: "a resync", change: func(client *DnsClient, block *testDnsBlock) error {
			block.setZoneVersion(4)
			client.notice(&dnsHints{wake: make(chan struct{}, 1)}, PushNotice{Topic: PushTopicDns, Resync: true})
			return nil
		}},
	} {
		networkId := NewId()
		block := newTestDnsBlock(testDnsClientZone(networkId, 3))
		client := newTestDnsClient(t, block, newTokenTestClock(), networkId)
		late := &testDnsLateAnswer{block: block, asked: make(chan struct{}), release: make(chan struct{})}
		client.transport = late
		fetched := make(chan error, 1)
		go func() {
			_, err := client.Zone(context.Background())
			fetched <- err
		}()
		<-late.asked
		err := c.change(client, block)
		close(late.release)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := <-fetched; err != nil {
			t.Fatalf("%s: the answer from before it: %v", c.name, err)
		}
		for range 2 {
			zone, err := client.Zone(context.Background())
			if err != nil || zone.Version != 4 {
				t.Fatalf("%s: the zone after it: %+v %v", c.name, zone, err)
			}
		}
		if zones, _ := block.counts(); zones != 2 {
			t.Errorf("%s: %d fetches, want the one before it and one after", c.name, zones)
		}
	}
}

// A transport whose POST lands at the block and whose answer is lost, or comes as another than the block's.
type testDnsWriteAnswer struct {
	block  *testDnsBlock
	answer func(response *http.Response) (*http.Response, error)
}

func (self *testDnsWriteAnswer) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.block.RoundTrip(request)
	if request.Method == http.MethodPost && err == nil {
		return self.answer(response)
	}
	return response, err
}

// A write that ended in an error may have landed, so the zone is read again after it, as after one that was answered: a
// client with no hint loop else shows the zone from before its own write until the hourly resync. Only a write that the
// block refused, or that was never sent, leaves the zone as it was read.
func TestDnsClientZoneIsReadAgainAfterAWriteThatMayHaveLanded(t *testing.T) {
	for _, c := range []struct {
		name    string
		answer  func(response *http.Response) (*http.Response, error)
		refusal *DnsApiError
		noToken bool
		again   bool
	}{
		{name: "an answer that was lost", again: true, answer: func(response *http.Response) (*http.Response, error) {
			return nil, errors.New("connection reset after the commit")
		}},
		{name: "an answer that is no route's", again: true, answer: func(response *http.Response) (*http.Response, error) {
			response.Body = io.NopCloser(strings.NewReader("<html>"))
			return response, nil
		}},
		{name: "a gateway's 502", again: true, answer: func(response *http.Response) (*http.Response, error) {
			response.StatusCode, response.Body = http.StatusBadGateway, io.NopCloser(strings.NewReader(""))
			return response, nil
		}},
		{name: "a version conflict", again: true, refusal: &DnsApiError{Status: http.StatusConflict, Code: DnsApiCodeVersionConflict}},
		{name: "a refusal", refusal: &DnsApiError{Status: http.StatusForbidden, Code: DnsApiCodeRefused}},
		{name: "a write that was never sent", noToken: true},
	} {
		networkId := NewId()
		block := newTestDnsBlock(testDnsClientZone(networkId, 3))
		client := newTestDnsClient(t, block, newTokenTestClock(), networkId)
		if _, err := client.Zone(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		block.refusal = c.refusal
		if c.answer != nil {
			client.transport = &testDnsWriteAnswer{block: block, answer: c.answer}
		}
		if c.noToken {
			client.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
				return "", ErrSidecarServiceTokenNoClient
			}
		}
		_, err := client.SetRecord(context.Background(), &DnsRecordUpsert{Name: "shop.lbl0000001.root.example.", Type: "A", Ttl: 300, Values: []string{"192.0.2.44"}}, nil)
		if err == nil || c.noToken && !errors.Is(err, ErrSidecarServiceTokenNoClient) {
			t.Fatalf("%s: the write answered %v", c.name, err)
		}
		client.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			return testDnsClientToken, nil
		}
		zone, err := client.Zone(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if zones, writes := block.counts(); (zones == 2) != c.again || zone.Version != uint64(3+writes) {
			t.Errorf("%s: %d fetches and the zone at %d after %d commits", c.name, zones, zone.Version, writes)
		}
	}
}

// A client that follows hints reads the zone again after its own write by itself: one that raised no version brings no
// hint, and the receiver's custom mail policies would rest until the hourly resync.
func TestDnsClientHintLoopReadsTheZoneAfterAWrite(t *testing.T) {
	networkId := NewId()
	block := newTestDnsBlock(testDnsClientZone(networkId, 3))
	client := newTestDnsClient(t, block, newTokenTestClock(), networkId)
	err := client.SubscribeHints(context.Background(), func(topic string, function PushNoticeFunction) (func(), error) { return func() {}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Zone(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-block.fetched
	if _, err := client.SetRecord(context.Background(), &DnsRecordUpsert{Name: "shop.lbl0000001.root.example.", Type: "A", Ttl: 300, Values: []string{"192.0.2.44"}}, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-block.fetched:
	case <-time.After(testScaled(10 * time.Second)):
		t.Fatal("no hint came, and the zone was not read again after the write")
	}
}

// A fetch the hint loop could not finish is made again by the loop, a minute on and then twice as long each time, never
// past the resync: a hint brings no second wake, and until the zone is read the receiver's custom mail policies rest. A
// fetch that lands ends the waits at the hour again.
func TestDnsClientHintLoopRefetchesAfterAFailedFetch(t *testing.T) {
	networkId := NewId()
	block := newTestDnsBlock(testDnsClientZone(networkId, 3))
	clock := newTokenTestClock()
	client := newTestDnsClient(t, block, clock, networkId)
	failing := &testDnsZoneFailure{block: block, failCount: 7}
	client.transport = failing
	var callback PushNoticeFunction
	err := client.SubscribeHints(context.Background(), func(topic string, function PushNoticeFunction) (func(), error) {
		callback = function
		return func() {}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// the loop's wait, then for each fetch its request's timeout, the pause after it and the loop's next wait
	armed := 1
	if wait := clock.awaitArmed(t, armed); wait != time.Hour {
		t.Fatalf("with no fetch yet the loop waits %s", wait)
	}
	callback(PushNotice{Topic: PushTopicDns, Version: 4, Kind: uint32(protocol.MessageType_DNS_ZONE_CHANGED)})
	block.setZoneVersion(4)
	for index, want := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		armed += 3
		if wait := clock.awaitArmed(t, armed); wait != want*time.Minute {
			t.Fatalf("after fetch %d the loop waits %s, want %s", index+1, wait, want*time.Minute)
		}
		if (client.Version() == 4) != (index == 7) {
			t.Fatalf("after fetch %d the zone is at %d", index+1, client.Version())
		}
		clock.Advance(want * time.Minute)
	}
}

// A transport whose first failCount requests get no answer.
type testDnsZoneFailure struct {
	block *testDnsBlock

	stateLock sync.Mutex
	failCount int
}

func (self *testDnsZoneFailure) RoundTrip(request *http.Request) (*http.Response, error) {
	fails := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.failCount -= 1
		return 0 <= self.failCount
	}()
	if fails {
		return nil, errors.New("connection refused")
	}
	return self.block.RoundTrip(request)
}

// A dns_set action of value at owner.
func testDnsClientAction(t *testing.T, owner string, value string) *StoredCanonicalAction {
	t.Helper()
	action, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsName: owner, DnsType: "A", DnsValue: value, DnsTtl: 300})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

// A decision's write whose answer was lost after the block committed: the effect leaves the use uncertain, and its
// retry under the same key reads the stored answer, byte for byte, with one commit. Lookup re-presenting the stored
// action reads done.
func TestDnsClientRetryAfterALostAnswerReadsTheStoredResult(t *testing.T) {
	networkId := NewId()
	block := newTestDnsBlock(testDnsClientZone(networkId, 3))
	block.loseFirst = true
	client := newTestDnsClient(t, block, nil, networkId)
	action := testDnsClientAction(t, "shop.lbl0000001.root.example.", "192.0.2.44")
	approvalId := NewId()
	effectKey := ApprovalEffectKey(approvalId, action.ActionId(approvalId))
	ctx := withApprovalSpend(context.Background(), &ApprovalSpend{ApprovalId: approvalId, Decisions: [][]byte{[]byte("synthetic decision")}, Action: action.Bytes})
	effect := client.RecordEffect(action.Bytes, nil)
	if _, err := effect.Run(ctx, effectKey[:]); err == nil || errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("a lost answer: %v", err)
	}
	answer, err := effect.Run(ctx, effectKey[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, writes := block.counts(); writes != 1 {
		t.Fatalf("%d commits", writes)
	}
	outcome, err := client.Lookup(ctx, action.Bytes, effectKey[:])
	if err != nil || outcome.State != ApprovalOutcomeDone || !bytes.Equal(outcome.EffectRef, answer) {
		t.Fatalf("lookup %+v %v", outcome, err)
	}
	last := block.requests[len(block.requests)-1]
	if last.Approval == nil || !bytes.Equal(last.Approval.Action, action.Bytes) || last.Approval.Template != nil ||
		len(last.Upserts) != 1 || last.Upserts[0].Values[0] != "192.0.2.44" || last.Upserts[0].Ttl != 300 {
		t.Fatalf("the request %+v", last)
	}
	key := block.bearers[len(block.bearers)-1]
	if key != "Bearer "+testDnsClientToken {
		t.Fatalf("bearer %q", key)
	}
	if _, ok := block.commits[base64.RawURLEncoding.EncodeToString(effectKey[:])]; !ok {
		t.Fatalf("no commit under the effect key")
	}
}

// A write asked for again answers the first one's outcome only while what it left stands: a set whose RRset is gone or
// holds another value has ended, and so has a delete whose name holds a value again. The block's own spelling of the
// value is no other value, and a zone no newer than the write, one that does not answer and a block that tells no single
// RRset say nothing.
func TestDnsRecordEffectEndsWithWhatItLeft(t *testing.T) {
	owner := "shop.lbl0000001.root.example."
	action := func(kind SidecarActionKind, recordType string, value string) []byte {
		stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(kind), DnsName: owner, DnsType: recordType, DnsValue: value})
		if err != nil {
			t.Fatal(err)
		}
		return stored.Bytes
	}
	written := mustJson(&DnsRecordsAnswer{Version: 4})
	cases := []struct {
		name      string
		action    []byte
		version   uint64
		standing  []string
		tellsNone bool
		ended     bool
	}{
		{name: "a set that stands", action: action(SidecarActionDnsSet, "A", "192.0.2.44"), version: 9, standing: []string{"192.0.2.44"}},
		{name: "a set that was deleted", action: action(SidecarActionDnsSet, "A", "192.0.2.44"), version: 9, ended: true},
		{name: "a set that was replaced", action: action(SidecarActionDnsSet, "A", "192.0.2.44"), version: 9, standing: []string{"192.0.2.45"}, ended: true},
		{name: "a set another value joined", action: action(SidecarActionDnsSet, "A", "192.0.2.44"), version: 9, standing: []string{"192.0.2.44", "192.0.2.45"}, ended: true},
		{name: "the write's own version", action: action(SidecarActionDnsSet, "A", "192.0.2.44"), version: 4, ended: false},
		{name: "a block that tells no single RRset", action: action(SidecarActionDnsSet, "A", "192.0.2.44"), version: 9, tellsNone: true},
		{name: "an address in its short form", action: action(SidecarActionDnsSet, "AAAA", "2001:0db8:0::0010"), version: 9, standing: []string{"2001:db8::10"}},
		{name: "a text the block quotes", action: action(SidecarActionDnsSet, "TXT", "v=verify"), version: 9, standing: []string{`"v=verify"`}},
		{name: "a text with escaped bytes", action: action(SidecarActionDnsSet, "TXT", `"a\"b" c\;`), version: 9, standing: []string{`"a\034b" "c;"`}},
		{name: "another text", action: action(SidecarActionDnsSet, "TXT", `"berth eight"`), version: 9, standing: []string{`"berth nine"`}, ended: true},
		{name: "a host name with no final dot", action: action(SidecarActionDnsSet, "MX", "10 Mail.example"), version: 9, standing: []string{"10 mail.example."}},
		{name: "a byte past 255", action: action(SidecarActionDnsSet, "TXT", `a\300b`), version: 9, standing: []string{`"a,b"`}},
		{name: "a backslash at the end", action: action(SidecarActionDnsSet, "TXT", `one\`), version: 9, standing: []string{`"one"`}},
		{name: "numbers with zeros before them", action: action(SidecarActionDnsSet, "SRV", "010 05 0443 box.example."), version: 9, standing: []string{"10 5 443 box.example."}},
		{name: "another number", action: action(SidecarActionDnsSet, "MX", "10 mail.example."), version: 9, standing: []string{"20 mail.example."}, ended: true},
		{name: "a host name of digits", action: action(SidecarActionDnsSet, "MX", "10 07"), version: 9, standing: []string{"10 7."}, ended: true},
		{name: "a delete that stands", action: action(SidecarActionDnsDelete, "A", ""), version: 9},
		{name: "a delete whose name was set again", action: action(SidecarActionDnsDelete, "A", ""), version: 9, standing: []string{"192.0.2.44"}, ended: true},
	}
	for _, c := range cases {
		networkId := NewId()
		block := newTestDnsBlock(testDnsClientZone(networkId, c.version))
		block.standing, block.tellsNone = c.standing, c.tellsNone
		client := newTestDnsClient(t, block, nil, networkId)
		if ended := client.RecordEffect(c.action, nil).Ended(t.Context(), written, time.Time{}); ended != c.ended {
			t.Errorf("%s: ended %t", c.name, ended)
		}
		if client.RecordEffect(c.action, nil).Ended(t.Context(), []byte("no answer of the route"), time.Time{}) {
			t.Errorf("%s: ended by an answer that does not read", c.name)
		}
	}
	silent := newTestDnsClient(t, newTestDnsBlock(testDnsClientZone(NewId(), 9)), nil, NewId())
	if silent.RecordEffect(cases[1].action, nil).Ended(t.Context(), written, time.Time{}) {
		t.Error("another network's zone ended the write")
	}
}

// The gate asks twice within one call whether a use has ended. What the first read of the zone showed stands though the
// second gets no answer, for older writes too, and says nothing of a write since.
func TestDnsRecordEffectStaysEndedThoughTheZoneFallsSilent(t *testing.T) {
	networkId := NewId()
	block := newTestDnsBlock(testDnsClientZone(networkId, 9))
	client := newTestDnsClient(t, block, nil, networkId)
	effect := client.RecordEffect(testDnsClientAction(t, "shop.lbl0000001.root.example.", "192.0.2.44").Bytes, nil)
	ended := func(version uint64) bool {
		return effect.Ended(t.Context(), mustJson(&DnsRecordsAnswer{Version: version}), time.Time{})
	}
	if !ended(4) {
		t.Fatal("a record that was deleted stands")
	}
	block.setTellsNone(true)
	for _, version := range []uint64{4, 2, 8} {
		if !ended(version) {
			t.Errorf("the write at version %d stands once the zone does not answer", version)
		}
	}
	for _, version := range []uint64{9, 12} {
		if ended(version) {
			t.Errorf("a zone that does not answer ended the write at version %d", version)
		}
	}
	silent := client.RecordEffect(testDnsClientAction(t, "shop.lbl0000001.root.example.", "192.0.2.44").Bytes, nil)
	if silent.Ended(t.Context(), mustJson(&DnsRecordsAnswer{Version: 4}), time.Time{}) {
		t.Error("a zone that never answered ended a write")
	}
}

// A value a zone reads only a part of, as a DKIM key with no quotes, is told apart from one it reads whole.
func TestCheckDnsRecordValue(t *testing.T) {
	for value, cut := range map[string]bool{
		"192.0.2.44": false, "10 mail.example.": false, "v=spf1 -all": false, `"v=DKIM1; k=rsa; p=AAAA"`: false, `"one (two)" "three;"`: false,
		`semi\;colon`: false, `"a quote \"; inside"`: false, `ends\`: false,
		"v=DKIM1; k=rsa; p=AAAA": true, `"v=DMARC1" ; p=reject`: true, "(192.0.2.44)": true, "one )": true, `"closed\\";`: true,
		"\"v=DKIM1; k=rsa;\n p=AAAA\"": true, "192.0.2.44\r": true, "one\x00": true,
	} {
		if err := CheckDnsRecordValue(value); errors.Is(err, ErrDnsRecordValueCut) != cut || (err != nil) != cut {
			t.Errorf("%s: %v", value, err)
		}
	}
}

// A TXT whose words a zone would hold as strings of their own, joined with nothing between, is told apart from one whose
// spaces it holds.
func TestCheckDnsTextValue(t *testing.T) {
	for value, cut := range map[string]bool{
		"token=one": false, " token=one\t": false, `"v=spf1 -all"`: false, `"first " "second"`: false, `one\ string`: false, `"a quote \" and a space"`: false,
		"v=spf1 -all": true, "v=spf1\tinclude:_spf.example -all": true, `"v=spf1" -all`: true, `v=spf1 "-all"`: true, `one\\ two`: true,
	} {
		if err := CheckDnsTextValue(value); errors.Is(err, ErrDnsTextValueCut) != cut || (err != nil) != cut {
			t.Errorf("%s: %v", value, err)
		}
	}
}

// A refusal surfaces as the block said it: a compare-and-swap conflict by its code, a limit's QuotaRefusal whole; a
// decision's refusal says the request wrote nothing; and no error names the token.
func TestDnsClientSurfacesRefusals(t *testing.T) {
	networkId := NewId()
	cases := []*DnsApiError{
		{Status: http.StatusConflict, Code: DnsApiCodeVersionConflict, Message: "the zone is at a newer version"},
		NewDnsQuotaError(&QuotaRefusal{LimitKey: "dns_entries", Limit: 5, Used: 5, Upgrade: true}),
		NewDnsQuotaError(&QuotaRefusal{LimitKey: "dns_changes_per_hour", Limit: 60, Used: 60, RetryAfterMs: 1000}),
		{Status: http.StatusForbidden, Code: DnsApiCodeRefused, Message: "no grant"},
	}
	for _, refusal := range cases {
		block := newTestDnsBlock(testDnsClientZone(networkId, 3))
		block.refusal = refusal
		client := newTestDnsClient(t, block, nil, networkId)
		version := uint64(2)
		_, err := client.SetRecord(context.Background(), &DnsRecordUpsert{Name: "shop.lbl0000001.root.example.", Type: "A", Values: []string{"192.0.2.44"}}, &version)
		apiError := &DnsApiError{}
		if !errors.As(err, &apiError) || apiError.Status != refusal.Status || apiError.Code != refusal.Code {
			t.Errorf("%s: %v", refusal.Code, err)
			continue
		}
		if refusal.Refusal != nil && (apiError.Refusal == nil || *apiError.Refusal != *refusal.Refusal) {
			t.Errorf("%s: refusal %+v, want %+v", refusal.Code, apiError.Refusal, refusal.Refusal)
		}
		if strings.Contains(err.Error(), testDnsClientToken) {
			t.Errorf("%s: the error names the token", refusal.Code)
		}
		action := testDnsClientAction(t, "shop.lbl0000001.root.example.", "192.0.2.44")
		if _, err := client.RecordEffect(action.Bytes, nil).Run(context.Background(), nil); !errors.Is(err, ErrSidecarEffectNotDone) || strings.Contains(err.Error(), testDnsClientToken) {
			t.Errorf("%s: the effect: %v", refusal.Code, err)
		}
	}
}
