//go:build !sidecar_http && !sidecar_page && !ios_extension

// POST /sidecar/hint on the fake api (fake_api_hint.go), held to server's route: each item answered alone, the evs
// hint written and its wake queued for a target of the caller's network and 403 for any other; the bodies, callers and
// bearers it refuses whole, counting and writing nothing; the network's rate, 429 with the window's rest; and a
// sleeping phone woken from the holder's wake through the route and the push sender as it ships.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/pushservice"
)

// A fake api serving the route over a waking writer on a FakeRedis of its own, and the pieces a test reads.
type fakeApiHintTest struct {
	clock *FakeClock
	api   *FakeApi
	redis *FakeRedis
	route *FakeApiSidecarHintRoute
}

// The route served with settings, nil for the defaults.
func newFakeApiHintTest(t *testing.T, settings *FakeApiSidecarHintSettings) *fakeApiHintTest {
	t.Helper()
	clock := NewFakeClock(DefaultClockStart())
	faults := NewFaultQueue()
	blobs := NewFakeBlobs(clock, faults, nil, DefaultFakeBlobsSettings())
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	api := NewFakeApi(t.Context(), clock, faults, nil, cluster, nil)
	redis := NewFakeRedis(t.Context(), clock, nil, nil, nil)
	t.Cleanup(redis.Close)
	RegisterPushScripts(redis)
	enqueuer, err := pushservice.NewWakeEnqueuer(redis, nil, clock, func() bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := pushservice.NewWakingHintWriter(redis, nil, nil, nil, enqueuer)
	if err != nil {
		t.Fatal(err)
	}
	route, err := api.ServeSidecarHint(writer, settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.ServeSidecarHint(writer, settings); err == nil {
		t.Fatal("the route was served twice")
	}
	return &fakeApiHintTest{clock: clock, api: api, redis: redis, route: route}
}

// A sidecar of networkId with a bound client, its identity key drawn here: the sidecar, its client and its bearer.
func (self *fakeApiHintTest) sidecar(t *testing.T, networkId sidecar.Id) (sidecar.Id, sidecar.Id, string) {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sidecarId := sidecar.NewId()
	clientId, token := self.api.AddSidecarClient(networkId, sidecarId, publicKey)
	return sidecarId, clientId, token
}

// One POST of body on bearer, none for "": the status, the results of a 200 and the refusal's body otherwise.
func (self *fakeApiHintTest) post(t *testing.T, bearer string, body []byte) (int, []*sidecar.SidecarHintItemResult, *http.Response) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, self.api.Origin()+"/sidecar/hint", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := self.api.Transport().RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body = io.NopCloser(bytes.NewReader(answer))
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil, response
	}
	result := &sidecar.SidecarHintResult{}
	if err := json.Unmarshal(answer, result); err != nil {
		t.Fatalf("the answer does not decode: %v", err)
	}
	return response.StatusCode, result.Results, response
}

// items posted on bearer as SidecarApi.SidecarHint posts them, for a wake's Send: the results of a 200, an error for any
// other answer. It fails no test, so it runs on the wake's goroutine.
func (self *fakeApiHintTest) send(ctx context.Context, bearer string, items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
	body, err := json.Marshal(&sidecar.SidecarHintArgs{Hints: items})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.api.Origin()+"/sidecar/hint", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Content-Type", "application/json")
	response, err := self.api.Transport().RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("api answered %d", response.StatusCode)
	}
	result := &sidecar.SidecarHintResult{}
	if err := json.NewDecoder(response.Body).Decode(result); err != nil {
		return nil, err
	}
	return result.Results, nil
}

// items as SidecarApi.SidecarHint sends them.
func fakeApiHintTestBody(t *testing.T, items ...*sidecar.SidecarHintItem) []byte {
	t.Helper()
	body, err := json.Marshal(&sidecar.SidecarHintArgs{Hints: items})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The version of topic the hint state holds for clientId, 0 for none.
func (self *fakeApiHintTest) hintVersion(t *testing.T, clientId sidecar.Id, topic string) uint64 {
	t.Helper()
	fieldValues, err := self.redis.HashGetAll(t.Context(), pushservice.HintVersionsKey(connect.Id(clientId)))
	if err != nil {
		t.Fatal(err)
	}
	return pushservice.ParseHintVersions(fieldValues)[topic]
}

// Each item answered alone: the phone's sidecar, a client of the caller's network, 200, its evs hint written for its
// client with EVS_HEAD_CHANGED and its wake queued, evs-class and due now, for the token it holds; another network's
// sidecar, a revoked one and one api never bound 403, none written.
func TestFakeApiSidecarHintAnswersEachItemAlone(t *testing.T) {
	test := newFakeApiHintTest(t, nil)
	networkId := sidecar.NewId()
	_, _, holderToken := test.sidecar(t, networkId)
	phoneSidecarId, phoneClientId, _ := test.sidecar(t, networkId)
	strangerSidecarId, strangerClientId, _ := test.sidecar(t, sidecar.NewId())
	revokedSidecarId, revokedClientId, _ := test.sidecar(t, networkId)
	test.api.RevokeSidecarIdentity(revokedSidecarId)
	t0, err := pushservice.ReadWakeTokenTime(t.Context(), test.redis, connect.Id(phoneClientId))
	if err != nil {
		t.Fatal(err)
	}
	row := &pushservice.WakeTokenRow{ClientId: connect.Id(phoneClientId), Revision: 1, Platform: pushservice.WakePlatformApns, Token: "synthetic-apns-token"}
	if applied, err := pushservice.ApplyWakeToken(t.Context(), test.redis, row, t0, time.Minute); err != nil || applied != pushservice.WakeTokenApplied {
		t.Fatalf("the token's apply answered %q: %v", applied, err)
	}

	repoId := sidecar.NewId()
	topic := sidecar.PushTopicEvs(repoId)
	items := []*sidecar.SidecarHintItem{
		sidecar.NewSidecarHintItem(phoneSidecarId, repoId, 7),
		sidecar.NewSidecarHintItem(strangerSidecarId, repoId, 7),
		sidecar.NewSidecarHintItem(revokedSidecarId, repoId, 7),
		sidecar.NewSidecarHintItem(sidecar.NewId(), repoId, 7),
	}
	status, results, _ := test.post(t, holderToken, fakeApiHintTestBody(t, items...))
	if status != http.StatusOK || len(results) != len(items) {
		t.Fatalf("answered %d with %d results", status, len(results))
	}
	for i, want := range []int{http.StatusOK, http.StatusForbidden, http.StatusForbidden, http.StatusForbidden} {
		if results[i].Status != want {
			t.Fatalf("item %d answered %d, not %d", i, results[i].Status, want)
		}
	}
	if version := test.hintVersion(t, phoneClientId, topic); version != 7 {
		t.Fatalf("the phone's client holds %d", version)
	}
	for _, clientId := range []sidecar.Id{strangerClientId, revokedClientId} {
		if version := test.hintVersion(t, clientId, topic); version != 0 {
			t.Fatalf("a refused target's client holds %d", version)
		}
	}
	shard := pushservice.WakeQueueShard(connect.Id(phoneClientId), pushservice.DefaultWakeQueueSettings().ShardCount)
	entries, err := test.redis.StreamRange(t.Context(), pushservice.WakeQueueKey(shard), "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d wakes queued", len(entries))
	}
	entry, err := pushservice.ParseWakeEntry(entries[0])
	if err != nil || entry.ClientId != connect.Id(phoneClientId) || entry.TopicClass != "evs" || entry.Version != 7 || entry.DueMs != test.clock.Now().UnixMilli() {
		t.Fatalf("the wake %+v, %v", entry, err)
	}
	if taken := test.route.Items(); len(taken) != len(items) || *taken[0] != *items[0] {
		t.Fatalf("api took %d items", len(taken))
	}
	if hinted := test.route.Hinted(); len(hinted) != len(items) || hinted[0].ClientId != phoneClientId || hinted[1].ClientId != (sidecar.Id{}) {
		t.Fatalf("api hinted %d items", len(hinted))
	}
	if count := test.api.RouteCount(fakeApiSidecarHintRoute); count != 1 {
		t.Fatalf("the route served %d calls", count)
	}
}

// The bodies, callers and bearers the route refuses whole, as server's does, counting and writing nothing: no bearer
// 401, a forwarding client's 403 in the strict_exp gate's text, a client bound to no sidecar 403, and 400 for a body
// with another field, no item, 65 items, or an item whose topic, version or kind the route does not take.
func TestFakeApiSidecarHintRefusesWholeCalls(t *testing.T) {
	test := newFakeApiHintTest(t, nil)
	networkId := sidecar.NewId()
	_, _, holderToken := test.sidecar(t, networkId)
	phoneSidecarId, phoneClientId, _ := test.sidecar(t, networkId)
	repoId := sidecar.NewId()
	item := sidecar.NewSidecarHintItem(phoneSidecarId, repoId, 3)
	body := fakeApiHintTestBody(t, item)

	if status, _, _ := test.post(t, "", body); status != http.StatusUnauthorized {
		t.Fatalf("no bearer answered %d", status)
	}
	forwarding := test.api.mintClientToken(&fakeApiClient{
		networkId:    networkId,
		clientId:     sidecar.NewId(),
		sidecarId:    phoneSidecarId,
		deviceId:     sidecar.NewId(),
		sessionId:    sidecar.NewId(),
		strictExp:    true,
		adminRefused: true,
		forwardOnly:  true,
		createTime:   test.clock.Now(),
	})
	if status, _, _ := test.post(t, forwarding, body); status != http.StatusForbidden {
		t.Fatalf("a forwarding client answered %d", status)
	}
	unbound := test.api.ClientToken(networkId, sidecar.NewId(), sidecar.Id{})
	if status, _, _ := test.post(t, unbound, body); status != http.StatusForbidden {
		t.Fatalf("a client bound to no sidecar answered %d", status)
	}

	many := make([]*sidecar.SidecarHintItem, sidecar.SidecarHintMaxItemCount+1)
	for i := range many {
		many[i] = item
	}
	withHint := []byte(`{"hints":[{"sidecar_id":"` + phoneSidecarId.String() + `","topic":"` + item.Topic + `","version":"3","kind":"EVS_HEAD_CHANGED","hint":"AQ=="}]}`)
	hexTopic := *item
	hexTopic.Topic = sidecar.PushTopicEvsPrefix + "0123456789abcdef0123456789abcdef"
	leadingZero := *item
	leadingZero.Version = "03"
	zero := *item
	zero.Version = "0"
	kind := *item
	kind.Kind = "EVS_PUSH"
	noSidecar := *item
	noSidecar.SidecarId = sidecar.Id{}
	for name, refused := range map[string][]byte{
		"another field":        withHint,
		"no item":              fakeApiHintTestBody(t),
		"65 items":             fakeApiHintTestBody(t, many...),
		"a 32-hex topic":       fakeApiHintTestBody(t, &hexTopic),
		"a leading zero":       fakeApiHintTestBody(t, &leadingZero),
		"version 0":            fakeApiHintTestBody(t, &zero),
		"another kind":         fakeApiHintTestBody(t, &kind),
		"no sidecar":           fakeApiHintTestBody(t, &noSidecar),
		"one item and junk":    append(body, []byte(`{}`)...),
		"not the route's json": []byte(`[]`),
	} {
		if status, _, _ := test.post(t, holderToken, refused); status != http.StatusBadRequest {
			t.Fatalf("%s answered %d", name, status)
		}
	}
	if taken := test.route.Items(); len(taken) != 0 {
		t.Fatalf("api took %d items from refused calls", len(taken))
	}
	if version := test.hintVersion(t, phoneClientId, item.Topic); version != 0 {
		t.Fatalf("a refused call wrote %d", version)
	}
	// the holder's next call is taken whole: nothing above counted against the rate
	if status, results, _ := test.post(t, holderToken, body); status != http.StatusOK || len(results) != 1 || results[0].Status != http.StatusOK {
		t.Fatalf("the holder's call answered %d, %+v", status, results)
	}
}

// The network's rate: a call past ItemsPerWindow is refused 429 whole, with the window's rest as retry_after_ms and
// Retry-After, nothing written, and another network counts on its own; the next window takes the call.
func TestFakeApiSidecarHintLimitsANetworksRate(t *testing.T) {
	test := newFakeApiHintTest(t, &FakeApiSidecarHintSettings{ItemsPerWindow: 3, Window: time.Minute})
	// on a window's start, so the rest is the window less what the test moves
	test.clock.AdvanceTo(test.clock.Now().Truncate(time.Minute).Add(time.Minute))
	networkId := sidecar.NewId()
	_, _, holderToken := test.sidecar(t, networkId)
	phoneSidecarId, phoneClientId, _ := test.sidecar(t, networkId)
	otherNetworkId := sidecar.NewId()
	_, _, otherToken := test.sidecar(t, otherNetworkId)
	otherSidecarId, _, _ := test.sidecar(t, otherNetworkId)
	first := sidecar.NewSidecarHintItem(phoneSidecarId, sidecar.NewId(), 1)
	second := sidecar.NewSidecarHintItem(phoneSidecarId, sidecar.NewId(), 1)
	if status, _, _ := test.post(t, holderToken, fakeApiHintTestBody(t, first, second)); status != http.StatusOK {
		t.Fatalf("the first call answered %d", status)
	}
	test.clock.Advance(20 * time.Second)
	late := sidecar.NewSidecarHintItem(phoneSidecarId, sidecar.NewId(), 1)
	status, _, response := test.post(t, holderToken, fakeApiHintTestBody(t, late, late))
	if status != http.StatusTooManyRequests {
		t.Fatalf("the call past the rate answered %d", status)
	}
	refusal := &struct {
		Code         string `json:"code"`
		RetryAfterMs int64  `json:"retry_after_ms"`
	}{}
	if err := json.NewDecoder(response.Body).Decode(refusal); err != nil || refusal.Code != "rate_limited" || refusal.RetryAfterMs != (40*time.Second).Milliseconds() {
		t.Fatalf("the refusal %+v, %v", refusal, err)
	}
	if retryAfter := response.Header.Get("Retry-After"); retryAfter != strconv.Itoa(40) {
		t.Fatalf("Retry-After %q", retryAfter)
	}
	if version := test.hintVersion(t, phoneClientId, late.Topic); version != 0 {
		t.Fatalf("a refused call wrote %d", version)
	}
	// one item still fits, and another network counts on its own
	if status, _, _ := test.post(t, holderToken, fakeApiHintTestBody(t, late)); status != http.StatusOK {
		t.Fatalf("the last item answered %d", status)
	}
	other := sidecar.NewSidecarHintItem(otherSidecarId, sidecar.NewId(), 1)
	if status, _, _ := test.post(t, otherToken, fakeApiHintTestBody(t, other, other, other)); status != http.StatusOK {
		t.Fatalf("another network's call answered %d", status)
	}
	test.clock.Advance(40 * time.Second)
	if status, _, _ := test.post(t, holderToken, fakeApiHintTestBody(t, late, late, late)); status != http.StatusOK {
		t.Fatalf("the next window's call answered %d", status)
	}
}

// Waits until clock holds more than count timers at at, failing after 30 s, which no outcome depends on.
func fakeApiHintTestAwaitTimers(t *testing.T, clock *FakeClock, at time.Time, count int) {
	t.Helper()
	failed := time.After(30 * time.Second)
	for {
		pending, added := clock.WatchTimers()
		if count < fakeApiHintTestTimerCount(pending, at) {
			return
		}
		select {
		case <-added:
		case <-failed:
			t.Fatalf("no timer armed at %s", at)
		}
	}
}

// How many of pending fall at at.
func fakeApiHintTestTimerCount(pending []time.Time, at time.Time) int {
	count := 0
	for _, timer := range pending {
		if timer.Equal(at) {
			count += 1
		}
	}
	return count
}

// The sleeping phone woken (D-PROTO-24, FS-129's phone clause on api's side): the holder's wake (sidecar.StorageWake)
// keeps the phone's newest evs version, never an item for the holder's own sidecar, and posts it once its batch
// interval has passed; the route writes the hint and queues its wake for the phone's client, and the push sender as it
// ships (pushservice.WakeSender, run as FS-36's tests run it) reads the queue and submits one wake to the phone's
// token, its body the class evs and the version alone, no repo in it. The fake clock moves by the batch interval
// alone.
func TestFakeApiSidecarHintWakesASleepingPhoneThroughThePushSender(t *testing.T) {
	test := newFakeApiHintTest(t, nil)
	networkId := sidecar.NewId()
	holderSidecarId, _, holderToken := test.sidecar(t, networkId)
	phoneSidecarId, phoneClientId, _ := test.sidecar(t, networkId)
	token := "synthetic-apns-token-" + phoneClientId.String()[:8]
	t0, err := pushservice.ReadWakeTokenTime(t.Context(), test.redis, connect.Id(phoneClientId))
	if err != nil {
		t.Fatal(err)
	}
	row := &pushservice.WakeTokenRow{ClientId: connect.Id(phoneClientId), Revision: 1, Platform: pushservice.WakePlatformApns, Token: token}
	if applied, err := pushservice.ApplyWakeToken(t.Context(), test.redis, row, t0, time.Minute); err != nil || applied != pushservice.WakeTokenApplied {
		t.Fatalf("the token's apply answered %q: %v", applied, err)
	}

	// reads, claims and the switch's poll block past the test, so the one timer it moves is the wake's batch; the
	// senders' group on every shard first, as it stands from the first sender's start
	senderSettings := pushservice.DefaultWakeSenderSettings()
	senderSettings.ReadBlock = 100 * time.Hour
	senderSettings.ClaimInterval = 1000 * time.Hour
	senderSettings.GateInterval = 10000 * time.Hour
	for shard := range senderSettings.Queue.ShardCount {
		if err := test.redis.StreamGroupCreate(t.Context(), pushservice.WakeQueueKey(shard), senderSettings.ConsumerGroup); err != nil {
			t.Fatal(err)
		}
	}
	vendor := NewFakeWakeVendor(pushservice.WakePlatformApns, test.clock)
	sender, err := pushservice.NewWakeSender(t.Context(), &pushservice.WakeSenderArgs{
		Redis:    test.redis,
		Vendors:  []pushservice.WakeVendor{vendor},
		Consumer: "phone-wake",
		Enabled:  func() bool { return true },
		Clock:    test.clock,
		Settings: senderSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.Close)

	storage := sidecar.DefaultSidecarStorageSettings()
	wake, err := sidecar.NewStorageWake(t.Context(), &sidecar.StorageWakeArgs{
		Send: func(ctx context.Context, items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
			return test.send(ctx, holderToken, items)
		},
		Settings:     storage,
		Clock:        test.clock,
		OwnSidecarId: func() sidecar.Id { return holderSidecarId },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)

	repoId := sidecar.NewId()
	topic := sidecar.PushTopicEvs(repoId)
	batchEnd := test.clock.Now().Add(storage.Hints.WakeBatchInterval)
	pending, _ := test.clock.WatchTimers()
	armedCount := fakeApiHintTestTimerCount(pending, batchEnd)
	wake.Wake(phoneSidecarId, topic, 7)
	wake.Wake(phoneSidecarId, topic, 9)
	wake.Wake(holderSidecarId, topic, 9)
	fakeApiHintTestAwaitTimers(t, test.clock, batchEnd, armedCount)
	if stats, _ := wake.Stats(); stats.PendingCount != 1 || stats.CallCount != 0 || len(vendor.Submissions()) != 0 {
		t.Fatalf("before the batch's end: the wake %+v, %d submissions", stats, len(vendor.Submissions()))
	}
	test.clock.AdvanceTo(batchEnd)

	var submission *FakeWakeSubmission
	select {
	case submission = <-vendor.Submitted():
	case <-time.After(30 * time.Second):
		stats, _ := wake.Stats()
		t.Fatalf("the vendor woke no one: the wake %+v, %d items at api", stats, len(test.route.Hinted()))
	}
	if submission.Token != token || submission.Payload.TopicClass != "evs" || submission.Payload.Version != 9 || !submission.At.Equal(batchEnd) {
		t.Fatalf("the vendor's submission of %+v at %s", submission.Payload, submission.At)
	}
	if !bytes.Equal(submission.Body, pushservice.ApnsWakeBody(&pushservice.WakePayload{TopicClass: "evs", Version: 9})) || bytes.Contains(submission.Body, []byte(repoId.String())) {
		t.Fatalf("the vendor's body %s", submission.Body)
	}
	if taken := test.route.Items(); len(taken) != 1 || *taken[0] != *sidecar.NewSidecarHintItem(phoneSidecarId, repoId, 9) {
		t.Fatalf("api took %d items", len(taken))
	}
	if version := test.hintVersion(t, phoneClientId, topic); version != 9 {
		t.Fatalf("the phone's client holds %d", version)
	}
	failed := time.After(30 * time.Second)
	for {
		stats, changed := wake.Stats()
		if stats.CallCount == 1 {
			if stats.ItemCount != 1 || stats.RefusedItemCount != 0 || stats.RateLimitedCount != 0 || stats.FailedCount != 0 || stats.DroppedCount != 0 || stats.PendingCount != 0 {
				t.Fatalf("the wake %+v", stats)
			}
			break
		}
		select {
		case <-changed:
		case <-failed:
			t.Fatalf("the wake never counted its call: %+v", stats)
		}
	}
	if submissions := vendor.Submissions(); len(submissions) != 1 {
		t.Fatalf("%d submissions", len(submissions))
	}
}
