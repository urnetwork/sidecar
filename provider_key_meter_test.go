//go:build !ios_extension && !sidecar_http

// The limit of a person's own key (DESIGN-THIRD-PASS §56.6; OWN-6): what a call can cost and did, the month's count on one
// device through a restart, and the totals the person's devices tell each other, those of a removed one among them.

package sidecar

import (
	"encoding/json"
	"errors"
	"math"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// A clock that stands where a test puts it.
type testProviderKeyMeterClock struct {
	RealClock
	stateLock sync.Mutex
	current   time.Time
}

func (self *testProviderKeyMeterClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

func (self *testProviderKeyMeterClock) set(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.current = now
}

func newTestProviderKeyMeter(t testing.TB, store SidecarStore, clock Clock) *providerKeyMeter {
	t.Helper()
	meter, err := newProviderKeyMeter(&providerKeyMeterArgs{Store: store, Settings: DefaultProviderKeySettings(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return meter
}

// $4 and $20 for a million, a write at $5, a read at $0.40, and twice that above 200,000 tokens.
func testProviderKeyTwoPrices() *ProviderKeyPrice {
	return &ProviderKeyPrice{
		InputNanoUsdPerMillion: 4_000_000_000, CacheReadNanoUsdPerMillion: 400_000_000, CacheWriteNanoUsdPerMillion: 5_000_000_000, OutputNanoUsdPerMillion: 20_000_000_000,
		Above:  &ProviderKeyPriceAbove{Tokens: 200_000, InputNanoUsdPerMillion: 8_000_000_000, CacheReadNanoUsdPerMillion: 800_000_000, CacheWriteNanoUsdPerMillion: 10_000_000_000, OutputNanoUsdPerMillion: 40_000_000_000},
		Source: ProviderKeyPriceTable, ReadOn: "2026-12-23",
	}
}

// A store that can't be written for a while.
type testProviderKeyStuckStore struct {
	*testDnsMemoryStore
	stuck bool
}

func (self *testProviderKeyStuckStore) Create(name string) (SidecarStoreWriter, error) {
	if self.stuck {
		return nil, errors.New("the disk is full")
	}
	return self.testDnsMemoryStore.Create(name)
}

// A call whose cost can't be written stands at its most: the month the person sees has it and says how much isn't
// settled, and the limit counts it. The next write settles it at its cost. Where this device stops first, it settles at
// its most.
func TestProviderKeyCostNotWritten(t *testing.T) {
	clock := &testProviderKeyMeterClock{current: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	store := &testProviderKeyStuckStore{testDnsMemoryStore: newTestDnsMemoryStore()}
	meter := newTestProviderKeyMeter(t, store, clock)
	repoId, limit := NewId(), int64(200)
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	spending := newProviderKeySpending(t.Context(), desktop.keys, meter, nil)
	t.Cleanup(spending.close)
	spending.heardAt[repoId] = spending.clock.Now()
	shown := func(what string, want int64, wantUnsettled int64) {
		t.Helper()
		if _, spent, unsettled, err := spending.month(t.Context(), repoId); err != nil || spent != want || unsettled != wantUnsettled {
			t.Errorf("%s: %d spent, %d of it not settled, %v", what, spent, unsettled, err)
		}
	}
	hold := func(most int64) Id {
		t.Helper()
		call, err := meter.hold(repoId, &limit, most)
		if err != nil {
			t.Fatal(err)
		}
		return call
	}
	first, running := hold(100), hold(50)
	shown("two calls run", 0, 0)
	store.stuck = true
	if err := meter.settle(first, 30); err == nil {
		t.Fatal("settled on a full disk")
	}
	shown("one ended", 100, 100)
	if err := meter.fits(repoId, &limit, 51); err == nil {
		t.Error("the limit doesn't count it")
	}
	kept := &testDnsMemoryStore{files: map[string][]byte{}}
	for name, content := range store.files {
		kept.files[name] = slices.Clone(content)
	}
	store.stuck = false
	if err := meter.settle(running, 5); err != nil {
		t.Fatal(err)
	}
	shown("the other ended too", 35, 0)
	if _, own, _ := newTestProviderKeyMeter(t, kept, clock).now(repoId); own != 150 {
		t.Errorf("after a stop before the next write: %d", own)
	}
}

// Each kind of token at its own price, the whole call at the second set once its input passes it, and never less than
// the exact amount.
func TestProviderKeyCost(t *testing.T) {
	price := testProviderKeyTwoPrices()
	for name, test := range map[string]struct {
		usage InferUsage
		want  int64
	}{
		"all four":          {usage: InferUsage{InputTokens: 100_000, CachedTokens: 80_000, CacheWriteTokens: 15_000, OutputTokens: 1_000}, want: 5_000*4_000 + 80_000*400 + 15_000*5_000 + 1_000*20_000},
		"at the length":     {usage: InferUsage{InputTokens: 200_000, OutputTokens: 10}, want: 200_000*4_000 + 10*20_000},
		"past the length":   {usage: InferUsage{InputTokens: 200_001, OutputTokens: 10}, want: 200_001*8_000 + 10*40_000},
		"nothing":           {usage: InferUsage{}, want: 0},
		"more read than in": {usage: InferUsage{InputTokens: 10, CachedTokens: 50}, want: 10 * 400},
	} {
		if got := price.cost(&test.usage); got != test.want {
			t.Errorf("%s: %d, want %d", name, got, test.want)
		}
		if worst := price.worst(int64(test.usage.InputTokens), int64(test.usage.OutputTokens)); worst < price.cost(&test.usage) {
			t.Errorf("%s: the most, %d, is less than it cost", name, worst)
		}
	}
	if got := (&ProviderKeyPrice{InputNanoUsdPerMillion: 1}).cost(&InferUsage{InputTokens: 1}); got != 1 {
		t.Errorf("a part of a billionth is %d", got)
	}
	if got := price.worst(math.MaxInt64, math.MaxInt64); got != math.MaxInt64 {
		t.Errorf("past the type's top: %d", got)
	}
}

// Who says what an answer cost: the provider's amount, then its counts, then the most it could have been.
func TestProviderKeyCostOfAnAnswer(t *testing.T) {
	price, said := testProviderKeyTwoPrices(), int64(77)
	usage := &InferUsage{InputTokens: 1_000}
	for name, test := range map[string]struct {
		answer   *providerKeyAnswer
		price    *ProviderKeyPrice
		want     int64
		reported bool
	}{
		"the provider's amount": {answer: &providerKeyAnswer{costNanoUsd: &said, usage: usage}, price: price, want: 77, reported: true},
		"its counts":            {answer: &providerKeyAnswer{usage: usage}, price: price, want: 4_000_000, reported: true},
		"no counts":             {answer: &providerKeyAnswer{}, price: price, want: 5_000, reported: false},
	} {
		if got, reported := test.answer.cost(test.price, 5_000); got != test.want || reported != test.reported {
			t.Errorf("%s: %d %v", name, got, reported)
		}
	}
}

// The limit through a day: what is held counts, what fits exactly goes, a settled call makes room, and a refusal holds
// nothing and says no amount.
func TestProviderKeyMeterHoldsTheLimit(t *testing.T) {
	clock := &testProviderKeyMeterClock{current: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	meter, repoId, limit := newTestProviderKeyMeter(t, newTestDnsMemoryStore(), clock), NewId(), int64(100)
	first, err := meter.hold(repoId, &limit, 60)
	if err != nil {
		t.Fatal(err)
	}
	refused := (*ProviderKeyLimitError)(nil)
	if _, err := meter.hold(repoId, &limit, 41); !errors.As(err, &refused) {
		t.Fatalf("held past the limit: %v", err)
	}
	if refused.HeldNanoUsd != 60 || refused.SpentNanoUsd != 0 || refused.WorstNanoUsd != 41 || refused.EndsMs != time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli() {
		t.Errorf("the refusal is %+v", refused)
	}
	if text := refused.Error(); text != "key_limit: the key's monthly limit is reached" {
		t.Errorf("the refusal says %q", text)
	}
	second, err := meter.hold(repoId, &limit, 40)
	if err != nil {
		t.Fatalf("what fits exactly: %v", err)
	}
	if err := errors.Join(meter.settle(first, 10), meter.settle(second, 0), meter.settle(second, 40), meter.settle(NewId(), 40)); err != nil {
		t.Fatal(err)
	}
	if _, own, spent := meter.now(repoId); own != 10 || spent != 10 {
		t.Errorf("settled %d of %d", own, spent)
	}
	if _, err := meter.hold(NewId(), &limit, 100); err != nil {
		t.Errorf("another key: %v", err)
	}
	if _, err := meter.hold(repoId, nil, 1_000); err != nil {
		t.Errorf("without a limit: %v", err)
	}
}

// A restart keeps what was settled, and a call the daemon lost sight of cost the most it could.
func TestProviderKeyMeterThroughARestart(t *testing.T) {
	clock := &testProviderKeyMeterClock{current: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	store, repoId, limit := newTestDnsMemoryStore(), NewId(), int64(100)
	meter := newTestProviderKeyMeter(t, store, clock)
	settled, err := meter.hold(repoId, &limit, 30)
	if err != nil {
		t.Fatal(err)
	}
	if err := meter.settle(settled, 20); err != nil {
		t.Fatal(err)
	}
	if _, err := meter.hold(repoId, &limit, 50); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		meter = newTestProviderKeyMeter(t, store, clock)
		if _, own, _ := meter.now(repoId); own != 70 {
			t.Errorf("after a restart %d", own)
		}
	}
	if _, err := meter.hold(repoId, &limit, 31); err == nil {
		t.Error("a restart made room")
	}
	writer, err := store.Create(providerKeyMeterFileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(`{"version":1,"months":[{"own_nano_usd":-5}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := newProviderKeyMeter(&providerKeyMeterArgs{Store: store, Settings: DefaultProviderKeySettings(), Clock: clock}); !errors.Is(err, ErrProviderKeyMeterUnreadable) {
		t.Errorf("a file that doesn't read starts from nothing: %v", err)
	}
}

// A device's own store takes the name that the count goes by: its rule for names is stricter than the memory's.
func TestProviderKeyMeterInItsOwnStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	clock := &testProviderKeyMeterClock{current: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	store, repoId, limit := storeOf(t, instance, testNetworkId, providerKeySpendingStoreName), NewId(), int64(100)
	call, err := newTestProviderKeyMeter(t, store, clock).hold(repoId, &limit, 30)
	if err != nil || call == (Id{}) {
		t.Fatalf("held %s: %v", call, err)
	}
	if _, own, _ := newTestProviderKeyMeter(t, store, clock).now(repoId); own != 30 {
		t.Errorf("after a restart %d", own)
	}
}

// A new month starts at nothing, a call that ran over its end counts where it was held, and an old month goes.
func TestProviderKeyMeterMonths(t *testing.T) {
	clock := &testProviderKeyMeterClock{current: time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)}
	meter, repoId, limit := newTestProviderKeyMeter(t, newTestDnsMemoryStore(), clock), NewId(), int64(100)
	late, err := meter.hold(repoId, &limit, 90)
	if err != nil {
		t.Fatal(err)
	}
	clock.set(time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC))
	if _, err := meter.hold(repoId, &limit, 100); err != nil {
		t.Errorf("a new month: %v", err)
	}
	if err := meter.settle(late, 80); err != nil {
		t.Fatal(err)
	}
	if name, own, _ := meter.now(repoId); name != "2027-01" || own != 0 {
		t.Errorf("%s has %d", name, own)
	}
	clock.set(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC))
	if _, err := meter.hold(repoId, &limit, 1); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, month := range meter.state.Months {
		names = append(names, month.Month)
	}
	if !slices.Equal(names, []string{"2027-01", "2027-03"}) {
		t.Errorf("kept %q: January still has a call that never ended", names)
	}
}

// Waits for the total a device shares.
func testProviderKeyShared(t testing.TB, world *testDeviceSealWorld, repoId Id, device Id, want int64) {
	t.Helper()
	said := &providerKeySpendFile{}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); runtime.Gosched() {
		if content := world.file(repoId, providerKeySpendDirectory+"/"+device.String()+providerKeySpendFileSuffix); content != nil {
			if err := json.Unmarshal(content, said); err != nil {
				t.Fatal(err)
			}
			if said.NanoUsd == want {
				return
			}
		}
	}
	t.Fatalf("shared %+v, not %d", said, want)
}

// The spending of one device's keys, over a store of its own.
func (self *testProviderKeyDevice) spending(t testing.TB) *providerKeySpending {
	t.Helper()
	spending := newProviderKeySpending(t.Context(), self.keys, newTestProviderKeyMeter(t, newTestDnsMemoryStore(), self.world.clock), nil)
	t.Cleanup(spending.close)
	return spending
}

// Two devices of a person on one limit: each writes its own small file once in the interval and never the key's record,
// and what the other spent leaves less room here, also after that device was removed.
func TestProviderKeySpendingAcrossDevices(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	world.clock.firesWaits = true
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	record := string(world.file(entry.RepoId, providerKeyFileName))
	entry.Choices.LimitNanoUsd = 100
	here, there := desktop.spending(t), laptop.spending(t)
	spend := func(spending *providerKeySpending, amount int64) {
		t.Helper()
		call, err := spending.hold(ctx, entry, amount)
		if err != nil {
			t.Fatal(err)
		}
		if err := spending.settle(entry.RepoId, call, amount); err != nil {
			t.Fatal(err)
		}
	}
	spend(there, 30)
	world.clock.Advance(0)
	testProviderKeyShared(t, world, entry.RepoId, laptop.id, 30)
	writes := world.writes()
	spend(there, 10)
	spend(there, 5)
	world.clock.Advance(30 * time.Second)
	if got := world.writes(); got != writes {
		t.Errorf("%d writes within the interval", got-writes)
	}
	if _, err := here.hold(ctx, entry, 71); err == nil {
		t.Error("what the laptop spent was not heard")
	}
	world.clock.Advance(time.Minute)
	testProviderKeyShared(t, world, entry.RepoId, laptop.id, 45)
	if got := world.writes(); got != writes+1 {
		t.Errorf("%d writes for two calls", got-writes)
	}
	world.withdraw(member, laptop.id)
	refused := (*ProviderKeyLimitError)(nil)
	if _, err := here.hold(ctx, entry, 56); !errors.As(err, &refused) || refused.SpentNanoUsd != 45 {
		t.Errorf("what a removed device spent: %v %+v", err, refused)
	}
	if _, err := here.hold(ctx, entry, 55); err != nil {
		t.Errorf("what is left: %v", err)
	}
	if string(world.file(entry.RepoId, providerKeyFileName)) != record {
		t.Error("the key's record was written for a total")
	}
}

// A total counts only from the device it names, and no device can take one back.
func TestProviderKeySpendingTrustsOnlyItsWriter(t *testing.T) {
	world, _, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	name, _ := providerKeyMonth(world.clock.Now())
	put := func(device Id, signer Id, content string) {
		world.putAs(entry.RepoId, providerKeySpendDirectory+"/"+device.String()+providerKeySpendFileSuffix, []byte(content), signer)
	}
	spending := desktop.spending(t)
	month := func(want int64, what string) {
		t.Helper()
		spending.stateLock.Lock()
		clear(spending.heardAt)
		spending.stateLock.Unlock()
		if got, spent, _, err := spending.month(ctx, entry.RepoId); err != nil || got != name || spent != want {
			t.Errorf("%s: %s %d %v", what, got, spent, err)
		}
	}
	put(laptop.id, laptop.id, `{"format":1,"month":"`+name+`","nano_usd":40}`)
	month(40, "the laptop's own")
	put(laptop.id, laptop.id, `{"format":1,"month":"`+name+`","nano_usd":3}`)
	month(40, "a smaller one after it")
	put(laptop.id, desktop.id, `{"format":1,"month":"`+name+`","nano_usd":90}`)
	month(40, "written by another")
	put(desktop.id, laptop.id, `{"format":1,"month":"`+name+`","nano_usd":90}`)
	month(40, "for this device")
	put(NewId(), laptop.id, `{"format":1,"month":"`+name+`","nano_usd":90}`)
	month(40, "for a device that isn't there")
	put(laptop.id, laptop.id, `{"format":1,"month":"2020-01","nano_usd":900}`)
	month(40, "another month's")
	put(laptop.id, laptop.id, `not json`)
	month(40, "one that doesn't read")
	put(laptop.id, laptop.id, `{"format":1,"month":"`+name+`","nano_usd":41}`)
	month(41, "the laptop's again")
}

// A total that can't be written now is written with the next call's, and one from before a restart at the start.
func TestProviderKeySpendingSharedLater(t *testing.T) {
	world, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	world.clock.firesWaits = true
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	store := newTestDnsMemoryStore()
	spending := newProviderKeySpending(ctx, desktop.keys, newTestProviderKeyMeter(t, store, world.clock), nil)
	call, err := spending.hold(ctx, entry, 25)
	if err != nil {
		t.Fatal(err)
	}
	if err := spending.settle(entry.RepoId, call, 25); err != nil {
		t.Fatal(err)
	}
	spending.close()
	if content := world.file(entry.RepoId, providerKeySpendDirectory+"/"+desktop.id.String()+providerKeySpendFileSuffix); content != nil {
		t.Fatalf("shared before the daemon ended: %s", content)
	}
	again := newProviderKeySpending(ctx, desktop.keys, newTestProviderKeyMeter(t, store, world.clock), nil)
	defer again.close()
	world.clock.Advance(0)
	testProviderKeyShared(t, world, entry.RepoId, desktop.id, 25)
}
