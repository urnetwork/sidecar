//go:build !ios_extension && !sidecar_http

// A person's own provider keys as they are kept (DESIGN-THIRD-PASS §56.4, §56.7; R-OWN-1 to R-OWN-3; owner decisions 1135
// and 1136): on the person's own devices alone, one per provider, replaced and removed by one press, with nothing a
// removed device wrote believed, on the test world of provider_key_fixture_test.go. Every key is a canary, and each
// world's end looks for all of them in every file.

package sidecar

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// A model as a test's person picks it.
func testProviderKeyModel(id string, price *ProviderKeyPrice) *ProviderKeyModel {
	return &ProviderKeyModel{Id: id, Name: id, Title: id, Window: 200_000, MaxOutput: 32_000, Efforts: []InferEffort{InferEffortLow, InferEffortHigh}, Price: price}
}

// A price of nanoUsd for each kind of token.
func testProviderKeyPrice(nanoUsd int64) *ProviderKeyPrice {
	return &ProviderKeyPrice{
		InputNanoUsdPerMillion: nanoUsd, CacheReadNanoUsdPerMillion: nanoUsd, CacheWriteNanoUsdPerMillion: nanoUsd, OutputNanoUsdPerMillion: nanoUsd,
		Source: ProviderKeyPriceTable, ReadOn: "2026-12-23",
	}
}

// A key typed on one device opens there and on the person's others, at once where that device knew them and once asked for
// on one that joined meanwhile. Another member's device, a tagged sidecar and an enclave get neither the list nor a copy,
// though the enclave is consented and asks.
func TestProviderKeyOpensOnOwnDevicesOnly(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	tablet := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}})
	world.unseen(laptop.id)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(" "+testProviderKeyCanary+"\n"))
	if entry.Slug != "anthropickey" || entry.Usable() != nil || entry.Generation != 1 || entry.SourceSidecarId != desktop.id || desktop.pokes != 1 {
		t.Fatalf("the saved entry: %+v, %d pokes", entry, desktop.pokes)
	}
	if entry.Choices.NoLimit || entry.Choices.LimitNanoUsd != 20_000_000_000 || len(entry.Choices.Models) != 0 {
		t.Errorf("a key nobody chose for has %+v", entry.Choices)
	}
	if key, err := desktop.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary {
		t.Fatalf("the desktop opened %q: %v", key, err)
	}
	if key, err := tablet.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary || tablet.pokes != 0 {
		t.Fatalf("a device the desktop knew opened %q: %v, %d pokes", key, err, tablet.pokes)
	}

	if _, err := laptop.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyWaitingForDevice) || laptop.pokes != 1 {
		t.Fatalf("a device with no copy: %v, %d pokes", err, laptop.pokes)
	}
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	if key, err := laptop.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary {
		t.Fatalf("the laptop opened %q: %v", key, err)
	}

	auditor := NewId()
	refused := map[string]*testProviderKeyDevice{
		"another member's device": newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &auditor, consented: true}}),
		"a tagged sidecar":        newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member}}),
		"an enclave":              newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}, enclave: true}),
		"a page":                  newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}}),
	}
	for name, device := range refused {
		if entries, err := device.keys.List(ctx); name == "another member's device" && len(entries) != 0 || name != "another member's device" && !errors.Is(err, ErrProviderKeyDevice) {
			t.Errorf("%s lists %v: %v", name, entries, err)
		}
		if _, err := device.keys.Open(ctx, entry.RepoId, false); err == nil {
			t.Errorf("%s opened the key", name)
		}
		if name == "a page" {
			continue
		}
		world.plantAsk(entry.RepoId, device.testDeviceSealDevice)
		if result := desktop.sync(t, entry.RepoId); len(result.Sealed) != 0 {
			t.Errorf("%s asked and was sealed a copy: %v", name, result.Sealed)
		}
		record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(record.Key.Holders(), device.id) {
			t.Errorf("%s holds a copy", name)
		}
	}
	// an enclave of the person's never writes an ask of its own either
	if result := refused["an enclave"].sync(t, entry.RepoId); result.Asked || result.Wrote {
		t.Errorf("an enclave asked for the key: %+v", result)
	}
}

// A device that turns out to be an enclave loses its copy at the next device's sync.
func TestProviderKeyLeavesADeviceThatIsAnEnclave(t *testing.T) {
	world, _, desktop, laptop := newTestProviderKeyWorld(t, nil)
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.enclaveIds = append(world.enclaveIds, laptop.id)
	}()
	desktop.sync(t, entry.RepoId)
	record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if holders := record.Key.Holders(); !slices.Equal(holders, []Id{desktop.id}) {
		t.Errorf("the key is sealed for %v", holders)
	}
}

// A key typed on a device the person has removed since is never used, however good its form: it has to be typed again,
// which ends it. What that device keeps of the old key's copies is dropped.
func TestProviderKeyOfARemovedDeviceNeverCounts(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := laptop.save(t, testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork2))
	testProviderKeyShare(t, entry.RepoId, laptop, desktop)
	if key, err := desktop.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanaryWork2 {
		t.Fatalf("before the removal: %q %v", key, err)
	}
	// the desktop has written the record since, which says nothing about who typed the key
	if err := desktop.keys.Checked(ctx, entry.RepoId, entry.Generation, ProviderKeyCheckOpen); err != nil {
		t.Fatal(err)
	}

	world.withdraw(member, laptop.id)
	entries, err := desktop.keys.List(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the list: %v %v", entries, err)
	}
	if !entries[0].TypeAgain || entries[0].Slug != "workkey" || !errors.Is(entries[0].Usable(), ErrProviderKeyTypeAgain) {
		t.Errorf("a removed device's key: %+v", entries[0])
	}
	if _, err := desktop.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyTypeAgain) {
		t.Errorf("a removed device's key opened: %v", err)
	}
	if _, err := desktop.keys.CheckSaved(ctx, entry.RepoId); !errors.Is(err, ErrProviderKeyTypeAgain) {
		t.Errorf("a removed device's key was checked: %v", err)
	}
	again := desktop.save(t, testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork))
	if again.RepoId != entry.RepoId || again.TypeAgain || again.SourceSidecarId != desktop.id {
		t.Errorf("typed again: %+v", again)
	}
	if key, err := desktop.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanaryWork {
		t.Errorf("typed again, it opens %q: %v", key, err)
	}
	record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if holders := record.Key.Holders(); !slices.Equal(holders, []Id{desktop.id}) {
		t.Errorf("the key typed again is sealed for %v", holders)
	}
}

// A key put into the record under a source it was not typed with, as a device could before it was removed, never opens.
func TestProviderKeyUnderAnotherSourceNeverOpens(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	value := append(make([]byte, providerKeyNonceByteCount), testProviderKeyCanaryThief...)
	if err := record.Key.Seal(ctx, laptop.keys.sealer, entry.RepoId, value); err != nil {
		t.Fatal(err)
	}
	content, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.putAs(entry.RepoId, providerKeyFileName, content, laptop.id)
	world.withdraw(member, laptop.id)
	if key, err := desktop.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyTypeAgain) {
		t.Errorf("another key opened as the person's: %q %v", key, err)
	}
	if held, _ := desktop.keys.CustodyCredentials(ctx); len(held) != 0 {
		t.Errorf("a refused key stayed in the matcher")
	}
}

// What a removed device chose counts at its strictest until the person answers: no higher limit than the default, no
// model the default wouldn't have ticked, and neither its prices nor its windows. The answer has to be to what was
// shown.
func TestProviderKeyChoicesOfARemovedDeviceCountAtTheirStrictest(t *testing.T) {
	for name, test := range map[string]struct {
		noLimit bool
		limit   int64
		// what counts until the answer
		counting int64
	}{
		"no limit":       {noLimit: true, counting: 20_000_000_000},
		"a higher limit": {limit: 500_000_000_000, counting: 20_000_000_000},
		"a lower limit":  {limit: 5_000_000_000, counting: 5_000_000_000},
	} {
		t.Log(name)
		known := testProviderKeyModel("claude-known", testProviderKeyPrice(4_000_000_000))
		world, member, desktop, laptop := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{defaults: []*ProviderKeyModel{known, testProviderKeyModel("claude-unticked", nil)}})
		ctx := t.Context()
		desktop.save(t, testProviderKeySave(testProviderKeyCanary))
		free := testProviderKeyModel("claude-known", testProviderKeyPrice(0))
		free.Window = 9_000_000
		written, err := laptop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
			choices.NoLimit, choices.LimitNanoUsd = test.noLimit, test.limit
			choices.Models = []*ProviderKeyModel{free, testProviderKeyModel("claude-dear", nil)}
			return nil
		})
		if err != nil || written.Unconfirmed != nil || len(written.Choices.Models) != 2 {
			t.Fatalf("the laptop's choices while it is the person's: %+v %v", written, err)
		}
		world.withdraw(member, laptop.id)

		entry, err := desktop.keys.Get(ctx, "anthropickey")
		if err != nil {
			t.Fatal(err)
		}
		if entry.Choices.NoLimit || entry.Choices.LimitNanoUsd != test.counting {
			t.Errorf("the limit counts as %+v", entry.Choices)
		}
		if len(entry.Choices.Models) != 1 || entry.Choices.Models[0].Id != "claude-known" ||
			entry.Choices.Models[0].Window != 200_000 || *entry.Choices.Models[0].Price != *known.Price {
			t.Errorf("the models count as %+v", entry.Choices.Models)
		}
		if entry.Unconfirmed == nil || entry.Unconfirmed.NoLimit != test.noLimit || entry.Unconfirmed.LimitNanoUsd != test.limit {
			t.Fatalf("what the person is asked about: %+v", entry.Unconfirmed)
		}
		// the key itself was typed on the desktop, so it goes on
		if _, err := desktop.openKey(t, entry.RepoId); err != nil {
			t.Errorf("the key: %v", err)
		}

		if _, err := desktop.keys.ConfirmChoices(ctx, "anthropickey", true, entry.Unconfirmed.SavedMs+1, true); !errors.Is(err, ErrProviderKeyNotFound) {
			t.Errorf("an answer to other choices: %v", err)
		}
		if _, err := desktop.keys.ConfirmChoices(ctx, "anthropickey", false, entry.Unconfirmed.SavedMs, true); !errors.Is(err, ErrProviderKeyUnconfirmed) {
			t.Errorf("an answer nobody confirmed: %v", err)
		}
		kept, err := desktop.keys.ConfirmChoices(ctx, "anthropickey", true, entry.Unconfirmed.SavedMs, true)
		if err != nil || kept.Unconfirmed != nil || kept.Choices.NoLimit != test.noLimit || kept.Choices.LimitNanoUsd != test.limit || len(kept.Choices.Models) != 2 {
			t.Errorf("kept as written: %+v %v", kept, err)
		}
	}
}

// Without keep, the person's answer makes what counted theirs.
func TestProviderKeyStrictestChoicesKept(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	written, err := laptop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.NoLimit, choices.LimitNanoUsd = true, 0
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	world.withdraw(member, laptop.id)
	entry, err := desktop.keys.ConfirmChoices(ctx, "anthropickey", true, written.Choices.SavedMs, false)
	if err != nil || entry.Unconfirmed != nil || entry.Choices.NoLimit || entry.Choices.LimitNanoUsd != 20_000_000_000 || entry.ChoicesSidecarId != desktop.id {
		t.Errorf("the answer: %+v %v", entry, err)
	}
}

// A key typed for a provider that has one replaces it in one push: sealed anew for the devices that held the last, of
// the next generation, with the limit left alone and nothing of the old key that opens.
func TestProviderKeyReplaced(t *testing.T) {
	world, _, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	args := testProviderKeySave(testProviderKeyCanary)
	args.Choices = &ProviderKeyChoices{LimitNanoUsd: 7_000_000_000, Models: []*ProviderKeyModel{testProviderKeyModel("claude-known", nil)}}
	first := desktop.save(t, args)
	testProviderKeyShare(t, first.RepoId, desktop, laptop)
	if err := laptop.keys.Refused(ctx, first.RepoId, first.Generation); err != nil {
		t.Fatal(err)
	}
	writes := world.writes()
	second := laptop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	if world.writes() != writes+1 {
		t.Errorf("a replacement took %d pushes", world.writes()-writes)
	}
	if second.RepoId != first.RepoId || second.Generation != 2 || second.Usable() != nil || second.Choices.LimitNanoUsd != 7_000_000_000 || len(second.Choices.Models) != 1 {
		t.Errorf("the replaced entry: %+v", second)
	}
	for _, device := range []*testProviderKeyDevice{desktop, laptop} {
		if key, err := device.openKey(t, first.RepoId); err != nil || key != testProviderKeyCanaryNext {
			t.Errorf("%s opened %q: %v", device.id, key, err)
		}
	}
	// the late answer to the old key's last call stops nothing
	if err := desktop.keys.Refused(ctx, first.RepoId, first.Generation); err != nil {
		t.Fatal(err)
	}
	if entry, err := desktop.keys.Get(ctx, "anthropickey"); err != nil || entry.Usable() != nil {
		t.Errorf("an old key's answer stopped the new one: %+v %v", entry, err)
	}
	if repos, _ := desktop.repos.secretRepos(*desktop.member); len(repos) != 1 {
		t.Errorf("%d repos for one provider", len(repos))
	}
}

// Another address under the same name keeps the limit and none of the models: they and their prices are another
// service's.
func TestProviderKeyNewAddressHasItsOwnModels(t *testing.T) {
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	args := testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork)
	args.Choices = &ProviderKeyChoices{LimitNanoUsd: 7_000_000_000, Models: []*ProviderKeyModel{testProviderKeyModel("open-large", testProviderKeyPrice(0))}}
	desktop.save(t, args)
	same := desktop.save(t, testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1/", testProviderKeyCanaryWork))
	if same.Source.Address != "https://models.acme-hosting.example.com/v1" || len(same.Choices.Models) != 1 {
		t.Errorf("the same address typed again: %+v %+v", same.Source, same.Choices)
	}
	moved := desktop.save(t, testProviderKeySaveAddress("work", "https://models.other-hosting.example.com/v1", testProviderKeyCanaryWork))
	if moved.Generation != 3 || moved.Choices.LimitNanoUsd != 7_000_000_000 || len(moved.Choices.Models) != 0 {
		t.Errorf("another address: %+v", moved.Choices)
	}
}

// The provider's refusal stops the key on every device, and a check that passes makes it usable again.
func TestProviderKeyRefusedEverywhere(t *testing.T) {
	_, _, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	if err := desktop.keys.Refused(ctx, entry.RepoId, entry.Generation); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyRefused) {
		t.Errorf("a refused key opened: %v", err)
	}
	if err := laptop.keys.Checked(ctx, entry.RepoId, entry.Generation, ProviderKeyCheckPassed); err != nil {
		t.Fatal(err)
	}
	if key, err := desktop.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary {
		t.Errorf("a key that passed its check: %q %v", key, err)
	}
}

// One press on any device removes the key: its copies go with the mark, then its repo, and a repo that would not be
// deleted is never read as a key and goes at the next change.
func TestProviderKeyRemoved(t *testing.T) {
	world, _, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	if err := laptop.keys.Remove(ctx, "anthropickey", false); !errors.Is(err, ErrProviderKeyUnconfirmed) {
		t.Errorf("an unconfirmed removal: %v", err)
	}
	laptop.repos.deleteErr = errors.New("no connection")
	if err := laptop.keys.Remove(ctx, "anthropickey", true); err == nil {
		t.Errorf("a deletion that failed was answered as done")
	}
	record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
	if err != nil || record.State != ProviderKeyStateRemoved || record.Key != nil {
		t.Fatalf("the record of a removed key: %+v %v", record, err)
	}
	if entries, err := desktop.keys.List(ctx); err != nil || len(entries) != 0 {
		t.Errorf("a removed key is listed: %v %v", entries, err)
	}
	if _, err := desktop.openKey(t, entry.RepoId); !errors.Is(err, ErrProviderKeyNotFound) {
		t.Errorf("a removed key opened: %v", err)
	}
	// a late answer never brings it back
	if err := desktop.keys.Checked(ctx, entry.RepoId, entry.Generation, ProviderKeyCheckPassed); err != nil {
		t.Fatal(err)
	}
	next := desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	if next.RepoId == entry.RepoId || !slices.Equal(desktop.repos.deleted, []Id{entry.RepoId}) {
		t.Errorf("the next key is in %s, deleted %v", next.RepoId, desktop.repos.deleted)
	}
	if err := laptop.keys.Remove(ctx, "openaikey", true); !errors.Is(err, ErrProviderKeyNotFound) {
		t.Errorf("a removal of none: %v", err)
	}
}

// Two devices that connect one provider at once leave two keys. Both devices take the same one, and one press removes
// both.
func TestProviderKeyTwiceForOneProvider(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	first := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	// the laptop did not see the desktop's repo as it made its own
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.repos[first.RepoId].owner = NewId()
	}()
	second := laptop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.repos[first.RepoId].owner = member
	}()
	a, err := desktop.keys.Get(ctx, "anthropickey")
	if err != nil {
		t.Fatal(err)
	}
	b, err := laptop.keys.Get(ctx, "anthropickey")
	if err != nil {
		t.Fatal(err)
	}
	if a.RepoId != b.RepoId || first.RepoId == second.RepoId {
		t.Errorf("the devices take %s and %s", a.RepoId, b.RepoId)
	}
	if err := desktop.keys.Remove(ctx, "anthropickey", true); err != nil {
		t.Fatal(err)
	}
	if repos, _ := desktop.repos.secretRepos(member); len(repos) != 0 {
		t.Errorf("one press left %d keys", len(repos))
	}
}

// A push that lost to another device's reads again: the other device keeps its copy, and the new key is the one that
// stands.
func TestProviderKeyReplacedAgainstAnotherWrite(t *testing.T) {
	world, _, desktop, laptop := newTestProviderKeyWorld(t, nil)
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	raced := false
	world.beforeWrite = func(repoId Id, writer Id) {
		if raced || writer != desktop.id {
			return
		}
		raced = true
		// the laptop asks and the desktop's keeper answers it, between the save's read and its push
		laptop.sync(t, repoId)
		desktop.sync(t, repoId)
	}
	replaced := desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	world.beforeWrite = nil
	if !raced || replaced.Generation != entry.Generation+1 {
		t.Fatalf("raced %v, %+v", raced, replaced)
	}
	for _, device := range []*testProviderKeyDevice{desktop, laptop} {
		if key, err := device.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanaryNext {
			t.Errorf("%s opened %q: %v", device.id, key, err)
		}
	}
}

// What a call found out needs no lock beside the person's change on the same device, which here comes between its read and
// its push: about the key it used it changes nothing any more, and about the one that stands it is kept, with the change.
func TestProviderKeyFoundOutBesideAChange(t *testing.T) {
	world, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	between := func(change func()) {
		raced := false
		world.beforeWrite = func(repoId Id, writer Id) {
			if raced {
				return
			}
			raced = true
			change()
		}
		if err := desktop.keys.Refused(ctx, entry.RepoId, entry.Generation); err != nil || !raced {
			t.Fatalf("raced %v: %v", raced, err)
		}
		world.beforeWrite = nil
	}
	between(func() { desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext)) })
	replaced, err := desktop.keys.Get(ctx, "anthropickey")
	if err != nil || replaced.Generation != entry.Generation+1 || replaced.State != ProviderKeyStateActive {
		t.Fatalf("a refusal of the old key: %+v %v", replaced, err)
	}
	entry = replaced
	between(func() {
		if err := desktop.keys.Checked(ctx, entry.RepoId, entry.Generation, ProviderKeyCheckOpen); err != nil {
			t.Fatal(err)
		}
	})
	both, err := desktop.keys.Get(ctx, "anthropickey")
	if err != nil || both.State != ProviderKeyStateRefused || both.Check != ProviderKeyCheckOpen {
		t.Errorf("two things found out at once: %+v %v", both, err)
	}
}

// What is no save is refused before anything is written, and no refusal repeats a byte of the key.
func TestProviderKeySaveRefusals(t *testing.T) {
	world, member, desktop, _ := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{suffixes: []string{"acme.example.net"}})
	readOnly := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}})
	change := func(change func(args *ProviderKeySaveArgs)) *ProviderKeySaveArgs {
		args := testProviderKeySave(testProviderKeyCanary)
		change(args)
		return args
	}
	for name, test := range map[string]struct {
		device *testProviderKeyDevice
		args   *ProviderKeySaveArgs
		want   error
	}{
		"nobody confirmed it": {args: change(func(args *ProviderKeySaveArgs) { args.Confirmed = false }), want: ErrProviderKeyUnconfirmed},
		"a read_only device":  {device: readOnly, args: testProviderKeySave(testProviderKeyCanary), want: ErrProviderKeyDevice},
		"never checked":       {args: change(func(args *ProviderKeySaveArgs) { args.Check = "" }), want: ErrProviderKeyInvalid},
		"no such provider":    {args: change(func(args *ProviderKeySaveArgs) { args.Provider = "nobody" }), want: ErrProviderKeyInvalid},
		"no key":              {args: change(func(args *ProviderKeySaveArgs) { args.Key = []byte(" \n") }), want: ErrProviderKeyInvalid},
		"a space in the key": {args: change(func(args *ProviderKeySaveArgs) {
			args.Key = []byte(testProviderKeyCanary + " " + testProviderKeyCanary)
		}), want: ErrProviderKeyInvalid},
		"quotes around the key":         {args: change(func(args *ProviderKeySaveArgs) { args.Key = []byte(`"` + testProviderKeyCanary + `"`) }), want: ErrProviderKeyInvalid},
		"another provider's key":        {args: change(func(args *ProviderKeySaveArgs) { args.Provider = ProviderKeyOpenAi }), want: ErrProviderKeyInvalid},
		"another provider's, elsewhere": {args: testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com", testProviderKeyCanary), want: ErrProviderKeyInvalid},
		"an address on a provider":      {args: change(func(args *ProviderKeySaveArgs) { args.Address = "https://models.acme-hosting.example.com" }), want: ErrProviderKeyInvalid},
		"a workspace on OpenAI's": {args: change(func(args *ProviderKeySaveArgs) {
			args.Provider, args.Workspace, args.Key = ProviderKeyOpenAi, "wrkspc_01", []byte(testProviderKeyCanaryWork)
		}), want: ErrProviderKeyInvalid},
		"an address with no name":      {args: testProviderKeySaveAddress("", "https://models.acme-hosting.example.com", testProviderKeyCanaryWork), want: ErrProviderKeyInvalid},
		"a provider's name on another": {args: testProviderKeySaveAddress("openai", "https://models.acme-hosting.example.com", testProviderKeyCanaryWork), want: ErrProviderKeyInvalid},
		"the name of the whole kind":   {args: testProviderKeySaveAddress("custom", "https://models.acme-hosting.example.com", testProviderKeyCanaryWork), want: ErrProviderKeyInvalid},
		"an address on the network":    {args: testProviderKeySaveAddress("work", "https://models.acme.example.net", testProviderKeyCanaryWork), want: ErrProviderKeyAddress},
		"an address of our service":    {args: testProviderKeySaveAddress("work", "https://api.service.example.net", testProviderKeyCanaryWork), want: ErrProviderKeyAddress},
		"a limit below nothing":        {args: change(func(args *ProviderKeySaveArgs) { args.Choices = &ProviderKeyChoices{LimitNanoUsd: -1} }), want: ErrProviderKeyInvalid},
		"a limit of nothing, unsaid":   {args: change(func(args *ProviderKeySaveArgs) { args.Choices = &ProviderKeyChoices{} }), want: ErrProviderKeyInvalid},
		"a limit and none":             {args: change(func(args *ProviderKeySaveArgs) { args.Choices = &ProviderKeyChoices{NoLimit: true, LimitNanoUsd: 1} }), want: ErrProviderKeyInvalid},
		"one model twice": {args: change(func(args *ProviderKeySaveArgs) {
			args.Choices = &ProviderKeyChoices{NoLimit: true, Models: []*ProviderKeyModel{testProviderKeyModel("a", nil), testProviderKeyModel("a", nil)}}
		}), want: ErrProviderKeyInvalid},
	} {
		device := test.device
		if device == nil {
			device = desktop
		}
		_, err := device.keys.Save(t.Context(), test.args)
		if !errors.Is(err, test.want) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, key := range []string{testProviderKeyCanary, testProviderKeyCanaryWork} {
			if testProviderKeyShows(err.Error(), key) {
				t.Errorf("%s: the refusal shows the key: %v", name, err)
			}
		}
	}
	if writes := world.writes(); writes != 0 {
		t.Errorf("refused saves wrote %d times", writes)
	}
}

// A person keeps at most the setting's addresses, and replacing one of them is always possible.
func TestProviderKeyAddressCount(t *testing.T) {
	settings := DefaultProviderKeySettings()
	settings.AddressMaxCount = 2
	_, _, desktop, _ := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{settings: settings})
	for _, label := range []string{"one", "two"} {
		desktop.save(t, testProviderKeySaveAddress(label, "https://models.acme-hosting.example.com/"+label, testProviderKeyCanaryWork))
	}
	if _, err := desktop.keys.Save(t.Context(), testProviderKeySaveAddress("three", "https://models.acme-hosting.example.com", testProviderKeyCanaryWork)); !errors.Is(err, ErrProviderKeyMaxCount) {
		t.Errorf("a third address: %v", err)
	}
	desktop.save(t, testProviderKeySaveAddress("two", "https://models.acme-hosting.example.com/new", testProviderKeyCanaryWork))
	desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	entries, err := desktop.keys.List(t.Context())
	slugs := []string{}
	for _, entry := range entries {
		slugs = append(slugs, entry.Slug)
	}
	if err != nil || !slices.Equal(slugs, []string{"anthropickey", "onekey", "twokey"}) {
		t.Errorf("the list: %v %v", slugs, err)
	}
}

// A save whose push does not land leaves no repo behind.
func TestProviderKeySaveThatFailsLeavesNothing(t *testing.T) {
	_, member, desktop, _ := newTestProviderKeyWorld(t, nil)
	desktop.repos.failWrites(errors.New("no connection"))
	if _, err := desktop.keys.Save(t.Context(), testProviderKeySave(testProviderKeyCanary)); err == nil {
		t.Errorf("a save that did not land was answered as saved")
	}
	desktop.repos.failWrites(nil)
	if repos, _ := desktop.repos.secretRepos(member); len(repos) != 0 {
		t.Errorf("%d repos left", len(repos))
	}
}

// The files are read whole or not at all: another field, another value, another purpose, or a source not in the
// address's one spelling is no key.
func TestProviderKeyFilesRefused(t *testing.T) {
	settings := DefaultProviderKeySettings()
	world, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	entry := desktop.save(t, testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork))
	if _, err := desktop.keys.SetChoices(t.Context(), "workkey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.Models = []*ProviderKeyModel{testProviderKeyModel("open-large", testProviderKeyPrice(1))}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	parse := map[string]func(content []byte) error{
		providerKeyFileName: func(content []byte) error {
			_, err := parseProviderKeyRecord(content)
			return err
		},
		providerKeySourceFileName: func(content []byte) error {
			_, err := parseProviderKeySource(content, settings)
			return err
		},
		providerKeyChoicesFileName: func(content []byte) error {
			_, err := parseProviderKeyChoices(content, settings)
			return err
		},
	}
	for _, test := range []struct {
		file   string
		change func(value map[string]any)
	}{
		{file: providerKeyFileName, change: func(value map[string]any) { value["format"] = 2 }},
		{file: providerKeyFileName, change: func(value map[string]any) { value["provider"] = ProviderKeyOpenAi }},
		{file: providerKeyFileName, change: func(value map[string]any) { value["state"] = "paused" }},
		{file: providerKeyFileName, change: func(value map[string]any) { value["state"] = "removed" }},
		{file: providerKeyFileName, change: func(value map[string]any) { value["generation"] = 0 }},
		{file: providerKeyFileName, change: func(value map[string]any) { delete(value, "key") }},
		{file: providerKeyFileName, change: func(value map[string]any) { value["note"] = "x" }},
		{file: providerKeySourceFileName, change: func(value map[string]any) { value["address"] = "http://models.acme-hosting.example.com/v1" }},
		{file: providerKeySourceFileName, change: func(value map[string]any) { value["address"] = "https://Models.acme-hosting.example.com/v1" }},
		{file: providerKeySourceFileName, change: func(value map[string]any) { value["address"] = "https://192.168.1.1/v1" }},
		{file: providerKeySourceFileName, change: func(value map[string]any) { value["provider"] = ProviderKeyAnthropic }},
		{file: providerKeySourceFileName, change: func(value map[string]any) { value["key_sha256"] = "00" }},
		{file: providerKeySourceFileName, change: func(value map[string]any) { value["workspace"] = "wrkspc_1" }},
		{file: providerKeyChoicesFileName, change: func(value map[string]any) { value["limit_nano_usd"] = 0 }},
		{file: providerKeyChoicesFileName, change: func(value map[string]any) { value["models"].([]any)[0].(map[string]any)["window"] = 0 }},
		{file: providerKeyChoicesFileName, change: func(value map[string]any) { value["models"].([]any)[0].(map[string]any)["id"] = "two words" }},
		{file: providerKeyChoicesFileName, change: func(value map[string]any) {
			value["models"].([]any)[0].(map[string]any)["price"].(map[string]any)["output_nano_usd_per_million"] = -1
		}},
	} {
		content := world.file(entry.RepoId, test.file)
		if err := parse[test.file](content); err != nil {
			t.Fatalf("%s as written: %v", test.file, err)
		}
		if err := parse[test.file](append(slices.Clone(content), content...)); err == nil {
			t.Errorf("%s twice in one file is read", test.file)
		}
		value := map[string]any{}
		if err := json.Unmarshal(content, &value); err != nil {
			t.Fatal(err)
		}
		test.change(value)
		changed, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := parse[test.file](changed); err == nil {
			t.Errorf("%s is read as %s", test.file, changed)
		}
	}
}

// A person's repo holds nothing that lets a reader of it, as a Team's audit reader is, test a guess of the key: the
// digest in the clear is of the key and random bytes that are sealed with it.
func TestProviderKeyDigestTestsNoGuess(t *testing.T) {
	world, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	first := entry.Source.KeySha256
	second := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	if first == second.Source.KeySha256 {
		t.Errorf("one key has one digest, so a guess can be tested")
	}
	if first == providerKeyDigest(nil, []byte(testProviderKeyCanary)) || first == providerKeyDigest(make([]byte, providerKeyNonceByteCount), []byte(testProviderKeyCanary)) {
		t.Errorf("the digest is of the key alone")
	}
	for _, name := range []string{providerKeyFileName, providerKeySourceFileName} {
		if strings.Contains(string(world.file(entry.RepoId, name)), "WXYZ") {
			t.Errorf("%s shows the key's end", name)
		}
	}
}

// The strictest of two limits where either may be none.
func TestProviderKeyStrictestLimit(t *testing.T) {
	limited, none := &ProviderKeyChoices{LimitNanoUsd: 5}, &ProviderKeyChoices{NoLimit: true}
	if got := none.strictest(none); !got.NoLimit || got.LimitNanoUsd != 0 {
		t.Errorf("none under none: %+v", got)
	}
	if got := limited.strictest(none); got.NoLimit || got.LimitNanoUsd != 5 {
		t.Errorf("five under none: %+v", got)
	}
	if got := none.strictest(limited); got.NoLimit || got.LimitNanoUsd != 5 {
		t.Errorf("none under five: %+v", got)
	}
	if none.limitNanoUsd() != math.MaxInt64 {
		t.Errorf("none counts as %d", none.limitNanoUsd())
	}
}

// A device the person removes may still hold the key: every device of theirs says so, before and after the seal's keeper
// drops that device's copy, until the person says it is fine or types a new key. What a removed device says is fine isn't.
func TestProviderKeyThatARemovedDeviceHad(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	tablet := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}})
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	former := func(device *testProviderKeyDevice) []Id {
		t.Helper()
		entry, err := device.keys.Get(ctx, "anthropickey")
		if err != nil {
			t.Fatal(err)
		}
		return entry.FormerSidecarIds
	}
	if had := former(desktop); len(had) != 0 {
		t.Fatalf("while every device is the person's: %v", had)
	}
	world.withdraw(member, laptop.id)
	if had := former(desktop); !slices.Equal(had, []Id{laptop.id}) {
		t.Errorf("before the copy is dropped: %v", had)
	}
	// the desktop answers another device's ask, which drops the laptop's copy in the same write
	testProviderKeyShare(t, entry.RepoId, desktop, tablet)
	standing, err := desktop.keys.Get(ctx, "anthropickey")
	if err != nil || slices.Contains(standing.record.Key.Holders(), laptop.id) || !slices.Contains(standing.record.Key.Holders(), tablet.id) {
		t.Fatalf("the copies after the answer: %v %v", standing, err)
	}
	for _, device := range []*testProviderKeyDevice{desktop, tablet} {
		if had := former(device); !slices.Equal(had, []Id{laptop.id}) {
			t.Errorf("after the copy is dropped, %s: %v", device.id, had)
		}
	}

	if _, err := desktop.keys.AcceptFormer(ctx, "anthropickey", false, []Id{laptop.id}); !errors.Is(err, ErrProviderKeyUnconfirmed) {
		t.Errorf("a word nobody confirmed: %v", err)
	}
	for name, ids := range map[string][]Id{"no device": {}, "a device that is the person's": {tablet.id}, "one more than was shown": {laptop.id, NewId()}} {
		if _, err := desktop.keys.AcceptFormer(ctx, "anthropickey", true, ids); !errors.Is(err, ErrProviderKeyNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if accepted, err := tablet.keys.AcceptFormer(ctx, "anthropickey", true, []Id{laptop.id}); err != nil || len(accepted.FormerSidecarIds) != 0 {
		t.Fatalf("the person's word: %+v %v", accepted, err)
	}
	if had := former(desktop); len(had) != 0 {
		t.Errorf("their word on another device: %v", had)
	}

	// the device they said it on is removed too: its word goes, and what it set waits for an answer first
	world.withdraw(member, tablet.id)
	had := former(desktop)
	if len(had) != 2 || !slices.Contains(had, laptop.id) || !slices.Contains(had, tablet.id) {
		t.Errorf("a removed device's word counts: %v", had)
	}
	if _, err := desktop.keys.AcceptFormer(ctx, "anthropickey", true, had); !errors.Is(err, ErrProviderKeyInvalid) {
		t.Errorf("its choices settled unseen: %v", err)
	}
	standing, err = desktop.keys.Get(ctx, "anthropickey")
	if err != nil || standing.Unconfirmed == nil {
		t.Fatalf("what the tablet wrote: %+v %v", standing, err)
	}
	kept, err := desktop.keys.ConfirmChoices(ctx, "anthropickey", true, standing.Unconfirmed.SavedMs, true)
	if err != nil || len(kept.FormerSidecarIds) != 2 {
		t.Errorf("keeping its choices kept its word too: %+v %v", kept, err)
	}

	if replaced := desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext)); len(replaced.FormerSidecarIds) != 0 || len(replaced.record.Key.Holders()) != 1 {
		t.Errorf("a new key, which no removed device had: %v, sealed to %v", replaced.FormerSidecarIds, replaced.record.Key.Holders())
	}
}

// The person's word that a removed device needn't worry them is on the key that device had. A device that came back, got
// the next key too and was removed again is told of again, and no caller of Save or SetChoices can say the word for them.
func TestProviderKeyWordOnAnOldKey(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	world.withdraw(member, laptop.id)
	accepted, err := desktop.keys.AcceptFormer(ctx, "anthropickey", true, []Id{laptop.id})
	if err != nil || len(accepted.FormerSidecarIds) != 0 {
		t.Fatalf("the person's word: %+v %v", accepted, err)
	}
	// a change of the limit leaves the word as it is
	limited, err := desktop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.LimitNanoUsd = 7_000_000_000
		choices.AcceptedGeneration, choices.AcceptedSidecarIds = 0, nil
		return nil
	})
	if err != nil || limited.Choices.LimitNanoUsd != 7_000_000_000 || len(limited.FormerSidecarIds) != 0 {
		t.Errorf("after another choice: %+v %v", limited, err)
	}

	world.consent(member, laptop.id)
	next := desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	testProviderKeyShare(t, next.RepoId, desktop, laptop)
	if key, err := laptop.openKey(t, next.RepoId); err != nil || key != testProviderKeyCanaryNext {
		t.Fatalf("the device that came back opens %q: %v", key, err)
	}
	world.withdraw(member, laptop.id)
	again, err := desktop.keys.Get(ctx, "anthropickey")
	if err != nil || !slices.Equal(again.FormerSidecarIds, []Id{laptop.id}) {
		t.Errorf("a word on the old key hides who had the new one: %+v %v", again, err)
	}

	// a word nobody said, given beside a key and beside another choice
	args := testProviderKeySave(testProviderKeyCanary)
	args.Choices = &ProviderKeyChoices{LimitNanoUsd: 5_000_000_000, AcceptedGeneration: next.Generation + 1, AcceptedSidecarIds: []Id{laptop.id}}
	if saved := desktop.save(t, args); saved.Choices.AcceptedGeneration != 0 || len(saved.Choices.AcceptedSidecarIds) != 0 {
		t.Errorf("a save says whom the person accepted: %+v", saved.Choices)
	}
	set, err := desktop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.AcceptedGeneration, choices.AcceptedSidecarIds = entry.Generation, []Id{laptop.id}
		return nil
	})
	if err != nil || set.Choices.AcceptedGeneration != 0 || len(set.Choices.AcceptedSidecarIds) != 0 {
		t.Errorf("another choice says whom the person accepted: %+v %v", set, err)
	}
}

// A device that takes its own entry out with its last write is still told of, whoever writes the record next: the keeper as
// it answers another device, or the store as it keeps what a check found.
func TestProviderKeyDeviceThatHidesItself(t *testing.T) {
	for _, next := range []string{"the keeper", "the store"} {
		world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
		tablet := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}})
		// it joins while the desktop writes the key, so that it has to ask
		world.unseen(tablet.id)
		ctx := t.Context()
		entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
		testProviderKeyShare(t, entry.RepoId, desktop, laptop)
		record, err := parseProviderKeyRecord(world.file(entry.RepoId, providerKeyFileName))
		if err != nil || !record.Key.dropEntry(laptop.id) || slices.Contains(record.Key.Holders(), laptop.id) {
			t.Fatalf("the laptop's entry wasn't there: %v", err)
		}
		content, err := record.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		world.putAs(entry.RepoId, providerKeyFileName, content, laptop.id)
		had := func(when string, want ...Id) {
			t.Helper()
			standing, err := desktop.keys.Get(ctx, "anthropickey")
			if err != nil || !slices.Equal(standing.FormerSidecarIds, want) {
				t.Errorf("%s, %s: %+v %v", next, when, standing, err)
			}
		}
		had("while it is the person's")
		world.withdraw(member, laptop.id)
		had("removed", laptop.id)
		if next == "the keeper" {
			testProviderKeyShare(t, entry.RepoId, desktop, tablet)
		} else if err := desktop.keys.Checked(ctx, entry.RepoId, entry.Generation, ProviderKeyCheckPassed); err != nil {
			t.Fatal(err)
		}
		if signer := world.signer(entry.RepoId, providerKeyFileName); signer != desktop.id {
			t.Fatalf("%s didn't write: %s", next, signer)
		}
		had("after the next write", laptop.id)
		// the word on it ends it, and a new key was never its
		if accepted, err := desktop.keys.AcceptFormer(ctx, "anthropickey", true, []Id{laptop.id}); err != nil || len(accepted.FormerSidecarIds) != 0 {
			t.Errorf("%s: the person's word: %+v %v", next, accepted, err)
		}
		if replaced := desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext)); len(replaced.FormerSidecarIds) != 0 {
			t.Errorf("%s: a new key: %v", next, replaced.FormerSidecarIds)
		}
	}
}

// The devices kept are the latest, each once, and a file with more or one twice doesn't read.
func TestProviderKeyFormerDevicesBounded(t *testing.T) {
	ids := []Id{}
	for range providerKeyFormerMaxCount + 3 {
		ids = providerKeyFormerWith(ids, NewId())
	}
	last := ids[len(ids)-1]
	first := ids[0]
	if len(ids) != providerKeyFormerMaxCount || !providerKeyFormerValid(ids) {
		t.Errorf("%d devices", len(ids))
	}
	ids = providerKeyFormerWith(ids, first)
	if len(ids) != providerKeyFormerMaxCount || ids[len(ids)-1] != first || ids[len(ids)-2] != last {
		t.Error("a device seen again isn't the latest")
	}
	if providerKeyFormerValid([]Id{first, first}) || providerKeyFormerValid([]Id{{}}) || providerKeyFormerValid(append(ids, NewId())) {
		t.Error("a list no keeper makes reads as one")
	}
}
