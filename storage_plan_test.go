//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Who stores where under entry 23 (DESIGN-SECOND-PASS.md §48.11's "Who stores where" and "Moving to the new rules",
// D-TIER-11; DESIGN §20.7 as its Appendix D item 50 amends it; storage_limits.go): Community and Pro keep their stores
// local, a compute plan and a Team hosted. api names a compute plan's network pro, and its `storage` says which: 0 on
// a local Pro network, none on a compute plan's, absent from an api before entry 23, whose Pro reads hosted as before.

package sidecar

import (
	"testing"
)

// Distinguish Pro from a compute plan using the hosted quota.
func TestStorageLimitsStoreLocalReadsProByItsHostedStorage(t *testing.T) {
	// QuotaLimits.StorageHosted's two answers
	told := struct{ local, hosted bool }{local: false, hosted: true}
	cases := []struct {
		name   string
		limits *QuotaLimits
		local  bool
		known  bool
		tier   string
	}{
		{name: "no answer", limits: nil, local: false, known: false, tier: ""},
		{name: "Community", limits: &QuotaLimits{Tier: storageTierCommunity, Limits: map[string]int64{storageLimitsHostedKey: 0}}, local: true, known: true, tier: storageTierCommunity},
		{name: "Community keeping hosted copies on credits", limits: &QuotaLimits{Tier: storageTierCommunity, Limits: map[string]int64{storageLimitsHostedKey: 0}, StoredByteCount: 1024 * 1024 * 1024}, local: true, known: true, tier: storageTierCommunity},
		{name: "Pro, no hosted quota", limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}, local: true, known: true, tier: storageTierCommunity},
		{name: "a compute plan", limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: -1}}, local: false, known: true, tier: storageTierPro},
		{name: "a compute plan under a row", limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 10 * 1024 * 1024 * 1024}}, local: false, known: true, tier: storageTierPro},
		{name: "Pro from an api before entry 23", limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{"dns_entries": 200}}, local: false, known: true, tier: storageTierPro},
		{name: "Pro with no limits", limits: &QuotaLimits{Tier: storageTierPro}, local: false, known: true, tier: storageTierPro},
		{name: "Team", limits: &QuotaLimits{Tier: storageTierTeam, Limits: map[string]int64{storageLimitsHostedKey: -1}}, local: false, known: true, tier: storageTierTeam},
		{name: "a Team whose storage a row sets to 0", limits: &QuotaLimits{Tier: storageTierTeam, Limits: map[string]int64{storageLimitsHostedKey: 0}}, local: false, known: true, tier: storageTierTeam},
		{name: "a tier this build does not know", limits: &QuotaLimits{Tier: "enterprise"}, local: false, known: false, tier: "enterprise"},
		// api says it outright, whatever the tier and `storage` read
		{name: "Community, told", limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &told.local}, local: true, known: true, tier: storageTierCommunity},
		{name: "Pro, told", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &told.local}, local: true, known: true, tier: storageTierCommunity},
		{name: "a compute plan, told", limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}, StorageHosted: &told.hosted}, local: false, known: true, tier: storageTierPro},
		{name: "a compute plan whose payment is retried past Pro's grace, told", limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &told.hosted}, local: false, known: true, tier: storageTierPro},
		{name: "Team, told", limits: &QuotaLimits{Tier: storageTierTeam, StorageHosted: &told.hosted}, local: false, known: true, tier: storageTierTeam},
		// our servers hold its log and files still, whatever its plan: nothing on the device treats it as its own store
		{name: "Community, its log still with us", limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &told.hosted, StorageRule: QuotaStorageRuleStays}, local: false, known: true, tier: storageTierPro},
		// the log went home and the person pays again: the store is the network's own until our servers have the log
		{name: "a compute plan, its log not back", limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}, StorageHosted: &told.local, StorageRule: QuotaStorageRuleReleased}, local: true, known: true, tier: storageTierCommunity},
		{name: "Pro, its log still with us", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &told.hosted, StorageRule: QuotaStorageRuleStays}, local: false, known: true, tier: storageTierPro},
	}
	for _, c := range cases {
		local, known := storageLimitsStoreLocal(c.limits)
		if local != c.local || known != c.known {
			t.Errorf("%s: local %t known %t", c.name, local, known)
		}
		mode := StorageMode("")
		if c.known && c.local {
			mode = StorageModeIsland
		} else if c.known {
			mode = StorageModeHosted
		}
		if answer := StorageModeOfLimits(c.limits); answer != mode {
			t.Errorf("%s: an app reads the mode %q, not %q", c.name, answer, mode)
		}
		if own, ok := QuotaLimitsKeepOwnStorage(c.limits); own != c.local || ok != c.known {
			t.Errorf("%s: a gate host reads own storage %t known %t", c.name, own, ok)
		}
		if tier := storageLimitsStoreTier(c.limits); tier != c.tier {
			t.Errorf("%s: the store reads tier %q", c.name, tier)
		}
	}
}

// Our servers take the log that they wait for, and no other one of a network that keeps its own store. A stopped log that
// no device took is handed back to them then, and not while a move of this device is open.
func TestStorageLimitsLeaveTheLogUntilThePlanIsBack(t *testing.T) {
	hosted, local := true, false
	for _, c := range []struct {
		name    string
		limits  *QuotaLimits
		leave   bool
		known   bool
		awaited bool
	}{
		{name: "no answer"},
		{name: "a tier this build does not know", limits: &QuotaLimits{Tier: "enterprise"}},
		{name: "Pro", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &local, StorageRule: QuotaStorageRuleLocalStore}, leave: true, known: true},
		{name: "Community from an older api", limits: &QuotaLimits{Tier: storageTierCommunity}, leave: true, known: true},
		{name: "a compute plan, its log not back", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &local, StorageRule: QuotaStorageRuleReleased}, known: true, awaited: true},
		{name: "a compute plan", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted}, known: true},
		{name: "Pro, its log still with us", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted, StorageRule: QuotaStorageRuleStays}, known: true},
	} {
		if leave, known := storageLimitsLeaveLog(c.limits); leave != c.leave || known != c.known {
			t.Errorf("%s: left %t known %t", c.name, leave, known)
		}
		if awaited := storageLimitsLogAwaited(c.limits); awaited != c.awaited {
			t.Errorf("%s: awaited %t", c.name, awaited)
		}
	}
	for _, c := range []struct {
		record *StorageStateRecord
		paid   bool
		due    bool
	}{
		{record: &StorageStateRecord{HostedLogStopped: true}, paid: true, due: true},
		{record: &StorageStateRecord{HostedLogStopped: true}},
		{record: &StorageStateRecord{}, paid: true},
		{record: &StorageStateRecord{HostedLogStopped: true, StoreMoveOpen: true}, paid: true},
	} {
		if due := storageHandbackDue(c.record, c.paid); due != c.due {
			t.Errorf("%+v, paid %t: due %t", c.record, c.paid, due)
		}
	}
}

// Keep Pro on the local store or its network indexer while compute plans use hosted storage.
func TestStorageModeKeepsProLocalAndAComputePlanHosted(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, indexerId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	pro := func(storage int64) *QuotaLimits {
		return &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: storage}, Enforced: true}
	}

	// Pro with no hosted quota keeps its store on this device's island, as Community does
	sidecar.setStorageLimits(pro(0))
	state := sidecar.StorageStatus()
	if state.Mode != string(StorageModeIsland) || state.HolderId == nil || *state.HolderId != thisId || !state.HolderThis {
		t.Fatalf("Pro, no store indexer: %+v", state)
	}
	// and on the store indexer's network store once the network has one
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
	state = sidecar.StorageStatus()
	if state.Mode != string(StorageModeNetwork) || state.HolderId == nil || *state.HolderId != indexerId {
		t.Fatalf("Pro with a store indexer: %+v", state)
	}

	// a compute plan's network is named pro too, and keeps the hosted store
	sidecar.setStorageLimits(pro(-1))
	if state := sidecar.StorageStatus(); state.Mode != string(StorageModeHosted) || state.HolderId != nil {
		t.Fatalf("a compute plan: %+v", state)
	}
	// so is an older api's Pro answer, which named Pro's hosted limit
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 20 * 1024 * 1024 * 1024}})
	if mode := sidecar.StorageMode(); mode != StorageModeHosted {
		t.Fatalf("an older api's Pro: %s", mode)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierTeam, Limits: map[string]int64{storageLimitsHostedKey: -1}})
	if mode := sidecar.StorageMode(); mode != StorageModeHosted {
		t.Fatalf("a Team: %s", mode)
	}
	// Community keeping hosted copies on credits after a fall stays local: the wizard moves them down
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity, Limits: map[string]int64{storageLimitsHostedKey: 0}, StoredByteCount: 1024 * 1024 * 1024})
	if mode := sidecar.StorageMode(); mode != StorageModeNetwork {
		t.Fatalf("Community keeping hosted copies: %s", mode)
	}
}

// A fall from a compute plan to Pro moves Current to the local store at once and leaves InUse on the hosted store,
// whose content the migration bar's wizard then offers to move (§48.11's "Moving to the new rules"); taking a compute
// plan again moves Current back.
func TestStorageCurrentFollowsAFallFromAComputePlanToPro(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	sidecar := newTestStorageSidecar(t, instance, deviceId)
	storageCurrentTestCloseRemotes(t, sidecar)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: -1}})
	if ref := sidecar.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeHosted, nil) {
		t.Fatalf("on the compute plan: %+v", ref)
	}
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)

	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}})
	current, inUse := sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeIsland, &deviceId) {
		t.Fatalf("Current after the fall to Pro: %+v", current)
	}
	if !storageCurrentTestIs(inUse, StorageModeHosted, nil) {
		t.Fatalf("InUse after the fall to Pro: %+v", inUse)
	}
	if refs := heard.heard(); len(refs) != 0 {
		t.Fatalf("the fall moved InUse %d times", len(refs))
	}

	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: -1}})
	current, inUse = sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeHosted, nil) || !storageCurrentTestIs(inUse, StorageModeHosted, nil) {
		t.Fatalf("a compute plan again: Current %+v, InUse %+v", current, inUse)
	}
}
