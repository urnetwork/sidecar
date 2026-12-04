//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A held store's hints, jobs, scopes and counts in the process's real heap (§11.13.1's memory row, §5.4's
// Storage.MemoryByteCount; owner decisions 814 and 815's child-process measure, evs_heap_probe_test.go): each counts
// what it holds by estimates of Go's sizes, so this measures what it really holds. Each is given about ten times its
// bound, and with no bound grows past four times it: the measure that fails the code before the bound.

package sidecar

import (
	"context"
	"math"
	"runtime"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// An app host's share, as the storage service might set it, of Storage.MemoryByteCount's 4 MiB for each.
const storageHostHeapBoundByteCount = 1024 * 1024

// Each of the host's pieces that keeps what it is given: its bound set to byteCount, then given about ten times
// storageHostHeapBoundByteCount. Answers what must stay live through the measure.
var storageHostHeapCases = map[string]func(t *testing.T, byteCount int64) any{
	"hints": func(t *testing.T, byteCount int64) any {
		settings := DefaultStorageHintRouterSettings()
		settings.TableMaxByteCount = byteCount
		router := NewStorageHintRouter(nil, settings)
		for range 40 {
			clientIds := []connect.Id{connect.Id(NewId())}
			for range 2000 {
				if err := router.Hint(context.Background(), clientIds, &ClientHint{Topic: PushTopicEvs(NewId()), Version: 1}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return router
	},
	// clients of one topic each, so the count of clients is what grows
	"hint clients": func(t *testing.T, byteCount int64) any {
		settings := DefaultStorageHintRouterSettings()
		settings.TableMaxByteCount = byteCount
		router := NewStorageHintRouter(nil, settings)
		for range 24000 {
			if err := router.Hint(context.Background(), []connect.Id{connect.Id(NewId())}, &ClientHint{Topic: PushTopicTeam, Version: 1}); err != nil {
				t.Fatal(err)
			}
		}
		return router
	},
	"jobs": func(t *testing.T, byteCount int64) any {
		settings := DefaultStorageTasksSettings()
		settings.PendingMaxByteCount = byteCount
		tasks := NewStorageTasks(context.Background(), nil, settings)
		t.Cleanup(tasks.CloseAndWait)
		tasks.SetInUse(false)
		for range 20000 {
			// past the bound each is refused
			tasks.Schedule(context.Background(), &TaskRequest{Name: "evs.shred", OnceKey: NewId().String(), Args: make([]byte, 100), RunAt: time.Now()})
		}
		return tasks
	},
	"scopes": func(t *testing.T, byteCount int64) any {
		settings := DefaultStorageAuthSettings()
		settings.ScopesCacheMaxByteCount = byteCount
		authenticator := NewStorageAuthenticator(NewId(), nil, nil, settings)
		for i := range 2000 {
			scopes := []string{}
			for range 60 {
				scopes = append(scopes, aclExchangeRepoScopePrefix+NewId().String()+":rw")
			}
			authenticator.cacheScopes(storageAuthScopesKey{sidecarId: NewId(), audience: AclTokenAudienceEvs}, &storageAuthScopes{
				computedAt: time.UnixMilli(int64(i)),
				scopes:     scopes,
			})
		}
		return authenticator
	},
	// one entry a sidecar of few scopes, so the count of entries is what grows
	"scope entries": func(t *testing.T, byteCount int64) any {
		settings := DefaultStorageAuthSettings()
		settings.ScopesCacheMaxByteCount = byteCount
		authenticator := NewStorageAuthenticator(NewId(), nil, nil, settings)
		for i := range 30000 {
			authenticator.cacheScopes(storageAuthScopesKey{sidecarId: NewId(), audience: AclTokenAudienceEvs}, &storageAuthScopes{
				computedAt: time.UnixMilli(int64(i)),
				scopes:     []string{aclExchangeRepoScopePrefix + NewId().String() + ":r"},
			})
		}
		return authenticator
	},
	// its settings say about 192 B for each counter and each debit id
	"counts": func(t *testing.T, byteCount int64) any {
		settings := DefaultStorageQuotaSettings()
		settings.DebitIdMaxCount = int(min(byteCount/(2*192), math.MaxInt32))
		settings.RateCounterMaxCount = settings.DebitIdMaxCount
		networkId := NewId()
		quota := NewStorageQuota(networkId, nil, storageHostHeapLimits{}, nil, settings)
		for range 20000 {
			// past the counters' bound each is refused
			quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{QuotaRateKeyReadReceipt(connect.Id(NewId())): 1}, connect.Id(NewId()))
		}
		// and then of one repo, so the debit ids are what grows
		repoId := connect.Id(NewId())
		for range 40000 {
			quota.CountRate(context.Background(), connect.Id(networkId), map[string]int64{QuotaRateKeyReadReceipt(repoId): 1}, connect.Id(NewId()))
		}
		return quota
	},
}

// Limits that are enforced and refuse nothing.
type storageHostHeapLimits struct{}

func (self storageHostHeapLimits) StorageLimits() (*QuotaLimits, bool) {
	return &QuotaLimits{Tier: "free", Limits: map[string]int64{"evs_read_receipts_per_repo_day": quotaLimitNone}, Enforced: true}, true
}

// Waits until the probe has sampled the heap as it stands now: it samples after a collection it forces, so once two
// more have been forced the first was sampled, whole, before the second began. A fill that ends between two samples
// would otherwise be measured short of its end, as one run in twenty of the unbounded jobs was on a loaded machine.
func storageHostHeapAwaitSample() {
	samples := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	forcedCount := func() uint64 {
		metrics.Read(samples)
		return samples[0].Value.Uint64()
	}
	for start := forcedCount(); forcedCount() < start+2; {
		runtime.Gosched()
	}
}

func TestStorageHostHeapStaysWithinItsBounds(t *testing.T) {
	caseNames := []string{}
	for _, name := range []string{"hints", "hint clients", "jobs", "scopes", "scope entries", "counts"} {
		caseNames = append(caseNames, name, name+" unbounded")
	}
	caseName, parent := evsHeapProbeCaseInChild(t, caseNames)
	if parent {
		return
	}
	name, unbounded := caseName, false
	byteCount := int64(storageHostHeapBoundByteCount)
	if _, ok := storageHostHeapCases[name]; !ok {
		name, unbounded = caseName[:len(caseName)-len(" unbounded")], true
		byteCount = math.MaxInt64 / 4
	}
	fill, ok := storageHostHeapCases[name]
	if !ok {
		t.Fatalf("no case %q", name)
	}
	var held any
	growth := evsHeapGrowthWhile(t, func() {
		held = fill(t, byteCount)
		storageHostHeapAwaitSample()
	})
	runtime.KeepAlive(held)
	t.Logf("%s: the heap grew %d bytes", caseName, growth)
	if unbounded {
		if growth < 4*storageHostHeapBoundByteCount {
			t.Fatalf("with no bound the heap grew only %d bytes: the measure would not catch a lost bound", growth)
		}
		return
	}
	if storageHostHeapBoundByteCount+storageHostHeapBoundByteCount/4 < growth {
		t.Fatalf("bound to %d bytes, the heap grew %d", storageHostHeapBoundByteCount, growth)
	}
}
