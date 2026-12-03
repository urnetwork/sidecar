//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// StorageMemory's bound in the process's real heap (§11.13.1's memory row, §5.4's Storage.MemoryByteCount; owner
// decisions 814 and 815's child-process measure, evs_heap_probe_test.go): the memory counts what it holds by
// KeyOverheadByteCount and ElementOverheadByteCount, estimates of Go's sizes, so this measures what it really holds.

package sidecar

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// A ceiling held in the test, which no restart reads.
type storageMemoryHeapCeiling struct {
	ceiling uint64
}

func (self *storageMemoryHeapCeiling) ReadSequenceCeiling() (uint64, error) {
	return self.ceiling, nil
}

func (self *storageMemoryHeapCeiling) WriteSequenceCeiling(ceiling uint64) error {
	self.ceiling = ceiling
	return nil
}

// Written ten times an app host's 4 MiB in head-cache entries and leases of a KiB each, a memory bound to 4 MiB holds
// its heap's growth within a quarter past its bound, the estimates' error and the map's slack included (about 6% when
// measured), while a memory bound to nothing, which keeps what it is given as FakeRedis does, grows past five times
// it: the measure that fails the code before the bound.
func TestStorageMemoryHeapStaysWithinItsBound(t *testing.T) {
	caseName, parent := evsHeapProbeCaseInChild(t, []string{"bounded", "unbounded"})
	if parent {
		return
	}
	const memoryByteCount = 4 * 1024 * 1024
	settings := DefaultStorageMemorySettings()
	settings.MemoryByteCount = memoryByteCount
	if caseName == "unbounded" {
		settings.MemoryByteCount = 0
	}
	memory, err := NewStorageMemory(context.Background(), nil, &storageMemoryHeapCeiling{}, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()
	entry := []byte(strings.Repeat("e", 1024))
	growth := evsHeapGrowthWhile(t, func() {
		for index := range 10 * memoryByteCount / 1024 {
			family := "evsh"
			if index%2 == 1 {
				family = "evsl"
			}
			key := fmt.Sprintf("{%s_%08x}", family, index)
			if err := memory.HashSet(context.Background(), key, map[string][]byte{"ref": entry}); err != nil {
				t.Error(err)
				return
			}
		}
	})
	runtime.KeepAlive(memory)
	stats := memory.Stats()
	t.Logf("%s: the heap grew %d bytes, the memory counting %d bytes in %d keys after %d evictions", caseName, growth, stats.ByteCount, stats.KeyCount, stats.EvictedKeyCount)
	switch caseName {
	case "bounded":
		if memoryByteCount+memoryByteCount/4 < growth || memoryByteCount < stats.ByteCount {
			t.Fatalf("a memory bound to %d bytes grew the heap %d bytes, counting %d", memoryByteCount, growth, stats.ByteCount)
		}
	case "unbounded":
		if growth < 5*memoryByteCount {
			t.Fatalf("a memory bound to nothing grew the heap only %d bytes: the measure would not catch a lost bound", growth)
		}
	}
}
