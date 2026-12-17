// What a forwarding compile keeps of a head's signing keys and its waits (D-TEAM-44's bounded key memory; DESIGN-DETAILS
// 4.2.4's memory plan; QD-641): a head's keys pass through to the key store's records, none settling in its memory or
// in the head the store's look-ups read, the mobile classes keep few keys in memory, and a wait carries no key's bytes.
// At 1,000 devices each of these held about 2 MB, which put the iOS extension's 10 MiB compile cap out of reach (sdk's
// TestLinkCellOnTheIos32Surrogate holds the compile to the cap).

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
	"unsafe"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A head's keys go to the key store's records and not into its memory, the head the store's look-ups read holds none
// of them, and each reads back from the records with neither the head nor api asked, memory then holding no more than
// MemoryKeyCount.
func TestAHeadsKeysPassToTheStoreAndNotIntoMemory(t *testing.T) {
	const keyCount = 8
	const memoryKeyCount = 2
	world, _, keys := newTestForwarderBatchWorld(t, keyCount)
	world.settings.SigningKeys = &SidecarSigningKeySettings{MemoryKeyCount: memoryKeyCount, FetchTimeout: time.Second}
	forwarder := world.forwarder()
	if status := forwarder.Status(); world.stateCount() != 1 || status.CompileCount != 1 || status.CompileErrorCount != 0 {
		t.Fatalf("the first compile: %+v, %v", status, world.events.list())
	}
	if held := world.stored(forwarderSigningKeyPrefix); len(held) != keyCount {
		t.Fatalf("the store holds keys %v", held)
	}
	head := forwarder.signingHead.Load()
	if head == nil {
		t.Fatal("no head for the look-ups")
	}
	for _, path := range head.Paths() {
		if _, isKey := configHeadSigningKeyHash(path); isKey {
			t.Fatalf("the head the look-ups read holds %s", path)
		}
	}
	memoryHolds := func() ([]int, int) {
		forwarder.signingKeys.stateLock.Lock()
		defer forwarder.signingKeys.stateLock.Unlock()
		held := []int{}
		for i, publicKey := range keys {
			if _, ok := forwarder.signingKeys.memory[bridge.SigningKeyHash(publicKey)]; ok {
				held = append(held, i)
			}
		}
		return held, len(forwarder.signingKeys.memory)
	}
	if held, memoryCount := memoryHolds(); len(held) != 0 || memoryKeyCount < memoryCount {
		t.Fatalf("after the compile memory holds the head's keys %v and %d keys in all", held, memoryCount)
	}
	testForwarderBatchKeysRead(t, world, forwarder, keys)
	if held, memoryCount := memoryHolds(); len(held) != memoryKeyCount || memoryCount != memoryKeyCount {
		t.Fatalf("after every look-up memory holds the head's keys %v and %d keys in all", held, memoryCount)
	}
}

// A key memory let go of and the disk holds is kept again with no write, as a compile keeps again the keys its entries
// carry; one whose record no longer reads as that key is written again.
func TestAKeyTheDiskHoldsIsNotWrittenAgain(t *testing.T) {
	disk := newTestConfigClientStore()
	store, err := newSigningKeyStore(&SidecarSigningKeySettings{MemoryKeyCount: 1, FetchTimeout: time.Second}, disk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := bridge.TestSigningKey("forwarder-memory-first").PublicKey()
	second := bridge.TestSigningKey("forwarder-memory-second").PublicKey()
	for _, publicKey := range [][]byte{first, second} {
		if _, err := store.Keep(publicKey); err != nil {
			t.Fatal(err)
		}
	}
	// memory holds second alone; a write now would fail
	disk.failCommitCount = 1
	if _, err := store.Keep(first); err != nil {
		t.Fatalf("a key the disk holds was written again: %v", err)
	}
	disk.failCommitCount = 0
	// second's record, overwritten with first's bytes, reads as none and is written again
	secondHash := bridge.SigningKeyHash(second)
	disk.stateLock.Lock()
	disk.files[hex.EncodeToString(secondHash[:])] = bytes.Clone(first)
	disk.stateLock.Unlock()
	if _, err := store.Keep(second); err != nil {
		t.Fatal(err)
	}
	if held, err := store.readDisk(secondHash); err != nil || !bytes.Equal(held, second) {
		t.Fatalf("second's record reads %d bytes: %v", len(held), err)
	}
}

// The mobile classes keep 64 keys in memory, a desktop service the store's default, and a key store that keeps none
// in memory or never waits for api is refused.
func TestTheMobileForwardersKeepFewSigningKeysInMemory(t *testing.T) {
	for _, hostClass := range []ForwarderHostClass{ForwarderHostApple, ForwarderHostAndroid, ForwarderHostClass("unknown")} {
		settings := DefaultForwarderSettings(hostClass)
		if settings.SigningKeys == nil || settings.SigningKeys.MemoryKeyCount != 64 || settings.Validate() != nil {
			t.Errorf("%s: the key store's settings %+v", hostClass, settings.SigningKeys)
		}
	}
	if desktop := DefaultForwarderSettings(ForwarderHostDesktop); desktop.SigningKeys != nil || desktop.Validate() != nil {
		t.Errorf("a desktop service's key store's settings %+v", desktop.SigningKeys)
	}
	for _, keys := range []*SidecarSigningKeySettings{{MemoryKeyCount: 0, FetchTimeout: time.Second}, {MemoryKeyCount: 64}} {
		settings := DefaultForwarderSettings(ForwarderHostApple)
		settings.SigningKeys = keys
		if err := settings.Validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("a key store of %+v: %v", keys, err)
		}
	}
}

// A wait holds a share link host's key as a string, which a binding wait leaves empty, so the waits of 1,000 devices
// none of whose bindings are held stay under 128 KB rather than carrying 1,984 bytes each.
func TestACompileWaitCarriesNoKeyBytes(t *testing.T) {
	if size := unsafe.Sizeof(BridgeCompileWait{}); 128 < size {
		t.Fatalf("a wait is %d bytes", size)
	}
}
