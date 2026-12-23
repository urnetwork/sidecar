//go:build !ios_extension && !js

package sidecar

import (
	"bytes"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

// Whose each recorded test network is.
var testRecoveryMemberId = NewId()

func recoveryUnlockTestWords(t *testing.T, fill byte) string {
	t.Helper()
	code, err := NewRecoveryCode(bytes.NewReader(countingBytes(fill, recoveryCodeByteCount)))
	if err != nil {
		t.Fatal(err)
	}
	defer code.Erase()
	words, err := code.Words()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(words, " ")
}

// Stores a synthetic signed identity and the recovery copy through the normal keychain writers.
func recordRecoveryUnlockTestNetwork(t *testing.T, instance *SidecarInstance, networkId Id, fill byte) (SidecarNetworkRecord, string) {
	t.Helper()
	opened, err := instance.createKeychain(networkId)
	if err != nil {
		t.Fatal(err)
	}
	record := SidecarNetworkRecord{
		NetworkId:         networkId,
		ClientId:          NewId(),
		SidecarId:         NewId(),
		ConnectInstanceId: NewId(),
		Child:             true,
		ParentClientId:    NewId(),
		Generation:        1,
	}
	keys, err := newSidecarIdentityKeys(instance.random)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.erase()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId:  networkId,
		SidecarId:  record.SidecarId,
		ClientId:   record.ClientId,
		Generation: record.Generation,
		IssuedAt:   instance.now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(opened.secrets(sidecarCoreSecretsNamespace), keys, binding); err != nil {
		t.Fatal(err)
	}
	byJwt := testMemberClientJwt(networkId, NewId(), &testRecoveryMemberId)
	if err := persistSidecarByJwt(opened.secrets(sidecarCoreSecretsNamespace), byJwt); err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	recoveryKeys := testRecoveryKeys(t, fill)
	defer recoveryKeys.Erase()
	if err := instance.sealRecoveryCopy(networkId, recoveryKeys.KeySha256(), recoveryKeys.XwingPublicKey()); err != nil {
		t.Fatal(err)
	}
	return record, recoveryUnlockTestWords(t, fill)
}

func recoveryUnlockTestSidecar(instance *SidecarInstance, networkId Id) *Sidecar {
	settings := cheapKeychainSettings()
	settings.Instance = SidecarInstanceForNetwork(networkId)
	settings.Log = instance.log
	local := newSidecarBase(nil, settings)
	local.instance = instance
	local.networkId = &networkId
	return local
}

// before is all the backend held, and since then only one try of the code or the pass was counted.
func requireOneTryCounted(t *testing.T, before map[string][]byte, backend SidecarStoreBackend) {
	t.Helper()
	document, err := decodeStateDocument(readBackend(t, backend, stateJsonPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(document.PassAttemptMillis) != 1 {
		t.Fatalf("%d tries counted", len(document.PassAttemptMillis))
	}
	document.PassAttemptMillis = nil
	uncounted := maps.Clone(before)
	if uncounted[stateJsonPath], err = document.encode(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(uncounted[stateJsonPath], before[stateJsonPath]) {
		t.Fatal("the try changed more of sidecar.json than its count")
	}
	uncounted[stateJsonPath] = readBackend(t, backend, stateJsonPath)
	requireSameBackend(t, uncounted, backend)
}

func requireRecoveryUnlockIdentity(t *testing.T, instance *SidecarInstance, want SidecarNetworkRecord) {
	t.Helper()
	if records := instance.Networks(); len(records) != 1 || records[0] != want {
		t.Fatal("the device record changed")
	}
	record, err := loadSidecarIdentity(instance.secrets(want.NetworkId, sidecarCoreSecretsNamespace))
	if err != nil {
		t.Fatal(err)
	}
	defer record.keys.erase()
	if got := record.identity; got.NetworkId != want.NetworkId || got.SidecarId != want.SidecarId ||
		got.ClientId != want.ClientId || got.Generation != want.Generation {
		t.Fatal("the opened identity differs from the recorded sidecar")
	}
}

func TestUnlockWithRecoveryCodePreservesRecordedSidecar(t *testing.T) {
	backend := NewSidecarMemoryBackend()
	keyStore := newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	payload := []byte("local state from the older root")
	writeStoreFile(t, storeOf(t, first, record.NetworkId, "evs"), "file", payload)

	// Leave two generations and files under the older one, as a rotation interrupted after adding a root would.
	if err := func() error {
		first.operationLock.Lock()
		defer first.operationLock.Unlock()
		unlock, err := first.readUnlockWrap()
		if err != nil {
			return err
		}
		if err := first.flipUnlockKeyWithLock(unlock, nil); err != nil {
			return err
		}
		wrap, err := first.readKeychainWrap(record.NetworkId)
		if err != nil {
			return err
		}
		opened, err := first.keychainWithLock(record.NetworkId)
		if err != nil {
			return err
		}
		return first.addRootWithLock(opened, wrap)
	}(); err != nil {
		t.Fatal(err)
	}
	wrap, err := first.readKeychainWrap(record.NetworkId)
	if err != nil {
		t.Fatal(err)
	}
	wantRoots, err := first.openRoots(wrap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, key := range wantRoots {
			clear(key)
		}
	}()
	first.Close()
	keyStore.lose()
	before := backendSnapshot(t, backend)

	recovering := newInstanceOn(t, backend, keyStore)
	if err := recovering.Unlock(nil); !errors.Is(err, ErrSidecarKeystoreLost) {
		t.Fatalf("the ordinary unlock before recovery: %v", err)
	}
	local := recoveryUnlockTestSidecar(recovering, record.NetworkId)
	if err := local.UnlockWithRecoveryCode("  "+strings.ToUpper(words)+"\n", testRecoveryMemberId); err != nil {
		t.Fatal(err)
	}
	requireState(t, recovering, SidecarInstanceOpen)
	requireRecoveryUnlockIdentity(t, recovering, record)
	if err := local.UnlockWithRecoveryCode(words, testRecoveryMemberId); !errors.Is(err, ErrSidecarRecoveryUnlockUnavailable) {
		t.Fatalf("the store is present after recovery: %v", err)
	}
	recovering.Close()

	after := backendSnapshot(t, backend)
	for _, path := range []string{unlockWrapPath, keychainWrapPath(record.NetworkId)} {
		if bytes.Equal(before[path], after[path]) {
			t.Fatalf("the wrap at %s was not replaced", path)
		}
		delete(before, path)
		delete(after, path)
	}
	if !maps.EqualFunc(before, after, bytes.Equal) {
		t.Fatal("recovery rewrote state outside the two wraps")
	}
	for _, contents := range backendSnapshot(t, backend) {
		if bytes.Contains(contents, []byte(words)) {
			t.Fatal("the recovery words reached the backend")
		}
	}

	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	requireRecoveryUnlockIdentity(t, reopened, record)
	requireStoreFile(t, storeOf(t, reopened, record.NetworkId, "evs"), "file", payload)
	next, err := reopened.readKeychainWrap(record.NetworkId)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(next.recovery, wrap.recovery) || len(next.roots) != 2 {
		t.Fatal("recovery changed the sealed copy or root generations")
	}
	roots, err := reopened.openRoots(next)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, key := range roots {
			clear(key)
		}
	}()
	if !maps.EqualFunc(roots, wantRoots, bytes.Equal) {
		t.Fatal("a recovered root differs from the original")
	}
}

func TestUnlockWithRecoveryCodeRefusesWithoutWrites(t *testing.T) {
	for _, test := range []struct {
		name     string
		want     error
		keepItem bool
		// the code was tried, so the try counts and nothing else changes
		tried bool
	}{
		{name: "words", want: ErrRecoveryCodeWords},
		{name: "checksum", want: ErrRecoveryCodeChecksum},
		{name: "other network code", want: ErrRecoveryCopyKey, tried: true},
		{name: "no recovery copy", want: ErrRecoveryCopyAbsent},
		{name: "missing keychain wrap", want: ErrSidecarKeystoreLost},
		{name: "mismatched identity", want: ErrSidecarStoreFailed, tried: true},
		{name: "another recorded network", want: ErrSidecarRecoveryUnlockUnavailable},
		{name: "another unrecorded network", want: ErrSidecarRecoveryUnlockUnavailable},
		{name: "unrelated instance name", want: ErrSidecarRecoveryUnlockUnavailable},
		{name: "copied device", want: ErrSidecarRestored},
		{name: "pass wrap", want: ErrSidecarRecoveryUnlockUnavailable},
		{name: "present", want: ErrSidecarRecoveryUnlockUnavailable, keepItem: true},
		{name: "present corrupt", want: ErrSidecarStoreFailed, keepItem: true},
		{name: "locked", want: ErrSidecarStoreLocked},
		{name: "failed", want: ErrSidecarStoreFailed},
		{name: "revoked", want: ErrSidecarRecoveryUnlockUnavailable},
	} {
		requireRecoveryUnlockRefusalWritesNothing(t, test.name, test.want, test.keepItem, test.tried)
	}
}

// One case of TestUnlockWithRecoveryCodeRefusesWithoutWrites, named in each of its failures: the attempt answers want
// and changes no file, a tried code's count apart, and no key store item, and the words reach no error or log.
func requireRecoveryUnlockRefusalWritesNothing(t *testing.T, name string, want error, keepItem bool, tried bool) {
	backend := NewSidecarMemoryBackend()
	keyStore := newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	var passphrase []byte
	if name == "pass wrap" {
		passphrase = []byte("fixture pass")
	}
	if err := first.Unlock(passphrase); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	switch name {
	case "words":
		words = "synthetic-invalid-recovery-entry"
	case "checksum":
		words = strings.Repeat("abandon ", recoveryCodeWordCount)
	case "other network code":
		other := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
		if err := other.Unlock(nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, words = recordRecoveryUnlockTestNetwork(t, other, NewId(), 0x50)
	case "no recovery copy":
		if err := first.sealRecoveryCopy(record.NetworkId, nil, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	case "missing keychain wrap":
		if err := backend.Remove(keychainWrapPath(record.NetworkId)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	case "mismatched identity":
		record.SidecarId = NewId()
		if err := first.RecordNetwork(record); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	case "another recorded network":
		enrollTestNetwork(t, first, NewId())
	case "another unrecorded network":
		if _, err := first.createKeychain(NewId()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	case "copied device":
		record.ReplaceRequired = true
		if err := first.RecordNetwork(record); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	case "present corrupt":
		for item := range keyStore.nameValues {
			keyStore.nameValues[item] = []byte{1}
		}
	case "locked":
		keyStore.answer(SidecarKeyStoreLocked)
	case "failed":
		keyStore.answer(SidecarKeyStoreFailed)
	}
	first.Close()
	if !keepItem {
		keyStore.lose()
	}
	before := backendSnapshot(t, backend)
	items, writes, deletes := keyStore.snapshot(), keyStore.writeCount, keyStore.deleteCount
	instance := newInstanceOn(t, backend, keyStore)
	log := &mailVaultTestLogger{}
	instance.log = log
	local := recoveryUnlockTestSidecar(instance, record.NetworkId)
	switch name {
	case "unrelated instance name":
		local.settings.Instance = SidecarInstanceForNetwork(NewId())
	case "revoked":
		// a revoked device starts over nowhere, under its code or otherwise (QD-1764)
		local.lifecycle.state = SidecarStateRevoked
	}
	err := local.UnlockWithRecoveryCode(words, testRecoveryMemberId)
	if !errors.Is(err, want) {
		t.Fatalf("%s: the recovery returned %v, want %v", name, err, want)
	}
	if strings.Contains(err.Error(), strings.TrimSpace(words)) || strings.Contains(log.text(), strings.TrimSpace(words)) {
		t.Fatalf("%s: the recovery words reached an error or log", name)
	}
	if keyStore.writeCount != writes || keyStore.deleteCount != deletes ||
		!maps.EqualFunc(items, keyStore.snapshot(), bytes.Equal) {
		t.Fatalf("%s: the refused recovery changed the key store", name)
	}
	if tried {
		requireOneTryCounted(t, before, backend)
		return
	}
	requireSameBackend(t, before, backend)
}

// The wrap and the record header both open. The saved binding must also agree with the recovered identity.
func TestUnlockWithRecoveryCodeRefusesMismatchedSignedBinding(t *testing.T) {
	for _, mismatch := range []string{"network", "sidecar", "client", "generation", "legacy generation", "identity key", "client key", "signature"} {
		requireRecoveryUnlockRefusesMismatchedBinding(t, mismatch)
	}
}

// One case of TestUnlockWithRecoveryCodeRefusesMismatchedSignedBinding, named in each of its failures: a saved binding
// that differs from the recovered identity in mismatch fails the store and writes nothing but the try's count.
func requireRecoveryUnlockRefusesMismatchedBinding(t *testing.T, mismatch string) {
	backend := NewSidecarMemoryBackend()
	keyStore := newFakeKeyStore()
	first := newInstanceOn(t, backend, keyStore)
	if err := first.Unlock(nil); err != nil {
		t.Fatalf("%s: %v", mismatch, err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	secrets := first.secrets(record.NetworkId, sidecarCoreSecretsNamespace)
	saved, err := loadSidecarIdentity(secrets)
	if err != nil {
		t.Fatalf("%s: %v", mismatch, err)
	}
	defer saved.keys.erase()
	binding, err := VerifySidecarIdentityBinding(saved.binding)
	if err != nil {
		t.Fatalf("%s: %v", mismatch, err)
	}
	otherKeys, err := newSidecarIdentityKeys(first.random)
	if err != nil {
		t.Fatalf("%s: %v", mismatch, err)
	}
	defer otherKeys.erase()
	identitySeed, clientSeed := saved.keys.identitySeed, saved.keys.clientKeySeed
	switch mismatch {
	case "network":
		binding.NetworkId = NewId()
	case "sidecar":
		binding.SidecarId = NewId()
	case "client":
		binding.ClientId = NewId()
	case "legacy generation":
		record.Generation = 0
		if err := first.RecordNetwork(record); err != nil {
			t.Fatalf("%s: %v", mismatch, err)
		}
		binding.Generation++
	case "generation":
		binding.Generation++
	case "identity key":
		identitySeed = otherKeys.identitySeed
		binding.IdentityPublicKey = nil
	case "client key":
		clientSeed = otherKeys.clientKeySeed
		binding.ClientPublicKey = nil
	}

	// Use the canonical signer for the divergent binding, then seal it beside the original header and seeds.
	saved.binding, err = NewSidecarIdentityBinding(binding, identitySeed, clientSeed)
	if err != nil {
		t.Fatalf("%s: %v", mismatch, err)
	}
	if mismatch == "signature" {
		saved.binding[len(saved.binding)-1] ^= 1
	}
	encoded := saved.encode()
	defer clear(encoded)
	if err := secrets.Put(sidecarIdentityRecordName, encoded); err != nil {
		t.Fatalf("%s: %v", mismatch, err)
	}
	first.Close()
	keyStore.lose()
	before := backendSnapshot(t, backend)
	writes, deletes := keyStore.writeCount, keyStore.deleteCount

	recording := &recordingBackend{SidecarStoreBackend: backend}
	local := recoveryUnlockTestSidecar(newInstanceOn(t, recording, keyStore), record.NetworkId)
	if err := local.UnlockWithRecoveryCode(words, testRecoveryMemberId); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("%s: recovery returned %v, want store failure", mismatch, err)
	}
	requireState(t, local.instance, SidecarInstanceLost)
	if recording.tempCount != 1 {
		t.Fatalf("%s: the refused recovery started %d file writes", mismatch, recording.tempCount)
	}
	if len(keyStore.snapshot()) != 0 || keyStore.writeCount != writes || keyStore.deleteCount != deletes {
		t.Fatalf("%s: the refused recovery changed the key store", mismatch)
	}
	requireOneTryCounted(t, before, backend)
}

// A wrong code counts like a wrong pass, on the disk before it is tried and on one count with the pass: past five the
// right one is refused too, also after a restart, until the interval has passed. A typing mistake is no try.
func TestRecoveryCodeTriesAreLimitedAndPersisted(t *testing.T) {
	backend, keyStore := NewSidecarMemoryBackend(), newFakeKeyStore()
	settings := cheapKeychainSettings()
	settings.KeychainSettings.AutoLockTimeout = 0
	clock := newTestClock()
	first := openTestInstance(t, backend, keyStore, settings, clock)
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	first.Close()
	keyStore.lose()
	open := func() *Sidecar {
		return recoveryUnlockTestSidecar(openTestInstance(t, backend, keyStore, settings, clock), record.NetworkId)
	}

	local := open()
	before := backendSnapshot(t, backend)
	for _, mistyped := range []string{"", words + " yellow", "x" + words, strings.Repeat("abandon ", recoveryCodeWordCount)} {
		if err := local.UnlockWithRecoveryCode(mistyped, testRecoveryMemberId); !errors.Is(err, ErrRecoveryCodeWords) && !errors.Is(err, ErrRecoveryCodeChecksum) {
			t.Fatal(err)
		}
	}
	requireSameBackend(t, before, backend)

	wrong := recoveryUnlockTestWords(t, 0x50)
	for range 3 {
		requireError(t, local.UnlockWithRecoveryCode(wrong, testRecoveryMemberId), ErrRecoveryCopyKey)
		clock.advance(time.Second)
	}
	local.instance.Close()
	local = open()
	for range 2 {
		requireError(t, local.UnlockWithRecoveryCode(wrong, testRecoveryMemberId), ErrRecoveryCopyKey)
		clock.advance(time.Second)
	}
	requireError(t, local.UnlockWithRecoveryCode(words, testRecoveryMemberId), ErrSidecarPassLimited)
	requireState(t, local.instance, SidecarInstanceLost)
	// the pass has none left either
	requireError(t, local.instance.countPassAttemptWithLock(), ErrSidecarPassLimited)

	clock.advance(10*time.Minute - 5*time.Second)
	if err := local.UnlockWithRecoveryCode(words, testRecoveryMemberId); err != nil {
		t.Fatal(err)
	}
	requireRecoveryUnlockIdentity(t, local.instance, record)
	if attempts := local.instance.currentDocument().PassAttemptMillis; len(attempts) != 0 {
		t.Fatalf("the right code left %d tries", len(attempts))
	}
}

// If the count cannot reach the disk, the code is not tried.
func TestARecoveryCodeThatCannotBeCountedIsRefused(t *testing.T) {
	world := newCrashWorld(t)
	first := world.open(world.keyStore())
	if err := first.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	first.Close()
	clear(world.keyStoreItems)
	local := recoveryUnlockTestSidecar(world.open(world.keyStore()), record.NetworkId)
	defer local.instance.Close()
	world.dieAtNextStep()
	requireError(t, local.UnlockWithRecoveryCode(words, testRecoveryMemberId), errKilled)
	requireState(t, local.instance, SidecarInstanceLost)
}

// Stores a valid near-limit unlock wrap and rewraps the authenticated fixture roots at that generation.
func setRecoveryUnlockTestGeneration(t *testing.T, instance *SidecarInstance, networkId Id, generation uint64) {
	t.Helper()
	instance.operationLock.Lock()
	defer instance.operationLock.Unlock()

	unlockKey, err := instance.currentUnlockKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(unlockKey)
	wrap, err := instance.readKeychainWrap(networkId)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := instance.openRoots(wrap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, root := range roots {
			clear(root)
		}
	}()
	for i, root := range wrap.roots {
		rewrapped, err := wrapKeychainRoot(networkId, root.generation, roots[root.generation], generation, unlockKey, instance.random)
		if err != nil {
			t.Fatal(err)
		}
		wrap.roots[i] = *rewrapped
	}
	store, storeKey, err := newUnlockStoreWrap(unlockKey, generation, generation, instance.random)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(storeKey)
	item := unlockStoreItemName(instance.currentDocument().InstanceId, generation)
	if status := instance.keyStore.PutSecret(item, storeKey); status != SidecarKeyStoreOk {
		t.Fatalf("fixture store write returned %v", status)
	}
	if err := instance.writeWrapWithLock(keychainWrapPath(networkId), wrap.encode()); err != nil {
		t.Fatal(err)
	}
	unlock := &unlockWrap{generation: generation, store: store}
	if err := instance.writeWrapWithLock(unlockWrapPath, unlock.encode()); err != nil {
		t.Fatal(err)
	}
}

func TestUnlockWithRecoveryCodeRetriesAcrossCommitInterruptions(t *testing.T) {
	for _, test := range []struct {
		name       string
		generation uint64
	}{
		{name: "ordinary", generation: 1},
		{name: "last generation", generation: math.MaxUint64 - 1},
	} {
		requireRecoveryUnlockRetriesAcrossKills(t, test.name, test.generation)
	}
}

// One case of TestUnlockWithRecoveryCodeRetriesAcrossCommitInterruptions, named in each of its failures: a kill at any
// write of a recovery unlock from an unlock wrap at generation leaves either the loss, which a retry recovers, or the
// recorded sidecar opening normally.
func requireRecoveryUnlockRetriesAcrossKills(t *testing.T, name string, generation uint64) {
	world := newCrashWorld(t)
	first := world.open(world.keyStore())
	if err := first.Unlock(nil); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, first, testNetworkId, 0x10)
	if generation != 1 {
		setRecoveryUnlockTestGeneration(t, first, record.NetworkId, generation)
	}
	wrap, err := first.readKeychainWrap(record.NetworkId)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	first.Close()
	clear(world.keyStoreItems)
	world.reboot(false)

	forEachKill(t, world, func(world *crashWorld) error {
		instance := world.open(world.keyStore())
		defer instance.Close()
		return recoveryUnlockTestSidecar(instance, record.NetworkId).UnlockWithRecoveryCode(words, testRecoveryMemberId)
	}, func(world *crashWorld, trace []string, died bool) {
		instance := world.open(world.keyStore())
		if err := instance.Unlock(nil); errors.Is(err, ErrSidecarKeystoreLost) && died {
			if err := recoveryUnlockTestSidecar(instance, record.NetworkId).UnlockWithRecoveryCode(words, testRecoveryMemberId); err != nil {
				t.Fatalf("%s: the recovery retry after %q: %v", name, trace, err)
			}
		} else if err != nil {
			t.Fatalf("%s: the ordinary unlock after %q: %v", name, trace, err)
		}
		requireRecoveryUnlockIdentity(t, instance, record)
		next, err := instance.readKeychainWrap(record.NetworkId)
		if err != nil || !bytes.Equal(wrap.recovery, next.recovery) {
			t.Fatalf("%s: the recovery copy after %q: %v", name, trace, err)
		}
		if generation == math.MaxUint64-1 {
			unlock, err := instance.readUnlockWrap()
			if err != nil || unlock == nil || unlock.store == nil || unlock.generation != math.MaxUint64 ||
				unlock.store.generation != math.MaxUint64 || next.roots[0].unlockGeneration != math.MaxUint64 {
				t.Fatalf("%s: the final generation after %q: %v", name, trace, err)
			}
		}
		instance.Close()

		reopened := restartOpen(t, world, trace)
		defer reopened.Close()
		requireRecoveryUnlockIdentity(t, reopened, record)
	})
}

func TestUnlockWithRecoveryCodeSerializesConcurrentAttempts(t *testing.T) {
	backend := NewSidecarMemoryBackend()
	keyStore := newFakeKeyStore()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	record, words := recordRecoveryUnlockTestNetwork(t, instance, testNetworkId, 0x10)
	instance.Lock()
	keyStore.lose()
	local := recoveryUnlockTestSidecar(instance, record.NetworkId)
	start := make(chan struct{})
	results := make(chan error, 2)
	for range cap(results) {
		go func() {
			<-start
			results <- local.UnlockWithRecoveryCode(words, testRecoveryMemberId)
		}()
	}
	close(start)
	var answers []error
	deadline := time.After(5 * time.Second)
	for range cap(results) {
		select {
		case answer := <-results:
			answers = append(answers, answer)
		case <-deadline:
			t.Fatal("the recovery attempt did not finish")
		}
	}
	if !slices.Contains(answers, nil) || !slices.Contains(answers, ErrSidecarRecoveryUnlockUnavailable) {
		t.Fatal("concurrent recovery did not commit exactly once")
	}
	requireRecoveryUnlockIdentity(t, instance, record)
}
