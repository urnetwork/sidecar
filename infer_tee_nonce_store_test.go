//go:build !ios_extension && !sidecar_http && !js

// The device's durable record of spent provider nonces (infer_tee_nonce_store.go), on an enrolled test network's
// sealed store over a memory medium: a nonce spends once, across a restart of the instance too; a record lapses at its
// call's deadline; the bound ends capacity with the first lapse as the retry time; and a store that does not read or
// write refuses every spend.

package sidecar

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// A test network's store for the record, on a fresh enrolled instance.
func testInferTeeNonceSidecarStore(t *testing.T) SidecarStore {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	return storeOf(t, instance, testNetworkId, inferTeeNonceStoreClass)
}

// A record over store with settings, nil for the defaults.
func testInferTeeNonceStore(t *testing.T, settings *InferTeeSettings, store SidecarStore) *inferTeeNonceStore {
	t.Helper()
	nonces, err := newInferTeeNonceStore(&inferTeeNonceStoreArgs{
		Settings: settings,
		Store:    func() (SidecarStore, error) { return store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return nonces
}

// A use of nonce on the synthetic provider's instance, its call's deadline at expires.
func testInferTeeNonceUse(instanceId string, nonce string, expires time.Time) *inferTeeNonceUse {
	return &inferTeeNonceUse{Provider: "teeone", InstanceId: instanceId, Nonce: nonce, Expires: expires}
}

// Fails unless err is a refusal of class whose call error has code.
func testInferTeeRefusalOf(t *testing.T, err error, class SupportLogTeeRefusal, code InferErrorCode) *InferError {
	t.Helper()
	var refusal *inferTeeRefusal
	var inferError *InferError
	if !errors.As(err, &refusal) || refusal.class != class || !errors.As(err, &inferError) || inferError.Code != code {
		t.Fatalf("want a %v refusal with %s, got %v", class, code, err)
	}
	return inferError
}

// A nonce spends once: a second spend refuses as prepare's, so does the same nonce after the instance restarts on the
// same medium, and another nonce or the same nonce of another instance or provider spends.
func TestInferTeeNonceStoreSpendsANonceOnceAcrossRestart(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, inferTeeNonceStoreClass)
	nonces := testInferTeeNonceStore(t, nil, store)
	expires := testAttestNow.Add(5 * time.Minute)
	if err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow); err != nil {
		t.Fatal(err)
	}
	err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow.Add(time.Second))
	testInferTeeRefusalOf(t, err, SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)

	instance.Close()
	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	restarted := testInferTeeNonceStore(t, nil, storeOf(t, reopened, testNetworkId, inferTeeNonceStoreClass))
	err = restarted.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires.Add(time.Hour)), testAttestNow.Add(2*time.Second))
	testInferTeeRefusalOf(t, err, SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
	for _, use := range []*inferTeeNonceUse{
		testInferTeeNonceUse("instance-a1", "nonce-2", expires),
		testInferTeeNonceUse("instance-a2", "nonce-1", expires),
		{Provider: "teetwo", InstanceId: "instance-a1", Nonce: "nonce-1", Expires: expires},
	} {
		if err := restarted.Consume(use, testAttestNow.Add(3*time.Second)); err != nil {
			t.Fatalf("%+v: %v", use, err)
		}
	}
}

// A record lapses at its call's deadline: the device seals under no nonce past it, so a spend at or after it refuses as
// expired, and a later prepare's claim of the same nonce is no longer the record's to refuse (the broker's and the
// provider's own one-use rules hold it).
func TestInferTeeNonceStoreDropsARecordAtItsDeadline(t *testing.T) {
	store := testInferTeeNonceSidecarStore(t)
	nonces := testInferTeeNonceStore(t, nil, store)
	expires := testAttestNow.Add(time.Minute)
	if err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow); err != nil {
		t.Fatal(err)
	}
	err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-2", expires), expires)
	testInferTeeRefusalOf(t, err, SupportLogTeeRefusalExpired, InferErrorTeeUnverified)
	err = nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires.Add(time.Minute)), expires.Add(-time.Millisecond))
	testInferTeeRefusalOf(t, err, SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
	if err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires.Add(time.Minute)), expires); err != nil {
		t.Fatalf("a lapsed record still held its nonce: %v", err)
	}
	data, err := readStoreFile(store, inferTeeNonceStoreFileName)
	if err != nil || len(data) != inferTeeNonceStoreHeaderByteCount+inferTeeNonceStoreRecordByteCount {
		t.Fatalf("the record kept %d bytes (%v), want only the current spend", len(data), err)
	}
}

// Past NonceRecordMaxCount current records a spend ends capacity, retrying at the first record's lapse, and spends again
// once one lapses.
func TestInferTeeNonceStoreEndsCapacityAtItsBound(t *testing.T) {
	settings := DefaultInferTeeSettings()
	settings.NonceRecordMaxCount = 2
	nonces := testInferTeeNonceStore(t, settings, testInferTeeNonceSidecarStore(t))
	first := testAttestNow.Add(time.Minute)
	second := testAttestNow.Add(2 * time.Minute)
	if err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", second), testAttestNow); err != nil {
		t.Fatal(err)
	}
	if err := nonces.Consume(testInferTeeNonceUse("instance-a2", "nonce-2", first), testAttestNow); err != nil {
		t.Fatal(err)
	}
	refused := testInferTeeRefusalOf(t, nonces.Consume(testInferTeeNonceUse("instance-a3", "nonce-3", second), testAttestNow),
		SupportLogTeeRefusalDeviceFailed, InferErrorCapacity)
	if refused.RetryAtMs != first.UnixMilli() {
		t.Fatalf("capacity retries at %d, want the first lapse %d", refused.RetryAtMs, first.UnixMilli())
	}
	if err := nonces.Consume(testInferTeeNonceUse("instance-a3", "nonce-3", second), first); err != nil {
		t.Fatalf("a spend after a lapse: %v", err)
	}
}

// A file that does not read as the format refuses every spend, records nothing, and is left as it was.
func TestInferTeeNonceStoreRefusesAFileThatDoesNotRead(t *testing.T) {
	expires := testAttestNow.Add(time.Minute)
	valid := testInferTeeNonceRecordFile(t, 1)
	for _, test := range []struct {
		name string
		file []byte
	}{
		{name: "empty", file: []byte{}},
		{name: "short header", file: valid[:3]},
		{name: "another version", file: append([]byte{0, 2}, valid[2:]...)},
		{name: "a record cut short", file: valid[:len(valid)-1]},
		{name: "bytes past its records", file: append(append([]byte{}, valid...), 0)},
		{name: "a count past its records", file: append([]byte{0, 1, 0, 0, 0, 2}, valid[inferTeeNonceStoreHeaderByteCount:]...)},
	} {
		store := testInferTeeNonceSidecarStore(t)
		writeStoreFile(t, store, inferTeeNonceStoreFileName, test.file)
		nonces := testInferTeeNonceStore(t, nil, store)
		err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow)
		testInferTeeRefusalOf(t, err, SupportLogTeeRefusalDeviceFailed, InferErrorTeeUnverified)
		if data, err := readStoreFile(store, inferTeeNonceStoreFileName); err != nil || string(data) != string(test.file) {
			t.Fatalf("%s: a refused spend changed the file (%v)", test.name, err)
		}
	}
}

// A record file holding count records, as the store writes it.
func testInferTeeNonceRecordFile(t *testing.T, count int) []byte {
	t.Helper()
	store := testInferTeeNonceSidecarStore(t)
	nonces := testInferTeeNonceStore(t, nil, store)
	for i := range count {
		if err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-"+string(rune('a'+i)), testAttestNow.Add(time.Hour)), testAttestNow); err != nil {
			t.Fatal(err)
		}
	}
	data, err := readStoreFile(store, inferTeeNonceStoreFileName)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A store the record cannot reach, or a network's that is locked, refuses the spend; a use that names no nonce or whose
// deadline has passed refuses before the store is read.
func TestInferTeeNonceStoreRefusesWithoutAUsableStore(t *testing.T) {
	expires := testAttestNow.Add(time.Minute)
	unreachable, err := newInferTeeNonceStore(&inferTeeNonceStoreArgs{
		Store: func() (SidecarStore, error) { return nil, errors.New("planted store failure") },
	})
	if err != nil {
		t.Fatal(err)
	}
	testInferTeeRefusalOf(t, unreachable.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow),
		SupportLogTeeRefusalDeviceFailed, InferErrorTeeUnverified)
	locked := newSidecarInferTeeNonceStore(testComputeSidecar(), DefaultInferSettings())
	testInferTeeRefusalOf(t, locked.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow),
		SupportLogTeeRefusalDeviceFailed, InferErrorTeeUnverified)

	nonces := testInferTeeNonceStore(t, nil, testInferTeeNonceSidecarStore(t))
	for _, use := range []*inferTeeNonceUse{
		nil,
		testInferTeeNonceUse("instance-a1", "", expires),
		testInferTeeNonceUse("", "nonce-1", expires),
		{InstanceId: "instance-a1", Nonce: "nonce-1", Expires: expires},
		testInferTeeNonceUse("instance-a1", "nonce-1", time.Time{}),
	} {
		testInferTeeRefusalOf(t, nonces.Consume(use, testAttestNow), SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
	}
	if _, err := newInferTeeNonceStore(&inferTeeNonceStoreArgs{}); err == nil {
		t.Fatal("a record built with no store")
	}
}

// Callers spending one nonce at once: exactly one spends it, whatever the order.
func TestInferTeeNonceStoreSpendsOneNonceOnceAmongCallers(t *testing.T) {
	nonces := testInferTeeNonceStore(t, nil, testInferTeeNonceSidecarStore(t))
	use := testInferTeeNonceUse("instance-a1", "nonce-1", testAttestNow.Add(time.Minute))
	const callerCount = 8
	start := make(chan struct{})
	results := make(chan error, callerCount)
	var callers sync.WaitGroup
	for range callerCount {
		callers.Add(1)
		go func() {
			defer callers.Done()
			<-start
			results <- nonces.Consume(use, testAttestNow)
		}()
	}
	close(start)
	callers.Wait()
	close(results)
	spent := 0
	for err := range results {
		if err == nil {
			spent += 1
		} else {
			testInferTeeRefusalOf(t, err, SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
		}
	}
	if spent != 1 {
		t.Fatalf("%d callers spent one nonce", spent)
	}
}

// A Sidecar's record lives in its network's store, found at each spend: a Sidecar before enrollment refuses, and once
// its network is known the record spends there, where a second Sidecar on the same instance finds it spent.
func TestInferTeeNonceStoreLivesInTheSidecarsNetworkStore(t *testing.T) {
	expires := testAttestNow.Add(time.Minute)
	sidecar := testComputeSidecar()
	nonces := newSidecarInferTeeNonceStore(sidecar, DefaultInferSettings())
	testInferTeeRefusalOf(t, nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow),
		SupportLogTeeRefusalDeviceFailed, InferErrorTeeUnverified)

	instance, _, _ := enrolledInstance(t)
	networkId := testNetworkId
	sidecar.instance, sidecar.networkId = instance, &networkId
	if err := nonces.Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow); err != nil {
		t.Fatal(err)
	}
	if _, err := readStoreFile(storeOf(t, instance, testNetworkId, inferTeeNonceStoreClass), inferTeeNonceStoreFileName); err != nil {
		t.Fatalf("the record is not in the network's store: %v", err)
	}
	other := testComputeSidecar()
	other.instance, other.networkId = instance, &networkId
	err := newSidecarInferTeeNonceStore(other, DefaultInferSettings()).Consume(testInferTeeNonceUse("instance-a1", "nonce-1", expires), testAttestNow)
	testInferTeeRefusalOf(t, err, SupportLogTeeRefusalPrepare, InferErrorTeeUnverified)
}
