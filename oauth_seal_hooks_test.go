//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The seal's hooks (§22.4; CONN-M13-01): testHookSecret at every seal and open of a value, and the keeper's barriers
// around each conditional write, which hold two devices between their reads and their writes as a fault schedule
// would.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"sync"
	"testing"
	"time"
)

// Every seal and open of a value reaches testHookSecret with the value, and each keeper write is between
// oauth_seal.write.before and .after, keyed by its repo's id.
func TestDeviceSealHooksAtEverySealOpenAndWrite(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	value := []byte("a token the privacy harness scans for")

	hookLock := sync.Mutex{}
	secretCount := 0
	barriers := []string{}
	SetTestHooks(&TestHooks{
		Secret: func(kind string, secret []byte) {
			hookLock.Lock()
			defer hookLock.Unlock()
			if kind == deviceSealSecretKind {
				if !bytes.Equal(secret, value) {
					t.Errorf("a hooked value %q", secret)
				}
				secretCount += 1
			}
		},
		Barrier: func(name string, key string) {
			hookLock.Lock()
			defer hookLock.Unlock()
			if name == "oauth_seal.write.before" || name == "oauth_seal.write.after" {
				barriers = append(barriers, name+" "+key)
			}
		},
	})
	defer SetTestHooks(nil)
	counts := func() (int, []string) {
		hookLock.Lock()
		defer hookLock.Unlock()
		return secretCount, slices.Clone(barriers)
	}

	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, value)
	if seals, _ := counts(); seals != 1 {
		t.Errorf("%d hooked values at the first seal", seals)
	}
	laptop.sync(repoId)
	desktop.sync(repoId)
	if _, err := laptop.open(repoId, 0); err != nil {
		t.Fatal(err)
	}
	// the desktop's open and its seal for the laptop, then the laptop's open
	seals, written := counts()
	if seals != 4 {
		t.Errorf("%d hooked values, want the seal, the answer's open and seal, and the laptop's open", seals)
	}
	want := []string{}
	for range 2 {
		want = append(want, "oauth_seal.write.before "+repoId.String(), "oauth_seal.write.after "+repoId.String())
	}
	if !slices.Equal(written, want) {
		t.Errorf("barriers %v", written)
	}
}

// Two devices held at oauth_seal.write.before, each between its read and its write, released one after the other: the
// second's write loses, it reads the first's and re-seals onto it, so neither entry is lost.
func TestDeviceSealConcurrentResealsKeepBothAtTheBarrier(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	value := []byte("the one token of every device")
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, value)
	laptop.sync(repoId)
	desktop.sync(repoId)
	desktopKey := desktop.newReaderKey()
	laptopKey := laptop.newReaderKey()

	// the first two arrivals wait, each for its own release, in the order they arrived
	arrived := make(chan int, 2)
	releases := []chan struct{}{make(chan struct{}), make(chan struct{})}
	barrierLock := sync.Mutex{}
	arrivals := 0
	SetTestHooks(&TestHooks{
		Barrier: func(name string, key string) {
			if name != "oauth_seal.write.before" || key != repoId.String() {
				return
			}
			index := func() int {
				barrierLock.Lock()
				defer barrierLock.Unlock()
				arrivals += 1
				return arrivals - 1
			}()
			if index < len(releases) {
				arrived <- index
				<-releases[index]
			}
		},
	})
	defer SetTestHooks(nil)
	type outcome struct {
		device Id
		result *DeviceSealRepoSync
		err    error
	}
	outcomes := make(chan outcome, 2)
	for _, device := range []*testDeviceSealDevice{desktop, laptop} {
		go func() {
			result, err := device.keeper.SyncRepo(context.Background(), repoId)
			outcomes <- outcome{device: device.id, result: result, err: err}
		}()
	}
	guard := time.After(time.Minute)
	for range 2 {
		select {
		case <-arrived:
		case <-guard:
			t.Fatal("the devices did not reach the barrier")
		}
	}
	conflicts := 0
	for index := range releases {
		close(releases[index])
		select {
		case done := <-outcomes:
			if done.err != nil || done.result.Resealed != 1 || !done.result.Wrote {
				t.Errorf("%s's sync: %+v %v", done.device, done.result, done.err)
			}
			conflicts += done.result.Conflicts
		case <-guard:
			t.Fatal("a sync did not end")
		}
	}
	if conflicts != 1 {
		t.Errorf("%d lost writes, want the second's one", conflicts)
	}
	secret := world.record(repoId).Secrets[0]
	if secret.Entry(desktop.id).ReaderKeySha256 != hex.EncodeToString(desktopKey.sha256) ||
		secret.Entry(laptop.id).ReaderKeySha256 != hex.EncodeToString(laptopKey.sha256) {
		t.Fatal("an entry was lost or not re-sealed")
	}
}
