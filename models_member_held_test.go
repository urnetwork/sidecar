//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// The settings that this device keeps for an agent of its own while its store is silent (DESIGN-COMPUTE 7.10).

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// A vault that can be away, answer wrongly, or say nothing at all.
type testHeldVault struct {
	*testMemberConfigVault
	err error
	// noted as a request of the read is refused, before it hangs
	refused error
	hang    bool
	slow    chan struct{}
	waiting chan struct{}
	count   int
}

func (self *testHeldVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	self.count += 1
	if self.hang {
		noteStoreAnswer(ctx, self.refused)
		self.waiting <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if self.slow != nil {
		self.waiting <- struct{}{}
		select {
		case <-self.slow:
		case <-ctx.Done():
		}
		// a reader that gave up while it waited gets nothing, though the answer came too
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if self.err != nil {
		return nil, self.err
	}
	return self.testMemberConfigVault.History(ctx, args)
}

type testHeldWorld struct {
	*testMemberConfigWorld
	vault   *testHeldVault
	files   SidecarStore
	storeId string
	newest  uint64
	clock   *harnessTestClock
}

func newTestHeldWorld(t *testing.T) *testHeldWorld {
	world := newTestMemberConfigWorld(t)
	instance, _, _ := enrolledInstance(t)
	return &testHeldWorld{testMemberConfigWorld: world, vault: &testHeldVault{testMemberConfigVault: world.vault, waiting: make(chan struct{}, 8)},
		files: storeOf(t, instance, testNetworkId, sidecarModelsComponentName), storeId: "https://evs.example", clock: newHarnessTestClock()}
}

// The store as a process of sidecarId that just started reads it.
func (self *testHeldWorld) process(t *testing.T, sidecarId Id) *MemberHarnessConfig {
	t.Helper()
	args := *self.storeOf(t, sidecarId).args
	args.Vault = func(repoId Id) MemberHarnessConfigVault { return self.vault }
	args.held = &memberHarnessConfigHeld{
		clock:        self.clock,
		store:        func() (SidecarStore, error) { return self.files, nil },
		storeId:      func() string { return self.storeId },
		newest:       func(ctx context.Context, repoId Id) (uint64, error) { return self.newest, nil },
		offlineAfter: self.settings.ConfigOfflineAfter, silence: &storeSilence{}, silenceTimeout: self.settings.ConfigSilenceTimeout,
		failed: func(err error) { t.Error("not kept:", err) },
	}
	store, err := NewMemberHarnessConfig(&args)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

const testHeldConfig = `{"version":1,"instructions":"Answer in Dutch.","models":{"allow":["llama-*"]}}`

func testHeldText(t *testing.T, read *MemberHarnessConfigRead) string {
	t.Helper()
	text, err := harnessInstructionsText(read, 8*1024)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// What a removed device left for the person to confirm stands in the copy as well, in this process and in the next: the strict values count offline
// too, never the loose ones, and what no read has reached yet waits for the person as it does online. A read that got further replaces the copy,
// though the file's newest version is the same.
func TestHarnessConfigHeldSaysWhatIsUnread(t *testing.T) {
	ctx := t.Context()
	for _, looseCount := range []int{1, 300} {
		world := newTestHeldWorld(t)
		world.vault.put(world.laptop, []byte(testMemberOwnSettings))
		world.vault.put(world.phone, []byte(testMemberStrictSettings))
		for range looseCount {
			world.vault.put(world.phone, []byte(testMemberLooseSettings))
		}
		world.vault.writer = world.laptop
		world.authority.consented[world.phone], world.authority.approvalCapable[world.phone] = false, false
		store := world.process(t, world.laptop)
		// the copy after each read of the vault, with what the read itself said
		check := func(label string, isAsked bool) {
			t.Helper()
			world.vault.err = nil
			// the look before found nobody there, and until this has passed the copy answers
			world.clock.Advance(world.settings.ConfigSilenceTimeout)
			fresh, err := store.ReadOnDevice(ctx)
			if err != nil || fresh.OnDevice || len(fresh.Unconfirmed) == 0 || fresh.isAsked("models", "allow") != isAsked {
				t.Fatalf("%d %s, from the vault: %+v %v", looseCount, label, fresh, err)
			}
			want, err := json.Marshal([]any{fresh.Source, fresh.Unconfirmed, fresh.PassedOverDevices, fresh.TimeMillis, fresh.OlderBelow})
			if err != nil {
				t.Fatal(err)
			}
			world.vault.err = ErrStorageHolderOffline
			for name, reader := range map[string]*MemberHarnessConfig{"this process": store, "the next one": world.process(t, world.laptop)} {
				read, err := reader.ReadOnDevice(ctx)
				if err != nil || !read.OnDevice || !bytes.Equal(read.Bytes(), fresh.Bytes()) || !bytes.Equal(read.fileBytes(), fresh.fileBytes()) {
					t.Fatalf("%d %s, in %s: %+v %v", looseCount, label, name, read, err)
				}
				if got, err := json.Marshal([]any{read.Source, read.Unconfirmed, read.PassedOverDevices, read.TimeMillis, read.OlderBelow}); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%d %s, in %s: %s %v, want %s", looseCount, label, name, got, err, want)
				}
				models := readHarnessModelsKey(read, world.settings, world.infer)
				if models.ToConfirm != isAsked || models.Unreadable != isAsked {
					t.Errorf("%d %s, in %s: models %+v", looseCount, label, name, models)
				}
				if !isAsked {
					world.wantStrict(t, name, models)
				}
			}
		}
		if looseCount == 300 {
			check("with versions unread", true)
		}
		check("read to the strict one", false)
	}
}

// The copy stands in for the vault only while the store is silent, in this process and in the next, and nothing else ever reads it.
func TestHarnessConfigHeldOnlyWhileSilent(t *testing.T) {
	ctx := t.Context()
	world := newTestHeldWorld(t)
	world.vault.err = ErrStorageHolderOffline
	if _, err := world.process(t, world.phone).ReadOnDevice(ctx); !errors.Is(err, ErrHarnessConfigNeverRead) {
		t.Fatal("a device that never read the settings started anyway:", err)
	}
	world.vault.err = nil
	world.vault.put(world.laptop, []byte(testHeldConfig))
	if read, err := world.process(t, world.phone).ReadOnDevice(ctx); err != nil || read.OnDevice || testHeldText(t, read) != "Answer in Dutch." {
		t.Fatal(read, err)
	}

	reader, err := world.files.Open(memberHarnessConfigCopyName)
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()

	world.vault.err = ErrStorageHolderOffline
	store := world.process(t, world.phone)
	read, err := store.ReadOnDevice(ctx)
	if err != nil || !read.OnDevice || testHeldText(t, read) != "Answer in Dutch." || read.Version != 1 || read.WriterSidecarId != world.laptop {
		t.Fatal(read, err)
	}
	if read, err := store.Read(ctx); err == nil {
		t.Fatal("a reader that needs the vault got the copy:", read)
	}
	if _, err := store.Update(ctx, testMemberConfigConfirmed, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		t.Error("a change on top of the copy")
		return nil, nil
	}); err == nil {
		t.Error("a change was written without the vault")
	}

	for name, answer := range map[string]error{
		"revoked":       ErrEvsUnauthorized,
		"forbidden":     &EvsError{Status: 403},
		"unavailable":   &EvsError{Status: 503},
		"a certificate": &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
		"a false entry": ErrEvsEntryRefused,
		"an old head":   ErrEvsChainBroken,
	} {
		world.vault.err = answer
		if read, err := world.process(t, world.phone).ReadOnDevice(ctx); !errors.Is(err, answer) || read != nil {
			t.Errorf("%s: the copy was used: %v %v", name, read, err)
		}
	}
}

// A restore of an agent's edits needs no network (DESIGN 16.7): the copy decides for it also where the store's front says that the store is
// down, at once or for as long as it is asked. An answer of the store's own, and a connection that isn't safe, decide against it. What it
// goes on with, a start does not.
func TestHarnessConfigHeldServesARestoreWhileTheStoreIsAway(t *testing.T) {
	ctx := t.Context()
	world := newTestHeldWorld(t)
	world.vault.err = &EvsError{Status: 503}
	if read, err := world.process(t, world.phone).ReadStoreAway(ctx); err == nil {
		t.Fatal("a device that never read the settings went on anyway:", read)
	}
	world.vault.err = nil
	world.vault.put(world.laptop, []byte(testHeldConfig))
	if read, err := world.process(t, world.phone).ReadStoreAway(ctx); err != nil || read.OnDevice {
		t.Fatal(read, err)
	}

	for name, answer := range map[string]error{
		"no holder":   ErrStorageHolderOffline,
		"unavailable": &EvsError{Status: 503},
		"bad gateway": &EvsError{Status: 502},
	} {
		world.vault.err = answer
		store := world.process(t, world.phone)
		if read, err := store.ReadStoreAway(ctx); err != nil || !read.OnDevice || testHeldText(t, read) != "Answer in Dutch." {
			t.Errorf("%s: the copy did not serve: %v %v", name, read, err)
		}
		if _, answered := answer.(*EvsError); !answered {
			continue
		}
		if read, err := store.ReadOnDevice(ctx); !errors.Is(err, answer) || read != nil {
			t.Errorf("%s: a start used the copy after a restore did: %v %v", name, read, err)
		}
	}
	for name, answer := range map[string]error{
		"revoked":       ErrEvsUnauthorized,
		"forbidden":     &EvsError{Status: 403},
		"too many":      &EvsError{Status: 429},
		"a certificate": &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
		"a false entry": ErrEvsEntryRefused,
		"an old head":   ErrEvsChainBroken,
	} {
		world.vault.err = answer
		if read, err := world.process(t, world.phone).ReadStoreAway(ctx); !errors.Is(err, answer) || read != nil {
			t.Errorf("%s: the copy was used: %v %v", name, read, err)
		}
	}

	// the read asks again after each refusal, until its time is up
	world.vault.err, world.vault.hang = nil, true
	for _, test := range []struct {
		refused  error
		isServed bool
	}{{refused: &EvsError{Status: 503}, isServed: true}, {refused: &EvsError{Status: 403}, isServed: false}} {
		world.vault.refused = test.refused
		store := world.process(t, world.phone)
		served := make(chan bool, 1)
		go func() {
			read, err := store.ReadStoreAway(ctx)
			served <- err == nil && read.OnDevice
		}()
		<-world.vault.waiting
		world.clock.Advance(world.settings.ConfigOfflineAfter)
		if isServed := <-served; isServed != test.isServed {
			t.Errorf("after %v until its time was up, the copy served: %t", test.refused, isServed)
		}
	}
}

// What the copy is bound to: the member, the vault, the store, the newest version this device knows of, and a writer who still counts.
func TestHarnessConfigHeldIsBound(t *testing.T) {
	ctx := t.Context()
	for name, change := range map[string]func(world *testHeldWorld){
		"nothing":           func(world *testHeldWorld) {},
		"a newer version":   func(world *testHeldWorld) { world.newest = 3 },
		"another store":     func(world *testHeldWorld) { world.storeId = "holder:another" },
		"another vault":     func(world *testHeldWorld) { world.authority.vaults[world.member] = testConfigId("another vault") },
		"a writer who left": func(world *testHeldWorld) { world.authority.consented[world.laptop] = false },
		"another member": func(world *testHeldWorld) {
			other := testConfigId("another")
			world.authority.members[world.phone], world.authority.vaults[other] = other, world.vaultId
		},
		"a file cut in half": func(world *testHeldWorld) {
			writeHeldTestFile(world, func(data []byte) []byte { return data[:len(data)/2] })
		},
		"another format": func(world *testHeldWorld) {
			writeHeldTestFile(world, func(data []byte) []byte { return bytes.Replace(data, []byte(`"format":1`), []byte(`"format":2`), 1) })
		},
	} {
		world := newTestHeldWorld(t)
		world.vault.put(world.laptop, []byte(testHeldConfig))
		world.vault.put(world.laptop, []byte(testHeldConfig))
		if _, err := world.process(t, world.phone).ReadOnDevice(ctx); err != nil {
			t.Fatal(name, err)
		}
		world.newest = 2
		world.vault.err = ErrStorageHolderOffline
		change(world)
		read, err := world.process(t, world.phone).ReadOnDevice(ctx)
		if name == "nothing" {
			if err != nil || !read.OnDevice || read.Version != 2 {
				t.Error(name, read, err)
			}
		} else if !errors.Is(err, ErrHarnessConfigNeverRead) || read != nil {
			t.Errorf("%s: the copy was used: %v %v", name, read, err)
		}
	}
}

func writeHeldTestFile(world *testHeldWorld, change func(data []byte) []byte) {
	reader, err := world.files.Open(memberHarnessConfigCopyName)
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(reader)
	reader.Close()
	if err != nil || !strings.Contains(string(data), `"format":1`) {
		panic("not the file this test knows")
	}
	if err := putStoreFile(world.files, memberHarnessConfigCopyName, change(data)); err != nil {
		panic(err)
	}
}

// No file, and a file that doesn't read, are kept as what they are: the first allows every local model, the second none.
func TestHarnessConfigHeldKeepsWhatWasRead(t *testing.T) {
	ctx := t.Context()
	world := newTestHeldWorld(t)
	step := func(want MemberHarnessConfigSource, version uint64) {
		t.Helper()
		world.vault.err = nil
		if _, err := world.process(t, world.phone).ReadOnDevice(ctx); err != nil {
			t.Fatal(err)
		}
		world.vault.err = ErrStorageHolderOffline
		read, err := world.process(t, world.phone).ReadOnDevice(ctx)
		if err != nil || !read.OnDevice || read.Source != want || read.Version != version {
			t.Fatalf("%+v %v, want %v at %d", read, err, want, version)
		}
		key := readHarnessModelsKey(read, world.settings, world.infer)
		if key.Unreadable != (want == MemberHarnessConfigSourceUnreadable) {
			t.Fatal("the models key", key)
		}
	}
	step(MemberHarnessConfigSourceMissing, 0)
	world.vault.put(world.laptop, []byte("not a config"))
	step(MemberHarnessConfigSourceUnreadable, 1)
	world.vault.put(world.laptop, []byte(testHeldConfig))
	step(MemberHarnessConfigSourceFile, 2)
	// the device's own change is kept without another read
	world.vault.err = nil
	if _, err := world.process(t, world.phone).Update(ctx, testMemberConfigConfirmed, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{{Path: []string{harnessInstructionsKey}, Value: json.RawMessage(`"Answer in French."`)}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	world.vault.err = ErrStorageHolderOffline
	if read, err := world.process(t, world.phone).ReadOnDevice(ctx); err != nil || testHeldText(t, read) != "Answer in French." || read.Version != 3 {
		t.Fatal(read, err)
	}
}

// One wait for a silent store, then none until it is asked again.
func TestHarnessConfigHeldWaitsOnce(t *testing.T) {
	ctx := t.Context()
	world := newTestHeldWorld(t)
	world.vault.put(world.laptop, []byte(testHeldConfig))
	store := world.process(t, world.phone)
	if _, err := store.ReadOnDevice(ctx); err != nil {
		t.Fatal(err)
	}
	world.vault.hang = true
	answer := make(chan error, 1)
	go func() {
		read, err := store.ReadOnDevice(ctx)
		if err == nil && !read.OnDevice {
			err = errors.New("not the copy")
		}
		answer <- err
	}()
	<-world.vault.waiting
	world.clock.Advance(world.settings.ConfigOfflineAfter - time.Millisecond)
	select {
	case err := <-answer:
		t.Fatal("before its time:", err)
	default:
	}
	world.clock.Advance(time.Millisecond)
	if err := <-answer; err != nil {
		t.Fatal(err)
	}
	asked := world.vault.count
	for range 3 {
		if read, err := store.ReadOnDevice(ctx); err != nil || !read.OnDevice {
			t.Fatal(read, err)
		}
	}
	if world.vault.count != asked {
		t.Fatal("a later step waited again")
	}
	world.vault.hang = false
	world.clock.Advance(world.settings.ConfigSilenceTimeout)
	if read, err := store.ReadOnDevice(ctx); err != nil || read.OnDevice {
		t.Fatal("the store wasn't asked again:", read, err)
	}
}

// With no copy to go on with, a slow store is waited for, however long it takes.
func TestHarnessConfigHeldFirstReadIsWaitedFor(t *testing.T) {
	world := newTestHeldWorld(t)
	world.vault.put(world.laptop, []byte(testHeldConfig))
	store := world.process(t, world.phone)
	world.vault.slow = make(chan struct{})
	answer := make(chan error, 1)
	go func() {
		read, err := store.ReadOnDevice(t.Context())
		if err == nil && read.OnDevice {
			err = errors.New("a copy that nobody had read")
		}
		answer <- err
	}()
	<-world.vault.waiting
	world.clock.Advance(time.Minute)
	close(world.vault.slow)
	if err := <-answer; err != nil {
		t.Fatal("it wasn't waited for:", err)
	}
}

// Sealed, and in the directory that signing out and leaving remove with everything else of the network.
func TestHarnessConfigHeldIsSealedInTheNetwork(t *testing.T) {
	backend := NewSidecarMemoryBackend()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	world := newTestHeldWorld(t)
	world.files = storeOf(t, instance, testNetworkId, sidecarModelsComponentName)
	world.vault.put(world.laptop, []byte(testHeldConfig))
	if _, err := world.process(t, world.phone).ReadOnDevice(t.Context()); err != nil {
		t.Fatal(err)
	}
	found := false
	files := backend.(*memoryStoreBackend)
	files.stateLock.Lock()
	defer files.stateLock.Unlock()
	for name, data := range files.pathContents {
		if bytes.Contains(data, []byte("Dutch")) || bytes.Contains(data, []byte("instructions")) {
			t.Errorf("%s holds the settings in clear", name)
		}
		found = found || strings.HasPrefix(name, "net/"+testNetworkId.String()+"/"+sidecarModelsComponentName+"/")
	}
	if !found {
		t.Fatal("the copy isn't in the network's own directory")
	}
}
