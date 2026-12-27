//go:build !ios_extension && !sidecar_http

// A device's ask for its entries and the keeper that answers it (DESIGN-COMPUTE §25.6; CONN-M13-01): an ask sealed at
// the next sync of a device that holds the value, an unconsented one refused, two devices re-sealing at once losing
// neither entry, what is dropped and when, and a read_only device writing nothing. On oauth_seal_test.go's world.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device with no entry asks at its sync; a device that holds the value seals it one at its next and removes the
// answered ask; the asker then opens the value, and no sync writes where nothing is to be done.
func TestDeviceSealAskSealedAtNextSync(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	value := []byte("a refresh token of the desktop client")
	desktop.save(repoId, "desktop-client.apps.example", DeviceSealPlatformDesktop, value)

	writes := world.writes()
	if result := desktop.sync(repoId); result.Wrote || len(result.Sealed) != 0 {
		t.Errorf("a sync with nothing asked: %+v", result)
	}
	if _, err := laptop.open(repoId, 0); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Fatalf("the new laptop opened: %v", err)
	}
	if result := laptop.sync(repoId); !result.Asked || !result.Wrote {
		t.Fatalf("the laptop's sync: %+v", result)
	}
	ask := world.ask(repoId, laptop.id)
	if ask == nil || ask.SidecarId != laptop.id || ask.Platform != DeviceSealPlatformDesktop ||
		ask.ReaderKeySha256 != hex.EncodeToString(laptop.newestKey().sha256) {
		t.Fatalf("the laptop's ask %+v", ask)
	}
	// asking again changes nothing while the ask stands
	if result := laptop.sync(repoId); result.Asked || result.Wrote {
		t.Errorf("the laptop asked twice: %+v", result)
	}

	result := desktop.sync(repoId)
	if !slices.Equal(result.Sealed, []Id{laptop.id}) || result.AsksRemoved != 1 || !result.Wrote {
		t.Fatalf("the desktop's next sync: %+v", result)
	}
	if world.ask(repoId, laptop.id) != nil {
		t.Error("the answered ask is left")
	}
	if opened, err := laptop.open(repoId, 0); err != nil || !bytes.Equal(opened, value) {
		t.Fatalf("the laptop opened %q: %v", opened, err)
	}
	if result := laptop.sync(repoId); result.Wrote || result.Asked {
		t.Errorf("the laptop's sync once sealed: %+v", result)
	}
	if world.writes() != writes+2 {
		t.Errorf("%d writes, want the ask and the answer", world.writes()-writes)
	}
}

// An ask of a device no longer consented, or of another member's device, seals nothing and is removed; a device whose
// consent is withdrawn loses its entry at the next seal of the value.
func TestDeviceSealUnconsentedAskRefused(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	ctx := context.Background()
	member, otherMember := NewId(), NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	stranger := world.device(&testDeviceSealDeviceArgs{member: &otherMember, consented: true})
	repoId := world.newRepo(member)
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, []byte("the one token of every device"))

	// the laptop asks while consented, and its consent is withdrawn before any device answers
	laptop.sync(repoId)
	world.withdraw(member, laptop.id)
	world.plantAsk(repoId, stranger)
	result := desktop.sync(repoId)
	if len(result.Sealed) != 0 || result.AsksRemoved != 2 {
		t.Fatalf("the unconsented asks: %+v", result)
	}
	record := world.record(repoId)
	if record.Secrets[0].Entry(laptop.id) != nil || record.Secrets[0].Entry(stranger.id) != nil {
		t.Fatal("an entry sealed to a device that is not consented")
	}
	if world.ask(repoId, laptop.id) != nil || world.ask(repoId, stranger.id) != nil {
		t.Error("an unconsented ask is left")
	}
	if _, err := laptop.open(repoId, 0); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("a device no longer consented opened: %v", err)
	}

	// a consented phone's entry goes once its consent is withdrawn and the value is sealed anew
	phone.sync(repoId)
	desktop.sync(repoId)
	if world.record(repoId).Secrets[0].Entry(phone.id) == nil {
		t.Fatal("the phone holds no entry")
	}
	world.withdraw(member, phone.id)
	record = world.record(repoId)
	if err := record.Secrets[0].Seal(ctx, desktop.sealer, repoId, []byte("the next token of every device")); err != nil {
		t.Fatal(err)
	}
	if holders := record.Secrets[0].Holders(); !slices.Equal(holders, []Id{desktop.id}) {
		t.Errorf("the new value sealed for %v", holders)
	}
}

// An ask is its device's own word only where its push is the device's: one another consented device wrote in its name
// seals nothing and is removed; the device it names, finding such an ask at its path, writes its own over it, which a
// holder answers; and once it needs no entry it removes one written in its name.
func TestDeviceSealAskOfAnotherWriterRemoved(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformIos})
	repoId := world.newRepo(member)
	value := []byte("a refresh token of the desktop client")
	desktop.save(repoId, "desktop-client.apps.example", DeviceSealPlatformDesktop, value)

	// the phone writes a whole ask in the laptop's name, its platform and newest key: the desktop seals nothing for it
	world.plantAskAs(repoId, laptop, phone.id)
	if result := desktop.sync(repoId); len(result.Sealed) != 0 || result.AsksRemoved != 1 {
		t.Fatalf("an ask another device wrote: %+v", result)
	}
	if world.record(repoId).Secrets[0].Entry(laptop.id) != nil || world.ask(repoId, laptop.id) != nil {
		t.Fatal("an entry sealed for an ask the laptop never wrote, or the ask left")
	}

	// the laptop writes its own over one in its name, and the desktop answers that
	world.plantAskAs(repoId, laptop, phone.id)
	if result := laptop.sync(repoId); !result.Asked || !result.Wrote {
		t.Fatalf("the laptop's sync over an ask it did not write: %+v", result)
	}
	if signer := world.signer(repoId, DeviceSealAskPath(laptop.id)); signer != laptop.id {
		t.Fatalf("the laptop's ask was written by %s", signer)
	}
	if result := desktop.sync(repoId); !slices.Equal(result.Sealed, []Id{laptop.id}) || result.AsksRemoved != 1 {
		t.Fatalf("the desktop's answer: %+v", result)
	}
	if opened, err := laptop.open(repoId, 0); err != nil || !bytes.Equal(opened, value) {
		t.Fatalf("the laptop opened %q: %v", opened, err)
	}

	// once sealed, the laptop removes an ask another device writes in its name, and asks nothing
	world.plantAskAs(repoId, laptop, phone.id)
	if result := laptop.sync(repoId); result.Asked || result.AsksRemoved != 1 {
		t.Errorf("the laptop's sync once sealed, over an ask it did not write: %+v", result)
	}
	if world.ask(repoId, laptop.id) != nil {
		t.Error("an ask another device wrote is left")
	}
}

// Two devices re-sealing their own entries at once, each held between its read and its write: the second's write
// loses, it reads the first's and re-seals onto it, so neither entry is lost.
func TestDeviceSealConcurrentResealsKeepBoth(t *testing.T) {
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

	// each device's first write waits at the barrier until both have read, then goes when the test releases it
	arrived := make(chan Id, 2)
	releases := map[Id]chan struct{}{desktop.id: make(chan struct{}), laptop.id: make(chan struct{})}
	held := map[Id]bool{}
	heldLock := sync.Mutex{}
	world.beforeWrite = func(repoId Id, writer Id) {
		first := func() bool {
			heldLock.Lock()
			defer heldLock.Unlock()
			if held[writer] {
				return false
			}
			held[writer] = true
			return true
		}()
		if first {
			arrived <- writer
			<-releases[writer]
		}
	}
	type outcome struct {
		result *DeviceSealRepoSync
		err    error
	}
	outcomes := map[Id]chan outcome{desktop.id: make(chan outcome, 1), laptop.id: make(chan outcome, 1)}
	for _, device := range []*testDeviceSealDevice{desktop, laptop} {
		go func() {
			result, err := device.keeper.SyncRepo(context.Background(), repoId)
			outcomes[device.id] <- outcome{result: result, err: err}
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
	close(releases[desktop.id])
	var desktopOutcome, laptopOutcome outcome
	select {
	case desktopOutcome = <-outcomes[desktop.id]:
	case <-guard:
		t.Fatal("the desktop's sync did not end")
	}
	close(releases[laptop.id])
	select {
	case laptopOutcome = <-outcomes[laptop.id]:
	case <-guard:
		t.Fatal("the laptop's sync did not end")
	}
	if desktopOutcome.err != nil || desktopOutcome.result.Conflicts != 0 || desktopOutcome.result.Resealed != 1 {
		t.Errorf("the desktop's sync: %+v %v", desktopOutcome.result, desktopOutcome.err)
	}
	if laptopOutcome.err != nil || laptopOutcome.result.Conflicts != 1 || laptopOutcome.result.Resealed != 1 || !laptopOutcome.result.Wrote {
		t.Errorf("the laptop's sync: %+v %v", laptopOutcome.result, laptopOutcome.err)
	}
	secret := world.record(repoId).Secrets[0]
	if secret.Entry(desktop.id).ReaderKeySha256 != hex.EncodeToString(desktopKey.sha256) ||
		secret.Entry(laptop.id).ReaderKeySha256 != hex.EncodeToString(laptopKey.sha256) {
		t.Fatal("an entry was lost or not re-sealed")
	}
	world.beforeWrite = nil
	for _, device := range []*testDeviceSealDevice{desktop, laptop} {
		if opened, err := device.open(repoId, 0); err != nil || !bytes.Equal(opened, value) {
			t.Errorf("%s opened %q: %v", device.id, opened, err)
		}
	}
}

// The entry of a device no longer consented goes with the repo's next write, whoever makes it, and never makes one of
// its own; an entry of a consented device stays however old its key, since its device keeps the key's private half
// while the entry is sealed to it, and still opens there.
func TestDeviceSealUnconsentedEntriesDropped(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	phone := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	tablet := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	value := []byte("the one token of every device")
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, value)
	laptop.sync(repoId)
	phone.sync(repoId)
	desktop.sync(repoId)

	// the laptop's entry reads as sealed to a key that lapsed long ago, and the phone is no longer consented
	record := world.record(repoId)
	record.Secrets[0].Entry(laptop.id).ReaderKeyNotAfterMs = world.clock.Now().Add(-90 * 24 * time.Hour).UnixMilli()
	world.putRecord(repoId, record)
	world.withdraw(member, phone.id)
	writes := world.writes()
	if result := desktop.sync(repoId); result.Wrote {
		t.Errorf("a drop alone wrote: %+v", result)
	}
	if world.writes() != writes || world.record(repoId).Secrets[0].Entry(phone.id) == nil {
		t.Fatal("the drop did not wait for the repo's next write")
	}

	// the tablet's ask makes the next write, and the phone's drop rides on it
	if result := tablet.sync(repoId); !result.Asked || result.Dropped != 1 {
		t.Fatalf("the tablet's ask: %+v", result)
	}
	if holders := world.record(repoId).Secrets[0].Holders(); slices.Contains(holders, phone.id) || !slices.Contains(holders, laptop.id) {
		t.Fatalf("the holders after the ask: %v", holders)
	}
	if result := desktop.sync(repoId); !slices.Equal(result.Sealed, []Id{tablet.id}) || result.Dropped != 0 {
		t.Fatalf("the desktop's answer: %+v", result)
	}
	holders := world.record(repoId).Secrets[0].Holders()
	if len(holders) != 3 || !slices.Contains(holders, desktop.id) || !slices.Contains(holders, laptop.id) || !slices.Contains(holders, tablet.id) {
		t.Errorf("the holders after the answer: %v", holders)
	}
	if opened, err := laptop.open(repoId, 0); err != nil || !bytes.Equal(opened, value) {
		t.Errorf("the laptop's old entry opened %q: %v", opened, err)
	}
}

// A read_only device writes nothing, neither an ask nor a re-seal, and opens only what is sealed to it.
func TestDeviceSealReadOnlyWritesNothing(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	viewer := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true})
	repoId := world.newRepo(member)
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, []byte("the one token of every device"))
	writes := world.writes()
	if result := viewer.sync(repoId); result.Wrote || result.Asked {
		t.Errorf("the read_only device's sync: %+v", result)
	}
	if world.writes() != writes || world.ask(repoId, viewer.id) != nil {
		t.Error("the read_only device wrote")
	}
	if _, err := viewer.open(repoId, 0); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Errorf("the read_only device opened: %v", err)
	}
}

// The loop syncs at its start and when poked, and ends with its ctx.
func TestDeviceSealKeeperLoopSyncsWhenPoked(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, []byte("the one token of every device"))
	wrote := make(chan Id, 4)
	world.beforeWrite = func(repoId Id, writer Id) {
		wrote <- writer
	}
	ctx, cancel := context.WithCancel(context.Background())
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: laptop.sealer,
		Store:  laptop,
		Kinds:  []*DeviceSealRecordKind{testDeviceSealKind()},
		Clock:  world.clock,
		Ctx:    ctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer keeper.Close()
	guard := time.After(time.Minute)
	select {
	case writer := <-wrote:
		if writer != laptop.id {
			t.Fatalf("%s wrote", writer)
		}
	case <-guard:
		t.Fatal("the loop's first sync wrote no ask")
	}
	if world.ask(repoId, laptop.id) == nil {
		t.Fatal("no ask")
	}
	// the desktop answers; the laptop's poked sync then has nothing to write, and the next poke after a new key re-seals
	desktop.sync(repoId)
	<-wrote
	laptop.newReaderKey()
	keeper.Poke()
	select {
	case writer := <-wrote:
		if writer != laptop.id {
			t.Fatalf("%s wrote", writer)
		}
	case <-guard:
		t.Fatal("the poked sync did not re-seal")
	}
	cancel()
	keeper.Close()
}

// The loop's waits stand on SyncInterval's grid from its start however long a sync takes: a sync the clock moved 10 s
// past as it ran waits for the grid's first instant, one it moved past that instant waits for the next, and the sync
// that instant wakes waits for the one after. A wait set for SyncInterval after a sync ended would stand wherever the
// clock was passing then, which on a fake clock a schedule moves is any instant at all: FS-17's stall, where a
// keeper's wait stood on the instant a schedule waited for a HeadCheck call's.
func TestDeviceSealKeeperWaitsStandOnTheGrid(t *testing.T) {
	interval := DefaultDeviceSealSettings().SyncInterval
	for _, c := range []struct {
		// how far the clock moves while the first sync runs
		during time.Duration
		// where its next wait stands, from the start
		next time.Duration
	}{
		{during: 10 * time.Second, next: interval},
		{during: interval + time.Minute, next: 2 * interval},
	} {
		func() {
			world := newTestDeviceSealWorld(t)
			world.clock.firesWaits = true
			member := NewId()
			desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
			laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
			repoId := world.newRepo(member)
			desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, []byte("the one token of every device"))
			// the laptop's first sync writes its ask, and is held there while the clock moves
			held := make(chan struct{})
			release := make(chan struct{})
			var holdOnce sync.Once
			var releaseOnce sync.Once
			releaseHeld := func() {
				releaseOnce.Do(func() {
					close(release)
				})
			}
			world.beforeWrite = func(repoId Id, writer Id) {
				holdOnce.Do(func() {
					close(held)
					<-release
				})
			}
			start := world.clock.Now()
			waitCount := world.clock.waitCount.Value()
			guard := time.After(time.Minute)
			awaitWaitAt := func(count int, at time.Time) {
				for {
					set, notify := world.clock.waitAt(count, at)
					if set {
						return
					}
					select {
					case <-notify:
					case <-guard:
						t.Fatalf("%s through the first sync: no wait for %s on", c.during, at.Sub(start))
					}
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
				Sealer: laptop.sealer,
				Store:  laptop,
				Kinds:  []*DeviceSealRecordKind{testDeviceSealKind()},
				Clock:  world.clock,
				Ctx:    ctx,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer keeper.Close()
			// before the close, which joins the loop
			defer releaseHeld()
			select {
			case <-held:
			case <-guard:
				t.Fatal("the first sync wrote nothing")
			}
			world.clock.Advance(c.during)
			releaseHeld()
			awaitWaitAt(waitCount, start.Add(c.next))
			waitCount = world.clock.waitCount.Value()
			world.clock.Advance(start.Add(c.next).Sub(world.clock.Now()))
			awaitWaitAt(waitCount, start.Add(c.next+interval))
		}()
	}
}

// A kind registers once, with a file and a parser, outside the asks' directory.
func TestDeviceSealRecordKindRegistration(t *testing.T) {
	registered := deviceSealRecordKinds
	defer func() {
		deviceSealRecordKinds = registered
	}()
	deviceSealRecordKinds = []*DeviceSealRecordKind{}
	panics := func(f func()) (panicked bool) {
		defer func() {
			panicked = recover() != nil
		}()
		f()
		return false
	}
	if panics(func() { registerDeviceSealRecordKind(testDeviceSealKind()) }) || len(deviceSealRecordKinds) != 1 {
		t.Fatal("a kind did not register")
	}
	for name, kind := range map[string]*DeviceSealRecordKind{
		"twice":       testDeviceSealKind(),
		"no file":     {Parse: testDeviceSealKind().Parse},
		"no parser":   {FileName: "link.json"},
		"in the asks": {FileName: DeviceSealAskPath(NewId()), Parse: testDeviceSealKind().Parse},
		"nil":         nil,
	} {
		if !panics(func() { registerDeviceSealRecordKind(kind) }) {
			t.Errorf("%s registered", name)
		}
	}
	if len(deviceSealRecordKinds) != 1 {
		t.Errorf("%d kinds", len(deviceSealRecordKinds))
	}
}

// An ask that does not hold to its format, or names another device than its file, is no ask: the keeper leaves it.
func TestDeviceSealAskRefusals(t *testing.T) {
	sidecarId := NewId()
	name := hex.EncodeToString(sidecarId[:]) + deviceSealAskSuffix
	whole := func() *DeviceSealAsk {
		return &DeviceSealAsk{
			Format:          deviceSealAskFormat,
			SidecarId:       sidecarId,
			Platform:        DeviceSealPlatformIos,
			ReaderKeySha256: hex.EncodeToString(testDeviceSealVectorBytes("ask key", 32)),
			AskedAtMs:       1,
		}
	}
	encode := func(ask *DeviceSealAsk) []byte {
		content, err := json.Marshal(ask)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	if _, err := parseDeviceSealAsk(encode(whole()), name); err != nil {
		t.Fatalf("a whole ask: %v", err)
	}
	cases := map[string]func(ask *DeviceSealAsk){
		"a later format":      func(ask *DeviceSealAsk) { ask.Format = 2 },
		"another device":      func(ask *DeviceSealAsk) { ask.SidecarId = NewId() },
		"no device":           func(ask *DeviceSealAsk) { ask.SidecarId = Id{} },
		"any as its platform": func(ask *DeviceSealAsk) { ask.Platform = DeviceSealPlatformAny },
		"no key":              func(ask *DeviceSealAsk) { ask.ReaderKeySha256 = "" },
		"no time":             func(ask *DeviceSealAsk) { ask.AskedAtMs = 0 },
	}
	for caseName, change := range cases {
		ask := whole()
		change(ask)
		if _, err := parseDeviceSealAsk(encode(ask), name); !errors.Is(err, errDeviceSealFormat) {
			t.Errorf("%s: %v", caseName, err)
		}
	}
	if _, err := parseDeviceSealAsk([]byte("{"), name); !errors.Is(err, errDeviceSealFormat) {
		t.Errorf("an ask that does not parse: %v", err)
	}

	// such a file is left alone, and the asks that read are answered beside it
	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	laptop := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	repoId := world.newRepo(member)
	desktop.save(repoId, "public-client.example", DeviceSealPlatformAny, []byte("the one token of every device"))
	world.put(repoId, deviceSealAskDirectory+"/"+name, []byte("not an ask"))
	laptop.sync(repoId)
	if result := desktop.sync(repoId); !slices.Equal(result.Sealed, []Id{laptop.id}) || result.AsksRemoved != 1 {
		t.Errorf("beside a file that is no ask: %+v", result)
	}
	if world.file(repoId, deviceSealAskDirectory+"/"+name) == nil {
		t.Error("a file that is no ask was removed")
	}
}

// evs refuses a repo the moment another of the member's devices deletes it. The reading device then follows the log and
// takes the repo as gone, and takes no other refusal so.
func TestDeviceSealRepoDeletedElsewhere(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	create := func(label string) Id {
		repoId := testConfigId(label)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
		return repoId
	}
	deletedRepoId, standingRepoId := create("connection deleted elsewhere"), create("connection that stands")
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	core := &Sidecar{}
	core.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, cancel: func() {}})
	store := &deviceSealSidecarStore{sidecar: core}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: net.header(), RepoId: deletedRepoId.Bytes(), DeletionId: NewId().Bytes(), Now: true})
	world.publish()
	refusal := func(code protocol.EvsRefusalCode) error {
		return fmt.Errorf("a read: %w", &EvsError{Status: http.StatusForbidden, Code: code})
	}
	scope := refusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if store.refusedAsDeleted(t.Context(), deletedRepoId, refusal(protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)) {
		t.Fatal("a refusal that names no scope read as a deletion")
	}
	if !store.refusedAsDeleted(t.Context(), deletedRepoId, scope) {
		t.Fatal("the refusal of a repo deleted elsewhere stayed an error")
	}
	if repoIds, err := store.secretRepos(net.ownerMemberId); err != nil || !slices.Equal(repoIds, []Id{standingRepoId}) {
		t.Fatalf("the repos left once the log was followed: %v, %v", repoIds, err)
	}
	for _, repoId := range []Id{standingRepoId, testConfigId("no repo of the log")} {
		if store.refusedAsDeleted(t.Context(), repoId, scope) {
			t.Fatalf("the refusal of %s, which the log deletes nowhere, was hidden", repoId)
		}
	}
}
