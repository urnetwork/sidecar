// The evs world's local tier (§22.4, §11.13.1; D-TEST-19; owner decision 816): one holder H whose storage service runs
// evs's and gkm's own code over the local backend, at M2 in process, serving every device of its network as an island
// serves its own device's sidecars.
//
//	store      the Net's FakeBlobs on the local backend (sidecartest's local_store.go): moved there at Setup when
//	           SIDECAR_STORE_BACKEND did not put it there already, its fault, count and delay layer unchanged, so a
//	           hosted row's plans reach H as they reach the clusters, and the disk's own (FaultOpFs) reach each write,
//	           sync and rename of a segment, slot, batch record, head or log page
//	holder     H is the world's one instance and every device's: each start of H's (Setup, a Restart) opens the store
//	           from its directory alone as a process of H's actor, so a crash at the disk kills H, and a Kill drops
//	           H's memory with the process that had the store. gkm's objects are on the same store, as a holder's are
//	soft       H's Redis is the Net's, where a holder's is its StorageMemory, in process (§11.13.1's memory row): so each
//	           restart of H loses every key a StorageMemory loses at one, its leases, hints' state, head cache, drop
//	           hints, budgets and counts, and keeps what it keeps, the push sequence {evsq_}, which a StorageMemory
//	           holds above a ceiling durable in the store (the root's StorageMemory tests hold that ceiling across a
//	           restart and a clock set back); on the local tier the Net's Redis serves H alone
//	hints      every hint each start of H's hands the push service, as it hands it (HolderHints): the push fake keeps a
//	           client's highest version, which would hide a lowered one, so FI-31's oracle reads these
//	power      PowerLoss cuts the disk's power: every process on it dies and only what a sync covered stays; H then
//	           restarts as after a kill
//
// The tier runs on T2 alone: a T3 row's instances are server's hosts on its real stores. Its devices reach H in
// process; FS-127's network-store case reaches it over evs/store at M5 (storage-socket).

package fault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The holder's instance name in LocalEvsWorldSettings.
const EvsWorldHolder = "H"

// One holder H serving two writers and a reader, every device's requests going to H alone.
func LocalEvsWorldSettings() *EvsWorldSettings {
	settings := DefaultEvsWorldSettings()
	settings.LocalHolder = EvsWorldHolder
	settings.Instances = []string{EvsWorldHolder}
	settings.LbTries = 1
	for _, device := range settings.Devices {
		device.Instances = []string{EvsWorldHolder}
	}
	return settings
}

// Whether the world runs on the local tier.
func (self *EvsWorld) IsLocal() bool {
	return self.settings.LocalHolder != ""
}

// Moves the Net's store onto the local backend for the local tier, before Setup writes anything.
func (self *EvsWorld) setupLocal(net *Net) error {
	if !self.IsLocal() {
		return nil
	}
	if evsTierOf(net) != nil {
		return errors.New("the evs world's local tier runs on T2 alone")
	}
	if len(self.settings.Instances) != 1 || self.settings.Instances[0] != self.settings.LocalHolder {
		return fmt.Errorf("the local tier's one instance is its holder %s, not %v", self.settings.LocalHolder, self.settings.Instances)
	}
	blobs := net.Fakes().Blobs
	if blobs.Local() {
		return nil
	}
	return blobs.UseLocal(nil)
}

// At each start of the holder's, its store opens from its directory alone as the holder's process, and a restart finds
// the soft state the process before it held gone.
func (self *EvsWorld) openLocal(ctx context.Context, instance string) error {
	if !self.IsLocal() || instance != self.settings.LocalHolder {
		return nil
	}
	self.stateLock.Lock()
	restart := 0 < self.holderStarts
	self.holderStarts += 1
	self.stateLock.Unlock()
	if restart {
		self.dropHolderSoftState()
	}
	if err := self.net.Fakes().Blobs.ReopenLocal(ctx); err != nil {
		return fmt.Errorf("holder %s's store: %w", instance, err)
	}
	return nil
}

// What a holder's restart loses (see the file header): every key of the Net's Redis but those a StorageMemory keeps.
func (self *EvsWorld) dropHolderSoftState() {
	kept := sidecar.DefaultStorageMemorySettings().KeptKeyPatterns
	redis := self.net.Fakes().Redis
	for key := range redis.Dump() {
		if !slices.ContainsFunc(kept, func(pattern string) bool {
			matched, err := path.Match(pattern, key)
			return err == nil && matched
		}) {
			redis.LoseKeys(key)
		}
	}
}

// One hint the holder handed the push service.
type EvsWorldHolderHint struct {
	// the holder's start it came from, 1 for its first
	Start   int
	Topic   string
	Version uint64
}

// Every hint the holder's starts handed the push service, in the order each handed it (see the file header).
func (self *EvsWorld) HolderHints() []*EvsWorldHolderHint {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.holderHints)
}

// The host the holder's start builds on: the Net's, its Push recording each hint before it goes. Another instance's,
// or one off the local tier, is the Net's as it is.
func (self *EvsWorld) holderHost(host *sidecar.ServiceHost, instance string) *sidecar.ServiceHost {
	if !self.IsLocal() || instance != self.settings.LocalHolder {
		return host
	}
	self.stateLock.Lock()
	start := self.holderStarts
	self.stateLock.Unlock()
	hostCopy := *host
	hostCopy.Push = &evsWorldHolderPush{world: self, start: start, push: host.Push}
	return &hostCopy
}

// The holder's Push for one of its starts.
type evsWorldHolderPush struct {
	world *EvsWorld
	start int
	push  sidecar.Push
}

// A start that is no longer the holder's newest is a dead process's, whose hint reaches no one: it is not recorded.
func (self *evsWorldHolderPush) record(hint *sidecar.ClientHint) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	if self.start != self.world.holderStarts {
		return
	}
	self.world.holderHints = append(self.world.holderHints, &EvsWorldHolderHint{Start: self.start, Topic: hint.Topic, Version: hint.Version})
}

func (self *evsWorldHolderPush) Hint(ctx context.Context, clientIds []connect.Id, hint *sidecar.ClientHint) error {
	self.record(hint)
	return self.push.Hint(ctx, clientIds, hint)
}

func (self *evsWorldHolderPush) HintSidecars(ctx context.Context, sidecarIds []connect.Id, hint *sidecar.ClientHint) error {
	self.record(hint)
	return self.push.HintSidecars(ctx, sidecarIds, hint)
}

// The holder's disk, nil off the local tier.
func (self *EvsWorld) HolderDisk() *sidecartest.FakeFs {
	if !self.IsLocal() {
		return nil
	}
	return self.net.Fakes().Blobs.Disk()
}

// Steps that restart the holder from its directory alone: its actor killed, if a crash has not killed it, and its
// process built again, which opens the store again.
func (self *EvsWorld) RestartHolder() []*Step {
	holder := self.settings.LocalHolder
	return []*Step{
		{Actor: holder, Kill: true},
		{Actor: holder, Restart: holder},
	}
}

// A step action: the holder's disk loses its power. Every process on it dies, and the store keeps what a sync covered.
// RestartHolder's steps follow.
func (self *EvsWorld) PowerLoss() func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		disk := self.HolderDisk()
		if disk == nil {
			return errors.New("no holder's disk off the local tier")
		}
		disk.PowerLoss()
		return nil
	}
}

// Serves a helper's request (serveHelper). On the hosted tier, on the device's goroutine. On the local tier, H's disk
// can kill H inside the request (a crash at a segment's write), which parks the goroutine it runs on for good: there
// it runs on a goroutine of its own, and a request whose instance died answers nothing, as a dead process's socket
// does. Whether it answered.
func (self *EvsWorld) serveHelperOn(instance string, host EvsTierHost, recorder *httptest.ResponseRecorder, request *http.Request) bool {
	if !self.IsLocal() || instance != self.settings.LocalHolder {
		self.handlerOf(instance, host).ServeHTTP(recorder, request)
		return true
	}
	actor := self.net.Actors().Lookup(instance)
	if actor == nil || actor.Killed() {
		return false
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		self.handlerOf(instance, host).ServeHTTP(recorder, request)
	}()
	select {
	case <-done:
		return true
	case <-actor.Context().Done():
		return false
	}
}
