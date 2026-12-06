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
//	           H's memory, its leases, push sequence, hints and head cache among it, with the process that had the
//	           store. gkm's objects are on the same store, as a holder's are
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

// At each start of the holder's, its store opens from its directory alone as the holder's process.
func (self *EvsWorld) openLocal(ctx context.Context, instance string) error {
	if !self.IsLocal() || instance != self.settings.LocalHolder {
		return nil
	}
	if err := self.net.Fakes().Blobs.ReopenLocal(ctx); err != nil {
		return fmt.Errorf("holder %s's store: %w", instance, err)
	}
	return nil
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
