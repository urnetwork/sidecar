//go:build !ios_extension && !sidecar_http && !js

// A host owns only its own member-vault status. Network-wide agent
// status, the model's context and shared agent records carry no samples.
package sidecar

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"runtime"
	"testing"
)

// A generated sidecar id is the only input to the status path.
func harnessHostStatusPath(id Id) string { return "hosts/" + id.String() + ".json" }

// Check both the signer and the id inside the payload, preventing a
// device with write access to the vault from posing as another host.
func harnessReadHostStatus(read *MemberHarnessConfigRead, id Id) (*HarnessHostSample, error) {
	if read == nil || id == (Id{}) || read.Source != MemberHarnessConfigSourceFile || read.WriterSidecarId != id {
		return nil, ErrHarnessConfigRefused
	}
	raw, ok := read.Key("sample")
	var sample HarnessHostSample
	// json.Marshal writes a duration as its nanoseconds, which jsonv2 refuses unless it is told.
	if !ok || jsonv2.Unmarshal(raw, &sample, jsonv2.RejectUnknownMembers(true), json.FormatDurationAsNano(true)) != nil || !sample.valid() || sample.SidecarId != id {
		return nil, ErrHarnessConfigUnreadable
	}
	return &sample, nil
}

// A plan can see an offline host's last verified measurement. It must
// re-establish a live link before reserving any of that host's capacity.
func (self *Sidecar) HarnessHostStatus(ctx context.Context, id Id) (*HarnessHostSample, error) {
	owner, err := self.harnessInstructionsOwner()
	if err != nil {
		return nil, err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	place, defaults, err := store.place()
	if err != nil {
		return nil, err
	}
	if id == (Id{}) || place == nil || defaults != nil || !owner.scope.owns(place) || !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	readCtx, cancel := self.harnessInstructionsOwnerContext(ctx, owner)
	defer cancel()
	if err := self.withHarnessInstructionsBinding(readCtx, owner, nil); err != nil {
		return nil, err
	}
	read, err := store.readFileAt(readCtx, place, harnessHostStatusPath(id))
	if err != nil {
		return nil, err
	}
	if err := self.withHarnessInstructionsBinding(readCtx, owner, nil); err != nil {
		return nil, err
	}
	return harnessReadHostStatus(read, id)
}

// Never accept a caller-selected destination, vault or writer. A racing
// older write must not erase a newer observation from the same daemon. One dated ahead of now was made while the clock ran
// ahead and is no newer: it would stand until the date that the clock showed.
func (self *Sidecar) saveHarnessHost(ctx context.Context, sample HarnessHostSample) error {
	if !sample.valid() {
		return errors.New("invalid host report")
	}
	owner, err := self.harnessInstructionsOwner()
	if err != nil {
		return err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	place, defaults, err := store.place()
	if err != nil {
		return err
	}
	if place == nil || defaults != nil || !owner.scope.owns(place) || place.sidecarId != sample.SidecarId || !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return ErrHarnessConfigRefused
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	_, err = self.writeHarnessMemberFile(ctx, owner, store, place, harnessHostStatusPath(place.sidecarId), nil, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if read.Source == MemberHarnessConfigSourceFile {
			previous, err := harnessReadHostStatus(read, place.sidecarId)
			if err != nil {
				return nil, err
			}
			if previous.At.After(sample.At) && !previous.At.After(self.clock.Now()) {
				return nil, nil
			}
		}
		return []*MemberHarnessConfigEdit{{Path: []string{"sample"}, Value: encoded}}, nil
	})
	return err
}

// The machine a test binary's Sidecar runs on unless the test scripts one:
// idle, cool and never short of memory. No test then waits for the load of
// the host it happens to share. testing.Testing reads true only in a binary
// go test linked, so a daemon always reads its own counters.
type harnessCalmMeter struct{}

// Eight cores keep the fixed counts of jobs and agents as they are.
func (self harnessCalmMeter) Measure(ctx context.Context, sample *HarnessHostSample) error {
	sample.Model, sample.Physical, sample.Logical = "test", 8, 8
	sample.Total, sample.Available = 64*1024*1024*1024, 48*1024*1024*1024
	sample.Volumes = []HarnessHostVolume{{Name: "workspace", Total: 1024 * 1024 * 1024 * 1024, Free: 900 * 1024 * 1024 * 1024, BytesPerSecond: 1024 * 1024 * 1024}}
	sample.Battery, sample.Thermal = 1, "nominal"
	return nil
}

// It never warns.
func (self harnessCalmMeter) WatchPressure(notify func()) func() { return func() {} }

// Keep one pool for as long as the device keeps its identity. While it has
// none, as before the first unlock, the pool it had stays and grants nothing.
func (self *Sidecar) harnessHostsOpener(harness *Harness) func(*HarnessHostPool) *HarnessHostPool {
	return func(current *HarnessHostPool) *HarnessHostPool {
		identity := self.Identity()
		if identity == nil {
			return current
		}
		if current != nil && current.owner == identity.SidecarId && current.network == identity.NetworkId {
			return current
		}
		return self.nativeHarnessHosts(harness)
	}
}

// Resolve the identity when the pool opens, and verify it again whenever a
// sample is read. Re-enrollment cannot release data from the previous device.
func (self *Sidecar) nativeHarnessHosts(harness *Harness) *HarnessHostPool {
	identity := self.Identity()
	if identity == nil || identity.SidecarId == (Id{}) {
		return nil
	}
	id := identity.SidecarId
	sampler := &harnessNativeMeter{}
	source := HarnessHostSource{SidecarId: id, Local: true, openPressure: openHarnessPressure, Enclave: harness.profile() == HarnessProfileEnclave, Phone: runtime.GOOS == "android" || runtime.GOOS == "ios", Save: self.saveHarnessHost}
	meter := harness.settings.hostMeter
	if meter == nil && testing.Testing() {
		meter = harnessCalmMeter{}
	}
	if meter != nil {
		source.openPressure = func(notify func()) *harnessPressureWatch {
			return newHarnessPressureWatch(func() {}, func() {}, meter.WatchPressure(notify))
		}
	}
	source.Allowed = func(ctx context.Context) bool {
		current := self.Identity()
		return ctx.Err() == nil && current != nil && current.SidecarId == id && current.NetworkId == identity.NetworkId
	}
	source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sample := &HarnessHostSample{SidecarId: id, At: harness.clock.Now(), Foreground: harness.inForeground(), Model: runtime.GOARCH}
		if meter != nil {
			if err := meter.Measure(ctx, sample); err != nil {
				return nil, err
			}
			return sample, nil
		}
		parent := harness.workspaceArgs().Parent
		if err := sampler.read(sample, parent); err != nil {
			return nil, err
		}
		for i := range sample.Volumes {
			if sample.Volumes[i].Name == "workspace" {
				sample.Volumes[i].BytesPerSecond = harness.workspaceRate.sample(parent)
			}
		}
		return sample, nil
	}
	pool, err := NewHarnessHostPool(harness.settings.Hosts, harness.clock, source)
	if err != nil {
		return nil
	}
	pool.owner, pool.network = id, identity.NetworkId
	return pool
}
