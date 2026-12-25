//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A store's second format: its header, who turns it on, and what then stands (storage_format2.go).

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A store's second format in its header, each choice read back as it was written. A header twice, empty or in words
// that turn nothing on reads as off, and a later release's word is passed over.
func TestStorageFormat2HeaderSaysTheChoice(t *testing.T) {
	for value, format2 := range map[string]StorageFormat2{
		"off":             {},
		"on":              {On: true},
		"on, purge":       {On: true, Purge: true},
		"on, drop":        {On: true, Drop: true},
		"on, purge, drop": {On: true, Purge: true, Drop: true},
	} {
		if got := format2.headerValue(); got != value {
			t.Errorf("%+v says %q, want %q", format2, got, value)
		}
		if got := parseStorageFormat2Header([]string{value}); got != format2 {
			t.Errorf("%q reads %+v, want %+v", value, got, format2)
		}
	}
	if got := (StorageFormat2{Purge: true, Drop: true}).headerValue(); got != "off" {
		t.Errorf("a store whose format 2 is off says %q", got)
	}
	// none, two, and words that turn nothing on read as off; a later release's word is passed over
	for _, values := range [][]string{nil, {"on", "on"}, {""}, {"On"}, {"purge"}, {"off, purge"}} {
		if got := parseStorageFormat2Header(values); got != (StorageFormat2{}) {
			t.Errorf("%q reads %+v", values, got)
		}
	}
	if got := parseStorageFormat2Header([]string{"on,compact,drop"}); got != (StorageFormat2{On: true, Drop: true}) {
		t.Errorf("a later word reads %+v", got)
	}
}

// An engine that counts the purge's turn-ons.
type storageFormat2TestEngine struct {
	hostHttpEngine
	turnedOn *int
}

// Counts the turn-on.
func (self storageFormat2TestEngine) PurgeTurnedOn(ctx context.Context) error {
	*self.turnedOn += 1
	return nil
}

// The person who holds a store turns its format 2 on by one confirmed act, and nobody else does: off until then, in
// force at once in the open store, kept over a restart, and each deletion in words of its own.
func TestSetStorageFormat2IsTheHoldersConfirmedAct(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, otherId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	turnedOn := 0
	component := newTestStorageComponent(t, sidecar, false)
	component.engines = func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
		return storageFormat2TestEngine{turnedOn: &turnedOn}, hostHttpEngine{}, nil
	}
	leg := &sidecarConnectLeg{sidecar: sidecar}
	if err := leg.addComponent(component); err != nil {
		t.Fatal(err)
	}
	sidecar.leg = leg
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	expect := func(when string, format2 StorageFormat2, turnOns int) {
		t.Helper()
		service := component.Service()
		if service == nil {
			t.Fatalf("%s: no open store", when)
		}
		gate := service.Host().Gates.Format2()
		if gate.Admits(connect.Id(testNetworkId)) != format2.On || (gate.Purge() == Format2On) != format2.Purge || (gate.Drop() == Format2On) != format2.Drop {
			t.Errorf("%s: the store takes %+v, want %+v", when, service.Format2(), format2)
		}
		if held, known := sidecar.heldStoreFormat2(); !known || held != format2 {
			t.Errorf("%s: this device writes %+v, known %t", when, held, known)
		}
		if state := sidecar.StorageStatus(); state.Format2 != format2.On || state.Format2Purge != format2.Purge || state.Format2Drop != format2.Drop {
			t.Errorf("%s: the state reads %t, %t, %t", when, state.Format2, state.Format2Purge, state.Format2Drop)
		}
		if turnedOn != turnOns {
			t.Errorf("%s: %d turn-on passes, want %d", when, turnedOn, turnOns)
		}
	}
	expect("by default", StorageFormat2{}, 0)

	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActHook, SidecarActMcp} {
		if err := sidecar.SetStorageFormat2(t.Context(), StorageFormat2{On: true}, origin); !errors.Is(err, ErrSidecarActRefused) {
			t.Fatalf("origin %v: %v", origin, err)
		}
	}
	for _, format2 := range []StorageFormat2{{Purge: true}, {Drop: true}} {
		if err := sidecar.SetStorageFormat2(t.Context(), format2, SidecarActConfirmed); !errors.Is(err, ErrStorageChoice) {
			t.Fatalf("a deletion with format 2 off: %v", err)
		}
	}
	expect("after the refusals", StorageFormat2{}, 0)

	set := func(format2 StorageFormat2) {
		t.Helper()
		if err := sidecar.SetStorageFormat2(t.Context(), format2, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	set(StorageFormat2{On: true})
	expect("on", StorageFormat2{On: true}, 0)
	set(StorageFormat2{On: true, Purge: true})
	expect("the purge on", StorageFormat2{On: true, Purge: true}, 1)
	set(StorageFormat2{On: true, Purge: true, Drop: true})
	expect("drops on too", StorageFormat2{On: true, Purge: true, Drop: true}, 1)

	component.Locked()
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	expect("after a restart", StorageFormat2{On: true, Purge: true, Drop: true}, 1)
	set(StorageFormat2{})
	expect("off", StorageFormat2{}, 1)

	// another device holds the store, and then api does
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "nas", true })
	refusal := &StorageRefusalError{}
	if err := sidecar.SetStorageFormat2(t.Context(), StorageFormat2{On: true}, SidecarActConfirmed); !errors.As(err, &refusal) || refusal.Code != StorageRefusalNotDriver {
		t.Fatalf("not the holder: %v", err)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	if err := sidecar.SetStorageFormat2(t.Context(), StorageFormat2{On: true}, SidecarActConfirmed); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
		t.Fatalf("hosted: %v", err)
	}
	if record, err := sidecar.storageStateRecord(); err != nil || record.Format2 == nil || *record.Format2 != (StorageFormat2{}) {
		t.Fatalf("a refused act changed the choice: %+v %v", record, err)
	}
}

// An engine whose next turn-on pass is not queued while failing.
type storageFormat2FailingEngine struct {
	hostHttpEngine
	failing  *bool
	turnedOn *int
}

// Counts the turn-on, or fails to queue it.
func (self storageFormat2FailingEngine) PurgeTurnedOn(ctx context.Context) error {
	if *self.failing {
		return errStorageTestEngine
	}
	*self.turnedOn += 1
	return nil
}

var errStorageTestEngine = errors.New("the task queue took nothing")

// The choice stands whatever it meets: one made while the store opens reaches the open store, a turn-on pass that was
// not queued is queued by the same act again, a deletion can be turned off in a store still open here after the network
// left it, and the choice made for an island never reaches the network's store.
func TestSetStorageFormat2StandsWhateverItMeets(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	set := func(format2 StorageFormat2) error {
		return sidecar.SetStorageFormat2(t.Context(), format2, SidecarActConfirmed)
	}
	failing, turnedOn := true, 0
	component := newTestStorageComponent(t, sidecar, false)
	component.engines = func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
		// the store was opened by the choice before this one
		if err := set(StorageFormat2{On: true}); err != nil {
			return nil, nil, err
		}
		return storageFormat2FailingEngine{failing: &failing, turnedOn: &turnedOn}, hostHttpEngine{}, nil
	}
	leg := &sidecarConnectLeg{sidecar: sidecar}
	if err := leg.addComponent(component); err != nil {
		t.Fatal(err)
	}
	sidecar.leg = leg
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if format2 := component.Service().Format2(); format2 != (StorageFormat2{On: true}) {
		t.Fatalf("the store opened on an older choice: %+v", format2)
	}

	purge := StorageFormat2{On: true, Purge: true}
	if err := set(purge); !errors.Is(err, errStorageTestEngine) {
		t.Fatalf("a turn-on pass that was not queued: %v", err)
	}
	failing = false
	for range 2 {
		if err := set(purge); err != nil || turnedOn != 1 {
			t.Fatalf("the same act again: %v, %d passes", err, turnedOn)
		}
	}

	record, err := sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.storageSettings()
	if island, network := record.format2(settings, false), record.format2(settings, true); island != purge || network != (StorageFormat2{}) {
		t.Fatalf("the island's choice reads %+v, and %+v in the network's store", island, network)
	}

	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	refusal := &StorageRefusalError{}
	if err := set(StorageFormat2{On: true}); !errors.As(err, &refusal) || component.Service().Format2() != purge {
		t.Fatalf("format 2 on for a hosted network: %v, %+v", err, component.Service().Format2())
	}
	if err := set(StorageFormat2{}); err != nil || component.Service().Format2() != (StorageFormat2{}) {
		t.Fatalf("off in the store the network is leaving: %v, %+v", err, component.Service().Format2())
	}
}

// Answers as a holder whose store takes format says, none while it is empty.
type storageFormat2TestHandler struct {
	*storageHolderStatusTestHandler
	format2 *MonitorValue[string]
}

// The holder's answer under its format's header.
func (self *storageFormat2TestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if value := self.format2.Value(); value != "" {
		writer.Header().Set(StorageFormat2Header, value)
	}
	self.storageHolderStatusTestHandler.ServeHTTP(writer, request)
}

// A device whose store another holds takes format 2 from the holder's answers: unknown before the first, off from a
// holder that says nothing, on from the first answer after its person turned it on, and off again as soon.
func TestHeldStoreFormat2FollowsTheHoldersAnswers(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	handler := &storageFormat2TestHandler{
		storageHolderStatusTestHandler: &storageHolderStatusTestHandler{next: world}, format2: NewMonitorValue(""),
	}
	handler.set(&protocol.EvsStoreStatus{StoreByteCount: 40, DiskByteCount: 1000, DiskFreeByteCount: 500, ReserveByteCount: 10})
	device := newStorageCurrentRemoteTestDevice(t, newStorageCurrentRemoteTestHolder(t, handler), newTestArmedClock())
	states := storageCurrentRemoteTestStates(device)
	if _, known := device.heldStoreFormat2(); known {
		t.Fatal("the holder's format 2 is known before it answered")
	}
	reader := world.reader(t, evsTestId("reader"))
	storageCurrentRemoteTestUse(t, reader, device)
	read := func() {
		t.Helper()
		if _, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if format2, known := device.heldStoreFormat2(); !known || format2 != (StorageFormat2{}) {
		t.Fatalf("a holder that says nothing reads %+v, known %t", format2, known)
	}
	for _, c := range []struct {
		value   string
		format2 StorageFormat2
	}{
		{value: "on", format2: StorageFormat2{On: true}},
		{value: "on, purge", format2: StorageFormat2{On: true, Purge: true}},
		{value: "off", format2: StorageFormat2{}},
	} {
		handler.format2.Update(func(string) string { return c.value })
		read()
		if format2, known := device.heldStoreFormat2(); !known || format2 != c.format2 {
			t.Fatalf("%q reads %+v, known %t", c.value, format2, known)
		}
		for {
			state := testSocketAwait(t, states, "the state after "+c.value)
			if state.Format2 == c.format2.On && state.Format2Purge == c.format2.Purge {
				break
			}
		}
	}
}
