//go:build !sidecar_http && !js && !ios_extension

package sidecar

// A device that asks whether its network's mail is on before its first pass.

import (
	"context"
	"errors"
	"testing"
)

// An api whose mail status fails while down, and counts the reads that reached it.
type mailPlaceTestApi struct {
	*mailClientTestApi
	down  bool
	reads int
}

// Counts the read, which fails while the api is down.
func (self *mailPlaceTestApi) MailStatus(ctx context.Context) (*MailNetworkStatus, error) {
	self.reads += 1
	if self.down {
		return nil, errors.New("no network")
	}
	return self.mailClientTestApi.MailStatus(ctx)
}

// A device whose app was opened for one fill and has run no pass yet still learns that its network's mail is on, on
// another device: it asks once, asks again only while the answer does not read, and takes mail for off until it does.
func TestMailPlaceAsksTheNetworkBeforeTheFirstPass(t *testing.T) {
	ctx := context.Background()
	world := newMailClientTestWorld(t)
	world.api.status = &MailNetworkStatus{Enabled: true}
	api := &mailPlaceTestApi{mailClientTestApi: world.api, down: true}
	client := world.newClient()
	binding, _, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	asking := *binding
	asking.Api = api
	client.Bind(&asking)
	if client.Enabled() || client.enabledForPlace(ctx) || api.reads != 1 {
		t.Fatalf("with no network the device takes mail for on, after %d reads", api.reads)
	}
	api.down = false
	if !client.enabledForPlace(ctx) || !client.Enabled() || api.reads != 2 {
		t.Fatalf("the device did not learn that its network's mail is on, after %d reads", api.reads)
	}
	if !client.enabledForPlace(ctx) || api.reads != 2 {
		t.Fatalf("the device asked again: %d reads", api.reads)
	}

	// a network whose mail is off answers so once
	world.api.status = &MailNetworkStatus{}
	off := world.newClient()
	quiet := *binding
	quiet.Api = &mailPlaceTestApi{mailClientTestApi: world.api}
	off.Bind(&quiet)
	for range 2 {
		if off.enabledForPlace(ctx) {
			t.Fatal("a network with mail off reads as on")
		}
	}
	if reads := quiet.Api.(*mailPlaceTestApi).reads; reads != 1 {
		t.Fatalf("a network with mail off was asked %d times", reads)
	}

	// a fill's own binding has readers and no api: the generation it runs in is asked, and one without an api is not
	bare := world.newClient()
	unbound := *binding
	unbound.Api = nil
	bare.Bind(&unbound)
	if bare.enabledForPlace(ctx) {
		t.Fatal("a device with no api takes mail for on")
	}
}

// The place that the device's own binding gives is asked for the same way: an island device that knows no receiver says
// that the mail is on another device before any pass of its own has read so, and is local where mail is off.
func TestMailPlaceOfAnIslandDeviceBeforeTheFirstPass(t *testing.T) {
	ctx := context.Background()
	world := newMailClientTestWorld(t)
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, world.device)
	device.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}})
	if mode := device.StorageMode(); mode != StorageModeIsland {
		t.Fatalf("the device's network is %s", mode)
	}
	for _, c := range []struct {
		enabled bool
		kind    MailPlaceKind
	}{
		{enabled: true, kind: MailPlaceOnReceiver},
		{enabled: false, kind: MailPlaceLocal},
	} {
		world.api.status = &MailNetworkStatus{Enabled: c.enabled}
		place, err := (&mailRemoteSidecar{sidecar: device, client: world.newClient()}).Place(ctx, false)
		if err != nil || place.Kind != c.kind || place.Receiver != nil {
			t.Fatalf("with mail on %t the mail is at %+v: %v", c.enabled, place, err)
		}
	}
}
