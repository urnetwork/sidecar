//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"context"
	"net/netip"
	"testing"
)

const testCalendarOwnZone = "acme.users.example"

// The checks of a member's Sidecar whose network's zone publishes one name, with the transport and the egress that the
// product gives it. No host installs an overlay, as none does beside an app's own core.
func testPrivateNameChecks(t *testing.T) (*Sidecar, *CalendarLinkSaves) {
	t.Helper()
	networkId := testConfigId("a network with a calendar at home")
	running, _, _, _ := newTestDnsLabelsSidecar(t, networkId, &DnsZone{NetworkId: networkId, Root: "users.example", Label: "acme", Alias: "team",
		Version: 1, RecordSets: []DnsZoneRecordSet{{Name: "open." + testCalendarOwnZone + ".", Type: "A"}}})
	running.log = NewNoopLogger()
	running.compute.Store(newSidecarComputeComponents(running, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(oauthComponentName, newOauthComponent, nil),
		newSidecarComputeRegistration(calendarTransportComponentName, newSidecarCalendarTransport, nil),
	}))
	transport, err := running.CalendarTransport()
	if err != nil {
		t.Fatal(err)
	}
	return running, NewCalendarLinkSaves(nil, transport, running.log)
}

func testPrivateNameArgs(form CalendarLinkForm, address string) *CalendarLinkCheckArgs {
	args := &CalendarLinkCheckArgs{Label: "home", Form: form}
	if form == CalendarLinkFormIcs {
		args.Secret = []byte(address)
	} else {
		args.Address, args.Username, args.Secret = address, "sam", []byte("app password")
	}
	return args
}

// A device with no way into the overlay tells an address of the person's own network apart from one that is wrong, by
// either name of the network, whatever its scheme. A name that the network publishes, and another network's, are none.
func TestCalendarCheckNamesAPrivateNameWithoutAnOverlay(t *testing.T) {
	_, saves := testPrivateNameChecks(t)
	for _, test := range []struct {
		form    CalendarLinkForm
		address string
		private bool
	}{
		{CalendarLinkFormCaldav, "nas." + testCalendarOwnZone, true},
		{CalendarLinkFormCaldav, "https://NAS." + testCalendarOwnZone + ":5006/dav/", true},
		{CalendarLinkFormCaldav, "http://nas.team.users.example:5005/", true},
		{CalendarLinkFormIcs, "https://nas." + testCalendarOwnZone + "/home.ics", true},
		{CalendarLinkFormIcs, "webcal://nas.team.users.example/home.ics", true},
		{CalendarLinkFormCaldav, "http://open." + testCalendarOwnZone + "/", false},
		{CalendarLinkFormCaldav, "http://nas.other.users.example/", false},
		{CalendarLinkFormIcs, "http://nas.other.users.example/home.ics", false},
	} {
		check, err := saves.Check(context.Background(), testPrivateNameArgs(test.form, test.address))
		if code := CalendarErrorCodeOf(err); err == nil || check != nil || (code == CalendarCodePrivateName) != test.private {
			t.Errorf("%s %s: %+v, %v", test.form, test.address, check, err)
		}
	}
}

// Once a host gives the device its way there, the same address goes over the overlay and only there.
func TestCalendarCheckTakesAPrivateNameOverItsOverlay(t *testing.T) {
	running, saves := testPrivateNameChecks(t)
	overlay := &testCalendarOwnOverlay{}
	remove, err := running.InstallServiceEgressOverlay(overlay)
	if err != nil {
		t.Fatal(err)
	}
	args := testPrivateNameArgs(CalendarLinkFormCaldav, "nas."+testCalendarOwnZone)
	if _, err := saves.Check(context.Background(), args); CalendarErrorCodeOf(err) != CalendarCodeUnreachable || overlay.dialCount() != 1 {
		t.Fatalf("with an overlay that dials nothing: %v after %d dials", err, overlay.dialCount())
	}
	remove()
	if _, err := saves.Check(context.Background(), args); CalendarErrorCodeOf(err) != CalendarCodePrivateName || overlay.dialCount() != 1 {
		t.Errorf("once the overlay is gone: %v after %d dials", err, overlay.dialCount())
	}
}

// The network's one device, under its own zone; its dials are refused and counted.
type testCalendarOwnOverlay struct {
	testOauthRefusingOverlay
}

func (self *testCalendarOwnOverlay) PrivateName(host string) bool {
	return host == "nas."+testCalendarOwnZone
}

func (self *testCalendarOwnOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	return netip.MustParseAddr("100.64.0.7"), false, nil
}
