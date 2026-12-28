//go:build !sidecar_http && !ios_extension && !js

package sidecar

import (
	"context"
	"net/netip"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

const testCalendarOwnZone = "acme.users.example"

// The checks of a member's Sidecar whose network has two named devices, and whose zone publishes the name of one, with the
// transport and the egress that the product gives it. No host installs an overlay, as none does beside an app's own core.
func testPrivateNameChecks(t *testing.T) (*Sidecar, *CalendarLinkSaves) {
	t.Helper()
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.host.sidecarId.Bytes(), Name: "open"}, {SidecarId: net.peer.sidecarId.Bytes(), Name: "nas"},
	}})
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	base := net.log.State().Base()
	held := &configClientLocalHead{version: base.GetConfigVersion(), head: net.view().Head()}
	copy(held.chain[:], base.GetConfigHeadSha256())
	client.localHead.Store(held)
	networkId := net.log.State().NetworkId()
	running, _, _, _ := newTestDnsLabelsSidecar(t, networkId, &DnsZone{NetworkId: networkId, Root: "users.example", Label: "acme", Alias: "team",
		Version: 1, RecordSets: []DnsZoneRecordSet{{Name: "open." + testCalendarOwnZone + ".", Type: "A"}}})
	running.log = NewNoopLogger()
	running.authorities.authority = &ConfigAuthority{client: client}
	if names := running.deviceNames(); len(names) != 2 || names[net.peer.sidecarId] != "nas" {
		t.Fatalf("the network's devices are called %v", names)
	}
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

// While the overlay doesn't answer, a device's private name is one that didn't answer, by either name of the network and
// whatever its scheme, and it is never asked for in public. A device whose name the network publishes, a name that is no
// device's, as one that a program is published at over TLS, and another network's are judged by the egress.
func TestCalendarCheckKeepsAPrivateNameWithoutAnOverlay(t *testing.T) {
	_, saves := testPrivateNameChecks(t)
	for _, test := range []struct {
		form    CalendarLinkForm
		address string
		private bool
	}{
		{form: CalendarLinkFormCaldav, address: "nas." + testCalendarOwnZone, private: true},
		{form: CalendarLinkFormCaldav, address: "https://NAS." + testCalendarOwnZone + ":5006/dav/", private: true},
		{form: CalendarLinkFormCaldav, address: "http://nas.team.users.example:5005/", private: true},
		{form: CalendarLinkFormIcs, address: "https://nas." + testCalendarOwnZone + "/home.ics", private: true},
		{form: CalendarLinkFormIcs, address: "webcal://nas.team.users.example/home.ics", private: true},
		{form: CalendarLinkFormCaldav, address: "http://open." + testCalendarOwnZone + "/", private: false},
		{form: CalendarLinkFormCaldav, address: "http://web." + testCalendarOwnZone + "/", private: false},
		{form: CalendarLinkFormCaldav, address: "http://dav.nas." + testCalendarOwnZone + "/", private: false},
		{form: CalendarLinkFormIcs, address: "http://web." + testCalendarOwnZone + "/home.ics", private: false},
		{form: CalendarLinkFormCaldav, address: "http://nas.other.users.example/", private: false},
		{form: CalendarLinkFormIcs, address: "http://nas.other.users.example/home.ics", private: false},
	} {
		check, err := saves.Check(context.Background(), testPrivateNameArgs(test.form, test.address))
		if code := CalendarErrorCodeOf(err); err == nil || check != nil || (code == CalendarCodeUnreachable) != test.private {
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
	if _, err := saves.Check(context.Background(), args); CalendarErrorCodeOf(err) != CalendarCodeUnreachable || overlay.dialCount() != 1 {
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
