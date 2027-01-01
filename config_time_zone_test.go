//go:build !ios_extension && !sidecar_http && !js

// Network zone settings, their source and who can change them.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Folds a base whose head holds settings, and answers the state that a device reads.
func testTimeZoneState(t *testing.T, net *testConfigNet, configVersion uint64, settings *protocol.ServiceSettings) *ConfigState {
	t.Helper()
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = settings
	if verdict := net.fold(net.owner, net.n, configVersion); !verdict.Accepted() {
		t.Fatalf("the base: %v", verdict.Refusal)
	}
	return net.log.State()
}

// The network's zone where its head sets one. This device's own stands in for a network that has none, for a head that
// can't be read and for a zone that this release doesn't know, and the answer says which it is.
func TestTheTimeZoneIsTheNetworksOrSaysWhose(t *testing.T) {
	net := newTestConfigNet(t)
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Fatal(err)
	}
	own := &TimeZone{Location: kolkata, Name: "Asia/Kolkata"}
	requireOwn := func(state *ConfigState, unknown string) {
		t.Helper()
		if zone := state.timeZone(own); zone.Location != kolkata || zone.IsNetworks || zone.Unknown != unknown || zone.Text() != "Asia/Kolkata, this device's own time zone" {
			t.Errorf("%+v", zone)
		}
	}
	requireOwn(nil, "")
	requireOwn(net.log.State(), "")
	set := &protocol.NetworkTimeZone{Name: "America/Chicago", SetAtMs: 1_798_557_120_000}
	zone := testTimeZoneState(t, net, 2, &protocol.ServiceSettings{TimeZone: set}).timeZone(own)
	if !zone.IsNetworks || zone.Location.String() != "America/Chicago" || zone.Text() != "America/Chicago, the network's time zone" ||
		zone.Since.Format(time.RFC3339) != "2026-12-29T15:12:00Z" {
		t.Errorf("%+v", zone)
	}
	// a gate reads the rows alone, which don't hold it
	requireOwn(net.everyReader()[2].State(), "")
	requireOwn(testTimeZoneState(t, net, 3, &protocol.ServiceSettings{TimeZone: &protocol.NetworkTimeZone{Name: "America/Later_Town"}}), "America/Later_Town")
	if own.Unknown != "" {
		t.Error("the device's own zone was written to")
	}
}

// No server learns the zone: what a base's rows carry of the settings is the same with one and without.
func TestTheTimeZoneCompilesIntoNoRow(t *testing.T) {
	settings := &protocol.ServiceSettings{AuthFeatures: 5, GoApps: protocol.GoAppsMode_GO_APPS_MODE_OFF}
	without := ConfigProjectionSettings(settings)
	settings.TimeZone = &protocol.NetworkTimeZone{Name: "America/Chicago", SetAtMs: 1_798_557_120_000}
	if with := ConfigProjectionSettings(settings); !proto.Equal(with, without) || !configRowsSettingsMatch(without, settings) {
		t.Errorf("%v, and %v without the zone", with, without)
	}
}

// Readers judge a name's form alone. One that they don't know is no fork.
func TestAHeadsTimeZoneIsAName(t *testing.T) {
	for name, isTaken := range map[string]bool{
		"America/Chicago": true, "America/Later_Town": true, "Etc/GMT+6": true, strings.Repeat("a", 64): true,
		"": false, strings.Repeat("a", 65): false, "America/New York": false, "America/Chicago\n": false, "Amérique/Chicago": false,
	} {
		err := CheckServiceSettings(&protocol.ServiceSettings{TimeZone: &protocol.NetworkTimeZone{Name: name}})
		if (err == nil) != isTaken || err != nil && !errors.Is(err, ErrConfigRule) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// Sign a test setting as the owner of this network.
func testTimeZoneSign(net *testConfigNet) ConfigSignFunction {
	return func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{Body: bytes.Clone(body), SignerId: net.owner.sidecarId.Bytes(), Signature: net.owner.signingKey().Sign(purpose, signedType, body), Type: uint32(signedType)}, nil
	}
}

// A device that gives a zone leaves the one that the head has by then, and a person's change takes its place. Both keep
// the head's other settings.
func TestAGivenTimeZoneLeavesTheOneThatIsThere(t *testing.T) {
	net := newTestConfigNet(t)
	head, err := testConfigHead(t, net).WithFile(ConfigHeadServiceSettingsPath, net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{WitnessBoundHours: 48}))
	if err != nil {
		t.Fatal(err)
	}
	heads, sign := &testServiceSettingsHeads{head: head}, testTimeZoneSign(net)
	give := func(name string) string {
		t.Helper()
		if err := configGiveTimeZone(t.Context(), heads, sign, &protocol.NetworkTimeZone{Name: name, SetAtMs: 7}); err != nil {
			t.Fatal(err)
		}
		settings, _, err := heads.head.ServiceSettings()
		if err != nil || settings.GetWitnessBoundHours() != 48 {
			t.Fatalf("%v: %v", settings, err)
		}
		return settings.GetTimeZone().GetName()
	}
	if name := give("America/Chicago"); name != "America/Chicago" {
		t.Errorf("the first: %s", name)
	}
	first := heads.head
	if name := give("Europe/Berlin"); name != "America/Chicago" || heads.head != first {
		t.Errorf("the second: %s", name)
	}
	filed, err := configSaveServiceSettings(t.Context(), heads, sign, &ServiceSettingsChange{TimeZone: &protocol.NetworkTimeZone{Name: "Europe/Berlin", SetAtMs: 9}})
	if err != nil || filed.GetTimeZone().GetName() != "Europe/Berlin" || filed.GetTimeZone().GetSetAtMs() != 9 || filed.GetWitnessBoundHours() != 48 {
		t.Errorf("a person's: %v, %v", filed, err)
	}
}

// The first head is given both its features and its zone in one record, and keeps a zone that it has.
func TestTheFirstHeadHasItsTimeZone(t *testing.T) {
	net := newTestConfigNet(t)
	signed, sign := 0, testTimeZoneSign(net)
	counted := func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		signed += 1
		return sign(purpose, signedType, body)
	}
	bare, err := testConfigHead(t, net).WithFile(ConfigHeadServiceSettingsPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	head, err := configHeadWithFirstSettings(bare, counted, AuthFeatureAgentRepos, &protocol.NetworkTimeZone{Name: "America/Chicago", SetAtMs: 7})
	if err != nil || signed != 1 {
		t.Fatalf("%d records: %v", signed, err)
	}
	settings, _, err := head.ServiceSettings()
	if err != nil || settings.GetTimeZone().GetName() != "America/Chicago" || settings.GetTimeZone().GetSetAtMs() != 7 || settings.GetAuthFeatures() != uint32(AuthFeatureAgentRepos) {
		t.Fatalf("%v: %v", settings, err)
	}
	for _, zone := range []*protocol.NetworkTimeZone{nil, {Name: "Europe/Berlin", SetAtMs: 9}} {
		if again, err := configHeadWithFirstSettings(head, counted, AuthFeatureAgentRepos, zone); err != nil || again != head || signed != 1 {
			t.Errorf("%v: another head, %v", zone, err)
		}
	}
	if same, err := configHeadWithFirstSettings(bare, counted, 0, nil); err != nil || same != bare {
		t.Errorf("no zone and no feature: %v", err)
	}
}

// Only a host that says its device's zone gives it to a network, and never UTC, which a server has that nobody set.
func TestADeviceGivesAPlaceOrNothing(t *testing.T) {
	for own, want := range map[string]string{"America/Chicago": "America/Chicago", "america/chicago": "America/Chicago", "UTC": "", "Etc/UTC": "", "": "", "EST5EDT": "", "Mars/Olympus": ""} {
		running := &Sidecar{settings: &SidecarSettings{DeviceTimeZone: func() string { return own }}}
		if name := running.timeZoneToGive(); name != want {
			t.Errorf("%q: %q", own, name)
		}
	}
	if name := (&Sidecar{settings: &SidecarSettings{}}).timeZoneToGive(); name != "" {
		t.Errorf("a host that says none: %q", name)
	}
	// an enclave's says UTC, and has nothing of the computer that it runs on
	enclave := &Sidecar{settings: &SidecarSettings{DeviceTimeZone: func() string { return "UTC" }}}
	if zone := enclave.TimeZone(); zone.Location.String() != "UTC" || zone.IsNetworks {
		t.Errorf("an enclave: %+v", zone)
	}
}

// Whoever may change the network's settings changes its zone, by a name that is one, as a person's own act.
func TestWhoSetsTheTimeZone(t *testing.T) {
	ctx := context.Background()
	world := newTestConfigClientWorld(t)
	memberId, _ := world.net.consentedMember("plain member")
	member, _ := testServiceSettingsSidecar(t, world, "plain member laptop", memberId)
	owner, _ := testServiceSettingsSidecar(t, world, "owner laptop", world.net.ownerMemberId)
	for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := owner.SetTimeZone(ctx, "America/Chicago", origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if err := member.SetTimeZone(ctx, "America/Chicago", SidecarActConfirmed); !errors.Is(err, ErrServiceSettingsSigner) {
		t.Errorf("a member: %v", err)
	}
	for name, want := range map[string]string{
		"Chicago":      `there is no such time zone: "Chicago". Did you mean America/Chicago?`,
		"cst":          `there is no such time zone: "cst". Did you mean America/Chicago or Asia/Shanghai?`,
		"Mars/Olympus": `there is no such time zone: "Mars/Olympus". A zone is named after a large city in it, such as America/Chicago or Europe/Berlin`,
	} {
		if err := owner.SetTimeZone(ctx, name, SidecarActConfirmed); !errors.Is(err, ErrTimeZoneUnknown) || err.Error() != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if status, err := member.TimeZoneStatus(); err != nil || status.MayChange || status.IsNetworks {
		t.Errorf("a member reads %+v, %v", status, err)
	}
	if _, err := (&Sidecar{}).TimeZoneStatus(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Errorf("before a verified state: %v", err)
	}
}
