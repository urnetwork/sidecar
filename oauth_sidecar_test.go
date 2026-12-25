//go:build !ios_extension && !sidecar_http && !js

// Connected services' component on a Sidecar (oauth_sidecar.go): until FETCH-M13-01's egress lands, the Sidecar's
// egress opens no window, so no public host is reached in any mode; a private name is reached only through the overlay
// the host installed; and the Sidecar's definitions are the newest verified policy's, so a build from this tree, which
// verifies none, lists no service.

package sidecar

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// The stand-in for FETCH-M13-01's dialer refuses every session, in every mode, before a byte leaves.
func TestServiceEgressUnlandedRefusesEveryHost(t *testing.T) {
	egress, err := NewServiceEgress(&ServiceEgressArgs{Dialer: serviceEgressUnlandedDialer{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []*ComputeRoutePolicy{
		{Enabled: true, Egress: AclComputeEgressAuto},
		{Enabled: true, Egress: AclComputeEgressDirect},
		{Enabled: true, Egress: AclComputeEgressExits, Exit: "tag:exit"},
	} {
		session, err := egress.Session(&ServiceEgressSessionArgs{Policy: policy, Hosts: []*ServiceEgressHost{{Name: "api.service.example", Port: 443}}})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.service.example/", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = session.Do(request)
		if ServiceErrorCodeOf(err) != ServiceCodeUnreachable || !errors.Is(err, ErrServiceEgressUnavailable) {
			t.Errorf("%s: %v, want unreachable for want of an egress", policy.Egress, err)
		}
		session.Close()
	}
}

// A Sidecar's definitions read attestation's store at each call: with no attestation component the source answers
// its error and lists nothing; with one, a build that verifies no policy lists no service, so nothing is connectable.
func TestSidecarServiceDefinitionsListNoneWithoutPolicy(t *testing.T) {
	sidecar := testComputeSidecar()
	if _, err := sidecar.ServiceDefinitions(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Errorf("before the components: %v", err)
	}
	sidecar.compute.Store(newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(oauthComponentName, newOauthComponent, nil),
	}))
	source, err := sidecar.ServiceDefinitions()
	if err != nil {
		t.Fatal(err)
	}
	if definitions, err := source.ServiceDefinitions(); !errors.Is(err, ErrComputeComponentUnavailable) || definitions != nil {
		t.Errorf("with no attestation component: %v, %v", definitions, err)
	}

	if computePolicyReleaseKeys != "" {
		t.Skip("this build pins a release key, whose copy may carry services")
	}
	withAttest := testComputeSidecar()
	withAttest.compute.Store(newSidecarComputeComponents(withAttest, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(oauthComponentName, newOauthComponent, nil),
		newSidecarComputeRegistration(computeAttestComponentName, newComputeAttest, nil),
	}))
	source, err = withAttest.ServiceDefinitions()
	if err != nil {
		t.Fatal(err)
	}
	definitions, err := source.ServiceDefinitions()
	if err != nil || definitions == nil || len(definitions.List()) != 0 || definitions.Get("google") != nil || definitions.Get("microsoft") != nil {
		t.Errorf("a build with no verified policy: %v, %v", definitions, err)
	}
}

// An overlay whose names under net.example are private, each at one overlay address, and whose every dial is refused,
// noting where it was asked to go.
type testOauthRefusingOverlay struct {
	stateLock sync.Mutex
	dials     []netip.AddrPort
}

func (self *testOauthRefusingOverlay) PrivateName(host string) bool {
	return strings.HasSuffix(host, ".net.example")
}

func (self *testOauthRefusingOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	return netip.MustParseAddr("100.64.0.5"), false, nil
}

func (self *testOauthRefusingOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dials = append(self.dials, address)
	return nil, errors.New("planted overlay refusal")
}

func (self *testOauthRefusingOverlay) dialCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.dials)
}

// A private name is refused until the host installs its overlay, reached through it from then on, and refused again once
// the host removes it; a second install replaces the first, which its own removal then leaves in place.
func TestSidecarServiceEgressOverlayInstalled(t *testing.T) {
	sidecar := testComputeSidecar()
	if _, err := sidecar.InstallServiceEgressOverlay(&testOauthRefusingOverlay{}); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Errorf("an install before the components: %v", err)
	}
	sidecar.compute.Store(newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(oauthComponentName, newOauthComponent, nil),
	}))
	egress, err := sidecar.ServiceEgress()
	if err != nil {
		t.Fatal(err)
	}
	const name = "calendar.home.net.example"
	if _, err := egress.PrivateKeyPin(context.Background(), name, 443); ServiceErrorCodeOf(err) != ServiceCodeAddressRefused {
		t.Fatalf("no overlay installed: %v", err)
	}
	first := &testOauthRefusingOverlay{}
	removeFirst, err := sidecar.InstallServiceEgressOverlay(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egress.PrivateKeyPin(context.Background(), name, 443); ServiceErrorCodeOf(err) != ServiceCodeUnreachable || first.dialCount() != 1 {
		t.Fatalf("through the installed overlay: %v, %d dials", err, first.dialCount())
	}
	second := &testOauthRefusingOverlay{}
	removeSecond, err := sidecar.InstallServiceEgressOverlay(second)
	if err != nil {
		t.Fatal(err)
	}
	removeFirst()
	if _, err := egress.PrivateKeyPin(context.Background(), name, 443); ServiceErrorCodeOf(err) != ServiceCodeUnreachable || second.dialCount() != 1 || first.dialCount() != 1 {
		t.Fatalf("the replacing overlay after the first's removal: %v, %d and %d dials", err, first.dialCount(), second.dialCount())
	}
	removeSecond()
	if _, err := egress.PrivateKeyPin(context.Background(), name, 443); ServiceErrorCodeOf(err) != ServiceCodeAddressRefused || second.dialCount() != 1 {
		t.Errorf("after the removal: %v", err)
	}
}

// Each connection event raises the Sidecar's own, which names nothing: a connection the provider ended while the person
// looks at another screen reads so when its screen reads again.
func TestSidecarTellsScreensOfConnectionEvents(t *testing.T) {
	sidecar := testComputeSidecar()
	sidecar.compute.Store(newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectComponentName, newSidecarConnect, (*connectComponent).close),
	}))
	defer sidecar.closeComputeComponents()
	connector, err := sidecar.Connector()
	if err != nil {
		t.Fatal(err)
	}
	events := []SidecarEvent{}
	defer sidecar.AddEventCallback(func(event SidecarEvent) { events = append(events, event) })()
	connector.emit(NewConnectionEvent(ConnectionEventRejected, &Connection{Label: "work", State: ConnectionStateRejected}))
	if len(events) != 1 || events[0].Kind != SidecarEventConnection || events[0].RepoId != nil || events[0].Path != "" {
		t.Fatalf("the screens heard %+v", events)
	}
}
