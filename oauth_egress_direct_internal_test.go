//go:build !ios_extension && !sidecar_http && !js

// The direct route's parts on a Sidecar (oauth_egress_direct.go, fetch_egress_sidecar.go; DESIGN-COMPUTE §25.8, §22.4,
// QD-1466): a direct session's resolver has no host path whatever its caller enables, and the Sidecar's dialer sends
// direct to the direct route its caller composed and nothing else there, auto and exits to SidecarEgress as before,
// which still refuses direct.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/connect"
)

// Whatever its caller's resolver settings enable, a direct session's DoH asks the remote DoH servers alone: no local
// DoH server, no plain resolver of the host's or the remote's, no bootstrap names, no regional servers, no proxy, no
// callbacks; with no dial of the caller's, its resolvers and its pins take connect's host dialer; and the caller's
// settings are left as they were.
func TestServiceEgressDirectResolverHasNoHostPath(t *testing.T) {
	wide := connect.DefaultDnsResolverSettings()
	wide.EnableLocalDoh = true
	wide.EnableLocalDns = true
	wide.EnableRemoteDns = true
	wide.LocalDohUrlsIpv4 = []string{"https://192.0.2.1/dns-query"}
	direct, err := NewServiceEgressDirect(&ServiceEgressDirectArgs{Network: testEgressNoNetwork{}, DnsResolverSettings: wide})
	if err != nil {
		t.Fatal(err)
	}
	resolver := direct.resolverSettings
	if !resolver.EnableRemoteDoh || resolver.EnableLocalDoh || resolver.EnableLocalDns || resolver.EnableRemoteDns ||
		resolver.LocalDohUrlsIpv4 != nil || resolver.LocalDohUrlsIpv6 != nil || resolver.LocalDnsIpv4 != nil ||
		resolver.LocalDnsIpv6 != nil || resolver.RemoteDnsIpv4 != nil || resolver.RemoteDnsIpv6 != nil {
		t.Errorf("the direct route's resolver %+v", resolver)
	}
	if !slices.Equal(resolver.RemoteDohUrlsIpv4, wide.RemoteDohUrlsIpv4) || len(resolver.RemoteDohUrlsIpv4) == 0 {
		t.Errorf("the remote DoH servers %v", resolver.RemoteDohUrlsIpv4)
	}
	doh := direct.dohSettings()
	if doh.DnsResolverSettings != resolver || doh.BootstrapPlainDnsDomains != nil || doh.RegionalRemoteDoh ||
		doh.IngressCountryCode != "" || doh.DohServerResolvedCallback != nil || doh.DohResultCallback != nil ||
		doh.ProxySettings != nil || doh.MemoryTarget != nil || doh.ServerStatsSeed != nil {
		t.Errorf("a session's DoH settings %+v", doh)
	}
	if doh.DialContextSettings != nil || direct.resolverDial != nil || direct.pinnedDial == nil {
		t.Errorf("with no dial of the caller's, the resolvers or the pins left connect's host dialer")
	}
	if !wide.EnableLocalDoh || !wide.EnableLocalDns || !wide.EnableRemoteDns || len(wide.RemoteDnsIpv4) == 0 {
		t.Errorf("the caller's settings were changed")
	}
}

// What the recording direct route answers every session.
var errTestServiceDirectAnswered = errors.New("planted: the direct route answered")

// A direct route that records what it is asked and answers errTestServiceDirectAnswered.
type testServiceDirectRecording struct {
	stateLock sync.Mutex
	asked     []*ServiceEgressDialArgs
}

func (self *testServiceDirectRecording) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, args)
	return nil, errTestServiceDirectAnswered
}

func (self *testServiceDirectRecording) askedArgs() []*ServiceEgressDialArgs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// The Sidecar's dialer sends direct to the direct route its caller composed, and auto and exits to SidecarEgress as
// before, whose own refusal they answer; SidecarEgress still refuses direct (IC-7); a caller that composes no direct
// route, the direct inference path, has direct refused; and connected services' component composes the Sidecar's own
// direct route, which reads the Sidecar's network as each session opens, so a call under direct answers unreachable
// while that network is unknown, before anything leaves.
func TestServiceEgressDirectBesideSidecarEgress(t *testing.T) {
	sidecar := testComputeSidecar()
	sidecar.compute.Store(newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchComponentName, newFetchComponent, closeFetchComponent),
		newSidecarComputeRegistration(oauthComponentName, newOauthComponent, nil),
	}))
	fetch, err := sidecarComputeComponent[fetchComponent](sidecar, fetchComponentName)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetchComponent(fetch)
	ctx := context.Background()
	recording := &testServiceDirectRecording{}
	dialer := &sidecarServiceEgressDialer{sidecar: sidecar, direct: recording}
	for _, args := range []*ServiceEgressDialArgs{
		{Egress: AclComputeEgressAuto},
		{Egress: AclComputeEgressExits, Exit: "tag:exit"},
	} {
		// the egress's own refusal: no bridge compile holds the Sidecar's network
		if _, err := dialer.Session(ctx, args); !errors.Is(err, ErrServiceEgressUnavailable) || SidecarEgressCodeOf(err) != SidecarEgressCodeNetworkUnknown {
			t.Errorf("%s: %v, want the egress's refusal", args.Egress, err)
		}
	}
	if asked := recording.askedArgs(); len(asked) != 0 {
		t.Errorf("auto or exits reached the direct route: %+v", asked)
	}
	if _, err := dialer.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}); !errors.Is(err, errTestServiceDirectAnswered) {
		t.Errorf("direct: %v, want the direct route's answer", err)
	}
	if asked := recording.askedArgs(); len(asked) != 1 || asked[0].Egress != AclComputeEgressDirect {
		t.Errorf("the direct route was asked %+v", asked)
	}

	inference := &sidecarServiceEgressDialer{sidecar: sidecar}
	if _, err := inference.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}); !errors.Is(err, ErrServiceEgressUnavailable) || SidecarEgressCodeOf(err) != "" {
		t.Errorf("direct with no route composed: %v", err)
	}
	if _, err := fetch.egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressDirect}); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
		t.Errorf("the egress under direct: %v, want egress_unavailable", err)
	}

	oauth, err := sidecarComputeComponent[oauthComponent](sidecar, oauthComponentName)
	if err != nil {
		t.Fatal(err)
	}
	composed, ok := oauth.egress.dialer.(*sidecarServiceEgressDialer)
	if !ok {
		t.Fatalf("connected services dial through %T", oauth.egress.dialer)
	}
	if _, ok := composed.direct.(*ServiceEgressDirect); !ok {
		t.Fatalf("connected services' direct route is %T", composed.direct)
	}
	if _, err := composed.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}); !errors.Is(err, ErrServiceEgressUnavailable) || SidecarEgressCodeOf(err) != SidecarEgressCodeNetworkUnknown {
		t.Errorf("a direct session with the Sidecar's network unknown: %v", err)
	}
	session, err := oauth.egress.Session(&ServiceEgressSessionArgs{
		Policy: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressDirect},
		Hosts:  []*ServiceEgressHost{{Name: "api.service.example", Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.service.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Do(request); ServiceErrorCodeOf(err) != ServiceCodeUnreachable || !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("a call under direct with the network unknown: %v, want unreachable", err)
	}
}
