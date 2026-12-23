package socketsservice_test

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/socketsservice"
)

// MAILDNS-16. Only the exact reserved host and this receiver's current leaf can accompany a system listen.
// An ALPN challenge is forbidden even when the supplied claim agrees with the facts.
func TestTlsListenReceiverPolicyNames(t *testing.T) {
	scene := newTestTlsListenScene(t, nil)
	scene.systemPublish()
	now := scene.clock.Now()
	valid := now.Add(time.Millisecond)
	host := "mta-sts.customer.example"
	scene.facts.CustomCertified = []*socketsservice.TlsListenCustomName{
		{SidecarId: scene.sidecarId, Owner: "mta-sts", Name: host, NotAfter: valid},
		{SidecarId: scene.sidecarId, Owner: "mta-sts", Name: "mta-sts.late.example", NotAfter: now},
		{SidecarId: testSocketId(), Owner: "mta-sts", Name: "mta-sts.other.example", NotAfter: valid},
		{SidecarId: scene.sidecarId, Owner: "blog", Name: "mta-sts.blog.example", NotAfter: valid},
		{SidecarId: scene.sidecarId, Owner: "*", Name: "mta-sts.alias.example", NotAfter: valid},
		{SidecarId: scene.sidecarId, Owner: "mta-sts", Name: "blog.customer.example", NotAfter: valid},
		{SidecarId: scene.sidecarId, Owner: "mta-sts", Name: "*.customer.example", NotAfter: valid},
	}
	scene.facts.AcmeClaims = []*socketsservice.TlsListenAcmeClaim{{SidecarId: scene.sidecarId, Owner: "mta-sts", Name: host, ClaimSeq: 3}}
	registration := scene.check.Registration
	registration.CertifiedNames = []string{host, "mta-sts.unknown.example"}
	for _, row := range scene.facts.CustomCertified {
		registration.CertifiedNames = append(registration.CertifiedNames, row.Name)
	}
	registration.AcmeNames = []*sidecar.SocketAcmeName{{Name: host, ClaimSeq: 3}}
	if err := scene.validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(registration.CertifiedNames, []string{host}) || len(registration.AcmeNames) != 0 {
		t.Fatalf("receiver kept %v, claims %v", registration.CertifiedNames, registration.AcmeNames)
	}
	// the network's alias has its policy host, for the receiver whose certificate names the alias's pair and no other
	scene.facts.CustomCertified = []*socketsservice.TlsListenCustomName{
		{SidecarId: scene.sidecarId, Owner: socketsservice.TlsListenCustomNameAnyOwner, Name: "ravenwood.root.example", NotAfter: valid},
		{SidecarId: scene.sidecarId, Owner: socketsservice.TlsListenCustomNameAnyOwner, Name: "late.root.example", NotAfter: now},
		{SidecarId: testSocketId(), Owner: socketsservice.TlsListenCustomNameAnyOwner, Name: "other.root.example", NotAfter: valid},
	}
	registration.CertifiedNames = []string{
		"mta-sts.ravenwood.root.example", "ravenwood.root.example", "web.ravenwood.root.example", "mta-sts.late.root.example", "mta-sts.other.root.example",
	}
	if err := scene.validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(registration.CertifiedNames, []string{"mta-sts.ravenwood.root.example"}) {
		t.Fatalf("receiver kept %v of its alias's names", registration.CertifiedNames)
	}
	scene.check.Listen = &socketsservice.SocketGateVerdict{}
	if err := scene.validate(); err == nil {
		t.Fatal("former receiver retained system publication")
	}
}
