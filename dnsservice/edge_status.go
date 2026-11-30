// What a block's prober says of the block each round (owner decisions 808, 810; QD-1458's sixth answer):
// the serial its edge answers each root at, the NS addresses that view answers, and whether its host's
// signer answers. The NS a block serves behind come from its view's <ns>.<root> A and AAAA, which the
// journal carries, rather than from dns.yml's glue, so moving an NS to another edge's address is one
// journal write that every block follows with no restart (§12.6's runbook).

package dnsservice

import (
	"net/netip"

	"github.com/miekg/dns"
)

// Each root edge serves, with the serial it answers at and the NS addresses its view answers.
func (self *DnsEdge) ServedStatus() []DnsProberServed {
	served := []DnsProberServed{}
	for _, root := range self.settings.Roots {
		entry := DnsProberServed{Root: root, NsAddresses: map[string][]netip.Addr{}}
		entry.Serial, _ = self.ServedSerial(root)
		if serving := self.servings[root].Load(); serving != nil {
			for _, label := range self.settings.Ns {
				if addresses := serving.view.hostAddresses(label + "." + root); len(addresses) != 0 {
					entry.NsAddresses[label] = addresses
				}
			}
		}
		served = append(served, entry)
	}
	return served
}

// The A and AAAA owner's own rows answer, unmapped: what a view holds there, with no wildcard or copy, as
// the NS addresses are rows of their own.
func (self *ZoneView) hostAddresses(owner string) []netip.Addr {
	node := self.names.get(owner)
	if node == nil {
		return nil
	}
	addresses := []netip.Addr{}
	for _, rrType := range []uint16{dns.TypeA, dns.TypeAAAA} {
		rrset := node.rrset(rrType)
		if rrset == nil {
			continue
		}
		for _, record := range rrset.records {
			var ip []byte
			switch typed := record.(type) {
			case *dns.A:
				ip = typed.A
			case *dns.AAAA:
				ip = typed.AAAA
			}
			if address, ok := netip.AddrFromSlice(ip); ok {
				addresses = append(addresses, address.Unmap())
			}
		}
	}
	return addresses
}

// A block's status over edge and signer, as a prober reads it each round. signer nil, or one that signs
// in this process, reads as up; a DnsSignerClient answers as it last found its signer.
func NewDnsEdgeStatus(edge *DnsEdge, signer DnsZskSigner) func() *DnsProberStatus {
	return func() *DnsProberStatus {
		signerUp := true
		if client, ok := signer.(*DnsSignerClient); ok {
			signerUp, _ = client.Up()
		}
		return &DnsProberStatus{Served: edge.ServedStatus(), SignerUp: signerUp}
	}
}
