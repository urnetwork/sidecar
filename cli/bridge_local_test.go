package cli

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// A computer's networks in words: "1 is 10.20.0.5/24" is interface 1's own address, "1 by 10.20.0.1" its default router,
// "1 to 198.51.100.0/24 by 10.20.0.9" another route's, "dns 10.20.0.2" a DNS server that the system has for no interface,
// and "1 dns 10.20.0.2" one that it has for interface 1.
func testUrTunLocal(t *testing.T, local *urTunLocal, words ...string) []string {
	t.Helper()
	for _, one := range words {
		fields := strings.Fields(one)
		if fields[0] == "dns" {
			local.addResolver(netip.MustParseAddr(fields[1]))
			continue
		}
		index := uint64(fields[0][0] - '0')
		last := fields[len(fields)-1]
		switch fields[1] {
		case "is":
			prefix := netip.MustParsePrefix(last)
			local.addOwn(index, prefix.Addr(), prefix.Bits())
		case "by":
			local.addRouter(index, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParseAddr(last))
		case "to":
			local.addRouter(index, netip.MustParsePrefix(fields[2]), netip.MustParseAddr(last))
		case "dns":
			local.addNamed(netip.MustParseAddr(last), local.joined[index])
		}
	}
	texts := []string{}
	for _, address := range local.sorted() {
		texts = append(texts, address.String())
	}
	return texts
}

// Which addresses stay with the computer's own networks, where a block of the network's, 10.20.0.0/16 with its resolver
// 10.20.0.53, lies beside them.
func TestLocalRoutersAndDnsServersAreWhereTheComputerJoined(t *testing.T) {
	const hotel, home = "1 is 10.20.0.5/24", "1 is 192.0.2.5/24"
	for _, c := range []struct {
		name  string
		words []string
		want  string
	}{
		{"a home", []string{home, "1 by 192.0.2.1", "dns 192.0.2.2"}, "192.0.2.1 192.0.2.2 192.0.2.5"},
		{"routers and DNS servers anywhere outside the block", []string{home, "1 by 198.51.100.1", "1 to 203.0.113.0/24 by 198.51.100.2", "dns 203.0.113.9", "1 dns 203.0.113.53"},
			"192.0.2.5 198.51.100.1 198.51.100.2 203.0.113.9 203.0.113.53"},
		{"a hotel in the block", []string{hotel, "1 by 10.20.0.1", "dns 10.20.0.2", "1 dns 10.20.0.3"}, "10.20.0.1 10.20.0.2 10.20.0.3 10.20.0.5"},
		{"its other routers", []string{hotel, "1 by 10.20.0.1", "1 to 198.51.100.0/24 by 10.20.0.9"}, "10.20.0.1 10.20.0.5"},
		{"its router and DNS server at the resolver's address", []string{hotel, "1 by 10.20.0.53", "dns 10.20.0.53", "1 dns 10.20.0.53"}, "10.20.0.5"},
		{"a home with all of them in the block", []string{home, "1 by 10.20.9.9", "1 to 198.51.100.0/24 by 10.20.9.8", "dns 10.20.9.7", "1 dns 10.20.9.6"}, "192.0.2.5"},
		{"a home beside the hotel", []string{hotel, "2 is 192.0.2.5/24", "2 by 10.20.0.1", "2 dns 10.20.0.2"}, "10.20.0.5 192.0.2.5"},
		{"a range too wide for a network", []string{"1 is 10.20.0.5/1", "1 by 10.20.9.9", "dns 10.20.9.9"}, "10.20.0.5"},
		{"no range", []string{"1 is 10.20.0.5/0", "1 by 10.20.9.9", "dns 10.20.9.9"}, "10.20.0.5"},
		{"an address alone", []string{"1 is 10.20.0.5/32", "1 by 10.20.0.1"}, "10.20.0.5"},
	} {
		local := newUrTunLocal([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, []netip.Addr{netip.MustParseAddr("10.20.0.53")})
		if got := testUrTunLocal(t, local, c.words...); !slices.Equal(got, strings.Fields(c.want)) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// without a block, as before the network has one, each counts
	if got := testUrTunLocal(t, newUrTunLocal(nil, nil), home, "1 by 10.20.9.9", "1 to 198.51.100.0/24 by 10.20.9.8", "dns 10.20.9.7"); len(got) != 4 {
		t.Errorf("without a block: %v", got)
	}
}
