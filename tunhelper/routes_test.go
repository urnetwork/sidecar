// The helper chooses a bounded set of public ranges and a single
// private resolver. The caller cannot change the local list.

package tunhelper

import (
	"net/netip"
	"slices"
	"testing"
)

// A pre-existing range needs two routes and a host route needs one.
// Ignore duplicates, ranges already covered more closely and local LANs.
func TestTunnelMoreSpecific(t *testing.T) {
	all := slices.Concat(PublicRoutes(netip.MustParsePrefix("0.0.0.0/0")), PublicRoutes(netip.MustParsePrefix("::/0")))
	prefixes := func(names ...string) []netip.Prefix {
		var result []netip.Prefix
		for _, name := range names {
			result = append(result, netip.MustParsePrefix(name))
		}
		return result
	}
	held := prefixes("0.0.0.0/0", "::/0", "100.64.1.2/32", "fc00::/7", "198.51.100.0/24", "198.51.100.0/24", "203.0.113.2/32", "2001:db8::/64", "2001:db8:1::1/128")
	want := prefixes("198.51.100.0/25", "198.51.100.128/25", "203.0.113.2/32", "2001:db8::/65", "2001:db8:0:0:8000::/65", "2001:db8:1::1/128")
	if got, ok := MoreSpecific(all, held); !ok || !slices.Equal(got, want) {
		t.Fatalf("extra routes %v, complete %v", got, ok)
	}
	many := []netip.Prefix{}
	address := netip.MustParseAddr("2001:db8::1")
	for range 513 {
		many = append(many, netip.PrefixFrom(address, 128))
		address = address.Next()
	}
	if got, ok := MoreSpecific(all, many[:512]); !ok || !slices.Equal(got, many[:512]) {
		t.Fatal("refused at the limit")
	}
	if got, ok := MoreSpecific(all, many); ok || len(got) != 0 {
		t.Fatal("accepted incomplete protection")
	}
}

// The default requires a private resolver on a requested route.
func TestTunnelFullResolver(t *testing.T) {
	set := &Set{DefaultTraffic: true, Resolver: netip.MustParseAddr("100.72.0.53"), Routes: []netip.Prefix{netip.MustParsePrefix("100.72.0.0/16")}}
	if set.FullResolver() {
		t.Fatal("an older client took all names")
	}
	set.TunnelDns = true
	if !set.FullResolver() || !slices.Equal(set.NameZones(true), []string{"."}) || len(set.NameZones(false)) != 0 {
		t.Fatal("a tunnel without private names needs its resolver too")
	}
	for _, address := range []string{"100.74.0.53", "203.0.113.53"} {
		set.Resolver = netip.MustParseAddr(address)
		if set.FullResolver() {
			t.Fatal("accepted resolver outside the tunnel")
		}
	}
}
