package tunhelper

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The cards' routes in words: "10.20.0.0/24" is a card's own network, "0.0.0.0/0 by 10.20.0.1" a router's, and
// "10.20.9.9/32 alone" one handed out without a router. "second 10.20.5.0/24" is another card's.
func testCards(t *testing.T, words ...string) []CardRoute {
	t.Helper()
	cards := []CardRoute{}
	for _, word := range words {
		card := uint64(1)
		if of, second := strings.CutPrefix(word, "second "); second {
			word, card = of, 2
		}
		to, router, routed := strings.Cut(strings.TrimSuffix(word, " alone"), " by ")
		prefix, own, by := netip.MustParsePrefix(to), netip.MustParseAddr("192.0.2.9"), netip.Addr{}
		if routed {
			by = netip.MustParseAddr(router)
		}
		if !strings.HasSuffix(word, " alone") {
			own = prefix.Addr()
		}
		cards = append(cards, NewCardRoute(card, prefix, by, own))
	}
	return cards
}

func testTexts(ranges []netip.Prefix) string {
	texts := []string{}
	for _, one := range ranges {
		texts = append(texts, one.String())
	}
	return strings.Join(texts, " ")
}

func testParse(t *testing.T, words string) []netip.Prefix {
	t.Helper()
	ranges := []netip.Prefix{}
	for _, word := range strings.Fields(words) {
		ranges = append(ranges, netip.MustParsePrefix(word))
	}
	return ranges
}

// Who has what of the network's own ranges, beside a local network that has routes for them, as a hotel's that happens to use
// the same addresses.
func TestOwnRangesBesideALocalNetwork(t *testing.T) {
	const random, chosen = "100.72.0.0/16", "10.20.0.0/16"
	// what ur asks for of each: the resolver and a device, and the whole block, or what is left of it around 10.20.0.1
	const singles, whole, around = "100.72.0.53/32 100.72.9.9/32", "10.20.0.0/16", "10.20.0.0/32 10.20.0.2/31 10.20.0.4/30 10.20.0.128/25 10.20.128.0/17"
	for _, c := range []struct {
		name    string
		own     string
		routes  string
		traffic bool
		cards   []string
		left    string
		handed  string
		part    int
	}{
		{"nothing of it", random, singles, false, []string{"0.0.0.0/0 by 192.0.2.1", "192.0.2.0/24"}, "", "", 0},
		{"a modem's default route, which names no router", chosen, whole, false, []string{"0.0.0.0/0"}, "", "", 0},
		// a router's
		{"the resolver's address", random, singles, false, []string{"100.72.0.53/32 by 192.0.2.1"}, "", "100.72.0.53/32", 0},
		{"the resolver's address", random, singles, true, []string{"100.72.0.53/32 by 192.0.2.1"}, "", "100.72.0.53/32", 0},
		{"the resolver's address without a router", random, singles, false, []string{"100.72.0.53/32 alone"}, "", "100.72.0.53/32", 0},
		{"both halves, wider than each address", random, singles, false, []string{"100.72.0.0/17 by 192.0.2.1", "100.72.128.0/17 by 192.0.2.1"}, "", "", 0},
		{"both halves of a chosen block", chosen, whole, false, []string{"10.20.0.0/17 by 192.0.2.1", "10.20.128.0/17 by 192.0.2.1"}, "", "10.20.0.0/17 10.20.128.0/17", 0},
		{"the same range, twice", chosen, whole, true, []string{"10.20.0.0/16 by 192.0.2.1", "10.20.0.0/16 by 192.0.2.2"}, "", "10.20.0.0/16", 0},
		{"a wider one", chosen, whole, false, []string{"10.0.0.0/8 by 192.0.2.1"}, "", "", 0},
		// the local network's own
		{"its range around single addresses", random, singles, false, []string{"100.72.0.0/16", "0.0.0.0/0 by 100.72.0.1"}, "", "", 0},
		{"its router at the resolver's address", random, singles, false, []string{"100.72.0.0/24", "0.0.0.0/0 by 100.72.0.53"}, "", "", 0},
		{"a hotel in a chosen block, just joined", chosen, whole, true, []string{"10.20.0.0/24", "0.0.0.0/0 by 10.20.0.1"}, whole, "", 0},
		{"the same, and the addresses cut out", chosen, around, true, []string{"10.20.0.0/24", "0.0.0.0/0 by 10.20.0.1"}, "", "", 0},
		{"the same with ur's sockets unbound", chosen, around, false, []string{"10.20.0.0/24", "0.0.0.0/0 by 10.20.0.1"},
			"10.20.0.0/32 10.20.0.2/31 10.20.0.4/30 10.20.0.128/25", "", 0},
		{"a second network in a chosen block", chosen, whole, true, []string{"10.20.5.0/24"}, "", "", 0},
		{"a local network as wide as the block", chosen, whole, true, []string{"10.20.0.0/16"}, whole, "", 0},
		// a router is one where the local network is, and the default one alone
		{"a route by an address of a chosen block", chosen, whole, false, []string{"192.0.2.0/24", "198.51.100.0/24 by 10.20.9.9"}, "", "", 0},
		{"a default route by one", chosen, whole, false, []string{"192.0.2.0/24", "0.0.0.0/0 by 10.20.9.9"}, "", "", 0},
		{"a default route by one of another card's network", chosen, whole, true,
			[]string{"10.20.5.0/24", "second 192.0.2.0/24", "second 0.0.0.0/0 by 10.20.5.9"}, "", "", 0},
		{"a hotel's second router, which ur leaves in", chosen, around, true,
			[]string{"10.20.0.0/24", "0.0.0.0/0 by 10.20.0.1", "198.51.100.0/24 by 10.20.0.130"}, "", "", 0},
		// what isn't the network's own
		{"a home's range", random, "192.168.1.0/24", false, []string{"192.168.1.0/24", "0.0.0.0/0 by 192.168.1.1"}, "", "", 0},
		{"parts of a home's range", random, "192.168.0.0/16", false, []string{"192.168.1.0/24", "192.168.2.0/24 by 192.168.1.1"}, "", "", 1},
		// private IPv6, drawn at random too
		{"the translator's range", "fd12:3456:789a::/48", "fd12:3456:789a:1::/64", false, []string{"fd12:3456:789a:1::/65 by fe80::1"}, "", "fd12:3456:789a:1::/65", 0},
	} {
		set := &Set{Own: testParse(t, c.own), Routes: testParse(t, c.routes), DefaultTraffic: c.traffic, Resolver: netip.MustParseAddr("100.72.0.53")}
		beside := set.Beside(testCards(t, c.cards...))
		if testTexts(beside.Left) != c.left || testTexts(beside.HandedOut) != c.handed || beside.PartCount != c.part {
			t.Errorf("%s, default traffic %v: %+v", c.name, c.traffic, beside)
		}
	}
}

func TestHalvesWinOverEachRangeHandedOut(t *testing.T) {
	beside := &Beside{HandedOut: testParse(t, "10.20.0.0/16 10.20.0.0/17 10.20.9.8/31 10.20.9.9/32")}
	halves, singles := beside.Halves()
	if testTexts(halves) != "10.20.128.0/17 10.20.0.0/18 10.20.64.0/18 10.20.9.8/32" || testTexts(singles) != "10.20.9.9/32" {
		t.Fatalf("halves %s, singles %s", testTexts(halves), testTexts(singles))
	}
	// whatever is handed out, no address of it goes by a longer route of the router's
	for _, text := range []string{"10.20.0.1", "10.20.127.1", "10.20.128.1", "10.20.9.8"} {
		longest := func(ranges []netip.Prefix) int {
			bits := -1
			for _, one := range ranges {
				if one.Contains(netip.MustParseAddr(text)) {
					bits = max(bits, one.Bits())
				}
			}
			return bits
		}
		if longest(halves) <= longest(beside.HandedOut) {
			t.Errorf("%s goes by the router's", text)
		}
	}
	if !slices.Equal(singles, beside.HandedOut[3:]) {
		t.Errorf("%v", singles)
	}
}

// A name is asked only of a resolver to which the tunnel has the longest route.
func TestTheLongestRouteLeads(t *testing.T) {
	for _, c := range []struct {
		tunnel string
		others string
		want   bool
	}{
		{"", "", false}, {"100.72.0.0/16", "", true}, {"100.73.0.0/16", "", false}, {"100.72.0.0/16", "100.64.0.0/10 0.0.0.0/0", true},
		{"100.72.0.0/16", "100.72.0.53/32", false}, {"100.72.0.0/16 100.72.0.53/32", "100.72.0.53/32", true}, {"64.0.0.0/2", "100.64.0.0/10", false},
	} {
		if got := Leads(netip.MustParseAddr("100.72.0.53"), testParse(t, c.tunnel), testParse(t, c.others)); got != c.want {
			t.Errorf("%q beside %q: %v", c.tunnel, c.others, got)
		}
	}
	if Leads(netip.Addr{}, testParse(t, "0.0.0.0/0"), nil) {
		t.Error("no address is reached")
	}
}

func TestOwnRangesHaveTheBoundsOfRoutes(t *testing.T) {
	if err := (&Set{Own: testParse(t, "10.20.0.0/16 fd12:3456:789a:1::/96")}).Check(); err != nil {
		t.Error(err)
	}
	for _, own := range [][]netip.Prefix{testParse(t, "0.0.0.0/1"), testParse(t, "2001:db8::/48"), {netip.Prefix{}}, slices.Repeat(testParse(t, "10.20.0.0/16"), ownMaxCount+1)} {
		if (&Set{Own: own}).Check() == nil {
			t.Errorf("%d ranges, %v", len(own), own[0])
		}
	}
}
