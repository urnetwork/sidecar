// The wire and its bounds: each at its edge and one past it.

package tunhelper

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func testWire(body string) io.Reader {
	return bytes.NewReader(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
}

func TestMessageGoesThere(t *testing.T) {
	sent := &Set{
		Addresses:      []netip.Addr{netip.MustParseAddr("100.72.3.7"), netip.MustParseAddr("fd12::1")},
		Routes:         []netip.Prefix{netip.MustParsePrefix("100.72.0.0/16"), netip.MustParsePrefix("fd12:0:0:1::/96")},
		Zones:          []string{"plum.ur.network", "72.100.in-addr.arpa"},
		Resolver:       netip.MustParseAddr("100.72.0.53"),
		DefaultTraffic: true,
		Keep:           []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}
	if err := sent.Check(); err != nil {
		t.Fatal(err)
	}
	wire, err := Encode(sent)
	if err != nil {
		t.Fatal(err)
	}
	got := &Set{}
	if err := Read(bytes.NewReader(wire), got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Addresses, sent.Addresses) || !slices.Equal(got.Routes, sent.Routes) || !slices.Equal(got.Zones, sent.Zones) ||
		got.Resolver != sent.Resolver || !got.DefaultTraffic || !slices.Equal(got.Keep, sent.Keep) {
		t.Fatalf("got %+v", got)
	}
}

func TestReadRefusesWhatIsNoMessage(t *testing.T) {
	for _, body := range []string{
		``, `{`, `null`, " \tnull\n", `[]`, `7`, `{"protocol":"1"}`, `{"protocol":1,"path":"/etc"}`, `{"protocol":1}{}`, `{"protocol":1} x`,
		`{"protocol":1.5}`, `{"protocol":99999999999999999999}`,
	} {
		if err := Read(testWire(body), &Hello{}); err == nil || err == io.EOF {
			t.Errorf("%q read: %v", body, err)
		}
	}
	for _, body := range []string{
		`{"addresses":["100.72.3.7/16"]}`, `{"addresses":["plum"]}`, `{"routes":["100.72.0.0"]}`, `{"routes":[{}]}`,
		`null`, " \tnull\n", `{"zones":"plum"}`, `{"interface":"en0"}`,
	} {
		if err := Read(testWire(body), &Set{}); err == nil {
			t.Errorf("%q read", body)
		}
	}
}

// Both the stream and packet pipe use the same object decoder.
func TestSetRequiresAnObject(t *testing.T) {
	for _, body := range []string{"null", " \tnull\n", "{}", " \n{}"} {
		var wanted Set
		err := Decode([]byte(body), &wanted)
		if (err == nil) != bytes.Contains([]byte(body), []byte("{}")) || wanted.Check() != nil {
			t.Errorf("body %q returned %v", body, err)
		}
	}
}

func TestReadStopsAtTheMostBytes(t *testing.T) {
	// the length alone refuses: no body is waited for, and none is made room for
	if err := Read(bytes.NewReader(binary.BigEndian.AppendUint32(nil, messageMaxByteCount+1)), &Hello{}); err == nil || err == io.EOF {
		t.Fatalf("read: %v", err)
	}
	padded := `{"protocol":1` + strings.Repeat(" ", messageMaxByteCount-len(`{"protocol":1}`)) + `}`
	if err := Read(testWire(padded), &Hello{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Encode(&Set{Zones: []string{strings.Repeat("a", messageMaxByteCount)}}); err == nil {
		t.Fatal("a message too long was written")
	}
}

func TestReadTellsAnEndFromACut(t *testing.T) {
	if err := Read(bytes.NewReader(nil), &Hello{}); err != io.EOF {
		t.Fatalf("an end is %v", err)
	}
	if err := Read(bytes.NewReader([]byte{0, 0}), &Hello{}); err == nil || err == io.EOF {
		t.Fatalf("half a header is %v", err)
	}
	if err := Read(bytes.NewReader([]byte{0, 0, 0, 9, '{'}), &Hello{}); err == nil || err == io.EOF {
		t.Fatalf("half a body is %v", err)
	}
}

func TestAddressBounds(t *testing.T) {
	for text, allowed := range map[string]bool{
		"100.64.0.0": true, "100.127.255.255": true, "100.63.255.255": false, "100.128.0.0": false,
		"10.0.0.1": true, "11.0.0.1": false, "172.16.0.1": true, "172.32.0.1": false, "192.168.1.1": true, "192.169.0.1": false,
		"fd00::1": true, "fc00::1": false, "2001:db8::1": false, "fe80::1": false, "::1": false, "127.0.0.1": false,
		"0.0.0.0": false, "::ffff:10.0.0.1": false, "fd00::1%en0": false,
	} {
		if AddressAllowed(netip.MustParseAddr(text)) != allowed {
			t.Errorf("%s: %v", text, !allowed)
		}
	}
	if AddressAllowed(netip.Addr{}) {
		t.Error("no address is allowed")
	}
}

func TestRouteBounds(t *testing.T) {
	for text, allowed := range map[string]bool{
		"100.72.0.0/16": true, "10.0.0.0/8": true, "198.51.100.0/24": true, "192.0.2.7/32": true,
		"0.0.0.0/0": false, "0.0.0.0/1": false, "128.0.0.0/1": false, "10.0.0.0/7": false, "0.0.0.0/8": false,
		"10.0.0.1/8": false, "127.0.0.0/8": false, "127.0.0.1/32": false, "169.254.1.0/24": false, "224.0.0.0/8": false,
		"239.1.2.3/32": false, "255.255.255.255/32": false,
		"fd12:0:0:1::/96": true, "fd12::/48": true, "fd12::/47": false, "::/0": false, "::/1": false, "2001:db8::/64": false,
		"fe80::/64": false,
	} {
		if RouteAllowed(netip.MustParsePrefix(text)) != allowed {
			t.Errorf("%s: %v", text, !allowed)
		}
	}
	if RouteAllowed(netip.Prefix{}) {
		t.Error("no route is allowed")
	}
}

func TestPartOfDefaultBounds(t *testing.T) {
	for to, want := range map[string]bool{
		"0.0.0.0/0": false, "0.0.0.0/1": true, "12.0.0.0/7": true, "10.0.0.0/8": false, "224.0.0.0/4": false,
		"::/0": false, "8000::/1": true, "fa00::/7": true, "2600::/8": false, "ff00::/8": false, "fc00::/7": false,
	} {
		if part := PartOfDefault(netip.MustParsePrefix(to)); part != want {
			t.Errorf("%s: %v", to, part)
		}
	}
}

func TestZoneBounds(t *testing.T) {
	for zone, allowed := range map[string]bool{
		"plum.ur.network": true, "k7q2m9.ur.network": true, "plum-home.ur.network": true, "72.100.in-addr.arpa": true,
		"0.10.in-addr.arpa": true,
		"":                  false, "ur.network": false, ".ur.network": false, "a.plum.ur.network": false, "plum.ur.network.": false,
		"Plum.ur.network": false, "-plum.ur.network": false, "plum-.ur.network": false, "../plum.ur.network": false,
		"plum/x.ur.network": false, "com": false, "example.com": false, "plum.ur.network\n": false, "plum\x00.ur.network": false,
		"072.100.in-addr.arpa": false, "256.100.in-addr.arpa": false, "72.8.in-addr.arpa": false, "3.72.100.in-addr.arpa": false,
		"72.100.in-addr.arpa.x": false, " 72.100.in-addr.arpa": false, "+72.100.in-addr.arpa": false,
		strings.Repeat("a", 63) + ".ur.network": true, strings.Repeat("a", 64) + ".ur.network": false,
	} {
		if ZoneAllowed(zone) != allowed {
			t.Errorf("%q: %v", zone, !allowed)
		}
	}
}

func TestCheckCounts(t *testing.T) {
	address, route := netip.MustParseAddr("100.72.3.7"), netip.MustParsePrefix("100.72.0.0/16")
	for name, sizes := range map[string]func(count int) *Set{
		"8 addresses": func(count int) *Set { return &Set{Addresses: slices.Repeat([]netip.Addr{address}, count)} },
		"1024 routes": func(count int) *Set { return &Set{Routes: slices.Repeat([]netip.Prefix{route}, count)} },
		"256 kept":    func(count int) *Set { return &Set{Keep: slices.Repeat([]netip.Addr{address}, count)} },
		"8 zones, private": func(count int) *Set {
			return &Set{Resolver: address, Zones: slices.Repeat([]string{"plum.ur.network"}, count)}
		},
	} {
		most := map[string]int{"8 addresses": addressMaxCount, "1024 routes": routeMaxCount, "256 kept": keepMaxCount, "8 zones, private": zoneMaxCount}[name]
		if err := sizes(most).Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if sizes(most+1).Check() == nil {
			t.Errorf("one more than %s passes", name)
		}
	}
	for _, wrong := range []*Set{
		{Zones: []string{"plum.ur.network"}},
		{Zones: []string{"plum.ur.network"}, Resolver: netip.MustParseAddr("192.0.2.53")},
		{Keep: []netip.Addr{{}}},
		{Keep: []netip.Addr{netip.MustParseAddr("fe80::1%en0")}},
		{Keep: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.53")}},
	} {
		if wrong.Check() == nil {
			t.Errorf("%+v passes", wrong)
		}
	}
}

// Whatever arrives, reading ends without a panic, and what passes Check is inside each bound.
func FuzzRead(f *testing.F) {
	f.Add([]byte("\x00\x00\x00\x02{}"))
	f.Add([]byte(`    {"routes":["100.72.0.0/16"],"zones":["plum.ur.network"],"resolver":"100.72.0.53"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		wanted := &Set{}
		if Read(bytes.NewReader(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)), wanted) != nil || wanted.Check() != nil {
			return
		}
		for _, route := range wanted.Routes {
			if route.Bits() < reservedBitCount {
				t.Fatalf("a route of /%d", route.Bits())
			}
		}
		for _, zone := range wanted.Zones {
			if strings.ContainsAny(zone, "/\\ \n\x00") || strings.HasPrefix(zone, ".") {
				t.Fatalf("zone %q", zone)
			}
		}
	})
}

const reservedBitCount = 8
