//go:build !ios_extension && !sidecar_http

// §22.4's address checks and port rule (fetch_address.go; DESIGN-COMPUTE §22.4, R-FETCH-5, D-FETCH-4): a corpus of every
// class the design names, each refused or passed, and every port against the rule.

package sidecar_test

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// testdata/fetch/address/corpus.txt, line by line, under its network: the overlay block, two routed subnets (one a
// public range) and, under exits, the exit's own addresses. Every refused address names address_refused.
func TestEgressAddressCheckCorpus(t *testing.T) {
	file, err := os.Open(filepath.Join("testdata", "fetch", "address", "corpus.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	network := []netip.Prefix{
		netip.MustParsePrefix("100.88.0.0/16"),
		netip.MustParsePrefix("192.168.50.0/24"),
		netip.MustParsePrefix("198.51.100.128/25"),
	}
	auto := &sidecar.EgressAddressCheck{NetworkPrefixes: network}
	exits := &sidecar.EgressAddressCheck{
		NetworkPrefixes: network,
		ExitAddresses:   []netip.Addr{netip.MustParseAddr("203.0.113.200"), netip.MustParseAddr("3fff:20::1")},
	}
	classes := map[string]bool{}
	lineCount := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || 4 < len(fields) || (fields[1] != "pass" && fields[1] != "refuse") {
			t.Fatalf("a corpus line that does not read: %q", line)
		}
		lineCount += 1
		addr := netip.MustParseAddr(fields[0])
		check := auto
		if len(fields) == 4 {
			if fields[3] != "exits" {
				t.Fatalf("a corpus line naming a mode other than exits: %q", line)
			}
			check = exits
		}
		classes[fields[2]] = true
		err := check.Check(addr)
		if fields[1] == "pass" {
			if err != nil {
				t.Errorf("%s (%s): refused: %v", fields[0], fields[2], err)
			}
			// what passes under auto passes beside the exit's own addresses too, but those
			if check == auto && fields[2] != "exit-outside-exits" && exits.Check(addr) != nil {
				t.Errorf("%s (%s): refused under exits", fields[0], fields[2])
			}
			continue
		}
		if sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("%s (%s): %v, want address_refused", fields[0], fields[2], err)
		}
		// one refused answer refuses the whole lookup
		if _, err := check.CheckAll([]netip.Addr{netip.MustParseAddr("192.0.2.10"), addr}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("%s (%s) beside a public address: %v", fields[0], fields[2], err)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	// the classes §22.4's test row names
	for _, class := range []string{
		"public", "private", "unique-local", "loopback", "link-local", "metadata", "platform", "overlay", "routed", "nat64", "6to4",
		"teredo", "site-local", "v4-mapped", "cgnat", "exit",
	} {
		if !classes[class] {
			t.Errorf("the corpus holds no %s line", class)
		}
	}
	if lineCount < 40 {
		t.Errorf("the corpus read %d lines", lineCount)
	}
	// a passing answer comes back whole, in order, each once
	checked, err := auto.CheckAll([]netip.Addr{
		netip.MustParseAddr("203.0.113.30"), netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.30"),
	})
	if err != nil || len(checked) != 2 || checked[0] != netip.MustParseAddr("203.0.113.30") || checked[1] != netip.MustParseAddr("192.0.2.10") {
		t.Errorf("a passing answer: %v, %v", checked, err)
	}
	if _, err := auto.CheckAll(nil); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("no answer at all: %v", err)
	}
	if err := auto.Check(netip.Addr{}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("an invalid address: %v", err)
	}
	if err := auto.Check(netip.MustParseAddr("fe80::1%en0")); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("a scoped address: %v", err)
	}
	// a nil check is connect's list alone
	var none *sidecar.EgressAddressCheck
	if none.Check(netip.MustParseAddr("192.0.2.10")) != nil || none.Check(netip.MustParseAddr("10.0.0.1")) == nil {
		t.Errorf("a nil check")
	}
}

// 80, 443 and 1024 and up pass; the Fetch standard's bad ports, the ports public exits drop and the other privileged
// ports are refused.
func TestEgressPortRule(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	for _, port := range []uint16{80, 443, 1024, 3000, 8080, 8443, 49152, 65535} {
		if !sidecar.EgressPortAllowed(port, settings) {
			t.Errorf("port %d refused", port)
		}
	}
	for _, c := range []struct {
		port uint16
		why  string
	}{
		{port: 0, why: "no port"},
		{port: 1719, why: "a Fetch bad port"}, {port: 1720, why: "a Fetch bad port"}, {port: 1723, why: "a Fetch bad port"}, {port: 2049, why: "a Fetch bad port"},
		{port: 3659, why: "a Fetch bad port"}, {port: 4045, why: "a Fetch bad port"}, {port: 4190, why: "a Fetch bad port"}, {port: 5060, why: "a Fetch bad port"},
		{port: 5061, why: "a Fetch bad port"}, {port: 6000, why: "a Fetch bad port"}, {port: 6566, why: "a Fetch bad port"}, {port: 6665, why: "a Fetch bad port"},
		{port: 6669, why: "a Fetch bad port"}, {port: 6679, why: "a Fetch bad port"}, {port: 6697, why: "a Fetch bad port"}, {port: 10080, why: "a Fetch bad port"},
		{port: 6881, why: "a bittorrent port public exits drop"}, {port: 6889, why: "a bittorrent port public exits drop"},
		{port: 6969, why: "a bittorrent port public exits drop"}, {port: 1337, why: "a bittorrent port public exits drop"},
		{port: 9337, why: "a bittorrent port public exits drop"}, {port: 2710, why: "a bittorrent port public exits drop"},
		{port: 21, why: "privileged"}, {port: 22, why: "privileged"}, {port: 25, why: "privileged"}, {port: 53, why: "privileged"}, {port: 110, why: "privileged"},
		{port: 465, why: "privileged, though exits pass it"}, {port: 587, why: "privileged, though exits pass it"}, {port: 853, why: "privileged, though exits pass it"},
		{port: 993, why: "privileged, though exits pass it"}, {port: 995, why: "privileged, though exits pass it"}, {port: 1023, why: "privileged"},
	} {
		if sidecar.EgressPortAllowed(c.port, settings) {
			t.Errorf("port %d (%s) allowed", c.port, c.why)
		}
	}
	// every port at once: what passes is a low port or 1024 up, on no bad list, never one an exit drops
	for port := 1; port <= 65535; port += 1 {
		allowed := sidecar.EgressPortAllowed(uint16(port), settings)
		low := port == 80 || port == 443
		if allowed && !low && port < 1024 {
			t.Fatalf("privileged port %d allowed", port)
		}
	}
	if sidecar.EgressPortAllowed(443, nil) {
		t.Errorf("a port allowed with no settings")
	}
}

// A name is private when it is one of the network's suffixes or under one, in any case and with or without its trailing
// dot; a name that only ends with a suffix's text is not.
func TestEgressPrivateName(t *testing.T) {
	suffixes := []string{"home-net.root.example", "Alias-Zone.root.example.", ""}
	for _, name := range []string{
		"home-net.root.example", "db.home-net.root.example", "DB.Home-Net.Root.Example.", "a.b.alias-zone.root.example",
	} {
		if !sidecar.EgressPrivateName(name, suffixes) {
			t.Errorf("%s: not private", name)
		}
	}
	for _, name := range []string{"nothome-net.root.example", "root.example", "home-net.root.example.attacker.example", "site.example"} {
		if sidecar.EgressPrivateName(name, suffixes) {
			t.Errorf("%s: private", name)
		}
	}
	if sidecar.EgressPrivateName("site.example", nil) {
		t.Errorf("a name private under no suffix")
	}
}
