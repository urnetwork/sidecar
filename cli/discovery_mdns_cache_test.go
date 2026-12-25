// The querier's cache (discovery_mdns_cache.go; §17.7.1): a response's PTR, SRV, TXT and A make one gathered instance
// with its TTL, a label holding a dot kept whole, its own target named own, and a goodbye withdrawing it at once; the
// subtype PTRs an announcement carries give its subtypes; the known answers a query lists are the PTRs with more than
// half their TTL left; a browse answer with its additionals left out asks for SRV, TXT and A in turn, at doubling
// intervals; an address its host no longer names leaves at once; and the record bound holds, counting only what stands.

package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A response holding a printer's PTR, SRV, TXT and its target's A at ttl, its subtype PTR, and what of them leave says
// to leave out.
func urMdnsTestResponse(t *testing.T, ttl uint32, leave ...uint16) []byte {
	t.Helper()
	return urMdnsTestResponseOf(t, "Synthetic.Printer", "Printer", "192.168.50.20", ttl, leave...)
}

// The same for an instance of name on host at address.
func urMdnsTestResponseOf(t *testing.T, name string, host string, address string, ttl uint32, leave ...uint16) []byte {
	t.Helper()
	instance := urMdnsNameOf(name).append(urMdnsNameParse("_ipp._tcp.local")...)
	target := urMdnsNameOf(host, "local")
	records := []urMdnsRecord{
		{name: urMdnsNameParse("_ipp._tcp.local"), rrtype: urMdnsTypePtr, ttl: ttl, target: instance},
		{name: urMdnsNameParse("_universal._sub._ipp._tcp.local"), rrtype: urMdnsTypePtr, ttl: ttl, target: instance},
		{name: instance, rrtype: urMdnsTypeSrv, cacheFlush: true, ttl: ttl, port: 631, target: target},
		{name: instance, rrtype: urMdnsTypeTxt, cacheFlush: true, ttl: ttl, txt: []byte("\x06rp=ipp")},
		{name: target, rrtype: urMdnsTypeA, cacheFlush: true, ttl: ttl, address: netip.MustParseAddr(address)},
	}
	message := &urMdnsMessage{response: true, authoritative: true}
	for _, record := range records {
		if !slices.Contains(leave, record.rrtype) {
			message.answers = append(message.answers, record)
		}
	}
	packed := message.pack(9000)
	if len(packed) != 1 {
		t.Fatalf("the response packed into %d", len(packed))
	}
	return packed[0]
}

func TestUrMdnsCacheGathersAndForgets(t *testing.T) {
	cache := newUrMdnsCache(defaultUrMdnsSettings())
	now := time.Date(2026, time.November, 24, 12, 0, 0, 0, time.UTC)
	if !cache.take(urMdnsTestResponse(t, 120), now) {
		t.Fatal("the response changed nothing")
	}
	gathered := cache.gathered([]string{"_ipp._tcp", "_ssh._tcp"}, now, []netip.Addr{netip.MustParseAddr("192.168.50.2")})
	if len(gathered) != 1 {
		t.Fatalf("%d gathered", len(gathered))
	}
	printer := gathered[0]
	if printer.Name != "Synthetic.Printer" || printer.Service != "_ipp._tcp" || printer.Port != 631 || string(printer.Txt) != "\x06rp=ipp" ||
		printer.HostName != "printer.local." || len(printer.Addresses) != 1 || printer.Own || !printer.Expires.Equal(now.Add(120*time.Second)) ||
		!slices.Equal(printer.Subtypes, []string{"_universal"}) {
		t.Fatalf("the printer %+v", printer)
	}
	// the same host's own address names it own
	if own := cache.gathered([]string{"_ipp._tcp"}, now, []netip.Addr{netip.MustParseAddr("192.168.50.20")}); !own[0].Own {
		t.Errorf("the host's own instance is not own")
	}
	// past its TTL it goes; a goodbye takes it at once
	if late := cache.gathered([]string{"_ipp._tcp"}, now.Add(121*time.Second), nil); len(late) != 0 {
		t.Errorf("an expired instance stayed")
	}
	cache.take(urMdnsTestResponse(t, 120), now)
	cache.take(urMdnsTestResponse(t, 0), now)
	if gone := cache.gathered([]string{"_ipp._tcp"}, now, nil); len(gone) != 0 {
		t.Errorf("a goodbye left %d", len(gone))
	}
	if cache.take([]byte{1, 2, 3}, now) {
		t.Errorf("a malformed message changed the cache")
	}
}

func TestUrMdnsCacheUpdatesOnlyTheReceivingLink(t *testing.T) {
	settings := defaultUrMdnsSettings()
	lan := newUrMdnsCache(settings)
	otherLink := newUrMdnsCache(settings)
	now := time.Date(2026, time.November, 24, 12, 0, 0, 0, time.UTC)
	first := urMdnsTestResponse(t, 120)
	if !lan.take(first, now) || !otherLink.take(first, now) {
		t.Fatal("the initial announcement did not reach both link caches")
	}
	now = now.Add(time.Second)
	if lan.take(first, now) {
		t.Fatal("an unchanged announcement reported a service change")
	}
	// The same instance advertises a different port and print path on this link.
	update, err := parseUrMdnsMessage(first)
	if err != nil {
		t.Fatal(err)
	}
	for i := range update.answers {
		record := &update.answers[i]
		switch record.rrtype {
		case urMdnsTypeSrv:
			record.port = 8631
		case urMdnsTypeTxt:
			record.txt = []byte("\x08rp=photo")
		}
	}
	packed := update.pack(9000)
	if len(packed) != 1 {
		t.Fatalf("updated announcement packed into %d packets", len(packed))
	}
	if !lan.take(packed[0], now) {
		t.Fatal("the receiving link did not report the update")
	}
	check := func(cache *urMdnsCache, port uint16, txt string) {
		t.Helper()
		instances := cache.gathered([]string{"_ipp._tcp"}, now, nil)
		if len(instances) != 1 || instances[0].Name != "Synthetic.Printer" ||
			instances[0].Port != port || string(instances[0].Txt) != txt ||
			!slices.Equal(instances[0].Addresses, []netip.Addr{netip.MustParseAddr("192.168.50.20")}) {
			t.Fatalf("gathered %v, want one printer on port %d with TXT %q", instances, port, txt)
		}
	}
	check(lan, 8631, "\x08rp=photo")
	check(otherLink, 631, "\x06rp=ipp")
	for i := range update.answers {
		update.answers[i].ttl = 0
	}
	goodbye := update.pack(9000)
	if len(goodbye) != 1 || !lan.take(goodbye[0], now) {
		t.Fatal("the receiving link did not report the goodbye")
	}
	if instances := lan.gathered([]string{"_ipp._tcp"}, now, nil); len(instances) != 0 {
		t.Fatalf("the receiving link kept %d instances after goodbye", len(instances))
	}
	check(otherLink, 631, "\x06rp=ipp")
}

func TestUrMdnsCacheListsKnownAnswersAndAsksWhatIsMissing(t *testing.T) {
	cache := newUrMdnsCache(defaultUrMdnsSettings())
	now := time.Date(2026, time.November, 24, 12, 0, 0, 0, time.UTC)
	// a browse answer with no additionals: the PTR alone
	cache.take(urMdnsTestResponse(t, 4500, urMdnsTypeSrv, urMdnsTypeTxt, urMdnsTypeA), now)
	missing := cache.missing([]string{"_ipp._tcp"}, now)
	if len(missing) != 2 || missing[0].qtype != urMdnsTypeTxt && missing[0].qtype != urMdnsTypeSrv || missing[0].name[0] != "Synthetic.Printer" {
		t.Fatalf("missing %+v", missing)
	}
	// SRV and TXT come, the address still does not: A for the target
	cache.take(urMdnsTestResponse(t, 4500, urMdnsTypeA), now)
	missing = cache.missing([]string{"_ipp._tcp"}, now)
	if len(missing) != 1 || missing[0].qtype != urMdnsTypeA || !missing[0].name.equal(urMdnsNameParse("printer.local")) {
		t.Fatalf("missing %+v", missing)
	}
	cache.take(urMdnsTestResponse(t, 4500), now)
	if missing := cache.missing([]string{"_ipp._tcp"}, now); len(missing) != 0 {
		t.Fatalf("missing %+v with everything held", missing)
	}
	// known answers: the type's PTR while more than half its TTL is left, never the subtype's
	known := cache.knownAnswers("_ipp._tcp", now.Add(2249*time.Second))
	if len(known) != 1 || known[0].target[0] != "Synthetic.Printer" || known[0].ttl != 2251 {
		t.Fatalf("known %+v", known)
	}
	if known := cache.knownAnswers("_ipp._tcp", now.Add(2250*time.Second)); len(known) != 0 {
		t.Fatalf("at half its TTL known %+v", known)
	}
	// the query lists them, and reads back as a query
	query := urMdnsBrowseQuery("_ipp._tcp", cache.knownAnswers("_ipp._tcp", now), 1472)
	parsed, err := parseUrMdnsMessage(query[0])
	if err != nil || parsed.response || len(parsed.questions) != 1 || len(parsed.answers) != 1 {
		t.Fatalf("the query %+v, %v", parsed, err)
	}
	// follow-ups fit their bound, split across messages
	followUps := urMdnsFollowUps([]urMdnsQuestion{
		{name: urMdnsNameParse("a.local"), qtype: urMdnsTypeA},
		{name: urMdnsNameParse("b.local"), qtype: urMdnsTypeA},
		{name: urMdnsNameParse("c.local"), qtype: urMdnsTypeA},
	}, 12+2*13)
	if len(followUps) != 2 {
		t.Fatalf("%d follow-up messages", len(followUps))
	}
}

func TestUrMdnsCacheHoldsItsBound(t *testing.T) {
	settings := defaultUrMdnsSettings()
	// one printer's five records
	settings.RecordCount = 5
	cache := newUrMdnsCache(settings)
	now := time.Date(2026, time.November, 24, 12, 0, 0, 0, time.UTC)
	cache.take(urMdnsTestResponseOf(t, "First", "first", "192.168.50.21", 60), now)
	cache.take(urMdnsTestResponseOf(t, "Second", "second", "192.168.50.22", 600), now)
	names := func(at time.Time) []string {
		out := []string{}
		for _, gathered := range cache.gathered([]string{"_ipp._tcp"}, at, nil) {
			out = append(out, gathered.Name)
		}
		return out
	}
	if got := names(now); !slices.Equal(got, []string{"First"}) {
		t.Fatalf("at the bound gathered %v", got)
	}
	// once the first lapses, its room comes back
	cache.take(urMdnsTestResponseOf(t, "Second", "second", "192.168.50.22", 600), now.Add(61*time.Second))
	if got := names(now.Add(61 * time.Second)); !slices.Equal(got, []string{"Second"}) {
		t.Fatalf("after the lapse gathered %v", got)
	}
}

// What a responder never sends is asked for again at doubling intervals, not at each pass, and what came is asked for no
// more.
func TestUrMdnsCacheAsksForWhatIsMissingAtDoublingIntervals(t *testing.T) {
	settings := defaultUrMdnsSettings()
	settings.QueryMaxInterval = 16 * time.Second
	cache := newUrMdnsCache(settings)
	start := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	cache.take(urMdnsTestResponse(t, 4500, urMdnsTypeA), start)
	asked := []int{}
	for second := range 60 {
		browse, questions := cache.due([]string{"_ipp._tcp"}, start.Add(time.Duration(second)*time.Second))
		if len(browse) != 0 {
			t.Fatalf("at %d s browsed %v again", second, browse)
		}
		if len(questions) == 0 {
			continue
		}
		if len(questions) != 1 || questions[0].qtype != urMdnsTypeA || !questions[0].name.equal(urMdnsNameParse("printer.local")) {
			t.Fatalf("at %d s asked %+v", second, questions)
		}
		asked = append(asked, second)
	}
	if want := []int{0, 1, 3, 7, 15, 31, 47}; !slices.Equal(asked, want) {
		t.Fatalf("asked at %v s, want %v", asked, want)
	}
	cache.take(urMdnsTestResponse(t, 4500), start.Add(time.Minute))
	if _, questions := cache.due([]string{"_ipp._tcp"}, start.Add(2*time.Minute)); len(questions) != 0 {
		t.Fatalf("asked %+v with everything held", questions)
	}
}

// A device at a new address is not held at its old one until the old record's TTL ends: another device may have the
// address by then (RFC 6762 §10.2). Two addresses told a moment apart are one answer, and both stand.
func TestUrMdnsCacheLeavesAnAddressItsHostNoLongerNames(t *testing.T) {
	cache := newUrMdnsCache(defaultUrMdnsSettings())
	start := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	addresses := func(at time.Time) []netip.Addr {
		t.Helper()
		gathered := cache.gathered([]string{"_ipp._tcp"}, at, nil)
		if len(gathered) != 1 {
			t.Fatalf("%d gathered", len(gathered))
		}
		return gathered[0].Addresses
	}
	first, second, third := netip.MustParseAddr("192.168.50.20"), netip.MustParseAddr("192.168.50.21"), netip.MustParseAddr("192.168.50.77")
	cache.take(urMdnsTestResponseOf(t, "Printer", "printer", first.String(), 120), start)
	cache.take(urMdnsTestResponseOf(t, "Printer", "printer", second.String(), 120), start.Add(500*time.Millisecond))
	if held := addresses(start.Add(30 * time.Second)); !slices.Equal(held, []netip.Addr{first, second}) {
		t.Fatalf("a host of two addresses is held at %v", held)
	}
	moved := start.Add(time.Minute)
	cache.take(urMdnsTestResponseOf(t, "Printer", "printer", third.String(), 120), moved)
	if held := addresses(moved.Add(time.Second)); !slices.Equal(held, []netip.Addr{third}) {
		t.Fatalf("a second past its move the device is held at %v, want %v alone", held, third)
	}
	if _, questions := cache.due([]string{"_ipp._tcp"}, moved.Add(time.Second)); len(questions) != 0 {
		t.Fatalf("asked %+v after the move", questions)
	}
}
