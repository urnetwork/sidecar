//go:build !sidecar_http

package sidecartest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The provider's side of a template request, written apart from the product's: the parameters, then the
// signature over them, then the key's name.
func testConnectUrl(t *testing.T, key *rsa.PrivateKey, values url.Values) string {
	t.Helper()
	signed := values.Encode()
	hash := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return "https://connect.examplehost.example/v2/domainTemplates/providers/bringyour.com/services/mail/apply?" + signed +
		"&sig=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature)) + "&key=_dck1"
}

// A host with Domain Connect and one customer, shop.example, and the provider's key.
func testConnectHost(t *testing.T, adjust func(settings *FakeDnsHostSettings)) (*FakeDnsHost, *FakeClock, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clock := NewFakeClock(DefaultClockStart())
	settings := DefaultFakeDnsHostSettings()
	settings.Clock = clock
	settings.Connect = DefaultFakeDnsHostConnectSettings()
	settings.Connect.Templates = []*FakeConnectTemplate{UrnetworkMailTemplate("zone.example", "rpt.example")}
	settings.Connect.LookupKey = func(ctx context.Context, name string) ([]string, error) {
		if name != "_dck1."+settings.Connect.Templates[0].KeyDomain+"." {
			return nil, errors.New("no key at " + name)
		}
		return FakeConnectKeyTxts(&key.PublicKey, 200)
	}
	if adjust != nil {
		adjust(settings)
	}
	host, err := NewFakeDnsHost(settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	if err := host.AddZone("shop.example", FakeDnsHostZoneSettings{}); err != nil {
		t.Fatal(err)
	}
	return host, clock, key
}

// An apply request's variables for the test's template and domain.
func testConnectValues(groups string) url.Values {
	return url.Values{"domain": {"shop.example"}, "groupId": {groups}, "net": {"label"}, "acme": {"token"}, "tok": {"reports"}}
}

// One question over a real socket, as the product asks: through the network's dialer to an address.
func testDnsAsk(t *testing.T, host *FakeDnsHost, transport string, address string, name string, rrtype uint16) *dns.Msg {
	t.Helper()
	conn, err := host.Network().Dialer("urnetwork")(t.Context(), transport, address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := new(dns.Msg)
	query.SetQuestion(name, rrtype)
	query.RecursionDesired = false
	reply, _, err := (&dns.Client{Net: transport, Timeout: 10 * time.Second}).ExchangeWithConnContext(t.Context(), query, &dns.Conn{Conn: conn})
	if err != nil {
		t.Fatalf("%s %s at %s: %v", name, dns.TypeToString[rrtype], address, err)
	}
	return reply
}

// Every record of the answer section as text, signatures included, sorted.
func testAnswerTexts(reply *dns.Msg) []string {
	texts := []string{}
	for _, rr := range reply.Answer {
		texts = append(texts, fakeDnsRecordText(rr))
	}
	slices.Sort(texts)
	return texts
}

// Approving the signed template writes its records one step at a time, at both servers, and leaves every
// other record alone.
func TestFakeDnsHostConnectApplies(t *testing.T) {
	host, clock, key := testConnectHost(t, func(settings *FakeDnsHostSettings) {
		settings.PublishDelay = 30 * time.Second
		settings.PublishStep = 30 * time.Second
	})
	if err := host.AddRecord("shop.example", "s1._domainkey", "TXT", "v=DKIM1; p=other"); err != nil {
		t.Fatal(err)
	}
	if err := host.AddRecord("shop.example", "@", "MX", "10 mx.old.example."); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Minute)
	consent, err := host.OpenApply(t.Context(), testConnectUrl(t, key, testConnectValues("delegate,mx")), host.Account("shop.example"))
	if err != nil {
		t.Fatal(err)
	}
	added := []string{
		"ur._domainkey.shop.example. NS ns1.zone.example.",
		"ur._domainkey.shop.example. NS ns2.zone.example.",
		"_mta-sts.shop.example. CNAME _mta-sts.label.zone.example.",
		"_smtp._tls.shop.example. CNAME _smtp._tls.label.zone.example.",
		"_acme-challenge.mta-sts.shop.example. CNAME token.acme.zone.example.",
		"mta-sts.shop.example. CNAME mta-sts.label.zone.example.",
		"shop.example. MX 10 mx.label.zone.example.",
	}
	if !slices.Equal(consent.Screen.Added, added) || !slices.Equal(consent.Screen.Removed, []string{"shop.example. MX 10 mx.old.example."}) {
		t.Fatalf("consent screen %+v", consent.Screen)
	}
	if err := consent.Approve(t.Context()); err != nil {
		t.Fatal(err)
	}
	// nothing yet, then the first RRset alone, then all of it
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "ur._domainkey.shop.example.", dns.TypeNS); reply.Rcode != dns.RcodeNameError {
		t.Fatalf("served before the host published: %v", reply)
	}
	clock.Advance(30 * time.Second)
	if reply := testDnsAsk(t, host, "udp", "203.0.113.54:53", "a.ur._domainkey.shop.example.", dns.TypeTXT); reply.Authoritative || len(reply.Ns) != 2 {
		t.Fatalf("the delegated selectors are not referred: %v", reply)
	}
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "mta-sts.shop.example.", dns.TypeA); 0 < len(reply.Answer) {
		t.Fatalf("a later record came early: %v", reply)
	}
	clock.Advance(3 * time.Minute)
	for address, transport := range map[string]string{"203.0.113.53:53": "udp", "203.0.113.54:53": "tcp"} {
		if reply := testDnsAsk(t, host, transport, address, "shop.example.", dns.TypeMX); !slices.Equal(testAnswerTexts(reply), []string{"shop.example. MX 10 mx.label.zone.example."}) || !reply.Authoritative {
			t.Errorf("MX at %s: %v", address, reply)
		}
		if reply := testDnsAsk(t, host, transport, address, "mta-sts.shop.example.", dns.TypeA); !slices.Equal(testAnswerTexts(reply), []string{"mta-sts.shop.example. CNAME mta-sts.label.zone.example."}) {
			t.Errorf("policy host at %s: %v", address, reply)
		}
		if reply := testDnsAsk(t, host, transport, address, "s1._domainkey.shop.example.", dns.TypeTXT); !slices.Equal(testAnswerTexts(reply), []string{"s1._domainkey.shop.example. TXT v=DKIM1; p=other"}) {
			t.Errorf("another sender's selector at %s: %v", address, reply)
		}
	}
	applies := host.Applies()
	if len(applies) != 1 || applies[0].Parameters.Get("net") != "label" || !slices.Equal(applies[0].Groups, []string{"delegate", "mx"}) {
		t.Fatalf("applies %+v", applies)
	}
	for _, query := range host.Queries() {
		if query.From != "urnetwork" || query.RecursionDesired || query.Unscripted {
			t.Errorf("query %+v", query)
		}
	}
	// the customer's sign-in stays between the browser and the host
	if secrets := host.Secrets(); len(secrets) != 2 {
		t.Errorf("%d secrets, want the password and the session", len(secrets))
	}
}

// A request changed after signing, signed by another key, or for another provider never reaches a consent
// screen, and is logged with its reason.
func TestFakeDnsHostConnectRefusesTampering(t *testing.T) {
	host, _, key := testConnectHost(t, nil)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signed := testConnectUrl(t, key, testConnectValues("delegate"))
	strange := testConnectValues("delegate")
	strange.Set("domain", "elsewhere.example")
	incomplete := testConnectValues("delegate")
	incomplete.Del("acme")
	cases := []struct {
		applyUrl string
		err      error
	}{
		{applyUrl: strings.Replace(signed, "net=label", "net=attacker", 1), err: ErrFakeDnsHostSignature},
		{applyUrl: signed + "&net=attacker", err: ErrFakeDnsHostSignature},
		{applyUrl: signed + "&redirect_uri=https%3A%2F%2Fattacker.example", err: ErrFakeDnsHostSignature},
		{applyUrl: signed[:strings.Index(signed, "&sig=")] + "&key=_dck1", err: ErrFakeDnsHostSignature},
		{applyUrl: strings.Replace(signed, "key=_dck1", "key=_dck2", 1), err: ErrFakeDnsHostSignature},
		{applyUrl: testConnectUrl(t, otherKey, testConnectValues("delegate")), err: ErrFakeDnsHostSignature},
		{applyUrl: strings.Replace(signed, UrnetworkMailTemplate("zone.example", "rpt.example").ProviderId, "attacker.example", 1), err: ErrFakeDnsHostTemplate},
		{applyUrl: testConnectUrl(t, key, testConnectValues("delegate,everything")), err: ErrFakeDnsHostVariables},
		{applyUrl: testConnectUrl(t, key, incomplete), err: ErrFakeDnsHostVariables},
		{applyUrl: testConnectUrl(t, key, strange), err: ErrFakeDnsHostUnscripted},
	}
	for _, c := range cases {
		if _, err := host.OpenApply(t.Context(), c.applyUrl, host.Account("shop.example")); !errors.Is(err, c.err) {
			t.Errorf("%s gave %v, want %v", c.applyUrl, err, c.err)
		}
	}
	requests := host.Requests()
	if len(requests) != len(cases) {
		t.Fatalf("%d requests logged, want %d: no refusal goes on to a sign-in", len(requests), len(cases))
	}
	for i, request := range requests {
		if !errors.Is(request.Err, cases[i].err) || request.From != "browser" {
			t.Errorf("request %+v, want %v", request, cases[i].err)
		}
	}
	if _, err := host.OpenApply(t.Context(), signed, FakeDnsHostAccount{User: "admin@shop.example", Password: "guess"}); !errors.Is(err, ErrFakeDnsHostSignIn) {
		t.Errorf("a wrong password gave %v", err)
	}
	if len(host.Applies()) != 0 || len(host.Edits()) != 0 {
		t.Errorf("a refused request changed the zone: %+v", host.Edits())
	}
}

// Where the host takes no NS at underscore names, the template applies the rest and says so, and the
// customer cannot add the NS by hand either.
func TestFakeDnsHostRefusesUnderscoreNs(t *testing.T) {
	host, _, key := testConnectHost(t, func(settings *FakeDnsHostSettings) { settings.RefuseUnderscoreNs = true })
	consent, err := host.OpenApply(t.Context(), testConnectUrl(t, key, testConnectValues("delegate")), host.Account("shop.example"))
	if err != nil {
		t.Fatal(err)
	}
	if len(consent.Screen.Refused) != 2 || len(consent.Screen.Added) != 4 {
		t.Fatalf("consent screen %+v", consent.Screen)
	}
	if err := consent.Approve(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := host.AddRecord("shop.example", "ur._domainkey", "NS", "ns1.zone.example."); !errors.Is(err, ErrFakeDnsHostNsRefused) {
		t.Errorf("an NS by hand gave %v", err)
	}
	if err := host.AddRecord("shop.example", "b1.ur._domainkey", "CNAME", "b1.ur._domainkey.label.zone.example."); err != nil {
		t.Errorf("a selector's CNAME by hand gave %v", err)
	}
	records, err := host.Records("shop.example")
	if err != nil || slices.ContainsFunc(records, func(record string) bool { return strings.HasPrefix(record, "ur._domainkey") }) {
		t.Errorf("records %v, %v", records, err)
	}
}

// Applying a template again repairs what is missing of its records, keeps those still there and takes away only
// another company's; groups that want an alias beside another record at one name are refused.
func TestFakeDnsHostConnectRepairs(t *testing.T) {
	host, _, key := testConnectHost(t, nil)
	if err := errors.Join(
		host.AddRecord("shop.example", "ur._domainkey", "NS", "ns2.zone.example."),
		host.AddRecord("shop.example", "ur._domainkey", "NS", "ns1.old.example."),
		host.AddRecord("shop.example", "@", "MX", "10 mx.label.zone.example."),
		host.AddRecord("shop.example", "@", "MX", "20 mx.old.example."),
		host.AddRecord("shop.example", "@", "TXT", "v=spf1 -all"),
	); err != nil {
		t.Fatal(err)
	}
	for _, groups := range []string{"dmarc,managed", ""} {
		values := testConnectValues(groups)
		if groups == "" {
			// no groups are the whole template
			values.Del("groupId")
		}
		if _, err := host.OpenApply(t.Context(), testConnectUrl(t, key, values), host.Account("shop.example")); !errors.Is(err, ErrFakeDnsHostConflict) {
			t.Errorf("groups %q gave %v", groups, err)
		}
	}
	consent, err := host.OpenApply(t.Context(), testConnectUrl(t, key, testConnectValues("delegate,mx")), host.Account("shop.example"))
	if err != nil {
		t.Fatal(err)
	}
	if len(consent.Screen.Added) != 5 || consent.Screen.Added[0] != "ur._domainkey.shop.example. NS ns1.zone.example." ||
		!slices.Equal(consent.Screen.Unchanged, []string{"ur._domainkey.shop.example. NS ns2.zone.example.", "shop.example. MX 10 mx.label.zone.example."}) ||
		!slices.Equal(consent.Screen.Removed, []string{"ur._domainkey.shop.example. NS ns1.old.example.", "shop.example. MX 20 mx.old.example."}) {
		t.Fatalf("consent screen %+v", consent.Screen)
	}
	if err := consent.Approve(t.Context()); err != nil {
		t.Fatal(err)
	}
	records, err := host.Records("shop.example")
	if err != nil {
		t.Fatal(err)
	}
	records = slices.DeleteFunc(records, func(record string) bool {
		return !strings.HasPrefix(record, "ur._domainkey") && !strings.HasPrefix(record, "shop.example. MX") && !strings.HasPrefix(record, "shop.example. TXT")
	})
	if !slices.Equal(records, []string{
		"shop.example. MX 10 mx.label.zone.example.", "shop.example. TXT v=spf1 -all",
		"ur._domainkey.shop.example. NS ns1.zone.example.", "ur._domainkey.shop.example. NS ns2.zone.example.",
	}) {
		t.Errorf("after the repair %v", records)
	}
	again, err := host.OpenApply(t.Context(), testConnectUrl(t, key, testConnectValues("delegate,mx")), host.Account("shop.example"))
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Screen.Unchanged) != 7 || 0 < len(again.Screen.Added)+len(again.Screen.Removed) {
		t.Errorf("a complete set applied again %+v", again.Screen)
	}
}

// A name holds each record once, and an answer follows an alias inside the zone as far as the host's setting.
func TestFakeDnsHostRecordsOnceAndAliases(t *testing.T) {
	host, _, _ := testConnectHost(t, func(settings *FakeDnsHostSettings) { settings.AliasMaxCount = 2 })
	if err := errors.Join(
		host.AddRecord("shop.example", "a", "CNAME", "b.shop.example."),
		host.AddRecord("shop.example", "b", "CNAME", "c.shop.example."),
		host.AddRecord("shop.example", "c", "A", "192.0.2.10"),
		host.AddRecord("shop.example", "d", "CNAME", "a.shop.example."),
	); err != nil {
		t.Fatal(err)
	}
	if err := host.AddRecord("shop.example", "c", "A", "192.0.2.10"); !errors.Is(err, ErrFakeDnsHostConflict) {
		t.Errorf("the same record again gave %v", err)
	}
	if err := host.ReplaceRecord("shop.example", "c", "A", "192.0.2.11", "192.0.2.11"); !errors.Is(err, ErrFakeDnsHostConflict) {
		t.Errorf("one record twice gave %v", err)
	}
	if edits := host.Edits(); len(edits) != 6 || !errors.Is(edits[4].Err, ErrFakeDnsHostConflict) || !errors.Is(edits[5].Err, ErrFakeDnsHostConflict) {
		t.Errorf("edits %+v", edits)
	}
	if err := host.ReplaceRecord("shop.example", "c", "A", "192.0.2.10"); err != nil {
		t.Errorf("a record set as it is gave %v", err)
	}
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "b.shop.example.", dns.TypeA); !slices.Equal(testAnswerTexts(reply), []string{"b.shop.example. CNAME c.shop.example.", "c.shop.example. A 192.0.2.10"}) {
		t.Errorf("one alias answered %v", reply)
	}
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "d.shop.example.", dns.TypeA); !slices.Equal(testAnswerTexts(reply), []string{"a.shop.example. CNAME b.shop.example.", "d.shop.example. CNAME a.shop.example."}) {
		t.Errorf("three aliases answered %v", reply)
	}
}

// The dmarc group writes only where there is no record; the managed one replaces the customer's, and shows it.
func TestFakeDnsHostDmarcGroups(t *testing.T) {
	host, _, key := testConnectHost(t, nil)
	const own = "v=DMARC1; p=quarantine; rua=mailto:dmarc@shop.example"
	open := func(groups string) *FakeDnsHostConsent {
		consent, err := host.OpenApply(t.Context(), testConnectUrl(t, key, testConnectValues(groups)), host.Account("shop.example"))
		if err != nil {
			t.Fatal(err)
		}
		return consent
	}
	stale := open("dmarc")
	if !slices.Equal(stale.Screen.Added, []string{"_dmarc.shop.example. TXT v=DMARC1; p=none; adkim=s; rua=mailto:reports@rpt.example"}) {
		t.Fatalf("consent screen %+v", stale.Screen)
	}
	if err := host.AddRecord("shop.example", "_dmarc", "TXT", own); err != nil {
		t.Fatal(err)
	}
	if err := stale.Approve(t.Context()); !errors.Is(err, ErrFakeDnsHostStale) {
		t.Errorf("approving over a record written since gave %v", err)
	}
	kept := open("dmarc")
	if len(kept.Screen.Added) != 0 || !slices.Equal(kept.Screen.Kept, []string{"_dmarc.shop.example. TXT " + own}) {
		t.Errorf("consent screen over a record %+v", kept.Screen)
	}
	managed := open("managed")
	if !slices.Equal(managed.Screen.Removed, []string{"_dmarc.shop.example. TXT " + own}) || !slices.Equal(managed.Screen.Added, []string{"_dmarc.shop.example. CNAME token._dmarc.label.zone.example."}) {
		t.Errorf("managed consent screen %+v", managed.Screen)
	}
	if err := managed.Decline(t.Context()); err != nil || len(host.Applies()) != 0 {
		t.Errorf("declining gave %v and %d applies", err, len(host.Applies()))
	}
	if err := open("managed").Approve(t.Context()); err != nil {
		t.Fatal(err)
	}
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "_dmarc.shop.example.", dns.TypeTXT); !slices.Equal(testAnswerTexts(reply), []string{"_dmarc.shop.example. CNAME token._dmarc.label.zone.example."}) {
		t.Errorf("the managed name answers %v", reply)
	}
	// the customer takes it back by hand
	if err := host.AddRecord("shop.example", "_dmarc", "TXT", own); !errors.Is(err, ErrFakeDnsHostConflict) {
		t.Errorf("a TXT beside the CNAME gave %v", err)
	}
	if err := errors.Join(host.RemoveRecord("shop.example", "_dmarc", "CNAME"), host.AddRecord("shop.example", "_dmarc", "TXT", own)); err != nil {
		t.Error(err)
	}
}

// A server lags, freezes and fails on its own, and each fault counts where it acted.
func TestFakeDnsHostServerFaults(t *testing.T) {
	settings := DefaultFakeDnsHostSettings()
	settings.Clock = NewFakeClock(DefaultClockStart())
	host, err := NewFakeDnsHost(settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	if err := host.AddZone("shop.example", FakeDnsHostZoneSettings{}); err != nil {
		t.Fatal(err)
	}
	ask := func(address string) *dns.Msg {
		return testDnsAsk(t, host, "udp", address, "shop.example.", dns.TypeMX)
	}
	set := func(value string) {
		if err := host.ReplaceRecord("shop.example", "@", "MX", value); err != nil {
			t.Fatal(err)
		}
	}
	set("10 mx1.shop.example.")
	if err := host.SetBehind("ns2.examplehost.example", 1); err != nil {
		t.Fatal(err)
	}
	set("10 mx2.shop.example.")
	if one, two := testAnswerTexts(ask("203.0.113.53:53")), testAnswerTexts(ask("203.0.113.54:53")); one[0] != "shop.example. MX 10 mx2.shop.example." || two[0] != "shop.example. MX 10 mx1.shop.example." {
		t.Errorf("ns1 %v and ns2 a serial behind %v", one, two)
	}
	if err := errors.Join(host.SetBehind("ns2.examplehost.example", 0), host.Freeze("ns2.examplehost.example")); err != nil {
		t.Fatal(err)
	}
	set("10 mx3.shop.example.")
	set("10 mx4.shop.example.")
	if two := testAnswerTexts(ask("203.0.113.54:53")); two[0] != "shop.example. MX 10 mx2.shop.example." {
		t.Errorf("a frozen server serves %v", two)
	}
	if err := host.Thaw("ns2.examplehost.example"); err != nil {
		t.Fatal(err)
	}
	// the log marks what came from an older zone
	stale := []bool{}
	for _, query := range host.Queries() {
		stale = append(stale, query.Stale)
	}
	if !slices.Equal(stale, []bool{false, true, true}) {
		t.Errorf("the lagging server's answers %v", stale)
	}
	servfail := host.AddFault(FakeDnsFault{Kind: FakeDnsFaultServfail, Server: "ns2.examplehost.example", Type: dns.TypeMX, Count: 1})
	truncated := host.AddFault(FakeDnsFault{Kind: FakeDnsFaultTruncate, Server: "ns1.examplehost.example"})
	if reply := ask("203.0.113.54:53"); reply.Rcode != dns.RcodeServerFailure {
		t.Errorf("the faulted server answered %v", reply)
	}
	if reply := ask("203.0.113.54:53"); reply.Rcode != dns.RcodeSuccess {
		t.Errorf("the fault outlived its count: %v", reply)
	}
	if reply := ask("203.0.113.53:53"); !reply.Truncated || 0 < len(reply.Answer) {
		t.Errorf("a truncated answer %v", reply)
	}
	if reply := testDnsAsk(t, host, "tcp", "203.0.113.53:53", "shop.example.", dns.TypeMX); testAnswerTexts(reply)[0] != "shop.example. MX 10 mx4.shop.example." {
		t.Errorf("over TCP %v", reply)
	}
	truncated.Remove()
	if servfail.ActedCount() != 1 || truncated.ActedCount() != 1 {
		t.Errorf("faults acted %d and %d times", servfail.ActedCount(), truncated.ActedCount())
	}
	// a zone the host does not hold is refused, and named
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "elsewhere.example.", dns.TypeMX); reply.Rcode != dns.RcodeRefused {
		t.Errorf("an unknown zone answered %v", reply)
	}
	if errs := host.Errs(); len(errs) != 1 || !errors.Is(errs[0], ErrFakeDnsHostUnscripted) {
		t.Errorf("errs %v", errs)
	}
	if _, err := host.Network().Dialer("urnetwork")(t.Context(), "udp", "203.0.113.99:53"); !errors.Is(err, ErrFakeDnsAddressUnserved) {
		t.Errorf("a dial to an address nothing stands at gave %v", err)
	}
	// without Domain Connect there is no discovery record and no web request to make
	if reply := testDnsAsk(t, host, "udp", "203.0.113.53:53", "_domainconnect.shop.example.", dns.TypeTXT); reply.Rcode != dns.RcodeNameError {
		t.Errorf("_domainconnect answered %v", reply)
	}
	if _, err := host.OpenApply(t.Context(), "https://connect.examplehost.example/", FakeDnsHostAccount{}); !errors.Is(err, ErrFakeDnsHostTemplate) {
		t.Errorf("an apply at a host without Domain Connect gave %v", err)
	}
}
