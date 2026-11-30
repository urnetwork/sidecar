package searchsigner

// The payee screen's lists and compute_sanctions_list (SRCH-M13-05; DESIGN-COMPUTE §21.5's Screening the payee,
// §14.5, D-SRCH-11): OFAC's SDN XML parsed from synthetic fixtures in its documented shape (testdata/), the HTTPS
// source over a loopback TLS server, and the hourly pass under the world's fake clock: rows replaced whole by a good
// fetch and kept through a failed one, a removed list's rows deleted, the page at 24 hours of failures, signing stopped
// at 72 and resumed by a good fetch, and a host that does not fetch screening by the leader's rows once it reloads.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A list the test sets: what it answers, and how often it was asked.
type testSearchListSource struct {
	name string

	stateLock sync.Mutex
	addresses []sidecar.WebSearchAddress
	err       error
	fetches   int
}

func (self *testSearchListSource) Name() string {
	return self.name
}

func (self *testSearchListSource) Fetch(ctx context.Context) (*SearchListFetch, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fetches += 1
	if self.err != nil {
		return nil, self.err
	}
	return &SearchListFetch{Addresses: slices.Clone(self.addresses)}, nil
}

// Sets what the list answers.
func (self *testSearchListSource) set(addresses []sidecar.WebSearchAddress, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addresses, self.err = addresses, err
}

// An address from 0x and 40 hex digits, the test's own literal.
func testSearchListAddress(t testing.TB, value string) sidecar.WebSearchAddress {
	t.Helper()
	address, err := sidecar.ParseWebSearchAddress(strings.ToLower(value))
	if err != nil {
		t.Fatal(err)
	}
	return address
}

// The fixture's bytes.
func testSearchListFixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The four addresses sdn_digital_currency.xml lists, in its order: an ETH address (listed twice), a USDT one in upper
// case hex, a Tron address in its base58check form, and an ARB one written with spaces around it.
func testSearchListFixtureAddresses(t testing.TB) []sidecar.WebSearchAddress {
	return []sidecar.WebSearchAddress{
		testSearchListAddress(t, "0x00000000000000000000000000000000000000a1"),
		testSearchListAddress(t, "0xabcdef00000000000000000000000000000000b2"),
		// TLysKgDJoKXEESyFmcVip3wYGLx3JkbPFh's 20 bytes
		testSearchListAddress(t, "0x78c95f5448ad869a75f53f286491b16921a16254"),
		testSearchListAddress(t, "0x00000000000000000000000000000000000000c3"),
	}
}

// OFAC's SDN XML: EVM-form entries under several chain labels taken, in either case and once each; Tron's base58check
// form read to its 20 bytes; malformed entries skipped and counted; other chains' forms skipped; an id that is no
// digital currency address ignored whatever its number looks like; a document that is not an sdnList, or not XML,
// refused; and the address bound refusing a list whole.
func TestSearchListsParseOfac(t *testing.T) {
	settings := DefaultSearchSignerSettings()
	fetch, err := parseSearchListOfacSdn(bytes.NewReader(testSearchListFixture(t, "sdn_digital_currency.xml")), settings)
	if err != nil {
		t.Fatal(err)
	}
	if want := testSearchListFixtureAddresses(t); !slices.Equal(fetch.Addresses, want) {
		t.Fatalf("parsed %x, want %x", fetch.Addresses, want)
	}
	if fetch.MalformedCount != 3 || fetch.OtherFormCount != 2 {
		t.Fatalf("skipped %d malformed and %d of other forms, want 3 and 2", fetch.MalformedCount, fetch.OtherFormCount)
	}
	if slices.Contains(fetch.Addresses, testSearchListAddress(t, "0x00000000000000000000000000000000000000f0")) {
		t.Fatal("a passport's number was taken as an address")
	}

	empty, err := parseSearchListOfacSdn(bytes.NewReader(testSearchListFixture(t, "sdn_no_address.xml")), settings)
	if err != nil || len(empty.Addresses) != 0 || empty.OtherFormCount != 1 {
		t.Fatalf("a list of no EVM key's address parsed to %v, %v", empty, err)
	}

	for _, body := range []string{
		`<?xml version="1.0"?><consolidatedList><sdnEntry/></consolidatedList>`,
		`not xml at all <`,
		`<sdnList><sdnEntry>`,
		``,
	} {
		if _, err := parseSearchListOfacSdn(strings.NewReader(body), settings); !errors.Is(err, ErrSearchListFormat) {
			t.Fatalf("%q parsed with %v, want a format refusal", body, err)
		}
	}

	bounded := DefaultSearchSignerSettings()
	bounded.ListAddressMaxCount = 3
	if _, err := parseSearchListOfacSdn(bytes.NewReader(testSearchListFixture(t, "sdn_digital_currency.xml")), bounded); !errors.Is(err, ErrSearchListRefused) {
		t.Fatalf("a list past the bound parsed with %v", err)
	}
}

// An address id's number: each form the parser knows, read or refused.
func TestSearchListsAddressForms(t *testing.T) {
	cases := []struct {
		number string
		form   searchListAddressForm
	}{
		{number: "0x00000000000000000000000000000000000000a1", form: searchListFormAddress},
		{number: "0X00000000000000000000000000000000000000A1", form: searchListFormAddress},
		{number: "0x00000000000000000000000000000000000000a", form: searchListFormMalformed},
		{number: "0x00000000000000000000000000000000000000a1ff", form: searchListFormMalformed},
		{number: "0xgg000000000000000000000000000000000000a1", form: searchListFormMalformed},
		{number: "TLysKgDJoKXEESyFmcVip3wYGLx3JkbPFh", form: searchListFormAddress},
		{number: "TNfhzsRCTxGZF4TTcEyLMyF7WEvSe7mF14", form: searchListFormAddress},
		{number: "TLysKgDJoKXEESyFmcVip3wYGLx3JkbPFa", form: searchListFormMalformed},
		{number: "bc1qexampleexampleexampleexampleexample00", form: searchListFormOther},
		{number: "T0000000000000000000000000000000000", form: searchListFormOther},
		{number: "1Example11111111111111111111111111", form: searchListFormOther},
	}
	for _, c := range cases {
		if _, form := searchListAddressOf(c.number); form != c.form {
			t.Errorf("%s read as %d, want %d", c.number, form, c.form)
		}
	}
	address, _ := searchListAddressOf("TNfhzsRCTxGZF4TTcEyLMyF7WEvSe7mF14")
	if address != testSearchListAddress(t, "0x8b4a5a674d94181d3cccf2a56594ce1f94a169a0") {
		t.Fatalf("a Tron address read to %x", address)
	}
}

// The HTTPS source: the fixture fetched and parsed; another status, a body past its bound, no egress and a list of no
// address each refused, the error naming the list and never its URL; and settings no source could fetch refused.
func TestSearchListsHttpSource(t *testing.T) {
	bodies := map[string][]byte{
		"/sdn.xml":   testSearchListFixture(t, "sdn_digital_currency.xml"),
		"/empty.xml": testSearchListFixture(t, "sdn_no_address.xml"),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, ok := bodies[request.URL.Path]
		if !ok || request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writer.Write(body)
	}))
	defer server.Close()
	ctx := context.Background()
	settings := DefaultSearchSignerSettings()
	source := func(path string, client *http.Client, settings *SearchSignerSettings) SearchListSource {
		t.Helper()
		listSource, err := NewSearchListHttpSource(&SearchListSourceSettings{Name: "test_list", Url: server.URL + path, Format: SearchListFormatOfacSdnXml}, client, settings)
		if err != nil {
			t.Fatal(err)
		}
		return listSource
	}
	fetch, err := source("/sdn.xml", server.Client(), settings).Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fetch.Addresses, testSearchListFixtureAddresses(t)) || fetch.MalformedCount != 3 {
		t.Fatalf("fetched %x with %d malformed", fetch.Addresses, fetch.MalformedCount)
	}

	host := strings.TrimPrefix(server.URL, "https://")
	bounded := DefaultSearchSignerSettings()
	bounded.ListMaxByteCount = 512
	for _, c := range []struct {
		source SearchListSource
		want   error
	}{
		{source: source("/missing.xml", server.Client(), settings), want: ErrSearchListFetch},
		{source: source("/sdn.xml", server.Client(), bounded), want: ErrSearchListFetch},
		{source: source("/sdn.xml", nil, settings), want: ErrSearchListFetch},
		{source: source("/empty.xml", server.Client(), settings), want: ErrSearchListRefused},
	} {
		_, err := c.source.Fetch(ctx)
		if !errors.Is(err, c.want) {
			t.Fatalf("fetched with %v, want %v", err, c.want)
		}
		if strings.Contains(err.Error(), host) || !strings.Contains(err.Error(), "test_list") {
			t.Fatalf("an error that names the URL or not the list: %v", err)
		}
	}

	for _, list := range []*SearchListSourceSettings{
		{Name: "test_list", Url: "http://lists.example/sdn.xml", Format: SearchListFormatOfacSdnXml},
		{Name: "test_list", Url: "https://lists.example/sdn.xml", Format: "csv"},
		{Name: "Test List", Url: "https://lists.example/sdn.xml", Format: SearchListFormatOfacSdnXml},
		nil,
	} {
		if _, err := NewSearchListHttpSource(list, server.Client(), settings); err == nil {
			t.Fatalf("a list no source could fetch was taken: %+v", list)
		}
	}
	duplicate := DefaultSearchSignerSettings()
	duplicate.ListSources = append(duplicate.ListSources, &SearchListSourceSettings{Name: SearchListOfacSdn, Url: "https://lists.example/other.xml", Format: SearchListFormatOfacSdnXml})
	if err := duplicate.Validate(); err == nil {
		t.Fatal("two lists of one name validated")
	}
	none := DefaultSearchSignerSettings()
	none.ListSources = nil
	if err := none.Validate(); err == nil {
		t.Fatal("a screen of no list validated")
	}
}

// A sign of payTo under label, at the minute now.
func (self *testSearchSignerWorld) signPayee(label string, payTo sidecar.WebSearchAddress) (*protocol.SearchSignResponse, error) {
	sealed, _ := self.seal(payTo, testSearchSignerNonce(label), 10_000)
	return self.sign(testSearchSignerTicket(label), 10_000, sealed)
}

// A listed payee answers payee_refused with the payee for the broker's sanctions record, nothing issued and a page,
// and the payee reaches no log line or metric; a payee off the lists signs.
func TestSearchScreenRefusesListed(t *testing.T) {
	listed := testSearchSignerAddress("listed")
	list := &testSearchListSource{name: "test_list", addresses: []sidecar.WebSearchAddress{testSearchSignerAddress("another"), listed}}
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noScreen: true, listSources: []SearchListSource{list}})
	if _, err := world.signer.FetchLists(world.ctx); err != nil {
		t.Fatal(err)
	}
	response, err := world.signPayee("one", listed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED)
	if !bytes.Equal(response.GetPayee(), listed[:]) {
		t.Fatalf("payee_refused returned %x, want the payee", response.GetPayee())
	}
	if world.store.NonceCount() != 0 {
		t.Fatal("a refused payee's nonce was issued")
	}
	if pages := world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmSanctionsRecord); pages != 1 {
		t.Fatalf("the refusal paged %v times, want once", pages)
	}
	if world.leaks(listed[:]) {
		t.Fatal("a refused payee reached a log line or a metric")
	}
	clear := testSearchSignerAddress("clear")
	sealed, key := world.seal(clear, testSearchSignerNonce("two"), 10_000)
	world.mustSign(testSearchSignerTicket("two"), 10_000, sealed, key)
}

// The lists' age under the fake clock: a screen never fetched answers lists_stale; a good fetch lets signing on; a list
// failing pages from 24 hours, every pass, and stops all signing at 72, until a good fetch resumes it.
func TestSearchListsStale(t *testing.T) {
	listed := testSearchSignerAddress("listed")
	list := &testSearchListSource{name: "test_list", addresses: []sidecar.WebSearchAddress{listed}}
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noScreen: true, listSources: []SearchListSource{list}})
	payee := testSearchSignerAddress("payee")
	response, err := world.signPayee("before", payee)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE)

	pages := func() float64 {
		return world.metrics.Value("urnetwork_compute_alarms_total", SearchSignerAlarmScreenStale)
	}
	result, err := world.signer.FetchLists(world.ctx)
	if err != nil || result.Stale || result.Paged || result.Never || !result.Lists[0].Fetched || result.Lists[0].AddressCount != 1 {
		t.Fatalf("a good fetch came to %+v, %v", result, err)
	}
	if pages() != 0 {
		t.Fatal("a fresh screen paged")
	}
	sealed, key := world.seal(payee, testSearchSignerNonce("one"), 10_000)
	world.mustSign(testSearchSignerTicket("one"), 10_000, sealed, key)

	list.set(nil, errors.New("the list's host is down"))
	world.clock.Advance(23 * time.Hour)
	if result, err = world.signer.FetchLists(world.ctx); err == nil || result.Paged || result.Stale {
		t.Fatalf("23 hours of failures came to %+v, %v", result, err)
	}
	world.clock.Advance(time.Hour)
	if result, _ = world.signer.FetchLists(world.ctx); !result.Paged || result.Stale || pages() != 1 {
		t.Fatalf("24 hours of failures came to %+v with %v pages", result, pages())
	}
	if age := world.metrics.Value("urnetwork_compute_search_screen_age_seconds"); age < (24 * time.Hour).Seconds() {
		t.Fatalf("the screen's age reads %v seconds", age)
	}
	sealed, key = world.seal(payee, testSearchSignerNonce("two"), 10_000)
	world.mustSign(testSearchSignerTicket("two"), 10_000, sealed, key)

	world.clock.Advance(48 * time.Hour)
	if result, _ = world.signer.FetchLists(world.ctx); !result.Stale || pages() != 2 {
		t.Fatalf("72 hours of failures came to %+v with %v pages", result, pages())
	}
	response, err = world.signPayee("three", payee)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE)

	list.set([]sidecar.WebSearchAddress{listed}, nil)
	if result, err = world.signer.FetchLists(world.ctx); err != nil || result.Stale || result.Paged {
		t.Fatalf("a good fetch after the stop came to %+v, %v", result, err)
	}
	sealed, key = world.seal(payee, testSearchSignerNonce("three"), 10_000)
	world.mustSign(testSearchSignerTicket("three"), 10_000, sealed, key)
	if age := world.metrics.Value("urnetwork_compute_search_screen_age_seconds"); age != 0 {
		t.Fatalf("the screen's age reads %v seconds after a good fetch", age)
	}
}

// A good fetch replaces its list's rows whole; a failed fetch, or one of no address, keeps them with their fetch time;
// a list no longer in the settings has its rows deleted at the next pass.
func TestSearchListsReplaceAndRemove(t *testing.T) {
	first, second, third := testSearchSignerAddress("first"), testSearchSignerAddress("second"), testSearchSignerAddress("third")
	listA := &testSearchListSource{name: "list_a", addresses: []sidecar.WebSearchAddress{first}}
	listB := &testSearchListSource{name: "list_b", addresses: []sidecar.WebSearchAddress{second}}
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noScreen: true, listSources: []SearchListSource{listA, listB}})
	if _, err := world.signer.FetchLists(world.ctx); err != nil {
		t.Fatal(err)
	}
	fetched := world.clock.Now()
	world.clock.Advance(time.Hour)

	listA.set([]sidecar.WebSearchAddress{third}, nil)
	listB.set(nil, errors.New("down"))
	if _, err := world.signer.FetchLists(world.ctx); err == nil {
		t.Fatal("a pass with a list down answered no error")
	}
	if rows, at, _ := world.store.screenRows("list_a"); !slices.Equal(rows, []sidecar.WebSearchAddress{third}) || !at.Equal(world.clock.Now()) {
		t.Fatalf("list_a's rows are %x at %s", rows, at)
	}
	if rows, at, _ := world.store.screenRows("list_b"); !slices.Equal(rows, []sidecar.WebSearchAddress{second}) || !at.Equal(fetched) {
		t.Fatalf("a failed fetch changed list_b's rows to %x at %s", rows, at)
	}
	response, err := world.signPayee("first", first)
	if err != nil || response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED {
		t.Fatalf("an address the replaced list dropped answered %s, %v", response.GetRefusal(), err)
	}
	response, err = world.signPayee("third", third)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED)

	listB.set([]sidecar.WebSearchAddress{}, nil)
	if _, err := world.signer.FetchLists(world.ctx); !errors.Is(err, ErrSearchListRefused) {
		t.Fatalf("a list of no address answered %v", err)
	}
	if rows, _, _ := world.store.screenRows("list_b"); !slices.Equal(rows, []sidecar.WebSearchAddress{second}) {
		t.Fatalf("a list of no address replaced list_b's rows with %x", rows)
	}

	// the settings drop list_b: a host reading list_a alone deletes its rows
	alone := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{sharedWith: world, noScreen: true, listSources: []SearchListSource{listA}})
	if _, err := alone.signer.FetchLists(alone.ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := world.store.screenRows("list_b"); ok {
		t.Fatal("a list the settings dropped kept its rows")
	}
	response, err = alone.signPayee("second", second)
	if err != nil || response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED {
		t.Fatalf("an address only the dropped list held answered %s, %v", response.GetRefusal(), err)
	}
}

// A host that does not run compute_sanctions_list screens by the rows the leader's fetch wrote, once its copy is
// ListsReloadInterval old; until then its own copy answers.
func TestSearchScreenReloadsOnFollower(t *testing.T) {
	listed := testSearchSignerAddress("listed")
	list := &testSearchListSource{name: "test_list", addresses: []sidecar.WebSearchAddress{listed}}
	leader := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noScreen: true, listSources: []SearchListSource{list}})
	follower := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{sharedWith: leader, noScreen: true, listSources: []SearchListSource{list}})
	if _, err := leader.signer.FetchLists(leader.ctx); err != nil {
		t.Fatal(err)
	}
	response, err := leader.signPayee("leader", listed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED)
	// the follower loaded at its start, before any fetch: its copy is of no list
	response, err = follower.signPayee("follower", listed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_LISTS_STALE)
	follower.clock.Advance(follower.settings.ListsReloadInterval)
	response, err = follower.signPayee("follower", listed)
	requireSearchSignRefusal(t, response, err, protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_PAYEE_REFUSED)
	if list.fetches != 1 {
		t.Fatalf("the list was fetched %d times, want once, by the leader", list.fetches)
	}
}

// compute_sanctions_list is registered in the engine's runner by §14.5's name and runs FetchLists: with the settings'
// lists and no egress every list fails to fetch, and the pass says so.
func TestSearchListsJob(t *testing.T) {
	world := newTestSearchSignerWorld(t, &testSearchSignerWorldOptions{noScreen: true})
	run := searchSignerJobRuns[SearchSignerJobSanctionsList]
	if run == nil {
		t.Fatal("compute_sanctions_list is not registered")
	}
	if err := run(world.ctx, world.signer); !errors.Is(err, ErrSearchListFetch) {
		t.Fatalf("a pass with no egress answered %v", err)
	}
	if count := world.metrics.Value("urnetwork_compute_signer_list_fetches_total", SearchListOfacSdn, searchListOutcomeFetch); count != 1 {
		t.Fatalf("the failed fetch counted %v", count)
	}
}
