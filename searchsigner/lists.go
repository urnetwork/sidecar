// The payee screen's lists and compute_sanctions_list (DESIGN-COMPUTE §21.5's Screening the payee, §14.5, §14.7,
// §21.10, D-SRCH-11, Q-SRCH-15; SRCH-M13-05): each SearchListSource is one sanctions list, which SearchSigner.FetchLists
// fetches hourly on the host that holds the jobs' lock. A good fetch replaces that list's rows in search_signer_screen
// with its fetch time, in one transaction, so every host's screen (screen.go) reloads the same set from the database.
//
//	sources    the settings' ListSources: OFAC's SDN list first, read from its published XML (lists_ofac.go) for every
//	           digital currency address it lists whatever the chain, since an EVM address is one key on every chain;
//	           then each list counsel names (G-SRCH-parallel), configured with its URL and parser. Each is fetched over
//	           the host's egress (SearchSignerHost.Egress) under ListFetchTimeout and ListMaxByteCount and parsed into
//	           20-byte addresses: an entry in an address form that does not parse is skipped and counted, one in
//	           another chain's form (no EVM key's) skipped, and a list that yields no address, or more than
//	           ListAddressMaxCount, refused whole, its rows standing as they were
//	staleness  a list's age is the time since its last good fetch, which its rows' fetch time records, and a list
//	           with no rows has never fetched; the screen's age is its oldest list's. From ListsPageAfter, 24 hours, a
//	           pass pages (urnetwork_compute_search_screen_age_seconds, which the monitor's compute-search-screen-stale
//	           reads, and the search_screen_stale alarm), and from ListsStopAfter, 72 hours, every sign answers
//	           lists_stale until a fetch succeeds (screen.go)
//	removed    a list no longer in the settings has its rows deleted at the next pass, so the table mirrors the lists
//	           the screen reads
//
// The list fetches are, with Base and Coinbase, the signer's only outbound calls. No error, line or metric carries a
// list's URL, a byte of its body or an address: a list's name, from the settings' closed set, its outcome and its
// counts alone.

package searchsigner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The parsers a list may name: identifiers.
const (
	// OFAC's SDN list in its classic XML (lists_ofac.go).
	SearchListFormatOfacSdnXml = "ofac_sdn_xml"
)

// OFAC's SDN list's name, as search_signer_screen.source and the metrics carry it: an identifier.
const SearchListOfacSdn = "ofac_sdn"

// The alarm a pass raises while the screen's age is past ListsPageAfter: an identifier the monitor's compute-search
// pages can read beside the age gauge.
const SearchSignerAlarmScreenStale = "search_screen_stale"

// The outcomes urnetwork_compute_signer_list_fetches_total counts, and the reasons
// urnetwork_compute_signer_list_skipped_total counts: closed sets, so the labels carry nothing else.
const (
	searchListOutcomeOk      = "ok"
	searchListOutcomeFetch   = "fetch"
	searchListOutcomeFormat  = "format"
	searchListOutcomeRefused = "refused"
	searchListOutcomeStore   = "store"

	searchListSkippedMalformed = "malformed"
	searchListSkippedOtherForm = "other_form"
)

// A list's name: lowercase letters, digits and underscores, so it is safe as a metric's label and a row's value.
var searchListNamePattern = regexp.MustCompile(`^[a-z0-9_]+$`)

// One list the settings name.
type SearchListSourceSettings struct {
	// The list's name: search_signer_screen.source's value and the metrics' label, lowercase letters, digits and
	// underscores, its own among the lists.
	Name string
	// Where the list is published: https.
	Url string
	// Its parser (SearchListFormatOfacSdnXml).
	Format string
}

// An error for lists no screen could read: none, a nil one, a name that is not a label or is another's, a URL that
// is not https, or a parser that is not built.
func validateSearchListSources(sources []*SearchListSourceSettings) error {
	if len(sources) == 0 {
		return errors.New("searchsigner: the screen reads at least one list")
	}
	names := map[string]bool{}
	for index, source := range sources {
		switch {
		case source == nil:
			return fmt.Errorf("searchsigner: list %d is nil", index+1)
		case !searchListNamePattern.MatchString(source.Name) || names[source.Name]:
			return fmt.Errorf("searchsigner: list %d has no name of its own", index+1)
		case searchListParsers[source.Format] == nil:
			return fmt.Errorf("searchsigner: the list %s names no parser built", source.Name)
		}
		names[source.Name] = true
		parsed, err := url.Parse(source.Url)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Fragment != "" {
			return fmt.Errorf("searchsigner: the list %s's URL is no https URL", source.Name)
		}
	}
	return nil
}

// One sanctions list (see the file header). Safe for concurrent use.
type SearchListSource interface {
	// The list's name, from the settings: never its URL.
	Name() string
	// The list's addresses now, each 20 bytes and each once, with what was skipped; an error where the list did not
	// fetch (ErrSearchListFetch), did not parse (ErrSearchListFormat), or yielded no address or more than the bound
	// (ErrSearchListRefused).
	Fetch(ctx context.Context) (*SearchListFetch, error)
}

// What one fetch yielded.
type SearchListFetch struct {
	Addresses []sidecar.WebSearchAddress
	// Entries in an address form that did not parse, skipped.
	MalformedCount int
	// Entries in another chain's form, which no EVM key derives, skipped.
	OtherFormCount int
}

var (
	// A list that did not fetch: no egress to fetch it through, unreachable, another status, or a body past its
	// bound. Never carries the list's URL or a byte of its body.
	ErrSearchListFetch = errors.New("searchsigner: a sanctions list did not fetch")
	// A list whose body is not its format.
	ErrSearchListFormat = errors.New("searchsigner: a sanctions list is not of its format")
	// A list that yielded no address, or more than ListAddressMaxCount: refused whole, its rows standing.
	ErrSearchListRefused = errors.New("searchsigner: a sanctions list was refused")
)

// A list's parser: the addresses its body holds, at most settings' ListAddressMaxCount.
type searchListParser func(reader io.Reader, settings *SearchSignerSettings) (*SearchListFetch, error)

// The parsers built, by format.
var searchListParsers = map[string]searchListParser{
	SearchListFormatOfacSdnXml: parseSearchListOfacSdn,
}

// One list over HTTPS.
type searchListHttpSource struct {
	name     string
	url      *url.URL
	parse    searchListParser
	client   *http.Client
	settings *SearchSignerSettings
}

// The list source names, fetched through client, the host's egress, under settings (nil: the defaults). A nil client
// is a list with no egress: every fetch fails, and its name still holds the screen stale.
func NewSearchListHttpSource(source *SearchListSourceSettings, client *http.Client, settings *SearchSignerSettings) (SearchListSource, error) {
	if settings == nil {
		settings = DefaultSearchSignerSettings()
	}
	if err := validateSearchListSources([]*SearchListSourceSettings{source}); err != nil {
		return nil, err
	}
	parsed, _ := url.Parse(source.Url)
	return &searchListHttpSource{
		name:     source.Name,
		url:      parsed,
		parse:    searchListParsers[source.Format],
		client:   client,
		settings: settings,
	}, nil
}

// See SearchListSource.
func (self *searchListHttpSource) Name() string {
	return self.name
}

// An error of this list's, naming it and what failed alone.
func (self *searchListHttpSource) fail(err error, what string) error {
	return fmt.Errorf("%w: %s: %s", err, self.name, what)
}

// See SearchListSource.
func (self *searchListHttpSource) Fetch(ctx context.Context) (*SearchListFetch, error) {
	if self.client == nil {
		return nil, self.fail(ErrSearchListFetch, "no egress to fetch it through")
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.ListFetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, self.url.String(), nil)
	if err != nil {
		return nil, self.fail(ErrSearchListFetch, "no request")
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, self.fail(ErrSearchListFetch, "unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, self.fail(ErrSearchListFetch, "answered "+strconv.Itoa(response.StatusCode))
	}
	body := &searchListBoundedReader{reader: response.Body, remaining: self.settings.ListMaxByteCount}
	fetch, err := self.parse(body, self.settings)
	switch {
	case body.over:
		return nil, self.fail(ErrSearchListFetch, "its body passed "+strconv.FormatInt(self.settings.ListMaxByteCount, 10)+" bytes")
	case ctx.Err() != nil:
		return nil, self.fail(ErrSearchListFetch, "it did not arrive in time")
	case errors.Is(err, ErrSearchListRefused):
		return nil, self.fail(ErrSearchListRefused, "more addresses than its bound")
	case err != nil:
		return nil, self.fail(ErrSearchListFormat, "it does not parse")
	case len(fetch.Addresses) == 0:
		return nil, self.fail(ErrSearchListRefused, "it yielded no address")
	}
	return fetch, nil
}

// A reader that fails once more than remaining bytes are asked of it, saying so in over.
type searchListBoundedReader struct {
	reader    io.Reader
	remaining int64
	over      bool
}

func (self *searchListBoundedReader) Read(buffer []byte) (int, error) {
	if self.remaining < 0 {
		self.over = true
		return 0, ErrSearchListFetch
	}
	// one byte past the bound, so a body exactly at it reads whole and one past it fails
	if self.remaining+1 < int64(len(buffer)) {
		buffer = buffer[:self.remaining+1]
	}
	count, err := self.reader.Read(buffer)
	self.remaining -= int64(count)
	if self.remaining < 0 {
		self.over = true
		return count, ErrSearchListFetch
	}
	return count, err
}

// The signer's lists: the host's where it gives them, else the settings' ListSources over the host's egress, each
// failing every fetch where the host gives no egress.
func searchSignerListSources(host *SearchSignerHost, settings *SearchSignerSettings) ([]SearchListSource, error) {
	if host.ListSources != nil {
		names := map[string]bool{}
		for _, source := range host.ListSources {
			if source == nil || !searchListNamePattern.MatchString(source.Name()) || names[source.Name()] {
				return nil, errors.New("searchsigner: the host's lists need names of their own")
			}
			names[source.Name()] = true
		}
		return slices.Clone(host.ListSources), nil
	}
	sources := []SearchListSource{}
	for _, configured := range settings.ListSources {
		source, err := NewSearchListHttpSource(configured, host.Egress, settings)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, nil
}

// What one pass did with one list.
type SearchListResult struct {
	Name string
	// Whether it fetched and its rows were replaced.
	Fetched        bool
	AddressCount   int
	MalformedCount int
	OtherFormCount int
}

// What one pass did.
type SearchListsResult struct {
	Lists []*SearchListResult
	// The screen's age after the pass, its oldest list's time since a good fetch; Never where a list has never
	// fetched.
	Age   time.Duration
	Never bool
	// Whether every sign now answers lists_stale: a list never fetched, or the age at ListsStopAfter or more.
	Stale bool
	// Whether the age is at ListsPageAfter or more, which pages.
	Paged bool
}

// The outcome a list's failure counts under.
func searchListOutcome(err error) string {
	switch {
	case errors.Is(err, ErrSearchListRefused):
		return searchListOutcomeRefused
	case errors.Is(err, ErrSearchListFormat):
		return searchListOutcomeFormat
	case errors.Is(err, ErrSearchListFetch):
		return searchListOutcomeFetch
	}
	return searchListOutcomeStore
}

// One pass of compute_sanctions_list (see the file header): each list fetched and, where it fetched, its rows
// replaced; the rows of lists the settings no longer name deleted; the screen reloaded and its age published, paging
// from ListsPageAfter. The first list's or store's error is the pass's, after every list was tried.
func (self *SearchSigner) FetchLists(ctx context.Context) (*SearchListsResult, error) {
	screen := self.searchScreen
	result := &SearchListsResult{}
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	names := []string{}
	for _, source := range self.lists {
		name := source.Name()
		names = append(names, name)
		listResult := &SearchListResult{Name: name}
		result.Lists = append(result.Lists, listResult)
		fetch, err := source.Fetch(ctx)
		if err == nil && (fetch == nil || len(fetch.Addresses) == 0 || self.settings.ListAddressMaxCount < len(fetch.Addresses)) {
			// whatever the source, a list of no address or past the bound replaces nothing
			err = fmt.Errorf("%w: %s: no address, or past the bound", ErrSearchListRefused, name)
		}
		if err == nil {
			// stamped after the fetch, so a list's age never runs from before the bytes it holds
			err = self.store.replaceScreen(ctx, name, fetch.Addresses, self.clock.Now())
		}
		if err != nil {
			screen.fetchCounter.Add(1, name, searchListOutcome(err))
			keep(err)
			continue
		}
		listResult.Fetched = true
		listResult.AddressCount, listResult.MalformedCount, listResult.OtherFormCount = len(fetch.Addresses), fetch.MalformedCount, fetch.OtherFormCount
		screen.fetchCounter.Add(1, name, searchListOutcomeOk)
		screen.addressGauge.Set(float64(len(fetch.Addresses)), name)
		screen.skipCounter.Add(float64(fetch.MalformedCount), name, searchListSkippedMalformed)
		screen.skipCounter.Add(float64(fetch.OtherFormCount), name, searchListSkippedOtherForm)
	}
	if err := self.store.keepScreenSources(ctx, names); err != nil {
		keep(err)
	}
	// the leader screens by what it just fetched, at once
	keep(screen.reload(ctx))
	now := self.clock.Now()
	result.Age, result.Never = screen.age(now)
	result.Stale = screen.stale(now)
	if result.Never || self.settings.ListsPageAfter <= result.Age {
		result.Paged = true
		if result.Stale {
			self.alarm(SearchSignerAlarmScreenStale, "the screen's lists are unfetched past their stop: every sign answers lists_stale")
		} else {
			self.alarm(SearchSignerAlarmScreenStale, "the screen's lists are unfetched past their page")
		}
	}
	return result, firstErr
}

// compute_sanctions_list's pass, registered in the engine's runner.
func init() {
	registerSearchSignerJob(SearchSignerJobSanctionsList, func(ctx context.Context, signer *SearchSigner) error {
		_, err := signer.FetchLists(ctx)
		return err
	})
}

// One list's rows, as search_signer_screen holds them.
type searchSignerScreenList struct {
	source string
	// The list's last good fetch: every row of one list carries it.
	fetchTime time.Time
	addresses []sidecar.WebSearchAddress
}

// See searchSignerStore: every list's rows, by list.
func (self *pgSearchSignerStore) screenLists(ctx context.Context) ([]*searchSignerScreenList, error) {
	lists := []*searchSignerScreenList{}
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		lists = lists[:0]
		rows, err := conn.Query(ctx, `SELECT source, address, fetch_time FROM search_signer_screen ORDER BY source, address`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var list *searchSignerScreenList
		for rows.Next() {
			var source string
			var raw []byte
			var fetchTime time.Time
			if err := rows.Scan(&source, &raw, &fetchTime); err != nil {
				return err
			}
			address, err := sidecar.WebSearchAddressOf(raw)
			if err != nil {
				return err
			}
			if list == nil || list.source != source {
				list = &searchSignerScreenList{source: source}
				lists = append(lists, list)
			}
			if list.fetchTime.Before(fetchTime) {
				list.fetchTime = fetchTime.UTC()
			}
			list.addresses = append(list.addresses, address)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return lists, nil
}

// See searchSignerStore: source's rows replaced by addresses at fetchTime, in one transaction.
func (self *pgSearchSignerStore) replaceScreen(ctx context.Context, source string, addresses []sidecar.WebSearchAddress, fetchTime time.Time) error {
	raws := make([][]byte, len(addresses))
	for i := range addresses {
		raws[i] = addresses[i][:]
	}
	return self.db.Tx(ctx, func(tx operator.DbTx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM search_signer_screen WHERE source = $1`, source); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO search_signer_screen (source, address, fetch_time)
			SELECT $1, list.address, $3 FROM unnest($2::bytea[]) AS list(address)
			ON CONFLICT (source, address) DO NOTHING
		`, source, raws, fetchTime.UTC())
		return err
	})
}

// See searchSignerStore: the rows of every list but sources deleted.
func (self *pgSearchSignerStore) keepScreenSources(ctx context.Context, sources []string) error {
	return self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := conn.Exec(ctx, `DELETE FROM search_signer_screen WHERE NOT (source = ANY($1::text[]))`, sources)
		return err
	}, operator.DbReadWrite)
}
