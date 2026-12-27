//go:build !ios_extension && !sidecar_http

// §22.5's listed-URL rule (DESIGN-COMPUTE §22.5, D-FETCH-3, R-FETCH-4, IC-16, I-9; Q-FETCH-4, QD-1301; FETCH-M13-04):
// what a run may fetch, per run and in memory.
//
//	sources   the person's own input to the run (prompts, steers, follow-ups and the files they attached) and what the
//	          run read of trusted provenance (inbox messages and EVS versions, §20.7, DESIGN §16.6), both read
//	          through the run's FetchRunView, which HARN and SKILL fill; web_search's results in the run
//	          (AddSearchResults, from SRCH's tool, the latest replacing the last); and the links of each page
//	          web_fetch fetched in the run (AddPageLinks, the last page's apart)
//	listed    a URL that appears verbatim in one of them, after FetchNormalizeUrl: its scheme's and host's case, a
//	          default port and a fragment aside
//	untainted any URL at R, listed or composed: nothing injected could have composed it
//	tainted   narrower: a URL from the person's own input, at R and never counted; one among the run's latest search
//	          results or the first TaintedPageLinkMaxCount links of the page it fetched last, at R while the turn's
//	          count lasts, TaintedTurnFetchMaxCount a turn the person drives (a prompt, steer or follow-up of theirs
//	          starts a new count, a turn the inbox woke counts on); anything else, or past the count, is outward kind
//	          23 until the person's next input. A redirect from a listed URL is the site's choice and is followed
//	resumed   a resumed or continued run's list holds what its view gives, the person's input among it, but no search
//	          results it read before, which the record keeps as stubs, so a tainted run asks for them (the plan's
//	          reading of CO-26 beside §22.5); the input a list first reads is the turn it was made in, so only input
//	          that comes after starts a new count
//	bounds    ListedRunMaxCount runs, the one used longest ago going first, and ListedUrlMaxCount URLs a source keeps
//	          for a run, past which its oldest go; a run whose list went starts again with its turn spent, until the
//	          person's next input, so dropping a list never widens what a run may fetch, for ListedDroppedRunMaxCount
//	          dropped runs. The lists and their counts are this process's memory, as §22.5 has them, so a restarted
//	          daemon's runs count from nothing again
//
// SRCH's query check reads the list as WebSearchRunUrls and MAILCAL's cards as CalendarRunUrls: what a tainted run may
// fetch without approval, its count aside. Safe for concurrent use.

package sidecar

import (
	"net/url"
	"slices"
	"strings"
	"sync"
)

// What web_fetch and the list read of a run (§22.5): its taint, and the texts the rule lists URLs from that only the
// run holds. HARN's run fills the person's input (DESIGN-COMPUTE §7.8) and SKILL's inboxes the trusted messages
// (§20.7); a view that cannot say answers false, which lists none of it: closed. Implementations are safe for
// concurrent use.
type FetchRunView interface {
	// The run.
	RunId() Id
	// Whether the run is tainted now: true too where its file is missing or unreadable.
	Tainted() bool
	// Why, each reason once: kind 23's field 48.
	TaintReasons() []RunTaintReason
	// The person's own input to the run so far, in order: the text of each prompt, steer and follow-up of theirs and
	// of each file they attached; false where the run cannot say, which lists none of it and starts no new count.
	PersonInputs() ([]string, bool)
	// What the run read of trusted provenance, in order: inbox messages and EVS versions (§20.7, DESIGN §16.6);
	// false where the run cannot say.
	TrustedTexts() ([]string, bool)
}

// A run's view as HARN's run gives it to a tool: its taint and reasons and the person's own messages to it, but not
// what it read of trusted provenance, which no tool can read of a HarnessRun yet (SKILL C§20.7).
type fetchHarnessRunView struct {
	run *HarnessRun
}

// See FetchRunView.
func (self *fetchHarnessRunView) RunId() Id {
	return self.run.Id()
}

// See FetchRunView.
func (self *fetchHarnessRunView) Tainted() bool {
	return self.run.Tainted()
}

// See FetchRunView.
func (self *fetchHarnessRunView) TaintReasons() []RunTaintReason {
	return self.run.TaintReasons()
}

// The person's messages as the run took them, each as the URLs it holds, which are all the list reads of one. The
// harness stamps who wrote a message as it is delivered, so no page, inbox message or other agent's prompt is here.
func (self *fetchHarnessRunView) PersonInputs() ([]string, bool) {
	return self.run.personInputUrls(), true
}

// None yet: the run does not hand a tool what it read of trusted provenance (SKILL C§20.7).
func (self *fetchHarnessRunView) TrustedTexts() ([]string, bool) {
	return nil, false
}

// How a fetch stands under the rule.
type FetchListing int

const (
	// The run is untainted: any URL, at R.
	FetchListingUntainted FetchListing = iota
	// A tainted run's URL from the person's own input: R, never counted.
	FetchListingPerson
	// A tainted run's URL among its latest search results or the last page's first links, within the turn's count:
	// R, counted.
	FetchListingCounted
	// Composed, or past the turn's count: outward kind 23 until the person's next input.
	FetchListingOutward
	// web_fetch's in the enclave profile on an enclave's daemon, by a run without the private mark (§22.5's In
	// enclaves row, fetch_enclave.go): any URL at R, tainted or not, never counted, the enclave's egress mode the
	// control. The list never answers it.
	FetchListingEnclave
)

// A URL in text: http or https, up to whitespace, a quote or an angle bracket.
var fetchListedUrlPattern = &lazyRegexp{expression: `(?i)\bhttps?://[^\s<>"'\x60]+`}

// What a URL found in text trails that is the text's, not the URL's.
const fetchListedUrlTrailing = ".,;:!?)]}"

// The URLs in text, each as written, its trailing punctuation dropped.
func FetchTextUrls(text string) []string {
	urls := []string{}
	for _, found := range fetchListedUrlPattern.FindAllString(text, -1) {
		urls = append(urls, strings.TrimRight(found, fetchListedUrlTrailing))
	}
	return urls
}

// See the file header.
type FetchRunUrls struct {
	settings *FetchSettings

	stateLock sync.Mutex
	runLists  map[Id]*fetchRunList
	// the last use's sequence
	useSeq uint64
	// the runs whose lists went, in the order they went, at most ListedDroppedRunMaxCount: each starts again spent
	droppedRunIds   map[Id]bool
	droppedRunOrder []Id
}

// One run's list.
type fetchRunList struct {
	// when it was used last, in the list's order of uses
	usedSeq uint64
	// each source's URLs, normalized
	personUrls  *fetchUrlSet
	trustedUrls *fetchUrlSet
	searchUrls  *fetchUrlSet
	pageUrls    *fetchUrlSet
	// the first TaintedPageLinkMaxCount links of the page fetched last
	lastPageUrls *fetchUrlSet
	// how many of the view's inputs and trusted texts were read, and whether the inputs were read at all
	personInputCount int
	trustedTextCount int
	inputsRead       bool
	// the counted fetches of the turn, which the person's next input starts again
	turnCount int
}

// A list over settings.
func NewFetchRunUrls(settings *FetchSettings) *FetchRunUrls {
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	return &FetchRunUrls{settings: settings, runLists: map[Id]*fetchRunList{}, droppedRunIds: map[Id]bool{}}
}

// runId's list, made where there is none: a run whose list went starts again with its turn spent (the file header's
// bounds row). The runs used longest ago go past ListedRunMaxCount.
func (self *FetchRunUrls) listWithLock(runId Id) *fetchRunList {
	self.useSeq += 1
	if list := self.runLists[runId]; list != nil {
		list.usedSeq = self.useSeq
		return list
	}
	// read before any list goes, which may push the oldest dropped run out
	dropped := self.droppedRunIds[runId]
	if dropped {
		delete(self.droppedRunIds, runId)
		self.droppedRunOrder = slices.DeleteFunc(self.droppedRunOrder, func(droppedId Id) bool { return droppedId == runId })
	}
	for self.settings.ListedRunMaxCount <= len(self.runLists) {
		var oldestId Id
		var oldest *fetchRunList
		for listId, list := range self.runLists {
			if oldest == nil || list.usedSeq < oldest.usedSeq {
				oldestId, oldest = listId, list
			}
		}
		delete(self.runLists, oldestId)
		if !self.droppedRunIds[oldestId] {
			self.droppedRunIds[oldestId] = true
			self.droppedRunOrder = append(self.droppedRunOrder, oldestId)
		}
		for self.settings.ListedDroppedRunMaxCount < len(self.droppedRunOrder) {
			delete(self.droppedRunIds, self.droppedRunOrder[0])
			self.droppedRunOrder = self.droppedRunOrder[1:]
		}
	}
	urlMaxCount := self.settings.ListedUrlMaxCount
	list := &fetchRunList{
		usedSeq:      self.useSeq,
		personUrls:   newFetchUrlSet(urlMaxCount),
		trustedUrls:  newFetchUrlSet(urlMaxCount),
		searchUrls:   newFetchUrlSet(urlMaxCount),
		pageUrls:     newFetchUrlSet(urlMaxCount),
		lastPageUrls: newFetchFirstUrlSet(self.settings.TaintedPageLinkMaxCount),
	}
	if dropped {
		list.turnCount = self.settings.TaintedTurnFetchMaxCount
	}
	self.runLists[runId] = list
	return list
}

// Reads what view holds that list has not read: the person's new input and new trusted texts. Input past what the
// list read before starts a new turn's count; the input of the list's first read is the turn it was made in, and
// starts none. Called with stateLock held; the view reads its run, never this list.
func (self *FetchRunUrls) syncWithLock(list *fetchRunList, inputs []string, inputsKnown bool, texts []string, textsKnown bool) {
	if inputsKnown {
		if list.personInputCount < len(inputs) {
			for _, input := range inputs[list.personInputCount:] {
				for _, found := range FetchTextUrls(input) {
					list.personUrls.add(found)
				}
			}
			list.personInputCount = len(inputs)
			if list.inputsRead {
				list.turnCount = 0
			}
		}
		list.inputsRead = true
	}
	if textsKnown && list.trustedTextCount < len(texts) {
		for _, text := range texts[list.trustedTextCount:] {
			for _, found := range FetchTextUrls(text) {
				list.trustedUrls.add(found)
			}
		}
		list.trustedTextCount = len(texts)
	}
}

// How a fetch of rawUrl by view's run stands now, counting nothing (see FetchListing and the file header).
func (self *FetchRunUrls) Decide(view FetchRunView, rawUrl string) FetchListing {
	listing, _ := self.decide(view, rawUrl, false)
	return listing
}

// Decide, counting a counted fetch against the turn: what a fetch that goes takes, and what gives it back within the
// turn, once, for a fetch refused after all.
func (self *FetchRunUrls) Take(view FetchRunView, rawUrl string) (FetchListing, func()) {
	return self.decide(view, rawUrl, true)
}

// Decide or Take.
func (self *FetchRunUrls) decide(view FetchRunView, rawUrl string, take bool) (FetchListing, func()) {
	nothing := func() {}
	tainted := view.Tainted()
	inputs, inputsKnown := view.PersonInputs()
	texts, textsKnown := view.TrustedTexts()
	normalized, ok := FetchNormalizeUrl(rawUrl)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list := self.listWithLock(view.RunId())
	self.syncWithLock(list, inputs, inputsKnown, texts, textsKnown)
	if !tainted {
		return FetchListingUntainted, nothing
	}
	if !ok {
		return FetchListingOutward, nothing
	}
	if list.personUrls.has(normalized) {
		return FetchListingPerson, nothing
	}
	if (list.searchUrls.has(normalized) || list.lastPageUrls.has(normalized)) && list.turnCount < self.settings.TaintedTurnFetchMaxCount {
		if !take {
			return FetchListingCounted, nothing
		}
		list.turnCount += 1
		inputCount := list.personInputCount
		return FetchListingCounted, sync.OnceFunc(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			// a turn that began since counts its own
			if list.personInputCount == inputCount && 0 < list.turnCount {
				list.turnCount -= 1
			}
		})
	}
	return FetchListingOutward, nothing
}

// Whether rawUrl appears in any of runId's sources: the person's input, what it read of trusted provenance, its
// search results or the links of any page it fetched, as the list's last Sync, Decide or Take read its view.
func (self *FetchRunUrls) Listed(runId Id, rawUrl string) bool {
	normalized, ok := FetchNormalizeUrl(rawUrl)
	if !ok {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list := self.runLists[runId]
	if list == nil {
		return false
	}
	return list.personUrls.has(normalized) || list.trustedUrls.has(normalized) || list.searchUrls.has(normalized) ||
		list.pageUrls.has(normalized)
}

// Reads view's person input and trusted texts into its run's list now: what the tool does at each call, which a
// caller of Listed alone does first.
func (self *FetchRunUrls) Sync(view FetchRunView) {
	inputs, inputsKnown := view.PersonInputs()
	texts, textsKnown := view.TrustedTexts()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.syncWithLock(self.listWithLock(view.RunId()), inputs, inputsKnown, texts, textsKnown)
}

// Whether a tainted run runId may fetch rawUrl without approval, the turn's count aside: from the person's input, its
// latest search results or the last page's first links (WebSearchRunUrls, CalendarRunUrls).
func (self *FetchRunUrls) UrlListed(runId Id, rawUrl string) bool {
	normalized, ok := FetchNormalizeUrl(rawUrl)
	if !ok {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list := self.runLists[runId]
	if list == nil {
		return false
	}
	return list.personUrls.has(normalized) || list.searchUrls.has(normalized) || list.lastPageUrls.has(normalized)
}

// Whether host is the host of a URL UrlListed answers for runId: a bare host a tainted run's search names
// (WebSearchRunUrls).
func (self *FetchRunUrls) HostListed(runId Id, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list := self.runLists[runId]
	if list == nil {
		return false
	}
	for _, set := range []*fetchUrlSet{list.personUrls, list.searchUrls, list.lastPageUrls} {
		if set.hasHost(host) {
			return true
		}
	}
	return false
}

// urls as runId's latest search results, replacing the last (WebSearchRunUrls; SRCH's tool).
func (self *FetchRunUrls) AddSearchResults(runId Id, urls []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a search in a run no fetch has read yet: its results are listed from here
	list := self.listWithLock(runId)
	list.searchUrls = newFetchUrlSet(self.settings.ListedUrlMaxCount)
	for _, rawUrl := range urls {
		list.searchUrls.add(rawUrl)
	}
}

// links, a fetched page's in page order, as runId's: listed for the run, and its first TaintedPageLinkMaxCount as the
// last page's, replacing the last.
func (self *FetchRunUrls) AddPageLinks(runId Id, links []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	list := self.listWithLock(runId)
	list.lastPageUrls = newFetchFirstUrlSet(self.settings.TaintedPageLinkMaxCount)
	for _, link := range links {
		list.pageUrls.add(link)
		list.lastPageUrls.add(link)
	}
}

// Forgets runId's list: a run that ended.
func (self *FetchRunUrls) EndRun(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.runLists, runId)
}

// The URLs of one source, normalized, at most maxCount: past it, a set keeping its first stops taking more (the last
// page's first links), and any other drops its oldest.
type fetchUrlSet struct {
	maxCount  int
	keepFirst bool
	urls      map[string]bool
	order     []string
}

// A set of at most maxCount URLs, its oldest going first past it.
func newFetchUrlSet(maxCount int) *fetchUrlSet {
	return &fetchUrlSet{maxCount: maxCount, urls: map[string]bool{}}
}

// A set of the first maxCount URLs it is given.
func newFetchFirstUrlSet(maxCount int) *fetchUrlSet {
	return &fetchUrlSet{maxCount: maxCount, keepFirst: true, urls: map[string]bool{}}
}

// Adds rawUrl, normalized; a URL that does not normalize adds nothing.
func (self *fetchUrlSet) add(rawUrl string) {
	normalized, ok := FetchNormalizeUrl(rawUrl)
	if !ok || self.urls[normalized] || self.maxCount <= 0 {
		return
	}
	if self.maxCount <= len(self.order) {
		if self.keepFirst {
			return
		}
		delete(self.urls, self.order[0])
		self.order = self.order[1:]
	}
	self.urls[normalized] = true
	self.order = append(self.order, normalized)
}

// Whether normalized is in the set.
func (self *fetchUrlSet) has(normalized string) bool {
	return self.urls[normalized]
}

// Whether a URL in the set names host.
func (self *fetchUrlSet) hasHost(host string) bool {
	for _, normalized := range self.order {
		parsed, err := url.Parse(normalized)
		if err == nil && strings.EqualFold(parsed.Hostname(), host) {
			return true
		}
	}
	return false
}
