//go:build !ios_extension && !sidecar_http

// The run cache (DESIGN-COMPUTE §22.4's Cache row; FETCH-M13-03): within one run, a URL fetched in the last
// RunCacheTimeout is answered from memory, so reading on with start fetches nothing; nothing crosses runs, and nothing
// is kept past the run's window.
//
//	key     the run and the URL as §22.5 lists it (FetchNormalizeUrl): scheme and host case, a default port and a
//	        fragment do not tell two URLs apart, the path and query do
//	bounds  RunCacheMaxByteCount bytes across every run, and no count of pages, so many agents' small pages all stay
//	        (DESIGN-THIRD-PASS §53.4); the page fetched longest ago goes first, and a page larger than the bytes is not
//	        kept, and is fetched again
//	read    a hit hands back the page as it was kept, which the caller reads and must not change; a hit fetches
//	        nothing and counts toward no rate
//
// Pages live in memory only, as the design writes it. Safe for concurrent use.

package sidecar

import (
	"container/list"
	"sync"
	"time"
)

// What a page takes in memory beside its text, and each heading, link, cell and value of it: its headers, pointers and
// places in a list or a map, a reading.
const fetchedPagePartByteCount = 64

// See the file header.
type FetchRunCache struct {
	settings *FetchSettings
	clock    Clock

	stateLock sync.Mutex
	keyPages  map[fetchRunCacheKey]*list.Element
	// every kept page, a *fetchRunCachePage each, the one fetched longest ago first
	pages     *list.List
	byteCount int64
}

// A page's key: its run and its URL as listed.
type fetchRunCacheKey struct {
	runId Id
	url   string
}

// One kept page, and when it was fetched.
type fetchRunCachePage struct {
	key       fetchRunCacheKey
	page      *FetchedPage
	fetchedAt time.Time
	byteCount int64
}

// A cache over settings, on clock.
func NewFetchRunCache(settings *FetchSettings, clock Clock) *FetchRunCache {
	if settings == nil {
		settings = DefaultFetchSettings()
	}
	if clock == nil {
		clock = RealClock{}
	}
	return &FetchRunCache{settings: settings, clock: clock, keyPages: map[fetchRunCacheKey]*list.Element{}, pages: list.New()}
}

// runId's page for rawUrl fetched within RunCacheTimeout, and true; false for none.
func (self *FetchRunCache) Get(runId Id, rawUrl string) (*FetchedPage, bool) {
	normalized, ok := FetchNormalizeUrl(rawUrl)
	if !ok {
		return nil, false
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expireWithLock(now)
	kept := self.keyPages[fetchRunCacheKey{runId: runId, url: normalized}]
	if kept == nil {
		return nil, false
	}
	return kept.Value.(*fetchRunCachePage).page, true
}

// Keeps page as runId's for rawUrl from now, unless it is larger than the cache holds.
func (self *FetchRunCache) Put(runId Id, rawUrl string, page *FetchedPage) {
	normalized, ok := FetchNormalizeUrl(rawUrl)
	if !ok || page == nil {
		return
	}
	byteCount := fetchedPageByteCount(page)
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := fetchRunCacheKey{runId: runId, url: normalized}
	self.removeWithLock(key)
	self.expireWithLock(now)
	if self.settings.RunCacheMaxByteCount < byteCount {
		return
	}
	for self.settings.RunCacheMaxByteCount < self.byteCount+byteCount {
		self.removeWithLock(self.pages.Front().Value.(*fetchRunCachePage).key)
	}
	self.keyPages[key] = self.pages.PushBack(&fetchRunCachePage{key: key, page: page, fetchedAt: now, byteCount: byteCount})
	self.byteCount += byteCount
}

// Forgets runId's pages: a run that ended.
func (self *FetchRunCache) EndRun(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key := range self.keyPages {
		if key.runId == runId {
			self.removeWithLock(key)
		}
	}
}

// The pages kept now, and their bytes in all.
func (self *FetchRunCache) Kept() (int, int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.keyPages), self.byteCount
}

// Drops every page fetched RunCacheTimeout or more before now.
func (self *FetchRunCache) expireWithLock(now time.Time) {
	for oldest := self.pages.Front(); oldest != nil; oldest = self.pages.Front() {
		kept := oldest.Value.(*fetchRunCachePage)
		if now.Sub(kept.fetchedAt) < self.settings.RunCacheTimeout {
			return
		}
		self.removeWithLock(kept.key)
	}
}

// Drops key's page, if any.
func (self *FetchRunCache) removeWithLock(key fetchRunCacheKey) {
	if kept := self.keyPages[key]; kept != nil {
		self.byteCount -= kept.Value.(*fetchRunCachePage).byteCount
		self.pages.Remove(kept)
		delete(self.keyPages, key)
	}
}

// What a page holds in bytes, as the cache counts it: every string it carries, data's values as they read, and
// fetchedPagePartByteCount for each part of it.
func fetchedPageByteCount(page *FetchedPage) int64 {
	byteCount := int64(len(page.Url) + len(page.FinalUrl) + len(page.ContentType) + len(page.SniffedType) +
		len(page.Title) + len(page.Description) + len(page.SiteName) + len(page.Byline) + len(page.Published) +
		len(page.Modified) + len(page.Language) + len(page.Canonical) + len(page.Text) + len(page.Render) +
		len(page.Notice))
	byteCount += int64(1+len(page.Outline)+len(page.Links)+len(page.Tables)+len(page.Media)) * fetchedPagePartByteCount
	for _, heading := range page.Outline {
		byteCount += int64(len(heading.Text))
	}
	for _, link := range page.Links {
		byteCount += int64(len(link.Text) + len(link.Url) + len(link.Date))
	}
	for _, table := range page.Tables {
		byteCount += int64(len(table.Caption))
		for _, cell := range table.Header {
			byteCount += int64(len(cell) + fetchedPagePartByteCount)
		}
		for _, row := range table.Rows {
			for _, cell := range row {
				byteCount += int64(len(cell) + fetchedPagePartByteCount)
			}
		}
	}
	for _, media := range page.Media {
		byteCount += int64(len(media.Kind) + len(media.Alt) + len(media.Url))
	}
	if page.Data != nil {
		byteCount += fetchDataByteCount(page.Data)
	}
	return byteCount
}

// What a page's structured data holds in bytes: its strings, every nested value's among them, and each value's own part.
func fetchDataByteCount(data *FetchData) int64 {
	byteCount := int64(0)
	var count func(value any)
	count = func(value any) {
		byteCount += fetchedPagePartByteCount
		switch typed := value.(type) {
		case string:
			byteCount += int64(len(typed))
		case []any:
			for _, item := range typed {
				count(item)
			}
		case map[string]any:
			for key, item := range typed {
				byteCount += int64(len(key))
				count(item)
			}
		case map[string][]any:
			for key, items := range typed {
				byteCount += int64(len(key))
				for _, item := range items {
					count(item)
				}
			}
		case *FetchMicrodataItem:
			for _, itemType := range typed.Type {
				byteCount += int64(len(itemType))
			}
			byteCount += int64(len(typed.Id))
			count(typed.Properties)
		}
	}
	for _, item := range data.JsonLd {
		count(item)
	}
	for _, item := range data.Microdata {
		count(item)
	}
	for key, value := range data.OpenGraph {
		byteCount += int64(len(key) + len(value))
	}
	for key, value := range data.Twitter {
		byteCount += int64(len(key) + len(value))
	}
	count(data.Json)
	return byteCount
}
