//go:build !ios_extension && !sidecar_http

// The run cache (fetch_cache.go; DESIGN-COMPUTE §22.4's Cache row): within a run and its window a URL answers from
// memory, by §22.5's listing of it, and nothing crosses runs; the cache keeps its bounds.

package sidecar_test

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Reading on with start fetches nothing within RunCacheTimeout of the fetch: the URL's case, default port and
// fragment aside, the same run answers from memory; a new run, another path or the window's end does not.
func TestFetchRunCache(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cache := sidecar.NewFetchRunCache(settings, clock)
	runId, otherRunId := sidecar.NewId(), sidecar.NewId()
	page := &sidecar.FetchedPage{FinalUrl: "https://site.example/a", Text: strings.Repeat("a long page to read on in. ", 100)}
	cache.Put(runId, "https://site.example/a", page)
	for _, same := range []string{"https://site.example/a", "HTTPS://Site.Example:443/a#part-two"} {
		if got, ok := cache.Get(runId, same); !ok || got != page {
			t.Errorf("%s missed", same)
		}
	}
	for _, other := range []string{"https://site.example/b", "https://site.example/a?x=1", "http://site.example/a"} {
		if _, ok := cache.Get(runId, other); ok {
			t.Errorf("%s hit", other)
		}
	}
	if _, ok := cache.Get(otherRunId, "https://site.example/a"); ok {
		t.Error("another run read the page")
	}
	clock.Advance(settings.RunCacheTimeout - time.Second)
	if _, ok := cache.Get(runId, "https://site.example/a"); !ok {
		t.Error("the page went before its window ended")
	}
	clock.Advance(time.Second)
	if _, ok := cache.Get(runId, "https://site.example/a"); ok {
		t.Error("the page outlived its window")
	}
	if pages, byteCount := cache.Kept(); pages != 0 || byteCount != 0 {
		t.Errorf("kept %d pages, %d bytes after the window", pages, byteCount)
	}

	// a run that ends forgets its pages
	cache.Put(runId, "https://site.example/a", page)
	cache.Put(otherRunId, "https://site.example/a", page)
	cache.EndRun(runId)
	if _, ok := cache.Get(runId, "https://site.example/a"); ok {
		t.Error("an ended run's page")
	}
	if _, ok := cache.Get(otherRunId, "https://site.example/a"); !ok {
		t.Error("another run's page went with it")
	}
}

// At most RunCacheMaxCount pages and RunCacheMaxByteCount bytes, the page fetched longest ago going first; a page past
// the bytes is not kept.
func TestFetchRunCacheBounds(t *testing.T) {
	settings := sidecar.DefaultFetchSettings()
	settings.RunCacheMaxCount = 2
	settings.RunCacheMaxByteCount = 1000
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cache := sidecar.NewFetchRunCache(settings, clock)
	runId := sidecar.NewId()
	for _, path := range []string{"/1", "/2", "/3"} {
		cache.Put(runId, "https://site.example"+path, &sidecar.FetchedPage{Text: "page " + path})
		clock.Advance(time.Second)
	}
	if _, ok := cache.Get(runId, "https://site.example/1"); ok {
		t.Error("the oldest page stayed past the count")
	}
	for _, path := range []string{"/2", "/3"} {
		if _, ok := cache.Get(runId, "https://site.example"+path); !ok {
			t.Errorf("%s went", path)
		}
	}
	cache.Put(runId, "https://site.example/big", &sidecar.FetchedPage{Text: strings.Repeat("x", 1001)})
	if _, ok := cache.Get(runId, "https://site.example/big"); ok {
		t.Error("a page past the bytes was kept")
	}
	cache.Put(runId, "https://site.example/half", &sidecar.FetchedPage{Text: strings.Repeat("x", 600)})
	cache.Put(runId, "https://site.example/other-half", &sidecar.FetchedPage{Text: strings.Repeat("x", 600)})
	if _, ok := cache.Get(runId, "https://site.example/half"); ok {
		t.Error("the bytes' bound was passed")
	}
	if pages, byteCount := cache.Kept(); pages != 1 || byteCount != 600 {
		t.Errorf("kept %d pages, %d bytes", pages, byteCount)
	}
}
